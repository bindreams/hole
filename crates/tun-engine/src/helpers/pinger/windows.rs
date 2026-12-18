//! Windows: a raw socket receives nothing until it is bound to a local address, and reports a datagram's arrival
//! interface only through `WSARecvMsg`, which Winsock hands out as an extension function pointer.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;

use socket2::{SockAddr, Socket};
use windows::core::{GUID, PSTR};
use windows::Win32::Networking::WinSock::{
    setsockopt, WSAGetLastError, WSAIoctl, CMSGHDR, IN6_PKTINFO, IN_PKTINFO, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG,
    IPV6_PKTINFO, IP_DONTFRAGMENT, IP_PKTINFO, LPFN_WSARECVMSG, LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKET, SOCKET_ERROR, WSABUF, WSAEMSGSIZE, WSAID_WSARECVMSG, WSAMSG,
};
use windows::Win32::System::IO::OVERLAPPED;

use super::Received;
use crate::net::metric::{self, Family};

/// The error a send refused as larger than the interface's MTU fails with.
pub(super) const EMSGSIZE: i32 = WSAEMSGSIZE.0;

/// The largest datagram the kernel sends to `dst` out of the interface at `iface_index` with fragmentation refused: the
/// smallest of the interface's MTU and every path MTU it holds for `dst` on that interface from the source it picks for
/// `dst` there, the socket being bound to the unspecified address.
pub(super) fn enforced_mtu(iface_index: u32, dst: IpAddr) -> io::Result<u32> {
    let source = crate::gateway::best_source_on(dst, iface_index)
        .map_err(io::Error::other)?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no route reaches the destination on the interface",
            )
        })?;
    let family = if dst.is_ipv6() { Family::V6 } else { Family::V4 };
    let interface_mtu = metric::interface_mtu(iface_index, family)?;
    Ok(metric::smallest_mtu(
        interface_mtu,
        iface_index,
        source,
        &metric::path_entries(dst)?,
    ))
}

/// Binds `socket` to its family's unspecified address. It then receives, and the kernel picks each query's source for
/// its destination on the interface `IP_UNICAST_IF` names, so an address change on it needs no new socket.
pub(super) fn bind_local(socket: &Socket, v6: bool) -> io::Result<()> {
    let unspecified = if v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    socket.bind(&SockAddr::from(SocketAddr::new(unspecified, 0)))
}

/// Sets `IP_DONTFRAGMENT` or `IPV6_DONTFRAG` on `socket`: whether the kernel refuses to fragment what it sends.
pub(super) fn set_dont_fragment(socket: &impl AsRawSocket, v6: bool, on: bool) -> io::Result<()> {
    let (level, name) = if v6 {
        (IPPROTO_IPV6.0, IPV6_DONTFRAG)
    } else {
        (IPPROTO_IP.0, IP_DONTFRAGMENT)
    };
    let value = u32::from(on).to_ne_bytes();
    // SAFETY: `value` is a live DWORD for the duration of the call.
    let status = unsafe { setsockopt(SOCKET(socket.as_raw_socket() as usize), level, name, Some(&value)) };
    if status == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

/// Receives a socket's datagrams with the interface each arrived on (`IP_PKTINFO`, `IPV6_PKTINFO`).
pub(super) struct ArrivalReader {
    v6: bool,
    recv_msg: RecvMsg,
}

/// What `LPFN_WSARECVMSG` holds.
type RecvMsg = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;

impl ArrivalReader {
    /// Asks the kernel to report the arrival interface with each datagram `socket` receives.
    pub(super) fn enable(socket: &Socket, v6: bool) -> io::Result<Self> {
        let s = SOCKET(socket.as_raw_socket() as usize);
        let (level, name) = pktinfo(v6);
        let on = 1u32.to_ne_bytes();
        // SAFETY: `on` is a live DWORD for the duration of the call.
        if unsafe { setsockopt(s, level, name, Some(&on)) } == SOCKET_ERROR {
            return Err(wsa_error());
        }
        let mut recv_msg: LPFN_WSARECVMSG = None;
        let mut returned = 0u32;
        // SAFETY: the in-buffer is the extension's GUID and the out-buffer one function pointer, both live and sized
        // as passed; the call is synchronous (no OVERLAPPED).
        let status = unsafe {
            WSAIoctl(
                s,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                Some((&WSAID_WSARECVMSG as *const GUID).cast()),
                size_of::<GUID>() as u32,
                Some((&mut recv_msg as *mut LPFN_WSARECVMSG).cast()),
                size_of::<LPFN_WSARECVMSG>() as u32,
                &mut returned,
                None,
                None,
            )
        };
        if status == SOCKET_ERROR {
            return Err(wsa_error());
        }
        let recv_msg = recv_msg.ok_or_else(|| io::Error::other("Winsock returned no WSARecvMsg"))?;
        Ok(Self { v6, recv_msg })
    }

    /// Receives one datagram into `buf` without waiting: `WouldBlock` when none is queued.
    pub(super) fn recv(&self, socket: &impl AsRawSocket, buf: &mut [u8]) -> io::Result<Received> {
        let s = SOCKET(socket.as_raw_socket() as usize);
        // `u64`s, so the control buffer is aligned for `CMSGHDR`.
        let mut control = [0u64; 32];
        // SAFETY: `try_init` hands a zeroed address storage and its length; every buffer the call writes is live and
        // sized as passed, and the call is synchronous (no OVERLAPPED).
        let ((len, arrival), from) = unsafe {
            SockAddr::try_init(|storage, storage_len| {
                let mut data = WSABUF {
                    len: buf.len() as u32,
                    buf: PSTR(buf.as_mut_ptr()),
                };
                let mut msg = WSAMSG {
                    name: storage.cast(),
                    namelen: *storage_len,
                    lpBuffers: &mut data,
                    dwBufferCount: 1,
                    Control: WSABUF {
                        len: size_of_val(&control) as u32,
                        buf: PSTR(control.as_mut_ptr().cast()),
                    },
                    dwFlags: 0,
                };
                let mut received = 0u32;
                if (self.recv_msg)(s, &mut msg, &mut received, std::ptr::null_mut(), None) == SOCKET_ERROR {
                    return Err(wsa_error());
                }
                *storage_len = msg.namelen;
                let written = std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), msg.Control.len as usize);
                Ok((received as usize, arrival_in(written, self.v6)))
            })?
        };
        Ok(Received {
            len,
            from: from.as_socket().map(|from| from.ip()),
            arrival,
        })
    }
}

/// The socket option, and the control message, that carry the arrival interface.
fn pktinfo(v6: bool) -> (i32, i32) {
    if v6 {
        (IPPROTO_IPV6.0, IPV6_PKTINFO)
    } else {
        (IPPROTO_IP.0, IP_PKTINFO)
    }
}

/// The arrival interface in `control`, the control messages `WSARecvMsg` wrote; `None` if none carries it, or a length
/// in it runs past the buffer.
pub(super) fn arrival_in(control: &[u8], v6: bool) -> Option<u32> {
    // ws2def.h: headers align to `CMSGHDR`, data to the natural alignment, both the size of a pointer.
    let align = size_of::<usize>();
    let header = size_of::<CMSGHDR>();
    let data_at = header.next_multiple_of(align);
    let (level, kind) = pktinfo(v6);
    let mut at = 0;
    while let Some(bytes) = control.get(at..at + header) {
        // SAFETY: `bytes` holds `size_of::<CMSGHDR>()` bytes; the read is unaligned.
        let cmsg: CMSGHDR = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
        if cmsg.cmsg_len < header || cmsg.cmsg_len > control.len() - at {
            return None;
        }
        if cmsg.cmsg_level == level && cmsg.cmsg_type == kind {
            let data = control.get(at + data_at..at + cmsg.cmsg_len)?;
            // SAFETY: each read is guarded by the data's length and unaligned.
            return if v6 {
                (data.len() >= size_of::<IN6_PKTINFO>())
                    .then(|| unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<IN6_PKTINFO>()) }.ipi6_ifindex)
            } else {
                (data.len() >= size_of::<IN_PKTINFO>())
                    .then(|| unsafe { std::ptr::read_unaligned(data.as_ptr().cast::<IN_PKTINFO>()) }.ipi_ifindex)
            };
        }
        at = at.checked_add(cmsg.cmsg_len.checked_next_multiple_of(align)?)?;
    }
    None
}

fn wsa_error() -> io::Error {
    // SAFETY: reads the calling thread's last Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0)
}
