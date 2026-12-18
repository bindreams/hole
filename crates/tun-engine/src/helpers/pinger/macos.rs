//! macOS: a raw socket receives without a local address, and reports a datagram's arrival interface through
//! `recvmsg`'s control messages (`IP_RECVIF`, `IPV6_RECVPKTINFO`).

use std::io;
use std::mem::offset_of;
use std::os::fd::AsRawFd;

use socket2::{SockAddr, Socket};

use super::Received;

/// Nothing to do: XNU delivers to an unbound raw socket, and the kernel picks each query's source.
pub(super) fn bind_local(socket: &Socket, v6: bool) -> io::Result<()> {
    let _ = (socket, v6);
    Ok(())
}

/// The error a send refused as larger than the interface's MTU fails with.
pub(super) const EMSGSIZE: i32 = libc::EMSGSIZE;

/// The MTU the kernel enforces for the family on the interface at `iface_index`: its MTU, or for IPv6 its ND link MTU
/// (`SIOCGIFINFO_IN6`), which a router advertisement may have lowered; the interface's MTU when that reads 0.
pub(super) fn interface_mtu(iface_index: u32, v6: bool) -> io::Result<u32> {
    let link = link_entry(iface_index)?;
    if !v6 {
        return Ok(link.mtu);
    }
    let nd_mtu = nd_link_mtu(&link.name)?;
    Ok(if nd_mtu == 0 { link.mtu } else { nd_mtu })
}

/// An interface's name, as `ioctl` requests take it, and its MTU.
struct LinkEntry {
    name: [libc::c_char; libc::IFNAMSIZ],
    mtu: u32,
}

/// The link-layer entry `getifaddrs` lists for the interface at `iface_index`.
fn link_entry(iface_index: u32) -> io::Result<LinkEntry> {
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `addrs` is a live out-parameter; a successful call hands over a list freed below.
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = None;
    let mut at = addrs;
    // SAFETY: walks the list `getifaddrs` returned, before freeing it. An `AF_LINK` entry's address is a `sockaddr_dl`
    // and its data an `if_data`; each field is read unaligned, and the name is a NUL-terminated string.
    unsafe {
        while let Some(entry) = at.as_ref() {
            at = entry.ifa_next;
            let (addr, data) = (entry.ifa_addr.cast::<u8>(), entry.ifa_data.cast::<u8>());
            if addr.is_null() || data.is_null() || i32::from((*entry.ifa_addr).sa_family) != libc::AF_LINK {
                continue;
            }
            let index = std::ptr::read_unaligned(addr.add(offset_of!(libc::sockaddr_dl, sdl_index)).cast::<u16>());
            if u32::from(index) != iface_index {
                continue;
            }
            let mut name = [0; libc::IFNAMSIZ];
            let bytes = std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes();
            for (to, from) in name.iter_mut().zip(bytes.iter().take(libc::IFNAMSIZ - 1)) {
                *to = *from as libc::c_char;
            }
            let mtu = std::ptr::read_unaligned(data.add(offset_of!(libc::if_data, ifi_mtu)).cast::<u32>());
            found = Some(LinkEntry { name, mtu });
            break;
        }
        libc::freeifaddrs(addrs);
    }
    found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no link-layer entry names the interface"))
}

/// XNU's `struct in6_ondireq` (`bsd/netinet6/nd6.h`), the argument `SIOCGIFINFO_IN6` is encoded with.
#[repr(C)]
struct In6Ondireq {
    ifname: [libc::c_char; libc::IFNAMSIZ],
    linkmtu: u32,
    maxmtu: u32,
    basereachable: u32,
    reachable: u32,
    retrans: u32,
    flags: u32,
    recalctm: libc::c_int,
    chlim: u8,
    receivedra: u8,
    collision_count: u8,
}

const _: () = assert!(size_of::<In6Ondireq>() == 48);

/// `_IOWR('i', 76, struct in6_ondireq)` (`bsd/netinet6/in6_var.h`): XNU encodes it with `in6_ondireq`, not the
/// `in6_ndireq` its name suggests (xnu-12377), and fills `linkmtu` with `IN6_LINKMTU`.
const SIOCGIFINFO_IN6: libc::c_ulong =
    0xc000_0000 | ((size_of::<In6Ondireq>() as libc::c_ulong & 0x1fff) << 16) | ((b'i' as libc::c_ulong) << 8) | 76;

/// The IPv6 link MTU XNU sends by on the interface `name`.
fn nd_link_mtu(name: &[libc::c_char; libc::IFNAMSIZ]) -> io::Result<u32> {
    let socket = Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?;
    // SAFETY: an all-zero `In6Ondireq` is a valid value of plain integers.
    let mut request: In6Ondireq = unsafe { std::mem::zeroed() };
    request.ifname = *name;
    // SAFETY: `request` is a live `in6_ondireq`, the size the request number encodes.
    if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGIFINFO_IN6, &mut request) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(request.linkmtu)
}

/// XNU's `IPV6_DONTFRAG` (`netinet6/in6.h`), which `libc` does not define for Apple targets.
pub(super) const IPV6_DONTFRAG: libc::c_int = 62;

/// Sets `IP_DONTFRAG` or `IPV6_DONTFRAG` on `socket`: whether the kernel refuses to fragment what it sends.
pub(super) fn set_dont_fragment(socket: &impl AsRawFd, v6: bool, on: bool) -> io::Result<()> {
    let (level, name) = if v6 {
        (libc::IPPROTO_IPV6, IPV6_DONTFRAG)
    } else {
        (libc::IPPROTO_IP, libc::IP_DONTFRAG)
    };
    let value = libc::c_int::from(on);
    // SAFETY: `value` is a live `c_int` for the duration of the call.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receives a socket's datagrams with the interface each arrived on.
pub(super) struct ArrivalReader {
    v6: bool,
}

impl ArrivalReader {
    /// Asks the kernel to report the arrival interface with each datagram `socket` receives.
    pub(super) fn enable(socket: &Socket, v6: bool) -> io::Result<Self> {
        let (level, name) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, libc::IP_RECVIF)
        };
        let on: libc::c_int = 1;
        // SAFETY: `on` is a live `c_int` for the duration of the call.
        let status = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { v6 })
    }

    /// Receives one datagram into `buf` without waiting: `WouldBlock` when none is queued.
    pub(super) fn recv(&self, socket: &impl AsRawFd, buf: &mut [u8]) -> io::Result<Received> {
        // `u64`s, so the control buffer is aligned for `cmsghdr`.
        let mut control = [0u64; 32];
        // SAFETY: `try_init` hands a zeroed address storage and its length; every buffer `recvmsg` writes is live and
        // sized as passed, and the control messages are walked with the libc macros over the `msghdr` it filled.
        let ((len, arrival), from) = unsafe {
            SockAddr::try_init(|storage, storage_len| {
                let mut data = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                };
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_name = storage.cast();
                msg.msg_namelen = *storage_len;
                msg.msg_iov = &mut data;
                msg.msg_iovlen = 1;
                msg.msg_control = control.as_mut_ptr().cast();
                msg.msg_controllen = size_of_val(&control) as libc::socklen_t;
                let received = libc::recvmsg(socket.as_raw_fd(), &mut msg, 0);
                if received < 0 {
                    return Err(io::Error::last_os_error());
                }
                *storage_len = msg.msg_namelen;
                Ok((received as usize, self.arrival_in(&msg)))
            })?
        };
        Ok(Received {
            len,
            from: from.as_socket().map(|from| from.ip()),
            arrival,
        })
    }

    /// The arrival interface in the control messages `recvmsg` wrote into `msg`; `None` if none carries it.
    ///
    /// # Safety
    ///
    /// `msg` is the `msghdr` a successful `recvmsg` filled, its control buffer still live.
    unsafe fn arrival_in(&self, msg: &libc::msghdr) -> Option<u32> {
        // SAFETY: the caller's contract; each read is guarded by the message's length and unaligned.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(msg);
            while !cmsg.is_null() {
                let header = &*cmsg;
                let data = libc::CMSG_DATA(cmsg);
                // What the header claims, capped at what the kernel wrote.
                let written_end = msg.msg_control as usize + msg.msg_controllen as usize;
                let len = (header.cmsg_len as usize)
                    .saturating_sub(data as usize - cmsg as usize)
                    .min(written_end.saturating_sub(data as usize));
                let index_at = offset_of!(libc::sockaddr_dl, sdl_index);
                match (self.v6, header.cmsg_level, header.cmsg_type) {
                    (false, libc::IPPROTO_IP, libc::IP_RECVIF) if len >= index_at + size_of::<u16>() => {
                        return Some(u32::from(std::ptr::read_unaligned(data.add(index_at).cast::<u16>())));
                    }
                    (true, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) if len >= size_of::<libc::in6_pktinfo>() => {
                        return Some(std::ptr::read_unaligned(data.cast::<libc::in6_pktinfo>()).ipi6_ifindex);
                    }
                    _ => {}
                }
                cmsg = libc::CMSG_NXTHDR(msg, cmsg);
            }
            None
        }
    }
}
