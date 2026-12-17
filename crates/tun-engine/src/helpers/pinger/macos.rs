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
