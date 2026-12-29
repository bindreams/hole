//! macOS: the routing socket, over which the kernel tells of the route table and answers questions about it.

use std::io::{self, ErrorKind};
use std::mem::{size_of, MaybeUninit};

use socket2::{Domain, Socket, Type};

/// A routing socket. From here on it gets every routing message on the machine that it has room for.
pub(crate) fn open() -> io::Result<Socket> {
    Socket::new(Domain::from(libc::PF_ROUTE), Type::RAW, None)
}

/// The next message waiting in `socket`. It never waits for one: an empty socket is [`ErrorKind::WouldBlock`].
pub(crate) fn receive(socket: &Socket) -> io::Result<Vec<u8>> {
    let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
    let read = loop {
        match socket.recv_with_flags(&mut buffer, libc::MSG_DONTWAIT) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            read => break read?,
        }
    };
    // SAFETY: `recv` initialized the first `read` bytes.
    Ok(buffer[..read]
        .iter()
        .map(|byte| unsafe { byte.assume_init() })
        .collect())
}

/// The message's header; `None` for a message too short for one, as an address event may be. A link event is longer,
/// and its type is where a route's is.
pub(crate) fn header(message: &[u8]) -> Option<libc::rt_msghdr> {
    const { assert!(size_of::<libc::if_msghdr>() >= size_of::<libc::rt_msghdr>()) };
    (message.len() >= size_of::<libc::rt_msghdr>())
        // SAFETY: the bytes are there, and every bit pattern is a valid `rt_msghdr`.
        .then(|| unsafe { message.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() })
}
