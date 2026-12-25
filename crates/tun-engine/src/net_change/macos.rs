//! macOS: the messages of a routing socket.

use std::ffi::c_int;
use std::io;

use socket2::Socket;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

use crate::routing_socket::{self, header, receive};

// `<net/route.h>`; `libc` does not declare it for macOS.
const RTM_REDIRECT: c_int = 0x6;

/// The kernel queues the messages in the socket, so those that come while nobody waits are kept.
pub(super) struct Source(AsyncFd<Socket>);

impl Source {
    pub(super) fn open() -> io::Result<Self> {
        Self::over(routing_socket::open()?)
    }

    fn over(socket: Socket) -> io::Result<Self> {
        AsyncFd::with_interest(socket, Interest::READABLE).map(Self)
    }

    /// Empties the socket before it returns: what the caller reads next is newer than every message taken here.
    pub(super) async fn changed(&mut self) -> io::Result<()> {
        loop {
            let mut ready = self.0.readable().await?;
            let mut changed = false;
            while let Ok(message) = ready.try_io(|socket| receive(socket.get_ref())) {
                changed |= header(&message?).is_some_and(|header| is_change(header.rtm_type.into()));
            }
            if changed {
                return Ok(());
            }
        }
    }
}

/// Whether a message of this type tells of a changed route or interface. `RTM_GET` answers a read, which may be the
/// one that a wake led to. An address alone moves no route. A redirect sets the route to one host; only kernels from
/// xnu 12377.101 on deliver its message to a routing socket.
fn is_change(kind: c_int) -> bool {
    [
        libc::RTM_IFINFO,
        libc::RTM_ADD,
        libc::RTM_DELETE,
        libc::RTM_CHANGE,
        RTM_REDIRECT,
    ]
    .contains(&kind)
}

#[cfg(test)]
#[path = "macos_tests.rs"]
pub(super) mod platform_tests;
