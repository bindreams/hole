//! The socket launchd holds for the service's job. A connection to it starts the job, and waits in it while no bridge
//! runs.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::Path;

use crate::socket::{LocalListener, NotBound};
use crate::supervision::Supervision;

/// The key of the socket in the plist's `Sockets`.
pub(super) const SOCKET_KEY: &CStr = c"Listeners";

// `libc` does not have it. From `launch.h`.
unsafe extern "C" {
    fn launch_activate_socket(name: *const c_char, fds: *mut *mut c_int, count: *mut usize) -> c_int;
}

/// The socket launchd holds for this job. `None`: the job was loaded from a plist that names none, or launchd did not
/// start this process. launchd gives it out once in the life of a process. It does not block.
///
/// Called before this process starts a child, which would inherit the socket.
pub(super) fn activated_socket() -> io::Result<Option<UnixListener>> {
    let mut fds: *mut c_int = std::ptr::null_mut();
    let mut count = 0usize;
    // SAFETY: the name is NUL-terminated, and both others are writable.
    let code = unsafe { launch_activate_socket(SOCKET_KEY.as_ptr(), &mut fds, &mut count) };
    match code {
        0 => {}
        // For a job with no `Sockets`, macOS answers ESRCH, which `launch.h` gives for a process launchd does not manage.
        // ENOENT is for a job with sockets of other names only.
        libc::ENOENT | libc::ESRCH => return Ok(None),
        code => return Err(io::Error::from_raw_os_error(code)),
    }
    // SAFETY: on success `fds` has `count` descriptors, which are this process's to close.
    let sockets: Vec<OwnedFd> = (0..count)
        .map(|n| unsafe { OwnedFd::from_raw_fd(*fds.add(n)) })
        .collect();
    // SAFETY: the array is the caller's to free, and is not used any more.
    unsafe { libc::free(fds.cast::<c_void>()) };
    let [socket] = <[OwnedFd; 1]>::try_from(sockets)
        .map_err(|sockets| io::Error::other(format!("launchd holds {} sockets and not one", sockets.len())))?;
    // SAFETY: `socket` is open for the whole call.
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let socket = UnixListener::from(socket);
    socket.set_nonblocking(true)?;
    Ok(Some(socket))
}

/// The clients that wait in the socket launchd holds, while the bridge starts. launchd keeps the socket when the bridge
/// ends, so nothing else would end their wait if the start fails.
///
/// Dropped before the bridge [serves](Self::served) them, by an error or a panic, it closes each of their connections.
/// A client that comes after that is for the next start.
pub(super) struct WaitingClients {
    /// `None`: the bridge binds a socket of its own, which ends with it, or it serves.
    socket: Option<UnixListener>,
}

impl WaitingClients {
    /// Those in `activated`, which is what [`activated_socket`] gave.
    pub(super) fn of(activated: Option<UnixListener>) -> Self {
        Self { socket: activated }
    }

    /// What the service listens on at `path`, and what that says of its job: the socket launchd holds there, or one of its
    /// own if launchd holds none. Called in a runtime.
    pub(super) fn listener_at(&self, path: &Path) -> io::Result<(LocalListener, Supervision)> {
        match &self.socket {
            Some(socket) => {
                let listener = LocalListener::from_listening(socket.try_clone()?)?;
                Ok((listener, Supervision::OnDemand))
            }
            None => {
                let listener = LocalListener::bind_restricted(path).map_err(NotBound::wrap)?;
                Ok((listener, Supervision::OldJob))
            }
        }
    }

    /// The bridge serves from now on. Who still waits when it ends is for the next one.
    pub(super) fn served(mut self) {
        self.socket = None;
    }
}

impl Drop for WaitingClients {
    fn drop(&mut self) {
        let Some(socket) = &self.socket else { return };
        match close_waiting(socket) {
            Ok(closed) => tracing::info!(
                closed,
                "the bridge did not start, and closed the connections that waited"
            ),
            Err(e) => tracing::error!(
                error = &e as &dyn std::error::Error,
                "the bridge did not start, and a connection that waits for it stays open"
            ),
        }
    }
}

/// Closes every connection that waits in `socket`, which does not block, and returns how many there were.
fn close_waiting(socket: &UnixListener) -> io::Result<usize> {
    let mut closed = 0;
    loop {
        match socket.accept() {
            Ok(client) => {
                drop(client);
                closed += 1;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(closed),
            // This one has left. Another may wait behind it.
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
#[path = "launchd_socket_tests.rs"]
pub(super) mod launchd_socket_tests;
