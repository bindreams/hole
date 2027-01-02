//! The socket launchd holds for the service's job. A connection to it starts the job, and waits in it while no bridge
//! runs.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::io;
use std::os::fd::{FromRawFd as _, OwnedFd};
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
/// start this process. launchd gives it out once in the life of a process.
///
/// Called before this process starts a child, which would inherit the socket, and in a runtime.
pub(super) fn activated_listener() -> io::Result<Option<LocalListener>> {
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
    LocalListener::from_listening(socket).map(Some)
}

/// What the service listens on at `path`, and what that says of its job: the socket launchd holds there, or one of its
/// own if launchd holds none.
pub(super) fn listener_at(activated: Option<LocalListener>, path: &Path) -> io::Result<(LocalListener, Supervision)> {
    match activated {
        Some(listener) => Ok((listener, Supervision::OnDemand)),
        None => {
            let listener = LocalListener::bind_restricted(path).map_err(NotBound::wrap)?;
            Ok((listener, Supervision::OldJob))
        }
    }
}

#[cfg(test)]
#[path = "launchd_socket_tests.rs"]
mod launchd_socket_tests;
