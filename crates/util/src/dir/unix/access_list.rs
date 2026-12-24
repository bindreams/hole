//! Taking the access list, the extended one `chmod +a` writes, off an open file or folder: `chmod -N` by handle.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use libc::{c_int, c_void};

/// `FILESEC_ACL` and `_FILESEC_REMOVE_ACL` of `<sys/fcntl.h>`.
const FILESEC_ACL: c_int = 5;
const FILESEC_REMOVE_ACL: *const c_void = std::ptr::without_provenance(1);

unsafe extern "C" {
    /// A `filesec_t` to free with `filesec_free`, or null.
    fn filesec_init() -> *mut c_void;
    fn filesec_free(filesec: *mut c_void);
    fn filesec_set_property(filesec: *mut c_void, property: c_int, value: *const c_void) -> c_int;
    fn fchmodx_np(fd: c_int, filesec: *mut c_void) -> c_int;
}

/// Takes the access list off `file`. A file that has none, or is on a volume that keeps none, is left as it is.
pub(super) fn clear(file: &File) -> io::Result<()> {
    // SAFETY: takes no arguments.
    let filesec = unsafe { filesec_init() };
    if filesec.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `filesec` is live, the value is the marker the property takes in place of a list, and the descriptor is
    // open for the call.
    let rc = unsafe {
        match filesec_set_property(filesec, FILESEC_ACL, FILESEC_REMOVE_ACL) {
            0 => fchmodx_np(file.as_raw_fd(), filesec),
            failed => failed,
        }
    };
    let failure = (rc != 0).then(io::Error::last_os_error);
    // SAFETY: `filesec` came from `filesec_init` and is freed once.
    unsafe { filesec_free(filesec) };
    match failure {
        None => Ok(()),
        Some(e) if matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EOPNOTSUPP)) => Ok(()),
        Some(e) => Err(e),
    }
}
