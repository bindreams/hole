//! The flags that keep a file or folder from being changed, renamed or removed, by root too (`chflags(1)`: `uchg`,
//! `uappnd`, `schg`, `sappnd`).

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::macos::fs::MetadataExt as _;
use std::os::unix::fs::MetadataExt as _;

use super::{check, cstr, open_fd};

const KEEP_FROM_CHANGE: u32 = libc::UF_IMMUTABLE | libc::UF_APPEND | libc::SF_IMMUTABLE | libc::SF_APPEND;

/// [`crate::dir::Dir::clear_immutable`].
pub(in crate::dir) fn clear(file: &File) -> io::Result<()> {
    let found = file.metadata()?.st_flags();
    if found & KEEP_FROM_CHANGE == 0 {
        return Ok(());
    }
    // SAFETY: the descriptor is open for the call.
    check(unsafe { libc::fchflags(file.as_raw_fd(), found & !KEEP_FROM_CHANGE) }).map(drop)
}

/// [`crate::dir::Dir::clear_immutable_of`].
pub(in crate::dir) fn clear_of(dir: &File, name: &OsStr) -> io::Result<()> {
    let itself = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_SYMLINK;
    let file = match open_fd(dir.as_raw_fd(), &cstr(name)?, itself, 0) {
        Ok(fd) => File::from(fd),
        // Nothing there, or a socket, which cannot be opened: whoever changes the name next says what is wrong.
        Err(_) => return Ok(()),
    };
    let found = file.metadata()?;
    if found.is_file() && found.nlink() > 1 {
        return Ok(());
    }
    clear(&file)
}
