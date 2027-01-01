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
    match kept(file)? {
        0 => Ok(()),
        found => set(file, found & !KEEP_FROM_CHANGE),
    }
}

/// [`crate::dir::Dir::clear_immutable_of`].
pub(in crate::dir) fn clear_of(dir: &File, name: &OsStr) -> io::Result<bool> {
    let Some(file) = open_itself(dir, name)? else {
        return Ok(true);
    };
    let found = file.metadata()?;
    if found.is_file() && found.nlink() > 1 {
        return Ok(kept(&file)? == 0);
    }
    clear(&file).map(|()| true)
}

/// Runs `f` while what is at `name` in `dir` has none of the flags, and puts them back.
pub(in crate::dir) fn while_clear<R>(dir: &File, name: &OsStr, f: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
    let Some(file) = open_itself(dir, name)? else {
        return f();
    };
    let found = kept(&file)?;
    if found == 0 {
        return f();
    }
    set(&file, found & !KEEP_FROM_CHANGE)?;
    let done = f();
    if let Err(e) = set(&file, found) {
        // What `f` did is done all the same.
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "could not put back the flags that keep a file from being changed"
        );
    }
    done
}

/// All flags of `file` if one of [`KEEP_FROM_CHANGE`] is among them, else 0.
fn kept(file: &File) -> io::Result<u32> {
    let found = file.metadata()?.st_flags();
    Ok(match found & KEEP_FROM_CHANGE {
        0 => 0,
        _ => found,
    })
}

fn set(file: &File, flags: u32) -> io::Result<()> {
    // SAFETY: the descriptor is open for the call.
    check(unsafe { libc::fchflags(file.as_raw_fd(), flags) }).map(drop)
}

/// What is at `name`, itself and not what it points at. `None` if there is nothing, or a socket, which cannot be opened.
fn open_itself(dir: &File, name: &OsStr) -> io::Result<Option<File>> {
    let itself = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_SYMLINK;
    match open_fd(dir.as_raw_fd(), &cstr(name)?, itself, 0) {
        Ok(file) => Ok(Some(File::from(file))),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EOPNOTSUPP)) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[path = "flags_tests.rs"]
mod flags_tests;
