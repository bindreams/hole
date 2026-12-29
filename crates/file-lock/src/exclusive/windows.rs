//! Windows half of [`super::Exclusive`]: `LockFileEx` and handle-based vetting.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
use windows::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, GetFileType, LockFileEx, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_TYPE_DISK, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
};
use windows::Win32::System::IO::OVERLAPPED;

use super::{split, Exclusive, Refusal, Refused};
use util::dir::{Dir, OpenFile};

/// What the open handle says about the lock file; the only input to [`vet`].
#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub disk_file: bool,
    pub attributes: u32,
}

/// Decides whether an opened file may be used as the lock file.
pub(super) fn vet(facts: Facts) -> Result<(), Refusal> {
    if facts.attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(Refusal::Symlink);
    }
    if !facts.disk_file || facts.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return Err(Refusal::NotRegular);
    }
    Ok(())
}

fn facts_of(file: &File) -> io::Result<Facts> {
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is a valid, open file handle for the duration of the call.
    let kind = unsafe { GetFileType(handle) };
    if kind != FILE_TYPE_DISK {
        // A device or pipe has no file information to read; `vet` refuses on `disk_file` alone.
        return Ok(Facts {
            disk_file: false,
            attributes: 0,
        });
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is a valid, open file handle and `info` a live local, both for the duration of the call.
    unsafe { GetFileInformationByHandle(handle, &mut info) }?;
    Ok(Facts {
        disk_file: true,
        attributes: info.dwFileAttributes,
    })
}

/// Who is acquiring. Nothing on Windows depends on it.
pub(super) struct Caller;

/// The running process as a [`Caller`].
pub(super) fn caller() -> Caller {
    Caller
}

/// Opens the lock name without following a reparse point and shares everything but
/// `DELETE`, so nobody can remove or rename the name while the handle is open. Returns whether it made the file too.
/// `Ok(None)` when the name vanished between the two opens.
fn open_name(dir: &Dir, name: &OsStr, path: &Path) -> io::Result<Option<(File, bool)>> {
    match dir.open_file(name, OpenFile::CreateNew { mode: 0o600 }) {
        Ok(file) => return Ok(Some((file, true))),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(Refused::from_failed_open(dir, name, path, err)),
    }
    match dir.open_file(name, OpenFile::Existing) {
        Ok(file) => Ok(Some((file, false))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Refused::from_failed_open(dir, name, path, err)),
    }
}

/// Opens the lock file, vets the handle and locks it; see the module doc for the
/// protocol. `owner` is ignored.
pub(super) fn open_locked(
    path: &Path,
    block: bool,
    owner: Option<(u32, u32)>,
    caller: Caller,
) -> io::Result<Option<Exclusive>> {
    let (parent, name) = split(path)?;
    let dir = Dir::open(parent, true, None).map_err(|err| Refused::from_dir_error(path, err))?;
    lock_in(dir, name, path, block, owner, caller)
}

/// [`open_locked`] for the file `name` in `dir`. `path` is what a refusal calls it.
pub(super) fn lock_in(
    dir: Dir,
    name: &OsStr,
    path: &Path,
    block: bool,
    _owner: Option<(u32, u32)>,
    _caller: Caller,
) -> io::Result<Option<Exclusive>> {
    let (file, made_its_file) = loop {
        if let Some(opened) = open_name(&dir, name, path)? {
            break opened;
        }
    };

    vet(facts_of(&file)?).map_err(|why| {
        Refused {
            path: path.to_path_buf(),
            why,
        }
        .into_io_error()
    })?;

    let handle = HANDLE(file.as_raw_handle());
    let flags = if block {
        LOCKFILE_EXCLUSIVE_LOCK
    } else {
        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY
    };
    let mut overlapped = OVERLAPPED::default();
    // SAFETY: `handle` and `overlapped` are valid for the call; the lock region (0..=u64::MAX)
    // covers the whole file.
    let result = unsafe { LockFileEx(handle, flags, None, u32::MAX, u32::MAX, &mut overlapped) };
    match result {
        Ok(()) => Ok(Some(Exclusive {
            file,
            dir,
            made_its_file,
        })),
        Err(e) => {
            if !block && e.code() == ERROR_LOCK_VIOLATION.to_hresult() {
                return Ok(None);
            }
            Err(io::Error::from(e))
        }
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
