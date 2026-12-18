//! Files root runs or reads, in folders only root may write, read, written and removed through a handle on their folder
//! (`util::dir`): the helper, the helper an update stages and the launchd plist.

use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use util::dir::{Dir, ReadDir};

/// The mode of a folder [`write_owned_file`] makes.
const FOLDER_MODE: u32 = 0o755;

/// A folder a file was to be written in that users other than its owner may write: any of them could put their own
/// file at the name once it is written.
#[derive(Debug, thiserror::Error)]
#[error("{} may be written by users other than its owner (mode {mode:o})", .folder.display())]
pub(crate) struct OpenFolder {
    pub folder: PathBuf,
    pub mode: u32,
}

/// The bytes of the file at `path`, read through a handle on its folder, and only if that folder's owner vouches for
/// the file: a link at the name, or a second name of a file the owner did not make, is a [`util::dir::Refusal`].
pub(crate) fn read_vouched_file(path: &Path) -> io::Result<Vec<u8>> {
    let (dir, name) = split_file_path(path)?;
    ReadDir::open(dir)?.read_vouched(name)
}

/// Writes `bytes` to `path` as a new file given to `owner` with `mode` before it takes the name, and removes the temp
/// files an earlier write of the name left. The folder must be `owner`'s and writable by no one else ([`OpenFolder`]);
/// a missing one is made so, at mode 0755. Nothing of a file already at the name is kept.
pub(crate) fn write_owned_file(path: &Path, bytes: &[u8], mode: u32, owner: (u32, u32)) -> io::Result<()> {
    let (folder, name) = split_file_path(path)?;
    let dir = open_closed_folder(folder, owner)?;
    dir.remove_temps_of(name)?;
    dir.write_atomic(name, bytes, Some(owner), |temp| {
        temp.set_permissions(std::fs::Permissions::from_mode(mode))
    })
}

/// The folder at `path`, `owner`'s and writable by no one else; made with [`FOLDER_MODE`] if missing.
fn open_closed_folder(path: &Path, owner: (u32, u32)) -> io::Result<Dir> {
    let dir = match Dir::open(path, false, Some(owner)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let made = Dir::open(path, true, Some(owner))?;
            made.secure(Some(owner), Some(FOLDER_MODE))?;
            made
        }
        opened => opened?,
    };
    // The owner is `Dir::open`'s to check.
    let mode = dir.file().metadata()?.mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(io::Error::other(OpenFolder {
            folder: path.to_path_buf(),
            mode,
        }));
    }
    Ok(dir)
}

/// Removes the file or link at `path` (never a link's target) and the temp files a write of it left, through a handle
/// on its folder, which must be `owner`'s. A missing folder or name is Ok.
pub(crate) fn remove_owned_file(path: &Path, owner: (u32, u32)) -> io::Result<()> {
    let (dir, name) = split_file_path(path)?;
    let dir = match Dir::open(dir, false, Some(owner)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        opened => opened?,
    };
    let removed = match dir.unlink(name) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    };
    let temps = dir.remove_temps_of(name);
    removed.and(temps)
}

/// Whether something [`remove_owned_file`] removes is at `path`: the file or link, or a temp file a write of it left.
/// What cannot be looked at counts: the removal is attempted and says why it cannot.
pub(crate) fn owned_file_present(path: &Path) -> bool {
    let Ok((folder, name)) = split_file_path(path) else {
        return true;
    };
    let dir = match ReadDir::open(folder) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(dir) => dir,
    };
    match dir.names() {
        Ok(names) => names
            .iter()
            .any(|found| found.as_os_str() == name || util::dir::is_temp_of(found, name)),
        Err(_) => true,
    }
}

fn split_file_path(path: &Path) -> io::Result<(&Path, &OsStr)> {
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) => Ok((dir, name)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path does not name a file in a folder",
        )),
    }
}

#[cfg(test)]
#[path = "dir_ops_tests.rs"]
mod dir_ops_tests;
