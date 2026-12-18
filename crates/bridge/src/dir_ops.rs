//! Files root runs or reads, in folders only root may write, read, written and removed through a handle on their folder
//! (`util::dir`): the helper, the helper an update stages and the launchd plist.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use util::dir::{Dir, ReadDir};

use crate::unsafe_folders::{FolderAccess, UnsafeFolder, UnsafeFolders};

mod access_list;

/// The mode of a folder [`OwnedFile::open`] makes.
const FOLDER_MODE: u32 = 0o755;

/// The bytes of the file at `path`, read through a handle on its folder, and only if that folder's owner vouches for
/// the file: a link at the name, or a second name of a file the owner did not make, is a [`util::dir::Refusal`].
pub(crate) fn read_vouched_file(path: &Path) -> io::Result<Vec<u8>> {
    let (dir, name) = split_file_path(path)?;
    ReadDir::open(dir)?.read_vouched(name)
}

/// A name in a folder only root and one owner can change, held open since that was checked: a write goes to the folder
/// the check saw, whatever has happened to its path.
pub(crate) struct OwnedFile {
    folder: Dir,
    name: OsString,
    owner: (u32, u32),
}

impl OwnedFile {
    /// The names at `paths`, each in a folder only root and `owner` can change. A missing folder is made so, at mode
    /// 0755; nothing about one that exists is changed. The error for folders someone else can change is an
    /// [`UnsafeFolders`] naming every one, with every cause.
    pub fn open<const N: usize>(paths: [&Path; N], owner: (u32, u32)) -> io::Result<[OwnedFile; N]> {
        let mut files = Vec::with_capacity(N);
        let mut refused = Vec::new();
        for path in paths {
            let (path, name) = split_file_path(path)?;
            let folder = open_or_make_folder(path, owner)?;
            let causes = access_to(&folder, owner.0)?.causes(owner.0);
            if !causes.is_empty() {
                refused.push(UnsafeFolder {
                    path: path.to_path_buf(),
                    causes,
                });
            }
            files.push(OwnedFile {
                folder,
                name: name.to_os_string(),
                owner,
            });
        }
        if !refused.is_empty() {
            return Err(io::Error::other(UnsafeFolders(refused)));
        }
        Ok(files.try_into().unwrap_or_else(|_| unreachable!("one file per path")))
    }

    /// Writes `bytes` as a new file given to the owner with `mode` before it takes the name, and removes the temp files
    /// an earlier write of the name left. Nothing of a file already at the name is kept.
    pub fn write(&self, bytes: &[u8], mode: u32) -> io::Result<()> {
        self.folder.remove_temps_of(&self.name)?;
        self.folder.write_atomic(&self.name, bytes, Some(self.owner), |temp| {
            temp.set_permissions(std::fs::Permissions::from_mode(mode))
        })
    }
}

fn open_or_make_folder(path: &Path, owner: (u32, u32)) -> io::Result<Dir> {
    match Dir::open(path, false, None) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let made = Dir::open(path, true, None)?;
            made.secure(Some(owner), Some(FOLDER_MODE))?;
            Ok(made)
        }
        opened => opened,
    }
}

/// Makes the folder at `path`, one of Hole's own, `owner`'s at `mode` with no access list, whoever's it was; a missing
/// one is made. Not for a system folder, which Hole never changes ([`OwnedFile::open`] refuses one instead).
///
/// The owner goes first and the mode last: until the list is gone, whom it names could change either back.
pub(crate) fn take_over_folder(path: &Path, mode: u32, owner: (u32, u32)) -> io::Result<()> {
    let folder = Dir::open(path, true, None)?;
    folder.secure(Some(owner), None)?;
    access_list::clear(folder.file())?;
    folder.secure(Some(owner), Some(mode))?;
    // Someone the old list allowed to take the folder back may have raced the steps above. The list before the owner:
    // once it lets no one else change the folder, only an owner can, and the owner read after it is still the owner.
    if access_list::lets_others_change(folder.file(), &[0, owner.0])? {
        return Err(io::Error::other(format!(
            "the access list of {} still lets others change it",
            path.display()
        )));
    }
    // `secure` logs a failed change of owner and goes on.
    let meta = folder.file().metadata()?;
    if (meta.uid(), meta.gid()) != owner {
        return Err(io::Error::other(format!(
            "could not change the owner of {}: it is still {}:{}",
            path.display(),
            meta.uid(),
            meta.gid()
        )));
    }
    Ok(())
}

/// Who may change `folder`; root and `owner` (a uid) are not "others".
fn access_to(folder: &Dir, owner: u32) -> io::Result<FolderAccess> {
    let meta = folder.file().metadata()?;
    Ok(FolderAccess {
        uid: meta.uid(),
        mode: meta.mode() & 0o7777,
        list_lets_others_change: access_list::lets_others_change(folder.file(), &[0, owner])?,
    })
}

/// Removes the file or link at `path` (never a link's target) and the temp files a write of it left, through a handle
/// on its folder, whoever owns that folder or can change it. A missing folder or name is Ok.
pub(crate) fn remove_owned_file(path: &Path) -> io::Result<()> {
    let (dir, name) = split_file_path(path)?;
    let dir = match Dir::open(dir, false, None) {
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
