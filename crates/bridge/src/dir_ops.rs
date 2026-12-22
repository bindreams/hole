//! Files root runs or reads, in folders only root may write, read, written and removed through a handle on their folder
//! (`util::dir`): the helper, the helper an update stages and the launchd plist.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use util::dir::{Dir, ReadDir};

use crate::unsafe_folders::{Cause, FolderAccess, FolderKind, UnsafeFolder, UnsafeFolders};

mod access_list;

/// The mode of a system folder [`OwnedFile::open`] makes.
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
    /// The names at `paths`, each in a system folder only root and `owner` can change, once Hole's own folders `own`
    /// (parents before children) are so too. A missing folder is made so.
    ///
    /// The error for folders someone else can change is an [`UnsafeFolders`] naming every one, with every cause, and then
    /// nothing in them has changed. A folder in `own` gets its mode once none is refused. A link someone other than root
    /// and `owner` made at the name of one is refused too, wherever it leads.
    ///
    /// Whoever can change a folder decides what is in it, so below a refused folder nothing of `own` is looked at, opened
    /// or made, and while a system folder is refused nothing of `own` is at all. What else is wrong there is reported
    /// once the folders above are sound.
    pub fn open<const N: usize>(
        paths: [&Path; N],
        own: &[(PathBuf, u32)],
        owner: (u32, u32),
    ) -> io::Result<[OwnedFile; N]> {
        let mut files = Vec::with_capacity(N);
        let mut refused = Vec::new();
        for path in paths {
            let (path, name) = split_file_path(path)?;
            let folder = open_or_make_folder(path, FOLDER_MODE, owner)?;
            let causes = access_to(&folder, owner.0)?.causes(owner.0);
            refused.extend(refusal(path, FolderKind::System, causes));
            files.push(OwnedFile {
                folder,
                name: name.to_os_string(),
                owner,
            });
        }
        if !refused.is_empty() {
            return Err(io::Error::other(UnsafeFolders(refused)));
        }
        let mut own_folders = Vec::with_capacity(own.len());
        for (path, mode) in own {
            if refused.iter().any(|above| path.starts_with(&above.path)) {
                continue;
            }
            // Asked before the walk, which follows a person's link to that person's own folder.
            if let Some(uid) = link_made_by_another(path, owner.0)? {
                refused.extend(refusal(path, FolderKind::Own, vec![Cause::Link { uid }]));
                continue;
            }
            let folder = open_or_make_folder(path, *mode, owner)?;
            let causes = access_to(&folder, owner.0)?.causes(owner.0);
            refused.extend(refusal(path, FolderKind::Own, causes));
            own_folders.push((folder, *mode));
        }
        if !refused.is_empty() {
            return Err(io::Error::other(UnsafeFolders(refused)));
        }
        for (folder, mode) in own_folders {
            folder.secure(Some(owner), Some(mode))?;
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

fn refusal(path: &Path, kind: FolderKind, causes: Vec<Cause>) -> Option<UnsafeFolder> {
    (!causes.is_empty()).then(|| UnsafeFolder {
        path: path.to_path_buf(),
        kind,
        causes,
    })
}

/// The uid that made the link at `path`, if `path` is a link and neither root nor `owner` made it.
fn link_made_by_another(path: &Path, owner: u32) -> io::Result<Option<u32>> {
    let (above, name) = split_file_path(path)?;
    let above = match Dir::open(above, false, None) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        opened => opened?,
    };
    Ok(above.link_owner(name)?.filter(|uid| *uid != 0 && *uid != owner))
}

fn open_or_make_folder(path: &Path, mode: u32, owner: (u32, u32)) -> io::Result<Dir> {
    match Dir::open(path, false, None) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let made = Dir::open(path, true, None)?;
            made.secure(Some(owner), Some(mode))?;
            Ok(made)
        }
        opened => opened,
    }
}

/// Who may change `folder`; root and `owner` (a uid) are not "others".
///
/// The list is read before the owner and the mode. Once it lets no one else change the folder, only its owner can, and
/// an owner who is not root cannot make root the owner: what is read next cannot have been put there to pass.
fn access_to(folder: &Dir, owner: u32) -> io::Result<FolderAccess> {
    let list_lets_others_change = access_list::lets_others_change(folder.file(), &[0, owner])?;
    let meta = folder.file().metadata()?;
    Ok(FolderAccess {
        uid: meta.uid(),
        mode: meta.mode() & 0o7777,
        list_lets_others_change,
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
