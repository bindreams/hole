//! Files root runs or reads, in folders only root may write, read, written and removed through a handle on their folder
//! (`util::dir`): the helper, the helper an update stages and the launchd plist.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use util::dir::{Dir, EntryKind, ReadDir, Refusal};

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
    /// The names at `paths`, each in a folder only root and `owner` can change, directly below a folder that is so
    /// too; nothing higher is checked. A link at the name of the folder a file goes in is [`Refusal::Symlink`]: the
    /// folder it leads to is not below the one checked. A missing folder is made so, at mode 0755, but none below a
    /// refused one. Nothing about one that exists is changed. The error for folders someone else can change is an
    /// [`UnsafeFolders`] naming each with every cause, and once one is found no later error takes its place.
    pub fn open<const N: usize>(paths: [&Path; N], owner: (u32, u32)) -> io::Result<[OwnedFile; N]> {
        let mut split = Vec::with_capacity(N);
        for path in paths {
            split.push(split_file_path(path)?);
        }
        let mut refused = Vec::new();
        // The folders above first: nothing is made before they have passed.
        let mut above = BTreeMap::new();
        for path in split
            .iter()
            .filter_map(|(folder, _)| folder.parent())
            .collect::<BTreeSet<_>>()
        {
            if let Some(folder) = judged(folder_if_there(path), path, owner.0, &mut refused)? {
                above.insert(path, folder);
            }
        }
        let mut files = Vec::with_capacity(N);
        for (path, name) in split {
            // Below a refused folder, looked at only to be named in the same refusal.
            let make = !refused.iter().any(|found| path.parent() == Some(found.path.as_path()));
            let parent = path.parent().and_then(|parent| above.get(parent));
            let folder = folder_of_a_file(path, parent, make, owner);
            let Some(folder) = judged(folder, path, owner.0, &mut refused)? else {
                continue;
            };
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

/// The folder at `path`, or `None` if there is none.
fn folder_if_there(path: &Path) -> io::Result<Option<Dir>> {
    match Dir::open(path, false, None) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        opened => opened.map(Some),
    }
}

fn open_or_make_folder(path: &Path, owner: (u32, u32)) -> io::Result<Dir> {
    if let Some(folder) = folder_if_there(path)? {
        return Ok(folder);
    }
    let made = Dir::open(path, true, None)?;
    made.secure(Some(owner), Some(FOLDER_MODE))?;
    Ok(made)
}

/// The folder a file goes in, at `path`: `None` if it is missing and `make` is false, and made if it is missing and
/// `make` is true. A link at its name in `above` is [`Refusal::Symlink`], whoever made it: the walk would follow one
/// that root or the folder's owner made. Once `above` has passed, only they can swap the name between look and open.
fn folder_of_a_file(path: &Path, above: Option<&Dir>, make: bool, owner: (u32, u32)) -> io::Result<Option<Dir>> {
    if let (Some(above), Some(name)) = (above, path.file_name()) {
        match above.kind_of(name)? {
            Some(EntryKind::Symlink) => return Err(Refusal::Symlink.into_io_error()),
            None | Some(EntryKind::Directory | EntryKind::File | EntryKind::Other) => {}
        }
    }
    if make {
        open_or_make_folder(path, owner).map(Some)
    } else {
        folder_if_there(path)
    }
}

/// The folder `found` at `path`, with what a refusal says of it added to `refused`. Once `refused` holds one, an error
/// is only logged and the folder is `None`: the refusal is what the person acts on.
fn judged(
    found: io::Result<Option<Dir>>,
    path: &Path,
    owner: u32,
    refused: &mut Vec<UnsafeFolder>,
) -> io::Result<Option<Dir>> {
    let looked = found.and_then(|folder| {
        if let Some(folder) = &folder {
            refused.extend(refusal_of(folder, path, owner)?);
        }
        Ok(folder)
    });
    match looked {
        Err(e) if !refused.is_empty() => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not look at a folder after refusing one"
            );
            Ok(None)
        }
        looked => looked,
    }
}

/// What a refusal says of `folder`, at `path`: `None` if only root and `owner` can change it.
fn refusal_of(folder: &Dir, path: &Path, owner: u32) -> io::Result<Option<UnsafeFolder>> {
    let causes = access_to(folder, owner)?.causes(owner);
    Ok((!causes.is_empty()).then(|| UnsafeFolder {
        path: path.to_path_buf(),
        causes,
    }))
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
