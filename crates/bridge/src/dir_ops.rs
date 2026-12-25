//! Files root runs or reads, in folders only root may write, read, written and removed through a handle on their folder
//! (`util::dir`): the helper, the helper an update stages and the launchd plist.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use util::dir::{Dir, EntryKind, ReadDir};

use crate::access::access_to;
use crate::unsafe_folders::{Cause, Purpose, UnsafeFolder, UnsafeFolders};

/// The mode of a folder [`open_folders`] makes. It is made with it too, so no umask lets others change the folder
/// before it is its owner's.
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
    folder: Arc<Dir>,
    name: OsString,
    owner: (u32, u32),
}

impl OwnedFile {
    /// The names at `paths`, each in a folder only root and `owner` can change, directly below a folder that is so
    /// too; nothing higher is checked, and anything higher is expected to exist. [`open_folders`] opens the folders, and
    /// its refusal is the error.
    pub fn open<const N: usize>(paths: [&Path; N], owner: (u32, u32)) -> io::Result<[OwnedFile; N]> {
        let mut split = Vec::with_capacity(N);
        for path in paths {
            split.push(split_file_path(path)?);
        }
        // From the top down: the folders above, then those the files go in, each once.
        let above: BTreeSet<&Path> = split.iter().filter_map(|(folder, _)| folder.parent()).collect();
        let mut folders: Vec<&Path> = above.into_iter().collect();
        for (folder, _) in &split {
            if !folders.contains(folder) {
                folders.push(folder);
            }
        }
        let passed = open_folders(&folders, owner, Purpose::Service).map_err(io::Error::other)?;

        let files: Vec<OwnedFile> = split
            .into_iter()
            .map(|(folder, name)| OwnedFile {
                folder: Arc::clone(&passed[folder]),
                name: name.to_os_string(),
                owner,
            })
            .collect();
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

/// Opens `folders`, which the caller lists from the top down, and refuses any that others than root and `owner` can
/// change. They are looked at in that order, and whatever is wrong with one, a link at its name included, is a
/// [`Cause`] of it. Nothing is looked at below a cause that [hides it](Cause::hides_what_is_below). The error names
/// each folder with all that was found.
///
/// Only when there is no cause is each missing folder made, from the top down: `owner`'s at mode 0755, and judged
/// like one that was there. After one with a cause, none is made. Nothing about a folder that exists is changed,
/// one that appears at a missing folder's name before it is made included. `owner` must be root or this process's
/// own account: another could pass off a folder that is already there as the one just made.
pub(crate) fn open_folders<'a>(
    folders: &[&'a Path],
    owner: (u32, u32),
    purpose: Purpose,
) -> Result<BTreeMap<&'a Path, Arc<Dir>>, UnsafeFolders> {
    let mut refused = Vec::new();
    let mut passed = BTreeMap::new();
    let mut missing = Vec::new();
    for &path in folders {
        let hidden = refused.iter().any(|above: &UnsafeFolder| {
            path.starts_with(&above.path) && above.causes.iter().any(Cause::hides_what_is_below)
        });
        if hidden {
            continue;
        }
        match judge(path, owner.0) {
            Judged::Passed(folder) => {
                passed.insert(path, Arc::new(folder));
            }
            Judged::Missing => missing.push(path),
            Judged::Refused(causes) => refused.push(UnsafeFolder {
                path: path.to_path_buf(),
                causes,
            }),
        }
    }
    for path in missing {
        if !refused.is_empty() {
            break;
        }
        match make(path, owner) {
            Ok(folder) => {
                passed.insert(path, Arc::new(folder));
            }
            Err(causes) => refused.push(UnsafeFolder {
                path: path.to_path_buf(),
                causes,
            }),
        }
    }
    if !refused.is_empty() {
        return Err(UnsafeFolders {
            purpose,
            folders: refused,
        });
    }
    Ok(passed)
}

/// What a look at a folder found.
pub(crate) enum Judged {
    /// Only root and the expected owner can change it.
    Passed(Dir),
    Missing,
    Refused(Vec<Cause>),
}

/// Looks at the folder at `path`. It does not fail: what keeps a folder from being looked at is a cause too.
pub(crate) fn judge(path: &Path, owner: u32) -> Judged {
    look(path, owner).unwrap_or_else(|e| Judged::Refused(vec![Cause::Unreadable(e.into())]))
}

/// [`judge`], with a folder that could not be looked at as an error.
pub(crate) fn look(path: &Path, owner: u32) -> io::Result<Judged> {
    // By its name in the folder above first: the open below follows a link that root or `owner` made. Once the folder
    // above has passed, only they can swap the name between the two.
    if let (Some(above), Some(name)) = (path.parent(), path.file_name()) {
        let above = match ReadDir::open(above) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Judged::Missing),
            opened => opened?,
        };
        match above.kind_of(name)? {
            None => return Ok(Judged::Missing),
            Some(EntryKind::Symlink) => return Ok(Judged::Refused(vec![Cause::Link])),
            Some(EntryKind::File | EntryKind::Other) => return Ok(Judged::Refused(vec![Cause::NotAFolder])),
            Some(EntryKind::Directory) => {}
        }
    }
    let folder = match Dir::open(path, false, None) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Judged::Missing),
        opened => opened?,
    };
    let causes = access_to(folder.file(), owner)?.causes(owner);
    Ok(if causes.is_empty() {
        Judged::Passed(folder)
    } else {
        Judged::Refused(causes)
    })
}

/// Makes the folder at `path`, at [`FOLDER_MODE`] less the umask, in the folder above, which is there. `AlreadyExists`
/// if the name is taken, by anything.
fn make_new(path: &Path) -> io::Result<Dir> {
    let (above, name) = split_file_path(path)?;
    Dir::open(above, false, None)?.create_dir(name, FOLDER_MODE)
}

/// Makes the missing folder at `path`, `owner`'s at [`FOLDER_MODE`], or says what is wrong with it. What has taken the
/// name by now is judged as [`judge`] finds it and not changed.
fn make(path: &Path, owner: (u32, u32)) -> Result<Dir, Vec<Cause>> {
    let made = loop {
        match make_new(path) {
            Ok(made) => break made,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(vec![Cause::NotMade(e.into())]),
        }
        match judge(path, owner.0) {
            Judged::Passed(found) => return Ok(found),
            Judged::Refused(causes) => return Err(causes),
            // Gone since the making found it there: another pass takes someone putting it back and removing it again.
            Judged::Missing => {}
        }
    };
    hand_over(&made, owner, FOLDER_MODE)?;
    Ok(made)
}

/// Makes `made`, a folder this process has just made, `owner`'s at `mode` with no access list, and says what still lets
/// others change it: what a volume makes of a new folder is its own, so it is judged like any other.
pub(crate) fn hand_over(made: &Dir, owner: (u32, u32), mode: u32) -> Result<(), Vec<Cause>> {
    // The owner first: a folder's owner can write a new list.
    made.secure(Some(owner), Some(mode))
        .and_then(|()| made.clear_access_list())
        .map_err(|e| vec![Cause::NotMade(e.into())])?;
    let causes = access_to(made.file(), owner.0)
        .map_err(|e| vec![Cause::Unreadable(e.into())])?
        .causes(owner.0);
    match causes.is_empty() {
        true => Ok(()),
        false => Err(causes),
    }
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
