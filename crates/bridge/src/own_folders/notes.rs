//! What a repair of the service's folders leaves in the outer one, for the next service that runs to tell: one file for
//! each thing there is to tell. The outer folder is repaired first, so it is right whatever becomes of the others.
//!
//! A file says all it has to by being there, so the files need no lock: whoever finds one there already has nothing to
//! add. On Windows any account may add names to the outer folder, so a file counts only if this process may read it by
//! the rule of [`util::dir::ReadDir::read_vouched`].

use std::ffi::OsStr;
use std::io;

use hole_common::protocol::FolderRepair;
use serde::{Deserialize, Serialize};
use util::dir::Dir;
use util::versioned_file::{
    Change, CreateOutcome, KeepOwner, Obsolete, Role, Schema, StoreError, UpdateOutcome, VersionedFile, VersionedState,
};

use super::{rename_aside, FolderKind};

/// [`FolderRepair::Permissions`].
pub(crate) const PERMISSIONS_FILE_NAME: &str = "bridge-folders-closed.json";
/// [`FolderRepair::LinkRemoved`].
pub(crate) const LINK_FILE_NAME: &str = "bridge-folders-link-removed.json";

#[derive(Debug, Serialize, Deserialize)]
struct PermissionsNote {}

#[derive(Debug, Serialize, Deserialize)]
struct LinkNote {}

impl Schema for PermissionsNote {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

impl Schema for LinkNote {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

impl VersionedState for PermissionsNote {
    const FILE_NAME: &'static str = PERMISSIONS_FILE_NAME;
    const ROLE: Role = Role::Claim;
}

impl VersionedState for LinkNote {
    const FILE_NAME: &'static str = LINK_FILE_NAME;
    const ROLE: Role = Role::Claim;
}

util::assert_contiguous!(PermissionsNote);
util::assert_contiguous!(LinkNote);

/// Of two repairs the one to tell: the one that may have lost more.
pub(super) fn worse(one: FolderRepair, other: FolderRepair) -> FolderRepair {
    match (one, other) {
        (FolderRepair::LinkRemoved, _) | (_, FolderRepair::LinkRemoved) => FolderRepair::LinkRemoved,
        (FolderRepair::Permissions, _) | (_, FolderRepair::Permissions) => FolderRepair::Permissions,
        (FolderRepair::None, FolderRepair::None) => FolderRepair::None,
    }
}

/// Leaves `repair` in `folder`. What is at the note's name and is not Hole's is moved away.
pub(super) fn leave(folder: &Dir, repair: FolderRepair) -> Result<(), StoreError> {
    match repair {
        FolderRepair::None => Ok(()),
        FolderRepair::Permissions => leave_as(folder, &PermissionsNote {}),
        FolderRepair::LinkRemoved => leave_as(folder, &LinkNote {}),
    }
}

fn leave_as<S: VersionedState>(folder: &Dir, note: &S) -> Result<(), StoreError> {
    loop {
        match is_there(folder, S::FILE_NAME) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(_) => set_aside(folder, S::FILE_NAME)?,
        }
        match VersionedFile::<S>::in_dir(folder)?.create_new(note, &KeepOwner)? {
            CreateOutcome::Created => return Ok(()),
            // Somebody took the name since the look.
            CreateOutcome::Taken => {}
        }
    }
}

/// Moves away every note in `folder`, which others could change until now: none of them is Hole's.
pub(super) fn set_all_aside(folder: &Dir) -> io::Result<()> {
    [PERMISSIONS_FILE_NAME, LINK_FILE_NAME]
        .into_iter()
        .try_for_each(|name| set_aside(folder, name))
}

fn set_aside(folder: &Dir, name: &str) -> io::Result<()> {
    rename_aside(FolderKind::ServiceRoot, folder, OsStr::new(name)).map(drop)
}

/// Whether a note of Hole's is at `name`. An error if something is that cannot be read as one.
fn is_there(folder: &Dir, name: &str) -> io::Result<bool> {
    match folder.reader()?.read_vouched(OsStr::new(name)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Removes what was left in `folder`, and returns what it told.
pub(super) fn take(folder: &Dir) -> FolderRepair {
    let told = |there: io::Result<bool>, repair| match there {
        Ok(true) => repair,
        Ok(false) => FolderRepair::None,
        Err(e) => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not remove the note of a repair, so the next start tells of it again"
            );
            repair
        }
    };
    worse(
        told(remove::<PermissionsNote>(folder), FolderRepair::Permissions),
        told(remove::<LinkNote>(folder), FolderRepair::LinkRemoved),
    )
}

/// Whether it was there. What is at its name and cannot be read as Hole's stays, and tells nothing.
fn remove<S: VersionedState>(folder: &Dir) -> io::Result<bool> {
    match is_there(folder, S::FILE_NAME) {
        Ok(true) => {}
        Ok(false) => return Ok(false),
        Err(e) => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "what is at the name of the note of a repair cannot be read as one, so it is not told"
            );
            return Ok(false);
        }
    }
    let ((), outcome) = VersionedFile::<S>::in_dir(folder)?
        .update(&KeepOwner, |_| (Change::Remove, ()))
        .map_err(io::Error::other)?;
    Ok(match outcome {
        UpdateOutcome::Removed => true,
        UpdateOutcome::MovedAside(_) => true,
        UpdateOutcome::Absent => false,
        UpdateOutcome::Kept | UpdateOutcome::Unchanged | UpdateOutcome::Stored => {
            unreachable!("a claim is removed whatever it holds")
        }
    })
}
