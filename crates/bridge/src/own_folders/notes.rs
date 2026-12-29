//! What a repair of the service's folders leaves in its state folder, for the next service that runs to tell: one file
//! for each thing there is to tell.
//!
//! A file says all it has to by being there, and only the service that tells it removes it. So the files need no lock:
//! whoever finds one there already has nothing to add.

use std::io;

use hole_common::protocol::FolderRepair;
use serde::{Deserialize, Serialize};
use util::dir::Dir;
use util::versioned_file::{
    Change, KeepOwner, Obsolete, Role, Schema, StoreError, UpdateOutcome, VersionedFile, VersionedState,
};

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

/// Leaves `repair` in `folder`, and returns the name of the file that says so: `None` if there is nothing to tell.
pub(super) fn leave(folder: &Dir, repair: FolderRepair) -> Result<Option<&'static str>, StoreError> {
    match repair {
        FolderRepair::None => Ok(None),
        FolderRepair::Permissions => leave_as(folder, &PermissionsNote {}).map(Some),
        FolderRepair::LinkRemoved => leave_as(folder, &LinkNote {}).map(Some),
    }
}

fn leave_as<S: VersionedState>(folder: &Dir, note: &S) -> Result<&'static str, StoreError> {
    // Whether it was there already makes no difference.
    VersionedFile::<S>::in_dir(folder)?.create_new(note, &KeepOwner)?;
    Ok(S::FILE_NAME)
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

/// Whether it was there.
fn remove<S: VersionedState>(folder: &Dir) -> io::Result<bool> {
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
