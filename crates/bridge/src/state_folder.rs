//! The bridge's state folder, held by one process and brought to the layout this release uses.

use hole_common::layout::{migrate, Migrated};
use hole_common::protocol::UnfinishedUpdate;

use crate::own_folders::{service, JudgedLock, StateAccount};
use crate::state_placement::SecretStatePlacement;

/// A state folder no other process works in, for as long as this value lives. Its files are read and written only
/// after this has been opened, which migrates it (`hole_common::layout`). It is opened only from the lock of a folder
/// that was judged.
///
/// An update that could not be finished does not fail the open: the way out of a blocked network goes through here.
/// [`Self::unfinished_update`] says so, and until a later open gets further only an `Off` target is stored.
pub struct StateFolder {
    _lock: JudgedLock,
    placement: SecretStatePlacement,
    migrated: Migrated,
}

impl StateFolder {
    /// Migrates the folder that `lock` is the lock of. `owner`: whose the files in it are.
    pub fn open(lock: JudgedLock, owner: Option<(u32, u32)>) -> Self {
        let placement = SecretStatePlacement::in_folder(&lock, owner);
        let migrated = migrate(lock.layout_lock(), &placement);
        // After the migration, which takes away the second name of a file whose backup was cut short: a file with two is
        // left as it is.
        match lock.account() {
            StateAccount::ThisProcess => {}
            StateAccount::Service(account) => service::give_to_the_service(lock.layout_lock().dir(), account),
        }
        Self {
            _lock: lock,
            placement,
            migrated,
        }
    }

    /// How a file in the folder is written.
    pub(crate) fn placement(&self) -> &SecretStatePlacement {
        &self.placement
    }

    /// Why files of this release's layout must not be written, or `None` when they may be.
    pub fn unfinished_update(&self) -> Option<UnfinishedUpdate> {
        let unfinished = self.migrated.report().unfinished?;
        Some(UnfinishedUpdate {
            file: unfinished.file.to_owned(),
            problem: unfinished.problem,
        })
    }
}

#[cfg(test)]
#[path = "state_folder_tests.rs"]
mod state_folder_tests;
