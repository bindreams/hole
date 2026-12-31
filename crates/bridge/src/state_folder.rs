//! The bridge's state folder, held by one process and brought to the layout this release uses.

use std::io;
use std::path::Path;

use hole_common::layout::{migrate, Migrated};
use hole_common::protocol::UnfinishedUpdate;

use crate::liveness::BridgeLiveness;
use crate::state_placement::SecretStatePlacement;

/// A state folder no other process works in, for as long as this value lives. Its files are read and written only
/// after this has been opened, which migrates it (`hole_common::layout`).
///
/// An update that could not be finished does not fail the open: the way out of a blocked network goes through here.
/// [`Self::unfinished_update`] says so, and until a later open gets further only an `Off` target is stored.
pub struct StateFolder {
    _liveness: BridgeLiveness,
    migrated: Migrated,
}

impl StateFolder {
    /// Waits while another process holds the folder. `owner`: whose the files in it are.
    pub fn open(state_dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Self> {
        Ok(Self::migrate(BridgeLiveness::acquire(state_dir, owner)?, owner))
    }

    /// `None`: a bridge runs on it.
    pub fn try_open(state_dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Option<Self>> {
        Ok(BridgeLiveness::try_acquire(state_dir, owner)?.map(|liveness| Self::migrate(liveness, owner)))
    }

    fn migrate(liveness: BridgeLiveness, owner: Option<(u32, u32)>) -> Self {
        let migrated = migrate(liveness.lock(), &SecretStatePlacement { owner });
        Self {
            _liveness: liveness,
            migrated,
        }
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
