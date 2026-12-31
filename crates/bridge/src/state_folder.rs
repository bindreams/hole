//! The bridge's state folder, held by one process and brought to the layout this release uses.

use std::io;
use std::path::Path;

use hole_common::layout::{migrate, FolderLayout, Migrated, StepError};
use hole_common::protocol::{FileProblem, UnfinishedUpdate};

use crate::liveness::BridgeLiveness;
use crate::state_layout::StateLayout;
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
        let unfinished = match &self.migrated {
            Migrated::AtTop { .. } => None,
            Migrated::Advanced { .. } => None,
            Migrated::Newer { .. } => None,
            Migrated::Stopped { error, .. } => Some(stopped_at(error)),
            Migrated::StampUnreadable { .. } => Some(UnfinishedUpdate {
                file: StateLayout::STAMP_FILE.to_owned(),
                problem: FileProblem::NotRead,
            }),
        };
        debug_assert_eq!(unfinished.is_none(), self.migrated.may_write_newest_layout());
        unfinished
    }
}

fn stopped_at(error: &StepError) -> UnfinishedUpdate {
    let (file, problem) = match error {
        StepError::Read { file, .. } => (file, FileProblem::NotRead),
        StepError::NotAFile { file } => (file, FileProblem::NotAFile),
        StepError::Write { file, .. } => (file, FileProblem::NotStored),
    };
    UnfinishedUpdate {
        file: (*file).to_owned(),
        problem,
    }
}

#[cfg(test)]
#[path = "state_folder_tests.rs"]
mod state_folder_tests;
