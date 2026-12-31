//! Structural "is a bridge running" check for `hole bridge unlock` and
//! `release-covers`.
//!
//! A point-in-time probe (`launchctl print`, SCM `query_status`) only answers
//! "was a bridge running a moment ago", not "is one running for the whole
//! duration of what I am about to do". So the running bridge holds a real
//! OS-level exclusive lock for its entire lifetime, and `unlock` holds
//! [`BridgeLiveness::try_acquire`] on the same lock file across its whole
//! sequence. While a bridge holds the lock, `unlock` refuses; while `unlock`
//! holds it, a bridge's [`BridgeLiveness::acquire`] blocks until it is released,
//! so there is no window where neither is true. A second bridge on the same state
//! dir waits in `acquire` too, until the first has ended: the IPC socket bind does
//! not keep it out.
//!
//! The lock file lives in one state dir, so the exclusion covers only a bridge on
//! the state dir the caller probes. A foreground `hole bridge run` defaults to
//! the per-user state dir, which `unlock` does not probe (bindreams/hole#1214).
//!
//! Unlike the in-process lock of a `VersionedFile` (a leaf), this lock is meant to
//! be held for a whole process's lifetime, across other locks (the state files' own,
//! taken and released inside that span) and across `.await` points, so it carries no
//! `!Send` marker.

use std::io;
use std::path::{Path, PathBuf};

use hole_common::layout::{FolderLayout, FolderLock};
use util::dir::Dir;

use crate::state_layout::StateLayout;

pub(crate) const LOCK_FILE_NAME: &str = StateLayout::LOCK_FILE;

/// A held claim that "a bridge is running", for as long as this value lives.
/// [`crate::state_folder::StateFolder`] is this claim on a folder whose files
/// are then used.
pub struct BridgeLiveness(FolderLock<StateLayout>);

impl BridgeLiveness {
    /// Acquire for the running bridge's own lifetime: call once, early in
    /// boot, before anything touches the state dir's records, and hold the
    /// returned value until process exit. Blocks while another bridge or an
    /// `unlock` holds the lock.
    pub fn acquire(state_dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Self> {
        FolderLock::acquire(state_dir, owner)
            .map(Self)
            .map_err(NotLocked::at(&state_dir.join(LOCK_FILE_NAME)))
    }

    /// Attempt to acquire without blocking. `Ok(None)` means a running
    /// bridge holds this lock right now. `Ok(Some(_))` returns a token that must be held
    /// across every mutation the caller is about to perform, so a bridge
    /// that starts afterward contends on this same lock instead of
    /// interleaving with them.
    pub fn try_acquire(state_dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Option<Self>> {
        let locked = FolderLock::try_acquire(state_dir, owner);
        Ok(locked
            .map_err(NotLocked::at(&state_dir.join(LOCK_FILE_NAME)))?
            .map(Self))
    }

    /// The lock of the state folder, which this claim is.
    pub(crate) fn lock(&self) -> &FolderLock<StateLayout> {
        &self.0
    }

    /// [`Self::try_acquire`] in the open `folder`, whoever owns the folder or an existing lock file: for taking it over.
    pub(crate) fn try_acquire_in(folder: &Dir) -> io::Result<Option<Self>> {
        Ok(FolderLock::try_acquire_in(folder)?.map(Self))
    }

    /// [`Self::acquire`] in the open `folder`, as [`Self::try_acquire_in`] does it.
    pub(crate) fn acquire_in(folder: &Dir) -> io::Result<Self> {
        FolderLock::acquire_in(folder).map(Self)
    }

    /// Whether this made the lock file, and did not find it there.
    pub(crate) fn made_its_file(&self) -> bool {
        self.0.made_its_file()
    }

    /// Whether the lock file's name still is the locked file, so that a bridge that starts meets this lock.
    pub(crate) fn is_in_place(&self) -> io::Result<bool> {
        self.0.is_in_place()
    }
}

/// The lock file could not be opened or locked. The path can name an account, so the text does not hold it:
/// [`Self::path`] is for a place that may show one.
#[derive(Debug, thiserror::Error)]
#[error("could not take the bridge's lock file: {source}")]
pub struct NotLocked {
    path: PathBuf,
    source: io::Error,
}

impl NotLocked {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn at(path: &Path) -> impl FnOnce(io::Error) -> io::Error + '_ {
        |source| {
            let kind = source.kind();
            let path = path.to_path_buf();
            io::Error::new(kind, NotLocked { path, source })
        }
    }
}

#[cfg(test)]
#[path = "liveness_tests.rs"]
mod liveness_tests;
