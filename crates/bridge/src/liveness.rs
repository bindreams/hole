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

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use file_lock::Exclusive;
use util::dir::Dir;

/// Lock filename, alongside `bridge-target.json` in the same root-owned
/// state directory. Never itself holds any state.
pub(crate) const LOCK_FILE_NAME: &str = "bridge-liveness.lock";

/// A held claim that "a bridge is running", for as long as this value lives.
pub struct BridgeLiveness(Exclusive);

impl BridgeLiveness {
    /// Acquire for the running bridge's own lifetime: call once, early in
    /// boot, before anything touches the state dir's records, and hold the
    /// returned value until process exit. Blocks while another bridge or an
    /// `unlock` holds the lock.
    pub fn acquire(state_dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Self> {
        let path = state_dir.join(LOCK_FILE_NAME);
        Ok(Self(Exclusive::acquire(&path, owner).map_err(NotLocked::at(&path))?))
    }

    /// Attempt to acquire without blocking. `Ok(None)` means a running
    /// bridge holds this lock right now. `Ok(Some(_))` returns a token that must be held
    /// across every mutation the caller is about to perform, so a bridge
    /// that starts afterward contends on this same lock instead of
    /// interleaving with them.
    pub fn try_acquire(state_dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Option<Self>> {
        let path = state_dir.join(LOCK_FILE_NAME);
        Ok(Exclusive::try_acquire(&path, owner)
            .map_err(NotLocked::at(&path))?
            .map(Self))
    }

    /// [`Self::try_acquire`] in the open `folder`, whoever owns the folder or an existing lock file: for taking it over.
    pub(crate) fn try_acquire_in(folder: &Dir) -> io::Result<Option<Self>> {
        Ok(Exclusive::try_acquire_in(folder, OsStr::new(LOCK_FILE_NAME))?.map(Self))
    }

    /// [`Self::acquire`] in the open `folder`, as [`Self::try_acquire_in`] does it.
    pub(crate) fn acquire_in(folder: &Dir) -> io::Result<Self> {
        Ok(Self(Exclusive::acquire_in(folder, OsStr::new(LOCK_FILE_NAME))?))
    }

    /// Whether this made the lock file, and did not find it there.
    pub(crate) fn made_its_file(&self) -> bool {
        self.0.made_its_file()
    }

    /// Whether the lock file's name still is the locked file, so that a bridge that starts meets this lock.
    pub(crate) fn is_in_place(&self) -> io::Result<bool> {
        self.0.is_at(OsStr::new(LOCK_FILE_NAME))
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

    fn at(path: &Path) -> impl FnOnce(io::Error) -> io::Error + '_ {
        |source| {
            let kind = source.kind();
            let path = path.to_path_buf();
            io::Error::new(kind, NotLocked { path, source })
        }
    }
}

/// The text of `error`, with the lock file named if it is about one. Not for a bridge's state folder that a person owns.
pub fn text_with_lock_file(error: &(dyn std::error::Error + 'static)) -> String {
    match util::error::find::<NotLocked>(error) {
        Some(not_locked) => format!("{error} ({})", not_locked.path().display()),
        None => error.to_string(),
    }
}

#[cfg(test)]
#[path = "liveness_tests.rs"]
mod liveness_tests;
