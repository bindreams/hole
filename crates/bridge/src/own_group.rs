//! The group the bridge runs as. On macOS the kill switch tells Hole's own sockets from the rest of the machine's by
//! their user and group, so the bridge takes the `hole` group, and the plugins it starts inherit it.
//!
//! The bridge takes the group itself, and not through a `GroupName` in its launchd job: an app updated in place keeps
//! the job of the version that was installed.

use std::io;
use std::sync::{Mutex, PoisonError};

use tracing::{info, warn};

use crate::group::GROUP_NAME;

/// This process's place in the `hole` group, asked for whenever it is needed: the group may be made while the bridge
/// runs (`hole bridge grant-access`).
pub struct OwnGroup {
    take: Box<dyn Fn() -> TakeOutcome + Send + Sync>,
    /// What came of the last try.
    outcome: Mutex<TakeOutcome>,
}

impl OwnGroup {
    /// Make this process run as the `hole` group. Call once, before the process starts a child, so that every child
    /// inherits the group.
    pub fn take() -> Self {
        Self::taken_by(os::take)
    }

    fn taken_by(take: impl Fn() -> TakeOutcome + Send + Sync + 'static) -> Self {
        Self {
            outcome: Mutex::new(take()),
            take: Box::new(take),
        }
    }

    /// The id of the `hole` group, once this process runs as it. A process that does not tries again now.
    ///
    /// On macOS `setgid(2)` changes the whole process, whatever threads run. A child or a socket made before the change
    /// keeps the group it has.
    pub fn gid(&self) -> Option<u32> {
        let mut outcome = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        if outcome.gid().is_none() {
            let again = (self.take)();
            if std::mem::discriminant(&again) != std::mem::discriminant(&*outcome) {
                again.log();
            }
            *outcome = again;
        }
        outcome.gid()
    }

    /// Say what came of [`OwnGroup::take`], which runs before there is a log. A later try logs only a different outcome.
    pub fn log(&self) {
        self.outcome.lock().unwrap_or_else(PoisonError::into_inner).log();
    }
}

/// What came of one try to take the group.
#[derive(Debug)]
#[allow(dead_code)] // each system makes only some of these
enum TakeOutcome {
    /// This system's kill switch names Hole's programs by their files, so there is no group to take.
    Unneeded,
    /// This process runs as the `hole` group, whose id this is.
    Taken(u32),
    /// Only root may change its group. A bridge run without it changes no firewall rules either.
    NotRoot,
    /// There is no `hole` group.
    Missing,
    /// The group could not be looked up, or macOS refused the change.
    Failed(io::Error),
}

impl TakeOutcome {
    /// The group's id, when this process runs as it.
    fn gid(&self) -> Option<u32> {
        match self {
            TakeOutcome::Unneeded => None,
            TakeOutcome::Taken(gid) => Some(*gid),
            TakeOutcome::NotRoot => None,
            TakeOutcome::Missing => None,
            TakeOutcome::Failed(_) => None,
        }
    }

    fn log(&self) {
        const EFFECT: &str = "while the kill switch blocks, Hole itself reaches only the server the block names";
        match self {
            TakeOutcome::Unneeded => {}
            TakeOutcome::Taken(gid) => info!(gid, "running as the `{GROUP_NAME}` group"),
            TakeOutcome::NotRoot => warn!("not running as root, so not as the `{GROUP_NAME}` group: {EFFECT}"),
            TakeOutcome::Missing => warn!("there is no `{GROUP_NAME}` group to run as: {EFFECT}"),
            TakeOutcome::Failed(e) => warn!(
                error = e as &dyn std::error::Error,
                "could not run as the `{GROUP_NAME}` group: {EFFECT}"
            ),
        }
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;

    pub(super) fn take() -> TakeOutcome {
        // SAFETY: takes no pointer and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        take_with(is_root, || crate::group::group_gid(GROUP_NAME), set_group)
    }

    /// As root, `setgid(2)` sets the real, the effective and the saved group. `setegid(2)` would leave the real one, and
    /// a shell drops an effective group that differs from its real one.
    pub(super) fn set_group(gid: u32) -> io::Result<()> {
        // SAFETY: takes no pointer.
        match unsafe { libc::setgid(gid) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(target_os = "windows")]
mod os {
    use super::*;

    pub(super) fn take() -> TakeOutcome {
        TakeOutcome::Unneeded
    }
}

#[cfg(any(target_os = "macos", test))]
fn take_with(
    is_root: bool,
    look_up: impl FnOnce() -> io::Result<Option<u32>>,
    set: impl FnOnce(u32) -> io::Result<()>,
) -> TakeOutcome {
    if !is_root {
        return TakeOutcome::NotRoot;
    }
    let gid = match look_up() {
        Ok(Some(gid)) => gid,
        Ok(None) => return TakeOutcome::Missing,
        Err(e) => return TakeOutcome::Failed(e),
    };
    match set(gid) {
        Ok(()) => TakeOutcome::Taken(gid),
        Err(e) => TakeOutcome::Failed(e),
    }
}

#[cfg(test)]
#[path = "own_group_tests.rs"]
pub(crate) mod own_group_tests;
