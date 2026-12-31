//! The group the bridge runs as. On macOS the kill switch tells Hole's own sockets from the rest of the machine's by
//! their user and group, so the bridge takes the `hole` group, and the plugins it starts inherit it.
//!
//! The bridge takes the group itself, and not through a `GroupName` in its launchd job: an app updated in place keeps
//! the job of the version that was installed.

use std::io;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tracing::{info, warn};
use tun_engine::routing::failclosed::OwnPrograms;

use crate::group::GROUP_NAME;

/// This process's place in the `hole` group; clones share it. The group may be made while the bridge runs
/// (`hole bridge grant-access`), so a bridge without it [looks again](Self::look_again) before it changes the firewall
/// rules.
#[derive(Clone)]
pub struct OwnGroup(Arc<Inner>);

struct Inner {
    take: Box<dyn Fn() -> TakeOutcome + Send + Sync>,
    /// Held during a try, so tries come one after another: `outcome` then says what the process runs as.
    trying: Mutex<()>,
    /// What came of the last try. Never locked during one: who holds the cover lock reads it.
    outcome: Mutex<TakeOutcome>,
}

impl OwnGroup {
    /// Make this process run as the `hole` group. Call once, before the process starts a plugin, which inherits the
    /// group.
    pub fn take() -> Self {
        Self::taken_by(os::take)
    }

    fn taken_by(take: impl Fn() -> TakeOutcome + Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            trying: Mutex::new(()),
            outcome: Mutex::new(take()),
            take: Box::new(take),
        }))
    }

    /// The place of a process that takes no group.
    pub fn unneeded() -> Self {
        Self::taken_by(|| TakeOutcome::Unneeded)
    }

    /// Hole's own programs, as this system's kill switch names them: the bridge, and `plugin`, the file of one it runs.
    /// `None`: this process has nothing to name them by.
    pub fn own_programs(&self, plugin: Option<&Path>) -> Option<OwnPrograms> {
        os::own_programs(self.gid(), plugin)
    }

    /// Tries to take the group if this process does not run as it. It starts a program to look the group up, so call it
    /// where nothing waits: not under the cover lock, and not with routes in that have no cover yet.
    ///
    /// On macOS `setgid(2)` changes the whole process, whatever threads run. A child or a socket made before the change
    /// keeps the group it has.
    pub fn look_again(&self) {
        let _one_at_a_time = self.0.trying.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.outcome().may_change() {
            return;
        }
        let again = (self.0.take)();
        let mut outcome = self.outcome();
        // Nothing new to say about a group that is still not there.
        if !matches!((&*outcome, &again), (TakeOutcome::Missing, TakeOutcome::Missing)) {
            again.log();
        }
        *outcome = again;
    }

    /// The id of the `hole` group, if this process runs as it, as of the last try. Looks nothing up.
    fn gid(&self) -> Option<NonZeroU32> {
        self.outcome().gid()
    }

    fn outcome(&self) -> MutexGuard<'_, TakeOutcome> {
        self.0.outcome.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Say what came of [`OwnGroup::take`], which runs before there is a log.
    pub fn log(&self) {
        self.outcome().log();
    }
}

/// What came of one try to take the group.
#[derive(Debug)]
#[allow(dead_code)] // each system makes only some of these
enum TakeOutcome {
    /// This system's kill switch names Hole's programs by their files, so there is no group to take.
    Unneeded,
    /// This process runs as the `hole` group, whose id this is.
    Taken(NonZeroU32),
    /// Only root may change its group. A bridge run without it changes no firewall rules either.
    NotRoot,
    /// There is no `hole` group.
    Missing,
    /// The group could not be looked up, or macOS refused the change.
    Failed(io::Error),
}

impl TakeOutcome {
    /// The group's id, when this process runs as it.
    fn gid(&self) -> Option<NonZeroU32> {
        match self {
            TakeOutcome::Unneeded => None,
            TakeOutcome::Taken(gid) => Some(*gid),
            TakeOutcome::NotRoot => None,
            TakeOutcome::Missing => None,
            TakeOutcome::Failed(_) => None,
        }
    }

    /// Whether another try can come out differently.
    fn may_change(&self) -> bool {
        match self {
            TakeOutcome::Unneeded => false,
            TakeOutcome::Taken(_) => false,
            TakeOutcome::NotRoot => false,
            TakeOutcome::Missing => true,
            TakeOutcome::Failed(_) => true,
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

    /// The group names the plugin too, which inherits it.
    pub(super) fn own_programs(gid: Option<NonZeroU32>, _plugin: Option<&Path>) -> Option<OwnPrograms> {
        gid.map(OwnPrograms::of_group)
    }

    /// As root, `setgid(2)` sets the real, the effective and the saved group. `setegid(2)` would leave the real one, and
    /// a shell drops an effective group that differs from its real one.
    pub(super) fn set_group(gid: NonZeroU32) -> io::Result<()> {
        // SAFETY: takes no pointer.
        match unsafe { libc::setgid(gid.get()) } {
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

    /// By path, so the permit survives a cutover's rename.
    pub(super) fn own_programs(_gid: Option<NonZeroU32>, plugin: Option<&Path>) -> Option<OwnPrograms> {
        let mut files: Vec<_> = plugin.map(Path::to_owned).into_iter().collect();
        match std::env::current_exe() {
            Ok(exe) => files.push(exe),
            // The bridge still reaches the server, whose address has a permit of its own.
            Err(e) => warn!(
                error = &e as &dyn std::error::Error,
                "the kill switch cannot let this bridge out by its file"
            ),
        }
        Some(OwnPrograms::of_files(files))
    }
}

#[cfg(any(target_os = "macos", test))]
fn take_with(
    is_root: bool,
    look_up: impl FnOnce() -> io::Result<Option<u32>>,
    set: impl FnOnce(NonZeroU32) -> io::Result<()>,
) -> TakeOutcome {
    if !is_root {
        return TakeOutcome::NotRoot;
    }
    let gid = match look_up() {
        Ok(Some(gid)) => match NonZeroU32::try_from(gid) {
            Ok(gid) => gid,
            Err(e) => return TakeOutcome::Failed(io::Error::new(io::ErrorKind::InvalidData, e)),
        },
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
