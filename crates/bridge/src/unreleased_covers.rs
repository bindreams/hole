//! The covers that may be in force although nothing in this run holds them: a release that was not confirmed, or an
//! earlier run that left one.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tun_engine::routing::failclosed::{CoverKind, CoverLock, InstallStamp, ReleaseError};
use tun_engine::routing::Routing;

/// Shared by the manager and by the Unblock and Status handlers, which do not hold the proxy lock for it.
#[derive(Debug, Clone, Default)]
pub struct UnreleasedCovers(Arc<Mutex<Unreleased>>);

#[derive(Debug, Default)]
struct Unreleased {
    /// The kinds that the last [`UnreleasedCovers::release_all`] could not confirm gone.
    failed: Vec<CoverKind>,
    /// Stands for the transient cover that an earlier run may have left. Current until something releases that kind.
    earlier_run: Option<InstallStamp>,
}

impl UnreleasedCovers {
    /// Counts a transient cover of an earlier run as unreleased, until the start's recovery or a release has swept it.
    /// Called before this run installs any.
    pub(crate) fn count_an_earlier_runs(&self, lock: &CoverLock) {
        self.unreleased().earlier_run = Some(lock.stamp_install(CoverKind::Transient));
    }

    /// [`Routing::release_all_covers`], remembering the kinds it could not confirm.
    pub fn release_all<R: Routing>(&self, routing: &R, lock: &CoverLock) -> Result<(), ReleaseError> {
        let released = routing.release_all_covers(lock);
        let failed = released.as_ref().err().map_or_else(Vec::new, |e| e.failed.clone());
        self.unreleased().failed = failed;
        released
    }

    /// Whether a cover may still block that [`Routing::lockdown_cover_presence`] does not see: it measures the standing
    /// cover alone.
    pub fn any_unmeasured(&self) -> bool {
        let unmeasured = |kind: &CoverKind| match kind {
            CoverKind::Transient => true,
            CoverKind::Lockdown => false,
        };
        let unreleased = self.unreleased();
        unreleased.failed.iter().any(unmeasured) || unreleased.earlier_run.is_some_and(|stamp| stamp.is_current())
    }

    fn unreleased(&self) -> MutexGuard<'_, Unreleased> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
