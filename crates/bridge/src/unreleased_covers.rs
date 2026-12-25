//! The covers this run tried to release and could not confirm gone.

use std::sync::{Arc, Mutex, PoisonError};

use tun_engine::routing::failclosed::{CoverKind, CoverLock, ReleaseError};
use tun_engine::routing::Routing;

/// The kinds whose last release in this run was not confirmed: what startup recovery left ([`Self::set`]), then what the
/// bridge's last [`Self::release_all`] answered.
/// Shared by the manager and by the Unblock and Status handlers, which do not hold the proxy lock for it.
#[derive(Debug, Clone, Default)]
pub struct UnreleasedCovers(Arc<Mutex<Vec<CoverKind>>>);

impl UnreleasedCovers {
    /// [`Routing::release_all_covers`], remembering the kinds it could not confirm.
    pub fn release_all<R: Routing>(&self, routing: &R, lock: &CoverLock) -> Result<(), ReleaseError> {
        let released = routing.release_all_covers(lock);
        let failed = released.as_ref().err().map_or_else(Vec::new, |e| e.failed.clone());
        self.set(lock, failed);
        released
    }

    pub fn set(&self, _lock: &CoverLock, kinds: Vec<CoverKind>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = kinds;
    }

    /// Whether a cover may still block that [`Routing::lockdown_cover_presence`] does not see: it measures the standing
    /// cover alone.
    pub fn any_unmeasured(&self) -> bool {
        let unmeasured = |kind: &CoverKind| match kind {
            CoverKind::Transient => true,
            CoverKind::Lockdown => false,
        };
        let unreleased = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        unreleased.iter().any(unmeasured)
    }
}
