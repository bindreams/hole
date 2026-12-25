//! The covers this run tried to release and could not confirm gone.

use std::sync::{Arc, Mutex, PoisonError};

use tun_engine::routing::failclosed::{CoverKind, CoverLock, ReleaseError};
use tun_engine::routing::{CoverPresence, Routing};

/// The kinds whose last release in this run was not confirmed: what the bridge's last [`Self::release_all`] answered.
/// Shared by the manager and by the Unblock and Status handlers, which do not hold the proxy lock for it.
#[derive(Debug, Clone, Default)]
pub struct UnreleasedCovers(Arc<Mutex<Vec<CoverKind>>>);

impl UnreleasedCovers {
    /// [`Routing::release_all_covers`], remembering the kinds it could not confirm.
    pub fn release_all<R: Routing>(&self, routing: &R, lock: &CoverLock) -> Result<(), ReleaseError> {
        let released = routing.release_all_covers(lock);
        let failed = released.as_ref().err().map_or_else(Vec::new, |e| e.failed.clone());
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = failed;
        released
    }

    /// The presence to tell a person. The `measured` one is the standing cover's alone, so its `Absent` does not answer
    /// for a transient cover that would not go. What the bridge itself decides goes by the measured presence.
    pub fn over(&self, measured: CoverPresence) -> CoverPresence {
        let not_measured = |kind: &CoverKind| match kind {
            CoverKind::Transient => true,
            CoverKind::Lockdown => false,
        };
        let unreleased = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if unreleased.iter().any(not_measured) {
            measured.with_unmeasured_cover()
        } else {
            measured
        }
    }
}
