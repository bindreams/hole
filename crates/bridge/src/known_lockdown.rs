//! What this run of the bridge knows about Lockdown that its record does not say.

use std::sync::{Arc, Mutex, PoisonError};

use tun_engine::routing::failclosed::lockdown_state::Intent;
use tun_engine::routing::failclosed::CoverLock;

/// What this run knows about Lockdown beside `bridge-lockdown.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KnownLockdown {
    /// Nothing: the record decides.
    #[default]
    ByRecord,
    /// This run found the standing cover live at its start, or installed it. It stands in for a record that is missing or
    /// cannot be read.
    SeenOn,
    /// The person turned Lockdown off, by Unblock or by the setting, whether or not that could be saved.
    TurnedOff,
}

impl KnownLockdown {
    /// The intent this run goes by, over the one `recorded`.
    pub fn over(self, recorded: Intent) -> Intent {
        use KnownLockdown as K;
        match (self, recorded) {
            (K::ByRecord, Intent::On) => Intent::On,
            (K::ByRecord, Intent::Off) => Intent::Off,
            (K::ByRecord, Intent::Unset) => Intent::Unset,
            (K::ByRecord, Intent::Unreadable) => Intent::Unreadable,

            (K::SeenOn, Intent::On) => Intent::On,
            // `hole bridge unlock` records it from another process, which cannot reach this value.
            (K::SeenOn, Intent::Off) => Intent::Off,
            (K::SeenOn, Intent::Unset) => Intent::On,
            (K::SeenOn, Intent::Unreadable) => Intent::On,

            // A record that still says On is one the "off" could not be saved over.
            (K::TurnedOff, Intent::On) => Intent::Off,
            (K::TurnedOff, Intent::Off) => Intent::Off,
            (K::TurnedOff, Intent::Unset) => Intent::Off,
            (K::TurnedOff, Intent::Unreadable) => Intent::Off,
        }
    }
}

/// The intent a start installs its block by, from the one it `began` with and the one in effect `now`. A person who
/// turned Lockdown off or on in between is an `Off` or an `On`; a record that was lost in between is neither.
pub fn intent_at_install(began: Intent, now: Intent) -> Intent {
    match now {
        Intent::On => Intent::On,
        Intent::Off => Intent::Off,
        Intent::Unset => began,
        Intent::Unreadable => began,
    }
}

/// The run's [`KnownLockdown`], shared by the manager and the Unblock handler, which takes no proxy lock. Written under
/// the cover lock, so a decision made under that lock holds until its act is done.
#[derive(Debug, Clone, Default)]
pub struct KnownLockdownCell(Arc<Mutex<KnownLockdown>>);

impl KnownLockdownCell {
    pub fn get(&self) -> KnownLockdown {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, _lock: &CoverLock, known: KnownLockdown) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = known;
    }
}

#[cfg(test)]
#[path = "known_lockdown_tests.rs"]
mod known_lockdown_tests;
