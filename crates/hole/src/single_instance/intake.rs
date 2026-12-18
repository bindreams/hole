//! Whether the running app takes a launch forwarded to it.
//!
//! One lock orders every forwarded launch against the app's exit and against a version handoff, so a launch is either
//! taken by an app that stays (or whose successor learns of it) or declined, never taken and lost.

use std::sync::{Condvar, Mutex};

use super::Forward;

/// The app's answer to forwarded launches. Tauri-managed.
#[derive(Default)]
pub struct LaunchIntake {
    phase: Mutex<Phase>,
    changed: Condvar,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    /// The app stays.
    #[default]
    Running,
    /// A successor is being spawned: the app goes if that works and stays if it does not.
    HandingOff,
    /// The app is going. Final.
    Leaving,
}

impl LaunchIntake {
    /// Answers one launch. `take` queues the launch's window work, and its answer is the launch's; it runs under the
    /// intake's lock, so it must neither block nor call the intake. Waits while a handoff is under way.
    pub fn admit(&self, take: impl FnOnce() -> Forward) -> Forward {
        let mut phase = self.phase.lock().unwrap();
        loop {
            match *phase {
                Phase::Running => return take(),
                Phase::Leaving => return Forward::Declined,
                Phase::HandingOff => {
                    tracing::debug!("single-instance: a launch waits for the version handoff to end");
                    phase = self.changed.wait(phase).unwrap();
                }
            }
        }
    }

    /// The app is going: every launch from here on is declined. Call it before the first step of an exit.
    pub fn leave(&self) {
        *self.phase.lock().unwrap() = Phase::Leaving;
        self.changed.notify_all();
    }

    /// Makes launches wait until the handoff ends. `None` if the app is leaving or already handing off.
    pub fn begin_handoff(&self) -> Option<Handoff<'_>> {
        let mut phase = self.phase.lock().unwrap();
        match *phase {
            Phase::Running => {
                *phase = Phase::HandingOff;
                Some(Handoff { intake: self })
            }
            Phase::HandingOff => None,
            Phase::Leaving => None,
        }
    }
}

/// A version handoff under way. Dropped before [`complete`](Self::complete), it failed, and the app takes launches
/// again.
#[must_use]
pub struct Handoff<'a> {
    intake: &'a LaunchIntake,
}

impl Handoff<'_> {
    /// The successor is up: the app leaves.
    pub fn complete(self) {
        self.intake.leave();
    }
}

impl Drop for Handoff<'_> {
    fn drop(&mut self) {
        let mut phase = self.intake.phase.lock().unwrap();
        // An app that began to leave meanwhile keeps leaving.
        if *phase == Phase::HandingOff {
            *phase = Phase::Running;
            self.intake.changed.notify_all();
        }
    }
}

#[cfg(test)]
#[path = "intake_tests.rs"]
mod intake_tests;
