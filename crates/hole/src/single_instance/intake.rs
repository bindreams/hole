//! Whether the running app takes a launch forwarded to it, and what takes over when it goes.
//!
//! One lock orders every forwarded launch against the app's exit and against a version handoff, so a launch is either
//! taken by an app that stays (or whose successor learns of it) or declined, never taken and lost. The same lock orders
//! the exit against the handoff's successor, so an app that was told to exit does not come back.

use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use super::Forward;
use crate::relaunch::Successor;

/// The app's answer to forwarded launches. Tauri-managed.
#[derive(Default)]
pub struct LaunchIntake {
    phase: Mutex<Phase>,
    changed: Condvar,
}

#[derive(Default)]
enum Phase {
    /// The app stays.
    #[default]
    Running,
    /// A handoff is under way and has started no successor yet.
    HandingOff,
    /// The handoff's successor is starting: the app goes if it comes up and stays if it does not.
    SuccessorStarting(Successor),
    /// The app is going and the successor takes over, unless [`LaunchIntake::leave`] ends it.
    HandedOff(Successor),
    /// The app is going and nothing takes over. Final.
    Leaving,
}

impl LaunchIntake {
    /// The phase is valid whatever panicked under the lock, so a poisoned lock is as good as any.
    fn phase(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers one launch. `take` queues the launch's window work, and its answer is the launch's; it runs under the
    /// intake's lock, so it must neither block nor call the intake. Waits while a handoff is under way.
    pub fn admit(&self, take: impl FnOnce() -> Forward) -> Forward {
        self.admit_with(take, |phase| {
            self.changed.wait(phase).unwrap_or_else(PoisonError::into_inner)
        })
    }

    /// [`admit`](Self::admit) with the wait for a change of the phase handed in.
    fn admit_with<'a>(
        &'a self,
        take: impl FnOnce() -> Forward,
        wait: impl Fn(MutexGuard<'a, Phase>) -> MutexGuard<'a, Phase>,
    ) -> Forward {
        let mut phase = self.phase();
        loop {
            match *phase {
                Phase::Running => return take(),
                Phase::HandedOff(_) => return Forward::Declined,
                Phase::Leaving => return Forward::Declined,
                Phase::HandingOff => phase = wait(phase),
                Phase::SuccessorStarting(_) => phase = wait(phase),
            }
        }
    }

    /// The app was told to exit: from here on every launch is declined and no successor is started, and a successor
    /// already started is gone when this returns. Call it before the first step of an exit. The exit that completes a
    /// handoff does not call it.
    pub fn leave(&self) {
        let mut phase = self.phase();
        let left = std::mem::replace(&mut *phase, Phase::Leaving);
        self.changed.notify_all();
        match left {
            // Under the lock: whoever sees `Leaving` may end the process, and the successor must be gone by then.
            Phase::SuccessorStarting(successor) => successor.end(),
            Phase::HandedOff(successor) => successor.end(),
            Phase::Running => {}
            Phase::HandingOff => {}
            Phase::Leaving => {}
        }
    }

    /// Makes launches wait until the handoff ends. `None` if the app is going or already handing off.
    pub fn begin_handoff(&self) -> Option<Handoff<'_>> {
        let mut phase = self.phase();
        match *phase {
            Phase::Running => {
                *phase = Phase::HandingOff;
                Some(Handoff { intake: self })
            }
            Phase::HandingOff => None,
            Phase::SuccessorStarting(_) => None,
            Phase::HandedOff(_) => None,
            Phase::Leaving => None,
        }
    }
}

/// A version handoff under way. Dropped before [`complete`](Self::complete), it failed: its successor is ended, and
/// the app takes launches again.
#[must_use]
pub struct Handoff<'a> {
    intake: &'a LaunchIntake,
}

impl Handoff<'_> {
    /// Starts the successor, unless the app was told to exit. `spawn` runs under the intake's lock, so
    /// [`leave`](LaunchIntake::leave) comes either before it, or after the successor is there to be ended.
    ///
    /// Returns what `spawn` returned beside the successor. Call it once.
    pub fn start<R>(&self, spawn: impl FnOnce() -> io::Result<(Successor, R)>) -> io::Result<R> {
        let mut phase = self.intake.phase();
        match *phase {
            Phase::HandingOff => {
                let (successor, rest) = spawn()?;
                *phase = Phase::SuccessorStarting(successor);
                Ok(rest)
            }
            Phase::Leaving => Err(told_to_exit()),
            Phase::Running | Phase::SuccessorStarting(_) | Phase::HandedOff(_) => {
                unreachable!("a handoff starts one successor")
            }
        }
    }

    /// The successor is up: the app goes, and its exit leaves the successor running. Fails if the app was told to exit
    /// meanwhile, which ended the successor.
    pub fn complete(self) -> io::Result<()> {
        let mut phase = self.intake.phase();
        match std::mem::replace(&mut *phase, Phase::Leaving) {
            Phase::SuccessorStarting(successor) => {
                *phase = Phase::HandedOff(successor);
                self.intake.changed.notify_all();
                Ok(())
            }
            Phase::Leaving => Err(told_to_exit()),
            Phase::Running | Phase::HandingOff | Phase::HandedOff(_) => {
                unreachable!("a handoff completes once, after it started its successor")
            }
        }
    }
}

impl Drop for Handoff<'_> {
    fn drop(&mut self) {
        let mut phase = self.intake.phase();
        match std::mem::take(&mut *phase) {
            Phase::HandingOff => {}
            // Under the lock, for the same reason as in `leave`.
            Phase::SuccessorStarting(successor) => successor.end(),
            Phase::HandedOff(successor) => *phase = Phase::HandedOff(successor),
            // An app that was told to exit keeps going.
            Phase::Leaving => *phase = Phase::Leaving,
            Phase::Running => debug_assert!(false, "a handoff under way is not `Running`"),
        }
        self.intake.changed.notify_all();
    }
}

fn told_to_exit() -> io::Error {
    io::Error::other("the app was told to exit")
}

#[cfg(test)]
#[path = "intake_tests.rs"]
mod intake_tests;
