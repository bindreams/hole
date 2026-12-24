//! Whether the running app takes a launch forwarded to it, and what takes over when it goes.
//!
//! One lock orders every forwarded launch against the app's exit and against a version handoff, so a launch is either
//! taken by an app that stays (or whose successor learns of it) or declined, never taken and lost. The same lock orders
//! the exit against the handoff's successor, so an app that was told to exit does not come back.
//!
//! An exit a person chose can fail and leave the app running, so until it ends a launch waits and a reopen is
//! remembered.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use super::Forward;
use crate::relaunch::Successor;

/// The app's answer to forwarded launches. Tauri-managed.
#[derive(Default)]
pub struct LaunchIntake {
    phase: Mutex<Phase>,
    changed: Condvar,
    /// How many handoffs have begun, which numbers each one. Used only under `phase`'s lock.
    handoffs: AtomicU64,
}

#[derive(Default)]
enum Phase {
    /// The app stays.
    #[default]
    Running,
    /// A handoff is under way and has started no successor yet.
    HandingOff { handoff: u64 },
    /// The handoff's successor is starting: the app goes if it comes up and stays if it does not.
    SuccessorStarting { handoff: u64, successor: Successor },
    /// The app is going and the successor takes over, unless [`LaunchIntake::leave`] or
    /// [`LaunchIntake::finish_exit`] ends it.
    HandedOff(Successor),
    /// A person chose Exit and it has not ended.
    Exiting { reopened: bool },
    /// The app is going and nothing takes over. Final.
    Leaving,
}

impl LaunchIntake {
    /// The phase is valid whatever panicked under the lock, so a poisoned lock is as good as any.
    fn phase(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers one launch. `take` queues the launch's window work, and its answer is the launch's; it runs under the
    /// intake's lock, so it must neither block nor call the intake. Waits while a handoff or an exit is under way.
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
                Phase::HandingOff { .. } => phase = wait(phase),
                Phase::SuccessorStarting { .. } => phase = wait(phase),
                Phase::Exiting { .. } => phase = wait(phase),
            }
        }
    }

    /// The app was told to exit: from here on every launch is declined and no successor is started, and a successor
    /// already started is gone when this returns. Call it before the first step of an exit that cannot fail. The exit
    /// that completes a handoff does not call it.
    pub fn leave(&self) {
        self.finish_exit();
    }

    /// A person chose Exit, which can still fail: call [`finish_exit`](Self::finish_exit) or
    /// [`abort_exit`](Self::abort_exit) when it has ended. Until then launches wait and no handoff begins or goes on. A
    /// successor still starting is gone when this returns; one already handed over to stays, since this app goes either
    /// way. Changes nothing if the app is already leaving or exiting.
    pub fn begin_exit(&self) {
        let mut phase = self.phase();
        match std::mem::replace(&mut *phase, Phase::Exiting { reopened: false }) {
            Phase::Running => {}
            Phase::HandingOff { .. } => {}
            // Under the lock, as in `finish_exit`.
            Phase::SuccessorStarting { successor, .. } => successor.end(),
            left @ Phase::HandedOff(_) => *phase = left,
            left @ Phase::Exiting { .. } => *phase = left,
            left @ Phase::Leaving => *phase = left,
        }
    }

    /// The exit failed and the app stays. `Yes` if a reopen was remembered: the caller acts on it. Changes nothing, and
    /// answers `No`, unless an exit is under way.
    pub fn abort_exit(&self) -> Reopened {
        let mut phase = self.phase();
        match *phase {
            Phase::Exiting { reopened } => {
                *phase = Phase::Running;
                self.changed.notify_all();
                Reopened::from(reopened)
            }
            Phase::Running => Reopened::No,
            Phase::HandingOff { .. } => Reopened::No,
            Phase::SuccessorStarting { .. } => Reopened::No,
            Phase::HandedOff(_) => Reopened::No,
            Phase::Leaving => Reopened::No,
        }
    }

    /// The app goes, as [`leave`](Self::leave) says. `Yes` if a reopen was remembered during the exit: nothing else
    /// will act on it, so the caller starts a successor.
    pub fn finish_exit(&self) -> Reopened {
        let mut phase = self.phase();
        let left = std::mem::replace(&mut *phase, Phase::Leaving);
        self.changed.notify_all();
        match left {
            // Under the lock: whoever sees `Leaving` may end the process, and the successor must be gone by then.
            Phase::SuccessorStarting { successor, .. } => successor.end(),
            Phase::HandedOff(successor) => successor.end(),
            Phase::Exiting { reopened } => return Reopened::from(reopened),
            Phase::Running => {}
            Phase::HandingOff { .. } => {}
            Phase::Leaving => {}
        }
        Reopened::No
    }

    /// What a macOS reopen does. It starts no process, so one made during an exit is remembered for the exit's end to
    /// report.
    pub fn reopen(&self) -> ReopenStep {
        match &mut *self.phase() {
            Phase::Running => ReopenStep::Open,
            Phase::Exiting { reopened } => {
                *reopened = true;
                ReopenStep::Remembered
            }
            Phase::HandingOff { .. } => ReopenStep::Ignored,
            Phase::SuccessorStarting { .. } => ReopenStep::Ignored,
            Phase::HandedOff(_) => ReopenStep::Ignored,
            Phase::Leaving => ReopenStep::Ignored,
        }
    }

    /// Makes launches wait until the handoff ends. `None` if the app is leaving, exiting or already handing off.
    pub fn begin_handoff(&self) -> Option<Handoff<'_>> {
        let mut phase = self.phase();
        match *phase {
            Phase::Running => {
                let number = self.handoffs.fetch_add(1, Ordering::Relaxed);
                *phase = Phase::HandingOff { handoff: number };
                Some(Handoff { intake: self, number })
            }
            Phase::HandingOff { .. } => None,
            Phase::SuccessorStarting { .. } => None,
            Phase::HandedOff(_) => None,
            Phase::Exiting { .. } => None,
            Phase::Leaving => None,
        }
    }
}

/// What the caller of [`LaunchIntake::reopen`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReopenStep {
    /// Open the dashboard.
    Open,
    /// Nothing now: the exit's end reports it.
    Remembered,
    /// Nothing: the app is leaving or handing off.
    Ignored,
}

/// Whether a reopen was remembered during an exit that has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reopened {
    No,
    Yes,
}

impl From<bool> for Reopened {
    fn from(reopened: bool) -> Self {
        if reopened {
            Reopened::Yes
        } else {
            Reopened::No
        }
    }
}

/// A version handoff under way. Dropped before [`complete`](Self::complete), it failed: its successor is ended, and
/// the app takes launches again. An exit overtakes it for good: from then on it starts, completes and changes nothing,
/// also after [`LaunchIntake::abort_exit`].
#[must_use]
pub struct Handoff<'a> {
    intake: &'a LaunchIntake,
    number: u64,
}

impl Handoff<'_> {
    /// Starts the successor, unless an exit has overtaken the handoff. `spawn` runs under the intake's lock, so an exit
    /// comes either before it, or after the successor is there to be ended.
    ///
    /// Returns what `spawn` returned beside the successor. Call it once.
    pub fn start<R>(&self, spawn: impl FnOnce() -> io::Result<(Successor, R)>) -> io::Result<R> {
        let mut phase = self.intake.phase();
        match *phase {
            Phase::HandingOff { handoff } if handoff == self.number => {
                let (successor, rest) = spawn()?;
                *phase = Phase::SuccessorStarting { handoff, successor };
                Ok(rest)
            }
            _ => Err(told_to_exit()),
        }
    }

    /// The successor is up: the app goes, and its exit leaves the successor running. Fails if an exit has overtaken the
    /// handoff, which ended the successor.
    pub fn complete(self) -> io::Result<()> {
        let mut phase = self.intake.phase();
        match std::mem::replace(&mut *phase, Phase::Leaving) {
            Phase::SuccessorStarting { handoff, successor } if handoff == self.number => {
                *phase = Phase::HandedOff(successor);
                self.intake.changed.notify_all();
                Ok(())
            }
            left => {
                *phase = left;
                Err(told_to_exit())
            }
        }
    }
}

impl Drop for Handoff<'_> {
    fn drop(&mut self) {
        let mut phase = self.intake.phase();
        match std::mem::take(&mut *phase) {
            Phase::HandingOff { handoff } if handoff == self.number => {}
            // Under the lock, as in `finish_exit`.
            Phase::SuccessorStarting { handoff, successor } if handoff == self.number => successor.end(),
            // Completed or overtaken: the phase is no longer this handoff's to change.
            left => *phase = left,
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
