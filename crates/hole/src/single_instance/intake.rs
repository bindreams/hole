//! Whether the running app takes a launch forwarded to it, and what takes over when it goes.
//!
//! One lock orders every forwarded launch against the app's exit and against a version handoff, so a launch is either
//! taken by an app that stays (or whose successor learns of it), declined, or left without an answer by the end of the
//! process, which declines it too. It is never taken and lost. The same lock orders the exit against the handoff's
//! successor, so an app that was told to exit does not come back.
//!
//! An exit a person chose can fail and leave the app running, so until it ends the app neither acts on a launch nor
//! declines it: the launch is taken and remembered, as a macOS reopen is, and the exit's end answers what was asked.
//! Its process must not wait, since the exit waits for every `hole` process to end. For the same reason a launch is not
//! declined once a handoff has succeeded: it would wait for this process with no way to be told of an exit, so it goes
//! on waiting for the intake. [`LaunchIntake::leave`] drops what was remembered: after it nothing is to start.
//!
//! [`LaunchIntake::may_end`] alone decides whether the process may end. An exit asked of the event loop must be
//! prevented while it is false: a handoff asks for one once it has completed, and an exit a person chose may have
//! overtaken the handoff since, and may even have failed.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use super::Forward;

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
    SuccessorStarting {
        handoff: u64,
        successor: Box<dyn StartedProcess>,
    },
    /// The app is going and the successor takes over, unless [`LaunchIntake::leave`], [`LaunchIntake::begin_exit`] or
    /// [`LaunchIntake::finish_exit`] ends it.
    HandedOff(Box<dyn StartedProcess>),
    /// A person chose Exit and it has not ended. `asked` is what launches and reopens have asked for since.
    Exiting { asked: Option<LaunchKind> },
    /// The app is going and nothing takes over. Final.
    Leaving,
}

impl LaunchIntake {
    /// The phase is valid whatever panicked under the lock, so a poisoned lock is as good as any.
    fn phase(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers one launch of `kind`. `take` queues the launch's window work, and its answer is the launch's; it runs
    /// under the intake's lock, so it must neither block nor call the intake. Waits while a handoff is under way, and
    /// after it has succeeded until an exit comes or the process ends. During an exit `take` does not run: the launch
    /// is taken and remembered.
    pub fn admit(&self, kind: LaunchKind, take: impl FnOnce() -> Forward) -> Forward {
        self.admit_with(kind, take, |phase| {
            self.changed.wait(phase).unwrap_or_else(PoisonError::into_inner)
        })
    }

    /// [`admit`](Self::admit) with the wait for a change of the phase handed in.
    fn admit_with<'a>(
        &'a self,
        kind: LaunchKind,
        take: impl FnOnce() -> Forward,
        wait: impl Fn(MutexGuard<'a, Phase>) -> MutexGuard<'a, Phase>,
    ) -> Forward {
        let mut phase = self.phase();
        loop {
            match &mut *phase {
                Phase::Running => return take(),
                Phase::Leaving => return Forward::Declined,
                Phase::HandingOff { .. } => phase = wait(phase),
                Phase::SuccessorStarting { .. } => phase = wait(phase),
                Phase::HandedOff(_) => phase = wait(phase),
                Phase::Exiting { asked } => {
                    remember(asked, kind);
                    return Forward::Taken;
                }
            }
        }
    }

    /// The app was told to exit: from here on every launch is declined and no successor is started, and a successor
    /// already started is gone when this returns, unless ending it failed, which is logged. What an exit under way
    /// remembered is dropped. Call it before the first step of an exit that cannot fail. The exit that completes a
    /// handoff does not call it.
    pub fn leave(&self) {
        self.finish_exit();
    }

    /// A person chose Exit, which can still fail: call [`finish_exit`](Self::finish_exit) or
    /// [`abort_exit`](Self::abort_exit) when it has ended. Until then launches and reopens are remembered, and no
    /// handoff begins or goes on. A successor, still starting or already handed over to, is gone when this returns
    /// `Ok`: the exit would wait for its process. Changes nothing if the app is already leaving or exiting.
    ///
    /// Fails if the successor could not be ended. The exit has then failed and changed nothing: the handoff goes on, or
    /// stays complete, and the exit can be tried again.
    pub fn begin_exit(&self) -> io::Result<()> {
        let mut phase = self.phase();
        match &mut *phase {
            Phase::Running => {}
            Phase::HandingOff { .. } => {}
            // Under the lock, as in `finish_exit`.
            Phase::SuccessorStarting { successor, .. } => successor.end()?,
            Phase::HandedOff(successor) => successor.end()?,
            Phase::Exiting { .. } => return Ok(()),
            Phase::Leaving => return Ok(()),
        }
        *phase = Phase::Exiting { asked: None };
        // A launch waiting for a handoff is now one made during an exit.
        self.changed.notify_all();
        Ok(())
    }

    /// The exit failed and the app stays. Answers what was asked during it, for the caller to act on. Changes nothing,
    /// and answers `None`, unless an exit is under way.
    pub fn abort_exit(&self) -> Option<LaunchKind> {
        let mut phase = self.phase();
        match *phase {
            Phase::Exiting { asked } => {
                *phase = Phase::Running;
                asked
            }
            Phase::Running => None,
            Phase::HandingOff { .. } => None,
            Phase::SuccessorStarting { .. } => None,
            Phase::HandedOff(_) => None,
            Phase::Leaving => None,
        }
    }

    /// The app goes, as [`leave`](Self::leave) says. Answers what was asked during the exit: nothing else will act on
    /// it, so the caller starts a successor of that kind.
    pub fn finish_exit(&self) -> Option<LaunchKind> {
        let mut phase = self.phase();
        let left = std::mem::replace(&mut *phase, Phase::Leaving);
        self.changed.notify_all();
        match left {
            // Under the lock: whoever sees `Leaving` may end the process, and the successor must be gone by then.
            Phase::SuccessorStarting { mut successor, .. } => end_or_log(&mut *successor),
            Phase::HandedOff(mut successor) => end_or_log(&mut *successor),
            Phase::Exiting { asked } => return asked,
            Phase::Running => {}
            Phase::HandingOff { .. } => {}
            Phase::Leaving => {}
        }
        None
    }

    /// What a macOS reopen, which asks for the dashboard, does. One made during an exit is remembered, as a launch is,
    /// for the exit's end to answer.
    pub fn reopen(&self) -> ReopenStep {
        match &mut *self.phase() {
            Phase::Running => ReopenStep::Open,
            Phase::Exiting { asked } => {
                remember(asked, LaunchKind::Dashboard);
                ReopenStep::Remembered
            }
            Phase::HandingOff { .. } => ReopenStep::Open,
            Phase::SuccessorStarting { .. } => ReopenStep::Open,
            Phase::HandedOff(_) => ReopenStep::Ignored,
            Phase::Leaving => ReopenStep::Ignored,
        }
    }

    /// Whether the process may end: a successor takes over, or nothing is to start after it.
    pub fn may_end(&self) -> bool {
        match *self.phase() {
            Phase::HandedOff(_) => true,
            Phase::Leaving => true,
            Phase::Running => false,
            Phase::HandingOff { .. } => false,
            Phase::SuccessorStarting { .. } => false,
            Phase::Exiting { .. } => false,
        }
    }

    /// Makes launches wait until the handoff fails, an exit overtakes it or the process ends. `None` if the app is
    /// leaving, exiting or already handing off.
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

/// The process a handoff starts to take over from this one, for the intake to end.
pub trait StartedProcess: Send {
    /// Ends the process and returns once it is gone. One that has already ended is no error. After an error the process
    /// may still run, and `end` can be called again.
    fn end(&mut self) -> io::Result<()>;
}

/// [`StartedProcess::end`] where the app goes on whether or not the successor is gone.
fn end_or_log(successor: &mut dyn StartedProcess) {
    if let Err(e) = successor.end() {
        tracing::error!(
            error = &e as &dyn std::error::Error,
            "relaunch: could not end the successor; Hole starts again after this app exits"
        );
    }
}

/// What the caller of [`LaunchIntake::reopen`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReopenStep {
    /// Open the dashboard.
    Open,
    /// Nothing now: the exit's end answers it.
    Remembered,
    /// Nothing: the app is going.
    Ignored,
}

/// What a launch or a reopen asks the app to show. Ordered: of several asked during one exit, the greatest stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LaunchKind {
    /// The tray only.
    Quiet,
    /// The tray and the dashboard.
    Dashboard,
}

/// Adds `kind` to what was asked during an exit.
fn remember(asked: &mut Option<LaunchKind>, kind: LaunchKind) {
    *asked = (*asked).max(Some(kind));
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
    pub fn start<S: StartedProcess + 'static, R>(&self, spawn: impl FnOnce() -> io::Result<(S, R)>) -> io::Result<R> {
        let mut phase = self.intake.phase();
        match *phase {
            Phase::HandingOff { handoff } if handoff == self.number => {
                let (successor, rest) = spawn()?;
                *phase = Phase::SuccessorStarting {
                    handoff,
                    successor: Box::new(successor),
                };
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
            Phase::SuccessorStarting { handoff, mut successor } if handoff == self.number => {
                end_or_log(&mut *successor)
            }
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
