//! Whether the running app takes a launch forwarded to it, and what takes over when it goes.
//!
//! One lock orders every forwarded launch against the app's exit and against a version handoff, so a launch is either
//! taken by an app that stays (or whose successor learns of it), declined, or left without an answer by the end of the
//! process, which declines it too. A taken launch is dropped in one case: an exit that cannot fail
//! ([`LaunchIntake::leave`]) overtakes the exit that took it, and nothing is to start after that one. The same lock
//! orders the exit against the handoff's successor, so an app that was told to exit does not come back.
//!
//! An exit a person chose can fail and leave the app running, so until it ends the app neither acts on a launch nor
//! declines it: the launch is taken and remembered, as a macOS reopen is, and the exit's end answers what was asked.
//! Its process must not wait, since the exit waits for every `hole` process to end. Nor is a launch declined once a
//! handoff has succeeded: it would then wait for this process's lock, where an exit cannot reach it.
//!
//! [`LaunchIntake::may_end`] alone decides whether the process may end. An exit asked of the event loop must be
//! prevented while it is false: a handoff asks for one once it has completed, and an exit a person chose may have
//! overtaken the handoff since, and may even have failed.

use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use super::Forward;
use crate::relaunch::Successor;

/// The app's answer to forwarded launches. Tauri-managed.
#[derive(Default)]
pub struct LaunchIntake {
    state: Mutex<State>,
    /// Notified when the phase changes.
    changed: Condvar,
}

#[derive(Default)]
struct State {
    phase: Phase,
    /// How many handoffs have begun, which numbers each one.
    handoffs: u64,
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
    /// The app is going and the successor takes over, unless an exit ends it.
    HandedOff(Successor),
    /// A person chose Exit and it has not ended. `asked` is what launches and reopens have asked for since.
    Exiting { asked: Option<LaunchKind> },
    /// The app is going and nothing takes over. Final.
    Leaving,
}

impl LaunchIntake {
    /// The state is valid whatever panicked under the lock, so a poisoned lock is as good as any.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers one launch of `kind`. `take` queues the launch's window work, and its answer is the launch's; it runs
    /// under the intake's lock, so it must neither block nor call the intake. Waits while a handoff is under way, and
    /// after it has succeeded until an exit comes or the process ends. During an exit `take` does not run: the launch
    /// is taken and remembered.
    pub fn admit(&self, kind: LaunchKind, take: impl FnOnce() -> Forward) -> Forward {
        self.admit_with(kind, take, |state| {
            self.changed.wait(state).unwrap_or_else(PoisonError::into_inner)
        })
    }

    /// [`admit`](Self::admit) with the wait for a change of the phase handed in.
    fn admit_with<'a>(
        &'a self,
        kind: LaunchKind,
        take: impl FnOnce() -> Forward,
        wait: impl Fn(MutexGuard<'a, State>) -> MutexGuard<'a, State>,
    ) -> Forward {
        let mut state = self.state();
        loop {
            match &mut state.phase {
                Phase::Running => return take(),
                Phase::Leaving => return Forward::Declined,
                Phase::HandingOff { .. } => state = wait(state),
                Phase::SuccessorStarting { .. } => state = wait(state),
                Phase::HandedOff(_) => state = wait(state),
                Phase::Exiting { asked } => {
                    remember(asked, kind);
                    return Forward::Taken;
                }
            }
        }
    }

    /// [`finish_exit`](Self::finish_exit), dropping what was remembered. Call it before the first step of an exit that
    /// cannot fail; the exit that completes a handoff does not call it.
    pub fn leave(&self) {
        if let Some(dropped) = self.finish_exit() {
            tracing::debug!(?dropped, "the app is going: what was asked during its exit is dropped");
        }
    }

    /// A person chose Exit, which can still fail: call [`finish_exit`](Self::finish_exit) or
    /// [`abort_exit`](Self::abort_exit) when it has ended. Until then launches and reopens are remembered, and no
    /// handoff begins or goes on. A successor, still starting or already handed over to, is gone when this returns,
    /// unless ending it failed, which is logged: the exit would wait for its process. Changes nothing if the app is
    /// already leaving or exiting.
    pub fn begin_exit(&self) {
        let mut state = self.state();
        match std::mem::replace(&mut state.phase, Phase::Exiting { asked: None }) {
            Phase::Running => {}
            Phase::HandingOff { .. } => {}
            // Under the lock, as in `finish_exit`.
            Phase::SuccessorStarting { successor, .. } => successor.end(),
            Phase::HandedOff(successor) => successor.end(),
            exiting @ Phase::Exiting { .. } => state.phase = exiting,
            Phase::Leaving => state.phase = Phase::Leaving,
        }
        // A launch waiting for a handoff is now one made during an exit.
        self.changed.notify_all();
    }

    /// The exit that [`begin_exit`](Self::begin_exit) began has failed and the app stays. Answers what was asked during
    /// it, for the caller to act on. If the app has started to leave since, it still leaves, and the answer is `None`.
    ///
    /// Panics if no exit is under way: each exit ends once.
    #[must_use = "the launches it answers for have their ack, and nothing else acts on them"]
    pub fn abort_exit(&self) -> Option<LaunchKind> {
        let mut state = self.state();
        match state.phase {
            Phase::Exiting { asked } => {
                state.phase = Phase::Running;
                asked
            }
            Phase::Leaving => None,
            Phase::Running => unreachable!("an exit ends once, and none is under way"),
            Phase::HandingOff { .. } => unreachable!("no handoff begins during an exit"),
            Phase::SuccessorStarting { .. } => unreachable!("no successor starts during an exit"),
            Phase::HandedOff(_) => unreachable!("no handoff completes during an exit"),
        }
    }

    /// The app goes: from here on every launch is declined and no successor is started, and a successor already started
    /// is gone when this returns, unless ending it failed, which is logged. Answers what was asked during the exit:
    /// nothing else will act on it, so the caller starts a successor of that kind.
    #[must_use = "the launches it answers for have their ack, and nothing else acts on them"]
    pub fn finish_exit(&self) -> Option<LaunchKind> {
        let mut state = self.state();
        let left = std::mem::replace(&mut state.phase, Phase::Leaving);
        self.changed.notify_all();
        match left {
            // Under the lock: whoever sees `Leaving` may end the process, and the successor's end comes first.
            Phase::SuccessorStarting { successor, .. } => successor.end(),
            Phase::HandedOff(successor) => successor.end(),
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
        match &mut self.state().phase {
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
        match self.state().phase {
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
        let mut state = self.state();
        match state.phase {
            Phase::Running => {
                let number = state.handoffs;
                state.handoffs += 1;
                state.phase = Phase::HandingOff { handoff: number };
                Some(Handoff(HandoffTurn { intake: self, number }))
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

/// A version handoff under way that has started no successor. Dropped, it failed: the app takes launches again.
///
/// An exit overtakes a handoff for good: from then on it starts, completes and changes nothing, also after
/// [`LaunchIntake::abort_exit`].
#[must_use]
pub struct Handoff<'a>(HandoffTurn<'a>);

impl<'a> Handoff<'a> {
    /// Starts the successor, unless an exit has overtaken the handoff. `spawn` runs under the intake's lock, so an exit
    /// comes either before it, or after the successor is there to be ended.
    ///
    /// Returns what `spawn` returned beside the successor. After an error the handoff has failed.
    pub fn start<R>(self, spawn: impl FnOnce() -> io::Result<(Successor, R)>) -> io::Result<(StartedHandoff<'a>, R)> {
        let own = self.0.number;
        let mut state = self.0.intake.state();
        match state.phase {
            Phase::HandingOff { handoff } if handoff == own => {
                let (successor, rest) = spawn()?;
                state.phase = Phase::SuccessorStarting { handoff, successor };
                drop(state);
                Ok((StartedHandoff(self.0), rest))
            }
            Phase::SuccessorStarting { handoff, .. } if handoff == own => unreachable!("a handoff starts once"),
            // An exit has overtaken this handoff. If it failed, the app runs, or another handoff has begun since.
            Phase::Exiting { .. } => Err(told_to_exit()),
            Phase::Leaving => Err(told_to_exit()),
            Phase::Running => Err(told_to_exit()),
            Phase::HandingOff { .. } => Err(told_to_exit()),
            Phase::SuccessorStarting { .. } => Err(told_to_exit()),
            Phase::HandedOff(_) => Err(told_to_exit()),
        }
    }
}

/// A version handoff whose successor is starting. Dropped before [`complete`](Self::complete), it failed: its successor
/// is ended, and the app takes launches again. An exit overtakes it as it does a [`Handoff`].
#[must_use]
pub struct StartedHandoff<'a>(HandoffTurn<'a>);

impl StartedHandoff<'_> {
    /// The successor is up: the app goes, and its exit leaves the successor running. Fails if an exit has overtaken the
    /// handoff, which ended the successor. An exit may still overtake it after this has succeeded.
    pub fn complete(self) -> io::Result<()> {
        let own = self.0.number;
        let mut state = self.0.intake.state();
        state.phase = match std::mem::take(&mut state.phase) {
            Phase::SuccessorStarting { handoff, successor } if handoff == own => {
                state.phase = Phase::HandedOff(successor);
                return Ok(());
            }
            Phase::HandingOff { handoff } if handoff == own => unreachable!("only a started handoff completes"),
            // Overtaken, as in `Handoff::start`.
            exiting @ Phase::Exiting { .. } => exiting,
            Phase::Leaving => Phase::Leaving,
            Phase::Running => Phase::Running,
            others @ Phase::HandingOff { .. } => others,
            others @ Phase::SuccessorStarting { .. } => others,
            others @ Phase::HandedOff(_) => others,
        };
        Err(told_to_exit())
    }
}

/// One handoff's hold on the phase. Dropped, it ends what the handoff has not completed.
struct HandoffTurn<'a> {
    intake: &'a LaunchIntake,
    number: u64,
}

impl Drop for HandoffTurn<'_> {
    fn drop(&mut self) {
        let mut state = self.intake.state();
        state.phase = match std::mem::take(&mut state.phase) {
            Phase::HandingOff { handoff } if handoff == self.number => Phase::Running,
            Phase::SuccessorStarting { handoff, successor } if handoff == self.number => {
                // Under the lock, as in `finish_exit`.
                successor.end();
                Phase::Running
            }
            // Completed by this handoff, or by another one.
            handed_off @ Phase::HandedOff(_) => handed_off,
            // Overtaken, as in `Handoff::start`.
            exiting @ Phase::Exiting { .. } => exiting,
            Phase::Leaving => Phase::Leaving,
            Phase::Running => Phase::Running,
            others @ Phase::HandingOff { .. } => others,
            others @ Phase::SuccessorStarting { .. } => others,
        };
        self.intake.changed.notify_all();
    }
}

fn told_to_exit() -> io::Error {
    io::Error::other("the app was told to exit")
}

#[cfg(test)]
#[path = "intake_tests.rs"]
mod intake_tests;
