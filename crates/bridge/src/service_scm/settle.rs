//! The stop wait as a loop over queries. Every decision is taken on a look at
//! the service, and every sleep is an arm taken before the act it waits for, or
//! an arm followed by a confirming look.
//!
//! `NotifyServiceStatusChangeW` queues its callback at once if the service is
//! already in a requested state, and otherwise "the next time the service
//! enters the requested state", never for a state it merely stays in
//! ([Remarks](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-notifyservicestatuschangew#remarks)).
//! So an arm that excludes the state the service is in can miss a restart
//! that completes before the arm. Two rules close that, whatever the start
//! type is:
//!
//! - **A wait for the SCM's reaction to our own act arms before the act.** The
//!   Stop's effect, a state entry after the arm, then queues the callback
//!   whether the service stays down or is restarted at once.
//! - **A wait for the SCM's own transition arms, looks again, and sleeps only
//!   if that look still asks for the same wait.** A restart that completed
//!   between the first look and the arm leaves a RUNNING instance in a state
//!   the arm excludes; the second look finds it and the loop stops it instead.
//!
//! Neither rule makes STOPPED final: a restart the SCM queued can land after
//! the last look. A caller that needs the stop final disables the start type
//! and restart-on-failure first, as the retirement and the update cutover do.

use std::io;

use tracing::{info, warn};

use super::call_error::service_gone;
use super::hold::{Look, ProcessFate, Refusal, Refusals};
use super::scan::ScanFinding;
use super::Observed;

/// What the stop wait does on a look at the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleStep {
    /// The SCM says STOPPED and nothing held is alive: scan for processes that
    /// carry the service's token, and settle only on a scan that finds nothing.
    Quiescent,
    /// RUNNING over a process that takes a Stop.
    SendStop,
    /// STOPPED with a held process still alive: wait for it to exit.
    AwaitHeldExit,
    /// Wait for the service to leave this state.
    AwaitChange(Observed),
}

impl Look {
    /// The one decision of the stop wait, from the state the look read and
    /// the process it names.
    ///
    /// A Stop goes out only into RUNNING, the one state that takes it, and
    /// only over a process that has not exited. In the pending states the
    /// process id is documented "may not be valid" and in STOPPED "never
    /// valid" ([`QueryServiceStatusEx`, Remarks](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex#remarks)),
    /// so no fate is trusted there: they are left by the SCM's own
    /// transition, even with a live hold (a hold that outlives STOPPED is
    /// then waited out). STOPPED is final only with nothing held alive.
    pub fn settle_step(self) -> SettleStep {
        match self.observed {
            Observed::Running => match self.fate {
                ProcessFate::Unheld => SettleStep::SendStop,
                ProcessFate::Alive => SettleStep::SendStop,
                // The process is gone and the status lags: the SCM catches up.
                ProcessFate::Exited => SettleStep::AwaitChange(Observed::Running),
            },
            Observed::StartPending => SettleStep::AwaitChange(Observed::StartPending),
            Observed::StopPending => SettleStep::AwaitChange(Observed::StopPending),
            Observed::Stopped => {
                if self.held_alive {
                    SettleStep::AwaitHeldExit
                } else {
                    SettleStep::Quiescent
                }
            }
        }
    }
}

impl Look {
    /// Whether the look shows that the process the service ran is gone, though
    /// the SCM's state still says otherwise: the one it named has exited, or
    /// it named none and every process shown before has.
    fn shows_its_processes_gone(self) -> bool {
        match self.fate {
            ProcessFate::Exited => true,
            ProcessFate::Alive => false,
            ProcessFate::Unheld => self.ever_held,
        }
    }
}

impl SettleStep {
    /// Whether the wait is over on a look that decides this step, once the
    /// scan has run.
    pub fn ends_the_wait(self) -> bool {
        match self {
            SettleStep::Quiescent => true,
            SettleStep::SendStop => false,
            SettleStep::AwaitHeldExit => false,
            SettleStep::AwaitChange(_) => false,
        }
    }

    /// Whether a Stop sent now would be taken, which is what makes a refusal
    /// of one a failure instead of a race lost to the service's own exit.
    pub fn is_a_stop_the_service_takes(self) -> bool {
        match self {
            SettleStep::Quiescent => false,
            SettleStep::SendStop => true,
            SettleStep::AwaitHeldExit => false,
            SettleStep::AwaitChange(_) => false,
        }
    }
}

/// What an accepted Stop is followed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopWait {
    /// The held process exits. Its handle keeps its id from being reused, so
    /// nothing needs arming.
    HeldProcess,
    /// The SCM reports the service leaving RUNNING, armed before the Stop.
    StatusChange,
}

impl ProcessFate {
    /// What follows an accepted Stop to a process with this fate. Without a
    /// live held process, the SCM's transition is the only event there is.
    pub fn wait_after_stop(self) -> StopWait {
        match self {
            ProcessFate::Alive => StopWait::HeldProcess,
            ProcessFate::Unheld => StopWait::StatusChange,
            ProcessFate::Exited => StopWait::StatusChange,
        }
    }
}

/// How often, in milliseconds, a wait on the held processes asks the SCM again
/// while the service is not STOPPED, with or without a process held. The SCM
/// sends a service marked for deletion no notification, and no process exit
/// says its state moved, so this only paces re-queries of an SCM that sends
/// nothing. Nothing is concluded from its expiry, a wake with nothing changed
/// waits again, and the loop ends only on a state a query reads.
pub const SCM_REQUERY_MILLIS: u32 = 2_000;

/// How the wait on the held processes goes. Every wait covers every held process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitWait {
    /// The SCM has not reported STOPPED, so nothing is ended: the service's own
    /// process is on its way down, and a process only a scan found may be a live
    /// bridge's plugin still being torn down or a SID-carrying stranger that took
    /// a stale id, which only the SCM's STOPPED tells apart. The wait wakes every
    /// [`SCM_REQUERY_MILLIS`] for a fresh look at the SCM.
    OnTheirOwn,
    /// The SCM reports STOPPED, or there is no service (the pass over an image's
    /// processes). An orphan (for a service, a plugin left by a crashed bridge, a
    /// cutover child left suspended, or a process held only on an id the SCM
    /// named in a pending state, which a SID-carrying stranger may have taken;
    /// for an image, every process running it) is terminated, or it would be
    /// waited on for ever (for a service, while the machine-wide lock is held;
    /// the service is Disabled, so nothing starts another). One whose exit
    /// cannot be read is ended all the same, and one already going away is
    /// waited on like one that was ended. One that refuses its end is waited on
    /// no more, spares no other, and is reported once the wait is over if the
    /// last scan did not see it exit ([`ProcessHolds::take_refusals`](super::hold::ProcessHolds::take_refusals)).
    /// The service's own process, named in a state whose id is valid, is waited
    /// on with no bound, as before STOPPED. Then every held process is waited
    /// on, with no wake: STOPPED is the state, and only an exit is left to wait
    /// for.
    TerminateOrphansThenWait,
}

impl ExitWait {
    /// Whether a wait of this kind terminates the orphans before it waits.
    pub fn terminates_orphans(self) -> bool {
        match self {
            ExitWait::OnTheirOwn => false,
            ExitWait::TerminateOrphansThenWait => true,
        }
    }

    /// How many milliseconds a wait of this kind blocks before it wakes for a
    /// fresh look at the SCM; `None` blocks until every process has exited.
    pub fn requery_millis(self) -> Option<u32> {
        match self {
            ExitWait::OnTheirOwn => Some(SCM_REQUERY_MILLIS),
            ExitWait::TerminateOrphansThenWait => None,
        }
    }
}

impl Look {
    /// How to wait on the held processes after this look: the one place that
    /// says when a held process is terminated instead of waited for.
    pub fn exit_wait(self) -> ExitWait {
        match self.observed {
            Observed::Running => ExitWait::OnTheirOwn,
            Observed::StartPending => ExitWait::OnTheirOwn,
            Observed::StopPending => ExitWait::OnTheirOwn,
            Observed::Stopped => ExitWait::TerminateOrphansThenWait,
        }
    }
}

/// What the stop wait does to the service and waits on, behind a seam so the
/// loop is testable without an SCM.
pub trait StopActor {
    /// Look at the service: one query for its state and process id, and the
    /// hold of the process it names (open, then confirm). Never waits.
    fn observe(&mut self) -> io::Result<Look>;
    /// Arm a notification for every state but `from`, on handles opened for
    /// this arm. Fails with the SCM's refusal if the service is marked for
    /// deletion.
    fn arm_leaving(&mut self, from: Observed) -> io::Result<()>;
    /// Send `ControlService(STOP)`.
    fn control_stop(&mut self) -> io::Result<()>;
    /// Sleep until the armed notification fires.
    fn await_callback(&mut self) -> io::Result<()>;
    /// Wait on the held processes as `wait` says: until every one has exited, or
    /// until [`ExitWait::requery_millis`] has passed; with nothing held, an
    /// interval waits that long and no interval returns at once. A return says
    /// neither: a wake proves nothing about the processes or the SCM, so the
    /// caller looks.
    fn await_held_exits(&mut self, wait: ExitWait) -> io::Result<()>;
    /// Scan for the live processes that carry the service's token, other than
    /// the calling one, and hold them. Says what the scan itself found: only
    /// [`ScanFinding::Nothing`] lets the wait end.
    fn hold_scanned(&mut self) -> io::Result<ScanFinding>;
    /// The processes the waits could not end ([`ExitWait::TerminateOrphansThenWait`])
    /// that the last scan did not see exit, taken once the stop wait is over.
    fn take_refusals(&mut self) -> Vec<Refusal>;
}

/// Why the stop wait failed, by the act that failed, so a caller's policy per
/// step is a match on this type and not a guess from the error's text.
#[derive(Debug, thiserror::Error)]
pub enum SettleError {
    /// A look at the service failed.
    #[error("the service's state could not be read: {0}")]
    Observe(io::Error),
    /// A notification could not be armed, and the SCM's refusal does not leave
    /// the open handle answering.
    #[error("a status notification could not be armed: {0}")]
    Arm(io::Error),
    /// The service refused a Stop while still running over a process.
    #[error("the service refused the Stop: {0}")]
    Stop(io::Error),
    /// The sleep on a status notification failed.
    #[error("the wait for a status change failed: {0}")]
    AwaitChange(io::Error),
    /// The scan for processes carrying the service's token failed.
    #[error("the service's processes could not be found: {0}")]
    Scan(io::Error),
    /// The wait on a held process failed.
    #[error("a process of the service could not be awaited: {0}")]
    AwaitExit(io::Error),
    /// The wait is over, and these processes refused their end.
    #[error("processes of the service could not be ended: {0}")]
    Unended(Refusals),
}

impl SettleError {
    /// The error the act failed with, for a caller that does not tell the
    /// steps apart. The refusals have no one error: they are the error, which
    /// keeps each refusal's own reachable.
    pub fn into_io(self) -> io::Error {
        match self {
            SettleError::Observe(error) => error,
            SettleError::Arm(error) => error,
            SettleError::Stop(error) => error,
            SettleError::AwaitChange(error) => error,
            SettleError::Scan(error) => error,
            SettleError::AwaitExit(error) => error,
            unended @ SettleError::Unended(_) => io::Error::other(unended),
        }
    }
}

/// Stop the service and return once the SCM says STOPPED and a scan of its
/// own finds no process carrying the service's token alive and loses no listed
/// process ([`ScanFinding::Nothing`]). What an earlier scan held and saw exit
/// is not that: the exited process may have started a child after the listing.
///
/// Every iteration ends in a real event (a process exit, an SCM notification)
/// or in a state a query read; nothing is retried on a count, and no wake of a
/// wait is taken for an answer. A Stop the service refuses is an error only if
/// the look that follows still finds it RUNNING over a process.
///
/// A service marked for deletion refuses every arm, and the SCM sends it no
/// notification. The handle already open still queries and takes a Stop, so the
/// loop goes on without arming: it holds the processes the scan finds and waits
/// on all of them, and each time that wait exits or wakes
/// ([`SCM_REQUERY_MILLIS`]) it looks at the SCM again. Nothing is ended before
/// the SCM reports STOPPED. With no process ever shown, the wait is one such
/// interval with nothing held, then a look; the loop ends only on a state a
/// look reads.
///
/// An orphan that refuses its end does not stop the wait: the rest is waited
/// out as above, and the refusals of those the last scan did not see exit then fail it
/// ([`SettleError::Unended`]).
pub fn settle_stopped<A: StopActor>(actor: &mut A) -> Result<(), SettleError> {
    settle_until_stopped(actor)?;
    let refusals = actor.take_refusals();
    if refusals.is_empty() {
        return Ok(());
    }
    Err(SettleError::Unended(Refusals(refusals)))
}

/// [`settle_stopped`], but for the refusals.
fn settle_until_stopped<A: StopActor>(actor: &mut A) -> Result<(), SettleError> {
    let mut settle = Settle { actor, refused: false };
    let mut look = settle.observe()?;
    loop {
        let step = look.settle_step();
        let next = match step {
            SettleStep::Quiescent => {
                let finding = settle.hold_scanned()?;
                look = settle.observe()?;
                if finding.ends_the_wait() && look.settle_step().ends_the_wait() {
                    info!("stop wait: the service is stopped and no process of it is left");
                    return Ok(());
                }
                Next::Look(look)
            }
            SettleStep::SendStop => settle.stop(look)?,
            SettleStep::AwaitHeldExit => {
                info!(?look, "stop wait: waiting for a process held past STOPPED");
                settle.await_exits_then_look(look.exit_wait())?
            }
            SettleStep::AwaitChange(_) => settle.await_change(step)?,
        };
        match next {
            Next::Look(again) => look = again,
            Next::Settled => return Ok(()),
        }
    }
}

/// Where a step leaves the loop.
enum Next {
    /// On this look.
    Look(Look),
    /// Settled without a STOPPED look: the service is marked for deletion, so
    /// the SCM cannot be asked again, and every process it showed has exited.
    Settled,
}

struct Settle<'a, A> {
    actor: &'a mut A,
    /// The SCM refused an arm because the service is marked for deletion; no
    /// arm is tried once it is set.
    refused: bool,
}

impl<A: StopActor> Settle<'_, A> {
    fn observe(&mut self) -> Result<Look, SettleError> {
        self.actor.observe().map_err(SettleError::Observe)
    }

    fn hold_scanned(&mut self) -> Result<ScanFinding, SettleError> {
        self.actor.hold_scanned().map_err(SettleError::Scan)
    }

    /// Wait on the held processes as `wait` says, then look. An exit and a wake
    /// end alike: neither says what state the SCM is in.
    fn await_exits_then_look(&mut self, wait: ExitWait) -> Result<Next, SettleError> {
        self.actor.await_held_exits(wait).map_err(SettleError::AwaitExit)?;
        Ok(Next::Look(self.observe()?))
    }

    fn await_callback(&mut self) -> Result<(), SettleError> {
        self.actor.await_callback().map_err(SettleError::AwaitChange)
    }

    /// Arm leaving `from`. `Ok(false)` means the SCM refused because the
    /// service is marked for deletion, whose open handle still carries on.
    fn arm_leaving(&mut self, from: Observed) -> Result<bool, SettleError> {
        if self.refused {
            return Ok(false);
        }
        match self.actor.arm_leaving(from) {
            Ok(()) => Ok(true),
            Err(error) => match service_gone(&error) {
                Some(gone) if gone.answers_through_an_open_handle() => {
                    warn!(
                        error = &error as &dyn std::error::Error,
                        ?gone,
                        "the SCM refused an arm; waiting on the service's processes instead"
                    );
                    self.refused = true;
                    Ok(false)
                }
                Some(_) | None => Err(SettleError::Arm(error)),
            },
        }
    }

    /// Send the Stop `look` calls for and wait out its effect.
    fn stop(&mut self, look: Look) -> Result<Next, SettleError> {
        let wait = look.fate.wait_after_stop();
        let armed = match wait {
            StopWait::HeldProcess => false,
            // Before the Stop: its effect must be a state entry after the arm.
            StopWait::StatusChange => self.arm_leaving(look.observed)?,
        };
        info!(?look, "stop wait: sending Stop");
        if let Err(refused) = self.actor.control_stop() {
            let again = self.observe()?;
            if again.settle_step().is_a_stop_the_service_takes() {
                return Err(SettleError::Stop(refused));
            }
            info!(
                ?again,
                error = &refused as &dyn std::error::Error,
                "stop wait: the Stop was refused, but the service is no longer running"
            );
            return Ok(Next::Look(again));
        }
        match wait {
            StopWait::HeldProcess => return self.await_exits_then_look(look.exit_wait()),
            StopWait::StatusChange if armed => self.await_callback()?,
            StopWait::StatusChange => return self.without_arm(),
        }
        Ok(Next::Look(self.observe()?))
    }

    /// Wait for the service to leave the state `step` names.
    fn await_change(&mut self, step: SettleStep) -> Result<Next, SettleError> {
        let SettleStep::AwaitChange(from) = step else {
            unreachable!("only a wait to leave a state is asked to await it: {step:?}")
        };
        if !self.arm_leaving(from)? {
            return self.without_arm();
        }
        let again = self.observe()?;
        // Not the same wait any more: the arm's mask does not cover where the
        // service is. Closing its handle cancels it.
        if again.settle_step() != step {
            return Ok(Next::Look(again));
        }
        info!(?again, "stop wait: waiting for the service to leave its state");
        self.await_callback()?;
        Ok(Next::Look(self.observe()?))
    }

    /// What the loop does where it would have armed and cannot: hold what the
    /// scan finds and wait on every held process ([`ExitWait`]), then look at
    /// the SCM again, whether the wait ended or woke. With nothing alive and the
    /// SCM's state still lagging, a scan that finds nothing settles the wait if
    /// the look shows the service's processes gone ([`Look::shows_its_processes_gone`]).
    /// A scan that finds something, or loses a listed process, scans again. With
    /// no process ever shown there is nothing to block on, so the wait is one
    /// [`SCM_REQUERY_MILLIS`] interval with nothing held, and the look after it
    /// is what decides.
    fn without_arm(&mut self) -> Result<Next, SettleError> {
        let finding = self.hold_scanned()?;
        let look = self.observe()?;
        if look.held_alive {
            return self.await_exits_then_look(look.exit_wait());
        }
        if look.settle_step().ends_the_wait() {
            return Ok(Next::Look(look));
        }
        if !finding.ends_the_wait() {
            return Ok(Next::Look(look));
        }
        if look.shows_its_processes_gone() {
            info!(
                ?look,
                "stop wait: every process of the service has exited and none else carries the token"
            );
            return Ok(Next::Settled);
        }
        self.await_exits_then_look(look.exit_wait())
    }
}

#[cfg(test)]
#[path = "settle_tests.rs"]
mod settle_tests;
