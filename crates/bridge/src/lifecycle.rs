//! The one owner of what the bridge takes on: whether it is serving or exiting, which starts are admitted, and which apps
//! are attached.
//!
//! One lock covers all of it, so a start, an attach, an update and an Exit are ordered: each comes wholly before or
//! wholly after the others. It is a leaf lock, never held across an `.await`.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cosca::identity::Liveness;
use hole_common::protocol::{Refusal, StartError};
use hole_common::update_marker::{self, Marker};
use tokio_util::sync::CancellationToken;
use tracing::info;
use util::versioned_file::CreateOutcome;

use crate::boot_session::{self, EveryStart, SharedBootSession, TimeAsleep};

/// What the bridge is doing with its own life. A current state, never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgePhase {
    /// Normal operation.
    Serving,
    /// An Exit is tearing down. It may still fail, and then the bridge serves again.
    Exiting,
}

impl BridgePhase {
    /// Whether the bridge takes a new start, attachment, update or Exit.
    pub fn admits_work(self) -> bool {
        match self {
            BridgePhase::Serving => true,
            BridgePhase::Exiting => false,
        }
    }
}

/// The bridge takes on nothing new: an Exit is under way, or the process has been asked to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}", Refusal::Exiting.message())]
pub struct AdmissionError;

impl From<AdmissionError> for Refusal {
    fn from(_: AdmissionError) -> Self {
        Refusal::Exiting
    }
}

impl From<AdmissionError> for StartError {
    fn from(_: AdmissionError) -> Self {
        StartError::Exiting
    }
}

/// A handle to the bridge's lifecycle; clones share it.
#[derive(Clone)]
pub struct Lifecycle {
    inner: Arc<Inner>,
}

struct Inner {
    /// The process's root token: every starts token is a child of it.
    root: CancellationToken,
    state: Mutex<State>,
}

struct State {
    phase: BridgePhase,
    /// The parent of every admitted start's token.
    starts: CancellationToken,
    /// How many [`Attachment`]s are open.
    attachments: usize,
    /// Whether the update claimed last has launched its cutover.
    cutover_launched: bool,
    /// The boot in which the person gives their commands.
    boot: SharedBootSession,
    /// When a person's latest command was taken on, by the clock of `boot`.
    last_command: Option<TimeAsleep>,
}

impl Inner {
    /// The state is whole at every step of every critical section, so a panic inside one (in a caller's closure) does
    /// not spoil it for the rest.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state, for a caller that takes on new work.
    fn admit(&self) -> Result<MutexGuard<'_, State>, AdmissionError> {
        let state = self.lock();
        if self.root.is_cancelled() || !state.phase.admits_work() {
            return Err(AdmissionError);
        }
        Ok(state)
    }

    fn cancel_starts(&self, state: &mut State) {
        std::mem::replace(&mut state.starts, self.root.child_token()).cancel();
    }
}

impl Lifecycle {
    /// A serving bridge whose starts end with `root`, the process's root token.
    pub fn new(root: CancellationToken) -> Self {
        let state = Mutex::new(State {
            phase: BridgePhase::Serving,
            starts: root.child_token(),
            attachments: 0,
            cutover_launched: false,
            boot: Arc::new(EveryStart),
            last_command: None,
        });
        Self {
            inner: Arc::new(Inner { root, state }),
        }
    }

    /// Commands are noted by the clock of `boot` from now on, and recorded there. Called before the first can be given.
    pub fn commands_are_given_in(&self, boot: SharedBootSession) {
        self.inner.lock().boot = boot;
    }

    /// The one place that notes a person's command, for which `state` was locked.
    ///
    /// It records the boot too: a later start is then not the boot's first, which would apply the startup choice over the
    /// command. The record is written before the command is answered, and with the lock let go.
    fn note_command(&self, mut state: MutexGuard<'_, State>) {
        let boot = Arc::clone(&state.boot);
        state.last_command = Some(boot.time_asleep());
        drop(state);
        boot_session::record_if_needed(&*boot, boot.read());
    }

    /// Admits a start that a person asked for and gives it the token it must obey. Cancelling that token touches no
    /// other start.
    pub fn admit_start(&self) -> Result<CancellationToken, AdmissionError> {
        let state = self.inner.admit()?;
        let token = state.starts.child_token();
        self.note_command(state);
        Ok(token)
    }

    /// [`Self::admit_start`] for a start of the bridge's own: that of a system startup.
    pub fn admit_boot_start(&self) -> Result<CancellationToken, AdmissionError> {
        Ok(self.inner.admit()?.starts.child_token())
    }

    /// Notes an Unblock. The other commands are noted where they are taken on: [`Self::admit_start`],
    /// [`Self::stop_starts`] and [`Self::begin_exit`].
    pub fn note_unblock(&self) {
        self.note_command(self.inner.lock());
    }

    /// Whether a person's command was taken on since the power-on that was reported at `at`. One from before it was given
    /// with less time asleep.
    ///
    /// Contract: a command that was given after the power-on, but followed by a sleep before the report, counts as older.
    pub fn commanded_since(&self, at: TimeAsleep) -> bool {
        self.inner.lock().last_command.is_some_and(|command| command >= at)
    }

    /// Cancelled when the process is asked to stop: for work that belongs to no start.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.inner.root.child_token()
    }

    /// For a Disconnect: cancels every start admitted so far. A start admitted after this is not affected.
    pub fn stop_starts(&self) {
        let mut state = self.inner.lock();
        self.inner.cancel_starts(&mut state);
        self.note_command(state);
    }

    /// Opens an attachment: an app that is running and wants the bridge to stay. It is open until it is dropped.
    pub fn attach(&self) -> Result<Attachment, AdmissionError> {
        let open = {
            let mut state = self.inner.admit()?;
            state.attachments += 1;
            state.attachments
        };
        info!(open, "an app attached");
        Ok(Attachment {
            lifecycle: self.clone(),
        })
    }

    /// How many attachments are open.
    pub fn attachments(&self) -> usize {
        self.inner.lock().attachments
    }

    /// Whether an update that has not launched its cutover goes on: refused once the process has been asked to stop.
    pub fn update_may_go_on(&self) -> Result<(), AdmissionError> {
        if self.inner.root.is_cancelled() {
            return Err(AdmissionError);
        }
        Ok(())
    }

    /// Runs `claim`, which claims the update marker, unless an Exit or the process's stop has begun. No Exit begins
    /// while it runs.
    pub fn claim_update<E>(
        &self,
        claim: impl FnOnce() -> Result<CreateOutcome, E>,
    ) -> Result<Result<CreateOutcome, E>, AdmissionError> {
        let mut state = self.inner.admit()?;
        let claimed = claim();
        if let Ok(CreateOutcome::Created) = claimed {
            state.cutover_launched = false;
        }
        Ok(claimed)
    }

    /// Runs `launch`, which starts the cutover of the update that holds the marker, unless an Exit or the process's
    /// stop has begun. No Exit begins while it runs: on Windows it replaces the marker with one that names the
    /// cutover's driver, and a read inside the replace may find none.
    pub fn launch_cutover(
        &self,
        launch: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<std::io::Result<()>, AdmissionError> {
        let mut state = self.inner.admit()?;
        let launched = launch();
        state.cutover_launched = launched.is_ok();
        Ok(launched)
    }

    /// Whether the update claimed last has launched its cutover. Once the process's root token is cancelled, a `false`
    /// is final.
    pub fn cutover_launched(&self) -> bool {
        self.inner.lock().cutover_launched
    }

    /// Begins an Exit: cancels every admitted start and refuses new work until [`Self::abort_exit`]. Refused when
    /// `updating` answers that an update is under way ([`update_is_live`]), or when the bridge takes on nothing new.
    /// `updating` runs under the lock.
    pub fn begin_exit(&self, updating: impl FnOnce() -> bool) -> Result<(), Refusal> {
        let mut state = self.inner.admit()?;
        if updating() {
            return Err(Refusal::Updating);
        }
        state.phase = BridgePhase::Exiting;
        self.inner.cancel_starts(&mut state);
        self.note_command(state);
        Ok(())
    }

    /// The Exit that [`Self::begin_exit`] began could not finish: the bridge serves again. That Exit cancels no start
    /// admitted from here on.
    pub fn abort_exit(&self) {
        let mut state = self.inner.lock();
        debug_assert_eq!(
            state.phase,
            BridgePhase::Exiting,
            "only an Exit under way can be aborted"
        );
        state.phase = BridgePhase::Serving;
    }
}

/// An open attachment. Dropping it closes it.
pub struct Attachment {
    lifecycle: Lifecycle,
}

impl Drop for Attachment {
    fn drop(&mut self) {
        let open = {
            let mut state = self.lifecycle.inner.lock();
            state.attachments -= 1;
            state.attachments
        };
        info!(open, "an app detached");
    }
}

/// Whether an update is under way: its marker is in `log_dir`, and the process that drives it is not known to be dead.
pub fn update_is_live(log_dir: &Path) -> bool {
    match update_marker::read(log_dir) {
        Marker::Absent => false,
        // Nothing shows that a marker is there.
        Marker::Indeterminate => false,
        // A claim by a driver this build cannot name, so not one known to be dead.
        Marker::Unreadable => true,
        Marker::Present(driver) => match driver.is_alive() {
            Liveness::Alive => true,
            Liveness::Unknown => true,
            Liveness::Dead => false,
        },
    }
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
