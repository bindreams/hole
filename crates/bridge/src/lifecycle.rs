//! The one owner of what the bridge takes on: whether it is serving or exiting, which starts are admitted, and which apps
//! are attached.
//!
//! One lock covers all of it, so a start, an attach, an update and an Exit are ordered: each comes wholly before or
//! wholly after the others. It is a leaf lock, never held across an `.await` or while a command is recorded.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cosca::identity::Liveness;
use hole_common::protocol::{Refusal, StartError};
use hole_common::update_marker::{self, Marker};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;
use util::versioned_file::CreateOutcome;

use crate::boot_session::{log_unrecorded_command, EveryStart, SharedBootSession};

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
    /// Where a person's commands are recorded.
    boot: SharedBootSession,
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

    /// For a command that ends the starts admitted so far. One that is admitted from now on is none of them.
    fn starts_to_end(&self, state: &mut State) -> StartsToEnd {
        StartsToEnd {
            command: state.note_command(),
            starts: std::mem::replace(&mut state.starts, self.root.child_token()),
        }
    }
}

impl State {
    /// The one place that notes a person's command. Under the lock, so that a start of the bridge's own that is admitted
    /// later finds it.
    fn note_command(&self) -> CommandRecord {
        self.boot.note_command();
        CommandRecord(Arc::clone(&self.boot))
    }
}

/// The record of a command that this process has noted, still to be written. The command has no effect before that, so that
/// a bridge that ends in the middle of it leaves a next one that knows of it.
#[must_use = "the command is not recorded before this is written"]
pub struct CommandRecord(SharedBootSession);

impl CommandRecord {
    /// Begins to write, on the blocking pool: it can take for as long as the disk does. Dropping the handle ends nothing. A
    /// failure is logged.
    pub fn begin(self) -> JoinHandle<()> {
        tokio::task::spawn_blocking(move || {
            if let Err(error) = self.0.record_command() {
                log_unrecorded_command(&error);
            }
        })
    }

    /// Returns once it is written, or has failed to be.
    pub async fn written(self) {
        finished(self.begin()).await;
    }
}

/// Waits for [`CommandRecord::begin`]. A panic in it is logged.
pub async fn finished(writing: JoinHandle<()>) {
    if let Err(error) = writing.await {
        log_unrecorded_command(&error);
    }
}

/// A start that a person asked for.
pub struct AdmittedStart {
    /// What the start must obey. Cancelling it touches no other start.
    pub token: CancellationToken,
    pub command: CommandRecord,
}

/// The starts that a Disconnect or an Exit ends: those admitted before it.
#[must_use = "they go on until `end`"]
pub struct StartsToEnd {
    command: CommandRecord,
    starts: CancellationToken,
}

impl StartsToEnd {
    /// Cancels them, once the command is recorded.
    pub async fn end(self) {
        self.command.written().await;
        self.starts.cancel();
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
            boot: Arc::new(EveryStart::default()),
        });
        Self {
            inner: Arc::new(Inner { root, state }),
        }
    }

    /// Commands are recorded in `boot` from now on. Called before the first can be given.
    pub fn commands_are_given_in(&self, boot: SharedBootSession) {
        self.inner.lock().boot = boot;
    }

    /// Admits a start that a person asked for.
    pub fn admit_start(&self) -> Result<AdmittedStart, AdmissionError> {
        let state = self.inner.admit()?;
        Ok(AdmittedStart {
            token: state.starts.child_token(),
            command: state.note_command(),
        })
    }

    /// Admits a start of the bridge's own, and gives it the token it must obey.
    pub fn admit_boot_start(&self) -> Result<CancellationToken, AdmissionError> {
        Ok(self.inner.admit()?.starts.child_token())
    }

    /// Notes an Unblock. The other commands are noted where they are taken on: [`Self::admit_start`],
    /// [`Self::stop_starts`] and [`Self::begin_exit`].
    pub fn note_unblock(&self) -> CommandRecord {
        self.inner.lock().note_command()
    }

    /// Cancelled when the process is asked to stop: for work that belongs to no start.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.inner.root.child_token()
    }

    /// For a Disconnect, which ends every start admitted so far.
    pub fn stop_starts(&self) -> StartsToEnd {
        self.inner.starts_to_end(&mut self.inner.lock())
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

    /// Begins an Exit, which ends every start admitted so far: refuses new work until [`Self::abort_exit`]. Refused when
    /// `updating` answers that an update is under way ([`update_is_live`]), or when the bridge takes on nothing new.
    /// `updating` runs under the lock.
    pub fn begin_exit(&self, updating: impl FnOnce() -> bool) -> Result<StartsToEnd, Refusal> {
        let mut state = self.inner.admit()?;
        if updating() {
            return Err(Refusal::Updating);
        }
        state.phase = BridgePhase::Exiting;
        Ok(self.inner.starts_to_end(&mut state))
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
