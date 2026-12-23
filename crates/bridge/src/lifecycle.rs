//! The one owner of what the bridge takes on: whether it is serving, exiting or ending, which starts are admitted, and
//! which apps are attached.
//!
//! One lock covers all of it, so a start, an attach, an update and an Exit are ordered: each comes wholly before or
//! wholly after the others. It is a leaf lock, never held across an `.await`.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cosca::identity::Liveness;
use hole_common::protocol::Refusal;
use hole_common::update_marker::{self, Marker};
use tokio_util::sync::CancellationToken;
use tracing::info;

/// What the bridge is doing with its own life. A current state, never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgePhase {
    /// Normal operation.
    Serving,
    /// An Exit is tearing down. It may still fail, and then the bridge serves again.
    Exiting,
    /// Final: the process is going.
    Ending,
}

impl BridgePhase {
    /// Whether the bridge takes a new start, attachment, update or Exit.
    pub fn admits_work(self) -> bool {
        match self {
            BridgePhase::Serving => true,
            BridgePhase::Exiting => false,
            BridgePhase::Ending => false,
        }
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
}

impl State {
    fn admit(&self) -> Result<(), Refusal> {
        if self.phase.admits_work() {
            Ok(())
        } else {
            Err(Refusal::Exiting)
        }
    }
}

impl Inner {
    /// The state is whole at every step of every critical section, so a panic inside one (in a caller's closure) does
    /// not spoil it for the rest.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
        });
        Self {
            inner: Arc::new(Inner { root, state }),
        }
    }

    /// Admits one start and gives it the token it must obey. Cancelling that token touches no other start.
    pub fn admit_start(&self) -> Result<CancellationToken, Refusal> {
        let state = self.inner.lock();
        state.admit()?;
        Ok(state.starts.child_token())
    }

    /// Cancels every start admitted so far. A start admitted after this is not affected.
    pub fn stop_starts(&self) {
        self.inner.cancel_starts(&mut self.inner.lock());
    }

    /// Opens an attachment: an app that is running and wants the bridge to stay. It is open until it is dropped.
    pub fn attach(&self) -> Result<Attachment, Refusal> {
        let open = {
            let mut state = self.inner.lock();
            state.admit()?;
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

    /// Runs `claim`, a write of the update marker, unless an Exit has begun. No Exit begins while it runs.
    ///
    /// Every marker write that [`Self::begin_exit`] must not miss goes through here: the claim, and the replace that
    /// names the cutover's driver, inside which a read on Windows may find no marker.
    pub fn claim_update<T>(&self, claim: impl FnOnce() -> T) -> Result<T, Refusal> {
        let state = self.inner.lock();
        state.admit()?;
        Ok(claim())
    }

    /// Begins an Exit: cancels every admitted start and refuses new work until [`Self::abort_exit`]. Refused when
    /// `updating` answers that an update is under way ([`update_is_live`]), or when the bridge is already going.
    /// `updating` runs under the lock.
    pub fn begin_exit(&self, updating: impl FnOnce() -> bool) -> Result<(), Refusal> {
        let mut state = self.inner.lock();
        state.admit()?;
        if updating() {
            return Err(Refusal::Updating);
        }
        state.phase = BridgePhase::Exiting;
        self.inner.cancel_starts(&mut state);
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
        state.phase = match state.phase {
            BridgePhase::Serving => BridgePhase::Serving,
            BridgePhase::Exiting => BridgePhase::Serving,
            BridgePhase::Ending => BridgePhase::Ending,
        };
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
