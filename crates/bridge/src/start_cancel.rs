//! The one slot through which a start is cancelled: the user's Cancel, handed to the IPC start it names, and a stop,
//! handed to whichever start holds the proxy lock.

use std::sync::{Arc, Mutex, MutexGuard};

use tokio_util::sync::CancellationToken;

use crate::reconciler::CoverDisposition;

/// Opaque per-attempt id minted by the client (a UUIDv4, in practice). The
/// bridge only ever compares it for equality — never parses or orders it.
/// Correctness rests on the client minting a fresh, never-reused id per connect
/// attempt: that uniqueness is what makes a stale pre-arm un-matchable by any
/// later attempt.
pub(crate) type AttemptId = String;

/// Per-attempt start-cancellation handoff. Held in a `std::sync::Mutex` because
/// all access is a trivial read/write of a small struct, never held across
/// `.await`, and the sync lock avoids any coupling with the async proxy mutex.
///
/// The cancel is scoped to a SPECIFIC attempt id (an idempotency key minted by
/// the GUI per connect attempt and sent on both Start and Cancel). A pre-arm is
/// therefore a *named* slot: only the start carrying that exact id consumes it,
/// so a stale arm left by a cancel whose start already finished — or never
/// arrived — can never silently cancel a later, unrelated attempt.
#[derive(Default)]
pub(crate) struct StartCancelState {
    /// Id + token of the currently in-flight IPC start, if any. Single-occupancy:
    /// a concurrent second start is rejected (409) rather than overwriting.
    pub(crate) in_flight: Option<(AttemptId, CancellationToken)>,
    /// A cancel that found no matching in-flight start pre-arms here, scoped to
    /// the exact attempt it named. Consumed only by a start carrying the same
    /// id; superseded (cleared) by any other *proceeding* start. Last-writer-wins.
    pub(crate) pre_armed: Option<AttemptId>,
    /// The token of the start that holds the proxy lock: every start registers it (`ProxyManager::start_cancellable`).
    holder: Option<CancellationToken>,
    /// Stops that cancelled the holder and do not hold the proxy lock yet.
    stops_waiting: usize,
    /// The process is stopping: no start proceeds again.
    exiting: bool,
}

impl StartCancelState {
    fn stop_waits(&self) -> bool {
        self.exiting || self.stops_waiting > 0
    }

    fn cancel_holder(&self) {
        if let Some(holder) = &self.holder {
            holder.cancel();
        }
    }
}

/// Who cancelled a start, as the slot records it. A stop records itself before it cancels; any other cancel is the
/// user's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CancelSource {
    /// The user's Cancel: the start's standing cover is released, as for a failed start.
    User,
    /// A stop (Disconnect, a service stop, a cutover). The stop that follows settles the cover by its own event.
    Stopper,
}

impl CancelSource {
    /// What a start cancelled by this source does with the standing cover it installed.
    pub(crate) fn standing_cover(self) -> CoverDisposition {
        match self {
            CancelSource::User => CoverDisposition::ReleaseNow,
            CancelSource::Stopper => CoverDisposition::KeepEngaged,
        }
    }
}

/// The shared [`StartCancelState`]. `ProxyManager` owns it; `IpcState` and the entry points hold clones taken before
/// the manager is shared, so a stop reaches it without the proxy lock.
#[derive(Clone, Default)]
pub(crate) struct StartSlot(Arc<Mutex<StartCancelState>>);

impl StartSlot {
    pub(crate) fn lock(&self) -> MutexGuard<'_, StartCancelState> {
        self.0.lock().expect("start_cancel poisoned")
    }

    /// Register `token` as the token of the start that holds the proxy lock, until the guard drops. A stop already
    /// waiting cancels it at once.
    pub(crate) fn hold(&self, token: &CancellationToken) -> HolderGuard {
        let mut state = self.lock();
        debug_assert!(state.holder.is_none(), "one start holds the proxy lock at a time");
        if state.stop_waits() {
            token.cancel();
        }
        state.holder = Some(token.clone());
        HolderGuard(self.clone())
    }

    /// Who cancelled the holder. Read by the holder itself, which still holds the proxy lock, so a stop that cancelled
    /// it is still waiting.
    pub(crate) fn cancel_source(&self) -> CancelSource {
        if self.lock().stop_waits() {
            CancelSource::Stopper
        } else {
            CancelSource::User
        }
    }

    /// A stop is about to wait for the proxy lock: cancel the start that holds it, and any start that takes it before
    /// the guard drops. Drop the guard once the lock is held, before the stop releases it.
    pub(crate) fn begin_stop(&self) -> StopGuard {
        let mut state = self.lock();
        state.stops_waiting += 1;
        state.cancel_holder();
        StopGuard(self.clone())
    }

    /// The process is stopping: cancel the holder, and every start from here on.
    pub(crate) fn stop_for_exit(&self) {
        let mut state = self.lock();
        state.exiting = true;
        state.cancel_holder();
    }

    /// The shutdown signal: [`Self::stop_for_exit`], then `shutdown`, so a start that sees its token cancelled by
    /// the shutdown already reads [`CancelSource::Stopper`].
    pub(crate) fn exit(&self, shutdown: &CancellationToken) {
        self.stop_for_exit();
        shutdown.cancel();
    }
}

/// See [`StartSlot::hold`].
pub(crate) struct HolderGuard(StartSlot);

impl Drop for HolderGuard {
    fn drop(&mut self) {
        self.0.lock().holder = None;
    }
}

/// See [`StartSlot::begin_stop`].
pub(crate) struct StopGuard(StartSlot);

impl Drop for StopGuard {
    fn drop(&mut self) {
        self.0.lock().stops_waiting -= 1;
    }
}
