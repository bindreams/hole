//! Work that outlives the request that asked for it: a Disconnect, and an update once its marker is claimed. A client
//! that goes away ends the waiting, not the work. A shutdown finishes the Disconnect before it stops the proxy, and
//! waits after that for the update, which ends itself ([`Lifecycle::update_may_go_on`]).
//!
//! [`Lifecycle::update_may_go_on`]: crate::lifecycle::Lifecycle::update_may_go_on

use std::future::Future;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::task::TaskTracker;

use crate::service_stop::StopPhase;

/// The detached work of one server; clones share it. Work counts as under way from its spawn, before its task has run.
#[derive(Clone, Default)]
pub(crate) struct DetachedWork {
    disconnects: TaskTracker,
    /// The update being staged, and on macOS its cutover.
    updates: TaskTracker,
    /// Where the Disconnect that holds the proxy lock is.
    step: watch::Sender<Option<StopPhase>>,
}

impl DetachedWork {
    /// Runs a Disconnect to its end whatever becomes of the returned handle.
    pub(crate) fn spawn_disconnect<F>(&self, work: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.disconnects.spawn(work)
    }

    /// Runs a part of an update to its end whatever becomes of the returned handle.
    pub(crate) fn spawn_update<F>(&self, work: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.updates.spawn(work)
    }

    /// The Disconnect that holds the proxy lock, until the guard is dropped. Drop it before the lock.
    pub(crate) fn disconnect(&self) -> DisconnectSteps<'_> {
        DisconnectSteps { work: self }
    }

    /// Waits for every Disconnect to end, and calls `on_phase` with the step under way now and with each later one it
    /// sees. A step that begins and ends between two looks is skipped. Call once no request can add work.
    pub(crate) async fn finish_disconnects(&self, mut on_phase: impl FnMut(StopPhase)) {
        self.disconnects.close();
        if self.disconnects.is_empty() {
            return;
        }
        let mut steps = self.step.subscribe();
        let mut ended = std::pin::pin!(self.disconnects.wait());
        // One that has not entered a step waits for the proxy lock.
        let mut step = steps.borrow_and_update().or(Some(StopPhase::AcquireProxy));
        loop {
            if let Some(phase) = step {
                on_phase(phase);
            }
            tokio::select! {
                biased;
                () = &mut ended => return,
                Ok(()) = steps.changed() => step = *steps.borrow_and_update(),
            }
        }
    }

    /// Waits for the update to end, if one is under way. Call once no request can add work.
    pub(crate) async fn end_update(&self, on_phase: impl FnOnce(StopPhase)) {
        self.updates.close();
        if self.updates.is_empty() {
            return;
        }
        on_phase(StopPhase::EndUpdate);
        self.updates.wait().await;
    }
}

pub(crate) struct DisconnectSteps<'a> {
    work: &'a DetachedWork,
}

impl DisconnectSteps<'_> {
    pub(crate) fn enter(&self, phase: StopPhase) {
        self.work.step.send_replace(Some(phase));
    }
}

impl Drop for DisconnectSteps<'_> {
    fn drop(&mut self) {
        self.work.step.send_replace(None);
    }
}

#[cfg(test)]
#[path = "detached_tests.rs"]
mod detached_tests;
