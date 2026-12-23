//! Work that outlives the request that asked for it: a Disconnect, and an update once its marker is claimed. A client
//! that goes away ends the waiting, not the work. A stopping server waits for it, and says which step it waits for.

use std::future::Future;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::task::TaskTracker;

use crate::service_stop::StopPhase;

/// The detached work of one server; clones share it.
#[derive(Clone, Default)]
pub(crate) struct DetachedWork {
    tasks: TaskTracker,
    steps: watch::Sender<Steps>,
}

/// The steps under way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Steps {
    /// An update is being staged or handed to its cutover. The marker's claim lets in one at a time.
    update: bool,
    /// Where the Disconnect that holds the proxy lock is, or that one waits for the lock.
    disconnect: Option<StopPhase>,
}

impl Steps {
    /// The one step to name to whoever waits. An update comes first because its phase does: once a later phase is
    /// reported, an earlier one no longer can be.
    fn awaited(self) -> Option<StopPhase> {
        if self.update {
            return Some(StopPhase::FinishUpdate);
        }
        self.disconnect
    }
}

impl DetachedWork {
    /// Runs `work` to its end whatever becomes of the returned handle.
    pub(crate) fn spawn<F>(&self, work: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tasks.spawn(work)
    }

    /// An update is under way until the guard is dropped.
    pub(crate) fn update(&self) -> UpdateStep<'_> {
        self.steps.send_modify(|steps| steps.update = true);
        UpdateStep { work: self }
    }

    /// A Disconnect begins to wait for the proxy lock. It keeps the step of one that already holds the lock.
    pub(crate) fn disconnect_waits(&self) {
        self.steps.send_modify(|steps| {
            steps.disconnect.get_or_insert(StopPhase::AcquireProxy);
        });
    }

    /// The Disconnect that holds the proxy lock, until the guard is dropped. Drop it before the lock.
    pub(crate) fn disconnect(&self) -> DisconnectSteps<'_> {
        DisconnectSteps { work: self }
    }

    /// Waits for all of it to end, and calls `on_phase` with the step under way now and with each later one it sees.
    /// A step that begins and ends between two looks is skipped. Call once no request can add work.
    pub(crate) async fn finish(&self, mut on_phase: impl FnMut(StopPhase)) {
        self.tasks.close();
        let mut steps = self.steps.subscribe();
        let mut ended = std::pin::pin!(self.tasks.wait());
        loop {
            let awaited = steps.borrow_and_update().awaited();
            if let Some(phase) = awaited {
                on_phase(phase);
            }
            tokio::select! {
                biased;
                () = &mut ended => return,
                Ok(()) = steps.changed() => {}
            }
        }
    }
}

pub(crate) struct UpdateStep<'a> {
    work: &'a DetachedWork,
}

impl Drop for UpdateStep<'_> {
    fn drop(&mut self) {
        self.work.steps.send_modify(|steps| steps.update = false);
    }
}

pub(crate) struct DisconnectSteps<'a> {
    work: &'a DetachedWork,
}

impl DisconnectSteps<'_> {
    pub(crate) fn enter(&self, phase: StopPhase) {
        self.work.steps.send_modify(|steps| steps.disconnect = Some(phase));
    }
}

impl Drop for DisconnectSteps<'_> {
    fn drop(&mut self) {
        self.work.steps.send_modify(|steps| steps.disconnect = None);
    }
}

#[cfg(test)]
#[path = "detached_tests.rs"]
mod detached_tests;
