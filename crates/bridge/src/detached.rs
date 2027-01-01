//! Work that outlives the request that asked for it: all that has the proxy, a change to the settings, the record of an
//! Unblock, a refresh of the socket's access list, and an update once its marker is claimed. A client that goes away ends the waiting, not the work. [`serve_until_shutdown`] orders a
//! shutdown around this work.
//!
//! [`serve_until_shutdown`]: crate::foreground::serve_until_shutdown

use std::future::Future;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::task::TaskTracker;

use crate::service_stop::StopPhase;

/// The detached work of one server; clones share it. Work counts as under way from its spawn, before its task has run.
#[derive(Clone, Default)]
pub(crate) struct DetachedWork {
    /// Everything a handler does with the proxy ([`SharedProxy`](crate::shared_proxy::SharedProxy)).
    proxy_work: TaskTracker,
    /// Each change to the settings.
    settings_changes: TaskTracker,
    /// The release and the records of each Unblock. Those of any other command are part of its proxy work.
    unblock_writes: TaskTracker,
    /// Each refresh of the socket's access list, with the admission that follows it.
    access_refreshes: TaskTracker,
    /// The update being staged, and on macOS its cutover.
    updates: TaskTracker,
    /// Where the Disconnect that holds the proxy lock is.
    step: watch::Sender<Option<StopPhase>>,
}

impl DetachedWork {
    /// Runs work that has the proxy, or waits for it, to its end whatever becomes of the returned handle.
    pub(crate) fn spawn_proxy_work<F>(&self, work: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.proxy_work.spawn(work)
    }

    /// Runs `change`, which reads and writes the settings file, on the blocking pool, to its end whatever becomes of the
    /// returned handle. A shutdown waits for it, so the file is written while this bridge still owns the state folder.
    pub(crate) fn spawn_settings_change<T: Send + 'static>(
        &self,
        change: impl FnOnce() -> T + Send + 'static,
    ) -> JoinHandle<T> {
        self.settings_changes.spawn_blocking(change)
    }

    /// Runs a part of an Unblock that writes, on the blocking pool, to its end whatever becomes of the returned handle. A
    /// shutdown waits for it, so it writes while this bridge still owns the state folder.
    pub(crate) fn spawn_unblock_writes<T: Send + 'static>(
        &self,
        writes: impl FnOnce() -> T + Send + 'static,
    ) -> JoinHandle<T> {
        self.unblock_writes.spawn_blocking(writes)
    }

    /// Runs a refresh of the socket's access list to its end whatever becomes of the returned handle.
    pub(crate) fn spawn_access_refresh<F>(&self, refresh: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.access_refreshes.spawn(refresh)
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

    /// Waits for the settings changes to end. No step of a stop is named for it: it is part of
    /// [`StopPhase::StopRequested`]. Call once no request can add work.
    pub(crate) async fn finish_settings_changes(&self) {
        self.settings_changes.close();
        self.settings_changes.wait().await;
    }

    /// Waits for the writes of Unblocks to end. As [`Self::finish_settings_changes`], it has no step of its own. Call once no
    /// request can add work.
    pub(crate) async fn finish_unblock_writes(&self) {
        self.unblock_writes.close();
        self.unblock_writes.wait().await;
    }

    /// Waits for all proxy work to end, and calls `on_phase` with [`StopPhase::AcquireProxy`], or
    /// with the step a Disconnect is in, and then with each later step it sees. A step that begins and ends between two
    /// looks is skipped. Call once no request can add work.
    pub(crate) async fn finish_proxy_work(&self, mut on_phase: impl FnMut(StopPhase)) {
        self.proxy_work.close();
        if self.proxy_work.is_empty() {
            return;
        }
        let mut steps = self.step.subscribe();
        let mut ended = std::pin::pin!(self.proxy_work.wait());
        // Only a Disconnect has steps: whatever else has the proxy, the stop waits for it.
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

    /// Waits for the access refreshes to end. A refresh can wait for the cover lock, which proxy work holds through parts
    /// of a teardown, so call this after [`Self::finish_proxy_work`], which names the teardown's steps. Call once no
    /// request can add work.
    pub(crate) async fn finish_access_refreshes(&self) {
        self.access_refreshes.close();
        self.access_refreshes.wait().await;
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
