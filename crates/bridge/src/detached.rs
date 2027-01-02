//! Work that outlives the request that asked for it: all that has the proxy, a change to the settings, the record of an
//! Unblock, a refresh of the socket's access list, and an update once its marker is claimed. A client that goes away ends
//! the waiting, not the work. [`serve_until_shutdown`] orders a shutdown around this work.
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
    /// All but the updates. Work may lead to other work, which it spawns before it ends: so once no request can add any,
    /// this is empty only when nothing more will come.
    under_way: TaskTracker,
    /// The update being staged, and on macOS its cutover. A shutdown ends the proxy first.
    updates: TaskTracker,
    proxy: watch::Sender<ProxyUse>,
}

/// What a stop that waits tells of the proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProxyUse {
    /// How many pieces of work have the proxy or wait for it.
    users: usize,
    /// Where the Disconnect that holds the proxy lock is.
    disconnect: Option<StopPhase>,
}

/// A piece of work that has the proxy or waits for it, until this drops.
struct ProxyUser(watch::Sender<ProxyUse>);

impl ProxyUser {
    fn new(proxy: &watch::Sender<ProxyUse>) -> Self {
        proxy.send_modify(|proxy| proxy.users += 1);
        Self(proxy.clone())
    }
}

impl Drop for ProxyUser {
    fn drop(&mut self) {
        let Self(proxy) = self;
        proxy.send_modify(|proxy| proxy.users -= 1);
    }
}

impl DetachedWork {
    /// Runs work that has the proxy, or waits for it, to its end whatever becomes of the returned handle.
    pub(crate) fn spawn_proxy_work<F>(&self, work: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let user = ProxyUser::new(&self.proxy);
        self.open().spawn(async move {
            let _user = user;
            work.await
        })
    }

    /// Runs `change`, which reads and writes the settings file, on the blocking pool, to its end whatever becomes of the
    /// returned handle. A shutdown waits for it, so the file is written while this bridge still owns the state folder.
    pub(crate) fn spawn_settings_change<T: Send + 'static>(
        &self,
        change: impl FnOnce() -> T + Send + 'static,
    ) -> JoinHandle<T> {
        self.open().spawn_blocking(change)
    }

    /// Runs a part of an Unblock that writes, on the blocking pool, to its end whatever becomes of the returned handle. A
    /// shutdown waits for it, so it writes while this bridge still owns the state folder.
    pub(crate) fn spawn_unblock_writes<T: Send + 'static>(
        &self,
        writes: impl FnOnce() -> T + Send + 'static,
    ) -> JoinHandle<T> {
        self.open().spawn_blocking(writes)
    }

    /// Runs a refresh of the socket's access list to its end whatever becomes of the returned handle.
    pub(crate) fn spawn_access_refresh<F>(&self, refresh: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.open().spawn(refresh)
    }

    /// Runs a part of an update to its end whatever becomes of the returned handle.
    pub(crate) fn spawn_update<F>(&self, work: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.updates.spawn(work)
    }

    /// The register, for work that is to be spawned.
    fn open(&self) -> &TaskTracker {
        let is_over = self.under_way.is_closed() && self.under_way.is_empty();
        debug_assert!(!is_over, "work begins after the stop has waited for all of it");
        &self.under_way
    }

    /// The Disconnect that holds the proxy lock, until the guard is dropped. Drop it before the lock.
    pub(crate) fn disconnect(&self) -> DisconnectSteps<'_> {
        DisconnectSteps { work: self }
    }

    /// Waits for all work but the updates to end, with the work that it leads to. Call once no request can add work.
    ///
    /// Calls `on_phase` with [`StopPhase::AcquireProxy`] once it waits for work with the proxy, or with the step a
    /// Disconnect is in, and then with each later step it sees. A step that begins and ends between two looks is skipped.
    /// The wait for other work is part of the step before.
    pub(crate) async fn finish(&self, mut on_phase: impl FnMut(StopPhase)) {
        self.under_way.close();
        let mut proxy = self.proxy.subscribe();
        let mut ended = std::pin::pin!(self.under_way.wait());
        let mut told = None;
        loop {
            let ProxyUse { users, disconnect } = *proxy.borrow_and_update();
            // Only a Disconnect has steps: whatever else has the proxy, the stop waits for it.
            let waits_for = disconnect.or_else(|| (users > 0 && told.is_none()).then_some(StopPhase::AcquireProxy));
            if let Some(phase) = waits_for.filter(|_| waits_for != told) {
                on_phase(phase);
                told = waits_for;
            }
            tokio::select! {
                biased;
                () = &mut ended => return,
                changed = proxy.changed() => changed.expect("`self` is a sender"),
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
    fn set(&self, step: Option<StopPhase>) {
        self.work.proxy.send_modify(|proxy| proxy.disconnect = step);
    }

    pub(crate) fn enter(&self, phase: StopPhase) {
        self.set(Some(phase));
    }
}

impl Drop for DisconnectSteps<'_> {
    fn drop(&mut self) {
        self.set(None);
    }
}

#[cfg(test)]
#[path = "detached_tests.rs"]
mod detached_tests;
