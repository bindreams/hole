//! The proxy manager as the IPC handlers reach it: only through work the bridge owns.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::task::JoinHandle;
use tun_engine::routing::Routing;

use crate::connection::Connection;
use crate::detached::DetachedWork;
use crate::lifecycle::{CommandRecord, Lifecycle};
use crate::proxy::Proxy;
use crate::proxy_manager::ProxyManager;

/// The proxy manager under its lock, for the length of one piece of work.
pub(crate) type ProxyGuard<P, R> = OwnedMutexGuard<ProxyManager<P, R>>;

/// The one way a handler reaches the proxy manager. A handler ends with its client, so one that held the lock itself
/// would drop a start or a teardown half-way: `manager` stays private to this module.
pub(crate) struct SharedProxy<P: Proxy, R: Routing> {
    manager: Arc<Mutex<ProxyManager<P, R>>>,
    work: DetachedWork,
}

impl<P: Proxy + 'static, R: Routing + 'static> SharedProxy<P, R> {
    pub(crate) fn new(manager: Arc<Mutex<ProxyManager<P, R>>>, work: DetachedWork) -> Self {
        Self { manager, work }
    }

    /// Runs `work` with the proxy manager, to its end whatever becomes of the returned handle.
    pub(crate) fn run<F>(&self, work: impl FnOnce(ProxyGuard<P, R>) -> F + Send + 'static) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.spawn(Arc::clone(&self.manager).lock_owned(), work)
    }

    /// [`Self::run`] for a person's command: `work` waits until `command` is recorded, and nobody else does.
    pub(crate) fn run_command<F>(
        &self,
        command: CommandRecord,
        work: impl FnOnce(ProxyGuard<P, R>) -> F + Send + 'static,
    ) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let manager = Arc::clone(&self.manager);
        let acquire = async move {
            command.written().await;
            manager.lock_owned().await
        };
        self.spawn(acquire, work)
    }

    /// [`Self::run`], which also ends every start admitted so far. A start admitted after that runs after `work`.
    pub(crate) fn run_ending_starts<F>(
        &self,
        lifecycle: &Lifecycle,
        work: impl FnOnce(ProxyGuard<P, R>) -> F + Send + 'static,
    ) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let lifecycle = lifecycle.clone();
        let end = async move { lifecycle.stop_starts().end().await };
        self.spawn(Self::queue_then(&self.manager, end), work)
    }

    /// [`Self::run`], which also ends a try that is made with settings from before. The next try runs after `work`.
    pub(crate) fn run_ending_a_replaceable_try<F>(
        &self,
        connection: &Connection,
        work: impl FnOnce(ProxyGuard<P, R>) -> F + Send + 'static,
    ) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let connection = connection.clone();
        let end = async move { connection.end_replaceable_try() };
        self.spawn(Self::queue_then(&self.manager, end), work)
    }

    /// The manager, once its turn comes and `end` has run. The place in the lock's queue is taken first, so whatever `end`
    /// makes way for comes after it.
    fn queue_then(
        manager: &Arc<Mutex<ProxyManager<P, R>>>,
        end: impl Future<Output = ()> + Send + 'static,
    ) -> impl Future<Output = ProxyGuard<P, R>> + Send + 'static {
        let manager = Arc::clone(manager);
        async move {
            let (proxy, ()) = tokio::join!(biased; manager.lock_owned(), end);
            proxy
        }
    }

    /// Begins to end a session whose proxy or plugin has died, and does not wait for it. Does nothing while the manager is
    /// taken: whoever has it can take long, and a later call finds the death.
    pub(crate) fn end_dead_session(&self) {
        let Ok(mut proxy) = Arc::clone(&self.manager).try_lock_owned() else {
            return;
        };
        let Some(event) = proxy.check_health() else {
            return;
        };
        let teardown = async move {
            if let Err(e) = proxy.stop_with(event).await {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "error tearing down proxy after a failed health check"
                );
            }
        };
        drop(self.work.spawn_proxy_work(teardown));
    }

    fn spawn<F>(
        &self,
        acquire: impl Future<Output = ProxyGuard<P, R>> + Send + 'static,
        work: impl FnOnce(ProxyGuard<P, R>) -> F + Send + 'static,
    ) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.work.spawn_proxy_work(async move { work(acquire.await).await })
    }
}
