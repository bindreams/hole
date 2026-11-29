//! The bridge's session supervisor: one task that learns of a session's death the moment it happens and acts on it,
//! with no request in flight. A committed session publishes a [`SessionWatch`] (the ends of its proxy, plugin chain
//! and engine); the supervisor awaits any of them without the proxy lock, then takes the lock and hands the death to
//! [`ProxyManager::settle_death`], which ignores a session that is no longer the committed one.

use std::sync::Arc;

use tokio::sync::{watch, Mutex};
use tokio_util::sync::CancellationToken;
use tracing::error;
use tun_engine::routing::Routing;

use crate::dns::system::Dns;
use crate::ended::Ended;
use crate::proxy::Proxy;
use crate::proxy_manager::ProxyManager;

/// Which committed session a [`SessionWatch`] is of. Every commit gets a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionId(pub(crate) u64);

/// The ends a committed session's death is read from.
#[derive(Clone, Debug)]
pub(crate) struct SessionWatch {
    pub(crate) id: SessionId,
    pub(crate) proxy: Ended,
    pub(crate) chain: Option<Ended>,
    pub(crate) engine: Option<Ended>,
}

impl SessionWatch {
    /// Resolves once any part of the session has ended.
    async fn any_ended(&self) {
        async fn part(ended: Option<Ended>) {
            match ended {
                Some(ended) => ended.wait().await,
                None => std::future::pending().await,
            }
        }
        tokio::select! {
            () = self.proxy.clone().wait() => {}
            () = part(self.chain.clone()) => {}
            () = part(self.engine.clone()) => {}
        }
    }
}

/// What a manager publishes for the supervisor: the watch of the session committed last, if any.
pub(crate) type SessionWatches = watch::Receiver<Option<SessionWatch>>;

/// Supervise the sessions `proxy` commits until `root` (the process's root token) is cancelled. A restart runs with a
/// child of `root`, so it holds the start slot like any start and a stop cancels it there.
///
/// Holds no proxy lock while it waits. The loop's only exits are `root` and the manager's end, so a session committed
/// at any time is watched. Each settle runs as a task of its own, awaited to its end: one that panics is logged, and
/// the supervisor goes on.
pub(crate) async fn supervise<P, R, D>(
    proxy: Arc<Mutex<ProxyManager<P, R, D>>>,
    mut watches: SessionWatches,
    root: CancellationToken,
) where
    P: Proxy + 'static,
    R: Routing + 'static,
    D: Dns + 'static,
{
    let mut settled: Option<SessionId> = None;
    loop {
        let next = tokio::select! {
            biased;
            () = root.cancelled() => return,
            next = watches.wait_for(|w| w.as_ref().is_some_and(|w| Some(w.id) != settled)) => match next {
                Ok(next) => next.clone().expect("the predicate admits only a watch"),
                // The manager is gone, and with it every session.
                Err(_) => return,
            },
        };
        tokio::select! {
            biased;
            () = root.cancelled() => return,
            () = next.any_ended() => {}
        }
        settled = Some(next.id);
        // Taken here, not in the task, so the settle holds the manager before anything that asks for it later.
        let mut pm = tokio::select! {
            biased;
            () = root.cancelled() => return,
            pm = Arc::clone(&proxy).lock_owned() => pm,
        };
        let restart = root.child_token();
        let settle = tokio::spawn(async move { pm.settle_death(next.id, restart).await });
        if let Err(e) = settle.await {
            let what = if e.is_panic() {
                "settling a session's death panicked"
            } else {
                "settling a session's death was cancelled"
            };
            error!(error = &e as &dyn std::error::Error, "{what}");
        }
    }
}

#[cfg(test)]
#[path = "supervisor_tests.rs"]
pub(crate) mod supervisor_tests;
