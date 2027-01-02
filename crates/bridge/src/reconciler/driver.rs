//! Tries a connection that should exist and failed to start again, until it holds or the person disconnects.

use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use hole_common::protocol::TunnelMode;
use tokio::sync::{watch, Mutex};
use tokio::time::Instant;
use tun_engine::net_change::NetWatch;
use tun_engine::routing::Routing;

use crate::connection::{Connection, Facts, Need, NextTry};
use crate::dns::system::Dns;
use crate::lifecycle::Lifecycle;
use crate::proxy::Proxy;
use crate::proxy_manager::ProxyManager;
use crate::reconciler::net_step::NetStep;

/// How often the network and the session are looked at without a sign of a change: the system announces not every one
/// ([`NetChanges`](tun_engine::net_change::NetChanges)).
const LOOK_EVERY: Duration = Duration::from_secs(30);

/// The one that starts a connection again. It acts on the state it finds, whatever woke it, and has the proxy meanwhile.
pub(crate) struct Driver<P: Proxy, R: Routing, D: Dns> {
    proxy: Arc<Mutex<ProxyManager<P, R, D>>>,
    lifecycle: Lifecycle,
    routing: Arc<R>,
    connection: Connection,
    facts: watch::Receiver<Facts>,
    /// Held while a network that arrives is waited for.
    net_changes: Option<R::NetChanges>,
    /// What [`Self::due`] saw last.
    need: Need,
    /// When `need` was first seen, or last looked after.
    looked: Instant,
}

impl<P, R, D> Driver<P, R, D>
where
    P: Proxy,
    R: Routing,
    D: Dns,
{
    pub(crate) async fn new(proxy: &Arc<Mutex<ProxyManager<P, R, D>>>, lifecycle: &Lifecycle) -> Self {
        let (routing, connection) = {
            let pm = proxy.lock().await;
            (pm.routing_handle(), pm.connection_handle())
        };
        Self {
            proxy: Arc::clone(proxy),
            lifecycle: lifecycle.clone(),
            routing,
            facts: connection.changes(),
            connection,
            net_changes: None,
            need: Need::Nothing,
            looked: Instant::now(),
        }
    }

    /// Waits until there is something to look at. Cancel-safe.
    pub(crate) async fn due(&mut self) {
        loop {
            let need = self.facts.borrow_and_update().need();
            if need != self.need {
                self.need = need;
                self.looked = Instant::now();
                if let Need::Retry(_) = need {
                    return;
                }
                self.net_changes = None;
            }
            // A paced re-check: each look reads the real state again.
            let look = match need {
                Need::Nothing => None,
                Need::Watch { .. } => Some(self.looked + LOOK_EVERY),
                Need::Retry(NextTry { mode, due }) => match mode {
                    TunnelMode::Full => Some(due.min(self.looked + LOOK_EVERY)),
                    TunnelMode::SocksOnly => Some(due),
                },
            };
            tokio::select! {
                biased;
                changed = self.facts.changed() => changed.expect("`self.connection` is a sender"),
                announced = next_change(&mut self.net_changes) => match announced {
                    Ok(()) => return,
                    Err(error) => {
                        tracing::warn!(
                            error = &error as &dyn std::error::Error,
                            "changes of the network are no longer announced; the next look subscribes again"
                        );
                        self.net_changes = None;
                    }
                },
                () = at(look) => return,
            }
        }
    }

    /// Looks at the connection and, if it is to be tried again now, does that. Runs to its end: it can hold a start.
    pub(crate) async fn look(&mut self) {
        self.looked = Instant::now();
        match self.need {
            Need::Nothing => {}
            Need::Watch { .. } => self.proxy.lock().await.session_holds(),
            Need::Retry(NextTry { mode, .. }) => {
                // Before the read, so that no change falls between the two.
                match mode {
                    TunnelMode::Full => self.subscribe(),
                    TunnelMode::SocksOnly => {}
                }
                self.retry().await;
            }
        }
    }

    fn subscribe(&mut self) {
        if self.net_changes.is_some() {
            return;
        }
        match self.routing.net_changes() {
            Ok(changes) => self.net_changes = Some(changes),
            Err(error) => tracing::warn!(
                error = &error as &dyn std::error::Error,
                "changes of the network are not announced; the next look subscribes again"
            ),
        }
    }

    async fn retry(&mut self) {
        let mut pm = self.proxy.lock().await;
        match pm.next_step().await {
            NetStep::Wait => return,
            NetStep::Start => tracing::info!("trying to connect again"),
            NetStep::StartAfresh => tracing::info!("the network changed: trying to connect again"),
        }
        // Admitted with the proxy taken: a Disconnect before that has ended the retries, and one after it ends this try.
        let Ok(cancel) = self.lifecycle.admit_start() else {
            // An Exit is under way, and it can fail.
            pm.put_off_next_try();
            return;
        };
        let tried = crate::boot::told_if_it_panics(&self.connection, pm.try_again(cancel)).await;
        if let Some(Err(error)) = tried {
            tracing::warn!(error = &error as &dyn std::error::Error, "could not connect again");
        }
    }
}

/// The next announced change, or never without a subscription.
async fn next_change(changes: &mut Option<impl NetWatch>) -> std::io::Result<()> {
    match changes {
        Some(changes) => changes.next().await,
        None => pending().await,
    }
}

async fn at(time: Option<Instant>) {
    match time {
        Some(time) => tokio::time::sleep_until(time).await,
        None => pending().await,
    }
}
