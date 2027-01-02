//! Tries again a connection that should exist and failed to start, until it holds or the person disconnects.

use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use hole_common::protocol::TunnelMode;
use tokio::sync::{watch, Mutex};
use tokio::time::Instant;
use tun_engine::gateway::Upstream;
use tun_engine::net_change::NetWatch;
use tun_engine::routing::Routing;

use crate::connection::{Connection, Facts, Need, NextTry};
use crate::dns::system::Dns;
use crate::lifecycle::Lifecycle;
use crate::network_reader::NetworkReader;
use crate::proxy::{Proxy, ProxyError};
use crate::proxy_manager::ProxyManager;
use crate::reconciler::net_step::NetStep;

/// What Status tells when a try has panicked and no session runs.
const TRY_PANICKED: &str = "a try to connect again ended unexpectedly";

/// How often the network and the session are looked at without a sign of a change: the system announces not every one
/// ([`NetChanges`](tun_engine::net_change::NetChanges)).
const LOOK_EVERY: Duration = Duration::from_secs(30);

/// The one that starts a connection again. It acts on the state it finds, whatever woke it. It has the proxy while it acts,
/// and not while it reads the network, which the system may never answer.
pub(crate) struct Driver<P: Proxy, R: Routing, D: Dns> {
    proxy: Arc<Mutex<ProxyManager<P, R, D>>>,
    lifecycle: Lifecycle,
    routing: Arc<R>,
    network: NetworkReader<R>,
    connection: Connection,
    facts: watch::Receiver<Facts>,
    /// Subscribed while a full tunnel is to be tried again.
    net_changes: Option<R::NetChanges>,
    /// What [`Self::due`] saw last.
    need: Need,
    /// When `need` was first seen, or last looked after.
    looked: Instant,
    /// Whether `need` is to be looked after now.
    looking: bool,
}

/// What a look found, to act on.
pub(crate) enum Look {
    /// A session ran all the while.
    Session,
    /// A connection is to be tried again. With the machine's default routes, if they were read.
    Retry(Option<Upstream>),
}

impl<P, R, D> Driver<P, R, D>
where
    P: Proxy,
    R: Routing,
    D: Dns,
{
    pub(crate) async fn new(proxy: &Arc<Mutex<ProxyManager<P, R, D>>>, lifecycle: &Lifecycle) -> Self {
        let (routing, network, connection) = {
            let pm = proxy.lock().await;
            (pm.routing_handle(), pm.network_reader_handle(), pm.connection_handle())
        };
        Self {
            proxy: Arc::clone(proxy),
            lifecycle: lifecycle.clone(),
            routing,
            network,
            facts: connection.changes(),
            connection,
            net_changes: None,
            need: Need::Nothing,
            looked: Instant::now(),
            looking: false,
        }
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Waits until there is something to look at, and looks. Cancel-safe: a look that is given up is made again. So is one
    /// that a change of the connection overtakes.
    pub(crate) async fn due(&mut self) -> Look {
        loop {
            let need = self.facts.borrow_and_update().need();
            if need != self.need {
                self.need = need;
                self.looked = Instant::now();
                self.looking = false;
                if let Need::Retry(_) = need {
                    self.looking = true;
                } else {
                    self.net_changes = None;
                }
            }
            if !self.looking {
                self.wake().await;
                continue;
            }
            match need {
                Need::Nothing => self.looking = false,
                Need::Watch { .. } => return Look::Session,
                Need::Retry(NextTry { mode, .. }) => match mode {
                    TunnelMode::Full => {
                        // Before the read, so that no change falls between the two.
                        self.subscribe();
                        tokio::select! {
                            biased;
                            changed = self.facts.changed() => changed.expect("`self.connection` is a sender"),
                            live = self.network.read() => return Look::Retry(live),
                        }
                    }
                    TunnelMode::SocksOnly => return Look::Retry(None),
                },
            }
        }
    }

    /// Waits until the connection has changed, or `need` is to be looked after.
    async fn wake(&mut self) {
        let look = match self.need {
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
                Ok(()) => self.looking = true,
                Err(error) => {
                    tracing::warn!(
                        error = &error as &dyn std::error::Error,
                        "changes of the network are no longer announced; the next look subscribes again"
                    );
                    self.net_changes = None;
                }
            },
            () = at(look) => self.looking = true,
        }
    }

    /// Does what follows from `look`. Not cancel-safe: it can run a start.
    pub(crate) async fn act(&mut self, look: Look) {
        let proxy = Arc::clone(&self.proxy);
        let mut pm = proxy.lock().await;
        if self.facts.has_changed().expect("`self.connection` is a sender") {
            // The look is from before that, and `due` makes another one.
            return;
        }
        self.looking = false;
        self.looked = Instant::now();
        match look {
            Look::Session => pm.session_holds(),
            Look::Retry(live) => self.retry(&mut pm, live).await,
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

    async fn retry(&mut self, pm: &mut ProxyManager<P, R, D>, live: Option<Upstream>) {
        let why = match pm.next_step(live.as_ref()) {
            NetStep::Wait => return,
            NetStep::Start => "trying to connect again",
            NetStep::StartAfresh => "the network changed: trying to connect again",
        };
        // Admitted with the proxy taken: a Disconnect before that has ended the retries, and one after it ends this try.
        let Ok(cancel) = self.lifecycle.admit_start() else {
            // The Exit can fail.
            tracing::info!("Hole is exiting: the next try to connect is put off");
            pm.put_off_next_try();
            return;
        };
        tracing::info!("{why}");
        let again = pm.try_again(live, cancel);
        match crate::boot::told_if_it_panics(&self.connection, TRY_PANICKED, again).await {
            Some(Ok(())) => {}
            Some(Err(ProxyError::Cancelled)) => tracing::debug!("the try to connect again was cancelled"),
            Some(Err(error)) => {
                tracing::warn!(error = &error as &dyn std::error::Error, "could not connect again");
            }
            None => {}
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
