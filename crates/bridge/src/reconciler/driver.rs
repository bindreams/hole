//! Keeps a connection that should exist: tries again one that failed to start, and makes anew one whose network has
//! changed, until the person disconnects.

use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use hole_common::protocol::TunnelMode;
use tokio::sync::{watch, Mutex};
use tokio::time::Instant;
use tun_engine::net_change::NetWatch;
use tun_engine::routing::Routing;

use crate::connection::{Connection, Facts, Need, NextTry, Watched};
use crate::dns::system::Dns;
use crate::lifecycle::Lifecycle;
use crate::network_reader::{Network, NetworkReader};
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
    /// Subscribed while a full tunnel runs or is to be tried again.
    net_changes: Option<R::NetChanges>,
    /// What [`Self::due`] saw last.
    need: Need,
    /// [`Facts::looks_asked`], as [`Self::due`] saw it last.
    looks_asked: u64,
    /// When `need` was first seen, a look was last asked for, or the last one was made.
    looked: Instant,
    /// Whether `need` is to be looked after now.
    looking: bool,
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
            looks_asked: 0,
            looked: Instant::now(),
            looking: false,
        }
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Waits until the connection is to be looked after, and returns the network as it is then: [`Network::UNREAD`] for a
    /// connection that does not go by it. Cancel-safe: a look that is given up is made again. So is one that a change of
    /// the connection overtakes.
    pub(crate) async fn due(&mut self) -> Network {
        loop {
            let (need, looks_asked) = {
                let facts = self.facts.borrow_and_update();
                (facts.need(), facts.looks_asked())
            };
            // `need` can have changed and be again what it was at the last look. A request made meanwhile still counts.
            if (need, looks_asked) != (self.need, self.looks_asked) {
                (self.need, self.looks_asked) = (need, looks_asked);
                self.looked = Instant::now();
                // At once for a tunnel, since the network can have changed while it was made.
                self.looking = match need {
                    Need::Nothing => {
                        self.net_changes = None;
                        false
                    }
                    Need::Watch(Watched { mode, .. }) => goes_by_the_network(mode),
                    Need::Retry(_) => true,
                };
            }
            if !self.looking {
                self.wake().await;
                continue;
            }
            let mode = match need {
                Need::Nothing => {
                    self.looking = false;
                    continue;
                }
                Need::Watch(Watched { mode, .. }) => mode,
                Need::Retry(NextTry { mode, .. }) => mode,
            };
            if !goes_by_the_network(mode) {
                return Network::UNREAD;
            }
            // Before the read, so that no change falls between the two.
            self.subscribe();
            tokio::select! {
                biased;
                changed = self.facts.changed() => changed.expect("`self.connection` is a sender"),
                live = self.network.read(self.connection.tunnel_server()) => return live,
            }
        }
    }

    /// Waits until the connection has changed, or `need` is to be looked after.
    async fn wake(&mut self) {
        let next = self.looked + LOOK_EVERY;
        let look = match self.need {
            Need::Nothing => None,
            // A restart that the pace held back at the last look is made as soon as it allows it.
            Need::Watch(Watched { not_before, .. }) => match not_before {
                Some(allowed) if allowed > self.looked => Some(allowed.min(next)),
                _ => Some(next),
            },
            Need::Retry(NextTry { mode, due }) => match mode {
                TunnelMode::Full => Some(due.min(next)),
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

    /// Does what follows from `live`, which [`Self::due`] found. Not cancel-safe: it can run a start.
    pub(crate) async fn act(&mut self, live: Network) {
        let proxy = Arc::clone(&self.proxy);
        let mut pm = proxy.lock().await;
        if self.facts.has_changed().expect("`self.connection` is a sender") {
            // The look is from before that, and `due` makes another one.
            return;
        }
        self.looking = false;
        self.looked = Instant::now();
        self.keep(&mut pm, live).await;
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

    async fn keep(&mut self, pm: &mut ProxyManager<P, R, D>, live: Network) {
        let why = match pm.next_step(&live) {
            NetStep::Rest => return,
            NetStep::Unread => return,
            NetStep::AwaitNetwork => return,
            NetStep::AwaitPace => return,
            NetStep::Start => "trying to connect again",
            NetStep::StartAfresh => "the network changed: trying to connect again",
            NetStep::Restart(cause) => cause.sentence(),
            NetStep::RestartAfresh(cause) => cause.sentence(),
        };
        // Admitted with the proxy taken: a Disconnect before that has ended the connection, and one after it ends this try.
        let Ok(cancel) = self.lifecycle.admit_start() else {
            // The Exit can fail.
            tracing::info!("Hole is exiting: the next try to connect is put off");
            pm.put_off_next_try();
            return;
        };
        tracing::info!("{why}");
        let again = pm.try_again(live.default_routes, cancel);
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

/// Whether a connection in `mode` is made over the machine's default routes, and depends on them.
fn goes_by_the_network(mode: TunnelMode) -> bool {
    match mode {
        TunnelMode::Full => true,
        TunnelMode::SocksOnly => false,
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
