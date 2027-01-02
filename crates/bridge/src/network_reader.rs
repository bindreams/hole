//! The one reader of the network under a connection that should exist.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tun_engine::gateway::Upstream;
use tun_engine::routing::Routing;

use crate::measurements::{Finding, Measurements};

/// How long a read may be out before who asked goes on without it.
const OVERDUE: Duration = Duration::from_secs(10);

/// Clones share the one read that is under way at a time.
pub(crate) struct NetworkReader<R> {
    routing: Arc<R>,
    reads: Measurements<(), Network>,
}

/// What a read found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Network {
    /// The machine's default routes. `None`: they could not be read, or nobody asked.
    pub(crate) default_routes: Option<Upstream>,
    /// Whether a new connection to the server would go into Hole's own tunnel. `false` if that could not be read.
    pub(crate) server_enters_tun: bool,
}

/// The machine's default routes from before a try changed any route. They are read beside the try, which waits for nothing.
pub(crate) enum NetworkBefore {
    /// `None`: not known.
    Known(Option<Upstream>),
    Reading {
        reads: Measurements<(), Network>,
        /// How many reads had begun before this one.
        before: u64,
    },
}

impl NetworkBefore {
    /// To be called before the try changes a route. A read that has not ended by now is not waited for, and its answer not
    /// used.
    pub(crate) fn settle(&mut self) {
        let now = std::mem::replace(self, Self::Known(None));
        *self = Self::Known(now.found());
    }

    /// What is known so far, without a read that is under way.
    pub(crate) fn known(&self) -> Option<&Upstream> {
        match self {
            Self::Known(found) => found.as_ref(),
            Self::Reading { .. } => None,
        }
    }

    /// What is known by now.
    pub(crate) fn found(self) -> Option<Upstream> {
        match self {
            Self::Known(found) => found,
            Self::Reading { reads, before } => reads.ended_since(before)?.measured.default_routes,
        }
    }
}

impl Network {
    pub(crate) const UNREAD: Self = Self {
        default_routes: None,
        server_enters_tun: false,
    };
}

impl Finding for Network {
    const SUBJECT: &'static str = "the computer's default routes";
    const THREAD: &'static str = "default-routes";

    fn nothing() -> Self {
        Self::UNREAD
    }
}

impl<R> Clone for NetworkReader<R> {
    fn clone(&self) -> Self {
        Self {
            routing: Arc::clone(&self.routing),
            reads: self.reads.clone(),
        }
    }
}

impl<R: Routing> NetworkReader<R> {
    pub(crate) fn new(routing: Arc<R>) -> Self {
        let reads = Measurements::default();
        Self { routing, reads }
    }

    /// The network, by a read that begins after this call. [`Network::UNREAD`], once logged, if the system has not answered
    /// for [`OVERDUE`]. `server`: that of the tunnel that runs.
    ///
    /// Cancel-safe: who gives up, and the end of the process, wait for no read.
    pub(crate) async fn read(&self, server: Option<IpAddr>) -> Network {
        let read = self.reading(server);
        tokio::select! {
            biased;
            _ = self.reads.overdue(OVERDUE) => {
                tracing::warn!("the system has not answered what the computer's default routes are");
                Network::UNREAD
            }
            ended = self.reads.take(|_| false, || (), read) => ended.measured,
        }
    }

    /// Begins a read that nobody waits for. While an earlier one is under way none begins, and nothing will be known.
    pub(crate) fn begin(&self) -> NetworkBefore {
        NetworkBefore::Reading {
            before: self.reads.begin((), self.reading(None)),
            reads: self.reads.clone(),
        }
    }

    fn reading(&self, server: Option<IpAddr>) -> impl FnOnce() -> Network + Send + 'static {
        let routing = Arc::clone(&self.routing);
        move || {
            // The server's route goes with the default route. Read before it, it is never found gone under one still there.
            let server_enters_tun = server.is_some_and(|server| enters_tun(&*routing, server));
            Network {
                default_routes: default_routes(&*routing),
                server_enters_tun,
            }
        }
    }
}

/// The machine's default routes, or `None`, once logged, if they could not be read.
pub(crate) fn default_routes(routing: &impl Routing) -> Option<Upstream> {
    let log = |error| {
        tracing::warn!(
            error = &error as &dyn std::error::Error,
            "the computer's default routes could not be read"
        );
    };
    routing.upstream().map_err(log).ok()
}

/// Whether a new connection to `server` would go into the tunnel. `false`, once logged, if that could not be read.
fn enters_tun(routing: &impl Routing, server: IpAddr) -> bool {
    let log = |error| {
        tracing::warn!(
            error = &error as &dyn std::error::Error,
            "the route to the server could not be read"
        );
    };
    routing.enters_tun(server).map_err(log).unwrap_or(false)
}

#[cfg(test)]
#[path = "network_reader_tests.rs"]
mod network_reader_tests;
