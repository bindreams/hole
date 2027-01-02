//! The one reader of the machine's default routes for the tries of a connection.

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
    reads: Measurements<(), Option<Upstream>>,
}

/// The machine's default routes from before a try changed any route. They are read beside the try, which waits for nothing.
pub(crate) enum NetworkBefore {
    /// `None`: not known.
    Known(Option<Upstream>),
    Reading {
        reads: Measurements<(), Option<Upstream>>,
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

    /// What is known by now.
    pub(crate) fn found(self) -> Option<Upstream> {
        match self {
            Self::Known(found) => found,
            Self::Reading { reads, before } => reads.ended_since(before)?.measured,
        }
    }
}

/// `None`: the default routes could not be read.
impl Finding for Option<Upstream> {
    const SUBJECT: &'static str = "the computer's default routes";
    const THREAD: &'static str = "default-routes";

    fn nothing() -> Self {
        None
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

    /// The machine's default routes, by a read that begins after this call. `None`, once logged, if they could not be read,
    /// or the system has not answered for [`OVERDUE`].
    ///
    /// Cancel-safe: who gives up, and the end of the process, wait for no read.
    pub(crate) async fn read(&self) -> Option<Upstream> {
        let read = self.reading();
        tokio::select! {
            biased;
            _ = self.reads.overdue(OVERDUE) => {
                tracing::warn!("the system has not answered what the computer's default routes are");
                None
            }
            ended = self.reads.take(|_| false, || (), read) => ended.measured,
        }
    }

    /// Begins a read that nobody waits for. While an earlier one is under way none begins, and nothing will be known.
    pub(crate) fn begin(&self) -> NetworkBefore {
        NetworkBefore::Reading {
            before: self.reads.begin((), self.reading()),
            reads: self.reads.clone(),
        }
    }

    fn reading(&self) -> impl FnOnce() -> Option<Upstream> + Send + 'static {
        let routing = Arc::clone(&self.routing);
        move || {
            let log = |error| {
                tracing::warn!(
                    error = &error as &dyn std::error::Error,
                    "the computer's default routes could not be read"
                );
            };
            routing.upstream().map_err(log).ok()
        }
    }
}

#[cfg(test)]
#[path = "network_reader_tests.rs"]
mod network_reader_tests;
