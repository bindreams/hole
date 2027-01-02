//! The one reader of the machine's default routes for a connection that is to be made again.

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
        let routing = Arc::clone(&self.routing);
        let read = move || {
            let log = |error| {
                tracing::warn!(
                    error = &error as &dyn std::error::Error,
                    "the computer's default routes could not be read"
                );
            };
            routing.upstream().map_err(log).ok()
        };
        tokio::select! {
            biased;
            _ = self.reads.overdue(OVERDUE) => {
                tracing::warn!("the system has not answered what the computer's default routes are");
                None
            }
            ended = self.reads.take(|_| false, || (), read) => ended.measured,
        }
    }
}

#[cfg(test)]
#[path = "network_reader_tests.rs"]
mod network_reader_tests;
