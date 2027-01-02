//! A connection that should exist and is not there: what its last try met, and when the next one is due.
//!
//! [`Driver`](crate::reconciler::driver::Driver) makes the tries.

use std::time::Duration;

use hole_common::protocol::{SessionSource, TunnelMode};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tun_engine::gateway::Upstream;
use tun_engine::routing::Routing;

use super::ProxyManager;
use crate::connection::{NextTry, PublishedRetry};
use crate::coverage::Coverage;
use crate::dns::system::Dns;
use crate::network_reader::{NetworkBefore, NetworkReader};
use crate::proxy::{Proxy, ProxyError};
use crate::reconciler::net_step::{net_step, FailedTry, NetStep};
use crate::session_config::tunnel_mode;
use crate::started_by::{StartedBy, Unsaved};

/// The wait after the first failed try. Each later one doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(5 * 60);

/// Callers of what this is the message for act on a connection that they have seen to be tried again.
const TRIED_AGAIN: &str = "a connection is being tried again";

/// How long to wait after a failed try. Kept over a connection that is made, until that is seen to hold.
#[derive(Default)]
pub(super) struct Pace {
    failures: u32,
}

impl Pace {
    fn wait(&self) -> Duration {
        util::retry::exp_backoff(self.failures, FIRST_WAIT).min(LONGEST_WAIT)
    }

    fn wait_after_failure(&mut self) -> Duration {
        let wait = self.wait();
        self.failures = self.failures.saturating_add(1);
        wait
    }

    fn reset(&mut self) {
        self.failures = 0;
    }
}

/// When it is due is in the [`Connection`](crate::connection::Connection).
pub(super) struct Retry {
    source: SessionSource,
    /// That of the start that failed.
    coverage: Coverage,
    unsaved: Option<Unsaved>,
    /// The machine's default routes as last read. `None`: never read, or the mode asks for none.
    seen: Option<Upstream>,
    published: PublishedRetry,
}

/// Begins to read the default routes for a first try of `source`: a change during the try is one from these.
pub(super) fn network_before_a_try<R: Routing>(network: &NetworkReader<R>, source: &SessionSource) -> NetworkBefore {
    match tunnel_mode(source) {
        TunnelMode::Full => network.begin(),
        TunnelMode::SocksOnly => NetworkBefore::Known(None),
    }
}

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// A try of `source` failed, over the network that it `found`.
    pub(super) fn await_next_try(
        &mut self,
        source: &SessionSource,
        coverage: Coverage,
        unsaved: Option<Unsaved>,
        found: Option<Upstream>,
    ) {
        let wait = self.pace.wait_after_failure();
        let next = NextTry {
            mode: tunnel_mode(source),
            due: Instant::now() + wait,
        };
        tracing::info!(wait_secs = wait.as_secs(), "the connection will be tried again");
        let (published, seen) = match self.retry.take() {
            Some(last) => {
                last.published.set(next);
                (last.published, last.seen)
            }
            None => (self.connection.publish_retry(next), None),
        };
        self.retry = Some(Retry {
            source: source.clone(),
            coverage,
            unsaved,
            seen: found.or(seen),
            published,
        });
    }

    /// A person asks for the connection that is being tried: one that connects is saved, as their own would be.
    /// `unblocks`: how many Unblocks had been saved when they asked.
    pub(crate) fn save_later_success(&mut self, unblocks: u64) {
        let retry = self.retry.as_mut().expect(TRIED_AGAIN);
        let asked_before = retry.unsaved.map_or(0, |unsaved| unsaved.unblocks);
        retry.unsaved = Some(Unsaved {
            unblocks: unblocks.max(asked_before),
        });
    }

    /// The connection is not tried again, and the next one begins with the first wait.
    pub(crate) fn end_retries(&mut self) {
        self.retry = None;
        self.pace.reset();
    }

    /// What the last try that failed had to save.
    pub(super) fn unsaved(&self) -> Option<Unsaved> {
        self.retry.as_ref()?.unsaved
    }

    /// Whether to try again now. `live`: the machine's default routes as they are, or `None` if they were not read.
    pub(crate) fn next_step(&mut self, live: Option<&Upstream>) -> NetStep {
        let retry = self.retry.as_mut().expect(TRIED_AGAIN);
        let NextTry { mode, due } = retry.published.next();
        let last = FailedTry {
            mode,
            seen: retry.seen.as_ref(),
            due: due <= Instant::now(),
        };
        let step = net_step(last, live);
        if live.is_some() {
            retry.seen = live.cloned();
        }
        if step == NetStep::StartAfresh {
            self.pace.reset();
        }
        step
    }

    /// Tries the connection again, over the network that [`Self::next_step`] was told of. One that connects is saved as the
    /// person's first try would have been.
    pub(crate) async fn try_again(
        &mut self,
        found: Option<Upstream>,
        cancel: CancellationToken,
    ) -> Result<(), ProxyError> {
        let retry = self.retry.as_ref().expect(TRIED_AGAIN);
        let (source, coverage, unsaved) = (retry.source.clone(), retry.coverage, retry.unsaved);
        let connecting = self.begin_connecting();
        self.start_over(
            connecting,
            &source,
            coverage,
            StartedBy::Retry,
            NetworkBefore::Known(found),
            cancel,
        )
        .await?;
        if let Some(Unsaved { unblocks }) = unsaved {
            // Nobody waits for the answer, and a failure is logged.
            let _ = self.persist_after_start(source, unblocks).await;
        }
        Ok(())
    }

    /// The next try may not begin now: it waits once more.
    pub(crate) fn put_off_next_try(&mut self) {
        let retry = self.retry.as_ref().expect(TRIED_AGAIN);
        let next = NextTry {
            due: Instant::now() + self.pace.wait(),
            ..retry.published.next()
        };
        retry.published.set(next);
    }

    /// The settings changed: a connection made from them is tried at once.
    pub(crate) fn retry_with_new_settings(&mut self) {
        let Some(retry) = &self.retry else { return };
        match retry.source {
            SessionSource::Settings => {
                let next = NextTry {
                    due: Instant::now(),
                    ..retry.published.next()
                };
                retry.published.set(next);
                self.pace.reset();
            }
            SessionSource::Explicit(_) => {}
        }
    }

    /// A session has run for a while: if it still does, the next failure is a first one again.
    pub(crate) fn session_holds(&mut self) {
        if self.posture.session().is_some() && self.ended_part().is_none() {
            self.pace.reset();
        }
    }
}

#[cfg(test)]
#[path = "retry_tests.rs"]
mod retry_tests;
