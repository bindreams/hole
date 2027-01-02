//! A connection that should exist and is not there: what its last try met, and when the next one is due.
//!
//! [`Driver`](crate::reconciler::driver::Driver) makes the tries.

use std::sync::Arc;
use std::time::Duration;

use hole_common::protocol::{SessionSource, TunnelMode};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use tun_engine::gateway::Upstream;
use tun_engine::routing::Routing;

use super::ProxyManager;
use crate::connection::{NextTry, PublishedRetry};
use crate::coverage::Coverage;
use crate::dns::system::Dns;
use crate::proxy::{Proxy, ProxyError};
use crate::reconciler::net_step::{net_step, FailedTry, NetStep};
use crate::started_by::StartedBy;

/// The wait after the first failed try. Each later one doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(5 * 60);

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

/// See the module doc. When it is due is in the [`Connection`](crate::connection::Connection).
pub(super) struct Retry {
    source: SessionSource,
    /// The machine's default routes as last read. `None`: not read since the last try began, or the mode asks for none.
    seen: Option<Upstream>,
    published: PublishedRetry,
}

/// How a session of `source` carries traffic.
fn tunnel_mode(source: &SessionSource) -> TunnelMode {
    match source {
        SessionSource::Settings => TunnelMode::Full,
        SessionSource::Explicit(config) => config.tunnel_mode,
    }
}

/// The machine's default routes. `None`, once logged, if they could not be read.
async fn read_upstream<R: Routing>(routing: &Arc<R>) -> Option<Upstream> {
    let routing = Arc::clone(routing);
    // It can block.
    match tokio::task::spawn_blocking(move || routing.upstream()).await {
        Ok(Ok(upstream)) => Some(upstream),
        Ok(Err(error)) => {
            warn!(
                error = &error as &dyn std::error::Error,
                "the computer's default routes could not be read"
            );
            None
        }
        Err(error) => {
            warn!(
                error = &error as &dyn std::error::Error,
                "the read of the computer's default routes did not finish"
            );
            None
        }
    }
}

/// The default routes that a try of `source` begins with: a change during the try is one from these.
pub(super) async fn network_before_a_try<R: Routing>(
    routing: &Arc<R>,
    source: &SessionSource,
    cancel: &CancellationToken,
) -> Option<Upstream> {
    match tunnel_mode(source) {
        TunnelMode::Full if !cancel.is_cancelled() => read_upstream(routing).await,
        TunnelMode::Full => None,
        TunnelMode::SocksOnly => None,
    }
}

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// A try of `source` failed, over the network that it `found`.
    pub(super) fn await_next_try(&mut self, source: &SessionSource, found: Option<Upstream>) {
        let wait = self.pace.wait_after_failure();
        let next = NextTry {
            mode: tunnel_mode(source),
            due: Instant::now() + wait,
        };
        tracing::info!(wait_secs = wait.as_secs(), "the connection will be tried again");
        let published = match self.retry.take() {
            Some(last) => {
                last.published.set(next);
                last.published
            }
            None => self.connection.publish_retry(next),
        };
        self.retry = Some(Retry {
            source: source.clone(),
            seen: found,
            published,
        });
    }

    /// The connection is not tried again, and the next one begins with the first wait.
    pub(crate) fn end_retries(&mut self) {
        self.retry = None;
        self.pace.reset();
    }

    /// Whether to try again now, by the machine's default routes as they are. [`NetStep::Wait`] if nothing is tried.
    pub(crate) async fn next_step(&mut self) -> NetStep {
        let Some(retry) = &self.retry else {
            return NetStep::Wait;
        };
        let NextTry { mode, due } = retry.published.next();
        let live = match mode {
            TunnelMode::Full => read_upstream(&self.routing).await,
            TunnelMode::SocksOnly => None,
        };
        let retry = self.retry.as_mut().expect("seen above");
        let last = FailedTry {
            mode,
            seen: retry.seen.as_ref(),
            due: due <= Instant::now(),
        };
        let step = net_step(last, live.as_ref());
        if live.is_some() {
            retry.seen = live;
        }
        if step == NetStep::StartAfresh {
            self.pace.reset();
        }
        step
    }

    /// Tries the connection again.
    pub(crate) async fn try_again(&mut self, cancel: CancellationToken) -> Result<(), ProxyError> {
        let source = self.retry.as_ref().map(|retry| retry.source.clone());
        let source = source.expect("`next_step` found a connection to try again");
        let connecting = self.begin_connecting();
        self.start_begun(connecting, &source, Coverage::Uncovered, StartedBy::Retry, cancel)
            .await
    }

    /// The next try may not begin now: it waits once more.
    pub(crate) fn put_off_next_try(&mut self) {
        let Some(retry) = &self.retry else { return };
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
