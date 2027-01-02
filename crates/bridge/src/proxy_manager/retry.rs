//! A connection that should exist: what its last try met, when the next one is due, and whether a session is made anew.
//!
//! [`Driver`](crate::reconciler::driver::Driver) makes the tries.

use std::time::Duration;

use hole_common::protocol::{SessionSource, TunnelMode};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tun_engine::gateway::Upstream;
use tun_engine::routing::Routing;

use super::ProxyManager;
use crate::connection::{NextTry, PublishedRetry, PublishedTry};
use crate::coverage::Coverage;
use crate::dns::system::Dns;
use crate::network_reader::{Network, NetworkBefore, NetworkReader};
use crate::proxy::{Proxy, ProxyError};
use crate::reconciler::net_step::{net_step, FailedTry, NetStep, Standing};
use crate::session_config::tunnel_mode;
use crate::started_by::{StartedBy, Unsaved};

/// The wait after the first failed try. Each later one doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(5 * 60);

/// Callers of what this is the message for act on a connection that they have seen to be tried again.
const TRIED_AGAIN: &str = "a connection is being tried again";

/// How long a session must run without a cause to make it anew before the pace begins anew.
const HOLDS_AFTER: Duration = Duration::from_secs(30);

/// How long to wait after a failed try, or before a session is made anew once more. Kept over a connection that is made,
/// until that is seen to hold.
#[derive(Default)]
pub(super) struct Pace {
    /// How many tries failed, and how many restarts were made or could not begin.
    failures: u32,
    /// When the wait that began with the bridge's last start is over.
    not_before: Option<Instant>,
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

    /// The bridge starts by itself. A session that this makes is not made anew before the wait is over.
    fn start_begins(&mut self) {
        self.not_before = Some(Instant::now() + self.wait());
    }

    fn count_restart(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    fn allows_a_restart(&self) -> bool {
        self.not_before.is_none_or(|allowed| allowed <= Instant::now())
    }

    pub(super) fn not_before(&self) -> Option<Instant> {
        self.not_before
    }

    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }
}

/// When it is due is in the [`Connection`](crate::connection::Connection).
pub(super) struct Retry {
    pub(super) source: SessionSource,
    /// That of the start that failed.
    pub(super) coverage: Coverage,
    pub(super) unsaved: Option<Unsaved>,
    /// The machine's default routes as last read. `None`: never read, or the mode asks for none.
    pub(super) seen: Option<Upstream>,
    pub(super) published: PublishedRetry,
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

    /// The connection is not tried again.
    pub(crate) fn end_retries(&mut self) {
        self.retry = None;
    }

    /// What the last try that failed had to save.
    pub(super) fn unsaved(&self) -> Option<Unsaved> {
        self.retry.as_ref()?.unsaved
    }

    /// Whether to try again now, or to make the session anew. A session that has ended by itself stays for whoever asks for
    /// its health.
    pub(crate) fn next_step(&mut self, live: &Network) -> NetStep {
        let step = if let Some(running) = self.posture.session_mut() {
            if running.ended_part().is_some() {
                return NetStep::Rest;
            }
            let held = running.since.elapsed() >= HOLDS_AFTER;
            let standing = match &running.tunnel {
                Some(tunnel) => tunnel.standing(self.pace.allows_a_restart()),
                None => Standing::ProxyOnly,
            };
            let step = net_step(standing, live);
            if let (Some(tunnel), Some(routes)) = (&mut running.tunnel, &live.default_routes) {
                tunnel.saw(routes);
            }
            let needless = match step {
                NetStep::Rest => true,
                // With the pace out of the way, for a network.
                NetStep::Wait => live.default_routes.is_some() && self.pace.allows_a_restart(),
                NetStep::Start => false,
                NetStep::StartAfresh => false,
                NetStep::Restart(_) => false,
                NetStep::RestartAfresh(_) => false,
            };
            if needless {
                running.published.forget_failed_restart();
            }
            if held && step == NetStep::Rest {
                self.pace.reset();
            }
            step
        } else {
            let retry = self.retry.as_mut().expect(TRIED_AGAIN);
            let NextTry { mode, due } = retry.published.next();
            let last = FailedTry {
                mode,
                seen: retry.seen.as_ref(),
                due: due <= Instant::now(),
            };
            let step = net_step(Standing::Failed(last), live);
            if let Some(routes) = &live.default_routes {
                retry.seen = Some(routes.clone());
            }
            step
        };
        match step {
            NetStep::StartAfresh => self.pace.reset(),
            NetStep::RestartAfresh(_) => self.pace.reset(),
            NetStep::Rest => {}
            NetStep::Wait => {}
            NetStep::Start => {}
            NetStep::Restart(_) => {}
        }
        step
    }

    /// Tries the connection again, or makes the session that runs anew, over the network that [`Self::next_step`] was told
    /// of. One that connects is saved as the person's first try would have been. A cancelled restart leaves a connection
    /// that is tried again. One whose block cannot be put up leaves the session, and is made again by the pace.
    pub(crate) async fn try_again(
        &mut self,
        found: Option<Upstream>,
        cancel: CancellationToken,
    ) -> Result<(), ProxyError> {
        self.pace.start_begins();
        // Before the try reads the settings, so that none are missed.
        let _replaceable = self.replaceable_by_new_settings(&cancel);
        let restarts = self.posture.session().is_some();
        let connecting = if restarts {
            if let Err(error) = self.block_for_a_restart(&cancel).await {
                match &error {
                    ProxyError::Cancelled => {}
                    error => {
                        tracing::error!(
                            error = error as &dyn std::error::Error,
                            "the block could not be put up, so the connection is not made again yet"
                        );
                        self.pace.count_restart();
                        let running = self.posture.session().expect("a session runs");
                        running.published.restart_failed(error.to_string());
                    }
                }
                self.hold_back_restart();
                return Err(error);
            }
            self.end_for_a_restart(found.clone()).await
        } else {
            self.begin_connecting()
        };
        let retry = self.retry.as_ref().expect(TRIED_AGAIN);
        let (source, coverage, unsaved) = (retry.source.clone(), retry.coverage, retry.unsaved);
        self.start_over(
            connecting,
            &source,
            coverage,
            StartedBy::Retry,
            NetworkBefore::Known(found),
            cancel,
        )
        .await?;
        if restarts {
            self.pace.count_restart();
        }
        if let Some(Unsaved { unblocks }) = unsaved {
            // Nobody waits for the answer, and a failure is logged.
            let _ = self.persist_after_start(source, unblocks).await;
        }
        Ok(())
    }

    /// Lets new settings end the try that `cancel` cancels, if they are what its config is made from.
    fn replaceable_by_new_settings(&self, cancel: &CancellationToken) -> Option<PublishedTry> {
        match self.connection_source().expect(TRIED_AGAIN) {
            SessionSource::Settings => Some(self.connection.publish_replaceable_try(cancel.clone())),
            SessionSource::Explicit(_) => None,
        }
    }

    /// The next try may not begin now: it waits once more. A session that was to be made anew runs on, and the next look
    /// finds it.
    pub(crate) fn put_off_next_try(&mut self) {
        let Some(retry) = &self.retry else { return };
        let next = NextTry {
            due: Instant::now() + self.pace.wait(),
            ..retry.published.next()
        };
        retry.published.set(next);
    }

    /// The config that the settings give has changed: a connection made from them is tried at once. One that runs takes
    /// them at its next start.
    pub(crate) fn retry_with_new_settings(&mut self) {
        match self.connection_source() {
            Some(SessionSource::Settings) => self.try_at_once(),
            Some(SessionSource::Explicit(_)) | None => {}
        }
    }

    /// What the connection waits for may be gone. One that is tried again is tried now, a session that is to be made anew
    /// is made anew now, and the pace begins anew. Nothing else is started.
    pub(crate) fn try_at_once(&mut self) {
        self.pace.reset();
        if let Some(retry) = &self.retry {
            let next = NextTry {
                due: Instant::now(),
                ..retry.published.next()
            };
            retry.published.set(next);
        }
        if let Some(running) = self.posture.session() {
            running.published.hold_back(self.pace.not_before());
        }
    }
}

#[cfg(test)]
#[path = "retry_tests.rs"]
mod retry_tests;
