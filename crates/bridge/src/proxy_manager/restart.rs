//! A session that runs while the network under it changes, and its end for the one that replaces it.

use std::net::IpAddr;

use tokio::time::Instant;
use tun_engine::gateway::Upstream;
use tun_engine::routing::Routing;

use super::retry::Retry;
use super::ProxyManager;
use crate::connection::{Change, ChangeUnderWay, NextTry};
use crate::coverage::Coverage;
use crate::dns::system::Dns;
use crate::proxy::Proxy;
use crate::reconciler::net_step::{RunningTunnel, ServerFamily, Standing};
use crate::session_config::tunnel_mode;
use crate::target::SessionEvent;

/// The network that a tunnel was made over.
pub(super) struct TunnelNetwork {
    pub(super) server: IpAddr,
    /// The machine's default routes from before the tunnel changed any. `None`: not read yet.
    pub(super) built_on: Option<Upstream>,
    /// The machine's default routes as last read.
    pub(super) seen: Option<Upstream>,
}

impl TunnelNetwork {
    /// `due`: whether the pace allows a restart.
    pub(super) fn standing(&self, due: bool) -> Standing<'_> {
        Standing::Tunnel(RunningTunnel {
            server: ServerFamily::of(self.server),
            built_on: self.built_on.as_ref(),
            seen: self.seen.as_ref(),
            due,
        })
    }

    pub(super) fn saw(&mut self, live: &Upstream) {
        self.built_on.get_or_insert_with(|| live.clone());
        self.seen = Some(live.clone());
    }
}

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// Ends the session that runs and has its connection tried again at once, over the network that was `found`. It is told
    /// as reconnecting from before the first thing is torn down. The block of the kill switch stays.
    pub(super) async fn end_for_a_restart(&mut self, found: Option<Upstream>) -> ChangeUnderWay {
        debug_assert!(self.retry.is_none(), "a session runs, so none is tried again");
        let running = self.posture.session().expect("a session runs");
        let source = running.source.clone();
        let seen = found.or_else(|| running.tunnel.as_ref()?.seen.clone());
        let published = self.connection.publish_retry(NextTry {
            mode: tunnel_mode(&source),
            due: Instant::now(),
        });
        self.retry = Some(Retry {
            source,
            // With Lockdown off nothing blocks between two sessions.
            coverage: Coverage::Uncovered,
            unsaved: None,
            seen,
            published,
        });
        let connecting = self.connection.begin(Change::Connecting);
        let ended = self.end(SessionEvent::Blipped, |_| {}).await;
        if let Err(error) = ended {
            tracing::warn!(
                error = &error as &dyn std::error::Error,
                "the proxy had ended with an error"
            );
        }
        connecting
    }
}
