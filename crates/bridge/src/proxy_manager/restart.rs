//! A session that runs while the network under it changes, and its end for the one that replaces it.

use std::net::IpAddr;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tun_engine::gateway::Upstream;
use tun_engine::routing::Routing;

use super::retry::Retry;
use super::{install_standing_cover, look_for_own_group, until_rules_hold, ProxyManager};
use crate::connection::{Change, ChangeUnderWay, NextTry};
use crate::coverage::Coverage;
use crate::dns::system::Dns;
use crate::proxy::{Proxy, ProxyError};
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
    /// Puts up the block that a start would, if Lockdown is on and none is confirmed to be in force: Lockdown may have been
    /// turned on since the session began. Comes before [`Self::end_for_a_restart`], which opens the computer otherwise. An
    /// error leaves the session as it was.
    ///
    /// The block lets out the session that still runs: its TUN device, its server and Hole's own programs. That of the next
    /// session replaces it.
    pub(super) async fn block_for_a_restart(&mut self, cancel: &CancellationToken) -> Result<(), ProxyError> {
        let lockdown = self.effective_lockdown_intent();
        if !lockdown.installs_standing_cover() || self.cover_presence().is_confirmed_live() {
            return Ok(());
        }
        look_for_own_group(&self.own_group).await?;
        let session = &mut self.posture.session_mut().expect("a session runs").session;
        let (Some(server), Some(dispatcher)) = (self.connection.tunnel_server(), &session.dispatcher) else {
            debug_assert!(false, "only a session with a tunnel is made again");
            return Ok(());
        };
        let device = dispatcher.identity_while_open();
        if device.strong_count() == 0 {
            tracing::warn!(
                "the tunnel's device is gone: the connection is made again without a block until the next one is up"
            );
            return Ok(());
        }
        let plugin = session.plugin_chain().map(|chain| chain.binary());
        let cover = until_rules_hold(cancel, || {
            install_standing_cover(
                &*self.routing,
                &self.known_lockdown,
                &self.own_group,
                lockdown,
                server,
                device,
                plugin,
            )
        })
        .await?;
        if cover.is_some() {
            session.hold_standing_cover(cover);
        }
        Ok(())
    }

    /// The session that was to be made anew runs on until the pace allows it again.
    pub(super) fn hold_back_restart(&self) {
        let running = self.posture.session().expect("a session runs");
        running.published.hold_back(self.pace.not_before());
    }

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
