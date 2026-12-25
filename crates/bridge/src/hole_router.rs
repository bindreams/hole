//! `HoleRouter` — hole's [`tun_engine::Router`] impl.
//!
//! Wires two [`Endpoint`] mechanisms, a [`Pinger`], an optional in-tunnel DNS
//! interceptor and a [`DropSink`] into the filter engine and TUN dispatch shape
//! of `tun-engine`:
//!
//! - `proxy`: [`Socks5Endpoint`] —
//!   flows that should go through the SS tunnel.
//! - `bypass`: [`InterfaceEndpoint`] —
//!   flows that should egress via the real upstream interface.
//! - `pinger`: [`BypassPinger`] —
//!   ICMP queries the rules bypass, sent out of the same interface per family.
//! - `local_dns`: [`LocalDnsEndpoint`] —
//!   UDP/53 flows, answered in-process instead of reaching the cascade.
//! - `drops`: [`LoggingDropSink`] —
//!   records flows and queries the cascade refused to carry (nothing serves
//!   them), and bypassed queries the pinger failed to carry.
//!
//! ## Role vs. mechanism
//!
//! Field names encode *role* (why we chose this endpoint for the flow —
//! the [`FilterAction`] variant).
//! Field types encode *mechanism* (how the endpoint carries bytes). The
//! cascade, one `HoleRouter::resolve_*` per protocol, maps role → mechanism.
//!
//! ## Per-flow dispatch
//!
//! 1. TCP only: peek the start of the payload and run the TLS SNI / HTTP Host
//!    sniffer to recover a domain (see [`crate::filter::sniffer`]). UDP has no
//!    peek equivalent and always matches on IP.
//! 2. Build a [`ConnInfo`] and run [`crate::filter::engine::decide`].
//! 3. Cascade the `FilterAction` + flow shape to a concrete endpoint via
//!    [`HoleRouter::resolve_tcp`] or [`HoleRouter::resolve_udp`] (UDP/53 goes to `local_dns` first, ahead
//!    of the action, unless it is addressed to the server's own port), recording any drop reason on the [`DropSink`].
//! 4. Call `endpoint.serve_tcp` or `endpoint.serve_udp`.
//!
//! An ICMP query takes step 2 like UDP, with no port, and
//! [`HoleRouter::resolve_icmp`] gives it the pinger or a drop. A drop is
//! answered with [`IcmpDrop::refusal`]; the bypass, with what the pinger
//! brings back. The proxy never carries ICMP, and a proxied query is
//! refused rather than bypassed, as UDP is below.
//!
//! ## The server's own address
//!
//! A TCP or UDP flow to the address of the server the session is connected to is never proxied. The host route keeps
//! Hole's own connections to the server off the TUN; where it is missing, proxying such a connection opens another one
//! that arrives the same way, without end. A UDP flow to the server's own address and port is Hole's connection even on
//! port 53, so `local_dns` does not take it.
//!
//! ## UDP-drop privacy invariant
//!
//! `FilterAction::Proxy` + UDP + `!proxy.supports_udp()` resolves to a
//! drop, **not** to `&self.bypass`. This is deliberate: falling back to
//! the clear-text bypass would leak UDP outside the encrypted tunnel.
//! Tunneled UDP needs a UDP-capable plugin (galoshes). The drop is recorded
//! on the [`DropSink`]. See `docs/contributing/architecture/datapath.md`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use tun_engine::helpers::{BypassPinger, PingerError};
use tun_engine::{IcmpAnswer, IcmpQuery, IcmpRoute, Router, TcpFlow, TcpMeta, UdpFlow, UdpMeta};

use crate::drop_sink::{DropSink, LoggingDropSink};
use crate::endpoint::{Endpoint, InterfaceEndpoint, LocalDnsEndpoint, Socks5Endpoint};
use crate::filter;
use crate::filter::engine::{decide, ConnInfo, L4Proto};
use crate::filter::rules::RuleSet;
use hole_common::config::FilterAction;

mod drop_reason;

use drop_reason::{IcmpDrop, TcpDrop, UdpDrop};

// Constants ===========================================================================================================

/// Maximum bytes to peek for the sniffer (TLS ClientHello + HTTP request line).
const PEEK_BUF_SIZE: usize = 2048;

/// Maximum time to wait for the first payload bytes (for sniffer).
const PEEK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

// Pinger ==============================================================================================================

/// Carries a Bypass ICMP query out of the upstream interface and returns the remote's answer.
#[async_trait]
pub(crate) trait Pinger: Send + Sync {
    async fn forward(&self, query: &IcmpQuery) -> Result<IcmpAnswer, PingerError>;
}

#[async_trait]
impl Pinger for BypassPinger {
    async fn forward(&self, query: &IcmpQuery) -> Result<IcmpAnswer, PingerError> {
        BypassPinger::forward(self, query).await
    }
}

// HoleRouter ==========================================================================================================

pub struct HoleRouter {
    proxy: Box<dyn Endpoint>,
    bypass: Box<dyn Endpoint>,
    /// Carries the ICMP queries the cascade sends to the bypass.
    pinger: Arc<dyn Pinger>,
    drops: Arc<dyn DropSink>,
    /// Optional in-tunnel DNS interceptor. When `Some`, the cascade diverts
    /// UDP/53 flows to this endpoint instead of the proxy, except a flow to the
    /// server itself. `None` disables interception (DNS disabled or SocksOnly mode).
    local_dns: Option<Box<dyn Endpoint>>,
    /// The server the session is connected to, its address in canonical form.
    own_server: SocketAddr,
    rules: Arc<ArcSwap<RuleSet>>,
}

impl HoleRouter {
    pub fn new(
        proxy: Socks5Endpoint,
        bypass: InterfaceEndpoint,
        pinger: BypassPinger,
        drops: LoggingDropSink,
        own_server: SocketAddr,
        rules: RuleSet,
    ) -> Self {
        Self::with_endpoints(
            Box::new(proxy),
            Box::new(bypass),
            Box::new(pinger),
            Box::new(drops),
            None,
            own_server,
            rules,
        )
    }

    /// Construct with an in-tunnel DNS interceptor attached. When
    /// `Some(_)`, the UDP/53 cascade diverts to `local_dns` before
    /// falling through to the proxy path. `None` disables interception.
    pub fn with_local_dns(
        proxy: Socks5Endpoint,
        bypass: InterfaceEndpoint,
        pinger: BypassPinger,
        drops: LoggingDropSink,
        local_dns: Option<LocalDnsEndpoint>,
        own_server: SocketAddr,
        rules: RuleSet,
    ) -> Self {
        Self::with_endpoints(
            Box::new(proxy),
            Box::new(bypass),
            Box::new(pinger),
            Box::new(drops),
            local_dns.map(|e| Box::new(e) as Box<dyn Endpoint>),
            own_server,
            rules,
        )
    }

    /// Construct over the slots directly, so a caller can put any
    /// mechanism in any slot. The production constructors above are thin
    /// wrappers; this is the seam tests use to substitute doubles for
    /// `Socks5Endpoint`, `InterfaceEndpoint` and `BypassPinger`, all of
    /// which open real sockets, and for `LoggingDropSink`, whose only
    /// output is a log line.
    ///
    /// Crate-private: outside the crate, `new` and `with_local_dns` are
    /// the only ways to build a router, so the production wiring cannot
    /// be sidestepped in a production build.
    pub(crate) fn with_endpoints(
        proxy: Box<dyn Endpoint>,
        bypass: Box<dyn Endpoint>,
        pinger: Box<dyn Pinger>,
        drops: Box<dyn DropSink>,
        local_dns: Option<Box<dyn Endpoint>>,
        own_server: SocketAddr,
        rules: RuleSet,
    ) -> Self {
        Self {
            proxy,
            bypass,
            pinger: Arc::from(pinger),
            drops: Arc::from(drops),
            local_dns,
            own_server: SocketAddr::new(own_server.ip().to_canonical(), own_server.port()),
            rules: Arc::new(ArcSwap::from_pointee(rules)),
        }
    }

    /// Hot-swap the filter rules.
    pub fn swap_rules(&self, new_rules: RuleSet) {
        self.rules.store(Arc::new(new_rules));
    }

    /// Invalid (dropped) rules from the current ruleset.
    pub fn invalid_filters(&self) -> Vec<hole_common::protocol::InvalidFilter> {
        self.rules.load().dropped.clone()
    }
}

// Cascade =============================================================================================================

impl HoleRouter {
    /// Whether `dst` is the server's address, an IPv4-mapped form of either included. The port does not matter: the
    /// host route that should keep the connection off the TUN is per address.
    fn is_own_server(&self, dst: IpAddr) -> bool {
        dst.to_canonical() == self.own_server.ip()
    }

    /// Whether `dst` is the server's address and port, where Hole's own connections to it go.
    fn is_own_server_port(&self, dst: SocketAddr) -> bool {
        self.is_own_server(dst.ip()) && dst.port() == self.own_server.port()
    }

    /// The endpoint that serves a TCP flow to `dst` under `action`, or why none does.
    fn resolve_tcp(
        &self,
        action: FilterAction,
        dst: IpAddr,
        rule_index: Option<u32>,
    ) -> Result<&dyn Endpoint, TcpDrop> {
        match action {
            FilterAction::Proxy if self.is_own_server(dst) => Err(TcpDrop::OwnServer { rule_index }),
            FilterAction::Proxy => Ok(self.proxy.as_ref()),
            FilterAction::Bypass if !self.bypass.supports_dst_family(dst) => {
                Err(TcpDrop::BypassUnreachable { rule_index })
            }
            FilterAction::Bypass => Ok(self.bypass.as_ref()),
            FilterAction::Block => Err(TcpDrop::RuleBlock { rule_index }),
        }
    }

    /// The endpoint that serves a UDP flow to `dst` under `action`, or why none does.
    fn resolve_udp(
        &self,
        action: FilterAction,
        dst: SocketAddr,
        rule_index: Option<u32>,
    ) -> Result<&dyn Endpoint, UdpDrop> {
        // UDP/53 is intercepted before the action cascade: a `LocalDnsEndpoint` takes precedence over any
        // `FilterAction`, so the forwarder answers even where a rule would Block, Bypass or Proxy the flow (a
        // `Block 8.8.8.8` rule still sends an app's hard-coded DNS through it). A server on port 53 is left to the
        // cascade: the flow is Hole's own, not a DNS query, and the forwarder would send it back through the proxy.
        if dst.port() == 53 && !self.is_own_server_port(dst) {
            if let Some(local) = self.local_dns.as_deref() {
                return Ok(local);
            }
        }
        match action {
            FilterAction::Proxy if self.is_own_server(dst.ip()) => Err(UdpDrop::OwnServer { rule_index }),
            // Privacy invariant: if proxy can't carry this UDP flow,
            // drop it. Do NOT fall back to the clear-text bypass.
            FilterAction::Proxy if !self.proxy.supports_udp() => Err(UdpDrop::ProxyUnavailable { rule_index }),
            FilterAction::Proxy => Ok(self.proxy.as_ref()),
            FilterAction::Bypass if !self.bypass.supports_dst_family(dst.ip()) => {
                Err(UdpDrop::BypassUnreachable { rule_index })
            }
            FilterAction::Bypass => Ok(self.bypass.as_ref()),
            FilterAction::Block => Err(UdpDrop::RuleBlock { rule_index }),
        }
    }

    /// The pinger, which carries an ICMP query to `dst` that `action` bypasses, or why the query is refused.
    fn resolve_icmp(
        &self,
        action: FilterAction,
        dst: IpAddr,
        rule_index: Option<u32>,
    ) -> Result<&Arc<dyn Pinger>, IcmpDrop> {
        match action {
            // No plugin carries ICMP; the bypass would leak it as it would UDP.
            FilterAction::Proxy => Err(IcmpDrop::ProxyUnavailable { rule_index }),
            FilterAction::Bypass if !self.bypass.supports_dst_family(dst) => {
                Err(IcmpDrop::BypassUnreachable { rule_index })
            }
            FilterAction::Bypass => Ok(&self.pinger),
            FilterAction::Block => Err(IcmpDrop::RuleBlock { rule_index }),
        }
    }
}

// Router impl =========================================================================================================

#[async_trait]
impl Router for HoleRouter {
    async fn route_tcp(&self, meta: TcpMeta, mut flow: TcpFlow) -> io::Result<()> {
        self.dispatch_tcp(&mut flow, meta.dst).await
    }

    async fn route_udp(&self, meta: UdpMeta, flow: UdpFlow) -> io::Result<()> {
        self.dispatch_udp(meta, flow).await
    }

    fn route_icmp_query(&self, query: IcmpQuery) -> IcmpRoute {
        self.dispatch_icmp(query)
    }
}

// TCP dispatch ========================================================================================================

impl HoleRouter {
    async fn dispatch_tcp(&self, flow: &mut TcpFlow, dst: SocketAddr) -> io::Result<()> {
        let current_rules = self.rules.load();

        // Sniffer peek, only when domain rules exist: recovers TLS SNI or HTTP Host
        // from the first `PEEK_BUF_SIZE` bytes so domain rules can match.
        let mut domain: Option<String> = None;
        if current_rules.has_domain_rules {
            // `flow.peek` handles the sniffer-concurrency cap internally
            // via the engine-owned semaphore. A timeout returns `Ok(&[])`
            // so the `if let Ok` only swallows a legitimate close-during-
            // shutdown error, which we treat as "no peek payload".
            if let Ok(peeked) = flow.peek(PEEK_BUF_SIZE, PEEK_TIMEOUT).await {
                if !peeked.is_empty() {
                    if let Some(sni) = filter::peek(peeked) {
                        domain = Some(sni);
                    }
                }
            }
        }

        let conn_info = ConnInfo {
            dst,
            domain: domain.clone(),
            proto: L4Proto::Tcp,
        };
        let decision = decide(&current_rules, &conn_info);
        drop(current_rules);

        match self.resolve_tcp(decision.action, dst.ip(), decision.rule_index.map(|i| i as u32)) {
            Ok(endpoint) => endpoint.serve_tcp(flow, dst).await,
            Err(reason) => {
                reason.record(self.drops.as_ref(), dst, domain.as_deref());
                // Drop the flow. Closing the handler channel makes the driver
                // take its `Disconnected` arm — `socket.close()`, a graceful
                // FIN, gated on `may_send()`. No RST is emitted here.
                Ok(())
            }
        }
    }
}

// UDP dispatch ========================================================================================================

impl HoleRouter {
    async fn dispatch_udp(&self, meta: UdpMeta, flow: UdpFlow) -> io::Result<()> {
        let dst = meta.dst;

        let conn_info = ConnInfo {
            dst,
            domain: None,
            proto: L4Proto::Udp,
        };
        let current_rules = self.rules.load();
        let decision = decide(&current_rules, &conn_info);
        drop(current_rules);

        match self.resolve_udp(decision.action, dst, decision.rule_index.map(|i| i as u32)) {
            Ok(endpoint) => endpoint.serve_udp(flow, dst).await,
            Err(reason) => {
                reason.record(self.drops.as_ref(), dst, self.proxy.plugin_name());
                // Dropping the flow ends route_udp; any further datagrams
                // for the 5-tuple silently fail to enqueue until the
                // engine's idle sweep evicts the entry.
                Ok(())
            }
        }
    }
}

// ICMP dispatch =======================================================================================================

impl HoleRouter {
    /// Decides `query` by the IP rules alone (a query carries no name): a drop is answered at once with its reason's
    /// refusal, and the bypass is forwarded to the pinger.
    fn dispatch_icmp(&self, query: IcmpQuery) -> IcmpRoute {
        let conn_info = ConnInfo {
            dst: SocketAddr::new(query.dst, 0),
            domain: None,
            proto: L4Proto::Icmp,
        };
        let decision = decide(&self.rules.load(), &conn_info);
        let rule_index = decision.rule_index.map(|i| i as u32);

        match self.resolve_icmp(decision.action, query.dst, rule_index) {
            Ok(pinger) => {
                let pinger = Arc::clone(pinger);
                let drops = Arc::clone(&self.drops);
                IcmpRoute::Forwarded(Box::pin(async move {
                    match pinger.forward(&query).await {
                        Ok(answer) => answer,
                        Err(e) => {
                            drops.bypass_icmp_failed(rule_index, query.dst, &e);
                            IcmpAnswer::Silence
                        }
                    }
                }))
            }
            Err(reason) => {
                reason.record(self.drops.as_ref(), query.dst);
                IcmpRoute::Answered(IcmpAnswer::Refused(reason.refusal()))
            }
        }
    }
}

#[cfg(test)]
#[path = "hole_router_tests.rs"]
mod hole_router_tests;

#[cfg(test)]
#[path = "hole_router_dispatch_tests.rs"]
mod hole_router_dispatch_tests;
