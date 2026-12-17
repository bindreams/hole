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
//! cascade in [`HoleRouter::resolve_endpoint`] maps role → mechanism.
//!
//! ## Per-flow dispatch
//!
//! 1. TCP only: peek the start of the payload and run the TLS SNI / HTTP Host
//!    sniffer to recover a domain (see [`crate::filter::sniffer`]). UDP has no
//!    peek equivalent and always matches on IP.
//! 2. Build a [`ConnInfo`] and run [`crate::filter::engine::decide`].
//! 3. Cascade the `FilterAction` + flow shape to a concrete endpoint via
//!    [`HoleRouter::resolve_endpoint`] (UDP/53 goes to `local_dns` first, ahead
//!    of the action), recording any drop reason on the [`DropSink`].
//! 4. Call `endpoint.serve_tcp` or `endpoint.serve_udp`.
//!
//! An ICMP query takes steps 2 and 3 like UDP, with no port. A drop is
//! answered with [`DropReason::icmp_refusal`]; the bypass, with what the
//! pinger brings back. The proxy never carries ICMP, and a proxied query is
//! refused rather than bypassed, as UDP is below.
//!
//! ## UDP-drop privacy invariant
//!
//! `FilterAction::Proxy` + UDP + `!proxy.supports_udp()` resolves to a
//! drop, **not** to `&self.bypass`. This is deliberate: falling back to
//! the clear-text bypass would leak UDP outside the encrypted tunnel.
//! Tunneled UDP needs a UDP-capable plugin (galoshes). The drop is recorded
//! on the [`DropSink`]. See `docs/contributing/architecture/datapath.md`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use tun_engine::helpers::BypassPinger;
use tun_engine::{IcmpAnswer, IcmpQuery, IcmpRoute, Router, TcpFlow, TcpMeta, UdpFlow, UdpMeta};

use crate::drop_sink::{DropSink, LoggingDropSink};
use crate::endpoint::{Endpoint, InterfaceEndpoint, LocalDnsEndpoint, Socks5Endpoint};
use crate::filter;
use crate::filter::engine::{decide, ConnInfo, L4Proto};
use crate::filter::rules::RuleSet;
use hole_common::config::FilterAction;

mod drop_reason;

use drop_reason::DropReason;

// Constants ===========================================================================================================

/// Maximum bytes to peek for the sniffer (TLS ClientHello + HTTP request line).
const PEEK_BUF_SIZE: usize = 2048;

/// Maximum time to wait for the first payload bytes (for sniffer).
const PEEK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

// Pinger ==============================================================================================================

/// Carries a Bypass ICMP query out of the upstream interface and returns the remote's answer.
#[async_trait]
pub(crate) trait Pinger: Send + Sync {
    async fn forward(&self, query: &IcmpQuery) -> io::Result<IcmpAnswer>;
}

#[async_trait]
impl Pinger for BypassPinger {
    async fn forward(&self, query: &IcmpQuery) -> io::Result<IcmpAnswer> {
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
    /// UDP/53 flows to this endpoint instead of the proxy; `is_some()` is the
    /// sole gate. `None` disables interception (DNS disabled or SocksOnly mode).
    local_dns: Option<Box<dyn Endpoint>>,
    rules: Arc<ArcSwap<RuleSet>>,
}

impl HoleRouter {
    pub fn new(
        proxy: Socks5Endpoint,
        bypass: InterfaceEndpoint,
        pinger: BypassPinger,
        drops: LoggingDropSink,
        rules: RuleSet,
    ) -> Self {
        Self::with_endpoints(
            Box::new(proxy),
            Box::new(bypass),
            Box::new(pinger),
            Box::new(drops),
            None,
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
        rules: RuleSet,
    ) -> Self {
        Self::with_endpoints(
            Box::new(proxy),
            Box::new(bypass),
            Box::new(pinger),
            Box::new(drops),
            local_dns.map(|e| Box::new(e) as Box<dyn Endpoint>),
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
        rules: RuleSet,
    ) -> Self {
        Self {
            proxy,
            bypass,
            pinger: Arc::from(pinger),
            drops: Arc::from(drops),
            local_dns,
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

/// Cascade output: either a concrete endpoint to serve the flow, or a
/// drop reason for the router to record before dropping.
enum Dispatch<'a> {
    Endpoint(&'a dyn Endpoint),
    Drop(DropReason),
}

impl HoleRouter {
    /// Map a [`FilterAction`] + flow shape to a concrete endpoint, or to
    /// a drop reason when the cascade's privacy / reachability invariants
    /// preclude carrying the flow. An ICMP query resolves only to the
    /// bypass, which the pinger carries, or to a drop.
    fn resolve_endpoint(
        &self,
        action: FilterAction,
        l4: L4Proto,
        dst: SocketAddr,
        rule_index: Option<u32>,
    ) -> Dispatch<'_> {
        let rule_index = rule_index.unwrap_or(0);
        // UDP/53 is intercepted before the action cascade: a `LocalDnsEndpoint` takes precedence over any
        // `FilterAction`, so the forwarder answers even where a rule would Block, Bypass or Proxy the flow (a
        // `Block 8.8.8.8` rule still sends an app's hard-coded DNS through it).
        if l4 == L4Proto::Udp && dst.port() == 53 {
            if let Some(local) = self.local_dns.as_deref() {
                return Dispatch::Endpoint(local);
            }
        }
        match action {
            FilterAction::Proxy => match l4 {
                L4Proto::Tcp => Dispatch::Endpoint(self.proxy.as_ref()),
                // Privacy invariant: if proxy can't carry this UDP flow,
                // drop it. Do NOT fall back to the clear-text bypass.
                L4Proto::Udp if !self.proxy.supports_udp() => {
                    Dispatch::Drop(DropReason::UdpProxyUnavailable { rule_index })
                }
                L4Proto::Udp => Dispatch::Endpoint(self.proxy.as_ref()),
                // No plugin carries ICMP; the bypass would leak it as it would UDP.
                L4Proto::Icmp => Dispatch::Drop(DropReason::IcmpProxyUnavailable { rule_index }),
            },
            FilterAction::Bypass => {
                if !self.bypass.supports_dst_family(dst.ip()) {
                    return Dispatch::Drop(DropReason::BypassUnreachable { rule_index });
                }
                Dispatch::Endpoint(self.bypass.as_ref())
            }
            FilterAction::Block => Dispatch::Drop(DropReason::RuleBlock { rule_index }),
        }
    }

    /// Record a drop reason before the flow or query is released.
    fn log_drop(&self, reason: DropReason, dst: SocketAddr, domain: Option<&str>, l4: L4Proto) {
        reason.record(self.drops.as_ref(), dst, domain, l4, self.proxy.plugin_name());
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

        match self.resolve_endpoint(
            decision.action,
            L4Proto::Tcp,
            dst,
            decision.rule_index.map(|i| i as u32),
        ) {
            Dispatch::Endpoint(endpoint) => endpoint.serve_tcp(flow, dst).await,
            Dispatch::Drop(reason) => {
                self.log_drop(reason, dst, domain.as_deref(), L4Proto::Tcp);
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

        match self.resolve_endpoint(
            decision.action,
            L4Proto::Udp,
            dst,
            decision.rule_index.map(|i| i as u32),
        ) {
            Dispatch::Endpoint(endpoint) => endpoint.serve_udp(flow, dst).await,
            Dispatch::Drop(reason) => {
                self.log_drop(reason, dst, None, L4Proto::Udp);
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
        let dst = SocketAddr::new(query.dst, 0);
        let conn_info = ConnInfo {
            dst,
            domain: None,
            proto: L4Proto::Icmp,
        };
        let decision = decide(&self.rules.load(), &conn_info);
        let rule_index = decision.rule_index.map(|i| i as u32);

        match self.resolve_endpoint(decision.action, L4Proto::Icmp, dst, rule_index) {
            Dispatch::Endpoint(endpoint) => {
                debug_assert!(
                    std::ptr::addr_eq(endpoint, self.bypass.as_ref()),
                    "the cascade served an ICMP query from a slot other than the bypass"
                );
                let pinger = Arc::clone(&self.pinger);
                let drops = Arc::clone(&self.drops);
                IcmpRoute::Forwarded(Box::pin(async move {
                    match pinger.forward(&query).await {
                        Ok(answer) => answer,
                        Err(e) => {
                            drops.bypass_icmp_failed(rule_index.unwrap_or(0), query.dst, &e);
                            IcmpAnswer::Silence
                        }
                    }
                }))
            }
            Dispatch::Drop(reason) => {
                self.log_drop(reason, dst, None, L4Proto::Icmp);
                IcmpRoute::Answered(IcmpAnswer::Refused(reason.icmp_refusal()))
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
