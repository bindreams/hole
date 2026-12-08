//! [`DropReason`]: why the cascade refused a flow or an ICMP query, and what each reason does with it.
//!
//! Every per-reason decision is one exhaustive match here; `hole_router_tests` holds the scan that keeps it so.

use std::net::SocketAddr;

use tun_engine::Refusal;

use crate::drop_sink::DropSink;
use crate::filter::engine::L4Proto;

/// A flow or query whose cascade resolved to a drop, tagged with the reason.
#[derive(Debug, Clone, Copy)]
pub(super) enum DropReason {
    /// The user's rule explicitly said `Block`.
    RuleBlock { rule_index: u32 },
    /// `FilterAction::Proxy` + UDP + the plugin cannot carry UDP.
    /// Privacy invariant — we refuse to leak UDP to the bypass.
    UdpProxyUnavailable { rule_index: u32 },
    /// `FilterAction::Proxy` + an ICMP query, which no plugin carries.
    /// Refused, never bypassed, for the same reason as `UdpProxyUnavailable`.
    IcmpProxyUnavailable { rule_index: u32 },
    /// `FilterAction::Bypass` + no upstream interface of the destination's address family.
    BypassUnreachable { rule_index: u32 },
}

impl DropReason {
    /// The refusal an ICMP query dropped for this reason is answered with.
    pub(super) fn icmp_refusal(self) -> Refusal {
        match self {
            DropReason::RuleBlock { .. } => Refusal::AdministrativelyProhibited,
            DropReason::IcmpProxyUnavailable { .. } => Refusal::CannotCarry,
            DropReason::BypassUnreachable { .. } => Refusal::NoRoute,
            DropReason::UdpProxyUnavailable { .. } => {
                debug_assert!(false, "UdpProxyUnavailable produced for an ICMP query");
                Refusal::CannotCarry
            }
        }
    }

    /// Records this drop of an `l4` flow or query to `dst` on `drops`. `domain` is a TCP flow's sniffed name; `plugin`
    /// is the proxy's plugin, named in the UDP privacy drop. An ICMP query's `dst` carries port 0.
    pub(super) fn record(
        self,
        drops: &dyn DropSink,
        dst: SocketAddr,
        domain: Option<&str>,
        l4: L4Proto,
        plugin: Option<&str>,
    ) {
        match (self, l4) {
            (DropReason::RuleBlock { rule_index }, L4Proto::Tcp) => drops.rule_block_tcp(rule_index, dst, domain),
            (DropReason::RuleBlock { rule_index }, L4Proto::Udp) => drops.rule_block_udp(rule_index, dst),
            (DropReason::RuleBlock { rule_index }, L4Proto::Icmp) => drops.rule_block_icmp(rule_index, dst.ip()),
            (DropReason::UdpProxyUnavailable { rule_index }, L4Proto::Udp) => {
                drops.udp_proxy_unavailable(rule_index, dst, plugin);
            }
            (DropReason::UdpProxyUnavailable { .. }, L4Proto::Tcp) => {
                debug_assert!(false, "UdpProxyUnavailable produced for a TCP flow");
            }
            (DropReason::UdpProxyUnavailable { .. }, L4Proto::Icmp) => {
                debug_assert!(false, "UdpProxyUnavailable produced for an ICMP query");
            }
            (DropReason::IcmpProxyUnavailable { rule_index }, L4Proto::Icmp) => {
                drops.icmp_proxy_unavailable(rule_index, dst.ip());
            }
            (DropReason::IcmpProxyUnavailable { .. }, L4Proto::Tcp) => {
                debug_assert!(false, "IcmpProxyUnavailable produced for a TCP flow");
            }
            (DropReason::IcmpProxyUnavailable { .. }, L4Proto::Udp) => {
                debug_assert!(false, "IcmpProxyUnavailable produced for a UDP flow");
            }
            (DropReason::BypassUnreachable { rule_index }, l4) => {
                drops.bypass_unreachable(rule_index, dst, l4.label());
            }
        }
    }
}
