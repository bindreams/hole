//! Why the cascade refused a flow or an ICMP query, one enum per protocol, and what each reason does with it.
//!
//! Every per-reason decision is one exhaustive match here; `hole_router_tests` holds the scan that keeps it so. Each
//! reason's `rule_index` is the rule that decided; `None` is the default action.

use std::net::{IpAddr, SocketAddr};

use tun_engine::Refusal;

use crate::drop_sink::{DropSink, FlowProto};

/// Why a TCP flow was dropped.
#[derive(Debug, Clone, Copy)]
pub(super) enum TcpDrop {
    /// `FilterAction::Block`.
    RuleBlock { rule_index: Option<u32> },
    /// `FilterAction::Bypass` + no upstream interface of the destination's address family.
    BypassUnreachable { rule_index: Option<u32> },
    /// `FilterAction::Proxy` to the server's own address. Proxying it would loop.
    OwnServer { rule_index: Option<u32> },
}

impl TcpDrop {
    /// Records this drop of a flow to `dst` on `drops`. `domain` is the sniffed name.
    pub(super) fn record(self, drops: &dyn DropSink, dst: SocketAddr, domain: Option<&str>) {
        match self {
            TcpDrop::RuleBlock { rule_index } => drops.rule_block_tcp(rule_index, dst, domain),
            TcpDrop::BypassUnreachable { rule_index } => {
                drops.bypass_unreachable(rule_index, dst, FlowProto::Tcp);
            }
            TcpDrop::OwnServer { rule_index } => drops.own_server(rule_index, dst.port(), FlowProto::Tcp),
        }
    }
}

/// Why a UDP flow was dropped.
#[derive(Debug, Clone, Copy)]
pub(super) enum UdpDrop {
    /// `FilterAction::Block`.
    RuleBlock { rule_index: Option<u32> },
    /// `FilterAction::Proxy` + a plugin that cannot carry UDP.
    /// Privacy invariant — we refuse to leak UDP to the bypass.
    ProxyUnavailable { rule_index: Option<u32> },
    /// `FilterAction::Bypass` + no upstream interface of the destination's address family.
    BypassUnreachable { rule_index: Option<u32> },
    /// `FilterAction::Proxy` to the server's own address. Proxying it would loop.
    OwnServer { rule_index: Option<u32> },
}

impl UdpDrop {
    /// Records this drop of a flow to `dst` on `drops`. `plugin` is the proxy's plugin, named in the privacy drop.
    pub(super) fn record(self, drops: &dyn DropSink, dst: SocketAddr, plugin: Option<&str>) {
        match self {
            UdpDrop::RuleBlock { rule_index } => drops.rule_block_udp(rule_index, dst),
            UdpDrop::ProxyUnavailable { rule_index } => drops.udp_proxy_unavailable(rule_index, dst, plugin),
            UdpDrop::BypassUnreachable { rule_index } => {
                drops.bypass_unreachable(rule_index, dst, FlowProto::Udp);
            }
            UdpDrop::OwnServer { rule_index } => drops.own_server(rule_index, dst.port(), FlowProto::Udp),
        }
    }
}

/// Why an ICMP query was refused.
#[derive(Debug, Clone, Copy)]
pub(super) enum IcmpDrop {
    /// `FilterAction::Block`.
    RuleBlock { rule_index: Option<u32> },
    /// `FilterAction::Proxy`: no plugin carries ICMP.
    /// Refused, never bypassed, for the same reason as [`UdpDrop::ProxyUnavailable`].
    ProxyUnavailable { rule_index: Option<u32> },
    /// `FilterAction::Bypass` + no upstream interface of the destination's address family.
    BypassUnreachable { rule_index: Option<u32> },
}

impl IcmpDrop {
    /// The refusal the query is answered with.
    pub(super) fn refusal(self) -> Refusal {
        match self {
            IcmpDrop::RuleBlock { .. } => Refusal::AdministrativelyProhibited,
            IcmpDrop::ProxyUnavailable { .. } => Refusal::CannotCarry,
            IcmpDrop::BypassUnreachable { .. } => Refusal::NoRoute,
        }
    }

    /// Records this drop of a query to `dst` on `drops`.
    pub(super) fn record(self, drops: &dyn DropSink, dst: IpAddr) {
        match self {
            IcmpDrop::RuleBlock { rule_index } => drops.rule_block_icmp(rule_index, dst),
            IcmpDrop::ProxyUnavailable { rule_index } => drops.icmp_proxy_unavailable(rule_index, dst),
            IcmpDrop::BypassUnreachable { rule_index } => drops.icmp_bypass_unreachable(rule_index, dst),
        }
    }
}
