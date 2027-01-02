//! `DropSink` — where the router records flows it refused to carry.
//!
//! A drop is not a dispatch. The cascade in `HoleRouter` returns a
//! drop reason rather than an [`Endpoint`](crate::endpoint::Endpoint),
//! and the router drops the flow itself; nothing serves it. The sink is
//! therefore the only trace a dropped flow leaves, which is why it is a
//! trait: production wires [`LoggingDropSink`], and tests wire a
//! recording sink whose records make the drop assertable — including the
//! UDP-drop privacy invariant.
//!
//! The drop reasons ([`crate::hole_router`] holds the cascade):
//!
//! 1. `FilterAction::Block` — the user's rules asked to block.
//! 2. **Privacy invariant** — `FilterAction::Proxy` + UDP + the plugin
//!    cannot carry UDP. Falling back to the clear-text bypass would leak
//!    the flow outside the encrypted tunnel, violating the user's VPN
//!    guarantee. Do not 'fix' by cascading to `InterfaceEndpoint`.
//! 3. **ICMP through the proxy** — `FilterAction::Proxy` + an ICMP query.
//!    No plugin carries ICMP, and the bypass would leak it as in 2.
//! 4. **Reachability** — `FilterAction::Bypass` + no upstream interface
//!    of the destination's address family.
//! 5. **Own server** — `FilterAction::Proxy` + a TCP or UDP flow to the
//!    server's own address, which would loop through the tunnel.

pub mod block_log;
pub mod logging;
#[cfg(test)]
pub mod recording;

use std::net::{IpAddr, SocketAddr};

pub use logging::LoggingDropSink;
use tun_engine::helpers::PingerError;

/// The protocol of a dropped flow. An ICMP query is no flow and has methods of its own on [`DropSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowProto {
    Tcp,
    Udp,
}

/// Records why the cascade dropped a flow, and a bypassed ICMP query the
/// pinger failed to carry. One method per reason, so an explicit rule block,
/// the privacy drops, an unreachable destination and a failed bypass stay
/// distinguishable to whatever is on the other side. `rule_index` is the rule
/// that decided; `None` is the default action.
pub trait DropSink: Send + Sync {
    /// `FilterAction::Block` on a TCP flow. `domain` is the sniffed name
    /// when one was recovered.
    fn rule_block_tcp(&self, rule_index: Option<u32>, dst: SocketAddr, domain: Option<&str>);

    /// `FilterAction::Block` on a UDP flow. UDP has no peek, so no domain.
    fn rule_block_udp(&self, rule_index: Option<u32>, dst: SocketAddr);

    /// The privacy drop: `FilterAction::Proxy` + UDP + a TCP-only plugin.
    /// `plugin` is the configured plugin name, for diagnostic context.
    fn udp_proxy_unavailable(&self, rule_index: Option<u32>, dst: SocketAddr, plugin: Option<&str>);

    /// `FilterAction::Block` on an ICMP query to `dst`.
    fn rule_block_icmp(&self, rule_index: Option<u32>, dst: IpAddr);

    /// `FilterAction::Proxy` on an ICMP query to `dst`, which no plugin carries.
    fn icmp_proxy_unavailable(&self, rule_index: Option<u32>, dst: IpAddr);

    /// `FilterAction::Bypass` on an ICMP query to `dst` that the pinger failed to carry with `error`.
    fn bypass_icmp_failed(&self, rule_index: Option<u32>, dst: IpAddr, error: &PingerError);

    /// `FilterAction::Bypass` to a destination whose address family no
    /// upstream interface reaches.
    fn bypass_unreachable(&self, rule_index: Option<u32>, dst: SocketAddr, proto: FlowProto);

    /// `FilterAction::Bypass` on an ICMP query to `dst`, whose address family
    /// no upstream interface reaches.
    fn icmp_bypass_unreachable(&self, rule_index: Option<u32>, dst: IpAddr);

    /// `FilterAction::Proxy` on a flow to the server's own address. The address
    /// is not handed over, so no record can hold it.
    fn own_server(&self, rule_index: Option<u32>, port: u16, proto: FlowProto);
}
