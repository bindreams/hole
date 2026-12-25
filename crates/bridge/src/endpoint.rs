//! `Endpoint` — hole-bridge's per-flow outbound transport abstraction.
//!
//! An `Endpoint` is "a way to materialize a flow's 5-tuple into a real
//! outbound I/O resource." The trait is deliberately L3-shaped: it takes
//! a `SocketAddr` and carries bytes to that destination. Higher-layer
//! concerns (name recovery, policy) live in [`crate::hole_router`].
//!
//! See [`crate::hole_router`] for the role→mechanism wiring (Proxy →
//! [`Socks5Endpoint`], Bypass → [`InterfaceEndpoint`]) and the full
//! cascade. Blocking is not a mechanism and has no `Endpoint`: the router
//! releases a dropped flow inline, and the flow is only recorded, on
//! [`crate::drop_sink::DropSink`].
//!
//! Tests wire any mechanism to any slot through the crate-private
//! `HoleRouter::with_endpoints`, substituting `mock::MockEndpoint` for
//! the served slots and `crate::drop_sink::recording::RecordingDropSink`
//! for the drop slot. Both are `cfg(test)`, so neither is linked into a
//! production build.
//!
//! ## UDP-drop privacy invariant
//!
//! UDP flows that resolve to `Proxy` but can't be proxied (TCP-only
//! plugin, [`Endpoint::supports_udp`] is `false`) are dropped, not
//! bypassed — see [`crate::hole_router`] and [`crate::drop_sink`].

pub mod interface;
pub mod local_dns;
#[cfg(test)]
pub mod mock;
mod relay;
pub mod socks5;
#[cfg(test)]
mod test_support;

use std::io;
use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use tun_engine::{TcpFlow, UdpFlow};

pub use interface::InterfaceEndpoint;
pub use local_dns::LocalDnsEndpoint;
pub use socks5::Socks5Endpoint;

/// A flow-carrying mechanism. Implementations take ownership of a flow
/// and drive it to completion at `dst`.
///
/// Capability accessors ([`supports_udp`], [`supports_dst_family`]) MUST be
/// pure functions of `&self` and stable for the endpoint's lifetime. The
/// router's cascade caches on these values; a runtime-varying capability
/// would silently leak flows past the cascade's drop gates.
///
/// [`supports_udp`]: Endpoint::supports_udp
/// [`supports_dst_family`]: Endpoint::supports_dst_family
#[async_trait]
pub trait Endpoint: Send + Sync {
    /// Carry a TCP flow to `dst`. Returns when both sides have ended the
    /// stream, or when the client's connection is gone and nothing it sent
    /// is still to be passed on; `relay::serve` has the exact rules.
    async fn serve_tcp(&self, flow: &mut TcpFlow, dst: SocketAddr) -> io::Result<()>;

    /// Carry a UDP flow to `dst`. Returns when the flow's idle sweep
    /// evicts it or when the peer closes.
    async fn serve_udp(&self, flow: UdpFlow, dst: SocketAddr) -> io::Result<()>;

    /// Whether this endpoint can carry UDP end-to-end. Drives the router
    /// cascade's privacy invariant: `Proxy + UDP + !supports_udp()` is
    /// dropped, not cascaded.
    fn supports_udp(&self) -> bool;

    /// Whether this endpoint can reach a destination of `dst`'s address
    /// family. For `InterfaceEndpoint` this is whether it has an upstream
    /// interface of that family; for `Socks5Endpoint` it is always `true`
    /// because SOCKS5 carries either family via ATYP.
    fn supports_dst_family(&self, dst: IpAddr) -> bool;

    /// Short diagnostic label (e.g. `"socks5(ex-ray)"`,
    /// `"interface(v4 #5, v6 none)"`). Backed by the endpoint's own storage — no
    /// allocation per call.
    fn name(&self) -> &str;

    /// Name of the plugin backing this mechanism, when one is configured.
    /// The router reads it off the proxy slot for the `plugin` field of
    /// the UDP-proxy-unavailable drop record. Mechanisms that have no
    /// plugin keep the default.
    fn plugin_name(&self) -> Option<&str> {
        None
    }
}

#[cfg(test)]
#[path = "endpoint_tests.rs"]
mod endpoint_tests;
