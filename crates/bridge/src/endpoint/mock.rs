//! `MockEndpoint` — an [`Endpoint`] that reports what it was asked to
//! carry instead of opening a socket.
//!
//! Both production served slots dial for real: `Socks5Endpoint` connects
//! to the SOCKS5 server and `InterfaceEndpoint` binds a raw socket to an
//! interface index. A test may therefore never let a flow reach one. This
//! double makes observable which mechanism the cascade picked and, for the
//! UDP-drop privacy invariant, that the bypass slot was reached by nothing.

use std::io;
use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use tokio::sync::mpsc;
use tun_engine::gateway::BypassUpstream;
use tun_engine::{TcpFlow, UdpFlow};

use super::Endpoint;

/// What a [`MockEndpoint`] was handed, and for which destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    Tcp(SocketAddr),
    Udp(SocketAddr),
}

/// An upstream with an interface for each family: a [`MockEndpoint`] built with it reaches every destination.
pub const BOTH_FAMILIES: BypassUpstream = BypassUpstream {
    ipv4_index: Some(1),
    ipv6_index: Some(2),
};

pub struct MockEndpoint {
    label: &'static str,
    supports_udp: bool,
    reach: BypassUpstream,
    plugin_name: Option<&'static str>,
    served: mpsc::UnboundedSender<Served>,
}

impl MockEndpoint {
    /// Build an endpoint with fixed capabilities and no plugin, plus the
    /// receiver for everything it is asked to serve.
    ///
    /// The channel is unbounded: a bounded one could park a `serve_*`
    /// call inside a router the test is still awaiting, turning a full
    /// queue into a hang.
    pub fn new(
        label: &'static str,
        supports_udp: bool,
        reach: BypassUpstream,
    ) -> (Self, mpsc::UnboundedReceiver<Served>) {
        Self::build(label, supports_udp, reach, None)
    }

    /// Same, carrying a plugin name — what the cascade reads off the
    /// proxy slot for the `plugin` field of the UDP-proxy-unavailable
    /// drop record.
    pub fn with_plugin(
        label: &'static str,
        supports_udp: bool,
        reach: BypassUpstream,
        plugin_name: &'static str,
    ) -> (Self, mpsc::UnboundedReceiver<Served>) {
        Self::build(label, supports_udp, reach, Some(plugin_name))
    }

    fn build(
        label: &'static str,
        supports_udp: bool,
        reach: BypassUpstream,
        plugin_name: Option<&'static str>,
    ) -> (Self, mpsc::UnboundedReceiver<Served>) {
        let (served, rx) = mpsc::unbounded_channel();
        (
            Self {
                label,
                supports_udp,
                reach,
                plugin_name,
                served,
            },
            rx,
        )
    }
}

#[async_trait]
impl Endpoint for MockEndpoint {
    async fn serve_tcp(&self, _flow: &mut TcpFlow, dst: SocketAddr) -> io::Result<()> {
        // The report precedes the return, so a completed `serve_tcp` is a
        // happens-after edge for the receiver. Send errors mean the test
        // dropped its receiver, which is not this double's business.
        let _ = self.served.send(Served::Tcp(dst));
        Ok(())
    }

    async fn serve_udp(&self, _flow: UdpFlow, dst: SocketAddr) -> io::Result<()> {
        let _ = self.served.send(Served::Udp(dst));
        Ok(())
    }

    fn supports_udp(&self) -> bool {
        self.supports_udp
    }

    fn supports_dst_family(&self, dst: IpAddr) -> bool {
        self.reach.interface_for(dst).is_some()
    }

    fn name(&self) -> &str {
        self.label
    }

    fn plugin_name(&self) -> Option<&str> {
        self.plugin_name
    }
}

#[cfg(test)]
#[path = "mock_tests.rs"]
mod mock_tests;
