//! `InterfaceEndpoint` — carries flows out a specific OS network interface.
//!
//! L1/L2 mechanism (binds sockets to a specific interface index before
//! connect) satisfying the L3 [`Endpoint`] contract. Used for bypass
//! flows that egress to the real internet without going through the SS
//! tunnel.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::copy_bidirectional;
use tun_engine::gateway::BypassUpstream;
use tun_engine::helpers::{create_bypass_tcp, create_bypass_udp};
use tun_engine::{TcpFlow, UdpFlow, UdpSender};

use super::Endpoint;

pub struct InterfaceEndpoint {
    upstream: BypassUpstream,
    label: String,
}

impl InterfaceEndpoint {
    pub fn new(upstream: BypassUpstream) -> Self {
        let ipv6 = upstream
            .ipv6_index
            .map_or("none".to_owned(), |index| format!("#{index}"));
        Self {
            upstream,
            label: format!("interface(v4 #{}, v6 {ipv6})", upstream.ipv4_index),
        }
    }

    /// The interface a flow to `dst` leaves by. Precondition: the `HoleRouter::resolve_endpoint` cascade drops
    /// `Bypass` + IPv6 when `!supports_ipv6_dst()`, so an IPv6 `dst` always has an interface.
    fn interface_for(&self, dst: SocketAddr) -> io::Result<u32> {
        let index = self.upstream.interface_for(dst.ip());
        debug_assert!(
            index.is_some(),
            "InterfaceEndpoint: IPv6 dst with no IPv6 upstream — cascade should have dropped"
        );
        index.ok_or_else(|| io::Error::from(io::ErrorKind::NetworkUnreachable))
    }
}

#[async_trait]
impl Endpoint for InterfaceEndpoint {
    async fn serve_tcp(&self, flow: &mut TcpFlow, dst: SocketAddr) -> io::Result<()> {
        let mut upstream = create_bypass_tcp(dst, self.interface_for(dst)?).await?;
        copy_bidirectional(flow, &mut upstream).await?;
        Ok(())
    }

    async fn serve_udp(&self, mut flow: UdpFlow, dst: SocketAddr) -> io::Result<()> {
        let socket = create_bypass_udp(self.interface_for(dst)?, dst.is_ipv6()).await?;
        socket.connect(dst).await?;
        let socket = Arc::new(socket);

        let socket_rx = Arc::clone(&socket);
        let sender: UdpSender = flow.sender();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = socket_rx.recv(&mut buf).await {
                if sender.send(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });

        while let Some(payload) = flow.recv().await {
            if socket.send(&payload).await.is_err() {
                break;
            }
        }
        Ok(())
    }

    fn supports_udp(&self) -> bool {
        // A raw OS socket bound to an interface always supports UDP.
        true
    }

    fn supports_ipv6_dst(&self) -> bool {
        self.upstream.ipv6_index.is_some()
    }

    fn name(&self) -> &str {
        &self.label
    }
}
