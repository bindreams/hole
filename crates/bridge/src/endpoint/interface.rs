//! `InterfaceEndpoint` — carries flows out a specific OS network interface.
//!
//! L1/L2 mechanism (binds sockets to a specific interface index before
//! connect) satisfying the L3 [`Endpoint`] contract. Used for bypass
//! flows that egress to the real internet without going through the SS
//! tunnel.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tun_engine::gateway::BypassUpstream;
use tun_engine::helpers::{create_bypass_tcp, create_bypass_udp};
use tun_engine::{TcpFlow, UdpFlow, UdpSender};

use super::relay::{serve, EndForwarding};
use super::Endpoint;

pub struct InterfaceEndpoint {
    upstream: BypassUpstream,
    label: String,
}

impl InterfaceEndpoint {
    pub fn new(upstream: BypassUpstream) -> Self {
        let named = |index: Option<u32>| index.map_or("none".to_owned(), |index| format!("#{index}"));
        Self {
            upstream,
            label: format!(
                "interface(v4 {}, v6 {})",
                named(upstream.ipv4_index),
                named(upstream.ipv6_index)
            ),
        }
    }

    /// The interface a flow to `dst` leaves by. Precondition: the `HoleRouter` cascade drops a `Bypass` flow when
    /// `!supports_dst_family(dst)`.
    fn interface_for(&self, dst: SocketAddr) -> u32 {
        self.upstream
            .interface_for(dst.ip())
            .expect("the HoleRouter cascade drops a Bypass flow whose family has no upstream interface")
    }

    /// [`serve_tcp`](Endpoint::serve_tcp) over what `connect` opens.
    pub(super) async fn serve_over<U>(
        flow: &mut TcpFlow,
        connect: impl Future<Output = io::Result<U>>,
    ) -> io::Result<()>
    where
        U: AsyncRead + AsyncWrite + Unpin,
    {
        serve(flow, connect, EndForwarding::Always).await
    }
}

#[async_trait]
impl Endpoint for InterfaceEndpoint {
    async fn serve_tcp(&self, flow: &mut TcpFlow, dst: SocketAddr) -> io::Result<()> {
        Self::serve_over(flow, create_bypass_tcp(dst, self.interface_for(dst))).await
    }

    async fn serve_udp(&self, mut flow: UdpFlow, dst: SocketAddr) -> io::Result<()> {
        let socket = create_bypass_udp(self.interface_for(dst), dst.is_ipv6()).await?;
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

    fn supports_dst_family(&self, dst: IpAddr) -> bool {
        self.upstream.interface_for(dst).is_some()
    }

    fn name(&self) -> &str {
        &self.label
    }
}
