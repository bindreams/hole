//! `Socks5Endpoint` — carries flows through a SOCKS5 server.
//!
//! L4 mechanism (speaks SOCKS5 over L3 TCP) satisfying the L3 [`Endpoint`]
//! contract. The SOCKS5 server's address is a full [`SocketAddr`], not
//! constrained to loopback; hole points it at `127.0.0.1:<ss_local_port>`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{copy, copy_buf, split, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tun_engine::helpers::{socks5_connect, Socks5UdpRelay};
use tun_engine::{TcpFlow, UdpFlow, UdpSender};

use super::Endpoint;

pub struct Socks5Endpoint {
    addr: SocketAddr,
    /// Plugin name threaded through from [`crate::proxy::config`], used
    /// as a diagnostic in warn logs when the router drops UDP for a
    /// TCP-only plugin. Read via [`Endpoint::plugin_name`]. `None` when
    /// no plugin is configured.
    plugin_name: Option<String>,
    /// Whether the SS↔server chain can carry UDP. Not a property of
    /// SOCKS5 itself (SOCKS5 always supports UDP via ASSOCIATE) — this
    /// reflects the plugin chain's reported capability, derived from the
    /// live sitrep `transports` via `udp_available_from_chain` in
    /// `proxy_manager.rs`.
    udp_supported: bool,
    /// Whether the way to the server carries a half close:
    /// `PluginDescriptor::carries_half_close`, or `true` without a plugin.
    carries_half_close: bool,
    /// Static label for [`Endpoint::name`].
    label: String,
}

impl Socks5Endpoint {
    pub fn new(addr: SocketAddr, plugin_name: Option<String>, udp_supported: bool, carries_half_close: bool) -> Self {
        let label = match &plugin_name {
            Some(name) => format!("socks5({name})"),
            None => "socks5".to_string(),
        };
        Self {
            addr,
            plugin_name,
            udp_supported,
            carries_half_close,
            label,
        }
    }

    /// SOCKS5 server address. Exposed for diagnostics.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Copy both ways until both sides have ended. Like `copy_bidirectional`, except that the app's end is passed on
    /// only where the answer survives it; where it does not, the relay also ends once the app's connection is gone.
    async fn relay<U>(&self, flow: &mut TcpFlow, upstream: U) -> io::Result<()>
    where
        U: AsyncRead + AsyncWrite + Unpin,
    {
        let (from_server, mut to_server) = split(upstream);
        // Outside the futures below, so that dropping one of them loses no byte of the answer.
        let mut from_server = BufReader::new(from_server);

        {
            // Bytes a `peek` left inside `flow` are read first.
            let (mut from_app, mut to_app) = split(&mut *flow);
            let mut request = pin!(async {
                let sent = copy(&mut from_app, &mut to_server).await?;
                // `sslocal` drops a connection that ends before its first byte.
                let pass_end_on = self.carries_half_close && sent > 0;
                if pass_end_on {
                    to_server.shutdown().await?;
                }
                io::Result::Ok(pass_end_on)
            });
            let mut answer = pin!(async {
                copy_buf(&mut from_server, &mut to_app).await?;
                to_app.shutdown().await
            });
            tokio::select! {
                end_passed_on = &mut request => {
                    if end_passed_on? {
                        return answer.await;
                    }
                }
                ended = &mut answer => {
                    ended?;
                    request.await?;
                    return Ok(());
                }
            }
        }

        // The app has finished sending, and the server is not told.
        loop {
            let chunk = tokio::select! {
                chunk = from_server.fill_buf() => chunk?,
                () = flow.client_gone() => return Ok(()),
            };
            if chunk.is_empty() {
                return flow.shutdown().await;
            }
            let written = flow.write(chunk).await?;
            from_server.consume(written);
        }
    }
}

#[async_trait]
impl Endpoint for Socks5Endpoint {
    async fn serve_tcp(&self, flow: &mut TcpFlow, dst: SocketAddr) -> io::Result<()> {
        let upstream = socks5_connect(self.addr, dst).await?;
        self.relay(flow, upstream).await
    }

    async fn serve_udp(&self, mut flow: UdpFlow, dst: SocketAddr) -> io::Result<()> {
        // Precondition: `HoleRouter::resolve_udp` drops
        // `Proxy` + UDP when `!supports_udp()`, so this endpoint never
        // serves UDP on a TCP-only plugin. `udp_supported` is immutable, so
        // this is a true contract — assert it (zero-cost in release).
        debug_assert!(
            self.udp_supported,
            "serve_udp on TCP-only SOCKS5 endpoint — HoleRouter cascade should have dropped this UDP flow"
        );

        let relay = Arc::new(Socks5UdpRelay::associate(self.addr).await?);

        // Reader task: pull replies from the relay and inject back into the flow.
        let relay_rx = Arc::clone(&relay);
        let sender: UdpSender = flow.sender();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _src)) = relay_rx.recv_from(&mut buf).await {
                if sender.send(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });

        // Forwarder: pull inbound datagrams from the flow, send via relay.
        while let Some(payload) = flow.recv().await {
            if relay.send_to(dst, &payload).await.is_err() {
                break;
            }
        }
        Ok(())
    }

    fn supports_udp(&self) -> bool {
        self.udp_supported
    }

    fn supports_dst_family(&self, _dst: IpAddr) -> bool {
        // SOCKS5 carries both families natively via ATYP. The upstream SS
        // server is responsible for reaching the address; from hole's
        // perspective any dst is always deliverable.
        true
    }

    fn name(&self) -> &str {
        &self.label
    }

    fn plugin_name(&self) -> Option<&str> {
        self.plugin_name.as_deref()
    }
}

#[cfg(test)]
#[path = "socks5_tests.rs"]
mod socks5_tests;
