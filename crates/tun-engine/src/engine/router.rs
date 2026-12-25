//! The [`Router`] trait — caller-supplied per-connection policy.
//!
//! The engine routes inbound flows from the TUN to a single shared
//! `Router` impl. The trait is deliberately shape-agnostic: for each TCP
//! connection the engine hands the Router a byte stream + 5-tuple, and
//! for each UDP flow a [`UdpFlow`] handle + 5-tuple. What the Router does
//! with that is its business — splice into a SOCKS5 upstream, open a
//! direct bypass socket, filter, block, anything.
//!
//! The Router also answers each ICMP or ICMPv6 query the host sends into the TUN with an [`IcmpAnswer`]. The engine
//! reassembles fragments first and drops ICMP errors, link-scoped traffic and messages that are not queries, so only
//! queries arrive. Hole's policy for them: `docs/contributing/architecture/datapath.md`, "ICMP queries".

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;

use async_trait::async_trait;

use super::icmp::{IcmpAnswer, IcmpQuery};
use super::tcp_flow::TcpFlow;
use super::udp_flow::UdpFlow;

/// 5-tuple metadata for an accepted TCP connection. Passed to
/// [`Router::route_tcp`] alongside the flow's byte stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpMeta {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// 5-tuple metadata for a UDP flow. Passed to [`Router::route_udp`]
/// alongside the flow handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpMeta {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// Per-flow dispatch policy. The engine invokes one of these methods for
/// every inbound TCP connection, UDP flow or ICMP query it sees on the TUN.
///
/// The engine clones an `Arc<dyn Router>` into each spawned handler task,
/// so impls must be `Send + Sync + 'static` and reasonably cheap to share.
/// Router state (filter rules, DNS caches, upstream config) typically
/// lives behind `Arc`/`ArcSwap` so handlers can read it lock-free.
///
/// Return values: `route_tcp` and `route_udp`'s `io::Result<()>` is logged at
/// `debug!` on `Err`; `route_icmp_query`'s [`IcmpRoute`] gives what the engine
/// writes back. The engine does not retry — the Router owns its own dispatch
/// lifecycle.
#[async_trait]
pub trait Router: Send + Sync + 'static {
    /// Handle a newly-accepted TCP connection.
    ///
    /// The flow is an `AsyncRead + AsyncWrite` with an extra
    /// [`TcpFlow::peek`] for sniffing the first bytes (SNI, HTTP Host).
    /// Dropping the flow closes the connection with a FIN, after everything written to it. A client that still sends then
    /// gets a reset, once its system has acknowledged all of that.
    ///
    /// The flow's reads end once the client has closed its sending half and every byte before that has been read.
    /// The client may still be waiting for the answer, so the flow's writes go on reaching it.
    ///
    /// The reads end the same way when the client's connection is gone. [`TcpFlow::client_end`] tells the two apart, at
    /// once and even if the Router neither reads nor writes; what the client sent before can still be read.
    async fn route_tcp(&self, meta: TcpMeta, flow: TcpFlow) -> io::Result<()>;

    /// Handle a new UDP flow (first datagram seen for this 5-tuple).
    ///
    /// The flow's `recv()` returns `None` when the engine's idle-sweep
    /// evicts the flow. The idiom is `while let Some(pkt) = flow.recv().await`.
    async fn route_udp(&self, meta: UdpMeta, flow: UdpFlow) -> io::Result<()>;

    /// Decide an ICMP query read off the TUN; the engine writes the answer back to the query's sender. Called on the
    /// engine's packet loop, so it must return without waiting.
    fn route_icmp_query(&self, query: IcmpQuery) -> IcmpRoute;
}

/// How a [`Router`] answers an ICMP query.
pub enum IcmpRoute {
    /// The Router's own answer, known at once.
    Answered(IcmpAnswer),
    /// The query is sent on, and its answer is what the wait resolves to. The engine may drop the wait before polling
    /// it, and drops it when its cancel token fires, so the wait must send nothing until polled and own nothing whose
    /// cleanup that drop would skip, above all nothing the kernel can still write into. The engine holds the Router
    /// until the answer is queued for the TUN.
    Forwarded(Pin<Box<dyn Future<Output = IcmpAnswer> + Send>>),
}

/// What the driver does with an [`IcmpRoute`].
pub(crate) enum IcmpAdmission<P> {
    /// Write the answer now.
    Write(IcmpAnswer),
    /// Await the answer, holding the in-flight resource `P` until it is written.
    Await {
        wait: Pin<Box<dyn Future<Output = IcmpAnswer> + Send>>,
        permit: P,
    },
    /// Drop the query unanswered.
    Drop,
}

impl IcmpRoute {
    /// Only a forwarded query counts against the in-flight limit, so an answer the Router gives at once never waits
    /// behind a slow forwarded one. `acquire` takes the forwarded query's in-flight resource, `None` at the limit.
    pub(crate) fn admit<P>(self, acquire: impl FnOnce() -> Option<P>) -> IcmpAdmission<P> {
        match self {
            IcmpRoute::Answered(answer) => IcmpAdmission::Write(answer),
            IcmpRoute::Forwarded(wait) => match acquire() {
                Some(permit) => IcmpAdmission::Await { wait, permit },
                None => IcmpAdmission::Drop,
            },
        }
    }
}

#[cfg(test)]
#[path = "router_tests.rs"]
mod router_tests;
