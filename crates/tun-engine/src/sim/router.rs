//! A [`Router`] double that records every dispatched flow and ICMP query
//! instead of acting on it, so a test can drive the driver over a real wire
//! and assert on dispatch without a proxy, a bypass socket, or any of a
//! consumer's own cascade.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};

use crate::engine::{IcmpAnswer, IcmpQuery, IcmpRoute, Router, TcpFlow, TcpMeta, UdpFlow, UdpMeta};

/// One flow the router dispatched.
///
/// Holds `release`: firing it (or dropping it) is what lets `route_tcp`/
/// `route_udp` return, which drops the flow and — for TCP — releases the
/// connection's permit. A test that never touches `release` for a given
/// dispatch is deliberately holding that flow open for the rest of the
/// test.
pub enum Dispatch {
    Tcp {
        meta: TcpMeta,
        flow: TcpFlow,
        release: oneshot::Sender<()>,
    },
    Udp {
        meta: UdpMeta,
        flow: UdpFlow,
        release: oneshot::Sender<()>,
    },
    /// A forwarded query: its wait resolves to what is sent on `answer`, or [`IcmpAnswer::Silence`] if it is dropped.
    IcmpQuery {
        query: IcmpQuery,
        answer: oneshot::Sender<IcmpAnswer>,
    },
}

struct RecordingRouter {
    tx: mpsc::Sender<Dispatch>,
    /// The router's own answers to queries, by destination, given at once and never dispatched.
    answers: HashMap<IpAddr, IcmpAnswer>,
}

#[async_trait]
impl Router for RecordingRouter {
    async fn route_tcp(&self, meta: TcpMeta, flow: TcpFlow) -> io::Result<()> {
        let (release, released) = oneshot::channel();
        self.tx
            .send(Dispatch::Tcp { meta, flow, release })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "test dropped the Dispatch receiver"))?;
        let _ = released.await;
        Ok(())
    }

    async fn route_udp(&self, meta: UdpMeta, flow: UdpFlow) -> io::Result<()> {
        let (release, released) = oneshot::channel();
        self.tx
            .send(Dispatch::Udp { meta, flow, release })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "test dropped the Dispatch receiver"))?;
        let _ = released.await;
        Ok(())
    }

    fn route_icmp_query(&self, query: IcmpQuery) -> IcmpRoute {
        if let Some(answer) = self.answers.get(&query.dst) {
            return IcmpRoute::Answered(answer.clone());
        }
        let tx = self.tx.clone();
        IcmpRoute::Forwarded(Box::pin(async move {
            let (answer, answered) = oneshot::channel();
            if tx.send(Dispatch::IcmpQuery { query, answer }).await.is_err() {
                return IcmpAnswer::Silence;
            }
            answered.await.unwrap_or(IcmpAnswer::Silence)
        }))
    }
}

/// A [`Router`] that reports every dispatched flow and ICMP query on the returned channel.
pub fn recording_router() -> (Arc<dyn Router>, mpsc::Receiver<Dispatch>) {
    recording_router_answering(HashMap::new())
}

/// A [`recording_router`] that answers a query to a destination in `answers` itself, at once, without dispatching it.
pub fn recording_router_answering(answers: HashMap<IpAddr, IcmpAnswer>) -> (Arc<dyn Router>, mpsc::Receiver<Dispatch>) {
    let (tx, rx) = mpsc::channel(64);
    (Arc::new(RecordingRouter { tx, answers }), rx)
}
