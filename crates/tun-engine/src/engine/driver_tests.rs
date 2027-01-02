//! The driver's accept and disposal dispatch, over a real smoltcp stack.
//!
//! `decide_admission` and `decide_disposal` are covered as pure functions in
//! their own suites; covered here is the half that turns their verdicts into
//! [`SocketStack`] calls — arms whose bodies are interchangeable to the
//! compiler and to any suite that only re-invokes the decision. Each test
//! asserts on what the client sees (a segment, or its absence) and what the
//! driver keeps (a connection entry, a permit, a slot), never on the verdict.
//!
//! The stack is polled at explicit instants rather than through
//! `Driver::smoltcp_now`, so no assertion here depends on the wall clock.

// A driver test owns the whole cancellation chain it builds; there is no
// caller-supplied token to propagate.
#![allow(clippy::disallowed_methods)]

use std::future::Future as _;
use std::io;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::task::{Context, Poll, Waker};

use smoltcp::socket::tcp;
use smoltcp::wire::{TcpControl, TcpSeqNumber};
use tokio::io::{AsyncWriteExt, Empty, Join, ReadBuf, Sink};
use tokio::sync::oneshot;

use super::super::icmp::IcmpQuery;
use super::super::router::IcmpRoute;
use super::super::tcp_test_support::*;
use super::super::udp_flow::UdpFlow;
use super::*;
use crate::device::TunIdentity;
use crate::engine::config::MutEngineConfig;
use crate::sim::{recording_router, Dispatch};

// Helpers =============================================================================================================

/// A router that never finishes a connection: these tests drive the socket
/// themselves, and the flow the driver handed it must stay open meanwhile.
struct HoldingRouter;

#[async_trait::async_trait]
impl Router for HoldingRouter {
    async fn route_tcp(&self, _meta: TcpMeta, _flow: TcpFlow) -> io::Result<()> {
        std::future::pending().await
    }

    async fn route_udp(&self, _meta: UdpMeta, _flow: UdpFlow) -> io::Result<()> {
        std::future::pending().await
    }

    fn route_icmp_query(&self, _query: IcmpQuery) -> IcmpRoute {
        IcmpRoute::Forwarded(Box::pin(std::future::pending()))
    }
}

/// A router that drops each TCP flow at once and reports that it has, so a
/// test can wait on the drop itself rather than on elapsed time.
struct DroppingRouter(std::sync::Mutex<Option<oneshot::Sender<()>>>);

#[async_trait::async_trait]
impl Router for DroppingRouter {
    async fn route_tcp(&self, _meta: TcpMeta, flow: TcpFlow) -> io::Result<()> {
        drop(flow);
        if let Some(dropped) = self.0.lock().unwrap().take() {
            let _ = dropped.send(());
        }
        Ok(())
    }

    async fn route_udp(&self, _meta: UdpMeta, _flow: UdpFlow) -> io::Result<()> {
        std::future::pending().await
    }

    fn route_icmp_query(&self, _query: IcmpQuery) -> IcmpRoute {
        IcmpRoute::Forwarded(Box::pin(std::future::pending()))
    }
}

/// The driver under test. Its TUN reads EOF and discards writes: these tests
/// drive the smoltcp layer through `stack` and never call [`Driver::run`].
type TestDriver = Driver<Join<Empty, Sink>>;

fn driver(max_connections: usize) -> TestDriver {
    driver_with(max_connections, Arc::new(HoldingRouter))
}

fn driver_with(max_connections: usize, router: Arc<dyn Router>) -> TestDriver {
    let config = MutEngineConfig {
        max_connections,
        ..MutEngineConfig::default()
    };

    Driver::new(
        Device::from_io(
            tokio::io::join(tokio::io::empty(), tokio::io::sink()),
            Arc::new(TunIdentity::synthetic(7, "sim0")),
            device_config(),
        ),
        router,
        Arc::new(config.freeze()),
        CancellationToken::new(),
    )
}

/// Offer one client SYN to the accept dispatch, and return the verdict's
/// effect on the wire. Checksumless, like every real inbound SYN — this suite
/// drives `Driver::settle_packet`, the real production entry point, and
/// [`checksumless_syn`] is the shape it actually receives.
fn offer_syn(d: &mut TestDriver, src: SocketAddr, dst: SocketAddr, isn: u32, now: i64) -> (SocketHandle, Vec<Segment>) {
    d.stack.ensure_listener(dst.port());
    d.stack.enqueue_rx(checksumless_syn(src, dst, isn));
    d.stack.poll(t(now));
    let handle = d.stack.listener(dst.port()).expect("a listener took the SYN");

    d.accept_tcp_connections();
    d.stack.poll(t(now + 1));
    (handle, tcp_out(&mut d.stack))
}

/// Drive one client SYN through the accept dispatch to an admitted connection
/// and its SYN-ACK. Returns the connection's handle and the sequence number
/// every later client segment must acknowledge.
fn admit_one(d: &mut TestDriver, src: SocketAddr, dst: SocketAddr, isn: u32, now: i64) -> (SocketHandle, u32) {
    let (handle, out) = offer_syn(d, src, dst, isn, now);
    assert!(d.connections.contains_key(&handle), "the connection was admitted");
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].control, TcpControl::Syn);
    (handle, after(out[0].seq))
}

/// Free the lowest socket slot while a listener on `dest()` sits above it, so
/// that the listener `admit` re-arms `dest()` with lands *below* its own
/// connection. This is the routine case: every connection that finishes frees
/// a slot under the ones still open.
fn free_the_lowest_slot(d: &mut TestDriver) {
    d.stack.ensure_listener(other_dest().port());
    d.stack.ensure_listener(dest().port());

    let (spare, spare_seq) = admit_one(d, client(), other_dest(), 7000, 0);
    d.stack.enqueue_rx(rst(client(), other_dest(), 7001, spare_seq));
    d.stack.poll(t(2));
    d.cleanup_finished_connections();
    d.stack.poll(t(3));
    let _ = tcp_out(&mut d.stack);
    assert!(!d.stack.holds(spare), "the finished connection's slot is free");
}

// Accept dispatch =====================================================================================================

#[skuld::test]
async fn a_refused_handshake_is_answered_with_an_rst() {
    let mut d = driver(0);

    let (_, out) = offer_syn(&mut d, client(), dest(), 1000, 0);

    assert_eq!(out.len(), 1);
    assert_eq!(out[0].control, TcpControl::Rst);
    assert_eq!((out[0].src, out[0].dst), (dest(), client()));
    assert!(d.connections.is_empty());
}

#[skuld::test]
async fn a_refused_port_still_serves_the_next_client() {
    let mut d = driver(0);
    let _ = offer_syn(&mut d, client(), dest(), 1000, 0);

    let (_, out) = offer_syn(&mut d, other_client(), dest(), 5000, 2);

    assert_eq!(out.len(), 1);
    assert_eq!(out[0].control, TcpControl::Rst);
    assert_eq!(out[0].dst, other_client());
}

#[skuld::test]
async fn a_retransmitted_syn_buys_no_second_connection() {
    let mut d = driver(4);
    free_the_lowest_slot(&mut d);
    let (connection, _) = admit_one(&mut d, client(), dest(), 1000, 4);
    let permits = d.conn_semaphore.available_permits();

    // The replacement listener took the freed slot below the connection, so it
    // is what smoltcp hands the client's retransmitted SYN.
    d.stack.enqueue_rx(syn(client(), dest(), 1000));
    d.stack.poll(t(6));
    d.accept_tcp_connections();
    d.stack.poll(t(7));

    assert!(
        tcp_out(&mut d.stack).is_empty(),
        "the client is waiting on its own socket"
    );
    assert_eq!(d.connections.keys().copied().collect::<Vec<_>>(), vec![connection]);
    assert_eq!(d.conn_semaphore.available_permits(), permits);
    assert_eq!(d.stack.socket(connection).state(), tcp::State::SynReceived);
}

/// The correction to the steal (RFC 9293 §3.10.7.4): a second SYN on the same
/// tuple with a *different* ISN is a new connection, not the client's own
/// retransmit. The stale owner is torn down — its channels closed, its socket
/// gone — and the new SYN is admitted in its place.
#[skuld::test]
async fn a_syn_with_a_different_isn_tears_down_the_stale_owner_and_admits_the_new_one() {
    let mut d = driver(4);
    free_the_lowest_slot(&mut d);
    let (stale, _) = admit_one(&mut d, client(), dest(), 1000, 4);
    let permits_before = d.conn_semaphore.available_permits();

    // The replacement listener took the freed slot below the connection, so
    // it is what smoltcp hands this second SYN.
    d.stack.enqueue_rx(syn(client(), dest(), 2000));
    d.stack.poll(t(6));
    d.accept_tcp_connections();
    d.stack.poll(t(7));

    // Not `d.stack.holds(stale)`: `remove` frees the slot, and the fresh
    // listener `admit` re-arms can refill it, so the slot being occupied
    // again proves nothing about `stale`'s own socket.
    assert_eq!(d.connections.len(), 1, "the new SYN takes the stale connection's place");
    let new_handle = *d.connections.keys().next().unwrap();
    assert_ne!(new_handle, stale, "a fresh socket admits the new connection");
    assert_eq!(
        d.conn_semaphore.available_permits(),
        permits_before - 1,
        "the new connection spent a fresh permit"
    );
    assert_eq!(d.stack.socket(new_handle).state(), tcp::State::SynReceived);

    let out = tcp_out(&mut d.stack);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].control,
        TcpControl::Syn,
        "the new connection is admitted, not refused"
    );
}

// Disposal dispatch ===================================================================================================

#[skuld::test]
async fn a_reverted_connection_socket_is_retired_and_stops_hijacking() {
    let mut d = driver(4);
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);

    // The client answers the SYN-ACK with an RST, and smoltcp flips the socket
    // back to `Listen` still holding the port.
    d.stack.enqueue_rx(rst(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Listen);

    d.cleanup_finished_connections();

    assert!(!d.connections.contains_key(&handle));
    assert!(d.stack.holds(handle), "a retired socket is parked until poll reaps it");
    d.stack.poll(t(3));

    let (_, out) = offer_syn(&mut d, other_client(), dest(), 5000, 4);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].control,
        TcpControl::Syn,
        "the next client is served, not swallowed"
    );
    assert_eq!(out[0].dst, other_client());
}

#[skuld::test]
async fn a_timewait_connection_socket_is_dropped_at_once() {
    let mut d = driver(4);
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Established);

    d.stack.socket_mut(handle).close();
    d.stack.poll(t(3));
    let our_fin = tcp_out(&mut d.stack);
    assert_eq!(our_fin.len(), 1);
    assert_eq!(our_fin[0].control, TcpControl::Fin);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, after(our_fin[0].seq)));
    d.stack.enqueue_rx(fin(client(), dest(), 1001, after(our_fin[0].seq)));
    d.stack.poll(t(4));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::TimeWait);

    d.cleanup_finished_connections();

    assert!(!d.connections.contains_key(&handle));
    assert!(
        !d.stack.holds(handle),
        "a TIME-WAIT socket is dropped at once, not parked for its close delay",
    );
}

/// `copy_bidirectional` calls `flow.shutdown()` on the
/// half that closes first and keeps relaying the other way, so the router
/// task is still alive and reading when the client's final bytes arrive.
/// This is the dominant path — every proxied TCP connection takes it.
#[skuld::test]
async fn a_half_closing_router_still_receives_the_clients_final_bytes() {
    let mut d = driver(4);
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Established);

    d.stack.socket_mut(handle).close();
    d.stack.poll(t(3));
    let our_fin = tcp_out(&mut d.stack);
    assert_eq!(our_fin.len(), 1);
    assert_eq!(our_fin[0].control, TcpControl::Fin);

    d.stack.enqueue_rx(ack(client(), dest(), 1001, after(our_fin[0].seq)));
    d.stack.poll(t(4));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::FinWait2);

    let payload = vec![7u8; 100];
    d.stack
        .enqueue_rx(data_fin(client(), dest(), 1001, after(our_fin[0].seq), &payload));
    d.stack.poll(t(5));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::TimeWait);
    assert_eq!(d.stack.socket(handle).recv_queue(), 100);

    d.relay_tcp_data();
    assert_eq!(
        d.stack.socket(handle).recv_queue(),
        0,
        "the router — still holding its flow open — received the client's final bytes"
    );

    d.cleanup_finished_connections();
    assert!(!d.connections.contains_key(&handle));

    let out = tcp_out(&mut d.stack);
    assert_eq!(
        out.len(),
        1,
        "the ACK covering the payload and the FIN reached the wire before removal"
    );
    assert_eq!(out[0].ack, Some(TcpSeqNumber(1001 + 100 + 1)));
}

/// The router task ended and dropped its flow, so the client's final bytes cannot be delivered. Their ACK and the FIN's
/// still leave. The client has finished sending, so no reset follows.
#[skuld::test]
async fn final_bytes_that_find_the_router_gone_are_acknowledged() {
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let mut d = driver_with(4, Arc::new(DroppingRouter(std::sync::Mutex::new(Some(dropped_tx)))));
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Established);

    d.stack.socket_mut(handle).close();
    d.stack.poll(t(3));
    let our_fin = tcp_out(&mut d.stack);
    assert_eq!(our_fin.len(), 1);

    d.stack.enqueue_rx(ack(client(), dest(), 1001, after(our_fin[0].seq)));
    d.stack.poll(t(4));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::FinWait2);

    let payload = vec![7u8; 100];
    d.stack
        .enqueue_rx(data_fin(client(), dest(), 1001, after(our_fin[0].seq), &payload));
    d.stack.poll(t(5));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::TimeWait);
    assert_eq!(d.stack.socket(handle).recv_queue(), 100);

    dropped_rx.await.expect("the router task dropped its flow");
    d.relay_tcp_data();
    d.cleanup_finished_connections();
    assert!(!d.connections.contains_key(&handle));
    let out = tcp_out(&mut d.stack);
    assert_eq!(
        out.len(),
        1,
        "the ACK covering the undelivered bytes and the FIN still reached the wire before removal"
    );
    assert_eq!(out[0].ack, Some(TcpSeqNumber(1001 + 100 + 1)));

    d.stack.poll(t(6));
    assert!(tcp_out(&mut d.stack).is_empty());
}

/// Pins the `Router::route_tcp` contract: a router that drops its `TcpFlow`
/// closes the connection with a FIN, not an RST.
#[skuld::test]
async fn a_router_that_drops_its_flow_closes_the_connection_with_a_fin() {
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let mut d = driver_with(4, Arc::new(DroppingRouter(std::sync::Mutex::new(Some(dropped_tx)))));
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Established);

    dropped_rx.await.expect("the router task dropped its flow");
    d.relay_tcp_data();
    d.stack.poll(t(3));

    let out = tcp_out(&mut d.stack);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].control,
        TcpControl::Fin,
        "the drop closed the connection with a FIN"
    );
}

/// `relay_tcp_data`'s `send_slice` calls are guarded by `can_send()`
/// immediately beforehand with nothing in between that can change the
/// socket's state, so `send_slice`'s only error (`InvalidState`) cannot
/// fire — the calls `.expect()` that. This is the happy path both call
/// sites guard: fresh data queued via the Router's channel reaches the
/// wire intact through the `while` loop.
#[skuld::test]
async fn router_written_data_reaches_the_client_intact() {
    let mut d = driver(4);
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Established);

    let (mut flow, client) = TcpFlow::new(Arc::clone(&d.sniffer_semaphore));
    d.connections.get_mut(&handle).unwrap().client = client;
    flow.write_all(b"hello from router").await.unwrap();

    d.relay_tcp_data();
    d.stack.poll(t(3));

    let out = tcp_out(&mut d.stack);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload, b"hello from router");
}

/// The other `send_slice` call site: a chunk left over from a prior partial
/// send (`pending_send`) is drained first, ahead of anything new on the
/// Router's channel.
#[skuld::test]
async fn a_partial_send_resumes_from_pending_send_on_the_next_relay_pass() {
    let mut d = driver(4);
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Established);

    d.connections.get_mut(&handle).unwrap().pending_send = b"leftover".to_vec();

    d.relay_tcp_data();
    d.stack.poll(t(3));

    let out = tcp_out(&mut d.stack);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload, b"leftover");
    assert!(
        d.connections.get(&handle).unwrap().pending_send.is_empty(),
        "pending_send was not fully drained"
    );
}

/// Pins, through `Driver`'s own methods, that the ACK of a peer's
/// data-carrying FIN leaves on the poll after ingestion and only then is the
/// connection reaped. The phase sequence is a hand-copy of `Driver::run`'s with
/// explicit time (`stack.poll(t(..))`), so it does not catch that order
/// changing.
#[skuld::test]
async fn the_last_ack_reaches_the_wire_before_the_connection_is_reaped() {
    let mut d = driver(4);
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);
    d.stack.enqueue_rx(ack(client(), dest(), 1001, synack_seq));
    d.stack.poll(t(2));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::Established);

    d.stack.socket_mut(handle).close();
    d.stack.poll(t(3));
    let our_fin = tcp_out(&mut d.stack);
    assert_eq!(our_fin.len(), 1);

    d.stack.enqueue_rx(ack(client(), dest(), 1001, after(our_fin[0].seq)));
    d.stack.poll(t(4));
    assert_eq!(d.stack.socket(handle).state(), tcp::State::FinWait2);

    let payload = vec![7u8; 100];
    d.stack
        .enqueue_rx(data_fin(client(), dest(), 1001, after(our_fin[0].seq), &payload));

    d.stack.poll(t(5));
    d.accept_tcp_connections();
    d.relay_tcp_data();
    d.cleanup_finished_connections();
    d.process_udp_replies();
    d.stack.poll(t(6));

    let out = tcp_out(&mut d.stack);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ack, Some(TcpSeqNumber(1001 + 100 + 1)));
    assert!(!d.connections.contains_key(&handle));
}

#[skuld::test]
async fn a_connection_whose_client_never_answers_is_reclaimed() {
    let mut d = driver(1);
    let (handle, _) = admit_one(&mut d, client(), dest(), 1000, 0);

    // The client vanishes between its SYN and the SYN-ACK. Nothing it does
    // reclaims the connection; only the bound on its silence.
    d.cleanup_finished_connections();
    assert!(d.connections.contains_key(&handle));

    d.stack
        .poll(t(MutEngineConfig::default().tcp_peer_timeout.as_millis() as i64 + 1));
    d.cleanup_finished_connections();

    assert!(!d.connections.contains_key(&handle), "the stalled connection is gone");
}

// The app's close =====================================================================================================

/// An app connected through the engine, with the test in the Router's place.
struct AppConnection {
    d: TestDriver,
    handle: SocketHandle,
    flow: TcpFlow,
    /// Keeps the router task, and so the connection's permit, until the test ends.
    _release: oneshot::Sender<()>,
    /// The next byte the app sends.
    seq: u32,
    /// The next byte the app expects.
    ack: u32,
    now: i64,
}

impl AppConnection {
    async fn open() -> Self {
        Self::open_with(|_| {}).await
    }

    /// [`open`](Self::open), on an engine `prepare` has been through.
    async fn open_with(prepare: impl FnOnce(&mut TestDriver)) -> Self {
        let (router, mut dispatch) = recording_router();
        let mut d = driver_with(4, router);
        prepare(&mut d);
        let (handle, ack) = admit_one(&mut d, client(), dest(), 1000, 4);
        let (flow, release) = loop {
            match dispatch.recv().await.expect("the engine dispatches the connection") {
                Dispatch::Tcp { meta, flow, release } if meta.dst == dest() => break (flow, release),
                _ => {}
            }
        };
        let mut app = Self {
            d,
            handle,
            flow,
            _release: release,
            seq: 1001,
            ack,
            now: 5,
        };
        app.send(TcpControl::None, &[]);
        assert_eq!(app.d.stack.socket(handle).state(), tcp::State::Established);
        app
    }

    /// One pass of the engine over a segment from the app. Returns what the engine wrote back.
    fn send(&mut self, control: TcpControl, payload: &[u8]) -> Vec<Segment> {
        let packet = segment(client(), dest(), control, self.seq, Some(self.ack), payload);
        self.seq += payload.len() as u32 + u32::from(control == TcpControl::Fin);
        self.pass(Some(&packet))
    }

    /// One pass of the engine, with or without a packet.
    fn pass(&mut self, packet: Option<&[u8]>) -> Vec<Segment> {
        self.now += 1;
        self.d.settle_packet(packet, t(self.now));
        tcp_out(&mut self.d.stack)
    }

    /// Read what `out` carries as the app, in order: the bytes, and whether the connection's end came with them.
    fn receive(&mut self, out: Vec<Segment>) -> (Vec<u8>, bool) {
        let mut bytes = Vec::new();
        for segment in out {
            if segment.seq.0 as u32 != self.ack {
                continue;
            }
            self.ack = self.ack.wrapping_add(segment.payload.len() as u32);
            bytes.extend(segment.payload);
            if segment.control == TcpControl::Fin {
                self.ack = self.ack.wrapping_add(1);
                return (bytes, true);
            }
        }
        (bytes, false)
    }

    /// How the Router learns that the client's connection ended, if it has.
    fn client_end(&self) -> Poll<ClientEnd> {
        pin!(self.flow.client_end()).poll(&mut Context::from_waker(Waker::noop()))
    }

    /// The Router is done with the connection.
    fn router_drops_the_flow(&mut self) {
        self.flow = TcpFlow::new(Arc::clone(&self.d.sniffer_semaphore)).0;
    }

    /// `out` ends in a reset the app's system accepts, and the engine holds nothing of the connection.
    fn assert_reset(&self, out: &[Segment]) {
        let last = out.last().expect("the engine answers the app");
        assert_eq!(last.control, TcpControl::Rst);
        assert_eq!(last.seq.0 as u32, self.ack);
        assert_eq!(last.ack.map(|ack| ack.0 as u32), Some(self.seq));
        assert!(self.d.connections.is_empty(), "the reset connection is gone");
    }

    /// Send numbered chunks until the Router's channel is full and bytes wait in the socket. Returns everything sent.
    fn send_more_than_the_router_took(&mut self) -> Vec<u8> {
        let mut sent = Vec::new();
        let mut chunk = 0u32;
        while self.d.stack.socket(self.handle).recv_queue() == 0 {
            let payload = chunk.to_be_bytes();
            self.send(TcpControl::None, &payload);
            sent.extend(payload);
            chunk += 1;
        }
        sent
    }
}

/// What a Router reads from `flow` without waiting: the bytes, and whether the flow's end follows them.
fn read_now(flow: &mut TcpFlow) -> (Vec<u8>, bool) {
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0u8; 2048];
        let mut buf = ReadBuf::new(&mut chunk);
        match Pin::new(&mut *flow).poll_read(&mut Context::from_waker(Waker::noop()), &mut buf) {
            Poll::Pending => return (bytes, false),
            Poll::Ready(result) => {
                result.expect("a flow's read never fails");
                if buf.filled().is_empty() {
                    return (bytes, true);
                }
                bytes.extend_from_slice(buf.filled());
            }
        }
    }
}

#[skuld::test]
async fn a_connection_the_app_closed_ends_for_the_router_and_leaves_the_engine() {
    let mut app = AppConnection::open().await;

    app.send(TcpControl::Fin, &[]);
    assert_eq!(
        read_now(&mut app.flow),
        (vec![], true),
        "the Router reads the end of the connection its app closed"
    );

    // The Router ends with its upstream, and the app acknowledges the engine's own FIN.
    app.flow.shutdown().await.unwrap();
    let out = app.pass(None);
    assert_eq!(app.receive(out), (vec![], true));
    app.send(TcpControl::None, &[]);
    assert!(app.d.connections.is_empty(), "the closed connection is gone");
}

#[skuld::test]
async fn an_app_that_closes_only_its_sending_half_receives_the_whole_answer() {
    let mut app = AppConnection::open().await;
    app.send(TcpControl::Fin, b"request");
    // The answer starts only after the engine has had a pass to act on the app's half close.
    app.pass(None);

    // Larger than the socket's transmit buffer, so it takes several passes.
    let answer: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    app.flow.write_all(&answer).await.unwrap();
    app.flow.shutdown().await.unwrap();

    let mut received = Vec::new();
    let mut out = app.pass(None);
    loop {
        assert!(!out.is_empty(), "the answer stopped after {} bytes", received.len());
        let (bytes, ended) = app.receive(out);
        received.extend(bytes);
        out = app.send(TcpControl::None, &[]);
        if ended {
            break;
        }
    }
    assert!(
        received == answer,
        "{} of {} bytes, or altered",
        received.len(),
        answer.len()
    );
    assert!(app.d.connections.is_empty(), "the finished connection is gone");
}

#[skuld::test]
async fn what_the_app_sent_before_its_close_reaches_a_slow_router_before_the_end() {
    let mut app = AppConnection::open().await;
    let mut sent = app.send_more_than_the_router_took();
    app.send(TcpControl::Fin, b"last");
    sent.extend(b"last");

    let (mut received, mut ended) = read_now(&mut app.flow);
    while !ended {
        app.pass(None);
        let (bytes, end) = read_now(&mut app.flow);
        assert!(
            end || !bytes.is_empty(),
            "after {} of {} bytes the flow has neither bytes nor its end",
            received.len(),
            sent.len()
        );
        received.extend(bytes);
        ended = end;
    }
    assert_eq!(received, sent);
}

/// The Router closed its half first, so the app's FIN finishes the connection while bytes still wait in the socket.
#[skuld::test]
async fn an_app_closing_last_does_not_lose_what_a_slow_router_has_not_read() {
    let mut app = AppConnection::open().await;
    app.flow.shutdown().await.unwrap();
    let out = app.pass(None);
    assert_eq!(app.receive(out), (vec![], true));

    let mut sent = app.send_more_than_the_router_took();
    app.send(TcpControl::Fin, b"last");
    sent.extend(b"last");
    assert!(app.d.connections.is_empty(), "the finished connection is gone");

    let mut received = Vec::new();
    app.flow.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, sent);
}

/// The app closed first, and the Router closed its half before it had read everything.
#[skuld::test]
async fn an_app_closing_first_does_not_lose_what_a_slow_router_has_not_read() {
    let mut app = AppConnection::open().await;
    let mut sent = app.send_more_than_the_router_took();
    app.send(TcpControl::Fin, b"last");
    sent.extend(b"last");

    app.flow.shutdown().await.unwrap();
    let out = app.pass(None);
    assert_eq!(app.receive(out), (vec![], true));
    app.send(TcpControl::None, &[]);
    assert!(app.d.connections.is_empty(), "the finished connection is gone");

    let mut received = Vec::new();
    app.flow.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, sent);
}

#[skuld::test]
async fn an_app_that_resets_leaves_every_byte_and_says_so_at_once() {
    let mut app = AppConnection::open().await;
    let sent = app.send_more_than_the_router_took();
    assert_eq!(app.client_end(), Poll::Pending);

    app.send(TcpControl::Rst, &[]);
    assert!(app.d.connections.is_empty(), "the reset connection is gone");
    assert_eq!(app.client_end(), Poll::Ready(ClientEnd::Reset));
    assert_eq!(read_now(&mut app.flow), (sent, true));
}

/// As when an answer reaches the system of an app that has closed.
#[skuld::test]
async fn an_app_that_finished_and_then_resets_has_finished() {
    let mut app = AppConnection::open().await;
    let mut sent = app.send_more_than_the_router_took();
    app.send(TcpControl::Fin, b"last");
    sent.extend(b"last");
    assert_eq!(app.client_end(), Poll::Pending);

    app.send(TcpControl::Rst, &[]);
    assert!(app.d.connections.is_empty(), "the reset connection is gone");
    assert_eq!(app.client_end(), Poll::Ready(ClientEnd::Finished));
    assert_eq!(read_now(&mut app.flow), (sent, true));
}

/// The Router had read everything before the FIN, so only its end is left to say.
#[skuld::test]
async fn an_app_that_finished_ends_as_finished_even_with_nothing_left_to_read() {
    let mut app = AppConnection::open().await;
    app.send(TcpControl::Fin, b"request");
    app.pass(None);
    assert_eq!(read_now(&mut app.flow), (b"request".to_vec(), true));
    assert_eq!(app.client_end(), Poll::Pending, "it may still wait for the answer");

    app.send(TcpControl::Rst, &[]);
    assert_eq!(app.client_end(), Poll::Ready(ClientEnd::Finished));
}

#[skuld::test]
async fn an_app_that_falls_silent_counts_as_reset() {
    let mut app = AppConnection::open().await;
    let sent = app.send_more_than_the_router_took();

    app.now += MutEngineConfig::default().tcp_peer_timeout.as_millis() as i64 + 1;
    app.pass(None);
    assert!(app.d.connections.is_empty(), "the silent connection is gone");
    assert_eq!(app.client_end(), Poll::Ready(ClientEnd::Reset));
    assert_eq!(read_now(&mut app.flow), (sent, true));
}

/// A new SYN from the same address finds bytes of the old connection that the Router has not read.
#[skuld::test]
async fn a_superseded_connection_loses_no_byte_and_ends_as_its_app_left_it() {
    for (finished, end) in [(false, ClientEnd::Reset), (true, ClientEnd::Finished)] {
        let mut app = AppConnection::open_with(free_the_lowest_slot).await;
        let mut sent = app.send_more_than_the_router_took();
        if finished {
            app.send(TcpControl::Fin, b"last");
            sent.extend(b"last");
        }
        let stale = app.handle;

        app.pass(Some(&syn(client(), dest(), 900_000)));
        assert!(!app.d.connections.contains_key(&stale), "superseded");
        assert_eq!(app.d.connections.len(), 1, "by the new connection");
        assert_eq!(app.client_end(), Poll::Ready(end));
        assert_eq!(read_now(&mut app.flow), (sent, true), "{end:?}");
    }
}

#[skuld::test]
async fn a_driver_that_goes_away_counts_as_a_reset() {
    let AppConnection { d, flow, _release, .. } = AppConnection::open().await;
    drop(d);
    assert_eq!(flow.client_end().await, ClientEnd::Reset);
}

#[skuld::test]
async fn an_app_still_there_after_the_router_ended_its_side_has_not_ended() {
    let mut app = AppConnection::open().await;
    app.flow.shutdown().await.unwrap();
    let out = app.pass(None);
    assert_eq!(app.receive(out), (vec![], true));
    app.send(TcpControl::None, b"more");

    assert_eq!(app.client_end(), Poll::Pending);
    assert_eq!(read_now(&mut app.flow), (b"more".to_vec(), false));
}

// The app after its flow is gone ======================================================================================

fn has_reset(out: &[Segment]) -> bool {
    out.iter().any(|segment| segment.control == TcpControl::Rst)
}

#[skuld::test]
async fn an_app_that_still_sends_after_the_flow_is_gone_gets_its_end_and_then_a_reset() {
    let mut app = AppConnection::open().await;
    app.router_drops_the_flow();

    let out = app.send(TcpControl::None, b"more");
    assert!(!has_reset(&out), "the end comes first");
    assert_eq!(app.receive(out), (vec![], true));

    let out = app.send(TcpControl::None, b" and more");
    app.assert_reset(&out);
}

#[skuld::test]
async fn an_app_whose_last_bytes_find_the_flow_gone_gets_the_answer_and_an_ordinary_end() {
    for answer in ["", "answer"] {
        let mut app = AppConnection::open().await;
        app.flow.write_all(answer.as_bytes()).await.unwrap();
        app.router_drops_the_flow();

        let out = app.send(TcpControl::Fin, b"last");
        assert!(!has_reset(&out), "{answer:?}");
        assert_eq!(app.receive(out), (answer.into(), true));
        let out = app.send(TcpControl::None, &[]);
        assert!(!has_reset(&out), "{answer:?}");
        assert!(
            app.d.connections.is_empty(),
            "the finished connection is gone: {answer:?}"
        );
    }
}

#[skuld::test]
async fn bytes_that_waited_in_the_socket_when_the_flow_went_count_as_sent_to_nobody() {
    let mut app = AppConnection::open().await;
    app.send_more_than_the_router_took();
    app.router_drops_the_flow();

    let out = app.pass(None);
    assert_eq!(app.receive(out), (vec![], true));
    let out = app.send(TcpControl::None, &[]);
    app.assert_reset(&out);
}

#[skuld::test]
async fn an_app_that_still_sends_gets_the_whole_answer_of_a_flow_that_is_gone_before_the_reset() {
    let mut app = AppConnection::open().await;
    // It takes so many passes that the app sends more meanwhile than the socket holds.
    let answer: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    app.flow.write_all(&answer).await.unwrap();
    app.router_drops_the_flow();

    let mut received = Vec::new();
    let mut ended = false;
    let first = app.seq;
    while !ended {
        let out = app.send(TcpControl::None, &[1; CLIENT_MSS as usize]);
        assert!(!has_reset(&out), "reset after {} bytes", received.len());
        let last = out.last().expect("the engine answers the app");
        assert_eq!(
            last.ack.map(|ack| ack.0 as u32),
            Some(app.seq),
            "the app cannot go on sending after {} bytes of the answer",
            received.len()
        );
        let (bytes, end) = app.receive(out);
        received.extend(bytes);
        ended = end;
    }
    assert!(
        received == answer,
        "{} of {} bytes, or altered",
        received.len(),
        answer.len()
    );

    assert!(
        (app.seq - first) as usize > MutEngineConfig::default().tcp_rx_buf_size,
        "the app sent more than the socket holds"
    );

    assert!(!has_reset(&app.pass(None)), "the app has not acknowledged the end yet");
    let out = app.send(TcpControl::None, &[]);
    app.assert_reset(&out);
}

#[skuld::test]
async fn an_app_that_sends_nothing_after_the_flow_is_gone_is_not_reset() {
    let mut app = AppConnection::open().await;
    app.send(TcpControl::None, b"request");
    assert_eq!(read_now(&mut app.flow), (b"request".to_vec(), false));
    app.router_drops_the_flow();

    let out = app.pass(None);
    assert_eq!(app.receive(out), (vec![], true));
    assert!(!has_reset(&app.send(TcpControl::None, &[])));
    assert!(!has_reset(&app.send(TcpControl::Fin, &[])));
    assert!(app.d.connections.is_empty(), "the closed connection is gone");
}

// settle_packet ordering ==============================================================================================

/// The invariant behind `settle_packet`, proven against the call `Driver::run`
/// actually makes, not a hand-sequenced stand-in for it. `settle_packet` is the
/// one production entry point for a TUN packet; enqueue, both polls, admission
/// and retirement never straddle two calls, so a socket mid-retirement can
/// never intercept the next packet's SYN.
///
/// A hijacked SYN is not silent on the wire — the reverted socket kept the
/// SYN-ACK unpaused from its earlier admission, so it answers anyway. The
/// defect is that `take_handshakes` never sees the hijacking socket (it left
/// `self.listeners` at its first admission), so `accept_tcp_connections` never
/// runs for it: no `TcpConn`, no Router task, no permit — a connection that is
/// alive on the wire and dead everywhere the driver would relay for it. That
/// is what this test asserts on, not the wire.
#[skuld::test]
async fn a_reverting_rst_and_a_later_syn_never_straddle_one_settle() {
    let mut d = driver(4);
    let (handle, synack_seq) = admit_one(&mut d, client(), dest(), 1000, 0);

    d.settle_packet(Some(&rst(client(), dest(), 1001, synack_seq)), t(2));
    d.settle_packet(Some(&checksumless_syn(other_client(), dest(), 5000)), t(3));

    assert!(!d.connections.contains_key(&handle), "the reverted connection is gone");
    assert_eq!(
        d.connections.len(),
        1,
        "the next client's SYN is admitted through the tracked accept path, not just answered on the wire"
    );
}
