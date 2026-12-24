//! Driver — the smoltcp-backed packet loop.
//!
//! Owns the real TUN device, the wall clock, the connection map, and the
//! UDP flow table; the smoltcp layer lives in
//! [`SocketStack`]. Reads packets,
//! dispatches TCP accepts, UDP flows and ICMP queries to the caller-supplied
//! [`Router`], handles port-53 UDP via the optional
//! [`DnsInterceptor`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant as StdInstant;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmoltcpInstant;
use smoltcp::wire::Ipv4Cidr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::admission::{decide_admission, Admission};
use super::config::EngineConfig;
use super::dns::{self, DnsInterceptor};
use super::egress::{self, Flush};
use super::emit::build_udp_packet;
use super::fragment::{fragment_to_mtu, icmp_protocol_of, IcmpReassembler};
use super::icmp::{classify_icmp, query_destination, IcmpAnswer, IcmpGateways, IcmpInbound, IcmpQuery};
use super::parse::{is_addressed_to_the_link, parse_ip_dst, parse_ip_packet_full, IpProto};
use super::router::{IcmpAdmission, Router, TcpMeta, UdpMeta};
use super::socket_stack::{decide_disposal, Disposal, Handshake, SocketStack};
use super::tcp_flow::{ClientEnd, ClientSide, TcpFlow};
use super::udp_flow::{FlowKey, FlowTable, UdpReply};
use crate::device::DeviceConfig;

// Internal state ======================================================================================================

/// Tracks a TCP connection that the driver is relaying data for between
/// the smoltcp socket and the Router task.
struct TcpConn {
    /// The other side of the Router's flow. Handed the client's end by [`end_connection`], whichever way the connection
    /// leaves the map.
    client: ClientSide,
    /// Buffered remainder from a partial `smoltcp::send_slice` call.
    /// Drained on the next relay pass before reading new data from the channel.
    pending_send: Vec<u8>,
    /// Bytes the client sent were dropped because the Router's flow was gone.
    sent_to_nobody: bool,
}

/// A Router's answer to an ICMP query, on its way back to the driver.
struct IcmpAnswered {
    /// The query as the engine read it, reassembled.
    query_packet: Vec<u8>,
    answer: IcmpAnswer,
    /// Held until the driver takes the answer, so the in-flight limit also bounds the answers queued here.
    _permit: OwnedSemaphorePermit,
}

/// `T` is the packet I/O — `tun::AsyncDevice` by default. A test drives the
/// same accept/dispatch/reply logic over `sim::SimTun`, an in-memory pipe,
/// since opening a real TUN needs elevation. See
/// [`Engine::from_io`](super::Engine::from_io) for the framing contract `T`
/// must uphold.
pub(crate) struct Driver<T = tun::AsyncDevice> {
    tun: T,
    stack: SocketStack,
    dns_interceptor: Option<Arc<dyn DnsInterceptor>>,
    connections: HashMap<SocketHandle, TcpConn>,
    cancel: CancellationToken,
    conn_semaphore: Arc<Semaphore>,
    sniffer_semaphore: Arc<Semaphore>,
    router: Arc<dyn Router>,
    config: Arc<EngineConfig>,
    /// Reference time for converting `std::time::Instant` to
    /// `smoltcp::time::Instant`.
    epoch: StdInstant,
    /// The TUN's IPv4 address and prefix, which fix its directed broadcast address.
    tun_ipv4: Option<Ipv4Cidr>,

    // UDP flow dispatching --------------------------------------------------------------------------------------------
    flow_table: FlowTable,
    /// Channel per-flow Router tasks use to inject reply datagrams.
    reply_tx: mpsc::Sender<UdpReply>,
    reply_rx: mpsc::Receiver<UdpReply>,
    /// Pending reply packets to write to TUN (built from `UdpReply`).
    pending_tun_writes: Vec<Vec<u8>>,
    /// Last time idle UDP flows were swept.
    last_sweep: StdInstant,

    // ICMP ------------------------------------------------------------------------------------------------------------
    reassembler: IcmpReassembler,
    icmp_permits: Arc<Semaphore>,
    icmp_answer_tx: mpsc::Sender<IcmpAnswered>,
    icmp_answer_rx: mpsc::Receiver<IcmpAnswered>,
    icmp_gateways: IcmpGateways,
    mtu: usize,
    /// The identification of the next packet the engine fragments.
    next_fragment_id: u32,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Driver<T> {
    pub(crate) fn new(
        tun: T,
        device_config: DeviceConfig,
        router: Arc<dyn Router>,
        config: Arc<EngineConfig>,
        cancel: CancellationToken,
    ) -> Self {
        let stack = SocketStack::new(&device_config, &config);
        let epoch = StdInstant::now();
        let (reply_tx, reply_rx) = mpsc::channel(1024);
        // Every queued answer holds a permit, so a sender never waits.
        let (icmp_answer_tx, icmp_answer_rx) = mpsc::channel(config.max_icmp_in_flight.max(1));
        let icmp_permits = Arc::new(Semaphore::new(config.max_icmp_in_flight));
        let icmp_gateways = IcmpGateways {
            v4: config.icmp_gateway_v4,
            v6: config.icmp_gateway_v6,
        };

        Self {
            tun,
            stack,
            dns_interceptor: config.dns_interceptor.clone(),
            connections: HashMap::new(),
            cancel,
            conn_semaphore: Arc::new(Semaphore::new(config.max_connections)),
            sniffer_semaphore: Arc::new(Semaphore::new(config.max_sniffers)),
            router,
            config,
            epoch,
            tun_ipv4: device_config.ipv4,
            flow_table: FlowTable::new(),
            reply_tx,
            reply_rx,
            pending_tun_writes: Vec::new(),
            last_sweep: StdInstant::now(),
            reassembler: IcmpReassembler::new(),
            icmp_permits,
            icmp_answer_tx,
            icmp_answer_rx,
            icmp_gateways,
            mtu: usize::from(device_config.mtu),
            next_fragment_id: 0,
        }
    }

    pub(crate) async fn run(mut self) {
        let tun_buf_size = self.config.tcp_rx_buf_size.max(2048); // safe upper bound for a single IP packet
        let mut tun_buf = vec![0u8; tun_buf_size];
        // Poll interval ensures handler→smoltcp data is relayed even when
        // no TUN packets are arriving.
        let mut poll_interval = tokio::time::interval(self.config.poll_interval);
        poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            // Phase 1: Read from TUN OR poll interval tick OR cancel.
            let read_result = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    debug!("TUN driver cancelled");
                    break;
                }
                result = self.tun.read(&mut tun_buf) => Some(result),
                _ = poll_interval.tick() => None,
            };

            let mut settle: Option<Vec<u8>> = None;
            if let Some(read_result) = read_result {
                match read_result {
                    Ok(0) => {
                        debug!("TUN device closed (read 0 bytes)");
                        break;
                    }
                    Ok(n) => {
                        let packet = &tun_buf[..n];
                        if icmp_protocol_of(packet).is_some() {
                            self.handle_icmp_packet(packet);
                        } else if !self.handle_udp_packet(packet).await {
                            settle = Some(packet.to_vec());
                        }
                    }
                    Err(e) => {
                        warn!(error = &e as &dyn std::error::Error, "TUN read error");
                        break;
                    }
                }
            }

            // Phase 2: settle the packet (if any) and flush what it produced.
            let now = self.smoltcp_now();
            self.settle_packet(settle.as_deref(), now);
            self.process_udp_replies();
            self.process_icmp_answers();
            match self.flush_to_tun().await {
                Flush::Cancelled => break,
                Flush::Failed(_) | Flush::Drained => {}
            }

            if self.last_sweep.elapsed() >= self.config.idle_sweep_interval {
                let evicted = self.flow_table.sweep(self.config.udp_flow_idle_timeout);
                if evicted > 0 {
                    debug!(count = evicted, "swept idle UDP flows");
                }
                self.reassembler.sweep(StdInstant::now());
                self.last_sweep = StdInstant::now();
            }
        }

        debug!(
            "TUN driver shutting down, {} active TCP connections, {} active UDP flows",
            self.connections.len(),
            self.flow_table.len(),
        );
        self.flow_table.clear();
    }

    // smoltcp polling =================================================================================================

    fn smoltcp_now(&self) -> SmoltcpInstant {
        let elapsed = self.epoch.elapsed();
        SmoltcpInstant::from_millis(elapsed.as_millis() as i64)
    }

    /// Feed at most one packet through smoltcp and settle every consequence of
    /// it — TCP admission, data relay, and retirement — before returning.
    ///
    /// Two packets' verdicts must never straddle one `poll()`: a socket
    /// mid-retirement, still bound to its port, would intercept the next SYN
    /// with no accept path able to see it
    /// (`a_reverted_socket_would_hijack_a_later_syn`). Enqueue, both polls,
    /// admission, relay and retirement therefore run in one call.
    fn settle_packet(&mut self, packet: Option<&[u8]>, now: SmoltcpInstant) {
        if let Some(packet) = packet {
            if let Some((dst_port, IpProto::Tcp)) = parse_ip_dst(packet) {
                self.stack.ensure_listener(dst_port);
            }
            self.stack.enqueue_rx(packet.to_vec());
        }
        self.stack.poll(now);
        self.accept_tcp_connections();
        self.relay_tcp_data();
        self.cleanup_finished_connections();
        self.stack.poll(now);
    }

    // TCP =============================================================================================================

    fn accept_tcp_connections(&mut self) {
        for handshake in self.stack.take_handshakes() {
            let semaphore = Arc::clone(&self.conn_semaphore);
            let verdict = decide_admission(&handshake, move || semaphore.try_acquire_owned().ok());

            let (handle, port, peer, supersedes) = match handshake {
                Handshake::Pending {
                    handle,
                    port,
                    src,
                    dst,
                    supersedes,
                } => (handle, port, Some((src, dst)), supersedes),
                // A duplicate answers no socket, so it needs no address.
                Handshake::Duplicate { handle, port } => (handle, port, None, None),
            };

            if let Some(stale) = supersedes {
                warn!("new SYN on port {port} carries an ISN its tuple's owner never sent; the stale connection is torn down");
                // The stale owner may already have left the map, with its socket still parked.
                if let Some(conn) = self.connections.remove(&stale) {
                    end_connection(conn, self.stack.socket_mut(stale));
                }
                self.stack.remove(stale);
            }

            let permit = match verdict {
                Admission::Duplicate => {
                    debug!("retransmitted SYN for a connection already owned on port {port}");
                    self.stack.drop_duplicate(handle, port);
                    continue;
                }
                Admission::Refuse => {
                    let (_, dst) = peer.expect("decide_admission refuses only a handshake with a peer");
                    warn!("connection limit reached, rejecting {}:{}", dst.ip(), dst.port());
                    self.stack.refuse(handle, port);
                    continue;
                }
                Admission::Admit(permit) => permit,
            };
            let (src, dst) = peer.expect("decide_admission admits only a handshake with a peer");
            let (dst_ip, dst_port) = (dst.ip(), dst.port());

            let (flow, client) = TcpFlow::new(Arc::clone(&self.sniffer_semaphore));

            self.connections.insert(
                handle,
                TcpConn {
                    client,
                    pending_send: Vec::new(),
                    sent_to_nobody: false,
                },
            );

            let meta = TcpMeta { src, dst };
            let router = Arc::clone(&self.router);
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                let result = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Ok(()),
                    r = router.route_tcp(meta, flow) => r,
                };
                if let Err(e) = result {
                    debug!(
                        error = &e as &dyn std::error::Error,
                        "TCP Router error for {dst_ip}:{dst_port}"
                    );
                }
                drop(permit);
            });

            self.stack.admit(handle, port);
        }
    }

    fn relay_tcp_data(&mut self) {
        let handles: Vec<SocketHandle> = self.connections.keys().copied().collect();

        for handle in handles {
            let conn = match self.connections.get_mut(&handle) {
                Some(c) => c,
                None => continue,
            };
            let socket = self.stack.socket_mut(handle);

            // Direction: smoltcp → Router.
            if !conn.client.has_finished_sending() {
                let received = socket.recv(|buf| {
                    if buf.is_empty() {
                        return (0, ());
                    }
                    match conn.client.try_send(buf.to_vec()) {
                        Ok(()) => (buf.len(), ()),
                        Err(mpsc::error::TrySendError::Full(_)) => (0, ()),
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            conn.sent_to_nobody = true;
                            (buf.len(), ())
                        }
                    }
                });
                match received {
                    Ok(()) => {}
                    // The client's FIN has arrived and the receive buffer is empty.
                    Err(tcp::RecvError::Finished) => conn.client.finish_sending(),
                    // The handshake is unfinished, or the connection was reset.
                    Err(tcp::RecvError::InvalidState) => {}
                }
            }

            // Direction: Router → smoltcp.
            if socket.may_send() {
                if !conn.pending_send.is_empty() && socket.can_send() {
                    let sent = socket.send_slice(&conn.pending_send).expect(
                        "send_slice's only error is SendError::InvalidState (!may_send()); can_send() \
                         was just checked and nothing between it and this call can change the socket's \
                         state (no .await, no Interface::poll())",
                    );
                    if sent >= conn.pending_send.len() {
                        conn.pending_send.clear();
                    } else {
                        conn.pending_send.drain(..sent);
                    }
                }

                while conn.pending_send.is_empty() && socket.can_send() {
                    match conn.client.try_recv() {
                        Ok(data) => {
                            let sent = socket.send_slice(&data).expect(
                                "send_slice's only error is SendError::InvalidState (!may_send()); \
                                 can_send() was just checked and nothing between it and this call can \
                                 change the socket's state (no .await, no Interface::poll())",
                            );
                            if sent < data.len() {
                                conn.pending_send = data[sent..].to_vec();
                                break;
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            socket.close();
                            break;
                        }
                    }
                }
            }

            // As an operating system answers a client that sends to a closed socket.
            if conn.sent_to_nobody && client_has_everything(socket) {
                socket.abort();
            }
        }
    }

    fn cleanup_finished_connections(&mut self) {
        let finished: Vec<(SocketHandle, Disposal)> = self
            .connections
            .keys()
            .copied()
            .filter_map(|handle| Some((handle, decide_disposal(self.stack.socket(handle).state())?)))
            .collect();

        for (handle, disposal) in finished {
            let conn = self
                .connections
                .remove(&handle)
                .expect("`finished` lists each connection in the map once");
            end_connection(conn, self.stack.socket_mut(handle));
            match disposal {
                Disposal::Retire => self.stack.retire(handle),
                Disposal::Remove => self.stack.remove(handle),
            }
        }
    }

    // UDP =============================================================================================================

    /// Handle a UDP packet before smoltcp sees it. Returns `true` if the
    /// packet was consumed (dispatched to the Router, handled by the DNS
    /// interceptor, or dropped for being addressed to the link), in which
    /// case the caller must NOT feed it to smoltcp.
    async fn handle_udp_packet(&mut self, packet: &[u8]) -> bool {
        let parsed = match parse_ip_packet_full(packet) {
            Some(p) if p.proto == IpProto::Udp => p,
            _ => return false,
        };

        if is_addressed_to_the_link(parsed.dst.ip(), self.tun_ipv4) {
            return true;
        }

        let payload = parsed.payload;

        // Port-53 DNS interception.
        if parsed.dst.port() == 53 {
            if let Some(interceptor) = self.dns_interceptor.clone() {
                match dns::intercept(interceptor.as_ref(), payload, &self.cancel).await {
                    dns::Intercepted::Reply(reply) => {
                        let pkt = build_udp_packet(parsed.dst, parsed.src, &reply);
                        self.pending_tun_writes.push(pkt);
                        return true;
                    }
                    dns::Intercepted::Declined => {
                        // Fall through to Router dispatch.
                    }
                    dns::Intercepted::Cancelled => {
                        // The driver is tearing its TUN down; drop the datagram.
                        return true;
                    }
                }
            }
        }

        let key = FlowKey {
            src: parsed.src,
            dst: parsed.dst,
        };

        // Existing flow: forward the datagram.
        if let Some(entry) = self.flow_table.get_mut(&key) {
            entry.last_activity = StdInstant::now();
            // Best-effort push; if the flow's channel is full, drop (UDP is lossy).
            let _ = entry.tx.try_send(payload.to_vec());
            return true;
        }

        // New flow: create a UdpFlow and spawn the Router task.
        let flow = self.flow_table.insert_new(key, self.reply_tx.clone());
        // Seed the first datagram into the flow.
        if let Some(entry) = self.flow_table.get_mut(&key) {
            let _ = entry.tx.try_send(payload.to_vec());
        }

        let meta = UdpMeta {
            src: parsed.src,
            dst: parsed.dst,
        };
        let dst = parsed.dst;
        let router = Arc::clone(&self.router);
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => Ok(()),
                r = router.route_udp(meta, flow) => r,
            };
            if let Err(e) = result {
                debug!(error = &e as &dyn std::error::Error, "UDP Router error for {}", dst);
            }
        });

        true
    }

    fn process_udp_replies(&mut self) {
        while let Ok(reply) = self.reply_rx.try_recv() {
            let pkt = build_udp_packet(reply.src, reply.dst, &reply.payload);
            self.pending_tun_writes.push(pkt);
        }
    }

    // ICMP ============================================================================================================

    /// Handle an ICMP packet or fragment, which smoltcp never sees: reassemble it, and hand a whole query to the
    /// Router.
    fn handle_icmp_packet(&mut self, packet: &[u8]) {
        let Some((datagram, arrival)) = self.reassembler.accept(packet, StdInstant::now()) else {
            return;
        };
        let Some(inbound) = classify_icmp(&datagram, arrival, self.tun_ipv4) else {
            return;
        };
        // Only a query is answered; the rest is consumed.
        match inbound {
            IcmpInbound::Query(query) => self.dispatch_icmp_query(query, datagram),
            IcmpInbound::Error => {}
            IcmpInbound::LinkScoped => {}
            IcmpInbound::Informational => {}
        }
    }

    /// Ask the Router about `query`, read as `query_packet`. Its own answer is written at once; a forwarded query is
    /// dropped when `max_icmp_in_flight` forwarded queries already await their answer or the TUN.
    fn dispatch_icmp_query(&mut self, query: IcmpQuery, query_packet: Vec<u8>) {
        let route = self.router.route_icmp_query(query);
        let (wait, permit) = match route.admit(|| Arc::clone(&self.icmp_permits).try_acquire_owned().ok()) {
            IcmpAdmission::Write(answer) => {
                self.write_icmp_answer(&query_packet, answer);
                return;
            }
            IcmpAdmission::Await { wait, permit } => (wait, permit),
            IcmpAdmission::Drop => {
                debug!(
                    limit = self.config.max_icmp_in_flight,
                    "forwarded ICMP queries in flight at the limit; query dropped"
                );
                return;
            }
        };
        let router = Arc::clone(&self.router);
        let cancel = self.cancel.clone();
        let answers = self.icmp_answer_tx.clone();
        tokio::spawn(async move {
            let answer = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                answer = wait => answer,
            };
            // Fails only once the driver is gone, and then nothing is written.
            let _ = answers
                .send(IcmpAnswered {
                    query_packet,
                    answer,
                    _permit: permit,
                })
                .await;
            // `IcmpRoute::Forwarded`'s contract: the Router outlives the wait until its answer is queued.
            drop(router);
        });
    }

    fn process_icmp_answers(&mut self) {
        while let Ok(answered) = self.icmp_answer_rx.try_recv() {
            self.write_icmp_answer(&answered.query_packet, answered.answer);
        }
    }

    /// Queue `answer` to the query read as `query_packet` for the TUN, fragmented to its MTU.
    fn write_icmp_answer(&mut self, query_packet: &[u8], answer: IcmpAnswer) {
        let kind = answer.decided_kind();
        let Some(packet) = answer.into_packet(query_packet, self.icmp_gateways, self.tun_ipv4) else {
            if let Some(kind) = kind {
                debug!(
                    kind,
                    query_dst = ?query_destination(query_packet),
                    "ICMP answer dropped: no packet could be written for it"
                );
            }
            return;
        };
        let fragments = fragment_to_mtu(packet, self.mtu, &mut self.next_fragment_id);
        if fragments.is_empty() {
            debug!(
                mtu = self.mtu,
                "ICMP answer dropped: the MTU is too small to fragment it"
            );
        }
        self.pending_tun_writes.extend(fragments);
    }

    // TUN I/O =========================================================================================================

    async fn flush_to_tun(&mut self) -> Flush {
        let tx_queue = self.stack.dequeue_tx();
        let replies = std::mem::take(&mut self.pending_tun_writes);
        egress::flush_all(&mut self.tun, tx_queue, replies, &self.cancel).await
    }
}

/// Whether the client's system has acknowledged all that the Router's flow left for it, so that a reset destroys nothing on
/// its way.
///
/// The driver closes a socket only once the flow has ended and `pending_send` is empty. In every state past that close, the
/// socket therefore holds all that is left.
fn client_has_everything(socket: &tcp::Socket<'_>) -> bool {
    match socket.state() {
        // The end is acknowledged, and it comes after every byte.
        tcp::State::FinWait2 | tcp::State::TimeWait => true,
        // The client has finished sending too. Its ACK of the end would close the socket with no reset, so only the bytes
        // are waited for.
        tcp::State::LastAck => socket.send_queue() == 0,
        // The end is still to be acknowledged.
        tcp::State::FinWait1 | tcp::State::Closing => false,
        // The Router's side has not ended.
        tcp::State::Established | tcp::State::CloseWait => false,
        // No connection, or none yet.
        tcp::State::Closed | tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived => false,
    }
}

/// Hand the end of `conn`'s client to the Router, with what `socket` still holds: the client has these bytes acknowledged,
/// and the caller is about to drop the socket.
fn end_connection(conn: TcpConn, socket: &mut tcp::Socket<'_>) {
    let mut rest = vec![0; socket.recv_queue()];
    if !rest.is_empty() {
        let taken = socket
            .recv_slice(&mut rest)
            .expect("a socket whose receive buffer holds data can be read in every state");
        debug_assert_eq!(
            taken,
            rest.len(),
            "recv_slice takes both halves of a wrapped receive buffer"
        );
    }
    // The buffer is empty now, so the answer says whether the client's FIN has arrived, in every state.
    let end = match socket.recv(|_| (0, ())) {
        Err(tcp::RecvError::Finished) => ClientEnd::Finished,
        // Still open, as when a new SYN supersedes the connection.
        Ok(()) => ClientEnd::Reset,
        Err(tcp::RecvError::InvalidState) => ClientEnd::Reset,
    };
    conn.client.end(end, rest);
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod driver_tests;

#[cfg(test)]
#[path = "driver_udp_tests.rs"]
mod driver_udp_tests;

#[cfg(test)]
#[path = "driver_dns_tests.rs"]
mod driver_dns_tests;

#[cfg(test)]
#[path = "driver_lifecycle_tests.rs"]
mod driver_lifecycle_tests;

#[cfg(test)]
#[path = "driver_icmp_tests.rs"]
mod driver_icmp_tests;
