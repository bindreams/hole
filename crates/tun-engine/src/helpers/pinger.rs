//! [`BypassPinger`]: a host's ICMP query sent for real out of its family's upstream interface, over raw ICMP sockets.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use smoltcp::wire::Icmpv4Packet;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::sync::oneshot;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::engine::parse::ipv6_chain_of_prefix;
use crate::engine::{Correlation, IcmpAnswer, IcmpQuery, QueryKind, Refusal, RemoteError};
use crate::gateway::{BypassUpstream, GatewayError};
use crate::net::{bind_to_interface_v4, bind_to_interface_v6};

#[cfg(target_os = "macos")]
#[path = "pinger/macos.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "pinger/windows.rs"]
mod platform;

/// How long [`BypassPinger::forward`] waits for the remote's answer before answering [`IcmpAnswer::Silence`].
pub const QUERY_FAILURE_BOUND: Duration = Duration::from_secs(30);

/// Why [`BypassPinger::forward`] failed.
#[derive(Debug, thiserror::Error)]
pub enum PingerError {
    #[error("the query's message is cut short of its correlation")]
    NoCorrelation,
    #[error("every ICMP identifier is in flight")]
    IdentifiersExhausted,
    #[error("the raw ICMP socket stopped receiving")]
    ReaderStopped,
    #[error("the pinger's cancel token has fired")]
    Cancelled,
    #[error("the raw ICMP socket could not be opened or sent on")]
    Io(#[source] io::Error),
    /// The kernel refused a Don't Fragment query as too large, and the MTU to answer it with could not be read.
    #[error("the MTU the kernel enforces for the destination could not be read")]
    MtuUnreadable(#[source] MtuReadError),
}

/// Why the MTU the kernel enforces for a destination could not be read.
#[derive(Debug, thiserror::Error)]
pub enum MtuReadError {
    #[error("the route to the destination could not be looked up")]
    Route(#[source] GatewayError),
    #[error("no route reaches the destination on the interface")]
    NoRoute,
    #[error("the interface or path MTU could not be read")]
    Io(#[from] io::Error),
}

impl PingerError {
    /// The failure of a query on a table closed for `reason`.
    fn closed_by(reason: CloseReason) -> PingerError {
        match reason {
            CloseReason::ReaderStopped => PingerError::ReaderStopped,
            CloseReason::Cancelled => PingerError::Cancelled,
        }
    }

    /// Whether the query ended because the pinger is shutting down rather than because something failed.
    pub fn is_shutdown(&self) -> bool {
        match self {
            PingerError::NoCorrelation => false,
            PingerError::IdentifiersExhausted => false,
            PingerError::ReaderStopped => false,
            PingerError::Cancelled => true,
            PingerError::Io(_) => false,
            PingerError::MtuUnreadable(_) => false,
        }
    }
}

/// Sends a host's ICMP queries out of the upstream interface of their family and returns the remote's answers.
///
/// One raw ICMP and one raw ICMPv6 socket, each bound to its family's interface and opened by the first query of its family and again after its reader
/// stops. Raw sockets need root or an administrator; an open failure fails that query only. Each in-flight query
/// leaves with an identifier (or, for node information, a nonce) of the pinger's own, so two hosts' queries with the
/// same correlation never take each other's replies; the host's own is restored on the answer.
pub struct BypassPinger {
    upstream: BypassUpstream,
    /// Stops the readers: fires with the caller's token, or when the pinger is dropped.
    cancel: CancellationToken,
    _stop_readers: DropGuard,
    v4: Mutex<Option<Arc<RawSocket>>>,
    v6: Mutex<Option<Arc<RawSocket>>>,
}

impl BypassPinger {
    /// A pinger sending each family's queries out of that family's interface in `upstream`. Opens nothing until the
    /// first query.
    pub fn new(upstream: BypassUpstream, cancel: CancellationToken) -> Self {
        let cancel = cancel.child_token();
        Self {
            upstream,
            _stop_readers: cancel.clone().drop_guard(),
            cancel,
            v4: Mutex::new(None),
            v6: Mutex::new(None),
        }
    }

    /// Sends `query` to its destination with its TTL and returns the remote's answer: its reply, or the error a router
    /// on the path sent about it. [`Refusal::PacketTooBig`] with the MTU the kernel enforces for the destination when
    /// the query must leave unfragmented (Don't Fragment) and the kernel refuses it as larger than that: the upstream
    /// interface's MTU, or on Windows a smaller path MTU it holds for the destination. [`IcmpAnswer::Silence`] when no
    /// answer arrives within [`QUERY_FAILURE_BOUND`], when the socket's send buffer is full, or when the router's error
    /// is one the host cannot be told. `Err` when the socket cannot be opened or sent on, when that MTU cannot be read,
    /// when the socket stops receiving, and when the cancel token fires ([`PingerError`]).
    ///
    /// Precondition: `upstream` has an interface of `query.dst`'s family. The caller refuses a query it has none for.
    pub async fn forward(&self, query: &IcmpQuery) -> Result<IcmpAnswer, PingerError> {
        match self.send(query)? {
            SendOutcome::Sent(pending) => pending.answer().await,
            SendOutcome::Answered(answer) => Ok(answer),
        }
    }

    /// Sends `query` before returning, and returns the wait for its answer, or the answer when the send settles it:
    /// [`IcmpAnswer::Silence`] if the send buffer is full, [`Refusal::PacketTooBig`] if the query must leave
    /// unfragmented (Don't Fragment) and the kernel refuses it as larger than the MTU it enforces for the destination.
    pub(crate) fn send(&self, query: &IcmpQuery) -> Result<SendOutcome, PingerError> {
        if self.cancel.is_cancelled() {
            return Err(PingerError::Cancelled);
        }
        let v6 = query.dst.is_ipv6();
        let (raw, registration) = register_in(&mut lock(if v6 { &self.v6 } else { &self.v4 }), query, || {
            let iface_index = self
                .upstream
                .interface_for(query.dst)
                .expect("the caller refuses a query whose family has no upstream interface");
            let raw = RawSocket::open(iface_index, v6, self.cancel.child_token()).map_err(PingerError::Io)?;
            let raw = Arc::new(raw);
            tokio::spawn(read(raw.clone()));
            Ok(raw)
        })?;
        let pending = Pending {
            raw: raw.clone(),
            tag: registration.tag,
            answer: registration.answer,
        };
        let Err(error) = raw.send(&registration.message, query) else {
            return Ok(SendOutcome::Sent(pending));
        };
        Ok(SendOutcome::Answered(answer_unsent(error, query, || {
            platform::enforced_mtu(raw.iface_index, query.dst)
        })?))
    }
}

/// The answer to `query`, whose send failed with `error`: [`IcmpAnswer::Silence`] if the send buffer is full,
/// [`Refusal::PacketTooBig`] if the query must leave unfragmented (Don't Fragment), the kernel refused it as too large
/// and the MTU `mtu` reads is below the datagram's size. Any other error, an `EMSGSIZE` that `mtu` does not explain
/// (the path entry may have expired) or that a query which may be fragmented got, and a failure to read the MTU, is
/// returned. `mtu` is read only for a Don't Fragment `EMSGSIZE`.
fn answer_unsent(
    error: io::Error,
    query: &IcmpQuery,
    mtu: impl FnOnce() -> Result<u32, MtuReadError>,
) -> Result<IcmpAnswer, PingerError> {
    if error.kind() == io::ErrorKind::WouldBlock {
        tracing::debug!(
            len = query.message.len(),
            "the send buffer is full; the ICMP query was not sent"
        );
        return Ok(IcmpAnswer::Silence);
    }
    if !query.dont_fragment || error.raw_os_error() != Some(platform::EMSGSIZE) {
        return Err(PingerError::Io(error));
    }
    let mtu = mtu().map_err(PingerError::MtuUnreadable)?;
    let ip_header = if query.dst.is_ipv6() { 40 } else { 20 };
    if u64::from(mtu) >= (ip_header + query.message.len()) as u64 {
        return Err(PingerError::Io(error));
    }
    Ok(IcmpAnswer::Refused(Refusal::PacketTooBig { mtu }))
}

/// What [`BypassPinger::send`] came to.
pub(crate) enum SendOutcome {
    /// The query left; its answer is awaited.
    Sent(Pending),
    /// The send settled the query without it leaving.
    Answered(IcmpAnswer),
}

/// Registers `query` on the socket in `slot`, or, if there is none or its table is closed, on one from `open`, which
/// takes the slot. Checking that a table is open and registering on it is one step under its lock, so a query never
/// registers on a table its reader is closing.
fn register_in(
    slot: &mut Option<Arc<RawSocket>>,
    query: &IcmpQuery,
    open: impl FnOnce() -> Result<Arc<RawSocket>, PingerError>,
) -> Result<(Arc<RawSocket>, Registration), PingerError> {
    if let Some(raw) = slot.as_ref() {
        let mut in_flight = lock(&raw.in_flight);
        if in_flight.closed.is_none() {
            let registration = in_flight.register(query)?;
            return Ok((raw.clone(), registration));
        }
    }
    let raw = open()?;
    *slot = Some(raw.clone());
    let registration = lock(&raw.in_flight).register(query)?;
    Ok((raw, registration))
}

/// The wait for one sent query's answer. Dropping it forgets the query.
pub(crate) struct Pending {
    raw: Arc<RawSocket>,
    tag: Tag,
    answer: oneshot::Receiver<IcmpAnswer>,
}

impl Pending {
    pub(crate) async fn answer(mut self) -> Result<IcmpAnswer, PingerError> {
        // The external-event exception: the remote may never answer.
        let Ok(answered) = tokio::time::timeout(QUERY_FAILURE_BOUND, &mut self.answer).await else {
            return Ok(IcmpAnswer::Silence);
        };
        answered.map_err(|_| {
            let closed = lock(&self.raw.in_flight).closed;
            PingerError::closed_by(closed.expect("only closing the table drops an unanswered query's sender"))
        })
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        lock(&self.raw.in_flight).remove(self.tag);
    }
}

/// One raw socket bound to the upstream interface, and the queries in flight on it.
struct RawSocket {
    /// tokio's datagram I/O drives any datagram socket, a raw one included.
    socket: tokio::net::UdpSocket,
    /// The upstream interface: the only one whose datagrams reach the queries.
    iface_index: u32,
    arrival: platform::ArrivalReader,
    /// Stops the reader: a child of the pinger's token.
    stop: CancellationToken,
    /// Held from setting the TTL and Don't Fragment through the send, so concurrent queries never swap them.
    sending: Mutex<()>,
    in_flight: Mutex<InFlight>,
}

impl RawSocket {
    fn open(iface_index: u32, v6: bool, stop: CancellationToken) -> io::Result<Self> {
        let socket = if v6 {
            let socket = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
            bind_to_interface_v6(&socket, iface_index)?;
            socket
        } else {
            let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
            bind_to_interface_v4(&socket, iface_index)?;
            socket
        };
        platform::bind_local(&socket, v6)?;
        // XNU reserves 8192 bytes each way for a raw socket: it refuses a larger send with EMSGSIZE and drops a larger
        // arrival. An arrival also carries its source address and ancillary data.
        socket.set_send_buffer_size(largest_datagram(v6))?;
        socket.set_recv_buffer_size(largest_datagram(v6) + ARRIVAL_METADATA)?;
        Self::over(socket, iface_index, v6, stop)
    }

    /// `socket`, a bound socket of the family, made ready for the reader, which takes what arrives on `iface_index`.
    fn over(socket: Socket, iface_index: u32, v6: bool, stop: CancellationToken) -> io::Result<Self> {
        let arrival = platform::ArrivalReader::enable(&socket, v6)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: tokio::net::UdpSocket::from_std(socket.into())?,
            iface_index,
            arrival,
            stop,
            sending: Mutex::new(()),
            in_flight: Mutex::new(InFlight::new(v6, rand::random())),
        })
    }

    /// Sends `message`, `query`'s message as it leaves, to `query`'s destination with its TTL and with fragmentation
    /// refused when the query must leave unfragmented, without waiting: `WouldBlock` when the send buffer is full,
    /// `EMSGSIZE` when fragmentation is refused and the message is larger than the interface's MTU. An error leaves the
    /// socket and its other queries as they were: it may be about the destination alone.
    fn send(&self, message: &[u8], query: &IcmpQuery) -> io::Result<()> {
        let socket = SockRef::from(&self.socket);
        let _sending = lock(&self.sending);
        match query.dst {
            IpAddr::V4(_) => socket.set_ttl_v4(query.ttl.into())?,
            IpAddr::V6(_) => socket.set_unicast_hops_v6(query.ttl.into())?,
        }
        platform::set_dont_fragment(&self.socket, query.dst.is_ipv6(), query.dont_fragment)?;
        socket.send_to(message, &SockAddr::from(SocketAddr::new(query.dst, 0)))?;
        Ok(())
    }

    /// Hands `buf`'s datagram to the queries if it arrived on the upstream interface. The socket, bound to no address,
    /// hears every interface: Hole's own TUN carries ICMP the engine wrote, with the host's correlations.
    fn take(&self, received: &Received, buf: &[u8]) {
        match received.arrival {
            Some(arrival) if arrival == self.iface_index => {}
            Some(arrival) => {
                tracing::debug!(
                    iface_index = self.iface_index,
                    arrival_index = arrival,
                    "dropped a datagram that arrived on another interface"
                );
                return;
            }
            None => {
                tracing::debug!(
                    iface_index = self.iface_index,
                    "dropped a datagram the kernel gave no arrival interface"
                );
                return;
            }
        }
        let Some(from) = received.from else {
            tracing::debug!(
                iface_index = self.iface_index,
                "dropped a datagram the kernel gave no source"
            );
            return;
        };
        let mut in_flight = lock(&self.in_flight);
        let Some(message) = received_message(in_flight.v6, &buf[..received.len]) else {
            tracing::debug!(
                iface_index = self.iface_index,
                len = received.len,
                "dropped a datagram with no whole IPv4 header"
            );
            return;
        };
        let delivered = in_flight.deliver(from, message);
        drop(in_flight);
        if let Err(discard) = delivered {
            let (identifier, sequence) = match discard.correlation {
                Some(Correlation::IdentSeq { ident, seq }) => (Some(ident), Some(seq)),
                Some(Correlation::ExtendedEcho { ident, seq }) => (Some(ident), Some(u16::from(seq))),
                Some(Correlation::Nonce(_)) => (None, None),
                None => (None, None),
            };
            tracing::debug!(
                reason = ?discard.reason,
                icmp_type = message.first().copied(),
                len = message.len(),
                identifier,
                sequence,
                "discarded a received ICMP message"
            );
        }
    }
}

/// A datagram a socket received: its length, its sender, and the interface it arrived on if the kernel said.
struct Received {
    len: usize,
    from: Option<IpAddr>,
    arrival: Option<u32>,
}

/// Hands every ICMP message `raw` receives to its queries until its stop token fires or a receive fails, then closes
/// them.
async fn read(raw: Arc<RawSocket>) {
    let v6 = lock(&raw.in_flight).v6;
    let mut buf = vec![0u8; 1 << 16];
    let reason = loop {
        let received = tokio::select! {
            // Dropping `async_io` owns no cleanup: a receive either completed inside it or did not start.
            _ = raw.stop.cancelled() => {
                break CloseReason::Cancelled;
            }
            received = raw.socket.async_io(Interest::READABLE, || raw.arrival.recv(&raw.socket, &mut buf)) => received,
        };
        match received {
            Ok(received) => raw.take(&received, &buf),
            Err(error) => {
                tracing::warn!(%error, v6, "the raw ICMP socket stopped receiving");
                break CloseReason::ReaderStopped;
            }
        }
    };
    lock(&raw.in_flight).close(reason);
}

/// The ICMP message in a datagram a raw socket received: past the IP header for IPv4, the whole datagram for IPv6.
fn received_message(v6: bool, datagram: &[u8]) -> Option<&[u8]> {
    if v6 {
        return Some(datagram);
    }
    // Only the header length is read: XNU hands the total length over rewritten.
    let header_len = usize::from(datagram.first()? & 0x0f) * 4;
    if header_len < IPV4_HEADER {
        return None;
    }
    datagram.get(header_len..)
}

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const ICMP_HEADER: usize = 8;
/// Room beside an arrival's datagram for its source address and ancillary data.
const ARRIVAL_METADATA: usize = 1024;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;

/// The largest datagram a query leaves in: IPv4's 16-bit total length, or IPv6's fixed header and its 16-bit payload
/// length.
fn largest_datagram(v6: bool) -> usize {
    if v6 {
        IPV6_HEADER + usize::from(u16::MAX)
    } else {
        usize::from(u16::MAX)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().expect("no code panics while holding a pinger lock")
}

// Demultiplexing ======================================================================================================

/// What an in-flight query is found by: the identifier or nonce the pinger gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Tag {
    Ident(u16),
    Nonce([u8; 8]),
}

/// One raw socket's queries in flight, and the matching of what it receives to them.
struct InFlight {
    v6: bool,
    next_ident: u16,
    entries: HashMap<Tag, Entry>,
    /// Why the table closed, once it has.
    closed: Option<CloseReason>,
}

/// Why a socket's table takes no more queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseReason {
    /// The socket stopped receiving.
    ReaderStopped,
    /// The pinger was cancelled.
    Cancelled,
}

struct Entry {
    dst: IpAddr,
    kind: QueryKind,
    /// The correlation the query left with.
    sent: Correlation,
    /// The host's own correlation.
    original: Correlation,
    /// What the reply must carry back ([`QueryKind::copied_by_reply`]).
    copied: Option<Vec<u8>>,
    /// Taken by the first answer.
    answer: Option<oneshot::Sender<IcmpAnswer>>,
}

/// A received ICMP message that answered no query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Discard {
    reason: DiscardReason,
    /// The correlation the message carries for the query it is about, where it can be read.
    correlation: Option<Correlation>,
}

impl Discard {
    /// A discard decided before a correlation could be read.
    fn uncorrelated(reason: DiscardReason) -> Self {
        Self {
            reason,
            correlation: None,
        }
    }
}

/// Why a received ICMP message answered no query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscardReason {
    /// Shorter than an ICMP header.
    Truncated,
    /// No query's reply, and it carries no start of an ICMP query's packet.
    NoEmbeddedQuery,
    /// It carries the start of an ICMP packet, and its type is no error.
    NotAnError,
    /// An error about an ICMP message that is no query.
    NotAboutAQuery,
    /// No query in flight has the kind, destination and correlation.
    NoQueryInFlight,
    /// The reply does not carry back what its query sent.
    CopiedDataMismatch,
    /// A router's advice, which leaves the query in flight.
    Advisory,
    /// An earlier message answered the query.
    AlreadyAnswered,
    /// The query's waiter is gone.
    WaiterGone,
}

/// A query taken in flight: the message to send, and where its answer arrives.
struct Registration {
    tag: Tag,
    message: Vec<u8>,
    answer: oneshot::Receiver<IcmpAnswer>,
}

impl InFlight {
    fn new(v6: bool, first_ident: u16) -> Self {
        Self {
            v6,
            next_ident: first_ident,
            entries: HashMap::new(),
            closed: None,
        }
    }

    /// Takes `query` in flight under a correlation of the pinger's own, and returns its message carrying it. The
    /// ICMP checksum is recomputed; the ICMPv6 one is the kernel's to write.
    fn register(&mut self, query: &IcmpQuery) -> Result<Registration, PingerError> {
        if let Some(reason) = self.closed {
            return Err(PingerError::closed_by(reason));
        }
        let original = query
            .kind
            .correlation(&query.message)
            .ok_or(PingerError::NoCorrelation)?;
        let sent = self.allocate(original)?;
        let mut message = query.message.clone();
        query
            .kind
            .with_correlation(&mut message, sent)
            .ok_or(PingerError::NoCorrelation)?;
        if !self.v6 {
            Icmpv4Packet::new_unchecked(&mut message[..]).fill_checksum();
        }
        let (tx, rx) = oneshot::channel();
        let tag = Tag::of(sent);
        self.entries.insert(
            tag,
            Entry {
                dst: query.dst,
                kind: query.kind,
                sent,
                original,
                copied: query.kind.copied_by_reply(&query.message).map(<[u8]>::to_vec),
                answer: Some(tx),
            },
        );
        Ok(Registration {
            tag,
            message,
            answer: rx,
        })
    }

    /// `original` with its identifier, or its nonce, replaced by one no query in flight holds.
    fn allocate(&mut self, original: Correlation) -> Result<Correlation, PingerError> {
        Ok(match original {
            Correlation::IdentSeq { seq, .. } => Correlation::IdentSeq {
                ident: self.free_ident()?,
                seq,
            },
            Correlation::ExtendedEcho { seq, .. } => Correlation::ExtendedEcho {
                ident: self.free_ident()?,
                seq,
            },
            Correlation::Nonce(_) => loop {
                let nonce = rand::random();
                if !self.entries.contains_key(&Tag::Nonce(nonce)) {
                    break Correlation::Nonce(nonce);
                }
            },
        })
    }

    /// The next identifier from the wrapping counter that no query in flight holds.
    fn free_ident(&mut self) -> Result<u16, PingerError> {
        // One pass over the identifier space.
        for _ in 0..=u16::MAX {
            let ident = self.next_ident;
            self.next_ident = ident.wrapping_add(1);
            if !self.entries.contains_key(&Tag::Ident(ident)) {
                return Ok(ident);
            }
        }
        Err(PingerError::IdentifiersExhausted)
    }

    /// Answers the query `message`, an ICMP message from `from`, is about: a reply to it, or an error embedding it.
    /// Anything else, other programs' ICMP among it, answers nothing and is returned as a [`Discard`].
    fn deliver(&mut self, from: IpAddr, message: &[u8]) -> Result<(), Discard> {
        if message.len() < ICMP_HEADER {
            return Err(Discard::uncorrelated(DiscardReason::Truncated));
        }
        let icmp_type = message[0];
        if let Some(kind) = QueryKind::from_reply_type(icmp_type, self.v6) {
            return self.deliver_reply(from, kind, message);
        }
        let query = embedded_query(self.v6, &message[ICMP_HEADER..])
            .ok_or(Discard::uncorrelated(DiscardReason::NoEmbeddedQuery))?;
        let extra = u32::from_be_bytes([message[4], message[5], message[6], message[7]]);
        let error = RouterError::read(self.v6, icmp_type, message[1], extra, query.message_at)
            .ok_or(Discard::uncorrelated(DiscardReason::NotAnError))?;
        let kind = QueryKind::from_type(query.message[0], self.v6)
            .ok_or(Discard::uncorrelated(DiscardReason::NotAboutAQuery))?;
        let correlation = kind.correlation(query.message);
        let discard = |reason| Discard { reason, correlation };
        let entry = self
            .entry(query.dst, kind, query.message)
            .ok_or(discard(DiscardReason::NoQueryInFlight))?;
        let answer = error.answer(from).ok_or(discard(DiscardReason::Advisory))?;
        entry.complete(answer).map_err(discard)
    }

    fn deliver_reply(&mut self, from: IpAddr, kind: QueryKind, message: &[u8]) -> Result<(), Discard> {
        let correlation = kind.correlation(message);
        let discard = |reason| Discard { reason, correlation };
        let entry = self
            .entry(from, kind, message)
            .ok_or(discard(DiscardReason::NoQueryInFlight))?;
        if entry.copied.as_deref() != kind.copied_by_reply(message) {
            return Err(discard(DiscardReason::CopiedDataMismatch));
        }
        let mut reply = message.to_vec();
        kind.with_correlation(&mut reply, entry.original)
            .expect("the entry was found by this kind's correlation in `message`, and holds that kind's original");
        entry.complete(IcmpAnswer::Reply { message: reply }).map_err(discard)
    }

    /// The query in flight of `kind` to `dst` whose correlation `message` carries.
    fn entry(&mut self, dst: IpAddr, kind: QueryKind, message: &[u8]) -> Option<&mut Entry> {
        let sent = kind.correlation(message)?;
        self.entries
            .get_mut(&Tag::of(sent))
            .filter(|entry| entry.kind == kind && entry.dst == dst && entry.sent == sent)
    }

    fn remove(&mut self, tag: Tag) {
        self.entries.remove(&tag);
    }

    /// Takes no more queries, and ends those in flight. The first `reason` stands.
    fn close(&mut self, reason: CloseReason) {
        self.closed.get_or_insert(reason);
        self.entries.clear();
    }
}

impl Entry {
    /// Answers the query, unless an earlier message did or its waiter is gone (whose drop removes the entry).
    fn complete(&mut self, answer: IcmpAnswer) -> Result<(), DiscardReason> {
        let tx = self.answer.take().ok_or(DiscardReason::AlreadyAnswered)?;
        tx.send(answer).map_err(|_| DiscardReason::WaiterGone)
    }
}

impl Tag {
    fn of(correlation: Correlation) -> Tag {
        match correlation {
            Correlation::IdentSeq { ident, .. } => Tag::Ident(ident),
            Correlation::ExtendedEcho { ident, .. } => Tag::Ident(ident),
            Correlation::Nonce(nonce) => Tag::Nonce(nonce),
        }
    }
}

/// The start of the query an ICMP error embeds.
struct EmbeddedQuery<'a> {
    dst: IpAddr,
    /// Its ICMP message, as much of it as the error carries.
    message: &'a [u8],
    /// Where the message starts in the embedded packet.
    message_at: u32,
}

/// The ICMP (`v6 == false`) or ICMPv6 query whose start `embedded` holds; `None` if it holds another protocol, a
/// fragment past the first, or less than an ICMP header.
fn embedded_query(v6: bool, embedded: &[u8]) -> Option<EmbeddedQuery<'_>> {
    let (dst, message_at) = if v6 {
        let chain = ipv6_chain_of_prefix(embedded)?;
        let first_fragment = chain.fragment.is_none_or(|fragment| fragment.offset == 0);
        if chain.protocol != ICMPV6 || !first_fragment {
            return None;
        }
        let dst: [u8; 16] = embedded[24..40].try_into().ok()?;
        (IpAddr::V6(Ipv6Addr::from(dst)), chain.at)
    } else {
        let header_len = usize::from(embedded.first()? & 0x0f) * 4;
        let header = embedded.get(..header_len.max(IPV4_HEADER))?;
        let first_fragment = u16::from_be_bytes([header[6], header[7]]) & 0x1fff == 0;
        if header[0] >> 4 != 4 || header_len < IPV4_HEADER || header[9] != ICMP || !first_fragment {
            return None;
        }
        let dst: [u8; 4] = header[16..20].try_into().ok()?;
        (IpAddr::V4(Ipv4Addr::from(dst)), header_len)
    };
    let message = embedded.get(message_at..).filter(|m| m.len() >= ICMP_HEADER)?;
    Some(EmbeddedQuery {
        dst,
        message,
        message_at: message_at as u32,
    })
}

/// What a router's ICMP error about a query does to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouterError {
    /// The query was not delivered: the host is told the error, or nothing when it cannot be told it.
    Undelivered(Option<RemoteError>),
    /// Advice that leaves the query on its way: a redirect, a source quench, an ICMPv6 error of an unknown type.
    Advisory,
}

impl RouterError {
    /// The error of ICMP (`v6 == false`) or ICMPv6 type `icmp_type`, with `code` and the header's four type-specific
    /// bytes `extra`, about a packet whose ICMP message starts at `message_at`; `None` if the type is no error.
    fn read(v6: bool, icmp_type: u8, code: u8, extra: u32, message_at: u32) -> Option<RouterError> {
        let undelivered = if v6 {
            matches!(icmp_type, 1..=4)
        } else {
            matches!(icmp_type, 3 | 11 | 12)
        };
        if undelivered {
            return Some(RouterError::Undelivered(RemoteError::read(
                v6, icmp_type, code, extra, message_at,
            )));
        }
        // RFC 4443 §2.1: every ICMPv6 type under 128 is an error. RFC 792: Source Quench and Redirect.
        let advisory = if v6 {
            icmp_type < 128
        } else {
            matches!(icmp_type, 4 | 5)
        };
        advisory.then_some(RouterError::Advisory)
    }

    /// What the host is told, from `from`; `None` while the query stays in flight.
    fn answer(self, from: IpAddr) -> Option<IcmpAnswer> {
        match self {
            RouterError::Undelivered(error) => Some(IcmpAnswer::ended_by(from, error)),
            RouterError::Advisory => None,
        }
    }
}

#[cfg(test)]
#[path = "pinger_tests.rs"]
mod pinger_tests;

// Raw sockets, the route table and (Windows) the kill-switch cover, on the elevated `tun` lane only.
#[cfg(test)]
#[path = "pinger_privileged_tests.rs"]
mod pinger_privileged_tests;
