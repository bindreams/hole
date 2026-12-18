//! ICMP and ICMPv6 read off the TUN, and the packets written back in answer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpProtocol, Ipv4Cidr, Ipv4Packet, Ipv6Packet};

use super::emit::build_ip_packet;
use super::fragment::{Arrival, IcmpFamily};
use super::parse::{ipv6_chain, is_addressed_to_the_link};

/// An ICMP query (a message that asks for a reply) read off the TUN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpQuery {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// The TTL (IPv4) or hop limit (IPv6) the query entered the TUN with.
    pub ttl: u8,
    /// Whether the query must leave unfragmented: it entered the TUN in one packet, with Don't Fragment set on IPv4.
    pub dont_fragment: bool,
    pub kind: QueryKind,
    /// The whole ICMP message as received: type, code, checksum and body.
    pub message: Vec<u8>,
}

/// The ICMP queries: RFC 792 and RFC 950 for IPv4, RFC 4443 and RFC 4620 for IPv6, RFC 8335 for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryKind {
    Echo,
    /// IPv4 only.
    Timestamp,
    /// IPv4 only.
    InformationRequest,
    /// IPv4 only.
    AddressMask,
    /// IPv6 only.
    NodeInformation,
    /// RFC 8335's probe of an interface.
    ExtendedEcho,
}

/// What ties a reply to its query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Correlation {
    /// The identifier and sequence number in the header's last four bytes.
    IdentSeq { ident: u16, seq: u16 },
    /// An extended echo's identifier and 8-bit sequence number (RFC 8335), without the flags byte after them, which
    /// differs between request and reply.
    ExtendedEcho { ident: u16, seq: u8 },
    /// A node information message's nonce (RFC 4620).
    Nonce([u8; 8]),
}

/// A router's answer to an ICMP query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcmpAnswer {
    /// The destination's whole reply message. The engine sends it from the query's destination to its source, with
    /// the checksum recomputed, if it is the query kind's reply and carries its correlation; otherwise nothing.
    Reply { message: Vec<u8> },
    /// Hole refuses the query; the engine answers from the TUN gateway of the query's family with the refusal's error
    /// (`Refusal::codes`).
    Refused(Refusal),
    /// A router on the path answered with `error`; the engine sends it on from `from`, or nothing if `from` is not of
    /// the query's address family or names no single host (unspecified, loopback, multicast, a broadcast address).
    Relayed { from: IpAddr, error: RemoteError },
    /// Nothing is written back.
    Silence,
}

/// Why Hole refuses an ICMP query itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A rule blocks the destination.
    AdministrativelyProhibited,
    /// The destination is reached through a tunnel that cannot carry ICMP.
    CannotCarry,
    /// No route reaches the destination.
    NoRoute,
    /// The query must leave unfragmented and is larger than `mtu`, the upstream interface's MTU. IPv4 carries 16 bits
    /// of it; a larger value is sent as 65535.
    PacketTooBig { mtu: u32 },
}

/// An ICMP error a router on the path sent about a forwarded query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteError {
    NetUnreachable,
    HostUnreachable,
    ProtocolUnreachable,
    PortUnreachable,
    AdministrativelyProhibited,
    TimeExceededInTransit,
    /// The next hop's MTU is `mtu`. IPv4 carries 16 bits of it; a larger value is sent as 65535.
    PacketTooBig {
        mtu: u32,
    },
    /// The problem is at byte `pointer` of the query's ICMP message ([`IcmpQuery::message`]). The engine adds the
    /// length of the query's IP headers, IPv4 options and IPv6 extension headers included, so the error points into
    /// the query it embeds. IPv4 carries 8 bits of the sum; a larger value is sent as 255.
    ParameterProblem {
        pointer: u32,
    },
}

impl QueryKind {
    const ALL: [QueryKind; 6] = [
        QueryKind::Echo,
        QueryKind::Timestamp,
        QueryKind::InformationRequest,
        QueryKind::AddressMask,
        QueryKind::NodeInformation,
        QueryKind::ExtendedEcho,
    ];

    /// The query whose ICMP (`v6 == false`) or ICMPv6 type is `icmp_type`, if any.
    pub fn from_type(icmp_type: u8, v6: bool) -> Option<QueryKind> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.request_type(v6) == Some(icmp_type))
    }

    /// The query whose reply has ICMP (`v6 == false`) or ICMPv6 type `icmp_type`, if any.
    pub(crate) fn from_reply_type(icmp_type: u8, v6: bool) -> Option<QueryKind> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.reply_type(v6) == Some(icmp_type))
    }

    /// The type of this query in ICMP (`v6 == false`) or ICMPv6; `None` where the family has no such query.
    pub(crate) fn request_type(self, v6: bool) -> Option<u8> {
        match self {
            QueryKind::Echo => Some(if v6 { 128 } else { 8 }),
            QueryKind::Timestamp => (!v6).then_some(13),
            QueryKind::InformationRequest => (!v6).then_some(15),
            QueryKind::AddressMask => (!v6).then_some(17),
            QueryKind::NodeInformation => v6.then_some(139),
            QueryKind::ExtendedEcho => Some(if v6 { 160 } else { 42 }),
        }
    }

    /// The type of the reply to this query in ICMP (`v6 == false`) or ICMPv6; `None` where the family has no such query.
    pub fn reply_type(self, v6: bool) -> Option<u8> {
        match self {
            QueryKind::Echo => Some(if v6 { 129 } else { 0 }),
            QueryKind::Timestamp => (!v6).then_some(14),
            QueryKind::InformationRequest => (!v6).then_some(16),
            QueryKind::AddressMask => (!v6).then_some(18),
            QueryKind::NodeInformation => v6.then_some(140),
            QueryKind::ExtendedEcho => Some(if v6 { 161 } else { 43 }),
        }
    }

    /// What a reply to a query of this kind carries back from it besides the correlation, read from `message`, a whole
    /// query or reply message of this kind: an echo's data (RFC 792, RFC 4443) or a timestamp request's originate
    /// timestamp (RFC 792). Empty where the reply carries back nothing else; `None` if `message` is cut short of it.
    pub(crate) fn copied_by_reply(self, message: &[u8]) -> Option<&[u8]> {
        match self {
            QueryKind::Echo => message.get(ICMP_HEADER..),
            QueryKind::Timestamp => message.get(ICMP_HEADER..ICMP_HEADER + 4),
            QueryKind::InformationRequest => Some(&[]),
            // RFC 950: the reply's mask is the answer.
            QueryKind::AddressMask => Some(&[]),
            // RFC 4620: the reply's data is the answer.
            QueryKind::NodeInformation => Some(&[]),
            // RFC 8335 §3: the reply is its header alone.
            QueryKind::ExtendedEcho => Some(&[]),
        }
    }

    /// The correlation in `message`, a whole query or reply message of this kind; `None` if it is cut short of it.
    pub fn correlation(self, message: &[u8]) -> Option<Correlation> {
        let ident_seq = || {
            let field = message.get(IDENT_SEQ)?;
            Some(Correlation::IdentSeq {
                ident: u16::from_be_bytes([field[0], field[1]]),
                seq: u16::from_be_bytes([field[2], field[3]]),
            })
        };
        match self {
            QueryKind::Echo => ident_seq(),
            QueryKind::Timestamp => ident_seq(),
            QueryKind::InformationRequest => ident_seq(),
            QueryKind::AddressMask => ident_seq(),
            QueryKind::NodeInformation => Some(Correlation::Nonce(message.get(NONCE)?.try_into().ok()?)),
            QueryKind::ExtendedEcho => {
                let field = message.get(EXTENDED_ECHO)?;
                Some(Correlation::ExtendedEcho {
                    ident: u16::from_be_bytes([field[0], field[1]]),
                    seq: field[2],
                })
            }
        }
    }

    /// Writes `c` into `message`, a query or reply message of this kind, leaving its checksum as it was. `None`, with
    /// `message` untouched, if it is cut short of its correlation or `c` is the other kind of correlation.
    pub fn with_correlation(self, message: &mut [u8], c: Correlation) -> Option<()> {
        match (self.correlation(message)?, c) {
            (Correlation::IdentSeq { .. }, Correlation::IdentSeq { ident, seq }) => {
                message[IDENT_SEQ.start..IDENT_SEQ.start + 2].copy_from_slice(&ident.to_be_bytes());
                message[IDENT_SEQ.start + 2..IDENT_SEQ.end].copy_from_slice(&seq.to_be_bytes());
            }
            (Correlation::ExtendedEcho { .. }, Correlation::ExtendedEcho { ident, seq }) => {
                message[EXTENDED_ECHO.start..EXTENDED_ECHO.start + 2].copy_from_slice(&ident.to_be_bytes());
                message[EXTENDED_ECHO.end - 1] = seq;
            }
            (Correlation::Nonce(_), Correlation::Nonce(nonce)) => message[NONCE].copy_from_slice(&nonce),
            (Correlation::IdentSeq { .. }, Correlation::ExtendedEcho { .. } | Correlation::Nonce(_)) => return None,
            (Correlation::ExtendedEcho { .. }, Correlation::IdentSeq { .. } | Correlation::Nonce(_)) => return None,
            (Correlation::Nonce(_), Correlation::IdentSeq { .. } | Correlation::ExtendedEcho { .. }) => return None,
        }
        Some(())
    }
}

/// The addresses the engine's own refusals come from, by the query's family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IcmpGateways {
    pub(crate) v4: Option<Ipv4Addr>,
    pub(crate) v6: Option<Ipv6Addr>,
}

impl IcmpAnswer {
    /// The packet written back to the sender of `query_packet`, a query [`classify_icmp`] accepted. `None` when nothing
    /// is: silence, a refusal with no gateway of the query's family, an error relayed from an address that names no
    /// single host on `tun_ipv4` or anywhere, or an answer [`build_reply`] or [`build_icmp_error`] refuses.
    pub(crate) fn into_packet(
        self,
        query_packet: &[u8],
        gateways: IcmpGateways,
        tun_ipv4: Option<Ipv4Cidr>,
    ) -> Option<Vec<u8>> {
        let query = read_icmp(query_packet)?;
        let v6 = query.src.is_ipv6();
        match self {
            IcmpAnswer::Reply { message } => build_reply(query_packet, &message),
            IcmpAnswer::Refused(refusal) => {
                let (icmp_type, code, extra) = refusal.codes(v6);
                build_icmp_error(gateways.of_family(v6)?, query_packet, icmp_type, code, extra)
            }
            IcmpAnswer::Relayed { from, error } => {
                // RFC 1122 §3.2.1.3, RFC 4443 §2.2: no error comes from an address that names no single host.
                if !is_one_host(from, tun_ipv4) {
                    return None;
                }
                let (icmp_type, code, extra) = error.codes(v6, query.protocol_named_at as u32, query.message_at as u32);
                build_icmp_error(from, query_packet, icmp_type, code, extra)
            }
            IcmpAnswer::Silence => None,
        }
    }

    /// What the answer is, for a log; `None` for [`IcmpAnswer::Silence`], which decides nothing to write.
    pub(crate) fn decided_kind(&self) -> Option<&'static str> {
        match self {
            IcmpAnswer::Reply { .. } => Some("reply"),
            IcmpAnswer::Refused(_) => Some("refusal"),
            IcmpAnswer::Relayed { .. } => Some("relayed router error"),
            IcmpAnswer::Silence => None,
        }
    }

    /// The answer to a query a router's error ended: `error` relayed from `from`, or nothing when the host cannot be
    /// told it.
    pub(crate) fn ended_by(from: IpAddr, error: Option<RemoteError>) -> IcmpAnswer {
        match error {
            Some(error) => IcmpAnswer::Relayed { from, error },
            None => IcmpAnswer::Silence,
        }
    }
}

impl IcmpGateways {
    fn of_family(self, v6: bool) -> Option<IpAddr> {
        if v6 {
            self.v6.map(IpAddr::V6)
        } else {
            self.v4.map(IpAddr::V4)
        }
    }
}

impl Refusal {
    /// The ICMP (`v6 == false`) or ICMPv6 type, code, and the header's four type-specific bytes this refusal is sent
    /// as.
    pub(crate) fn codes(self, v6: bool) -> (u8, u8, u32) {
        match self {
            Refusal::AdministrativelyProhibited => {
                if v6 {
                    (1, 1, 0)
                } else {
                    (3, 13, 0)
                }
            }
            Refusal::CannotCarry => {
                if v6 {
                    (1, 0, 0)
                } else {
                    (3, 2, 0)
                }
            }
            Refusal::NoRoute => {
                if v6 {
                    (1, 0, 0)
                } else {
                    (3, 0, 0)
                }
            }
            Refusal::PacketTooBig { mtu } => {
                let error = RemoteError::PacketTooBig { mtu };
                // The offsets matter only to an error that points into the query.
                error.codes(v6, 0, 0)
            }
        }
    }
}

impl RemoteError {
    /// What a router's Destination Unreachable, Packet Too Big, Time Exceeded or Parameter Problem (ICMP when
    /// `v6 == false`, else ICMPv6) of `code` says, with the header's four type-specific bytes `extra`, about a packet
    /// whose ICMP message starts at `message_at`. The inverse of [`RemoteError::codes`]. `None` for an error the host
    /// cannot be told, a Parameter Problem pointing into the IP header among them: that field is the kernel's, not the
    /// host's.
    pub(crate) fn read(v6: bool, icmp_type: u8, code: u8, extra: u32, message_at: u32) -> Option<RemoteError> {
        let parameter_problem = |pointer: u32| {
            let pointer = pointer.checked_sub(message_at)?;
            Some(Self::ParameterProblem { pointer })
        };
        if v6 {
            // RFC 4443 §3, §4.
            match (icmp_type, code) {
                (1, 0) => Some(Self::NetUnreachable),
                (1, 1) => Some(Self::AdministrativelyProhibited),
                (1, 3) => Some(Self::HostUnreachable),
                (1, 4) => Some(Self::PortUnreachable),
                // Source address failed ingress/egress policy; reject route to destination.
                (1, 5 | 6) => Some(Self::AdministrativelyProhibited),
                (2, _) => Some(Self::PacketTooBig { mtu: extra }),
                (3, 0) => Some(Self::TimeExceededInTransit),
                (4, 0 | 2) => parameter_problem(extra),
                // Unrecognized Next Header: the destination does not know ICMPv6.
                (4, 1) => Some(Self::ProtocolUnreachable),
                _ => None,
            }
        } else {
            // RFC 792, RFC 1812 §5.2.7.1.
            match (icmp_type, code) {
                (3, 0 | 6 | 11) => Some(Self::NetUnreachable),
                (3, 1 | 7 | 12) => Some(Self::HostUnreachable),
                (3, 2) => Some(Self::ProtocolUnreachable),
                (3, 3) => Some(Self::PortUnreachable),
                (3, 4) => Some(Self::PacketTooBig { mtu: extra & 0xffff }),
                (3, 9 | 10 | 13) => Some(Self::AdministrativelyProhibited),
                (11, 0) => Some(Self::TimeExceededInTransit),
                (12, 0 | 2) => parameter_problem(extra >> 24),
                _ => None,
            }
        }
    }

    /// The ICMP (`v6 == false`) or ICMPv6 type, code, and the header's four type-specific bytes, about a query whose
    /// field naming its protocol sits at `protocol_named_at` and whose ICMP message starts at `message_at`.
    pub(crate) fn codes(self, v6: bool, protocol_named_at: u32, message_at: u32) -> (u8, u8, u32) {
        match self {
            RemoteError::NetUnreachable => {
                if v6 {
                    (1, 0, 0)
                } else {
                    (3, 0, 0)
                }
            }
            RemoteError::HostUnreachable => {
                if v6 {
                    (1, 3, 0)
                } else {
                    (3, 1, 0)
                }
            }
            // ICMPv6 reports an unknown protocol as a Parameter Problem pointing at the Next Header field naming it.
            RemoteError::ProtocolUnreachable => {
                if v6 {
                    (4, 1, protocol_named_at)
                } else {
                    (3, 2, 0)
                }
            }
            RemoteError::PortUnreachable => {
                if v6 {
                    (1, 4, 0)
                } else {
                    (3, 3, 0)
                }
            }
            RemoteError::AdministrativelyProhibited => {
                if v6 {
                    (1, 1, 0)
                } else {
                    (3, 13, 0)
                }
            }
            RemoteError::TimeExceededInTransit => {
                if v6 {
                    (3, 0, 0)
                } else {
                    (11, 0, 0)
                }
            }
            // IPv4 carries the next hop's MTU in the low 16 bits (RFC 1191).
            RemoteError::PacketTooBig { mtu } => {
                if v6 {
                    (2, 0, mtu)
                } else {
                    (3, 4, mtu.min(u32::from(u16::MAX)))
                }
            }
            // IPv4 carries the pointer in the first byte of the four (RFC 792).
            RemoteError::ParameterProblem { pointer } => {
                let pointer = pointer.saturating_add(message_at);
                if v6 {
                    (4, 0, pointer)
                } else {
                    (12, 0, pointer.min(u32::from(u8::MAX)) << 24)
                }
            }
        }
    }
}

/// An ICMP packet read off the TUN, sorted by what the engine does with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IcmpInbound {
    Query(IcmpQuery),
    /// An error message, which is never answered.
    Error,
    /// A packet to a destination on the TUN's own link, which is never answered.
    LinkScoped,
    /// Any other message: a reply, router and neighbour discovery, an unknown type.
    Informational,
}

/// Sorts a whole (unfragmented or reassembled) ICMP or ICMPv6 packet, which arrived as `arrival`. `None` for anything
/// else: another protocol, a fragment, a truncated packet, a query cut short of its correlation, or a source that names
/// no single host (RFC 1122 §3.2.2).
///
/// Checksums are not verified: a TUN adapter delivers packets without them (see `VirtualTunDevice`).
pub(crate) fn classify_icmp(packet: &[u8], arrival: Arrival, tun_ipv4: Option<Ipv4Cidr>) -> Option<IcmpInbound> {
    let message = read_icmp(packet)?;
    if is_addressed_to_the_link(message.dst, tun_ipv4) {
        return Some(IcmpInbound::LinkScoped);
    }
    if !is_one_host(message.src, tun_ipv4) {
        return None;
    }
    let v6 = message.src.is_ipv6();
    let msg_type = message.icmp[0];
    if let Some(kind) = QueryKind::from_type(msg_type, v6) {
        kind.correlation(message.icmp)?;
        return Some(IcmpInbound::Query(IcmpQuery {
            src: message.src,
            dst: message.dst,
            ttl: message.ttl,
            dont_fragment: arrival.leaves_unfragmented(message.family, message.dont_fragment_bit),
            kind,
            message: message.icmp.to_vec(),
        }));
    }
    Some(if is_error(msg_type, v6) {
        IcmpInbound::Error
    } else {
        IcmpInbound::Informational
    })
}

/// The destination of `query_packet`, a query [`classify_icmp`] accepted.
pub(crate) fn query_destination(query_packet: &[u8]) -> Option<IpAddr> {
    read_icmp(query_packet).map(|query| query.dst)
}

/// The reply to `query_packet`, a query [`classify_icmp`] accepted: `reply_message` from the query's destination to its
/// source, with its checksum recomputed. `None` unless `reply_message` is the query kind's reply, long enough to carry
/// its correlation, and fits in one IP packet.
pub(crate) fn build_reply(query_packet: &[u8], reply_message: &[u8]) -> Option<Vec<u8>> {
    let query = read_icmp(query_packet)?;
    let v6 = query.src.is_ipv6();
    let kind = QueryKind::from_type(query.icmp[0], v6)?;
    if reply_message.first().copied() != kind.reply_type(v6) {
        return None;
    }
    kind.correlation(reply_message)?;
    build_icmp(query.dst, query.src, reply_message)
}

/// An ICMP error from `from` to the sender of `original`, a packet [`classify_icmp`] accepted. It embeds `original`'s
/// IP header and 8 bytes (IPv4, RFC 792), or as much of `original` as keeps the error within 1280 bytes (IPv6,
/// RFC 4443 §2.4(c)). `extra` is the header's four type-specific bytes. `None` if `from` is not of `original`'s family.
pub(crate) fn build_icmp_error(from: IpAddr, original: &[u8], icmp_type: u8, code: u8, extra: u32) -> Option<Vec<u8>> {
    let query = read_icmp(original)?;
    let embedded = &original[..query.ip_len.min(query.embed_len)];
    let mut message = vec![icmp_type, code, 0, 0];
    message.extend_from_slice(&extra.to_be_bytes());
    message.extend_from_slice(embedded);
    build_icmp(from, query.src, &message)
}

// Reading and writing =================================================================================================

/// IPv6's minimum MTU, which an ICMPv6 error must fit (RFC 4443 §2.4(c)).
const IPV6_MIN_MTU: usize = 1280;
const IPV6_HEADER: usize = 40;
/// The offset of the IPv4 header's protocol field.
const IPV4_PROTOCOL_OFFSET: usize = 9;
const ICMP_HEADER: usize = 8;
/// The most an IPv4 packet without options carries, and the most an IPv6 payload holds.
const MAX_IPV4_PAYLOAD: usize = u16::MAX as usize - 20;
const MAX_IPV6_PAYLOAD: usize = u16::MAX as usize;
/// Where a message's identifier and sequence number sit (RFC 792, RFC 4443).
const IDENT_SEQ: std::ops::Range<usize> = 4..8;
/// Where an extended echo's identifier and 8-bit sequence number sit (RFC 8335 §2).
const EXTENDED_ECHO: std::ops::Range<usize> = 4..7;
/// Where a node information message's nonce sits (RFC 4620 §4).
const NONCE: std::ops::Range<usize> = 8..16;

/// Whether `msg_type` is an error message: RFC 1122 §3.2.2 for ICMP, RFC 4443 §2.1 for ICMPv6.
fn is_error(msg_type: u8, v6: bool) -> bool {
    if v6 {
        msg_type < 128
    } else {
        // Destination Unreachable, Source Quench, Redirect, Time Exceeded, Parameter Problem.
        matches!(msg_type, 3 | 4 | 5 | 11 | 12)
    }
}

/// A whole ICMP or ICMPv6 packet.
struct IcmpMessage<'a> {
    src: IpAddr,
    dst: IpAddr,
    ttl: u8,
    family: IcmpFamily,
    /// IPv4's Don't Fragment bit; `false` for IPv6.
    dont_fragment_bit: bool,
    /// The ICMP message, at least its 8-byte header.
    icmp: &'a [u8],
    /// Where the field naming ICMP sits: IPv4's protocol field, or the Next Header field ending the IPv6 chain.
    protocol_named_at: usize,
    /// Where the ICMP message starts: past the IP headers, IPv4 options and IPv6 extension headers included.
    message_at: usize,
    /// The packet's length as its IP header declares it.
    ip_len: usize,
    /// How much of the packet an error about it embeds, at most.
    embed_len: usize,
}

fn read_icmp(packet: &[u8]) -> Option<IcmpMessage<'_>> {
    let (src, dst, ttl, family, dont_fragment_bit, header_len, icmp, protocol_named_at, embed_len) =
        match packet.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                if ip.next_header() != IpProtocol::Icmp || ip.more_frags() || ip.frag_offset() != 0 {
                    return None;
                }
                let header_len = usize::from(ip.header_len());
                let (src, dst) = (IpAddr::V4(ip.src_addr()), IpAddr::V4(ip.dst_addr()));
                (
                    src,
                    dst,
                    ip.hop_limit(),
                    IcmpFamily::V4,
                    ip.dont_frag(),
                    header_len,
                    ip.payload(),
                    IPV4_PROTOCOL_OFFSET,
                    header_len + ICMP_HEADER,
                )
            }
            6 => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                let chain = ipv6_chain(packet)?;
                if chain.fragment.is_some() || IpProtocol::from(chain.protocol) != IpProtocol::Icmpv6 {
                    return None;
                }
                let (src, dst) = (IpAddr::V6(ip.src_addr()), IpAddr::V6(ip.dst_addr()));
                let embed_len = IPV6_MIN_MTU - IPV6_HEADER - ICMP_HEADER;
                (
                    src,
                    dst,
                    ip.hop_limit(),
                    IcmpFamily::V6,
                    false,
                    chain.at,
                    &packet[chain.at..chain.end],
                    chain.named_at,
                    embed_len,
                )
            }
            _ => return None,
        };
    if icmp.len() < ICMP_HEADER {
        return None;
    }
    Some(IcmpMessage {
        src,
        dst,
        ttl,
        family,
        dont_fragment_bit,
        icmp,
        protocol_named_at,
        message_at: header_len,
        ip_len: header_len + icmp.len(),
        embed_len,
    })
}

/// Whether `src` names one host: not unspecified, loopback, multicast, a broadcast address or (IPv4) class E.
fn is_one_host(src: IpAddr, tun_ipv4: Option<Ipv4Cidr>) -> bool {
    match src {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.octets()[0] >= 240
                || tun_ipv4.and_then(|cidr| cidr.broadcast()) == Some(v4))
        }
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_loopback() || v6.is_multicast()),
    }
}

/// An IP packet from `src` to `dst` carrying `message`, a whole ICMP or ICMPv6 message whose checksum is recomputed.
/// `None` if the addresses are of two families, or `message` is shorter than an ICMP header or longer than one packet
/// carries.
pub(crate) fn build_icmp(src: IpAddr, dst: IpAddr, message: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let (mut packet, header_len) = frame(src, dst, IpProtocol::Icmp, message, MAX_IPV4_PAYLOAD)?;
            Icmpv4Packet::new_unchecked(&mut packet[header_len..]).fill_checksum();
            Some(packet)
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => {
            let (mut packet, header_len) = frame(src, dst, IpProtocol::Icmpv6, message, MAX_IPV6_PAYLOAD)?;
            Icmpv6Packet::new_unchecked(&mut packet[header_len..]).fill_checksum(&src_addr, &dst_addr);
            Some(packet)
        }
        (IpAddr::V4(_), IpAddr::V6(_)) => None,
        (IpAddr::V6(_), IpAddr::V4(_)) => None,
    }
}

/// `message` behind an IP header of one family, and the header's length; `None` unless `message` holds an ICMP header
/// and at most `max_len` bytes.
fn frame(
    src: IpAddr,
    dst: IpAddr,
    next_header: IpProtocol,
    message: &[u8],
    max_len: usize,
) -> Option<(Vec<u8>, usize)> {
    if !(ICMP_HEADER..=max_len).contains(&message.len()) {
        return None;
    }
    let (mut packet, header_len) = build_ip_packet(src, dst, next_header, message.len());
    packet[header_len..].copy_from_slice(message);
    Some((packet, header_len))
}

#[cfg(test)]
#[path = "icmp_tests.rs"]
mod icmp_tests;

#[cfg(test)]
#[path = "icmp_policy_tests.rs"]
mod icmp_policy_tests;
