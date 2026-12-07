//! ICMP fragments: reassembled off the TUN before classification, and cut to the MTU on the way back.
//!
//! Only ICMP is reassembled; TCP and UDP fragments never reach this module.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet};

/// The family of an ICMP packet or fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IcmpFamily {
    V4,
    V6,
}

impl IcmpFamily {
    fn reassembly_timeout(self) -> Duration {
        match self {
            IcmpFamily::V4 => REASSEMBLY_TIMEOUT_V4,
            IcmpFamily::V6 => REASSEMBLY_TIMEOUT_V6,
        }
    }
}

/// How long an incomplete IPv4 datagram is kept (RFC 791).
pub(crate) const REASSEMBLY_TIMEOUT_V4: Duration = Duration::from_secs(15);
/// How long an incomplete IPv6 datagram is kept (RFC 8200 §4.5).
pub(crate) const REASSEMBLY_TIMEOUT_V6: Duration = Duration::from_secs(60);
/// The most bytes held for incomplete datagrams at once; past it the oldest datagram is dropped.
pub(crate) const MAX_REASSEMBLY_BYTES: usize = 1 << 20;

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const IPV6_FRAGMENT_HEADER: usize = 8;
const ICMPV4: u8 = 1;
const ICMPV6: u8 = 58;
const IPV6_FRAGMENT: u8 = 44;
/// The largest IPv4 packet, and the largest IPv6 payload.
const MAX_LEN: usize = u16::MAX as usize;

/// The family of `packet` if it is ICMP or ICMPv6, whole or a fragment: the IPv4 protocol field, or the IPv6 Next
/// Header field directly or after one Fragment header.
pub(crate) fn icmp_protocol_of(packet: &[u8]) -> Option<IcmpFamily> {
    Some(Piece::read(packet)?.family)
}

/// Collects ICMP fragments read off the TUN into whole datagrams.
///
/// A datagram is keyed by source, destination, identification and family. One whose fragments overlap or disagree is
/// discarded (RFC 5722); one left incomplete expires after its family's timeout.
pub(crate) struct IcmpReassembler {
    datagrams: HashMap<Key, Datagram>,
    /// Every datagram's key, oldest first.
    by_age: BTreeMap<Age, Key>,
    next_age: u64,
    /// The bytes all datagrams hold.
    bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    ident: u32,
    family: IcmpFamily,
}

/// When a datagram was started, and a counter that orders datagrams started at one instant.
type Age = (Instant, u64);

struct Datagram {
    age: Age,
    /// The IP header of the fragment at offset 0, once it arrives.
    header: Option<Vec<u8>>,
    /// The data received, by offset; no two parts overlap.
    parts: BTreeMap<usize, Vec<u8>>,
    /// The data's length, once the last fragment arrives.
    end: Option<usize>,
    /// The data bytes received.
    received: usize,
    /// The bytes this datagram holds, header included.
    bytes: usize,
}

impl Datagram {
    fn is_expired(&self, family: IcmpFamily, now: Instant) -> bool {
        now.saturating_duration_since(self.age.0) >= family.reassembly_timeout()
    }

    /// Whether `fragment` fits beside the parts already held: no overlap, a consistent end, a whole number of 8-byte
    /// blocks before the end, and no datagram past 65535 bytes.
    fn admits(&self, fragment: &Fragment<'_>) -> bool {
        let end = fragment.offset + fragment.data.len();
        let held_end = self.parts.last_key_value().map_or(0, |(&o, d)| o + d.len());
        let header = if fragment.offset == 0 {
            Some(fragment.header)
        } else {
            self.header.as_deref()
        };
        let fits_size = end.max(held_end) <= data_limit(fragment.key.family, header);
        let fits_end = match (fragment.more, self.end) {
            (true, Some(known)) => end <= known,
            (true, None) => true,
            (false, Some(known)) => end == known,
            (false, None) => self.parts.last_key_value().is_none_or(|(&o, d)| o + d.len() <= end),
        };
        let whole_blocks = !fragment.more || fragment.data.len().is_multiple_of(8);
        let after_previous = self
            .parts
            .range(..=fragment.offset)
            .next_back()
            .is_none_or(|(&o, d)| o + d.len() <= fragment.offset && o != fragment.offset);
        let before_next = self
            .parts
            .range(fragment.offset..)
            .next()
            .is_none_or(|(&o, _)| end <= o && o != fragment.offset);
        fits_size && fits_end && whole_blocks && after_previous && before_next
    }

    fn is_complete(&self) -> bool {
        self.header.is_some() && self.end == Some(self.received)
    }
}

impl IcmpReassembler {
    pub(crate) fn new() -> Self {
        Self {
            datagrams: HashMap::new(),
            by_age: BTreeMap::new(),
            next_age: 0,
            bytes: 0,
        }
    }

    /// Takes `packet`, which [`icmp_protocol_of`] accepts. A whole packet comes back as it is; a fragment comes back
    /// as the whole datagram when it completes one, and `None` otherwise.
    pub(crate) fn accept(&mut self, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        debug_assert!(
            icmp_protocol_of(packet).is_some(),
            "accept: not an ICMP packet or fragment"
        );
        let piece = Piece::read(packet)?;
        let fragment = match piece.kind {
            PieceKind::Whole => return Some(packet.to_vec()),
            PieceKind::Fragment(fragment) => fragment,
        };

        if self
            .datagrams
            .get(&fragment.key)
            .is_some_and(|d| d.is_expired(fragment.key.family, now))
        {
            self.remove(&fragment.key);
        }
        let datagram = match self.datagrams.entry(fragment.key) {
            Entry::Occupied(held) => held.into_mut(),
            Entry::Vacant(vacant) => {
                let age = (now, self.next_age);
                self.next_age += 1;
                self.by_age.insert(age, fragment.key);
                vacant.insert(Datagram {
                    age,
                    header: None,
                    parts: BTreeMap::new(),
                    end: None,
                    received: 0,
                    bytes: 0,
                })
            }
        };
        if !datagram.admits(&fragment) {
            self.remove(&fragment.key);
            return None;
        }
        let added = fragment.data.len() + if fragment.offset == 0 { fragment.header.len() } else { 0 };
        if fragment.offset == 0 {
            datagram.header = Some(fragment.header.to_vec());
        }
        if !fragment.more {
            datagram.end = Some(fragment.offset + fragment.data.len());
        }
        datagram.parts.insert(fragment.offset, fragment.data.to_vec());
        datagram.received += fragment.data.len();
        datagram.bytes += added;
        self.bytes += added;

        if datagram.is_complete() {
            let datagram = self.remove(&fragment.key);
            return Some(assemble(fragment.key.family, datagram));
        }
        while self.bytes > MAX_REASSEMBLY_BYTES {
            let (_, oldest) = self.by_age.first_key_value().expect("held bytes belong to a datagram");
            let oldest = *oldest;
            self.remove(&oldest);
        }
        None
    }

    /// Drops every datagram whose family's timeout has passed at `now`.
    pub(crate) fn sweep(&mut self, now: Instant) {
        let expired: Vec<Key> = self
            .datagrams
            .iter()
            .filter(|(key, datagram)| datagram.is_expired(key.family, now))
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.remove(&key);
        }
    }

    fn remove(&mut self, key: &Key) -> Datagram {
        let datagram = self.datagrams.remove(key).expect("remove: a held datagram");
        self.by_age.remove(&datagram.age);
        self.bytes -= datagram.bytes;
        datagram
    }
}

/// The most data a datagram can carry, given its first fragment's `header` once it has arrived: an IPv4 packet is at
/// most 65535 bytes, an IPv6 payload at most 65535.
fn data_limit(family: IcmpFamily, header: Option<&[u8]>) -> usize {
    match family {
        IcmpFamily::V4 => MAX_LEN - header.map_or(IPV4_MIN_HEADER, <[u8]>::len),
        IcmpFamily::V6 => MAX_LEN,
    }
}

/// The whole packet a complete `datagram` makes.
fn assemble(family: IcmpFamily, datagram: Datagram) -> Vec<u8> {
    let mut packet = datagram
        .header
        .expect("a complete datagram has its first fragment's header");
    let data_len = datagram.received;
    for part in datagram.parts.into_values() {
        packet.extend_from_slice(&part);
    }
    match family {
        IcmpFamily::V4 => {
            let mut header = Ipv4Packet::new_unchecked(&mut packet);
            let header_len = usize::from(header.header_len());
            header.set_total_len((header_len + data_len) as u16);
            header.set_more_frags(false);
            header.set_frag_offset(0);
            header.fill_checksum();
        }
        IcmpFamily::V6 => {
            let mut header = Ipv6Packet::new_unchecked(&mut packet);
            header.set_next_header(IpProtocol::Icmpv6);
            header.set_payload_len(data_len as u16);
        }
    }
    packet
}

/// An ICMP packet or fragment read off the TUN.
struct Piece<'a> {
    family: IcmpFamily,
    kind: PieceKind<'a>,
}

enum PieceKind<'a> {
    Whole,
    Fragment(Fragment<'a>),
}

struct Fragment<'a> {
    key: Key,
    /// The IP header: IPv4's with its options, or IPv6's fixed header.
    header: &'a [u8],
    offset: usize,
    more: bool,
    data: &'a [u8],
}

impl<'a> Piece<'a> {
    fn read(packet: &'a [u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => Self::read_v4(packet),
            6 => Self::read_v6(packet),
            _ => None,
        }
    }

    fn read_v4(packet: &'a [u8]) -> Option<Self> {
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        if u8::from(ip.next_header()) != ICMPV4 {
            return None;
        }
        let kind = if !ip.more_frags() && ip.frag_offset() == 0 {
            PieceKind::Whole
        } else {
            PieceKind::Fragment(Fragment {
                key: Key {
                    src: IpAddr::V4(ip.src_addr()),
                    dst: IpAddr::V4(ip.dst_addr()),
                    ident: u32::from(ip.ident()),
                    family: IcmpFamily::V4,
                },
                header: &packet[..usize::from(ip.header_len())],
                offset: usize::from(ip.frag_offset()),
                more: ip.more_frags(),
                data: ip.payload(),
            })
        };
        Some(Piece {
            family: IcmpFamily::V4,
            kind,
        })
    }

    fn read_v6(packet: &'a [u8]) -> Option<Self> {
        let ip = Ipv6Packet::new_checked(packet).ok()?;
        let kind = match u8::from(ip.next_header()) {
            ICMPV6 => PieceKind::Whole,
            IPV6_FRAGMENT => {
                let payload = ip.payload();
                let fragment_header = payload.get(..IPV6_FRAGMENT_HEADER)?;
                if fragment_header[0] != ICMPV6 {
                    return None;
                }
                let offset_and_more = u16::from_be_bytes([fragment_header[2], fragment_header[3]]);
                PieceKind::Fragment(Fragment {
                    key: Key {
                        src: IpAddr::V6(ip.src_addr()),
                        dst: IpAddr::V6(ip.dst_addr()),
                        ident: u32::from_be_bytes(fragment_header[4..8].try_into().expect("a 4-byte slice")),
                        family: IcmpFamily::V6,
                    },
                    header: &packet[..IPV6_HEADER],
                    offset: usize::from(offset_and_more & !0b111),
                    more: offset_and_more & 1 == 1,
                    data: &payload[IPV6_FRAGMENT_HEADER..],
                })
            }
            _ => return None,
        };
        Some(Piece {
            family: IcmpFamily::V6,
            kind,
        })
    }
}

/// `packet`, a packet the engine built (no IPv4 options, no IPv6 extension headers), cut into fragments of at most
/// `mtu` bytes. A packet that fits comes back alone; otherwise its fragments carry identification `next_id`, which
/// then advances.
pub(crate) fn fragment_to_mtu(packet: Vec<u8>, mtu: usize, next_id: &mut u32) -> Vec<Vec<u8>> {
    if packet.len() <= mtu {
        return vec![packet];
    }
    let ident = *next_id;
    *next_id = next_id.wrapping_add(1);
    match packet[0] >> 4 {
        4 => fragment_v4(&packet, mtu, ident as u16),
        6 => fragment_v6(&packet, mtu, ident),
        version => unreachable!("fragment_to_mtu: IP version {version} in a packet the engine built"),
    }
}

fn fragment_v4(packet: &[u8], mtu: usize, ident: u16) -> Vec<Vec<u8>> {
    let header_len = usize::from(Ipv4Packet::new_unchecked(packet).header_len());
    debug_assert_eq!(
        header_len, 20,
        "fragment_v4: IPv4 options are not copied into every fragment"
    );
    let chunk = (mtu - header_len) / 8 * 8;
    debug_assert!(chunk > 0, "fragment_v4: an MTU of {mtu} fits no data");
    let data = &packet[header_len..];
    data.chunks(chunk)
        .enumerate()
        .map(|(i, part)| {
            let offset = i * chunk;
            let mut fragment = packet[..header_len].to_vec();
            fragment.extend_from_slice(part);
            let mut header = Ipv4Packet::new_unchecked(&mut fragment);
            header.set_total_len((header_len + part.len()) as u16);
            header.set_ident(ident);
            header.set_dont_frag(false);
            header.set_more_frags(offset + part.len() < data.len());
            header.set_frag_offset(offset as u16);
            header.fill_checksum();
            fragment
        })
        .collect()
}

fn fragment_v6(packet: &[u8], mtu: usize, ident: u32) -> Vec<Vec<u8>> {
    let next_header = packet[6];
    debug_assert!(
        next_header == ICMPV6,
        "fragment_v6: extension headers are not split from the fragmentable part"
    );
    let chunk = (mtu - IPV6_HEADER - IPV6_FRAGMENT_HEADER) / 8 * 8;
    debug_assert!(chunk > 0, "fragment_v6: an MTU of {mtu} fits no data");
    let data = &packet[IPV6_HEADER..];
    data.chunks(chunk)
        .enumerate()
        .map(|(i, part)| {
            let offset = i * chunk;
            let more = offset + part.len() < data.len();
            let mut fragment = packet[..IPV6_HEADER].to_vec();
            fragment.extend_from_slice(&[next_header, 0]);
            fragment.extend_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
            fragment.extend_from_slice(&ident.to_be_bytes());
            fragment.extend_from_slice(part);
            let mut header = Ipv6Packet::new_unchecked(&mut fragment);
            header.set_next_header(IpProtocol::Ipv6Frag);
            header.set_payload_len((IPV6_FRAGMENT_HEADER + part.len()) as u16);
            fragment
        })
        .collect()
}

#[cfg(test)]
#[path = "fragment_tests.rs"]
mod fragment_tests;
