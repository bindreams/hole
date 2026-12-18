use std::net::IpAddr;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpProtocol, Ipv4Cidr, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr};

use super::super::icmp_test_support::{
    behind, destination_options, fragments_behind, hop_by_hop, read, routing, Extension, Message,
};
use super::*;

const HOST_V4: &str = "10.255.0.1";
const GATEWAY_V4: &str = "10.255.0.2";
const TARGET_V4: &str = "93.184.216.34";
const HOST_V6: &str = "fdf8:f6d5:536e::1";
const GATEWAY_V6: &str = "fdf8:f6d5:536e::2";
const TARGET_V6: &str = "2606:2800:220:1:248:1893:25c8:1946";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn tun() -> Option<Ipv4Cidr> {
    Some("10.255.0.1/24".parse().unwrap())
}

// Packet builders and readers =========================================================================================

/// An ICMP or ICMPv6 packet with valid checksums; `rest` is the header's four type-specific bytes.
fn icmp_packet(src: IpAddr, dst: IpAddr, ttl: u8, msg_type: u8, code: u8, rest: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut icmp = vec![msg_type, code, 0, 0];
    icmp.extend_from_slice(&rest);
    icmp.extend_from_slice(body);
    let mut packet = match (src, dst) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => {
            Icmpv4Packet::new_unchecked(&mut icmp).fill_checksum();
            let repr = Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Icmp,
                payload_len: icmp.len(),
                hop_limit: ttl,
            };
            let mut header = vec![0u8; repr.buffer_len()];
            repr.emit(
                &mut Ipv4Packet::new_unchecked(&mut header),
                &ChecksumCapabilities::default(),
            );
            header
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => {
            Icmpv6Packet::new_unchecked(&mut icmp).fill_checksum(&src_addr, &dst_addr);
            let repr = Ipv6Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Icmpv6,
                payload_len: icmp.len(),
                hop_limit: ttl,
            };
            let mut header = vec![0u8; repr.buffer_len()];
            repr.emit(&mut Ipv6Packet::new_unchecked(&mut header));
            header
        }
        _ => panic!("icmp_packet: {src} and {dst} are of different families"),
    };
    packet.extend_from_slice(&icmp);
    packet
}

fn echo_request(src: IpAddr, dst: IpAddr, ttl: u8, ident: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let msg_type = if src.is_ipv4() { 8 } else { 128 };
    icmp_packet(src, dst, ttl, msg_type, 0, echo_rest(ident, seq), data)
}

fn echo_rest(ident: u16, seq: u16) -> [u8; 4] {
    let [i0, i1] = ident.to_be_bytes();
    let [s0, s1] = seq.to_be_bytes();
    [i0, i1, s0, s1]
}

// Classification ======================================================================================================

#[skuld::test]
fn classify_reads_each_query_kind_v4() {
    // RFC 792 (echo, timestamp, information), RFC 950 (address mask) and RFC 8335 (extended echo).
    for (msg_type, kind) in [
        (8, QueryKind::Echo),
        (13, QueryKind::Timestamp),
        (15, QueryKind::InformationRequest),
        (17, QueryKind::AddressMask),
        (42, QueryKind::ExtendedEcho),
    ] {
        let packet = icmp_packet(
            ip(HOST_V4),
            ip(TARGET_V4),
            7,
            msg_type,
            0,
            echo_rest(0x1234, 9),
            b"abcdefghijkl",
        );
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::Query(IcmpQuery {
                src: ip(HOST_V4),
                dst: ip(TARGET_V4),
                ttl: 7,
                dont_fragment: true, // smoltcp emits IPv4 with Don't Fragment set.
                kind,
                message: packet[20..].to_vec(),
            })),
            "ICMP type {msg_type}"
        );
    }
}

#[skuld::test]
fn classify_reads_each_query_kind_v6() {
    // RFC 4443 (echo), RFC 4620 (node information, with its 8-byte nonce) and RFC 8335 (extended echo).
    for (msg_type, kind) in [
        (128, QueryKind::Echo),
        (139, QueryKind::NodeInformation),
        (160, QueryKind::ExtendedEcho),
    ] {
        let packet = icmp_packet(
            ip(HOST_V6),
            ip(TARGET_V6),
            3,
            msg_type,
            0,
            echo_rest(0xabcd, 300),
            b"nonce123data",
        );
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::Query(IcmpQuery {
                src: ip(HOST_V6),
                dst: ip(TARGET_V6),
                ttl: 3,
                dont_fragment: true,
                kind,
                message: packet[40..].to_vec(),
            })),
            "ICMPv6 type {msg_type}"
        );
    }
}

#[skuld::test]
fn classify_carries_the_dont_fragment_bit_of_an_ipv4_query() {
    for dont_fragment in [true, false] {
        let mut packet = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 1, b"data");
        let mut header = Ipv4Packet::new_unchecked(&mut packet);
        header.set_dont_frag(dont_fragment);
        header.fill_checksum();
        let Some(IcmpInbound::Query(query)) = classify_icmp(&packet, Arrival::Unfragmented, tun()) else {
            panic!("an echo request is a query");
        };
        assert_eq!(query.dont_fragment, dont_fragment);
    }
}

#[skuld::test]
fn classify_marks_errors_as_errors() {
    let embedded = [0x45u8; 28];
    // Destination Unreachable, Source Quench, Redirect, Time Exceeded, Parameter Problem (RFC 1122 §3.2.2).
    for msg_type in [3, 4, 5, 11, 12] {
        let packet = icmp_packet(ip(HOST_V4), ip(TARGET_V4), 64, msg_type, 0, [0; 4], &embedded);
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::Error),
            "ICMP type {msg_type}"
        );
    }
    // RFC 4443 §2.1: types 0 to 127 are errors.
    for msg_type in [1, 2, 3, 4, 127] {
        let packet = icmp_packet(ip(HOST_V6), ip(TARGET_V6), 64, msg_type, 0, [0; 4], &embedded);
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::Error),
            "ICMPv6 type {msg_type}"
        );
    }
}

#[skuld::test]
fn classify_marks_link_scoped() {
    for dst in ["224.0.0.1", "255.255.255.255", "10.255.0.255", "169.254.7.7"] {
        let packet = echo_request(ip(HOST_V4), ip(dst), 64, 1, 1, b"x");
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::LinkScoped),
            "{dst}"
        );
    }
    for dst in ["ff02::1", "fe80::1"] {
        let packet = echo_request(ip(HOST_V6), ip(dst), 64, 1, 1, b"x");
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::LinkScoped),
            "{dst}"
        );
    }
    // A query other than echo is no different.
    let timestamp = icmp_packet(ip(HOST_V4), ip("255.255.255.255"), 64, 13, 0, [0; 4], &[0; 12]);
    assert_eq!(
        classify_icmp(&timestamp, Arrival::Unfragmented, tun()),
        Some(IcmpInbound::LinkScoped)
    );
}

#[skuld::test]
fn classify_sorts_queries_from_informational() {
    let body = [0u8; 32];
    // Echo, timestamp, information, address mask and extended echo replies; router advertisement and solicitation;
    // ICMPv6's query numbers; unassigned types.
    for msg_type in [0, 9, 10, 14, 16, 18, 43, 128, 139, 160, 200] {
        let packet = icmp_packet(ip(HOST_V4), ip(TARGET_V4), 64, msg_type, 0, [0; 4], &body);
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::Informational),
            "ICMP type {msg_type}"
        );
    }
    // Echo, node information and extended echo replies, MLD, router and neighbour discovery, redirect, unassigned
    // types.
    for msg_type in [129, 130, 133, 134, 135, 136, 137, 140, 161, 255] {
        let packet = icmp_packet(ip(HOST_V6), ip(TARGET_V6), 64, msg_type, 0, [0; 4], &body);
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            Some(IcmpInbound::Informational),
            "ICMPv6 type {msg_type}"
        );
    }
}

/// RFC 1122 §3.2.2: nothing answers a packet whose source names no single host.
#[skuld::test]
fn classify_ignores_a_source_that_is_not_one_host() {
    for src in [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "10.255.0.255",
        "240.0.0.1",
    ] {
        let packet = echo_request(ip(src), ip(TARGET_V4), 64, 1, 1, b"x");
        assert_eq!(classify_icmp(&packet, Arrival::Unfragmented, tun()), None, "{src}");
    }
    for src in ["::", "::1", "ff02::1"] {
        let packet = echo_request(ip(src), ip(TARGET_V6), 64, 1, 1, b"x");
        assert_eq!(classify_icmp(&packet, Arrival::Unfragmented, tun()), None, "{src}");
    }
}

#[skuld::test]
fn classify_reads_only_whole_icmp_packets() {
    let v4 = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 1, b"payload!");
    let v6 = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 1, b"payload!");
    assert!(classify_icmp(&v4, Arrival::Unfragmented, tun()).is_some());
    assert!(classify_icmp(&v6, Arrival::Unfragmented, tun()).is_some());

    let mut udp = v4.clone();
    udp[9] = 17;
    assert_eq!(
        classify_icmp(&udp, Arrival::Unfragmented, tun()),
        None,
        "IPv4 protocol UDP"
    );

    let mut first_fragment = v4.clone();
    first_fragment[6] |= 0x20;
    assert_eq!(
        classify_icmp(&first_fragment, Arrival::Unfragmented, tun()),
        None,
        "IPv4 first fragment"
    );

    let mut later_fragment = v4.clone();
    later_fragment[7] = 1;
    assert_eq!(
        classify_icmp(&later_fragment, Arrival::Unfragmented, tun()),
        None,
        "IPv4 later fragment"
    );

    let first_fragment_v6 = fragments_behind(&[], &[], &v6, 8, 1).remove(0);
    assert_eq!(
        classify_icmp(&first_fragment_v6, Arrival::Unfragmented, tun()),
        None,
        "IPv6 first fragment"
    );

    let mut not_walked = v6.clone();
    not_walked[6] = 0;
    assert_eq!(
        classify_icmp(&not_walked, Arrival::Unfragmented, tun()),
        None,
        "IPv6 Hop-by-Hop header followed by type 128"
    );

    let short_v4 = icmp_packet(ip(HOST_V4), ip(TARGET_V4), 64, 8, 0, [0; 4], &[]);
    let short_v4 = &short_v4[..short_v4.len() - 1];
    let mut short_v4 = short_v4.to_vec();
    let len = short_v4.len() as u16;
    short_v4[2..4].copy_from_slice(&len.to_be_bytes());
    assert_eq!(
        classify_icmp(&short_v4, Arrival::Unfragmented, tun()),
        None,
        "7-byte ICMP header"
    );

    let no_nonce = icmp_packet(ip(HOST_V6), ip(TARGET_V6), 64, 139, 0, [0; 4], b"1234567");
    assert_eq!(
        classify_icmp(&no_nonce, Arrival::Unfragmented, tun()),
        None,
        "node information query cut short of its nonce"
    );
}

/// RFC 8200 §4: the walk passes Hop-by-Hop (first only), Destination Options and a Routing header with no segments
/// left, in any order, and stops at any other header.
#[skuld::test]
fn classify_reads_icmpv6_behind_extension_headers() {
    let echo = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 1, b"payload!");
    let message = echo[40..].to_vec();
    let query = Some(IcmpInbound::Query(IcmpQuery {
        src: ip(HOST_V6),
        dst: ip(TARGET_V6),
        ttl: 64,
        dont_fragment: true,
        kind: QueryKind::Echo,
        message,
    }));
    let walked: [&[Extension]; 4] = [
        &[hop_by_hop()],
        &[destination_options(), routing(0), destination_options()],
        &[hop_by_hop(), routing(0), destination_options()],
        &[routing(0), destination_options(), routing(0)],
    ];
    for headers in walked {
        assert_eq!(
            classify_icmp(&behind(headers, &echo), Arrival::Unfragmented, tun()),
            query,
            "{headers:?}"
        );
    }
    let authentication: Extension = (51, vec![0, 0, 0, 0, 0, 0, 0, 0]);
    let stopped: [&[Extension]; 4] = [
        &[destination_options(), hop_by_hop()],
        &[routing(1)],
        &[authentication],
        &[hop_by_hop(), hop_by_hop()],
    ];
    for headers in stopped {
        assert_eq!(
            classify_icmp(&behind(headers, &echo), Arrival::Unfragmented, tun()),
            None,
            "{headers:?}"
        );
    }

    let mld_report = icmp_packet(ip("fe80::1"), ip("ff02::16"), 1, 143, 0, [0, 0, 0, 0], &[]);
    assert_eq!(
        classify_icmp(&behind(&[hop_by_hop()], &mld_report), Arrival::Unfragmented, tun()),
        Some(IcmpInbound::LinkScoped)
    );
}

/// An extension header cut short, or longer than the packet, ends the walk with nothing.
#[skuld::test]
fn classify_refuses_a_truncated_extension_header() {
    let echo = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 1, b"payload!");
    let mut long = behind(&[destination_options()], &echo);
    long[41] = 200;
    assert_eq!(
        classify_icmp(&long, Arrival::Unfragmented, tun()),
        None,
        "Hdr Ext Len past the packet"
    );
    let whole = behind(&[hop_by_hop()], &echo);
    for len in 40..48 {
        let mut cut = whole[..len].to_vec();
        cut[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        assert_eq!(
            classify_icmp(&cut, Arrival::Unfragmented, tun()),
            None,
            "{} bytes of Hop-by-Hop",
            len - 40
        );
    }
}

/// Packets whose length fields disagree with each other or with the buffer, past what `new_checked` refuses.
fn inconsistent_packets() -> Vec<Vec<u8>> {
    let v4 = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 1, b"payload!");
    let v6 = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 1, b"payload!");
    let with = |base: &Vec<u8>, at: usize, bytes: &[u8]| {
        let mut packet = base.clone();
        packet[at..at + bytes.len()].copy_from_slice(bytes);
        packet
    };
    let total = |len: u16| len.to_be_bytes();
    vec![
        // IHL leaving under 8 bytes for ICMP, past the total length, and below the minimum.
        with(&v4, 0, &[0x48]),
        with(&v4, 0, &[0x4f]),
        with(&v4, 0, &[0x44]),
        // Total length inside the header, at its end, short of the ICMP header, and past the buffer.
        with(&v4, 2, &total(19)),
        with(&v4, 2, &total(20)),
        with(&v4, 2, &total(27)),
        with(&v4, 2, &total(200)),
        // IPv6 payload length zero, short of the ICMP header, and past the buffer.
        with(&v6, 4, &total(0)),
        with(&v6, 4, &total(7)),
        with(&v6, 4, &total(200)),
    ]
}

#[skuld::test]
fn classify_never_panics_on_any_prefix() {
    let v6 = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 1, b"payload!");
    let mut packets = vec![
        echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 1, b"payload!"),
        behind(&[hop_by_hop(), routing(0), destination_options()], &v6),
        v6,
    ];
    packets.extend(inconsistent_packets());
    for packet in packets {
        for len in 0..=packet.len() {
            let _ = classify_icmp(&packet[..len], Arrival::Unfragmented, tun());
        }
    }
    for packet in inconsistent_packets() {
        assert_eq!(
            classify_icmp(&packet, Arrival::Unfragmented, tun()),
            None,
            "{packet:02x?}"
        );
    }
}

// Codes ===============================================================================================================

#[skuld::test]
fn refusal_codes_match_the_owner_table() {
    let table = [
        (Refusal::AdministrativelyProhibited, (3, 13, 0), (1, 1, 0)),
        (Refusal::CannotCarry, (3, 2, 0), (1, 0, 0)),
        (Refusal::NoRoute, (3, 0, 0), (1, 0, 0)),
        // Fragmentation Needed (RFC 1191) and Packet Too Big (RFC 4443 §3.2), carrying the MTU.
        (Refusal::PacketTooBig { mtu: 1400 }, (3, 4, 1400), (2, 0, 1400)),
        // IPv4 carries 16 bits of the MTU.
        (Refusal::PacketTooBig { mtu: 70000 }, (3, 4, 65535), (2, 0, 70000)),
    ];
    for (refusal, v4, v6) in table {
        assert_eq!(refusal.codes(false), v4, "{refusal:?} over IPv4");
        assert_eq!(refusal.codes(true), v6, "{refusal:?} over IPv6");
    }
}

#[skuld::test]
fn remote_error_codes_follow_rfc_792_and_4443() {
    let table = [
        (RemoteError::NetUnreachable, (3, 0, 0), (1, 0, 0)),
        (RemoteError::HostUnreachable, (3, 1, 0), (1, 3, 0)),
        // ICMPv6 has no Protocol Unreachable: a Parameter Problem points at the Next Header field (offset 6).
        (RemoteError::ProtocolUnreachable, (3, 2, 0), (4, 1, 6)),
        (RemoteError::PortUnreachable, (3, 3, 0), (1, 4, 0)),
        (RemoteError::AdministrativelyProhibited, (3, 13, 0), (1, 1, 0)),
        (RemoteError::TimeExceededInTransit, (11, 0, 0), (3, 0, 0)),
        (RemoteError::PacketTooBig { mtu: 1400 }, (3, 4, 1400), (2, 0, 1400)),
        // The pointer is IPv4's first byte of the four (RFC 792), all four in ICMPv6 (RFC 4443).
        (
            RemoteError::ParameterProblem { pointer: 9 },
            (12, 0, 9 << 24),
            (4, 0, 9),
        ),
        // A value past what the IPv4 field holds is sent as the largest it holds.
        (RemoteError::PacketTooBig { mtu: 70000 }, (3, 4, 65535), (2, 0, 70000)),
        (
            RemoteError::ParameterProblem { pointer: 300 },
            (12, 0, 255 << 24),
            (4, 0, 300),
        ),
    ];
    for (error, v4, v6) in table {
        assert_eq!(error.codes(false, 9, 0), v4, "{error:?} over IPv4");
        assert_eq!(error.codes(true, 6, 0), v6, "{error:?} over IPv6");
    }
    // Behind a Hop-by-Hop header, the field naming ICMPv6 is that header's own.
    assert_eq!(RemoteError::ProtocolUnreachable.codes(true, 40, 48), (4, 1, 40));
    // The pointer moves past the query's IP headers, and only then is clamped to what the field holds.
    let pointer = |pointer| RemoteError::ParameterProblem { pointer };
    assert_eq!(pointer(250).codes(false, 9, 20), (12, 0, 255 << 24));
    assert_eq!(pointer(u32::MAX).codes(true, 6, 40), (4, 0, u32::MAX));
}

#[skuld::test]
fn query_kind_reply_types_match_the_rfcs() {
    let table = [
        (QueryKind::Echo, Some(0), Some(129)),
        (QueryKind::Timestamp, Some(14), None),
        (QueryKind::InformationRequest, Some(16), None),
        (QueryKind::AddressMask, Some(18), None),
        (QueryKind::NodeInformation, None, Some(140)),
        (QueryKind::ExtendedEcho, Some(43), Some(161)),
    ];
    for (kind, v4, v6) in table {
        assert_eq!(kind.reply_type(false), v4, "{kind:?} over IPv4");
        assert_eq!(kind.reply_type(true), v6, "{kind:?} over IPv6");
    }
}

/// `QueryKind::ALL` holds every variant, each once: `position` gives each variant its index in it, and a variant added
/// to the enum does not compile here until it has one.
#[skuld::test]
fn query_kind_all_holds_every_variant() {
    fn position(kind: QueryKind) -> usize {
        match kind {
            QueryKind::Echo => 0,
            QueryKind::Timestamp => 1,
            QueryKind::InformationRequest => 2,
            QueryKind::AddressMask => 3,
            QueryKind::NodeInformation => 4,
            QueryKind::ExtendedEcho => 5,
        }
    }
    let positions: Vec<usize> = QueryKind::ALL.iter().map(|&kind| position(kind)).collect();
    assert_eq!(positions, (0..=position(QueryKind::ExtendedEcho)).collect::<Vec<_>>());
}

#[skuld::test]
fn correlation_round_trips_for_each_kind() {
    let message: Vec<u8> = (0u8..24).collect();
    let ident_seq = Correlation::IdentSeq {
        ident: 0x0405,
        seq: 0x0607,
    };
    let nonce = Correlation::Nonce([8, 9, 10, 11, 12, 13, 14, 15]);
    for (kind, read, written) in [
        (
            QueryKind::Echo,
            ident_seq,
            Correlation::IdentSeq {
                ident: 0xa1a2,
                seq: 0xa3a4,
            },
        ),
        (
            QueryKind::Timestamp,
            ident_seq,
            Correlation::IdentSeq {
                ident: 0xa1a2,
                seq: 0xa3a4,
            },
        ),
        (
            QueryKind::InformationRequest,
            ident_seq,
            Correlation::IdentSeq {
                ident: 0xa1a2,
                seq: 0xa3a4,
            },
        ),
        (
            QueryKind::AddressMask,
            ident_seq,
            Correlation::IdentSeq {
                ident: 0xa1a2,
                seq: 0xa3a4,
            },
        ),
        (QueryKind::NodeInformation, nonce, Correlation::Nonce([0xa1; 8])),
        (
            QueryKind::ExtendedEcho,
            Correlation::ExtendedEcho {
                ident: 0x0405,
                seq: 0x06,
            },
            Correlation::ExtendedEcho {
                ident: 0xa1a2,
                seq: 0xa3,
            },
        ),
    ] {
        assert_eq!(kind.correlation(&message), Some(read), "{kind:?} reads");

        let mut rewritten = message.clone();
        assert_eq!(
            kind.with_correlation(&mut rewritten, written),
            Some(()),
            "{kind:?} writes"
        );
        assert_eq!(kind.correlation(&rewritten), Some(written), "{kind:?} round trip");

        let changed: Vec<usize> = (0..message.len()).filter(|&i| rewritten[i] != message[i]).collect();
        let slot = match written {
            Correlation::IdentSeq { .. } => 4..8,
            Correlation::ExtendedEcho { .. } => 4..7,
            Correlation::Nonce(_) => 8..16,
        };
        assert_eq!(
            changed,
            slot.collect::<Vec<_>>(),
            "{kind:?} writes only its correlation"
        );
    }

    // A message cut short of its correlation has none, and takes none.
    assert_eq!(QueryKind::Echo.correlation(&message[..7]), None);
    assert_eq!(QueryKind::NodeInformation.correlation(&message[..15]), None);
    let mut short = message[..7].to_vec();
    assert_eq!(QueryKind::Echo.with_correlation(&mut short, ident_seq), None);
    assert_eq!(short, message[..7]);
    let mut short = message[..15].to_vec();
    assert_eq!(QueryKind::NodeInformation.with_correlation(&mut short, nonce), None);
    assert_eq!(short, message[..15]);

    // Nor does a message take the other kind's correlation.
    let extended = Correlation::ExtendedEcho { ident: 1, seq: 2 };
    let mut rewritten = message.clone();
    for (kind, other) in [
        (QueryKind::Echo, nonce),
        (QueryKind::Echo, extended),
        (QueryKind::NodeInformation, ident_seq),
        (QueryKind::NodeInformation, extended),
        (QueryKind::ExtendedEcho, ident_seq),
        (QueryKind::ExtendedEcho, nonce),
    ] {
        assert_eq!(
            kind.with_correlation(&mut rewritten, other),
            None,
            "{kind:?} takes {other:?}"
        );
    }
    assert_eq!(rewritten, message);
}

/// RFC 8335 §2-3: an extended echo's 8-bit sequence number is followed by a flags byte that differs between the request
/// (the L bit) and the reply (state, A, 4 and 6 bits). The correlation covers neither.
#[skuld::test]
fn extended_echo_correlation_leaves_the_flags_byte_alone() {
    for (request_type, reply_type) in [(42, 43), (160, 161)] {
        let request = [request_type, 0, 0, 0, 0x12, 0x34, 0x56, 0x01];
        let reply = [reply_type, 0, 0, 0, 0x12, 0x34, 0x56, 0b0010_0101];
        let correlation = QueryKind::ExtendedEcho.correlation(&request);
        assert_eq!(
            correlation,
            Some(Correlation::ExtendedEcho {
                ident: 0x1234,
                seq: 0x56
            })
        );
        assert_eq!(
            QueryKind::ExtendedEcho.correlation(&reply),
            correlation,
            "type {reply_type}"
        );

        for original in [request, reply] {
            let mut rewritten = original;
            let written = Correlation::ExtendedEcho {
                ident: 0xfedc,
                seq: 0xba,
            };
            assert_eq!(
                QueryKind::ExtendedEcho.with_correlation(&mut rewritten, written),
                Some(())
            );
            assert_eq!(rewritten, [original[0], 0, 0, 0, 0xfe, 0xdc, 0xba, original[7]]);
        }
    }

    // Seven bytes carry the correlation, though not a whole message.
    assert!(QueryKind::ExtendedEcho
        .correlation(&[42, 0, 0, 0, 0x12, 0x34, 0x56])
        .is_some());
    assert_eq!(QueryKind::ExtendedEcho.correlation(&[42, 0, 0, 0, 0x12, 0x34]), None);
}

// Emission ============================================================================================================

#[skuld::test]
fn reply_swaps_addresses_and_recomputes_the_checksum() {
    for (host, target, query_type, reply_type) in [
        (HOST_V4, TARGET_V4, 8, 0),
        (HOST_V4, TARGET_V4, 13, 14),
        (HOST_V6, TARGET_V6, 128, 129),
        (HOST_V6, TARGET_V6, 139, 140),
    ] {
        let query = icmp_packet(
            ip(host),
            ip(target),
            3,
            query_type,
            0,
            echo_rest(0xbeef, 42),
            b"query data",
        );
        // The remote's reply, with a checksum that no longer matches.
        let mut reply_message = vec![reply_type, 0, 0xde, 0xad];
        reply_message.extend_from_slice(&echo_rest(0xbeef, 42));
        reply_message.extend_from_slice(b"reply data, longer");

        let reply = build_reply(&query, &reply_message).expect("a well-formed reply");
        assert_eq!(
            read(&reply),
            Message {
                src: ip(target),
                dst: ip(host),
                msg_type: reply_type,
                code: 0,
                rest: echo_rest(0xbeef, 42),
                body: b"reply data, longer".to_vec(),
            },
            "ICMP type {query_type}"
        );
    }
}

#[skuld::test]
fn error_embeds_the_original_and_checksums() {
    // IPv4: the original's header and its first 8 data bytes (RFC 792).
    let request = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 2, &[0xaa; 100]);
    let error = build_icmp_error(ip(GATEWAY_V4), &request, 3, 13, 0).expect("an error about a well-formed query");
    assert_eq!(
        read(&error),
        Message {
            src: ip(GATEWAY_V4),
            dst: ip(HOST_V4),
            msg_type: 3,
            code: 13,
            rest: [0; 4],
            body: request[..28].to_vec(),
        }
    );

    // The header's options are part of the header.
    let mut with_options = request.clone();
    with_options.splice(20..20, [1u8; 4]);
    with_options[0] = 0x46;
    let len = with_options.len() as u16;
    with_options[2..4].copy_from_slice(&len.to_be_bytes());
    let error =
        build_icmp_error(ip(GATEWAY_V4), &with_options, 3, 4, 1400).expect("an error about a well-formed query");
    let message = read(&error);
    assert_eq!(message.rest, 1400u32.to_be_bytes());
    assert_eq!(message.body, with_options[..32]);

    // IPv6: the whole original when it fits in 1280 bytes...
    let request = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 2, &[0xbb; 100]);
    let error = build_icmp_error(ip(GATEWAY_V6), &request, 1, 1, 0).expect("an error about a well-formed query");
    assert_eq!(
        read(&error),
        Message {
            src: ip(GATEWAY_V6),
            dst: ip(HOST_V6),
            msg_type: 1,
            code: 1,
            rest: [0; 4],
            body: request.clone(),
        }
    );

    // ...and as much of it as keeps the error at 1280 bytes (RFC 4443 §2.4(c)).
    let request = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 2, &[0xcc; 3000]);
    let error = build_icmp_error(ip(GATEWAY_V6), &request, 2, 0, 1400).expect("an error about a well-formed query");
    assert_eq!(error.len(), 1280);
    let message = read(&error);
    assert_eq!(message.rest, 1400u32.to_be_bytes());
    assert_eq!(message.body, request[..1280 - 48]);
}

/// A router's answer is checked before it is framed: none of these panics, and none is written.
#[skuld::test]
fn build_reply_refuses_a_malformed_answer() {
    let reply = |reply_type: u8, rest: [u8; 4], body: &[u8]| {
        let mut message = vec![reply_type, 0, 0, 0];
        message.extend_from_slice(&rest);
        message.extend_from_slice(body);
        message
    };
    let echo = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 2, b"data");
    assert!(
        build_reply(&echo, &reply(0, echo_rest(1, 2), b"data")).is_some(),
        "the control"
    );

    for short in 0..8 {
        let message = reply(0, echo_rest(1, 2), b"");
        assert_eq!(build_reply(&echo, &message[..short]), None, "{short} bytes");
    }
    assert_eq!(
        build_reply(&echo, &reply(8, echo_rest(1, 2), b"data")),
        None,
        "a request for a reply"
    );
    assert_eq!(
        build_reply(&echo, &reply(14, echo_rest(1, 2), b"data")),
        None,
        "another kind's reply"
    );
    let huge = reply(0, echo_rest(1, 2), &vec![0; 65535 - 20 - 7]);
    assert_eq!(build_reply(&echo, &huge), None, "past 65535 bytes");
    assert_eq!(
        build_reply(&echo[..10], &reply(0, echo_rest(1, 2), b"data")),
        None,
        "an unreadable query"
    );

    let node_information = icmp_packet(ip(HOST_V6), ip(TARGET_V6), 64, 139, 0, [0; 4], b"nonce123");
    assert!(
        build_reply(&node_information, &reply(140, [0; 4], b"nonce123")).is_some(),
        "the control"
    );
    let cut_short = reply(140, [0; 4], b"nonce12");
    assert_eq!(
        build_reply(&node_information, &cut_short),
        None,
        "a reply cut short of its nonce"
    );
    assert_eq!(
        build_reply(&node_information, &reply(129, [0; 4], b"nonce123")),
        None,
        "an echo reply"
    );
}

#[skuld::test]
fn build_icmp_error_refuses_a_source_of_the_other_family() {
    let v4 = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 2, b"data");
    let v6 = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 2, b"data");
    assert!(build_icmp_error(ip(GATEWAY_V4), &v4, 3, 13, 0).is_some(), "the control");
    assert_eq!(build_icmp_error(ip(GATEWAY_V6), &v4, 3, 13, 0), None);
    assert_eq!(build_icmp_error(ip(GATEWAY_V4), &v6, 1, 1, 0), None);
    assert_eq!(
        build_icmp_error(ip(GATEWAY_V4), &v4[..10], 3, 13, 0),
        None,
        "an unreadable query"
    );
}

// Answers =============================================================================================================

fn gateways(v4: Option<&str>, v6: Option<&str>) -> IcmpGateways {
    IcmpGateways {
        v4: v4.map(|a| a.parse().unwrap()),
        v6: v6.map(|a| a.parse().unwrap()),
    }
}

#[skuld::test]
fn a_refusal_comes_from_the_gateway_of_the_querys_family() {
    let both = gateways(Some(GATEWAY_V4), Some(GATEWAY_V6));
    let too_big = Refusal::PacketTooBig { mtu: 1500 };
    for (refusal, host, target, gateway, msg_type, code, rest) in [
        (
            Refusal::AdministrativelyProhibited,
            HOST_V4,
            TARGET_V4,
            GATEWAY_V4,
            3,
            13,
            [0; 4],
        ),
        (
            Refusal::AdministrativelyProhibited,
            HOST_V6,
            TARGET_V6,
            GATEWAY_V6,
            1,
            1,
            [0; 4],
        ),
        (too_big, HOST_V4, TARGET_V4, GATEWAY_V4, 3, 4, [0, 0, 0x05, 0xdc]),
        (too_big, HOST_V6, TARGET_V6, GATEWAY_V6, 2, 0, [0, 0, 0x05, 0xdc]),
    ] {
        let query = echo_request(ip(host), ip(target), 64, 1, 2, b"data");
        let packet = IcmpAnswer::Refused(refusal)
            .into_packet(&query, both, tun())
            .expect("a refusal with a gateway is written");
        let message = read(&packet);
        assert_eq!((message.src, message.dst), (ip(gateway), ip(host)), "{refusal:?}");
        assert_eq!(
            (message.msg_type, message.code, message.rest),
            (msg_type, code, rest),
            "{refusal:?}"
        );
    }
}

#[skuld::test]
fn silence_and_a_refusal_without_a_gateway_write_nothing() {
    let v4 = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 2, b"data");
    let v6 = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 2, b"data");
    let both = gateways(Some(GATEWAY_V4), Some(GATEWAY_V6));
    assert_eq!(IcmpAnswer::Silence.into_packet(&v4, both, tun()), None);
    assert_eq!(IcmpAnswer::Silence.into_packet(&v6, both, tun()), None);

    let refused = IcmpAnswer::Refused(Refusal::CannotCarry);
    assert_eq!(
        refused
            .clone()
            .into_packet(&v4, gateways(None, Some(GATEWAY_V6)), tun()),
        None,
        "IPv4 query, only an IPv6 gateway"
    );
    assert_eq!(
        refused.into_packet(&v6, gateways(Some(GATEWAY_V4), None), tun()),
        None,
        "IPv6 query, only an IPv4 gateway"
    );
}

#[skuld::test]
fn a_reply_and_a_relayed_error_come_from_their_own_source() {
    let none = gateways(None, None);
    let query = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 7, 9, b"data");
    let mut reply = vec![0, 0, 0, 0];
    reply.extend_from_slice(&echo_rest(7, 9));
    reply.extend_from_slice(b"data");
    let packet = IcmpAnswer::Reply { message: reply }
        .into_packet(&query, none, tun())
        .expect("a well-formed reply is written");
    let message = read(&packet);
    assert_eq!(
        (message.src, message.dst, message.msg_type),
        (ip(TARGET_V4), ip(HOST_V4), 0)
    );

    for (host, target, router, msg_type) in [
        (HOST_V4, TARGET_V4, "192.0.2.1", 11),
        (HOST_V6, TARGET_V6, "2001:db8::1", 3),
    ] {
        let query = echo_request(ip(host), ip(target), 64, 1, 2, b"data");
        let packet = IcmpAnswer::Relayed {
            from: ip(router),
            error: RemoteError::TimeExceededInTransit,
        }
        .into_packet(&query, none, tun())
        .expect("a relayed error is written");
        let message = read(&packet);
        assert_eq!((message.src, message.dst), (ip(router), ip(host)));
        assert_eq!((message.msg_type, message.code), (msg_type, 0));
    }
}

/// An error about a query behind extension headers embeds the query as received, and points at the field that names
/// ICMPv6.
#[skuld::test]
fn an_error_about_a_query_behind_extension_headers_embeds_it_as_received() {
    let query = behind(
        &[hop_by_hop(), destination_options()],
        &echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 2, b"data"),
    );
    let refused = IcmpAnswer::Refused(Refusal::NoRoute)
        .into_packet(&query, gateways(None, Some(GATEWAY_V6)), tun())
        .expect("a refusal with a gateway is written");
    assert_eq!(read(&refused).body, query);

    let relayed = IcmpAnswer::Relayed {
        from: ip("2001:db8::1"),
        error: RemoteError::ProtocolUnreachable,
    }
    .into_packet(&query, gateways(None, None), tun())
    .expect("a relayed error is written");
    let message = read(&relayed);
    assert_eq!((message.msg_type, message.code, message.rest), (4, 1, [0, 0, 0, 48]));
    assert_eq!(message.body, query);
}

/// RFC 1122 §3.2.1.3, RFC 4443 §2.2: an address that names no single host never sources an error, whatever the router
/// says.
#[skuld::test]
fn a_relayed_error_from_an_address_that_names_no_host_writes_nothing() {
    let none = gateways(None, None);
    for (host, target, from) in [
        (HOST_V4, TARGET_V4, "0.0.0.0"),
        (HOST_V4, TARGET_V4, "127.0.0.1"),
        (HOST_V4, TARGET_V4, "224.0.0.1"),
        (HOST_V4, TARGET_V4, "255.255.255.255"),
        (HOST_V4, TARGET_V4, "10.255.0.255"),
        (HOST_V4, TARGET_V4, "240.0.0.1"),
        (HOST_V6, TARGET_V6, "::"),
        (HOST_V6, TARGET_V6, "::1"),
        (HOST_V6, TARGET_V6, "ff02::1"),
    ] {
        let query = echo_request(ip(host), ip(target), 64, 1, 2, b"data");
        let relayed = IcmpAnswer::Relayed {
            from: ip(from),
            error: RemoteError::HostUnreachable,
        };
        assert_eq!(relayed.into_packet(&query, none, tun()), None, "{from}");
    }
}

/// A Parameter Problem's pointer counts from the query's ICMP message: the error points at the same byte of the query
/// it embeds, past whatever IP headers the query carries.
#[skuld::test]
fn a_parameter_problem_points_into_the_embedded_query_past_its_headers() {
    let v4 = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 0xabcd, 2, b"data");
    let mut v4_options = v4[..20].to_vec();
    v4_options.extend_from_slice(&[1, 1, 1, 0]); // three No Operations and an End of Options List
    v4_options.extend_from_slice(&v4[20..]);
    let len = v4_options.len() as u16;
    let mut header = Ipv4Packet::new_unchecked(&mut v4_options);
    header.set_header_len(24);
    header.set_total_len(len);
    header.fill_checksum();
    let v6 = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 0xabcd, 2, b"data");
    let v6_behind = behind(&[hop_by_hop(), destination_options()], &v6);

    for (query, message_at, router) in [
        (v4, 20, "192.0.2.1"),
        (v4_options, 24, "192.0.2.1"),
        (v6, 40, "2001:db8::1"),
        (v6_behind, 56, "2001:db8::1"),
    ] {
        let packet = IcmpAnswer::Relayed {
            from: ip(router),
            error: RemoteError::ParameterProblem { pointer: 4 },
        }
        .into_packet(&query, gateways(None, None), tun())
        .expect("a relayed error is written");
        let message = read(&packet);
        let pointer = if router.contains(':') {
            u32::from_be_bytes(message.rest) as usize
        } else {
            usize::from(message.rest[0])
        };
        assert_eq!(pointer, message_at + 4, "{message_at}-byte headers");
        assert_eq!(
            message.body[pointer], 0xab,
            "{message_at}-byte headers: the identifier's first byte"
        );
    }
}
