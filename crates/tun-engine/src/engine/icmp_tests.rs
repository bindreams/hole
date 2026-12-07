use std::net::IpAddr;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpProtocol, Ipv4Cidr, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr};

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

/// What an emitted ICMP packet carries.
#[derive(Debug, PartialEq, Eq)]
struct Message {
    src: IpAddr,
    dst: IpAddr,
    msg_type: u8,
    code: u8,
    rest: [u8; 4],
    body: Vec<u8>,
}

/// `packet`'s ICMP message, after asserting that its length fields and checksums are right.
fn read(packet: &[u8]) -> Message {
    let (src, dst, icmp) = match packet[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).unwrap();
            assert!(ip.verify_checksum(), "IPv4 header checksum");
            assert_eq!(ip.total_len() as usize, packet.len());
            assert_eq!(ip.next_header(), IpProtocol::Icmp);
            assert!(
                Icmpv4Packet::new_checked(ip.payload()).unwrap().verify_checksum(),
                "ICMP checksum"
            );
            (IpAddr::V4(ip.src_addr()), IpAddr::V4(ip.dst_addr()), ip.payload())
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).unwrap();
            assert_eq!(40 + ip.payload_len() as usize, packet.len());
            assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
            assert!(ip.payload().len() >= 8, "ICMPv6 header");
            // `new_checked` refuses the types smoltcp does not know, node information among them.
            let icmp = Icmpv6Packet::new_unchecked(ip.payload());
            assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()), "ICMPv6 checksum");
            (IpAddr::V6(ip.src_addr()), IpAddr::V6(ip.dst_addr()), ip.payload())
        }
        v => panic!("IP version {v}"),
    };
    Message {
        src,
        dst,
        msg_type: icmp[0],
        code: icmp[1],
        rest: icmp[4..8].try_into().unwrap(),
        body: icmp[8..].to_vec(),
    }
}

// Classification ======================================================================================================

#[skuld::test]
fn classify_reads_each_query_kind_v4() {
    // RFC 792 (echo, timestamp, information) and RFC 950 (address mask).
    for (msg_type, kind) in [
        (8, QueryKind::Echo),
        (13, QueryKind::Timestamp),
        (15, QueryKind::InformationRequest),
        (17, QueryKind::AddressMask),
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
            classify_icmp(&packet, tun()),
            Some(IcmpInbound::Query(IcmpQuery {
                src: ip(HOST_V4),
                dst: ip(TARGET_V4),
                ttl: 7,
                kind,
                message: packet[20..].to_vec(),
            })),
            "ICMP type {msg_type}"
        );
    }
}

#[skuld::test]
fn classify_reads_each_query_kind_v6() {
    // RFC 4443 (echo) and RFC 4620 (node information, with its 8-byte nonce).
    for (msg_type, kind) in [(128, QueryKind::Echo), (139, QueryKind::NodeInformation)] {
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
            classify_icmp(&packet, tun()),
            Some(IcmpInbound::Query(IcmpQuery {
                src: ip(HOST_V6),
                dst: ip(TARGET_V6),
                ttl: 3,
                kind,
                message: packet[40..].to_vec(),
            })),
            "ICMPv6 type {msg_type}"
        );
    }
}

#[skuld::test]
fn classify_marks_errors_as_errors() {
    let embedded = [0x45u8; 28];
    // Destination Unreachable, Source Quench, Redirect, Time Exceeded, Parameter Problem (RFC 1122 §3.2.2).
    for msg_type in [3, 4, 5, 11, 12] {
        let packet = icmp_packet(ip(HOST_V4), ip(TARGET_V4), 64, msg_type, 0, [0; 4], &embedded);
        assert_eq!(
            classify_icmp(&packet, tun()),
            Some(IcmpInbound::Error),
            "ICMP type {msg_type}"
        );
    }
    // RFC 4443 §2.1: types 0 to 127 are errors.
    for msg_type in [1, 2, 3, 4, 127] {
        let packet = icmp_packet(ip(HOST_V6), ip(TARGET_V6), 64, msg_type, 0, [0; 4], &embedded);
        assert_eq!(
            classify_icmp(&packet, tun()),
            Some(IcmpInbound::Error),
            "ICMPv6 type {msg_type}"
        );
    }
}

#[skuld::test]
fn classify_marks_link_scoped() {
    for dst in ["224.0.0.1", "255.255.255.255", "10.255.0.255", "169.254.7.7"] {
        let packet = echo_request(ip(HOST_V4), ip(dst), 64, 1, 1, b"x");
        assert_eq!(classify_icmp(&packet, tun()), Some(IcmpInbound::LinkScoped), "{dst}");
    }
    for dst in ["ff02::1", "fe80::1"] {
        let packet = echo_request(ip(HOST_V6), ip(dst), 64, 1, 1, b"x");
        assert_eq!(classify_icmp(&packet, tun()), Some(IcmpInbound::LinkScoped), "{dst}");
    }
    // A query other than echo is no different.
    let timestamp = icmp_packet(ip(HOST_V4), ip("255.255.255.255"), 64, 13, 0, [0; 4], &[0; 12]);
    assert_eq!(classify_icmp(&timestamp, tun()), Some(IcmpInbound::LinkScoped));
}

#[skuld::test]
fn classify_sorts_queries_from_informational() {
    let body = [0u8; 32];
    // Echo, timestamp, information and address mask replies; router advertisement and solicitation; Extended Echo
    // (RFC 8335) request and reply; ICMPv6's query numbers; unassigned types.
    for msg_type in [0, 9, 10, 14, 16, 18, 42, 43, 128, 139, 200] {
        let packet = icmp_packet(ip(HOST_V4), ip(TARGET_V4), 64, msg_type, 0, [0; 4], &body);
        assert_eq!(
            classify_icmp(&packet, tun()),
            Some(IcmpInbound::Informational),
            "ICMP type {msg_type}"
        );
    }
    // Echo and node information replies, MLD, router and neighbour discovery, redirect, Extended Echo (RFC 8335)
    // request and reply, unassigned types.
    for msg_type in [129, 130, 133, 134, 135, 136, 137, 140, 160, 161, 255] {
        let packet = icmp_packet(ip(HOST_V6), ip(TARGET_V6), 64, msg_type, 0, [0; 4], &body);
        assert_eq!(
            classify_icmp(&packet, tun()),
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
        assert_eq!(classify_icmp(&packet, tun()), None, "{src}");
    }
    for src in ["::", "::1", "ff02::1"] {
        let packet = echo_request(ip(src), ip(TARGET_V6), 64, 1, 1, b"x");
        assert_eq!(classify_icmp(&packet, tun()), None, "{src}");
    }
}

#[skuld::test]
fn classify_reads_only_whole_icmp_packets() {
    let v4 = echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 1, b"payload!");
    let v6 = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 1, b"payload!");
    assert!(classify_icmp(&v4, tun()).is_some());
    assert!(classify_icmp(&v6, tun()).is_some());

    let mut udp = v4.clone();
    udp[9] = 17;
    assert_eq!(classify_icmp(&udp, tun()), None, "IPv4 protocol UDP");

    let mut first_fragment = v4.clone();
    first_fragment[6] |= 0x20;
    assert_eq!(classify_icmp(&first_fragment, tun()), None, "IPv4 first fragment");

    let mut later_fragment = v4.clone();
    later_fragment[7] = 1;
    assert_eq!(classify_icmp(&later_fragment, tun()), None, "IPv4 later fragment");

    let mut hop_by_hop = v6.clone();
    hop_by_hop[6] = 0;
    assert_eq!(classify_icmp(&hop_by_hop, tun()), None, "IPv6 extension header");

    let short_v4 = icmp_packet(ip(HOST_V4), ip(TARGET_V4), 64, 8, 0, [0; 4], &[]);
    let short_v4 = &short_v4[..short_v4.len() - 1];
    let mut short_v4 = short_v4.to_vec();
    let len = short_v4.len() as u16;
    short_v4[2..4].copy_from_slice(&len.to_be_bytes());
    assert_eq!(classify_icmp(&short_v4, tun()), None, "7-byte ICMP header");

    let no_nonce = icmp_packet(ip(HOST_V6), ip(TARGET_V6), 64, 139, 0, [0; 4], b"1234567");
    assert_eq!(
        classify_icmp(&no_nonce, tun()),
        None,
        "node information query cut short of its nonce"
    );
}

#[skuld::test]
fn classify_never_panics_on_any_prefix() {
    for packet in [
        echo_request(ip(HOST_V4), ip(TARGET_V4), 64, 1, 1, b"payload!"),
        echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 1, b"payload!"),
    ] {
        for len in 0..=packet.len() {
            let _ = classify_icmp(&packet[..len], tun());
        }
    }
}

// Codes ===============================================================================================================

#[skuld::test]
fn refusal_codes_match_the_owner_table() {
    assert_eq!(Refusal::AdministrativelyProhibited.codes(false), (3, 13));
    assert_eq!(Refusal::AdministrativelyProhibited.codes(true), (1, 1));
    assert_eq!(Refusal::CannotCarry.codes(false), (3, 2));
    assert_eq!(Refusal::CannotCarry.codes(true), (1, 0));
    assert_eq!(Refusal::NoRoute.codes(false), (3, 0));
    assert_eq!(Refusal::NoRoute.codes(true), (1, 0));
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
        (RemoteError::ParameterProblem, (12, 0, 0), (4, 0, 0)),
    ];
    for (error, v4, v6) in table {
        assert_eq!(error.codes(false), v4, "{error:?} over IPv4");
        assert_eq!(error.codes(true), v6, "{error:?} over IPv6");
    }
}

#[skuld::test]
fn query_kind_reply_types_match_the_rfcs() {
    assert_eq!(QueryKind::Echo.reply_type(false), 0);
    assert_eq!(QueryKind::Echo.reply_type(true), 129);
    assert_eq!(QueryKind::Timestamp.reply_type(false), 14);
    assert_eq!(QueryKind::InformationRequest.reply_type(false), 16);
    assert_eq!(QueryKind::AddressMask.reply_type(false), 18);
    assert_eq!(QueryKind::NodeInformation.reply_type(true), 140);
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
    ] {
        assert_eq!(kind.correlation(&message), Some(read), "{kind:?} reads");

        let mut rewritten = message.clone();
        kind.with_correlation(&mut rewritten, written);
        assert_eq!(kind.correlation(&rewritten), Some(written), "{kind:?} round trip");

        let changed: Vec<usize> = (0..message.len()).filter(|&i| rewritten[i] != message[i]).collect();
        let slot = match written {
            Correlation::IdentSeq { .. } => 4..8,
            Correlation::Nonce(_) => 8..16,
        };
        assert_eq!(
            changed,
            slot.collect::<Vec<_>>(),
            "{kind:?} writes only its correlation"
        );
    }

    // A message cut short of its correlation has none.
    assert_eq!(QueryKind::Echo.correlation(&message[..7]), None);
    assert_eq!(QueryKind::NodeInformation.correlation(&message[..15]), None);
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

        let reply = build_reply(&query, &reply_message);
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
    let error = build_icmp_error(ip(GATEWAY_V4), &request, 3, 13, 0);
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
    let error = build_icmp_error(ip(GATEWAY_V4), &with_options, 3, 4, 1400);
    let message = read(&error);
    assert_eq!(message.rest, 1400u32.to_be_bytes());
    assert_eq!(message.body, with_options[..32]);

    // IPv6: the whole original when it fits in 1280 bytes...
    let request = echo_request(ip(HOST_V6), ip(TARGET_V6), 64, 1, 2, &[0xbb; 100]);
    let error = build_icmp_error(ip(GATEWAY_V6), &request, 1, 1, 0);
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
    let error = build_icmp_error(ip(GATEWAY_V6), &request, 2, 0, 1400);
    assert_eq!(error.len(), 1280);
    let message = read(&error);
    assert_eq!(message.rest, 1400u32.to_be_bytes());
    assert_eq!(message.body, request[..1280 - 48]);
}
