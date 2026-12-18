use std::net::IpAddr;

use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet};

use super::super::emit::build_ip_packet;
use super::super::icmp_test_support::{behind, destination_options, fragments_behind, hop_by_hop, routing, Extension};
use super::*;

const HOST_V4: &str = "10.255.0.1";
const TARGET_V4: &str = "93.184.216.34";
const HOST_V6: &str = "fdf8:f6d5:536e::1";
const TARGET_V6: &str = "2606:2800:220:1:248:1893:25c8:1946";
const V4_IDENT: u16 = 0x4242;
const V6_IDENT: u32 = 0x4242_4242;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// Packet builders =====================================================================================================

/// A whole packet carrying an ICMP echo request of `data_len` bytes after its 8-byte header, as a host sends it before
/// fragmenting: IPv4 with DF clear and identification `V4_IDENT`.
fn whole(src: &str, dst: &str, next_header: IpProtocol, data_len: usize) -> Vec<u8> {
    let (mut packet, header_len) = build_ip_packet(ip(src), ip(dst), next_header, 8 + data_len);
    packet[header_len] = if ip(src).is_ipv4() { 8 } else { 128 };
    for (i, byte) in packet[header_len + 8..].iter_mut().enumerate() {
        *byte = i as u8;
    }
    if ip(src).is_ipv4() {
        let mut header = Ipv4Packet::new_unchecked(&mut packet);
        header.set_dont_frag(false);
        header.set_ident(V4_IDENT);
        header.fill_checksum();
    }
    packet
}

fn whole_v4(data_len: usize) -> Vec<u8> {
    whole(HOST_V4, TARGET_V4, IpProtocol::Icmp, data_len)
}

fn whole_v6(data_len: usize) -> Vec<u8> {
    whole(HOST_V6, TARGET_V6, IpProtocol::Icmpv6, data_len)
}

/// The IPv4 fragment of `whole` (20-byte header) carrying its data bytes `offset..offset + len`.
fn v4_fragment(whole: &[u8], offset: usize, len: usize, more: bool) -> Vec<u8> {
    let mut fragment = whole[..20].to_vec();
    fragment.extend_from_slice(&whole[20 + offset..20 + offset + len]);
    let mut header = Ipv4Packet::new_unchecked(&mut fragment);
    header.set_total_len((20 + len) as u16);
    header.set_more_frags(more);
    header.set_frag_offset(offset as u16);
    header.fill_checksum();
    fragment
}

/// The IPv6 fragment of `whole` (no extension headers) carrying its data bytes `offset..offset + len`.
fn v6_fragment(whole: &[u8], ident: u32, offset: usize, len: usize, more: bool) -> Vec<u8> {
    let mut fragment = whole[..40].to_vec();
    fragment[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
    fragment[6] = 44;
    fragment.extend_from_slice(&[whole[6], 0]);
    fragment.extend_from_slice(&((offset as u16) | u16::from(more)).to_be_bytes());
    fragment.extend_from_slice(&ident.to_be_bytes());
    fragment.extend_from_slice(&whole[40 + offset..40 + offset + len]);
    fragment
}

/// Feeds `packets` in order; the datagrams completed along the way.
fn feed(reassembler: &mut IcmpReassembler, packets: &[Vec<u8>], now: Instant) -> Vec<Vec<u8>> {
    packets
        .iter()
        .filter_map(|p| reassembler.accept(p, now))
        .map(|(datagram, arrival)| {
            assert_eq!(arrival, Arrival::Fragmented);
            datagram
        })
        .collect()
}

// Reassembly ==========================================================================================================

#[skuld::test]
fn a_whole_packet_passes_through() {
    let now = Instant::now();
    let mut reassembler = IcmpReassembler::new();
    for packet in [whole_v4(100), whole_v6(100)] {
        assert_eq!(reassembler.accept(&packet, now), Some((packet, Arrival::Unfragmented)));
    }
}

#[skuld::test]
fn reassembles_out_of_order_fragments_v4() {
    let whole = whole_v4(3000);
    let data_len = whole.len() - 20;
    let first = v4_fragment(&whole, 0, 1480, true);
    let middle = v4_fragment(&whole, 1480, 1480, true);
    let last = v4_fragment(&whole, 2960, data_len - 2960, false);

    let mut reassembler = IcmpReassembler::new();
    assert_eq!(feed(&mut reassembler, &[last, first, middle], Instant::now()), [whole]);
}

#[skuld::test]
fn reassembles_out_of_order_fragments_v6() {
    let whole = whole_v6(3000);
    let data_len = whole.len() - 40;
    let first = v6_fragment(&whole, V6_IDENT, 0, 1448, true);
    let middle = v6_fragment(&whole, V6_IDENT, 1448, 1448, true);
    let last = v6_fragment(&whole, V6_IDENT, 2896, data_len - 2896, false);

    let mut reassembler = IcmpReassembler::new();
    assert_eq!(feed(&mut reassembler, &[middle, last, first], Instant::now()), [whole]);
}

/// RFC 6946: a fragment that is both first and last is the whole datagram.
#[skuld::test]
fn an_atomic_v6_fragment_is_a_whole_datagram() {
    let whole = whole_v6(100);
    let atomic = v6_fragment(&whole, V6_IDENT, 0, whole.len() - 40, false);
    assert_eq!(
        IcmpReassembler::new().accept(&atomic, Instant::now()),
        Some((whole, Arrival::Fragmented))
    );
}

/// RFC 6946 §4: an atomic fragment is processed on its own, apart from any held fragments with its identification.
#[skuld::test]
fn an_atomic_v6_fragment_leaves_held_fragments_alone() {
    let now = Instant::now();
    let held = whole_v6(40);
    let (head, rest) = (
        v6_fragment(&held, V6_IDENT, 0, 16, true),
        v6_fragment(&held, V6_IDENT, 16, 32, false),
    );
    let atomic_whole = whole_v6(100);
    let atomic = v6_fragment(&atomic_whole, V6_IDENT, 0, atomic_whole.len() - 40, false);

    let mut reassembler = IcmpReassembler::new();
    assert_eq!(feed(&mut reassembler, &[head, atomic, rest], now), [atomic_whole, held]);
}

/// RFC 8200 §4.5: the unfragmentable part comes from the first fragment, and the field that named the Fragment header
/// names what the Fragment header named.
#[skuld::test]
fn reassembles_fragments_behind_extension_headers() {
    let whole = whole_v6(200);
    let cases: [(&[Extension], &[Extension]); 4] = [
        (&[destination_options()], &[]),
        (&[], &[destination_options()]),
        (&[hop_by_hop(), routing(0)], &[destination_options()]),
        (&[hop_by_hop()], &[]),
    ];
    for (before, after) in cases {
        let mut fragments = fragments_behind(before, after, &whole, 64, V6_IDENT);
        assert!(fragments.len() >= 3);
        fragments.reverse();
        let expected = behind(&[before, after].concat(), &whole);
        let mut reassembler = IcmpReassembler::new();
        assert_eq!(
            feed(&mut reassembler, &fragments, Instant::now()),
            [expected],
            "{before:?} {after:?}"
        );
    }
}

/// An atomic fragment behind extension headers is the datagram without its Fragment header.
#[skuld::test]
fn an_atomic_v6_fragment_behind_extension_headers_is_a_whole_datagram() {
    let whole = whole_v6(40);
    let atomic = fragments_behind(&[hop_by_hop()], &[destination_options()], &whole, 128, V6_IDENT);
    assert_eq!(atomic.len(), 1);
    assert_eq!(
        IcmpReassembler::new().accept(&atomic[0], Instant::now()),
        Some((
            behind(&[hop_by_hop(), destination_options()], &whole),
            Arrival::Fragmented
        ))
    );
}

#[skuld::test]
fn keeps_datagrams_apart_by_source_destination_and_ident() {
    let a = whole_v4(40);
    let mut b = whole(HOST_V4, "93.184.216.35", IpProtocol::Icmp, 40);
    b[20 + 8..].fill(0xbb);
    let (a_first, a_last) = (v4_fragment(&a, 0, 24, true), v4_fragment(&a, 24, 24, false));
    let (b_first, b_last) = (v4_fragment(&b, 0, 24, true), v4_fragment(&b, 24, 24, false));
    let mut other_ident = v4_fragment(&a, 0, 24, true);
    other_ident[20..].fill(0xcc);
    {
        let mut header = Ipv4Packet::new_unchecked(&mut other_ident);
        header.set_ident(V4_IDENT + 1);
        header.fill_checksum();
    }

    let mut reassembler = IcmpReassembler::new();
    let done = feed(
        &mut reassembler,
        &[other_ident, a_first, b_first, b_last, a_last],
        Instant::now(),
    );
    assert_eq!(done, [b, a]);
}

/// RFC 5722: an overlap discards the whole datagram, so the fragments that would have completed it complete nothing.
#[skuld::test]
fn discards_overlapping_fragments() {
    let now = Instant::now();
    let v4 = whole_v4(40);
    let v6 = whole_v6(40);
    for (whole, fragment) in [
        (
            &v4,
            &(|o, l, m| v4_fragment(&v4, o, l, m)) as &dyn Fn(usize, usize, bool) -> Vec<u8>,
        ),
        (&v6, &|o, l, m| v6_fragment(&v6, V6_IDENT, o, l, m)),
    ] {
        let head = fragment(0, 16, true);
        let middle = fragment(16, 16, true);
        let tail = fragment(32, 16, false);
        // Overlaps the head and covers as many bytes as the middle, so a count of bytes alone sees the datagram done.
        let overlap = fragment(8, 16, true);

        let control = [head.clone(), middle.clone(), tail.clone()];
        assert_eq!(
            feed(&mut IcmpReassembler::new(), &control, now),
            std::slice::from_ref(whole)
        );

        let overlapped = [head.clone(), overlap, tail.clone(), middle.clone()];
        assert!(feed(&mut IcmpReassembler::new(), &overlapped, now).is_empty());

        // A fragment sent twice overlaps itself.
        let repeated = [head, middle.clone(), middle, tail];
        assert!(feed(&mut IcmpReassembler::new(), &repeated, now).is_empty());
    }
}

/// RFC 5722 §4: a discarded datagram's fragments "not yet received" are discarded too, until its timeout passes.
#[skuld::test]
fn a_discarded_datagram_drops_its_later_fragments() {
    let start = Instant::now();
    let v4 = whole_v4(40);
    let v6 = whole_v6(40);
    for (whole, fragment, timeout) in [
        (
            &v4,
            &(|o, l, m| v4_fragment(&v4, o, l, m)) as &dyn Fn(usize, usize, bool) -> Vec<u8>,
            REASSEMBLY_TIMEOUT_V4,
        ),
        (
            &v6,
            &|o, l, m| v6_fragment(&v6, V6_IDENT, o, l, m),
            REASSEMBLY_TIMEOUT_V6,
        ),
    ] {
        let whole_set = [fragment(0, 16, true), fragment(16, 16, true), fragment(32, 16, false)];
        let discarded = |reassembler: &mut IcmpReassembler| {
            feed(reassembler, &[fragment(0, 16, true), fragment(8, 16, true)], start);
            reassembler.bytes
        };
        let just_before = start + timeout - Duration::from_millis(1);

        // A whole set of the key's fragments, arriving before the timeout, is dropped and holds nothing new.
        let mut reassembler = IcmpReassembler::new();
        let held = discarded(&mut reassembler);
        assert!(
            feed(&mut reassembler, &whole_set, just_before).is_empty(),
            "{timeout:?}"
        );
        assert_eq!(
            reassembler.bytes, held,
            "{timeout:?}: the dropped fragments hold nothing"
        );

        // At the timeout the key is free again.
        let mut reassembler = IcmpReassembler::new();
        discarded(&mut reassembler);
        assert_eq!(
            feed(&mut reassembler, &whole_set, start + timeout),
            std::slice::from_ref(whole)
        );

        // The sweep frees it too, and nothing stays held.
        let mut reassembler = IcmpReassembler::new();
        let held = discarded(&mut reassembler);
        reassembler.sweep(just_before);
        assert_eq!(reassembler.bytes, held, "{timeout:?}: the sweep keeps a young discard");
        reassembler.sweep(start + timeout);
        assert_eq!(reassembler.bytes, 0, "{timeout:?}");
        assert_eq!(feed(&mut reassembler, &whole_set, start), std::slice::from_ref(whole));
    }
}

/// What a discarded datagram leaves behind counts against the byte bound, so endless discards evict the oldest.
#[skuld::test]
fn discarded_datagrams_stay_within_the_byte_bound() {
    let start = Instant::now();
    let oldest = whole_v6(40);
    let (oldest_head, oldest_rest) = (
        v6_fragment(&oldest, 0, 0, 16, true),
        v6_fragment(&oldest, 0, 16, 32, false),
    );

    let mut reassembler = IcmpReassembler::new();
    reassembler.accept(&oldest_head, start);
    for ident in 1..=20_000 {
        reassembler.accept(&v6_fragment(&oldest, ident, 0, 16, true), start);
        reassembler.accept(&v6_fragment(&oldest, ident, 8, 16, true), start);
        assert!(
            reassembler.bytes <= MAX_REASSEMBLY_BYTES,
            "{} bytes held",
            reassembler.bytes
        );
    }
    assert!(
        reassembler.datagrams.len() < 20_000,
        "the oldest discarded datagrams were evicted"
    );
    assert_eq!(
        reassembler.accept(&oldest_rest, start),
        None,
        "the oldest datagram was evicted"
    );
}

#[skuld::test]
fn discards_inconsistent_fragments() {
    let now = Instant::now();
    let whole = whole_v4(40);
    let head = v4_fragment(&whole, 0, 16, true);
    let rest = v4_fragment(&whole, 16, 32, false);
    assert_eq!(
        feed(&mut IcmpReassembler::new(), &[head.clone(), rest.clone()], now),
        std::slice::from_ref(&whole)
    );

    // A second last fragment that ends elsewhere. Without it, the first last fragment and the head make a datagram.
    let short_end = v4_fragment(&whole, 16, 8, false);
    let other_end = v4_fragment(&whole, 24, 8, false);
    assert_eq!(
        feed(&mut IcmpReassembler::new(), &[short_end.clone(), head.clone()], now).len(),
        1
    );
    assert!(feed(&mut IcmpReassembler::new(), &[short_end, other_end, head.clone()], now).is_empty());

    // A fragment past the end the last fragment set.
    let longer = whole_v4(56);
    let past_end = v4_fragment(&longer, 48, 8, true);
    assert!(feed(
        &mut IcmpReassembler::new(),
        &[rest.clone(), past_end, head.clone()],
        now
    )
    .is_empty());

    // A fragment that is not the last but whose length is not a multiple of 8.
    let ragged = v4_fragment(&whole, 16, 12, true);
    assert!(feed(&mut IcmpReassembler::new(), &[head.clone(), ragged, rest.clone()], now).is_empty());

    // A fragment that would take the datagram past 65535 bytes.
    let mut huge = v4_fragment(&whole, 16, 32, true);
    Ipv4Packet::new_unchecked(&mut huge).set_frag_offset(65512);
    Ipv4Packet::new_unchecked(&mut huge).fill_checksum();
    assert!(feed(&mut IcmpReassembler::new(), &[head, huge, rest], now).is_empty());
}

/// RFC 8200 §4.5: the payload a datagram reassembles to, its unfragmentable extension headers included, is at most
/// 65535 bytes.
#[skuld::test]
fn a_v6_datagram_past_65535_bytes_with_its_extension_headers_is_discarded() {
    let now = Instant::now();
    let whole = whole_v6(65_528 - 8);
    assert_eq!(
        feed(
            &mut IcmpReassembler::new(),
            &fragments_behind(&[], &[], &whole, 32_768, V6_IDENT),
            now
        ),
        std::slice::from_ref(&whole),
        "65528 bytes of data alone"
    );
    let behind_hop_by_hop = fragments_behind(&[hop_by_hop()], &[], &whole, 32_768, V6_IDENT);
    assert!(feed(&mut IcmpReassembler::new(), &behind_hop_by_hop, now).is_empty());
}

#[skuld::test]
fn expires_an_incomplete_datagram_at_the_timeout() {
    let start = Instant::now();
    let v4 = whole_v4(40);
    let (v4_head, v4_rest) = (v4_fragment(&v4, 0, 16, true), v4_fragment(&v4, 16, 32, false));
    let v6 = whole_v6(40);
    let v6_head = v6_fragment(&v6, V6_IDENT, 0, 16, true);
    let v6_rest = v6_fragment(&v6, V6_IDENT, 16, 32, false);
    let just_before = |timeout: Duration| start + timeout - Duration::from_millis(1);

    for (head, rest, timeout) in [
        (&v4_head, &v4_rest, REASSEMBLY_TIMEOUT_V4),
        (&v6_head, &v6_rest, REASSEMBLY_TIMEOUT_V6),
    ] {
        let mut reassembler = IcmpReassembler::new();
        reassembler.accept(head, start);
        assert!(reassembler.accept(rest, just_before(timeout)).is_some());

        let mut reassembler = IcmpReassembler::new();
        reassembler.accept(head, start);
        assert_eq!(reassembler.accept(rest, start + timeout), None, "{timeout:?}");

        // The sweep drops it too: the rest, arriving at a time the datagram was still young, completes nothing.
        let mut reassembler = IcmpReassembler::new();
        reassembler.accept(head, start);
        reassembler.sweep(just_before(timeout));
        reassembler.sweep(start + timeout);
        assert_eq!(reassembler.accept(rest, start), None, "{timeout:?}");
    }

    // An IPv4 timeout leaves an IPv6 datagram of the same age alone.
    let mut reassembler = IcmpReassembler::new();
    reassembler.accept(&v4_head, start);
    reassembler.accept(&v6_head, start);
    reassembler.sweep(start + REASSEMBLY_TIMEOUT_V4);
    assert_eq!(reassembler.accept(&v4_rest, start), None);
    assert_eq!(reassembler.accept(&v6_rest, start), Some((v6, Arrival::Fragmented)));
}

#[skuld::test]
fn evicts_the_oldest_datagram_past_the_byte_bound() {
    let start = Instant::now();
    let oldest = whole_v4(1400);
    let (oldest_head, oldest_rest) = (
        v4_fragment(&oldest, 0, 1000, true),
        v4_fragment(&oldest, 1000, 408, false),
    );

    let mut reassembler = IcmpReassembler::new();
    reassembler.accept(&oldest_head, start);
    // Enough younger incomplete datagrams, one identification each, to pass the bound.
    let younger = whole_v4(1400);
    let count = MAX_REASSEMBLY_BYTES / 1000;
    let mut newest_rest = Vec::new();
    for i in 0..count {
        let mut head = v4_fragment(&younger, 0, 1000, true);
        let mut rest = v4_fragment(&younger, 1000, 408, false);
        for fragment in [&mut head, &mut rest] {
            let mut header = Ipv4Packet::new_unchecked(fragment);
            header.set_ident(i as u16);
            header.fill_checksum();
        }
        reassembler.accept(&head, start + Duration::from_millis(1));
        newest_rest = rest;
    }

    assert_eq!(
        reassembler.accept(&oldest_rest, start),
        None,
        "the oldest datagram was evicted"
    );
    assert!(
        reassembler.accept(&newest_rest, start).is_some(),
        "the newest datagram was kept"
    );
}

/// Fragments whose length fields disagree with each other or with the buffer, past what `new_checked` refuses.
fn inconsistent_fragments() -> Vec<Vec<u8>> {
    let v4 = v4_fragment(&whole_v4(40), 8, 16, true);
    let v6 = v6_fragment(&whole_v6(40), V6_IDENT, 8, 16, true);
    let with = |base: &Vec<u8>, at: usize, bytes: &[u8]| {
        let mut packet = base.clone();
        packet[at..at + bytes.len()].copy_from_slice(bytes);
        packet
    };
    let be = |value: u16| value.to_be_bytes();
    vec![
        // IPv4: IHL eating the data, total length at the header's end, the last offset with data past 65535.
        with(&v4, 0, &[0x49]),
        with(&v4, 2, &be(20)),
        with(&v4, 6, &be(0x3fff)),
        // IPv6: payload length short of the Fragment header, exactly it, and the last offset.
        with(&v6, 4, &be(4)),
        with(&v6, 4, &be(8)),
        with(&v6, 42, &be(0xfff9)),
    ]
}

#[skuld::test]
fn accept_never_panics_on_any_prefix() {
    let v4 = whole_v4(40);
    let v6 = whole_v6(40);
    let mut packets = vec![v4_fragment(&v4, 8, 16, true), v6_fragment(&v6, V6_IDENT, 8, 16, true)];
    packets.extend(fragments_behind(
        &[hop_by_hop(), routing(0)],
        &[destination_options()],
        &v6,
        16,
        9,
    ));
    packets.extend(inconsistent_fragments());
    let mut reassembler = IcmpReassembler::new();
    for packet in &packets {
        for len in 0..=packet.len() {
            let prefix = &packet[..len];
            if icmp_protocol_of(prefix).is_some() {
                let _ = reassembler.accept(prefix, Instant::now());
            }
        }
    }
    for packet in inconsistent_fragments() {
        let mut reassembler = IcmpReassembler::new();
        if icmp_protocol_of(&packet).is_some() {
            assert_eq!(reassembler.accept(&packet, Instant::now()), None, "{packet:02x?}");
        }
    }
}

/// Fragments of a few bytes each, every one its own datagram, are charged for what holding them costs, not only for
/// their data: enough of them evict the oldest datagram.
#[skuld::test]
fn tiny_fragments_count_against_the_byte_bound() {
    let start = Instant::now();
    let oldest = whole_v6(40);
    let (oldest_head, oldest_rest) = (
        v6_fragment(&oldest, 0, 0, 16, true),
        v6_fragment(&oldest, 0, 16, 32, false),
    );
    let tiny = whole_v6(40);

    let mut reassembler = IcmpReassembler::new();
    reassembler.accept(&oldest_head, start);
    // Their data alone is 160 KiB, well under the bound.
    for ident in 1..=20_000 {
        reassembler.accept(&v6_fragment(&tiny, ident, 8, 8, true), start);
    }
    assert_eq!(
        reassembler.accept(&oldest_rest, start),
        None,
        "the oldest datagram was evicted"
    );
}

/// A zero-length fragment that is not the last is refused, so it holds nothing and evicts nothing.
#[skuld::test]
fn zero_length_fragments_hold_nothing() {
    let start = Instant::now();
    let oldest = whole_v6(40);
    let (oldest_head, oldest_rest) = (
        v6_fragment(&oldest, 0, 0, 16, true),
        v6_fragment(&oldest, 0, 16, 32, false),
    );

    let mut reassembler = IcmpReassembler::new();
    reassembler.accept(&oldest_head, start);
    for ident in 1..=20_000 {
        assert_eq!(
            reassembler.accept(&v6_fragment(&oldest, ident, 8, 0, true), start),
            None
        );
    }
    assert_eq!(
        reassembler.accept(&oldest_rest, start),
        Some((oldest, Arrival::Fragmented)),
        "the oldest datagram was kept"
    );
}

// Protocol ============================================================================================================

#[skuld::test]
fn icmp_protocol_of_sees_a_v6_fragment() {
    let v6 = whole_v6(40);
    assert_eq!(icmp_protocol_of(&v6), Some(IcmpFamily::V6));
    assert_eq!(
        icmp_protocol_of(&v6_fragment(&v6, 1, 0, 16, true)),
        Some(IcmpFamily::V6)
    );
    assert_eq!(
        icmp_protocol_of(&v6_fragment(&v6, 1, 16, 32, false)),
        Some(IcmpFamily::V6)
    );

    let v4 = whole_v4(40);
    assert_eq!(icmp_protocol_of(&v4), Some(IcmpFamily::V4));
    assert_eq!(icmp_protocol_of(&v4_fragment(&v4, 16, 32, false)), Some(IcmpFamily::V4));

    let udp_v6 = whole(HOST_V6, TARGET_V6, IpProtocol::Udp, 40);
    assert_eq!(icmp_protocol_of(&udp_v6), None);
    assert_eq!(icmp_protocol_of(&v6_fragment(&udp_v6, 1, 16, 32, false)), None);
    let udp_v4 = whole(HOST_V4, TARGET_V4, IpProtocol::Udp, 40);
    assert_eq!(icmp_protocol_of(&udp_v4), None);
    assert_eq!(icmp_protocol_of(&v4_fragment(&udp_v4, 16, 32, false)), None);
}

/// The whole chain decides a whole packet and a first fragment; a later fragment carries only the start of its
/// fragmentable part, which an ICMPv6 chain may follow.
#[skuld::test]
fn icmp_protocol_of_walks_ipv6_extension_headers() {
    let icmp = whole_v6(40);
    let udp = whole(HOST_V6, TARGET_V6, IpProtocol::Udp, 40);
    let unfragmentable = [hop_by_hop(), routing(0)];
    for (name, headers, expected) in [("ICMPv6", &icmp, Some(IcmpFamily::V6)), ("UDP", &udp, None)] {
        assert_eq!(icmp_protocol_of(&behind(&unfragmentable, headers)), expected, "{name}");
        for (i, fragment) in fragments_behind(&unfragmentable, &[destination_options()], headers, 16, 1)
            .iter()
            .enumerate()
        {
            // A later fragment of either starts its fragmentable part with Destination Options.
            let expected = if i == 0 { expected } else { Some(IcmpFamily::V6) };
            assert_eq!(icmp_protocol_of(fragment), expected, "{name} fragment {i}");
        }
    }
    // A later fragment whose fragmentable part starts with a header no ICMPv6 chain is walked through.
    let after_hop_by_hop = fragments_behind(&[], &[hop_by_hop()], &icmp, 16, 1);
    assert_eq!(icmp_protocol_of(&after_hop_by_hop[1]), None);
    // A second Fragment header, which the walk does not pass.
    let nested = fragments_behind(&[], &[(44, vec![0, 0, 0, 0, 0, 0, 0, 2])], &icmp, 128, 1);
    assert_eq!(icmp_protocol_of(&nested[0]), None);
    // A first fragment too short to hold the whole chain (RFC 7112).
    let short_first = fragments_behind(&[], &[destination_options(), destination_options()], &icmp, 8, 1);
    assert_eq!(icmp_protocol_of(&short_first[0]), None);
}

// Fragmentation =======================================================================================================

#[skuld::test]
fn fragment_to_mtu_round_trips_through_accept() {
    const MTU: usize = 1400;
    for (src, dst, next_header) in [
        (HOST_V4, TARGET_V4, IpProtocol::Icmp),
        (HOST_V6, TARGET_V6, IpProtocol::Icmpv6),
    ] {
        let (packet, header_len) = build_ip_packet(ip(src), ip(dst), next_header, 3000);
        let mut next_id = 7;
        let fragments = fragment_to_mtu(packet.clone(), MTU, &mut next_id);

        assert_eq!(next_id, 8, "{src}: one identification per fragmented packet");
        assert!(fragments.len() > 1, "{src}");
        assert!(
            fragments.iter().all(|f| f.len() <= MTU),
            "{src}: a fragment exceeds the MTU"
        );
        assert!(icmp_protocol_of(&fragments[0]).is_some(), "{src}");

        let mut reassembler = IcmpReassembler::new();
        let done = feed(&mut reassembler, &fragments, Instant::now());
        assert_eq!(done.len(), 1, "{src}");
        let reassembled = &done[0];
        assert_eq!(reassembled[header_len..], packet[header_len..], "{src}: the data");
        if ip(src).is_ipv4() {
            let header = Ipv4Packet::new_checked(&reassembled[..]).unwrap();
            assert!(header.verify_checksum());
            assert_eq!(header.ident(), 7);
            assert_eq!((header.src_addr().into(), header.dst_addr().into()), (ip(src), ip(dst)));
            assert_eq!(header.total_len() as usize, packet.len());
        } else {
            assert_eq!(*reassembled, packet, "{src}");
        }
    }
}

/// An MTU too small for a header and 8 bytes of data yields no fragments, and spends no identification.
#[skuld::test]
fn fragment_to_mtu_refuses_an_mtu_too_small_for_one_block() {
    for (src, dst, next_header, smallest) in [
        (HOST_V4, TARGET_V4, IpProtocol::Icmp, 20 + 8),
        (HOST_V6, TARGET_V6, IpProtocol::Icmpv6, 40 + 8 + 8),
    ] {
        let (packet, _) = build_ip_packet(ip(src), ip(dst), next_header, 100);
        for mtu in [0, 1, smallest - 1] {
            let mut next_id = 7;
            assert_eq!(
                fragment_to_mtu(packet.clone(), mtu, &mut next_id),
                Vec::<Vec<u8>>::new(),
                "{src} MTU {mtu}"
            );
            assert_eq!(next_id, 7);
        }

        let mut next_id = 7;
        let fragments = fragment_to_mtu(packet.clone(), smallest, &mut next_id);
        assert!(fragments.iter().all(|f| f.len() <= smallest), "{src}");
        let done = feed(&mut IcmpReassembler::new(), &fragments, Instant::now());
        assert_eq!(done.len(), 1, "{src}: the smallest MTU still round-trips");
        assert_eq!(done[0][done[0].len() - 100..], packet[packet.len() - 100..], "{src}");
    }

    // Nor does a buffer that is no IP packet.
    let mut next_id = 7;
    assert_eq!(
        fragment_to_mtu(vec![0; 2000], 1400, &mut next_id),
        Vec::<Vec<u8>>::new()
    );
}

#[skuld::test]
fn fragment_to_mtu_leaves_a_packet_that_fits() {
    let packet = whole_v4(100);
    let mut next_id = 7;
    assert_eq!(fragment_to_mtu(packet.clone(), packet.len(), &mut next_id), [packet]);
    assert_eq!(next_id, 7);
}

#[skuld::test]
fn fragments_carry_the_ipv6_fragment_header() {
    let (packet, _) = build_ip_packet(ip(HOST_V6), ip(TARGET_V6), IpProtocol::Icmpv6, 3000);
    let mut next_id = 0x0102_0304;
    for fragment in fragment_to_mtu(packet, 1280, &mut next_id) {
        let header = Ipv6Packet::new_checked(&fragment[..]).unwrap();
        assert_eq!(header.next_header(), IpProtocol::Ipv6Frag);
        let payload = header.payload();
        assert_eq!(payload[0], 58, "the fragmentable part is ICMPv6");
        assert_eq!(payload[4..8], [1, 2, 3, 4], "the identification");
    }
}
