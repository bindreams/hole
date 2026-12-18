//! ICMP through the driver: every ICMP packet, fragments included, is reassembled and sorted before smoltcp could see
//! it; a query reaches the router, and the router's answer is written back.
//!
//! Every test drives `Engine::from_io` over a `sim` wire and the recording router. A negative is ordered behind the
//! engine's own exit on a queued read error, never behind a cancel, so no router task is cut short before it could
//! dispatch: once the engine is joined, its wire holds every packet it wrote, and its dispatch receiver ends after the
//! last query any task dispatched.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::time::Instant;

use smoltcp::wire::Ipv4Packet;
use tokio::sync::{mpsc, oneshot};

use super::super::driver_sim_test_support::{start, start_answering, Harness};
use super::super::fragment::{fragment_to_mtu, IcmpReassembler};
use super::super::icmp::build_icmp;
use super::super::icmp_test_support::{
    behind, destination_options, fragments_behind, hop_by_hop, read, routing, Message,
};
use crate::sim::{icmp_echo_request, icmp_query, udp_packet, Dispatch};
use crate::{IcmpAnswer, IcmpQuery, QueryKind, Refusal, RemoteError};

// The harness's TUN is 10.255.0.1/24 and fd00::ff00:1/64.
const HOST_V4: &str = "10.255.0.1";
const GATEWAY_V4: &str = "10.255.0.2";
const TARGET_V4: &str = "93.184.216.34";
const HOST_V6: &str = "fd00::ff00:1";
const GATEWAY_V6: &str = "fd00::ff00:2";
const TARGET_V6: &str = "2606:2800:220:1:248:1893:25c8:1946";
const MTU: usize = 1400;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ip_octets(s: &str) -> Vec<u8> {
    match ip(s) {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn ip_header_len(packet: &[u8]) -> usize {
    match packet[0] >> 4 {
        4 => usize::from(packet[0] & 0x0f) * 4,
        _ => 40,
    }
}

fn with_gateways(c: &mut crate::MutEngineConfig) {
    c.icmp_gateway_v4 = Some(GATEWAY_V4.parse().unwrap());
    c.icmp_gateway_v6 = Some(GATEWAY_V6.parse().unwrap());
}

/// The reply a destination sends to `echo`, a whole echo request packet: its message with the reply type, and a
/// checksum the engine must recompute.
fn echo_reply_to(echo: &[u8]) -> Vec<u8> {
    let mut message = echo[ip_header_len(echo)..].to_vec();
    message[0] = if echo[0] >> 4 == 6 { 129 } else { 0 };
    message[2..4].copy_from_slice(&[0xde, 0xad]);
    message
}

fn query_of(dispatch: Dispatch) -> (IcmpQuery, oneshot::Sender<IcmpAnswer>) {
    match dispatch {
        Dispatch::IcmpQuery { query, answer } => (query, answer),
        Dispatch::Tcp { .. } => panic!("expected an ICMP query, got a TCP flow"),
        Dispatch::Udp { .. } => panic!("expected an ICMP query, got a UDP flow"),
    }
}

async fn next_query(h: &mut Harness) -> (IcmpQuery, oneshot::Sender<IcmpAnswer>) {
    query_of(h.dispatch.recv().await.expect("the router is still held"))
}

/// Every query dispatched for the packets the driver has read, with `received`, the ones already taken off the
/// dispatch channel. Each router task holds the router until the test answers it, so this ends once every task the
/// driver started has dispatched.
async fn every_query_dispatched(
    h: &mut Harness,
    mut received: Vec<(IcmpQuery, oneshot::Sender<IcmpAnswer>)>,
) -> Vec<(IcmpQuery, oneshot::Sender<IcmpAnswer>)> {
    while h.router.strong_count() > 1 + received.len() {
        while let Ok(dispatch) = h.dispatch.try_recv() {
            received.push(query_of(dispatch));
        }
        tokio::task::yield_now().await;
    }
    received
}

/// The queries the packets injected so far make, each with its answer: once a control echo injected behind them is
/// dispatched, the driver has read them all.
async fn queries_before_control(
    h: &mut Harness,
    host: &str,
    target: &str,
) -> Vec<(IcmpQuery, oneshot::Sender<IcmpAnswer>)> {
    let packet = icmp_echo_request(ip(host), ip(target), 0x0c0c, 1, b"control");
    let control = packet[ip_header_len(&packet)..].to_vec();
    h.wire.inject(packet).await;
    let mut received = Vec::new();
    while !received
        .iter()
        .any(|(query, _): &(IcmpQuery, _)| query.message == control)
    {
        received.push(next_query(h).await);
    }
    every_query_dispatched(h, received)
        .await
        .into_iter()
        .filter(|(query, _)| query.message != control)
        .collect()
}

/// Every query still to be dispatched, each left unanswered; ends once no router task is left.
async fn drain_queries(mut dispatch: mpsc::Receiver<Dispatch>) -> Vec<IcmpQuery> {
    let mut queries = Vec::new();
    while let Some(dispatch) = dispatch.recv().await {
        queries.push(query_of(dispatch).0);
    }
    queries
}

/// Waits until every router task but the `held` ones the test is still answering has queued its answer for the
/// driver, and returns the queries dispatched meanwhile, left unanswered. Each router task holds the router until
/// then, and the driver holds one more.
async fn until_answers_are_queued(h: &mut Harness, held: usize) -> Vec<IcmpQuery> {
    let mut queries = Vec::new();
    while h.router.strong_count() > 1 + held {
        while let Ok(dispatch) = h.dispatch.try_recv() {
            queries.push(query_of(dispatch).0);
        }
        tokio::task::yield_now().await;
    }
    queries
}

/// A packet the driver reads and writes nothing for. Like every packet, it makes the driver take the answers queued
/// before it.
async fn inject_marker(h: &Harness) {
    h.wire
        .inject(udp_packet(
            "10.255.0.1:5353".parse().unwrap(),
            "224.0.0.251:5353".parse().unwrap(),
            b"x",
        ))
        .await;
}

/// Ends the engine once it has written whatever its router's answers make, and returns every packet it wrote, with
/// the queries dispatched meanwhile (left unanswered). Call it once the last packet injected has been dispatched, so
/// the driver has read everything before it.
async fn finish(mut h: Harness) -> (Vec<Vec<u8>>, Vec<IcmpQuery>) {
    let mut queries = until_answers_are_queued(&mut h, 0).await;
    inject_marker(&h).await;
    h.wire.fail_next_read(io::ErrorKind::Other);
    let (mut wire, dispatch) = h.join().await;

    let mut written = Vec::new();
    while let Some(packet) = wire.next_egress().await {
        written.push(packet);
    }
    queries.extend(drain_queries(dispatch).await);
    (written, queries)
}

// Dispatch ============================================================================================================

#[skuld::test]
async fn each_query_kind_reaches_the_router() {
    let h = start(|_| {});
    let mut expected = Vec::new();
    for (src, dst, kind) in [
        (HOST_V4, TARGET_V4, QueryKind::Echo),
        (HOST_V4, TARGET_V4, QueryKind::Timestamp),
        (HOST_V4, TARGET_V4, QueryKind::InformationRequest),
        (HOST_V4, TARGET_V4, QueryKind::AddressMask),
        (HOST_V4, TARGET_V4, QueryKind::ExtendedEcho),
        (HOST_V6, TARGET_V6, QueryKind::Echo),
        (HOST_V6, TARGET_V6, QueryKind::NodeInformation),
        (HOST_V6, TARGET_V6, QueryKind::ExtendedEcho),
    ] {
        let packet = icmp_query(ip(src), ip(dst), kind);
        expected.push(IcmpQuery {
            src: ip(src),
            dst: ip(dst),
            ttl: 64,
            // Each arrives whole, and smoltcp emits IPv4 with Don't Fragment set.
            dont_fragment: true,
            kind,
            message: packet[ip_header_len(&packet)..].to_vec(),
        });
        h.wire.inject(packet).await;
    }
    h.wire.fail_next_read(io::ErrorKind::Other);

    let (_, dispatch) = h.join().await;
    let dispatched = drain_queries(dispatch).await;
    assert_eq!(dispatched.len(), expected.len(), "{dispatched:#?}");
    for query in &expected {
        assert!(dispatched.contains(query), "{query:?} never reached the router");
    }
}

#[skuld::test]
async fn in_flight_echoes_beyond_the_cap_are_dropped() {
    let mut h = start(|c| c.max_icmp_in_flight = 2);
    let echo = |ident| icmp_echo_request(ip(HOST_V4), ip(TARGET_V4), ident, 1, b"ping");
    let ident_of = |query: &IcmpQuery| u16::from_be_bytes([query.message[4], query.message[5]]);
    for ident in 1..=3 {
        h.wire.inject(echo(ident)).await;
    }

    // The test holds both answers, so the driver read the third echo with both permits taken.
    let (first, first_answer) = next_query(&mut h).await;
    let (second, second_answer) = next_query(&mut h).await;
    let mut dispatched = vec![ident_of(&first), ident_of(&second)];
    let (one, two) = if ident_of(&first) == 1 {
        (first_answer, second_answer)
    } else {
        (second_answer, first_answer)
    };

    // A permit comes back once the driver takes its answer, and the next echo can use it.
    one.send(IcmpAnswer::Silence).unwrap();
    dispatched.extend(until_answers_are_queued(&mut h, 1).await.iter().map(ident_of));
    inject_marker(&h).await;
    h.wire.inject(echo(4)).await;
    h.wire.fail_next_read(io::ErrorKind::Other);
    let (_, dispatch) = h.join().await;
    drop(two);
    dispatched.extend(drain_queries(dispatch).await.iter().map(ident_of));

    dispatched.sort();
    assert_eq!(dispatched, [1, 2, 4], "the third echo was not dropped at the cap");
}

#[skuld::test]
async fn a_refusal_is_written_while_forwarded_queries_hold_every_permit() {
    const REFUSED_V4: &str = "198.51.100.1";
    let answers = HashMap::from([(ip(REFUSED_V4), IcmpAnswer::Refused(Refusal::CannotCarry))]);
    let mut h = start_answering(answers, |c| {
        with_gateways(c);
        c.max_icmp_in_flight = 1;
    });
    h.wire
        .inject(icmp_echo_request(ip(HOST_V4), ip(TARGET_V4), 1, 1, b"waits"))
        .await;
    // The test holds the forwarded query's answer, so its permit stays taken.
    let (_, held) = next_query(&mut h).await;

    h.wire
        .inject(icmp_echo_request(ip(HOST_V4), ip(REFUSED_V4), 2, 1, b"refused"))
        .await;
    inject_marker(&h).await;
    h.wire.fail_next_read(io::ErrorKind::Other);
    let (mut wire, _) = h.join().await;
    drop(held);

    let mut written = Vec::new();
    while let Some(packet) = wire.next_egress().await {
        written.push(read(&packet));
    }
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(
        (written[0].src, written[0].msg_type, written[0].code),
        (ip(GATEWAY_V4), 3, 2)
    );
}

#[skuld::test]
async fn cancelling_the_engine_drops_a_query_in_flight() {
    let mut h = start(|_| {});
    h.wire
        .inject(icmp_echo_request(ip(HOST_V4), ip(TARGET_V4), 1, 1, b"ping"))
        .await;
    let (_, mut answer) = next_query(&mut h).await;

    h.shutdown().await;
    // The router's future owns the receiving end; dropping that future closes it.
    answer.closed().await;
}

// Answers =============================================================================================================

#[skuld::test]
async fn a_reply_is_written_back_from_the_destination() {
    for (host, target, reply_type) in [(HOST_V4, TARGET_V4, 0), (HOST_V6, TARGET_V6, 129)] {
        let mut h = start(|_| {});
        let echo = icmp_echo_request(ip(host), ip(target), 0x1234, 7, b"ping data");
        h.wire.inject(echo.clone()).await;
        let (_, answer) = next_query(&mut h).await;
        answer
            .send(IcmpAnswer::Reply {
                message: echo_reply_to(&echo),
            })
            .unwrap();

        let (written, queries) = finish(h).await;
        assert!(queries.is_empty(), "{queries:?}");
        assert_eq!(written.len(), 1, "{host}");
        assert_eq!(
            read(&written[0]),
            Message {
                src: ip(target),
                dst: ip(host),
                msg_type: reply_type,
                code: 0,
                rest: [0x12, 0x34, 0, 7],
                body: b"ping data".to_vec(),
            }
        );
    }
}

#[skuld::test]
async fn a_refusal_comes_from_the_gateway_with_the_owner_codes() {
    for (refusal, host, target, gateway, msg_type, code) in [
        (
            Refusal::AdministrativelyProhibited,
            HOST_V4,
            TARGET_V4,
            GATEWAY_V4,
            3,
            13,
        ),
        (
            Refusal::AdministrativelyProhibited,
            HOST_V6,
            TARGET_V6,
            GATEWAY_V6,
            1,
            1,
        ),
        (Refusal::CannotCarry, HOST_V4, TARGET_V4, GATEWAY_V4, 3, 2),
        (Refusal::CannotCarry, HOST_V6, TARGET_V6, GATEWAY_V6, 1, 0),
        (Refusal::NoRoute, HOST_V4, TARGET_V4, GATEWAY_V4, 3, 0),
        (Refusal::NoRoute, HOST_V6, TARGET_V6, GATEWAY_V6, 1, 0),
    ] {
        let mut h = start(with_gateways);
        let echo = icmp_echo_request(ip(host), ip(target), 1, 2, b"ping data");
        h.wire.inject(echo.clone()).await;
        let (_, answer) = next_query(&mut h).await;
        answer.send(IcmpAnswer::Refused(refusal)).unwrap();

        let (written, _) = finish(h).await;
        assert_eq!(written.len(), 1, "{refusal:?} {host}");
        // The original as RFC 792 (its header and 8 bytes) and RFC 4443 (all of it that fits) embed it.
        let embedded = if echo[0] >> 4 == 4 { &echo[..28] } else { &echo[..] };
        assert_eq!(
            read(&written[0]),
            Message {
                src: ip(gateway),
                dst: ip(host),
                msg_type,
                code,
                rest: [0; 4],
                body: embedded.to_vec(),
            },
            "{refusal:?} {host}"
        );
    }
}

#[skuld::test]
async fn a_refusal_without_a_gateway_writes_nothing() {
    for (host, target) in [(HOST_V4, TARGET_V4), (HOST_V6, TARGET_V6)] {
        let mut h = start(|_| {});
        h.wire
            .inject(icmp_echo_request(ip(host), ip(target), 1, 2, b"ping"))
            .await;
        let (_, answer) = next_query(&mut h).await;
        answer.send(IcmpAnswer::Refused(Refusal::CannotCarry)).unwrap();

        let (written, _) = finish(h).await;
        assert!(written.is_empty(), "{host}: {written:?}");
    }
}

#[skuld::test]
async fn a_relayed_error_comes_from_its_router() {
    for (host, target, router, error, msg_type, code, rest) in [
        (
            HOST_V4,
            TARGET_V4,
            "192.0.2.1",
            RemoteError::TimeExceededInTransit,
            11,
            0,
            [0; 4],
        ),
        (
            HOST_V6,
            TARGET_V6,
            "2001:db8::1",
            RemoteError::PacketTooBig { mtu: 1280 },
            2,
            0,
            1280u32.to_be_bytes(),
        ),
    ] {
        let mut h = start(with_gateways);
        let echo = icmp_echo_request(ip(host), ip(target), 1, 2, b"ping data");
        h.wire.inject(echo.clone()).await;
        let (_, answer) = next_query(&mut h).await;
        answer
            .send(IcmpAnswer::Relayed {
                from: ip(router),
                error,
            })
            .unwrap();

        let (written, _) = finish(h).await;
        assert_eq!(written.len(), 1, "{host}");
        let embedded = if echo[0] >> 4 == 4 { &echo[..28] } else { &echo[..] };
        assert_eq!(
            read(&written[0]),
            Message {
                src: ip(router),
                dst: ip(host),
                msg_type,
                code,
                rest,
                body: embedded.to_vec(),
            }
        );
    }
}

#[skuld::test]
async fn a_large_echo_round_trips_fragmented() {
    let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    for (host, target, reply_type) in [(HOST_V4, TARGET_V4, 0), (HOST_V6, TARGET_V6, 129)] {
        let mut h = start(|_| {});
        let echo = icmp_echo_request(ip(host), ip(target), 0x4242, 1, &data);
        let mut fragments = fragment_to_mtu(echo.clone(), MTU, &mut 7);
        assert!(fragments.len() >= 3);
        fragments.reverse();
        for fragment in fragments {
            h.wire.inject(fragment).await;
        }
        let mut whole = queries_before_control(&mut h, host, target).await;
        assert_eq!(whole.len(), 1, "{host}: the fragments make one query");
        let (query, answer) = whole.pop().unwrap();
        assert_eq!(
            query.message,
            echo[ip_header_len(&echo)..],
            "{host}: the reassembled query"
        );
        answer
            .send(IcmpAnswer::Reply {
                message: echo_reply_to(&echo),
            })
            .unwrap();

        let (written, _) = finish(h).await;
        assert!(written.len() >= 3, "{host}: {} packets", written.len());
        let mut reassembler = IcmpReassembler::new();
        let mut whole = Vec::new();
        for packet in &written {
            assert!(packet.len() <= MTU, "{host}: a {}-byte packet", packet.len());
            whole.extend(reassembler.accept(packet, Instant::now()).map(|(datagram, _)| datagram));
        }
        assert_eq!(whole.len(), 1, "{host}: the fragments make one datagram");
        assert_eq!(
            read(&whole[0]),
            Message {
                src: ip(target),
                dst: ip(host),
                msg_type: reply_type,
                code: 0,
                rest: [0x42, 0x42, 0, 1],
                body: data.clone(),
            }
        );
    }
}

/// A query the host sent in one packet must leave in one: on IPv4 when its Don't Fragment bit says so, on IPv6 always,
/// since only the source fragments there. A query the host fragmented may leave fragmented, whatever bit its
/// fragments carry.
#[skuld::test]
async fn only_a_query_that_arrived_whole_leaves_unfragmented() {
    let mut leaves_unfragmented = Vec::new();
    for (host, target) in [(HOST_V4, TARGET_V4), (HOST_V6, TARGET_V6)] {
        let mut h = start(|_| {});
        // smoltcp emits IPv4 with Don't Fragment set.
        h.wire
            .inject(icmp_echo_request(ip(host), ip(target), 1, 1, &[0x5a; 100]))
            .await;
        let large = icmp_echo_request(ip(host), ip(target), 2, 1, &[0x5a; 3000]);
        for mut fragment in fragment_to_mtu(large, MTU, &mut 7) {
            if host == HOST_V4 {
                fragment[6] |= 0x40;
                Ipv4Packet::new_unchecked(&mut fragment).fill_checksum();
            }
            h.wire.inject(fragment).await;
        }
        for (query, _) in queries_before_control(&mut h, host, target).await {
            let ident = u16::from_be_bytes([query.message[4], query.message[5]]);
            leaves_unfragmented.push((host, ident, query.dont_fragment));
        }
        finish(h).await;
    }
    leaves_unfragmented.sort();
    assert_eq!(
        leaves_unfragmented,
        [
            (HOST_V4, 1, true),
            (HOST_V4, 2, false),
            (HOST_V6, 1, true),
            (HOST_V6, 2, false),
        ]
    );
}

/// RFC 8200 §4: whatever extension headers precede it, whole or fragmented, an echo is answered like any other.
#[skuld::test]
async fn an_echo_behind_extension_headers_is_answered() {
    let echo = icmp_echo_request(ip(HOST_V6), ip(TARGET_V6), 0x1457, 1, &[0x5a; 200]);
    let cases = [
        ("Hop-by-Hop", vec![behind(&[hop_by_hop()], &echo)]),
        (
            "Hop-by-Hop, Routing, Destination Options",
            vec![behind(&[hop_by_hop(), routing(0), destination_options()], &echo)],
        ),
        (
            "Destination Options, Fragment",
            fragments_behind(&[destination_options()], &[], &echo, 64, 7),
        ),
        (
            "Fragment, Destination Options",
            fragments_behind(&[], &[destination_options()], &echo, 64, 7),
        ),
    ];
    for (case, packets) in cases {
        let mut h = start(|_| {});
        for packet in packets.into_iter().rev() {
            h.wire.inject(packet).await;
        }
        let mut queries = queries_before_control(&mut h, HOST_V6, TARGET_V6).await;
        assert_eq!(queries.len(), 1, "{case}: {queries:#?}");
        let (query, answer) = queries.pop().unwrap();
        assert_eq!(query.message, echo[40..], "{case}");
        answer
            .send(IcmpAnswer::Reply {
                message: echo_reply_to(&echo),
            })
            .unwrap();

        let (written, _) = finish(h).await;
        let written: Vec<_> = written.iter().map(|packet| read(packet)).collect();
        assert_eq!(
            written,
            [Message {
                src: ip(TARGET_V6),
                dst: ip(HOST_V6),
                msg_type: 129,
                code: 0,
                rest: [0x14, 0x57, 0, 1],
                body: vec![0x5a; 200],
            }],
            "{case}"
        );
    }
}

#[skuld::test]
async fn silence_writes_nothing() {
    for (host, target) in [(HOST_V4, TARGET_V4), (HOST_V6, TARGET_V6)] {
        let mut h = start(with_gateways);
        h.wire
            .inject(icmp_echo_request(ip(host), ip(target), 1, 2, b"ping"))
            .await;
        let (_, answer) = next_query(&mut h).await;
        answer.send(IcmpAnswer::Silence).unwrap();

        let (written, _) = finish(h).await;
        assert!(written.is_empty(), "{host}: {written:?}");
    }
}

// What is never answered ==============================================================================================

#[skuld::test]
async fn host_errors_link_scoped_and_informational_icmp_are_consumed() {
    let mut h = start(with_gateways);
    let original = icmp_echo_request(ip(TARGET_V4), ip(HOST_V4), 1, 1, b"x");
    let original6 = icmp_echo_request(ip(TARGET_V6), ip(HOST_V6), 1, 1, b"x");
    let message = |head: [u8; 8], body: &[u8]| [&head[..], body].concat();
    let consumed = [
        // Errors the host sends.
        build_icmp(
            ip(HOST_V4),
            ip(TARGET_V4),
            &message([3, 1, 0, 0, 0, 0, 0, 0], &original[..28]),
        ),
        build_icmp(
            ip(HOST_V4),
            ip(TARGET_V4),
            &message([11, 0, 0, 0, 0, 0, 0, 0], &original[..28]),
        ),
        build_icmp(
            ip(HOST_V6),
            ip(TARGET_V6),
            &message([1, 4, 0, 0, 0, 0, 0, 0], &original6),
        ),
        // Queries to the link.
        build_icmp(ip(HOST_V4), ip("10.255.0.255"), &message([8, 0, 0, 0, 0, 1, 0, 1], b"")),
        build_icmp(ip(HOST_V4), ip("224.0.0.1"), &message([8, 0, 0, 0, 0, 1, 0, 1], b"")),
        build_icmp(ip(HOST_V4), ip("169.254.1.1"), &message([8, 0, 0, 0, 0, 1, 0, 1], b"")),
        build_icmp(ip(HOST_V6), ip("ff02::1"), &message([128, 0, 0, 0, 0, 1, 0, 1], b"")),
        build_icmp(ip(HOST_V6), ip("fe80::1"), &message([128, 0, 0, 0, 0, 1, 0, 1], b"")),
        // Messages that ask for nothing: replies, router discovery, an unknown type.
        build_icmp(ip(HOST_V4), ip(TARGET_V4), &message([0, 0, 0, 0, 0, 1, 0, 1], b"")),
        build_icmp(ip(HOST_V6), ip(TARGET_V6), &message([129, 0, 0, 0, 0, 1, 0, 1], b"")),
        build_icmp(ip(HOST_V6), ip(TARGET_V6), &message([133, 0, 0, 0, 0, 0, 0, 0], b"")),
        build_icmp(ip(HOST_V4), ip(TARGET_V4), &message([200, 0, 0, 0, 0, 0, 0, 0], b"")),
    ];
    for packet in consumed {
        h.wire.inject(packet.expect("a well-formed packet")).await;
    }
    // Behind a Hop-by-Hop header: an MLDv2 report, and an echo to the link.
    let mld_report = build_icmp(
        ip("fe80::1"),
        ip("ff02::16"),
        &message(
            [143, 0, 0, 0, 0, 0, 0, 1],
            &[[4, 0, 0, 0].as_slice(), &ip_octets("ff02::fb")].concat(),
        ),
    );
    let link_echo = build_icmp(ip(HOST_V6), ip("ff02::1"), &message([128, 0, 0, 0, 0, 1, 0, 1], b""));
    for packet in [mld_report, link_echo] {
        h.wire
            .inject(behind(&[hop_by_hop()], &packet.expect("a well-formed packet")))
            .await;
    }
    // Read after all of the above, so anything they wrote is on the wire ahead of its answer.
    let echo = icmp_echo_request(ip(HOST_V4), ip(TARGET_V4), 99, 1, b"later");
    h.wire.inject(echo.clone()).await;

    let (first, answer) = next_query(&mut h).await;
    answer
        .send(IcmpAnswer::Reply {
            message: echo_reply_to(&echo),
        })
        .unwrap();
    let (written, others) = finish(h).await;

    let mut dispatched = vec![first];
    dispatched.extend(others);
    assert_eq!(dispatched.len(), 1, "{dispatched:#?}");
    assert_eq!(dispatched[0].message, echo[20..]);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(read(&written[0]).body, b"later");
}
