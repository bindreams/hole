#![allow(clippy::disallowed_methods)] // test-owned cancel tokens

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::sync::oneshot::error::TryRecvError;

use super::*;
use crate::engine::icmp::build_icmp;
use crate::engine::icmp_test_support::fragments_behind;

const HOST_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1));
const HOST_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfdf8, 0xf6d5, 0x536e, 0, 0, 0, 0, 1));
/// What the raw socket's datagrams leave from.
const UPSTREAM_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
const UPSTREAM_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 20));
const DST_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
const DST_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 7));
const ROUTER_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const ROUTER_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 3, 0, 0, 0, 1));
/// For a pinger whose sockets a test puts in place itself: nothing opens on these interfaces.
const ANY_UPSTREAM: BypassUpstream = BypassUpstream {
    ipv4_index: Some(0),
    ipv6_index: Some(0),
};

/// An echo request (ICMP, or ICMPv6 when `dst` is IPv6) from the host.
fn echo(dst: IpAddr, ident: u16, seq: u16, payload: &[u8]) -> IcmpQuery {
    let mut message = vec![if dst.is_ipv6() { 128 } else { 8 }, 0, 0, 0];
    message.extend_from_slice(&ident.to_be_bytes());
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(payload);
    IcmpQuery {
        src: if dst.is_ipv6() { HOST_V6 } else { HOST_V4 },
        dst,
        ttl: 64,
        dont_fragment: false,
        kind: QueryKind::Echo,
        message,
    }
}

/// A node information query (RFC 4620) to `dst` carrying `nonce`.
fn node_information(dst: IpAddr, nonce: [u8; 8]) -> IcmpQuery {
    let mut message = vec![139, 0, 0, 0, 0, 3, 0, 0];
    message.extend_from_slice(&nonce);
    IcmpQuery {
        src: HOST_V6,
        dst,
        ttl: 64,
        dont_fragment: false,
        kind: QueryKind::NodeInformation,
        message,
    }
}

/// `message` with its type set to `query`'s reply type, as the remote answers it.
fn reply_to(query: &IcmpQuery, message: &[u8]) -> Vec<u8> {
    let mut reply = message.to_vec();
    reply[0] = query.kind.reply_type(query.dst.is_ipv6()).unwrap();
    reply
}

/// `message` without its checksum, which the engine recomputes.
fn sans_checksum(message: &[u8]) -> Vec<u8> {
    let mut message = message.to_vec();
    message[2..4].fill(0);
    message
}

/// An ICMP error `head` (type, code, four type-specific bytes) about `sent`, the message the socket sent to `dst`,
/// embedding its IP header and `embed` bytes of it.
fn error_about(head: [u8; 8], dst: IpAddr, sent: &[u8], embed: usize) -> Vec<u8> {
    let upstream = if dst.is_ipv6() { UPSTREAM_V6 } else { UPSTREAM_V4 };
    let packet = build_icmp(upstream, dst, sent).unwrap();
    let header_len = packet.len() - sent.len();
    let mut error = head.to_vec();
    error.extend_from_slice(&packet[..header_len + embed]);
    error
}

fn answer(rx: &mut oneshot::Receiver<IcmpAnswer>) -> Result<IcmpAnswer, TryRecvError> {
    rx.try_recv()
}

fn ident_of(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[4], message[5]])
}

// Demultiplexing ======================================================================================================

#[skuld::test]
fn demux_routes_each_reply_to_its_own_query() {
    for (dst, upstream_reply_from) in [(DST_V4, DST_V4), (DST_V6, DST_V6)] {
        let mut in_flight = InFlight::new(dst.is_ipv6(), 0);
        // Two host processes pinging one destination with the same identifier and sequence number.
        let first = echo(dst, 0x1234, 7, b"first");
        let second = echo(dst, 0x1234, 7, b"second");
        let mut a = in_flight.register(&first).unwrap();
        let mut b = in_flight.register(&second).unwrap();
        assert_ne!(
            ident_of(&a.message),
            ident_of(&b.message),
            "{dst}: the two must leave distinguishable"
        );

        in_flight
            .deliver(upstream_reply_from, &reply_to(&second, &b.message))
            .unwrap();
        in_flight
            .deliver(upstream_reply_from, &reply_to(&first, &a.message))
            .unwrap();

        for (query, rx) in [(&first, &mut a.answer), (&second, &mut b.answer)] {
            let IcmpAnswer::Reply { message } = answer(rx).unwrap() else {
                panic!("{dst}: a reply must answer its query");
            };
            assert_eq!(
                sans_checksum(&message),
                sans_checksum(&reply_to(query, &query.message)),
                "{dst}: the reply carries the query's own payload and the host's identifier and sequence number"
            );
        }
    }
}

#[skuld::test]
fn a_node_information_reply_is_restored_to_the_hosts_nonce() {
    let mut in_flight = InFlight::new(true, 0);
    let query = node_information(DST_V6, *b"hostnonc");
    let mut sent = in_flight.register(&query).unwrap();
    assert_ne!(&sent.message[8..16], b"hostnonc", "the nonce must be the pinger's own");

    in_flight.deliver(DST_V6, &reply_to(&query, &sent.message)).unwrap();

    let IcmpAnswer::Reply { message } = answer(&mut sent.answer).unwrap() else {
        panic!("a node information reply must answer its query");
    };
    assert_eq!(&message[8..16], b"hostnonc");
}

#[skuld::test]
fn demux_ignores_icmp_it_did_not_send() {
    let mut in_flight = InFlight::new(false, 0);
    let query = echo(DST_V4, 0x1234, 7, b"ping");
    let mut sent = in_flight.register(&query).unwrap();
    let reply = reply_to(&query, &sent.message);

    let mut other_ident = reply.clone();
    other_ident[4..6].copy_from_slice(&ident_of(&reply).wrapping_add(1).to_be_bytes());
    let mut other_seq = reply.clone();
    other_seq[7] ^= 1;
    let mut other_data = reply.clone();
    other_data[8] ^= 1;
    let mut timestamp_reply = reply.clone();
    timestamp_reply[0] = 14;
    let not_a_reply = sent.message.clone();
    let other_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
    let error_about_another_dst = error_about([11, 0, 0, 0, 0, 0, 0, 0], other_dst, &sent.message, 8);
    let error_about_a_udp_datagram = {
        let mut error = error_about([11, 0, 0, 0, 0, 0, 0, 0], DST_V4, &sent.message, 8);
        error[8 + 9] = 17;
        error
    };
    let redirect = error_about([5, 1, 0, 0, 0, 0, 0, 0], DST_V4, &sent.message, 8);
    let cases: [(&str, IpAddr, &[u8]); 10] = [
        ("another identifier", DST_V4, &other_ident),
        ("another sequence number", DST_V4, &other_seq),
        ("another echo's data", DST_V4, &other_data),
        ("another source", other_dst, &reply),
        ("another reply type", DST_V4, &timestamp_reply),
        ("the request itself", DST_V4, &not_a_reply),
        (
            "an error about another destination",
            ROUTER_V4,
            &error_about_another_dst,
        ),
        (
            "an error about another protocol",
            ROUTER_V4,
            &error_about_a_udp_datagram,
        ),
        ("a redirect", ROUTER_V4, &redirect),
        ("a message cut short", DST_V4, &reply[..6]),
    ];
    for (what, from, message) in cases {
        in_flight.deliver(from, message).expect_err(what);
        assert_eq!(answer(&mut sent.answer), Err(TryRecvError::Empty), "{what}");
    }

    in_flight.deliver(DST_V4, &reply).unwrap();
    assert!(matches!(answer(&mut sent.answer), Ok(IcmpAnswer::Reply { .. })));
}

/// A reply answers its query only if it carries back what the query sent: an echo's data, a timestamp request's
/// originate timestamp. An extended echo reply is its header alone (RFC 8335 §3), so the correlation is all it has.
#[skuld::test]
fn a_reply_must_carry_back_what_its_query_sent() {
    let originate = [0, 1, 2, 3];
    let timestamp = |originate: [u8; 4]| {
        let mut message = vec![13, 0, 0, 0, 0x12, 0x34, 0, 7];
        message.extend_from_slice(&originate);
        message.extend_from_slice(&[0; 8]);
        IcmpQuery {
            src: HOST_V4,
            dst: DST_V4,
            ttl: 64,
            dont_fragment: false,
            kind: QueryKind::Timestamp,
            message,
        }
    };
    let extended_echo = |dst: IpAddr| IcmpQuery {
        src: if dst.is_ipv6() { HOST_V6 } else { HOST_V4 },
        dst,
        ttl: 64,
        dont_fragment: false,
        kind: QueryKind::ExtendedEcho,
        // An interface probed by name: an extension structure follows the header.
        message: [
            &[if dst.is_ipv6() { 160 } else { 42 }, 0, 0, 0, 0x12, 0x34, 7, 1][..],
            &[0x20, 0, 0, 0][..],
        ]
        .concat(),
    };

    for dst in [DST_V4, DST_V6] {
        let mut in_flight = InFlight::new(dst.is_ipv6(), 0);
        let query = echo(dst, 0x1234, 7, b"mine");
        let mut sent = in_flight.register(&query).unwrap();
        let mut foreign = reply_to(&query, &sent.message);
        foreign[8..].copy_from_slice(b"your");
        in_flight.deliver(dst, &foreign).unwrap_err();
        assert_eq!(
            answer(&mut sent.answer),
            Err(TryRecvError::Empty),
            "{dst}: another echo's data"
        );
        in_flight.deliver(dst, &reply_to(&query, &sent.message)).unwrap();
        assert!(
            matches!(answer(&mut sent.answer), Ok(IcmpAnswer::Reply { .. })),
            "{dst}: its own data"
        );

        let query = extended_echo(dst);
        let mut sent = in_flight.register(&query).unwrap();
        // The reply's last header byte carries its state and flags, not the request's.
        let mut reply = reply_to(&query, &sent.message[..ICMP_HEADER]);
        reply[7] = 0b0000_0110;
        in_flight.deliver(dst, &reply).unwrap();
        assert!(
            matches!(answer(&mut sent.answer), Ok(IcmpAnswer::Reply { .. })),
            "{dst}: an extended echo reply"
        );
    }

    let mut in_flight = InFlight::new(false, 0);
    let query = timestamp(originate);
    let mut sent = in_flight.register(&query).unwrap();
    let mut reply = reply_to(&query, &sent.message);
    reply[12..].copy_from_slice(&[9; 8]);
    let mut foreign = reply.clone();
    foreign[8..12].copy_from_slice(&[3, 2, 1, 0]);
    in_flight.deliver(DST_V4, &foreign).unwrap_err();
    assert_eq!(
        answer(&mut sent.answer),
        Err(TryRecvError::Empty),
        "another originate timestamp"
    );
    in_flight.deliver(DST_V4, &reply).unwrap();
    assert!(
        matches!(answer(&mut sent.answer), Ok(IcmpAnswer::Reply { .. })),
        "its own originate timestamp"
    );
}

#[skuld::test]
fn an_error_is_relayed_to_the_query_it_embeds() {
    let mut in_flight = InFlight::new(false, 0);
    let first = echo(DST_V4, 0x1234, 7, b"first");
    let second = echo(DST_V4, 0x1234, 7, b"second");
    let mut a = in_flight.register(&first).unwrap();
    let mut b = in_flight.register(&second).unwrap();

    // RFC 792 embeds the IP header and 8 bytes of the datagram.
    in_flight
        .deliver(
            ROUTER_V4,
            &error_about([11, 0, 0, 0, 0, 0, 0, 0], DST_V4, &a.message, 8),
        )
        .unwrap();

    assert_eq!(
        answer(&mut a.answer),
        Ok(IcmpAnswer::Relayed {
            from: ROUTER_V4,
            error: RemoteError::TimeExceededInTransit
        })
    );
    assert_eq!(answer(&mut b.answer), Err(TryRecvError::Empty));
}

#[skuld::test]
fn an_icmpv6_error_is_relayed_past_the_fragment_header_of_the_query_it_embeds() {
    let mut in_flight = InFlight::new(true, 0);
    let query = echo(DST_V6, 0x1234, 7, &[0x5a; 64]);
    let mut sent = in_flight.register(&query).unwrap();
    // The kernel fragmented the query after learning a smaller path MTU; the error is about the first fragment.
    let whole = build_icmp(UPSTREAM_V6, DST_V6, &sent.message).unwrap();
    let first_fragment = &fragments_behind(&[], &[], &whole, 48, 9)[0];
    let mut error = vec![3, 0, 0, 0, 0, 0, 0, 0];
    error.extend_from_slice(first_fragment);

    in_flight.deliver(ROUTER_V6, &error).unwrap();

    assert_eq!(
        answer(&mut sent.answer),
        Ok(IcmpAnswer::Relayed {
            from: ROUTER_V6,
            error: RemoteError::TimeExceededInTransit
        })
    );
}

#[skuld::test]
fn a_parameter_problem_points_into_the_hosts_message() {
    for (dst, router, head_of) in [
        (
            DST_V6,
            ROUTER_V6,
            (|p: u8| [4, 0, 0, 0, 0, 0, 0, p]) as fn(u8) -> [u8; 8],
        ),
        (DST_V4, ROUTER_V4, |p: u8| [12, 0, 0, 0, p, 0, 0, 0]),
    ] {
        let header = if dst.is_ipv6() { 40 } else { 20 };
        let mut in_flight = InFlight::new(dst.is_ipv6(), 0);
        let query = echo(dst, 0x1234, 7, b"ping");
        let mut into_message = in_flight.register(&query).unwrap();
        let mut into_header = in_flight.register(&query).unwrap();

        let embedded = into_message.message.len();
        in_flight
            .deliver(
                router,
                &error_about(head_of(header as u8 + 5), dst, &into_message.message, embedded),
            )
            .unwrap();
        in_flight
            .deliver(router, &error_about(head_of(8), dst, &into_header.message, embedded))
            .unwrap();

        assert_eq!(
            answer(&mut into_message.answer),
            Ok(IcmpAnswer::Relayed {
                from: router,
                error: RemoteError::ParameterProblem { pointer: 5 }
            }),
            "{dst}: a pointer past the IP header counts from the ICMP message"
        );
        assert_eq!(
            answer(&mut into_header.answer),
            Ok(IcmpAnswer::Silence),
            "{dst}: a pointer into the IP header the kernel built names nothing the host sent"
        );
    }
}

/// A router's error, by (IPv6, type, code, four type-specific bytes), and what the host is told.
#[skuld::test]
fn a_routers_error_is_read_as_what_it_says() {
    use RemoteError::*;
    let relay = |error| Some(RouterError::Undelivered(Some(error)));
    let ends = Some(RouterError::Undelivered(None));
    let advisory = Some(RouterError::Advisory);
    /// (IPv6, type, code, four type-specific bytes) and the reading.
    type Case = ((bool, u8, u8, u32), Option<RouterError>);
    let cases: &[Case] = &[
        ((false, 3, 0, 0), relay(NetUnreachable)),
        ((false, 3, 1, 0), relay(HostUnreachable)),
        ((false, 3, 2, 0), relay(ProtocolUnreachable)),
        ((false, 3, 3, 0), relay(PortUnreachable)),
        ((false, 3, 4, 1400), relay(PacketTooBig { mtu: 1400 })),
        ((false, 3, 5, 0), ends),
        ((false, 3, 6, 0), relay(NetUnreachable)),
        ((false, 3, 7, 0), relay(HostUnreachable)),
        ((false, 3, 8, 0), ends),
        ((false, 3, 9, 0), relay(AdministrativelyProhibited)),
        ((false, 3, 10, 0), relay(AdministrativelyProhibited)),
        ((false, 3, 11, 0), relay(NetUnreachable)),
        ((false, 3, 12, 0), relay(HostUnreachable)),
        ((false, 3, 13, 0), relay(AdministrativelyProhibited)),
        ((false, 3, 14, 0), ends),
        ((false, 3, 15, 0), ends),
        ((false, 3, 16, 0), ends),
        ((false, 4, 0, 0), advisory),
        ((false, 5, 1, 0), advisory),
        ((false, 11, 0, 0), relay(TimeExceededInTransit)),
        ((false, 11, 1, 0), ends),
        ((false, 12, 0, 9 << 24), relay(ParameterProblem { pointer: 9 })),
        ((false, 12, 1, 0), ends),
        ((false, 12, 2, 9 << 24), relay(ParameterProblem { pointer: 9 })),
        ((false, 0, 0, 0), None),
        ((false, 8, 0, 0), None),
        ((true, 1, 0, 0), relay(NetUnreachable)),
        ((true, 1, 1, 0), relay(AdministrativelyProhibited)),
        ((true, 1, 2, 0), ends),
        ((true, 1, 3, 0), relay(HostUnreachable)),
        ((true, 1, 4, 0), relay(PortUnreachable)),
        ((true, 1, 5, 0), relay(AdministrativelyProhibited)),
        ((true, 1, 6, 0), relay(AdministrativelyProhibited)),
        ((true, 1, 7, 0), ends),
        ((true, 2, 0, 1280), relay(PacketTooBig { mtu: 1280 })),
        ((true, 3, 0, 0), relay(TimeExceededInTransit)),
        ((true, 3, 1, 0), ends),
        ((true, 4, 0, 44), relay(ParameterProblem { pointer: 44 })),
        ((true, 4, 1, 6), relay(ProtocolUnreachable)),
        ((true, 4, 2, 44), relay(ParameterProblem { pointer: 44 })),
        ((true, 4, 3, 0), ends),
        ((true, 100, 0, 0), advisory),
        ((true, 129, 0, 0), None),
        ((true, 135, 0, 0), None),
    ];
    for &((v6, icmp_type, code, extra), expected) in cases {
        assert_eq!(
            RouterError::read(v6, icmp_type, code, extra, 0),
            expected,
            "v6={v6} type={icmp_type} code={code}"
        );
    }
}

// Correlation =========================================================================================================

#[skuld::test]
fn correlation_allocation_skips_those_in_use() {
    let mut in_flight = InFlight::new(false, 0);
    let query = echo(DST_V4, 0x1234, 7, b"ping");
    let mut registered: Vec<_> = (0..=u16::MAX).map(|_| in_flight.register(&query).unwrap()).collect();

    assert!(
        matches!(in_flight.register(&query), Err(PingerError::IdentifiersExhausted)),
        "with every identifier in flight there is none to give"
    );

    let freed = registered.swap_remove(40_000);
    assert_eq!(ident_of(&freed.message), 40_000);
    in_flight.remove(freed.tag);
    let next = in_flight.register(&query).unwrap();
    assert_eq!(
        ident_of(&next.message),
        40_000,
        "the counter passes every identifier in use"
    );
}

#[skuld::test]
fn a_closed_table_takes_no_query_and_ends_those_it_held() {
    let mut in_flight = InFlight::new(false, 0);
    let query = echo(DST_V4, 0x1234, 7, b"ping");
    let mut held = in_flight.register(&query).unwrap();

    in_flight.close(CloseReason::Cancelled);
    in_flight.close(CloseReason::ReaderStopped);

    assert_eq!(answer(&mut held.answer), Err(TryRecvError::Closed));
    assert!(
        matches!(in_flight.register(&query), Err(PingerError::Cancelled)),
        "the first reason to close stands"
    );
}

// Sockets =============================================================================================================

/// A socket in a raw ICMP (`v6 == false`) or ICMPv6 one's place, for what needs no raw socket: a UDP socket on the
/// family's loopback address, taking what arrives on `iface_index`. Its datagrams are what a test sends it.
fn stand_in(v6: bool, iface_index: u32, stop: CancellationToken) -> Arc<RawSocket> {
    let at = SocketAddr::new(loopback(v6), 0);
    let socket = Socket::new(Domain::for_address(at), Type::DGRAM, Some(Protocol::UDP)).unwrap();
    socket.bind(&SockAddr::from(at)).unwrap();
    Arc::new(RawSocket::over(socket, iface_index, v6, stop).unwrap())
}

fn loopback(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
}

/// The loopback interface's index, read from the route table rather than from a received datagram.
#[cfg(target_os = "windows")]
fn loopback_index(v6: bool) -> u32 {
    use windows::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;

    let address = SockAddr::from(SocketAddr::new(loopback(v6), 0));
    let mut index = 0;
    // SAFETY: `address` is a live socket address and `index` a live out-parameter.
    let status = unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &mut index) };
    assert_eq!(status, 0, "HARNESS: GetBestInterfaceEx({})", loopback(v6));
    index
}

/// The loopback interface's index, read by name rather than from a received datagram.
#[cfg(target_os = "macos")]
fn loopback_index(v6: bool) -> u32 {
    let _ = v6;
    // SAFETY: a NUL-terminated name.
    let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    assert_ne!(index, 0, "HARNESS: if_nametoindex(lo0)");
    index
}

/// Whether `raw`'s socket has `IP_DONTFRAGMENT` or `IPV6_DONTFRAG` set.
#[cfg(target_os = "windows")]
fn dont_fragment_set(raw: &RawSocket, v6: bool) -> bool {
    use std::os::windows::io::AsRawSocket;
    use windows::core::PSTR;
    use windows::Win32::Networking::WinSock::{
        getsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, IP_DONTFRAGMENT, SOCKET,
    };

    let (level, name) = if v6 {
        (IPPROTO_IPV6.0, IPV6_DONTFRAG)
    } else {
        (IPPROTO_IP.0, IP_DONTFRAGMENT)
    };
    let mut value = 0u32;
    let mut len = size_of::<u32>() as i32;
    let s = SOCKET(raw.socket.as_raw_socket() as usize);
    // SAFETY: `value` is a live DWORD and `len` its size.
    let status = unsafe { getsockopt(s, level, name, PSTR((&mut value as *mut u32).cast()), &mut len) };
    assert_eq!(status, 0, "HARNESS: getsockopt(don't fragment, v6 = {v6})");
    value != 0
}

/// Whether `raw`'s socket has `IP_DONTFRAG` or `IPV6_DONTFRAG` set.
#[cfg(target_os = "macos")]
fn dont_fragment_set(raw: &RawSocket, v6: bool) -> bool {
    use std::os::fd::AsRawFd;

    let (level, name) = if v6 {
        (libc::IPPROTO_IPV6, platform::IPV6_DONTFRAG)
    } else {
        (libc::IPPROTO_IP, libc::IP_DONTFRAG)
    };
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` is a live int and `len` its size.
    let status = unsafe {
        libc::getsockopt(
            raw.socket.as_raw_fd(),
            level,
            name,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    assert_eq!(status, 0, "HARNESS: getsockopt(don't fragment, v6 = {v6})");
    value != 0
}

/// What a test sends a stand-in so that it reads as `message` received by a raw socket of the family: an IPv4 raw
/// datagram carries its IP header, an IPv6 one does not.
fn as_raw_datagram(v6: bool, message: &[u8]) -> Vec<u8> {
    let mut datagram = if v6 {
        Vec::new()
    } else {
        [&[0x45][..], &[0; 19]].concat()
    };
    datagram.extend_from_slice(message);
    datagram
}

/// The OS error a failed open or send carries; panics on any other failure.
fn os_error(error: PingerError) -> io::Error {
    match error {
        PingerError::Io(error) => error,
        other => panic!("expected the OS's error, got {other:?}"),
    }
}

fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A send that fails ends only its own query: the socket, its reader and the other queries in flight on it go on.
#[skuld::test]
fn a_failed_send_ends_only_its_own_query() {
    current_thread().block_on(async {
        let cancel = CancellationToken::new();
        let pinger = BypassPinger::new(ANY_UPSTREAM, cancel.clone());
        // A UDP socket refuses to send to port 0, where a raw socket's sends are addressed: every send on it fails.
        let raw = stand_in(true, 0, pinger.cancel.child_token());
        let reader = tokio::spawn(read(raw.clone()));
        *lock(&pinger.v6) = Some(raw.clone());
        let held_query = echo(DST_V6, 1, 1, b"held");
        let held = lock(&raw.in_flight).register(&held_query).unwrap();
        let held_message = held.message.clone();
        let held = Pending {
            raw: raw.clone(),
            tag: held.tag,
            answer: held.answer,
        };

        let failed = os_error(
            pinger
                .send(&echo(DST_V6, 1, 2, b"fails"))
                .err()
                .expect("HARNESS: the send must fail"),
        );
        assert_ne!(failed.kind(), io::ErrorKind::WouldBlock, "HARNESS: not a full buffer");

        {
            let in_flight = lock(&raw.in_flight);
            assert_eq!(in_flight.closed, None, "the socket stays open");
            assert_eq!(
                in_flight.entries.keys().collect::<Vec<_>>(),
                [&held.tag],
                "only the failed query is forgotten"
            );
        }
        assert!(!raw.stop.is_cancelled(), "the reader goes on");
        assert!(
            Arc::ptr_eq(lock(&pinger.v6).as_ref().unwrap(), &raw),
            "the socket is kept"
        );

        lock(&raw.in_flight)
            .deliver(DST_V6, &reply_to(&held_query, &held_message))
            .unwrap();
        assert!(
            matches!(held.answer().await, Ok(IcmpAnswer::Reply { .. })),
            "the other query still completes"
        );
        cancel.cancel();
        reader.await.expect("the reader stops on cancellation");
    });
}

/// A Don't Fragment query refused as too large is answered as Packet Too Big, with the MTU read after the refusal, only
/// if that MTU is below its datagram: otherwise the read does not explain the refusal, and the error is returned.
#[skuld::test]
fn a_dont_fragment_query_is_answered_as_too_big_only_by_an_mtu_below_its_datagram() {
    for (dst, ip_header) in [(DST_V4, 20), (DST_V6, 40)] {
        let query = IcmpQuery {
            dont_fragment: true,
            ..echo(dst, 1, 1, b"big")
        };
        let size = u32::try_from(ip_header + query.message.len()).unwrap();
        let too_big = || io::Error::from_raw_os_error(platform::EMSGSIZE);

        let answer = answer_unsent(too_big(), &query, || Ok(size - 1)).expect("an MTU below the datagram");
        assert_eq!(
            answer,
            IcmpAnswer::Refused(Refusal::PacketTooBig { mtu: size - 1 }),
            "{dst}"
        );

        for mtu in [size, size + 1000] {
            let error = answer_unsent(too_big(), &query, || Ok(mtu))
                .expect_err("an MTU that holds the datagram does not explain the refusal");
            assert_eq!(
                os_error(error).raw_os_error(),
                Some(platform::EMSGSIZE),
                "{dst}, MTU {mtu}"
            );
        }

        let unreadable = answer_unsent(too_big(), &query, || Err(MtuReadError::NoRoute))
            .expect_err("a failure to read the MTU is returned");
        assert!(
            matches!(unreadable, PingerError::MtuUnreadable(MtuReadError::NoRoute)),
            "{dst}: {unreadable:?}"
        );
    }
}

/// A query the kernel may fragment was refused for another reason, which is returned without reading an MTU. A full
/// send buffer is silence either way.
#[skuld::test]
fn a_fragmentable_querys_emsgsize_is_returned_and_a_full_buffer_is_silence() {
    for dst in [DST_V4, DST_V6] {
        let fragmentable = echo(dst, 1, 1, b"big");
        let refused = answer_unsent(io::Error::from_raw_os_error(platform::EMSGSIZE), &fragmentable, || {
            panic!("the MTU is read only for a Don't Fragment query")
        })
        .expect_err("a fragmentable query's EMSGSIZE is returned");
        assert_eq!(os_error(refused).raw_os_error(), Some(platform::EMSGSIZE), "{dst}");

        for dont_fragment in [false, true] {
            let query = IcmpQuery {
                dont_fragment,
                ..echo(dst, 1, 2, b"full")
            };
            let answer = answer_unsent(io::ErrorKind::WouldBlock.into(), &query, || {
                panic!("a full buffer reads no MTU")
            })
            .expect("a full buffer");
            assert_eq!(answer, IcmpAnswer::Silence, "{dst}, Don't Fragment {dont_fragment}");
        }
    }
}

/// Each send refuses fragmentation as its query says, so the kernel never fragments what must leave whole, and
/// fragments what the host allowed.
#[skuld::test]
fn each_send_carries_its_querys_dont_fragment() {
    current_thread().block_on(async {
        for (v6, dst) in [(false, DST_V4), (true, DST_V6)] {
            let cancel = CancellationToken::new();
            let pinger = BypassPinger::new(ANY_UPSTREAM, cancel.clone());
            // A UDP socket refuses to send to port 0, where a raw socket's sends are addressed; the option is set
            // first.
            let raw = stand_in(v6, 0, pinger.cancel.child_token());
            *lock(if v6 { &pinger.v6 } else { &pinger.v4 }) = Some(raw.clone());

            for (seq, dont_fragment) in [(1, true), (2, false), (3, true)] {
                let query = IcmpQuery {
                    dont_fragment,
                    ..echo(dst, 1, seq, b"df")
                };
                let _ = pinger.send(&query);
                assert_eq!(dont_fragment_set(&raw, v6), dont_fragment, "{dst}: query {seq}");
            }
            cancel.cancel();
        }
    });
}

#[skuld::test]
fn a_query_registers_on_an_open_socket_and_never_on_a_closed_one() {
    current_thread().block_on(async {
        let open = stand_in(false, 0, CancellationToken::new());
        let mut slot = Some(open.clone());
        let (on, _) = register_in(&mut slot, &echo(DST_V4, 1, 1, b"a"), || {
            panic!("an open socket must be used, not replaced")
        })
        .unwrap();
        assert!(Arc::ptr_eq(&on, &open));

        // The reader closed the table before the query reached it.
        lock(&open.in_flight).close(CloseReason::ReaderStopped);
        let reopened = stand_in(false, 0, CancellationToken::new());
        let (on, registration) = register_in(&mut slot, &echo(DST_V4, 1, 2, b"b"), || Ok(reopened.clone()))
            .expect("a closed table must be replaced, not fail the query");
        assert!(Arc::ptr_eq(&on, &reopened));
        assert!(Arc::ptr_eq(slot.as_ref().unwrap(), &reopened));
        assert!(lock(&reopened.in_flight).entries.contains_key(&registration.tag));
    });
}

#[skuld::test]
fn cancellation_ends_a_query_as_cancelled() {
    current_thread().block_on(async {
        let cancel = CancellationToken::new();
        let raw = stand_in(false, 0, cancel.child_token());
        let reader = tokio::spawn(read(raw.clone()));
        let held = lock(&raw.in_flight).register(&echo(DST_V4, 1, 1, b"held")).unwrap();
        let held = Pending {
            raw: raw.clone(),
            tag: held.tag,
            answer: held.answer,
        };

        cancel.cancel();

        let ended = held.answer().await.expect_err("the held query must end");
        assert!(matches!(ended, PingerError::Cancelled), "in flight: {ended:?}");
        reader.await.expect("the reader stops");

        let pinger = BypassPinger::new(ANY_UPSTREAM, cancel.clone());
        let refused = pinger
            .send(&echo(DST_V4, 1, 2, b"late"))
            .err()
            .expect("a query after cancellation must be refused");
        assert!(matches!(refused, PingerError::Cancelled), "after: {refused:?}");
    });
}

// Receiving ===========================================================================================================

#[skuld::test]
fn a_received_datagram_is_read_as_its_icmp_message() {
    let mut with_options = build_icmp(DST_V4, UPSTREAM_V4, &echo(DST_V4, 1, 2, b"ping").message).unwrap();
    let message = with_options[20..].to_vec();
    // Grow the header by one 4-byte option word (four End of Option List bytes).
    with_options.splice(20..20, [0u8; 4]);
    with_options[0] = 0x46;
    let mut bad_ihl = with_options.clone();
    bad_ihl[0] = 0x44;

    /// What the datagram is, whether it is IPv6, its bytes, and the message read from it.
    type Case<'a> = (&'a str, bool, &'a [u8], Option<&'a [u8]>);
    let cases: [Case; 5] = [
        (
            "IPv4, past its header and options",
            false,
            &with_options,
            Some(&message),
        ),
        ("IPv4, a header length under 20", false, &bad_ihl, None),
        ("IPv4, cut short inside its header", false, &with_options[..22], None),
        ("IPv4, no header", false, &[], None),
        ("IPv6, which carries no header", true, &message, Some(&message)),
    ];
    for (what, v6, datagram, expected) in cases {
        assert_eq!(received_message(v6, datagram), expected, "{what}");
    }
}

// Arrival interface ===================================================================================================

/// The socket hears every interface, Hole's own TUN among them: only what arrives on the upstream interface reaches the
/// queries, and a datagram whose arrival the kernel did not report is dropped too.
#[skuld::test]
fn only_what_arrives_on_the_upstream_interface_reaches_the_queries() {
    current_thread().block_on(async {
        for (v6, dst) in [(false, DST_V4), (true, DST_V6)] {
            let raw = stand_in(v6, 7, CancellationToken::new());
            let query = echo(dst, 0x1234, 7, b"ping");
            let mut sent = lock(&raw.in_flight).register(&query).unwrap();
            let datagram = as_raw_datagram(v6, &reply_to(&query, &sent.message));
            let arriving = |arrival| Received {
                len: datagram.len(),
                from: Some(dst),
                arrival,
            };

            raw.take(&arriving(Some(8)), &datagram);
            raw.take(&arriving(None), &datagram);
            assert_eq!(
                answer(&mut sent.answer),
                Err(TryRecvError::Empty),
                "{dst}: another interface"
            );

            raw.take(&arriving(Some(7)), &datagram);
            assert!(
                matches!(answer(&mut sent.answer), Ok(IcmpAnswer::Reply { .. })),
                "{dst}: the upstream interface"
            );
        }
    });
}

/// The kernel's own report: a datagram over loopback is read with the loopback interface's index, and the reader
/// bound to that index answers a query with it.
#[skuld::test]
fn the_arrival_interface_is_read_from_the_kernel() {
    current_thread().block_on(async {
        for (v6, family) in [(false, "IPv4"), (true, "IPv6")] {
            let index = loopback_index(v6);
            let raw = stand_in(v6, index, CancellationToken::new());
            let to = raw.socket.local_addr().unwrap();
            let peer = tokio::net::UdpSocket::bind(SocketAddr::new(loopback(v6), 0))
                .await
                .unwrap();

            peer.send_to(b"probe", to).await.unwrap();
            let mut buf = [0u8; 64];
            let received = raw
                .socket
                .async_io(tokio::io::Interest::READABLE, || {
                    raw.arrival.recv(&raw.socket, &mut buf)
                })
                .await
                .unwrap();
            assert_eq!(received.arrival, Some(index), "{family}: the loopback interface");
            assert_eq!(received.from, Some(loopback(v6)), "{family}: the sender");
            assert_eq!(&buf[..received.len], b"probe", "{family}: the datagram");

            let reader = tokio::spawn(read(raw.clone()));
            let query = echo(loopback(v6), 0x1234, 7, b"ping");
            let registration = lock(&raw.in_flight).register(&query).unwrap();
            let datagram = as_raw_datagram(v6, &reply_to(&query, &registration.message));
            let pending = Pending {
                raw: raw.clone(),
                tag: registration.tag,
                answer: registration.answer,
            };
            peer.send_to(&datagram, to).await.unwrap();
            assert!(
                matches!(pending.answer().await, Ok(IcmpAnswer::Reply { .. })),
                "{family}: the reply reaches its query through the reader"
            );
            raw.stop.cancel();
            reader.await.unwrap();
        }
    });
}

/// The control-message walk reads `WSARecvMsg`'s buffer as the kernel wrote it, and a length that runs past the buffer
/// ends the walk instead of overflowing it.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_control_message_walk_stays_inside_its_buffer() {
    use windows::Win32::Networking::WinSock::{CMSGHDR, IPPROTO_IP, IP_PKTINFO};

    // ws2def.h: data and the next header both start at the next pointer-size boundary.
    let align = size_of::<usize>();
    let cmsg = |len: usize, kind: i32, data: &[u8]| {
        let mut bytes = len.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&IPPROTO_IP.0.to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.resize(size_of::<CMSGHDR>().next_multiple_of(align), 0);
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len().next_multiple_of(align), 0);
        bytes
    };
    let pktinfo = [&[127, 0, 0, 1][..], &7u32.to_ne_bytes()[..]].concat();
    let whole = size_of::<CMSGHDR>().next_multiple_of(align) + pktinfo.len();
    let other_kind = IP_PKTINFO + 1;

    let cases: [(&str, Vec<u8>, Option<u32>); 4] = [
        ("one pktinfo", cmsg(whole, IP_PKTINFO, &pktinfo), Some(7)),
        (
            "past another message",
            [cmsg(whole, other_kind, &pktinfo), cmsg(whole, IP_PKTINFO, &pktinfo)].concat(),
            Some(7),
        ),
        (
            "an unrelated length past the buffer",
            cmsg(usize::MAX, other_kind, &pktinfo),
            None,
        ),
        (
            "a pktinfo length past the buffer",
            cmsg(whole + 64, IP_PKTINFO, &pktinfo),
            None,
        ),
    ];
    for (what, control, expected) in cases {
        assert_eq!(platform::arrival_in(&control, false), expected, "{what}");
    }
}

// Discards ============================================================================================================

/// Asserts `log` is one DEBUG event that ends in `event`: its message and every field it carries.
fn assert_one_debug_event(log: &str, event: &str, what: &str) {
    let lines: Vec<&str> = log.lines().collect();
    let [line] = lines[..] else {
        panic!("{what}: expected one line, got {lines:?}");
    };
    assert!(line.contains(" DEBUG "), "{what}: {line}");
    assert!(
        line.ends_with(event),
        "{what}: expected it to end in {event:?}, got {line:?}"
    );
}

/// Each received message that answers no query is logged once, with why and what tells it from other programs' ICMP,
/// and with no address. One that answers its query is not logged.
#[skuld::test]
fn each_discarded_message_is_logged_once_without_an_address() {
    current_thread().block_on(async {
        let raw = stand_in(false, 7, CancellationToken::new());
        let take = |from: IpAddr, message: &[u8]| {
            let datagram = as_raw_datagram(false, message);
            let received = Received {
                len: datagram.len(),
                from: Some(from),
                arrival: Some(7),
            };
            garter::tracing_test::captured_at(tracing::Level::DEBUG, || raw.take(&received, &datagram))
        };
        let register = |seq| {
            let query = echo(DST_V4, 0x1234, seq, b"ping");
            let registration = lock(&raw.in_flight).register(&query).unwrap();
            let reply = reply_to(&query, &registration.message);
            (registration, reply)
        };

        let (mut sent, reply) = register(7);
        let ident = ident_of(&reply);
        let other = ident.wrapping_add(1);
        let mut other_ident = reply.clone();
        other_ident[4..6].copy_from_slice(&other.to_be_bytes());
        let mut other_data = reply.clone();
        other_data[8] ^= 1;
        let other_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
        let time_exceeded = [11, 0, 0, 0, 0, 0, 0, 0];
        let cases: [(IpAddr, Vec<u8>, String); 8] = [
            (DST_V4, reply[..6].to_vec(), "reason=Truncated icmp_type=0 len=6".into()),
            (
                DST_V4,
                sent.message.clone(),
                "reason=NoEmbeddedQuery icmp_type=8 len=12".into(),
            ),
            (
                ROUTER_V4,
                error_about([9, 0, 0, 0, 0, 0, 0, 0], DST_V4, &sent.message, 8),
                "reason=NotAnError icmp_type=9 len=36".into(),
            ),
            (
                ROUTER_V4,
                error_about(time_exceeded, DST_V4, &reply, 8),
                "reason=NotAboutAQuery icmp_type=11 len=36".into(),
            ),
            (
                DST_V4,
                other_ident,
                format!("reason=NoQueryInFlight icmp_type=0 len=12 identifier={other} sequence=7"),
            ),
            (
                DST_V4,
                other_data,
                format!("reason=CopiedDataMismatch icmp_type=0 len=12 identifier={ident} sequence=7"),
            ),
            (
                ROUTER_V4,
                error_about(time_exceeded, other_dst, &sent.message, 8),
                format!("reason=NoQueryInFlight icmp_type=11 len=36 identifier={ident} sequence=7"),
            ),
            (
                ROUTER_V4,
                error_about([5, 1, 0, 0, 0, 0, 0, 0], DST_V4, &sent.message, 8),
                format!("reason=Advisory icmp_type=5 len=36 identifier={ident} sequence=7"),
            ),
        ];
        for (from, message, fields) in cases {
            let event = format!("discarded a received ICMP message {fields}");
            assert_one_debug_event(&take(from, &message), &event, &fields);
        }

        assert_eq!(take(DST_V4, &reply), "", "the reply that answers its query");
        assert!(matches!(answer(&mut sent.answer), Ok(IcmpAnswer::Reply { .. })));
        assert_one_debug_event(
            &take(DST_V4, &reply),
            &format!("discarded a received ICMP message reason=AlreadyAnswered icmp_type=0 len=12 identifier={ident} sequence=7"),
            "a second reply",
        );

        let (registration, reply) = register(8);
        let ident = ident_of(&reply);
        drop(registration.answer);
        assert_one_debug_event(
            &take(DST_V4, &reply),
            &format!("discarded a received ICMP message reason=WaiterGone icmp_type=0 len=12 identifier={ident} sequence=8"),
            "a reply nobody waits for",
        );
    });
}

/// A query the send buffer refuses never leaves, and its answer reads like a remote's silence, so the refusal is logged.
#[skuld::test]
fn a_query_the_send_buffer_refuses_is_logged_without_its_destination() {
    let query = echo(DST_V4, 1, 2, b"full");
    let log = garter::tracing_test::captured_at(tracing::Level::DEBUG, || {
        answer_unsent(io::ErrorKind::WouldBlock.into(), &query, || {
            panic!("a full buffer reads no MTU")
        })
        .expect("a full buffer");
    });
    assert_one_debug_event(
        &log,
        "the send buffer is full; the ICMP query was not sent len=12",
        "a refused send",
    );
}

// Shutdown ============================================================================================================

#[skuld::test]
fn only_a_cancelled_pinger_ends_a_query_by_shutting_down() {
    assert!(PingerError::Cancelled.is_shutdown());
    assert!(!PingerError::NoCorrelation.is_shutdown());
    assert!(!PingerError::IdentifiersExhausted.is_shutdown());
    assert!(!PingerError::ReaderStopped.is_shutdown());
    assert!(!PingerError::Io(io::ErrorKind::PermissionDenied.into()).is_shutdown());
    assert!(!PingerError::MtuUnreadable(MtuReadError::NoRoute).is_shutdown());
}

/// A log line renders the failure with its `source()` chain, so each cause must be in it.
#[skuld::test]
fn a_failure_chains_its_cause() {
    use std::error::Error;

    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let cause = |error: &dyn Error| error.source().expect("a cause").to_string();

    assert_eq!(cause(&PingerError::Io(denied())), denied().to_string());

    let unreadable = PingerError::MtuUnreadable(denied().into());
    assert_eq!(cause(&unreadable), MtuReadError::Io(denied()).to_string());
    assert_eq!(cause(unreadable.source().unwrap()), denied().to_string());

    let no_route = || GatewayError::NoDefaultRoute;
    let unreadable = PingerError::MtuUnreadable(MtuReadError::Route(no_route()));
    assert_eq!(cause(unreadable.source().unwrap()), no_route().to_string());
}
