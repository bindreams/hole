//! Privileged-lane proof that [`BypassPinger`] works on the host.
//!
//! - A real interface carries the pinger's query out and a peer's reply and a router's error back in, over ICMP and
//!   ICMPv6: a test TUN stands in for the upstream interface, and the test plays the network behind it. This measures
//!   raw-socket send by interface binding, the TTL or hop limit it sets, the delivery of an inbound echo reply to the
//!   raw socket (on Windows through Windows Firewall, and again under the kill-switch cover), and the delivery of a
//!   router's ICMP error on macOS and its absence on Windows, with no internet involved.
//! - A query leaves by the upstream interface while a TUN holds the split routes (on Windows, also under the cover,
//!   which permits it by the sending program's App-ID).
//!
//! A failure here is a finding about the platform, not a flake: report it, do not weaken the assertion.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` filter matches `bypass_query_`. Renaming a test without
//! updating that filter silently drops it from the group.
//!
//! A real run creates test TUNs and routes, installs split routes that black-hole the host's other traffic for the few
//! seconds a test holds them, and (Windows) engages the real kill-switch cover.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet};
use tokio_util::sync::CancellationToken;

use super::{BypassPinger, SendOutcome};
use crate::device::{Assigned, Device, TunName};
use crate::engine::fragment::{fragment_to_mtu, icmp_protocol_of, Arrival, IcmpReassembler};
use crate::engine::icmp::{build_icmp_error, build_reply, classify_icmp, IcmpInbound};
use crate::engine::{IcmpAnswer, IcmpQuery, QueryKind, Refusal};
use crate::gateway::BypassUpstream;
use crate::routing::split_prefixes;
use crate::test_utils::{describe_output, OwnedRoute};
use crate::{GLOBAL_NET_STATE, TUN};

/// TEST-NET-1 (RFC 5737): routed by the default route, answered by no one.
const OFF_BOX: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The TTL and hop limit the queries leave with: neither OS's default, so the frame shows the pinger set it.
const QUERY_TTL: u8 = 33;
/// The external-event exception: the kernel may never write a sent query into the TUN.
const FRAME_BOUND: Duration = Duration::from_secs(10);

/// The network the test plays behind the TUN standing in for the upstream interface, in one family.
struct Behind {
    /// Routed into the TUN.
    prefix: &'static str,
    /// The remote the queries go to.
    peer: IpAddr,
    /// A router on the path to `peer`.
    router: IpAddr,
    /// The TUN's own address in this family: the source the kernel must pick for a query to `peer`.
    source: IpAddr,
    /// The family's Echo Reply type.
    echo_reply: u8,
    /// The family's Time Exceeded type.
    time_exceeded: u8,
    /// The family's Fragmentation Needed (RFC 1191) or Packet Too Big (RFC 4443) type and code.
    packet_too_big: (u8, u8),
}

/// TEST-NET-3 (RFC 5737).
const BEHIND_V4: Behind = Behind {
    prefix: "203.0.113.0/24",
    peer: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
    router: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)),
    source: IpAddr::V4(Ipv4Addr::new(10, 255, 237, 1)),
    echo_reply: 0,
    time_exceeded: 11,
    packet_too_big: (3, 4),
};

/// The documentation prefix (RFC 3849).
const BEHIND_V6: Behind = Behind {
    prefix: "2001:db8::/32",
    peer: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    router: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
    source: IpAddr::V6(Ipv6Addr::new(0xfd45, 0x1457, 0, 0, 0, 0, 0, 1)),
    echo_reply: 129,
    time_exceeded: 3,
    packet_too_big: (2, 0),
};

/// An echo request from the host to `dst`, identifier `0x1234`, carrying `payload`.
fn echo(dst: IpAddr, seq: u16, payload: &[u8]) -> IcmpQuery {
    let mut message = vec![if dst.is_ipv6() { 128 } else { 8 }, 0, 0, 0, 0x12, 0x34];
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(payload);
    IcmpQuery {
        // The pinger sends from the upstream interface's address, whatever the host's was.
        src: dst,
        dst,
        ttl: QUERY_TTL,
        dont_fragment: false,
        kind: QueryKind::Echo,
        message,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().expect("HARNESS: tokio runtime")
}

/// Removes a test adapter on every exit path (nothing to remove on macOS, whose utun dies with its descriptor).
struct RemoveAdapter(&'static str);

impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        crate::test_utils::adapter_cleanup::remove_adapter(self.0);
    }
}

/// A test TUN holding `ipv4`, and `ipv6` if given, through the production `Device::build`, and its interface alias.
/// `name` is the Windows adapter's (not `hole-tun*`, so it never collides with a bridge's); macOS assigns `utunN`.
fn open_tun(
    rt: &tokio::runtime::Runtime,
    name: &'static str,
    ipv4: &str,
    ipv6: Option<&str>,
) -> (tun::AsyncDevice, String) {
    #[cfg(target_os = "windows")]
    crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
    let device = rt
        .block_on(async {
            Device::build(|c| {
                c.tun_name = if cfg!(target_os = "macos") {
                    TunName::KernelAssigned
                } else {
                    TunName::Requested(name.into())
                };
                c.mtu = 1500;
                c.ipv4 = Some(ipv4.parse().expect("literal"));
                c.ipv6 = ipv6.map(|cidr| cidr.parse().expect("literal"));
            })
        })
        .unwrap_or_else(|e| panic!("HARNESS: Device::build({name}): {e}"));
    if ipv6.is_some() {
        assert_eq!(
            device.ipv6_assigned(),
            Some(Assigned::Address),
            "HARNESS: {name} must hold its IPv6 address"
        );
    }
    let alias = device.identity().alias().to_string();
    (device.into_inner().0, alias)
}

/// The IPv4 routes the bridge installs into the TUN on this platform, added through `alias`; asserts that the one
/// covering [`OFF_BOX`] wins its lookup.
fn add_split_routes_v4(alias: &str) -> Vec<OwnedRoute> {
    let prefixes: Vec<_> = split_prefixes().iter().filter(|prefix| !prefix.is_ipv6()).collect();
    let routes: Vec<_> = prefixes
        .iter()
        .map(|prefix| OwnedRoute::add(&prefix.to_string(), alias, None))
        .collect();
    let covering = prefixes
        .iter()
        .position(|prefix| prefix.net().contains(&IpAddr::V4(OFF_BOX)))
        .expect("the IPv4 splits cover every routable address");
    routes[covering].assert_wins_for(OFF_BOX.into());
    routes
}

// A real interface, both ways =========================================================================================

/// A peer's echo reply, arriving on a real interface, reaches the pinger bound to it; a router's Time Exceeded does
/// as [`after_time_exceeded`] says.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_reply_and_router_error_through_a_real_interface() {
    through_a_tun_standing_in_for_the_upstream(&BEHIND_V4, |_rt| ());
}

/// The same over ICMPv6.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_v6_reply_and_router_error_through_a_real_interface() {
    through_a_tun_standing_in_for_the_upstream(&BEHIND_V6, |_rt| ());
}

/// The same with the kill-switch cover engaged, naming another TUN: only the App-ID permit (here, this test binary's)
/// lets the query out of the pinger's interface, as it does the bridge's out of the real one.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_reply_and_router_error_with_the_cover_engaged() {
    through_a_tun_standing_in_for_the_upstream(&BEHIND_V4, |rt| {
        engage_cover_naming_another_tun(rt, "bypass_query_reply_and_router_error_with_the_cover_engaged")
    });
}

/// The same over ICMPv6.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_v6_reply_and_router_error_with_the_cover_engaged() {
    through_a_tun_standing_in_for_the_upstream(&BEHIND_V6, |rt| {
        engage_cover_naming_another_tun(rt, "bypass_query_v6_reply_and_router_error_with_the_cover_engaged")
    });
}

/// Engages the real kill-switch cover naming a second TUN, permitting this test binary by App-ID. Dropping the result
/// releases the cover, its escape record, then the TUN and its adapter.
#[cfg(target_os = "windows")]
fn engage_cover_naming_another_tun(rt: &tokio::runtime::Runtime, what: &'static str) -> impl Sized {
    use crate::routing::failclosed::{engage_lockdown, CoverLock, SystemLuidResolver};
    use crate::test_utils::{EscapeGuard, RecordSpec};

    use crate::test_utils::adapter_cleanup::open_adapter;

    // A plain adapter: `Device::build` would request the GUID the reply TUN already holds.
    let permitted_alias = "pinger-permit-tun";
    let remove = RemoveAdapter(permitted_alias);
    let permitted_tun = rt.block_on(async { open_adapter(permitted_alias, "10.255.236.1", "255.255.255.0") });
    let escape = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-pinger-privileged-reply-cover.txt",
        what,
    });
    let this_binary = std::env::current_exe().expect("HARNESS: current_exe");
    let cover = engage_lockdown(
        &CoverLock::acquire(escape.state_dir()),
        "1.1.1.1".parse().expect("literal"),
        permitted_alias,
        &SystemLuidResolver,
        &[this_binary],
        None,
        None,
    )
    .expect("HARNESS: engage the real lockdown cover");
    // A tuple drops its fields in order.
    (cover, escape, permitted_tun, remove)
}

/// Opens a TUN routing `behind.prefix`, holds what `engage` returns, and makes the TUN the pinger's upstream for
/// `behind`'s family and the real upstream for the other, so a query sent by the other family's interface misses the
/// TUN. The test reads each query the pinger sends off the TUN and writes the network's answer back in: an echo reply from
/// the peer, then for a second query a Time Exceeded from the router embedding it.
///
/// The reply completing the query shows the pinger read the upstream TUN as the reply's arrival interface. A decoy on
/// another interface would add nothing: the pinger dropping what arrives elsewhere, and the kernel reporting where a
/// datagram arrived, are shown by the unprivileged
/// `only_what_arrives_on_the_upstream_interface_reaches_the_queries` and `the_arrival_interface_is_read_from_the_kernel`.
fn through_a_tun_standing_in_for_the_upstream<G>(behind: &Behind, engage: impl FnOnce(&tokio::runtime::Runtime) -> G) {
    let rt = runtime();
    let elsewhere = crate::gateway::get_default_gateway_info()
        .expect("HARNESS: the default gateway")
        .interface_index;
    let _remove = RemoveAdapter("pinger-reply-tun");
    // Both families, as the bridge's TUN, holding `BEHIND_V4.source` and `BEHIND_V6.source`. `Device::build` creates
    // both addresses non-tentative, so the kernel can source a query from them as soon as it returns.
    let (tun, alias) = open_tun(&rt, "pinger-reply-tun", "10.255.237.1/24", Some("fd45:1457::1/64"));
    let route = OwnedRoute::add(behind.prefix, &alias, None);
    route.assert_wins_for(behind.peer);
    let iface_index = crate::gateway::interface_index_by_name(&alias)
        .unwrap_or_else(|e| panic!("HARNESS: the index of {alias}: {e}"));
    let held = engage(&rt);

    let upstream = match behind.peer {
        IpAddr::V4(_) => BypassUpstream {
            ipv4_index: Some(iface_index),
            ipv6_index: Some(elsewhere),
        },
        IpAddr::V6(_) => BypassUpstream {
            ipv4_index: Some(elsewhere),
            ipv6_index: Some(iface_index),
        },
    };
    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(upstream, cancel.clone());
    rt.block_on(async {
        let query = echo(behind.peer, 1, &rand::random::<[u8; 16]>());
        let (answer, ()) = tokio::join!(pinger.forward(&query), async {
            let sent = read_sent_query(&tun, &query, behind.source).await;
            let mut reply = sent.query.message.clone();
            reply[0] = behind.echo_reply;
            let packet = build_reply(&sent.frame, &reply).expect("HARNESS: frame the reply");
            tun.send(&packet).await.expect("HARNESS: write the reply into the TUN");
        });
        let answer = answer.expect("the pinger must send the echo and hear back");
        let IcmpAnswer::Reply { message } = answer else {
            panic!("the peer's reply, read as arriving on the upstream TUN, must answer the query, got {answer:?}");
        };
        assert_eq!(message[0], behind.echo_reply, "an echo reply");
        assert_eq!(
            message[4..],
            query.message[4..],
            "the host's identifier and sequence number, and the payload"
        );

        let query = echo(behind.peer, 2, &rand::random::<[u8; 16]>());
        let (answer, ()) = tokio::join!(pinger.forward(&query), async {
            let sent = read_sent_query(&tun, &query, behind.source).await;
            let packet = build_icmp_error(behind.router, &sent.frame, behind.time_exceeded, 0, 0)
                .expect("HARNESS: frame the Time Exceeded");
            tun.send(&packet)
                .await
                .expect("HARNESS: write the Time Exceeded into the TUN");
        });
        assert_eq!(
            answer.expect("the pinger must send the echo"),
            after_time_exceeded(behind.router),
            "the answer to a query a router's Time Exceeded ended"
        );
    });
    cancel.cancel();
    drop(held);
}

/// A query leaves with the host's Don't Fragment bit, and one too large for the upstream interface's MTU with the bit
/// set is refused as too big, carrying that MTU, rather than fragmented.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_with_the_hosts_dont_fragment_bit() {
    let rt = runtime();
    let _remove = RemoveAdapter("pinger-df-tun");
    let (tun, alias) = open_tun(&rt, "pinger-df-tun", "10.255.237.1/24", None);
    let route = OwnedRoute::add(BEHIND_V4.prefix, &alias, None);
    route.assert_wins_for(BEHIND_V4.peer);
    let iface_index = crate::gateway::interface_index_by_name(&alias)
        .unwrap_or_else(|e| panic!("HARNESS: the index of {alias}: {e}"));
    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(
        BypassUpstream {
            ipv4_index: Some(iface_index),
            ipv6_index: None,
        },
        cancel.clone(),
    );
    rt.block_on(async {
        for (seq, dont_fragment) in [(1, true), (2, false)] {
            let query = IcmpQuery {
                dont_fragment,
                ..echo(BEHIND_V4.peer, seq, &rand::random::<[u8; 16]>())
            };
            let _pending = pinger.send(&query).expect("the pinger must send the echo");
            let sent = read_sent_query(&tun, &query, BEHIND_V4.source).await;
            assert_eq!(
                sent.query.dont_fragment, dont_fragment,
                "query {seq}'s Don't Fragment bit"
            );
        }

        let oversized = IcmpQuery {
            dont_fragment: true,
            ..echo(BEHIND_V4.peer, 3, &[0x5a; 1600])
        };
        assert_eq!(
            pinger
                .forward(&oversized)
                .await
                .expect("the pinger must answer the query"),
            IcmpAnswer::Refused(Refusal::PacketTooBig { mtu: TUN_MTU }),
            "a Don't Fragment query past the interface's MTU"
        );
    });
    cancel.cancel();
}

/// An IPv6 query that must leave unfragmented, too large for the upstream interface's MTU, is refused as too big,
/// carrying that MTU; the same query allowed to be fragmented leaves in fragments.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_v6_leaves_unfragmented_only_when_it_must() {
    let rt = runtime();
    let _remove = RemoveAdapter("pinger-df6-tun");
    let (tun, alias) = open_tun(&rt, "pinger-df6-tun", "10.255.237.1/24", Some("fd45:1457::1/64"));
    let route = OwnedRoute::add(BEHIND_V6.prefix, &alias, None);
    route.assert_wins_for(BEHIND_V6.peer);
    let iface_index = crate::gateway::interface_index_by_name(&alias)
        .unwrap_or_else(|e| panic!("HARNESS: the index of {alias}: {e}"));
    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(
        BypassUpstream {
            ipv4_index: None,
            ipv6_index: Some(iface_index),
        },
        cancel.clone(),
    );
    rt.block_on(async {
        let oversized = IcmpQuery {
            dont_fragment: true,
            ..echo(BEHIND_V6.peer, 1, &[0x5a; 1600])
        };
        assert_eq!(
            pinger
                .forward(&oversized)
                .await
                .expect("the pinger must answer the query"),
            IcmpAnswer::Refused(Refusal::PacketTooBig { mtu: TUN_MTU }),
            "a query that must leave unfragmented, past the interface's MTU"
        );

        let query = IcmpQuery {
            dont_fragment: false,
            ..echo(BEHIND_V6.peer, 2, &[0xa5; 1600])
        };
        let _pending = pinger.send(&query).expect("the pinger must send the echo");
        assert_eq!(
            read_sent_datagram(&tun, &query).await.1,
            Arrival::Fragmented,
            "a query allowed to be fragmented leaves in fragments"
        );
    });
    cancel.cancel();
}

/// A query the host allows to be fragmented, larger than the 8192 bytes XNU reserves for a raw socket's sends, leaves
/// in fragments and gets its reply.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_larger_than_a_raw_sockets_default_send_buffer_gets_its_reply() {
    larger_than_the_default_send_buffer(&BEHIND_V4);
}

/// The same over ICMPv6.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_v6_larger_than_a_raw_sockets_default_send_buffer_gets_its_reply() {
    larger_than_the_default_send_buffer(&BEHIND_V6);
}

/// Sends an echo of [`LARGE_PAYLOAD`] bytes to `behind.peer`, reads its fragments off the TUN, and writes the peer's
/// reply back in fragments of the TUN's MTU.
///
/// Where a missing reply was lost, from the macOS counters it prints and the pinger's debug lines:
/// - the interface's input did not rise: before the kernel took it;
/// - fragments dropped: the kernel ran short of memory;
/// - bad checksum: the data was damaged;
/// - `the send buffer is full`: the query never left;
/// - `discarded a received ICMP message` with the query's identifier: in the pinger's matching, for `reason`. With
///   another identifier or none, it may be another program's ICMP;
/// - `dropped a datagram`: before the matching. The line carries no identifier, so it may be other traffic;
/// - echo reply counted, and neither of those lines is about it: the socket's receive buffer was full.
fn larger_than_the_default_send_buffer(behind: &Behind) {
    /// Past XNU's `rip_sendspace` (8192) by more than any header.
    const LARGE_PAYLOAD: usize = 9000;

    let rt = runtime();
    let _remove = RemoveAdapter("pinger-big-tun");
    let (tun, alias) = open_tun(&rt, "pinger-big-tun", "10.255.237.1/24", Some("fd45:1457::1/64"));
    let route = OwnedRoute::add(behind.prefix, &alias, None);
    route.assert_wins_for(behind.peer);
    let iface_index = crate::gateway::interface_index_by_name(&alias)
        .unwrap_or_else(|e| panic!("HARNESS: the index of {alias}: {e}"));
    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(upstream_of(behind, iface_index), cancel.clone());
    let (ip, icmp) = if behind.peer.is_ipv6() {
        ("ip6", "icmp6")
    } else {
        ("ip", "icmp")
    };
    let counters: [&[&str]; 3] = [
        &["-s", "-p", ip],
        &["-s", "-p", icmp],
        &["-I", &alias, "-n", "-b", "-d"],
    ];
    let _counters = CountersOfAFailure::from_now(&counters);
    rt.block_on(async {
        let seed = rand::random::<[u8; 32]>();
        let query = echo(behind.peer, 1, &seed.repeat(LARGE_PAYLOAD / 32));
        // Stays `None` if the query is not read off the TUN.
        let wire_identifier = std::cell::Cell::new(None);
        // Judged as soon as `forward` returns: a failed send leaves the other arm waiting for a query that never left.
        let answered = async {
            match pinger.forward(&query).await {
                Ok(IcmpAnswer::Reply { message }) => message,
                answer => panic!(
                    "the peer's reply must answer the query, got {answer:?}\n\
                     payload: {seed:02x?}, repeated; identifier on the wire: {:?}",
                    wire_identifier.get()
                ),
            }
        };
        let (message, ()) = tokio::join!(answered, async {
            let (datagram, arrival) = read_sent_datagram(&tun, &query).await;
            assert_eq!(arrival, Arrival::Fragmented, "the query leaves in fragments");
            let Some(IcmpInbound::Query(sent)) = classify_icmp(&datagram, arrival, None) else {
                unreachable!("read_sent_datagram returns a query");
            };
            wire_identifier.set(Some(u16::from_be_bytes([sent.message[4], sent.message[5]])));
            assert_sourced_from(&sent, behind.source);
            let mut reply = sent.message.clone();
            reply[0] = behind.echo_reply;
            let reply = build_reply(&datagram, &reply).expect("HARNESS: frame the reply");
            let mut next_id = 1;
            for fragment in fragment_to_mtu(reply, TUN_MTU as usize, &mut next_id) {
                tun.send(&fragment)
                    .await
                    .expect("HARNESS: write a fragment of the reply into the TUN");
            }
        });
        assert_eq!(message[0], behind.echo_reply, "an echo reply");
        assert_eq!(
            message[4..],
            query.message[4..],
            "the host's identifier and sequence number, and the payload"
        );
    });
    cancel.cancel();
}

/// The pinger's upstream: the TUN at `iface_index` for `behind`'s family, none for the other.
fn upstream_of(behind: &Behind, iface_index: u32) -> BypassUpstream {
    match behind.peer {
        IpAddr::V4(_) => BypassUpstream {
            ipv4_index: Some(iface_index),
            ipv6_index: None,
        },
        IpAddr::V6(_) => BypassUpstream {
            ipv4_index: None,
            ipv6_index: Some(iface_index),
        },
    }
}

/// Reads `tun` until the query the pinger sent for `query` is whole (other frames are the OS's own), and returns it,
/// reassembled, and how it arrived.
async fn read_sent_datagram(tun: &tun::AsyncDevice, query: &IcmpQuery) -> (Vec<u8>, Arrival) {
    let mut buf = vec![0u8; 1 << 16];
    let mut reassembler = IcmpReassembler::new();
    let read = async {
        loop {
            let n = tun.recv(&mut buf).await.expect("HARNESS: read the TUN");
            let frame = &buf[..n];
            if icmp_protocol_of(frame).is_none() {
                continue;
            }
            let Some((datagram, arrival)) = reassembler.accept(frame, std::time::Instant::now()) else {
                continue;
            };
            let Some(IcmpInbound::Query(sent)) = classify_icmp(&datagram, arrival, None) else {
                continue;
            };
            if sent.dst == query.dst && sent.message.get(8..) == query.message.get(8..) {
                return (datagram, arrival);
            }
        }
    };
    tokio::time::timeout(FRAME_BOUND, read)
        .await
        .unwrap_or_else(|_| panic!("the pinger's echo did not reach the TUN within {FRAME_BOUND:?}"))
}

/// Asserts that `sent`, read off the upstream TUN, has `source`, the upstream interface's own address, as its source.
fn assert_sourced_from(sent: &IcmpQuery, source: IpAddr) {
    assert_eq!(
        sent.src, source,
        "the kernel sources the query from the upstream interface's own address"
    );
}

/// The MTU of every test TUN.
const TUN_MTU: u32 = 1500;

// Evidence of a failure ===============================================================================================

/// On a panic, prints each `netstat` command's output as of construction and as of the failure.
struct CountersOfAFailure<'a> {
    commands: &'a [&'a [&'a str]],
    before: String,
}

impl<'a> CountersOfAFailure<'a> {
    fn from_now(commands: &'a [&'a [&'a str]]) -> Self {
        Self {
            commands,
            before: netstat_reports(commands),
        }
    }
}

impl Drop for CountersOfAFailure<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "counters before:\n{}counters at the failure:\n{}",
                self.before,
                netstat_reports(self.commands)
            );
        }
    }
}

/// What `netstat` prints for each of `commands`, on stdout and stderr, or why it did not run. Never panics, so it
/// cannot replace the failure it documents. Empty on Windows.
fn netstat_reports(commands: &[&[&str]]) -> String {
    if cfg!(target_os = "windows") {
        return String::new();
    }
    commands
        .iter()
        .map(|args| {
            let report = match std::process::Command::new("netstat").args(*args).output() {
                Ok(out) if out.status.success() => {
                    let mut report = String::from_utf8_lossy(&out.stdout).into_owned();
                    // A statistics read that fails warns and exits 0.
                    if !out.stderr.is_empty() {
                        report.push_str(&format!("stderr: {}", String::from_utf8_lossy(&out.stderr)));
                    }
                    report
                }
                Ok(out) => describe_output(&out),
                Err(e) => format!("failed to spawn netstat: {e}"),
            };
            format!("$ netstat {}\n{report}\n", args.join(" "))
        })
        .collect()
}

// A path MTU below the interface's ====================================================================================

/// What the kernel does with a Don't Fragment query that fits the upstream interface but not a path MTU a router
/// reported for its destination, and the pinger's answer to it: [`KERNEL_REFUSES_AT_PATH_MTU`].
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_over_a_reported_path_mtu_is_refused_locally_on_windows_and_sent_on_macos() {
    after_a_routers_packet_too_big(&BEHIND_V4);
}

/// The same over ICMPv6.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_v6_over_a_reported_path_mtu_is_refused_locally_on_windows_and_sent_on_macos() {
    after_a_routers_packet_too_big(&BEHIND_V6);
}

/// Sends a Don't Fragment query sized between [`PATH_MTU`] and the TUN's MTU, and plays a router that answers it with
/// a Fragmentation Needed or Packet Too Big carrying [`PATH_MTU`], then the peer's reply, and waits until the kernel
/// has taken in the router's error ([`kernel_took_in_path_mtu`]). Then sends a second such query, which the platform
/// must refuse locally, answered with [`PATH_MTU`], or send, and the peer's reply answers it
/// ([`KERNEL_REFUSES_AT_PATH_MTU`]).
fn after_a_routers_packet_too_big(behind: &Behind) {
    /// The path MTU the router reports: IPv6's minimum is 1280 (RFC 8200 §5).
    const PATH_MTU: u32 = 1400;
    /// Puts each query between [`PATH_MTU`] and the TUN's MTU, in either family.
    const PAYLOAD: usize = 1420;

    let rt = runtime();
    let _remove = RemoveAdapter("pinger-pmtu-tun");
    let (tun, alias) = open_tun(&rt, "pinger-pmtu-tun", "10.255.237.1/24", Some("fd45:1457::1/64"));
    let route = OwnedRoute::add(behind.prefix, &alias, None);
    route.assert_wins_for(behind.peer);
    let iface_index = crate::gateway::interface_index_by_name(&alias)
        .unwrap_or_else(|e| panic!("HARNESS: the index of {alias}: {e}"));
    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(upstream_of(behind, iface_index), cancel.clone());
    let family = if behind.peer.is_ipv6() { "IPv6" } else { "IPv4" };
    rt.block_on(async {
        let first = IcmpQuery {
            dont_fragment: true,
            ..echo(behind.peer, 1, &[0x5a; PAYLOAD])
        };
        let (answer, ()) = tokio::join!(pinger.forward(&first), async {
            let sent = read_sent_query(&tun, &first, behind.source).await;
            assert!(sent.query.dont_fragment, "the first query leaves unfragmented");
            let (icmp_type, code) = behind.packet_too_big;
            let too_big = build_icmp_error(behind.router, &sent.frame, icmp_type, code, PATH_MTU)
                .expect("HARNESS: frame the router's error");
            tun.send(&too_big)
                .await
                .expect("HARNESS: write the router's error into the TUN");
            let mut reply = sent.query.message.clone();
            reply[0] = behind.echo_reply;
            let reply = build_reply(&sent.frame, &reply).expect("HARNESS: frame the reply");
            tun.send(&reply).await.expect("HARNESS: write the reply into the TUN");
        });
        let answer = answer.expect("the pinger must send the first query");
        match relayed_packet_too_big(behind.router, PATH_MTU) {
            Some(relayed) => assert_eq!(answer, relayed, "the router's error arrives before the reply"),
            None => assert!(
                matches!(answer, IcmpAnswer::Reply { .. }),
                "the peer's reply answers the query, got {answer:?}"
            ),
        }

        kernel_took_in_path_mtu(behind.source, behind.peer, iface_index, PATH_MTU).await;

        let second = IcmpQuery {
            dont_fragment: true,
            ..echo(behind.peer, 2, &[0xa5; PAYLOAD])
        };
        let outcome = pinger.send(&second).expect("the pinger must take the second query");
        assert_eq!(
            matches!(outcome, SendOutcome::Answered(_)),
            KERNEL_REFUSES_AT_PATH_MTU,
            "{family}: measured: the kernel {} the second query; this platform {}",
            if matches!(outcome, SendOutcome::Answered(_)) {
                "refused"
            } else {
                "sent"
            },
            if KERNEL_REFUSES_AT_PATH_MTU {
                "must refuse it locally"
            } else {
                "must send it"
            },
        );
        match outcome {
            SendOutcome::Answered(answer) => {
                assert_eq!(
                    answer,
                    IcmpAnswer::Refused(Refusal::PacketTooBig { mtu: PATH_MTU }),
                    "a query the kernel refused as too big for the path is answered with the path's MTU"
                );
            }
            SendOutcome::Sent(pending) => {
                let (answer, ()) = tokio::join!(pending.answer(), async {
                    let sent = read_sent_query(&tun, &second, behind.source).await;
                    let mut reply = sent.query.message.clone();
                    reply[0] = behind.echo_reply;
                    let reply = build_reply(&sent.frame, &reply).expect("HARNESS: frame the reply");
                    tun.send(&reply).await.expect("HARNESS: write the reply into the TUN");
                });
                let answer = answer.expect("the pinger must hear back");
                assert!(
                    matches!(answer, IcmpAnswer::Reply { .. }),
                    "a query that left is answered by the peer's reply, got {answer:?}"
                );
            }
        }
    });
    cancel.cancel();
}

/// Whether the kernel refuses a Don't Fragment query above a path MTU a router reported: Windows does, at the cached
/// path MTU; macOS sends it and refuses only above the interface's MTU.
#[cfg(target_os = "windows")]
const KERNEL_REFUSES_AT_PATH_MTU: bool = true;
/// Whether the kernel refuses a Don't Fragment query above a path MTU a router reported: Windows does, at the cached
/// path MTU; macOS sends it and refuses only above the interface's MTU.
#[cfg(target_os = "macos")]
const KERNEL_REFUSES_AT_PATH_MTU: bool = false;

/// The router's Packet Too Big for `mtu`, relayed from `router`: XNU hands it to a raw ICMP socket.
#[cfg(target_os = "macos")]
fn relayed_packet_too_big(router: IpAddr, mtu: u32) -> Option<IcmpAnswer> {
    Some(IcmpAnswer::Relayed {
        from: router,
        error: crate::engine::RemoteError::PacketTooBig { mtu },
    })
}

/// Nothing: Windows hands a raw ICMP socket no ICMP error message.
#[cfg(target_os = "windows")]
fn relayed_packet_too_big(_router: IpAddr, _mtu: u32) -> Option<IcmpAnswer> {
    None
}

/// Nothing to wait for: XNU relays the router's error to the raw socket only after taking it in, and the first query's
/// answer was that relay.
#[cfg(target_os = "macos")]
async fn kernel_took_in_path_mtu(_src: IpAddr, _dst: IpAddr, _iface_index: u32, _mtu: u32) {}

/// Waits until the kernel's path table holds `mtu` for `dst` from `src` on the interface at `iface_index`. Windows
/// offers no notification of a path MTU change, so this re-reads the table; `GetIpPathEntry` does not find the entry
/// the table lists. Windows may never take in the router's error, so `PATH_ENTRY_FAILURE_BOUND` is the failure bound
/// that says so.
#[cfg(target_os = "windows")]
async fn kernel_took_in_path_mtu(src: IpAddr, dst: IpAddr, iface_index: u32, mtu: u32) {
    /// The external-event exception: the kernel may never record the router's error.
    const PATH_ENTRY_FAILURE_BOUND: std::time::Duration = std::time::Duration::from_secs(30);
    let wanted = crate::net::metric::PathEntry {
        interface_index: iface_index,
        mtu,
        source: Some(src),
    };
    let started = std::time::Instant::now();
    loop {
        let entries = crate::net::metric::path_entries(dst).expect("HARNESS: read the path table");
        if entries.contains(&wanted) {
            return;
        }
        assert!(
            started.elapsed() < PATH_ENTRY_FAILURE_BOUND,
            "[path-mtu] Windows recorded no path MTU {mtu} for {dst} within {PATH_ENTRY_FAILURE_BOUND:?} of a router's \
             error arriving on this interface (index {iface_index}). Every path entry for {dst}: {entries:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// What the pinger answers a query that `router`'s Time Exceeded ended: the error, relayed from `router`.
#[cfg(target_os = "macos")]
fn after_time_exceeded(router: IpAddr) -> IcmpAnswer {
    IcmpAnswer::Relayed {
        from: router,
        error: crate::engine::RemoteError::TimeExceededInTransit,
    }
}

/// What the pinger answers a query that `router`'s Time Exceeded ended: nothing once the query's failure bound has
/// passed. Windows hands a raw ICMP socket no ICMP error message, so the error never reaches the pinger.
#[cfg(target_os = "windows")]
fn after_time_exceeded(_router: IpAddr) -> IcmpAnswer {
    IcmpAnswer::Silence
}

/// A query as the pinger's kernel wrote it into the TUN.
struct SentQuery {
    frame: Vec<u8>,
    query: IcmpQuery,
}

/// Reads `tun` until the echo the pinger sent for `query` arrives (other frames are the OS's own), and asserts it is
/// `query` under the pinger's own identifier: the host's sequence number and payload, the TTL or hop limit, and a valid
/// checksum (on ICMPv6, the kernel's), sent from `source`.
async fn read_sent_query(tun: &tun::AsyncDevice, query: &IcmpQuery, source: IpAddr) -> SentQuery {
    let mut buf = vec![0u8; 1 << 16];
    let read = async {
        loop {
            let n = tun.recv(&mut buf).await.expect("HARNESS: read the TUN");
            let frame = &buf[..n];
            let Some(IcmpInbound::Query(sent)) = classify_icmp(frame, Arrival::Unfragmented, None) else {
                continue;
            };
            let is_ours = sent.dst == query.dst
                && sent.message[0] == query.message[0]
                && sent.message.get(8..) == query.message.get(8..);
            if is_ours {
                return SentQuery {
                    frame: frame.to_vec(),
                    query: sent,
                };
            }
        }
    };
    let sent = tokio::time::timeout(FRAME_BOUND, read)
        .await
        .unwrap_or_else(|_| panic!("the pinger's echo did not reach the TUN within {FRAME_BOUND:?}"));
    assert_sourced_from(&sent.query, source);
    assert_eq!(sent.query.ttl, QUERY_TTL, "the query leaves with the host's TTL");
    assert_eq!(
        sent.query.message[6..8],
        query.message[6..8],
        "the host's sequence number"
    );
    let checksum_valid = match (sent.query.src, sent.query.dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => Icmpv4Packet::new_checked(&sent.query.message[..])
            .expect("an ICMP header")
            .verify_checksum(),
        (IpAddr::V6(src), IpAddr::V6(dst)) => Icmpv6Packet::new_checked(&sent.query.message[..])
            .expect("an ICMPv6 header")
            .verify_checksum(&src, &dst),
        (src, dst) => unreachable!("classify_icmp reads one family: {src} -> {dst}"),
    };
    assert!(checksum_valid, "the sent query's checksum");
    sent
}

// Windows =============================================================================================================

/// The query leaves by the upstream NIC although the split routes send its destination into the TUN.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_by_the_upstream_nic() {
    windows_leaves_by_the_upstream_nic(false);
}

/// The same, with the kill-switch cover engaged: its App-ID permit (here, this test binary's) lets the raw socket's
/// query out.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_with_the_cover_engaged() {
    windows_leaves_by_the_upstream_nic(true);
}

/// Sends an echo to [`OFF_BOX`] through the pinger, then a UDP tail into the TUN, and asserts the echo was captured on
/// the NICs and did not reach the TUN ahead of the tail. Both sends are routed when they are made, so a tail read off
/// the TUN means the echo's route was taken already.
#[cfg(target_os = "windows")]
fn windows_leaves_by_the_upstream_nic(engage_cover: bool) {
    use crate::routing::failclosed::{engage_lockdown, CoverLock, SystemLuidResolver};
    use crate::test_utils::{capture_contains_nonce, capture_window, nonce, EscapeGuard, RecordSpec};

    let rt = runtime();
    // Read before the split routes shadow the default route.
    let gateway = crate::gateway::get_default_gateway_info().expect("HARNESS: the default gateway");
    let _remove_adapter = RemoveAdapter("pinger-test-tun");
    let (tun, alias) = open_tun(&rt, "pinger-test-tun", "10.255.239.1/24", None);
    let _routes = add_split_routes_v4(&alias);

    let escape = engage_cover.then(|| {
        EscapeGuard::with_temp_dir(&RecordSpec {
            file_name: "hole-pinger-privileged-cover.txt",
            what: "bypass_query_leaves_with_the_cover_engaged",
        })
    });
    let cover = escape.as_ref().map(|escape| {
        let this_binary = std::env::current_exe().expect("HARNESS: current_exe");
        engage_lockdown(
            &CoverLock::acquire(escape.state_dir()),
            "1.1.1.1".parse().expect("literal"),
            &alias,
            &SystemLuidResolver,
            &[this_binary],
            None,
            None,
        )
        .expect("HARNESS: engage the real lockdown cover")
    });

    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(
        BypassUpstream {
            ipv4_index: Some(gateway.interface_index),
            ipv6_index: None,
        },
        cancel.clone(),
    );
    let (probe, tail) = (nonce(), nonce());
    let dir = tempfile::tempdir().expect("HARNESS: tempdir for the capture");
    let mut sent = None;
    let mut on_tun = None;
    let pcap = capture_window(dir.path(), "ICMP", "bypass-query", || {
        rt.block_on(async {
            sent = Some(
                pinger
                    .send(&echo(OFF_BOX.into(), 1, &probe))
                    .map(|outcome| matches!(outcome, SendOutcome::Sent(_))),
            );
            on_tun = Some(read_tun_until_tail(&tun, probe, tail).await);
        });
    });
    drop(cover);
    cancel.cancel();

    assert!(
        sent.expect("the capture ran its body").expect("the echo must be sent"),
        "the socket's send buffer must take the echo"
    );
    assert!(
        !on_tun.expect("the capture ran its body"),
        "the echo must not reach the TUN that holds the split routes"
    );
    assert!(
        capture_contains_nonce(&pcap, probe),
        "the echo must leave by a NIC: its payload is not in the capture"
    );
}

/// Sends `tail` in a UDP datagram routed into `tun`, then reads `tun` until it arrives; whether a frame carrying
/// `probe` came first.
#[cfg(target_os = "windows")]
async fn read_tun_until_tail(tun: &tun::AsyncDevice, probe: [u8; 16], tail: [u8; 16]) -> bool {
    // The external-event exception: the kernel may never route the tail into the TUN.
    const TAIL_BOUND: Duration = Duration::from_secs(10);
    let contains = |frame: &[u8], nonce: [u8; 16]| frame.windows(16).any(|w| w == nonce);
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .expect("HARNESS: bind the tail socket");
    socket
        .send_to(&tail, (Ipv4Addr::new(192, 0, 2, 2), 9))
        .await
        .expect("HARNESS: send the tail into the TUN");
    let mut probe_seen = false;
    let mut buf = vec![0u8; 1 << 16];
    let read = async {
        loop {
            let n = tun.recv(&mut buf).await.expect("HARNESS: read the TUN");
            probe_seen |= contains(&buf[..n], probe);
            if contains(&buf[..n], tail) {
                return;
            }
        }
    };
    tokio::time::timeout(TAIL_BOUND, read)
        .await
        .unwrap_or_else(|_| panic!("HARNESS: the tail did not reach the TUN within {TAIL_BOUND:?}"));
    probe_seen
}

// macOS ===============================================================================================================

/// The query leaves by the upstream interface although the split routes send its destination into the TUN: `tcpdump`
/// on the upstream interface sees it.
///
/// Reading the counters a failed send prints: "no route" rose, the default route was missing; ARP drops rose, the
/// route to the gateway was being replaced; policy drops rose, macOS refused the packet by policy.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_by_the_upstream_interface() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};
    use std::sync::mpsc::RecvTimeoutError;

    use crate::test_utils::lookup_route;

    // The external-event exception: the kernel may never send the echo out of the interface.
    const CAPTURE_BOUND: Duration = Duration::from_secs(10);

    let rt = runtime();
    // Read before the split routes shadow the default route.
    let gateway = crate::gateway::get_default_gateway_info().expect("HARNESS: the default gateway");
    // A default route scoped to the interface would answer the bound socket's lookup before the splits are consulted.
    let hidden = crate::test_utils::hide_scoped_defaults(&gateway.interface_name);
    let (_tun, alias) = open_tun(&rt, "pinger-test-tun", "10.255.239.1/24", None);
    let routes = add_split_routes_v4(&alias);

    let mut tcpdump = Tcpdump(
        Command::new("tcpdump")
            .args(["-i", &gateway.interface_name, "-n", "-U", "-w", "-", "icmp"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("HARNESS: tcpdump is the measurement apparatus and must be present"),
    );
    // It is capturing once it says it listens; it says nothing more before exiting on failure.
    let mut stderr = BufReader::new(tcpdump.0.stderr.take().expect("piped"));
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        let read = stderr.read_line(&mut line).expect("HARNESS: read tcpdump's stderr");
        assert_ne!(read, 0, "HARNESS: tcpdump exited before listening");
    }
    let mut stdout = tcpdump.0.stdout.take().expect("piped");
    let (chunks_tx, chunks) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = stdout.read(&mut buf) {
            if chunks_tx.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    });

    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(
        BypassUpstream {
            ipv4_index: Some(gateway.interface_index),
            ipv6_index: None,
        },
        cancel.clone(),
    );
    let probe = rand::random::<[u8; 16]>();
    let counters: [&[&str]; 2] = [&["-s", "-p", "ip"], &["-s", "-p", "arp"]];
    let _counters = CountersOfAFailure::from_now(&counters);
    let sent = rt.block_on(async {
        pinger
            .send(&echo(OFF_BOX.into(), 1, &probe))
            .map(|outcome| matches!(outcome, SendOutcome::Sent(_)))
    });
    // Read now: with the split routes in place, before the capture wait lets the host's state change.
    let sent = sent.unwrap_or_else(|error| {
        // Logged first, to stamp the time.
        tracing::error!(?error, "the bypass echo's send failed");
        let table = netstat_reports(&[&["-rn", "-f", "inet"]]);
        let scoped = lookup_route(OFF_BOX.into(), Some(&gateway.interface_name));
        let unscoped = lookup_route(OFF_BOX.into(), None);
        panic!(
            "the echo must be sent: {error:?}\n\
             {table}\n\
             lookup of {OFF_BOX} scoped to {}: {scoped:?}\n\
             lookup of {OFF_BOX} unscoped: {unscoped:?}",
            gateway.interface_name
        )
    });
    assert!(sent, "the socket's send buffer must take the echo");

    let mut captured = Vec::new();
    let seen = loop {
        if captured.windows(16).any(|w| w == probe) {
            break Ok(());
        }
        match chunks.recv_timeout(CAPTURE_BOUND) {
            Ok(chunk) => captured.extend_from_slice(&chunk),
            Err(RecvTimeoutError::Timeout) => break Err(format!("tcpdump did not see it within {CAPTURE_BOUND:?}")),
            Err(RecvTimeoutError::Disconnected) => {
                // Ends the wait below if it was only its stdout that failed.
                let _ = tcpdump.0.kill();
                let status = tcpdump.0.wait().expect("HARNESS: reap tcpdump");
                let mut said = String::new();
                let read = stderr.read_to_string(&mut said);
                break Err(format!("tcpdump's output ended: {status}; stderr ({read:?}): {said:?}"));
            }
        }
    };
    let still_hidden = hidden.assert_still_hidden(OFF_BOX.into());
    drop(tcpdump);
    drop(routes);
    drop(hidden);
    cancel.cancel();

    if let Err(why) = still_hidden {
        panic!("{why}");
    }

    if let Err(why) = seen {
        panic!("the echo must leave by {}: {why}", gateway.interface_name);
    }
}

/// Stops `tcpdump` on every exit path.
#[cfg(target_os = "macos")]
struct Tcpdump(std::process::Child);

#[cfg(target_os = "macos")]
impl Drop for Tcpdump {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
