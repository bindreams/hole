//! Privileged-lane proof that [`BypassPinger`] works on the host.
//!
//! - A real interface carries the pinger's query out and a peer's reply and a router's error back in: a test TUN stands
//!   in for the upstream interface, and the test plays the network behind it. This measures raw-socket send by
//!   interface binding, the TTL it sets, and the delivery of an inbound echo reply and ICMP error to the raw socket
//!   (on Windows through Windows Firewall, and again under the kill-switch cover), with no internet involved.
//! - A query leaves by the upstream interface while a TUN holds the split routes (on Windows, also under the cover,
//!   which permits it by the sending program's App-ID).
//!
//! The pinger's design rests on what these measure. A failure here is a finding about the platform, not a flake: report
//! it, do not weaken the assertion.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` filter matches `bypass_query_`. Renaming a test without
//! updating that filter silently drops it from the group.
//!
//! A real run creates test TUNs and routes, installs split routes that black-hole the host's other traffic for the few
//! seconds a test holds them, and (Windows) engages the real kill-switch cover twice.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use smoltcp::wire::Icmpv4Packet;
use tokio_util::sync::CancellationToken;

use super::BypassPinger;
use crate::device::{Device, TunName};
use crate::engine::icmp::build_icmp;
use crate::engine::{IcmpAnswer, IcmpQuery, QueryKind, RemoteError};
use crate::test_utils::OwnedRoute;
use crate::{GLOBAL_NET_STATE, TUN};

/// TEST-NET-1 (RFC 5737): routed by the default route, answered by no one.
const OFF_BOX: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The split routes the bridge installs into the TUN for IPv4.
const SPLIT_ROUTES_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
/// TEST-NET-3 (RFC 5737), routed into the TUN standing in for the upstream interface.
const PEER_NET: &str = "203.0.113.0/24";
/// The remote the queries go to.
const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
/// A router on the path to [`PEER`].
const ROUTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 3);
/// The TTL the queries leave with: neither OS's default, so the frame shows the pinger set it.
const QUERY_TTL: u8 = 33;
/// The external-event exception: the kernel may never write a sent query into the TUN.
const FRAME_BOUND: Duration = Duration::from_secs(10);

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

/// A test TUN holding `cidr`, through the production `Device::build`, and its interface alias. `name` is the Windows
/// adapter's (not `hole-tun*`, so it never collides with a bridge's); macOS assigns `utunN`.
fn open_tun(rt: &tokio::runtime::Runtime, name: &'static str, cidr: &str) -> (tun::AsyncDevice, String) {
    let device = rt
        .block_on(async {
            Device::build(|c| {
                c.tun_name = if cfg!(target_os = "macos") {
                    TunName::KernelAssigned
                } else {
                    TunName::Requested(name.into())
                };
                c.mtu = 1500;
                c.ipv4 = Some(cidr.parse().expect("literal"));
            })
        })
        .unwrap_or_else(|e| panic!("HARNESS: Device::build({name}): {e}"));
    let alias = device.identity().alias().to_string();
    (device.into_inner().0, alias)
}

// A real interface, both ways =========================================================================================

/// A peer's echo reply and a router's Time Exceeded, arriving on a real interface, reach the pinger bound to it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_reply_and_router_error_reach_the_pinger_through_a_real_interface() {
    through_a_tun_standing_in_for_the_upstream(|_rt| ());
}

/// The same with the kill-switch cover engaged, naming another TUN: only the App-ID permit (here, this test binary's)
/// lets the query out of the pinger's interface, as it does the bridge's out of the real one.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_reply_and_router_error_reach_the_pinger_with_the_cover_engaged() {
    use crate::routing::failclosed::{engage_lockdown, CoverLock, SystemLuidResolver};
    use crate::test_utils::{EscapeGuard, RecordSpec};

    through_a_tun_standing_in_for_the_upstream(|rt| {
        let remove = RemoveAdapter("pinger-permit-tun");
        let (permitted_tun, permitted_alias) = open_tun(rt, "pinger-permit-tun", "10.255.236.1/24");
        let escape = EscapeGuard::with_temp_dir(&RecordSpec {
            file_name: "hole-pinger-privileged-reply-cover.txt",
            what: "bypass_query_reply_and_router_error_reach_the_pinger_with_the_cover_engaged",
        });
        let this_binary = std::env::current_exe().expect("HARNESS: current_exe");
        let cover = engage_lockdown(
            &CoverLock::acquire(escape.state_dir()),
            "1.1.1.1".parse().expect("literal"),
            &permitted_alias,
            &SystemLuidResolver,
            &[this_binary],
            None,
        )
        .expect("HARNESS: engage the real lockdown cover");
        // Dropped in this order: the cover, its escape, then the permitted TUN and its adapter.
        (cover, escape, permitted_tun, remove)
    });
}

/// Opens a TUN routing [`PEER_NET`], holds what `engage` returns, and binds a pinger to the TUN as its upstream. The
/// test reads each query the pinger sends off the TUN and writes the network's answer back in: an echo reply from
/// [`PEER`], then for a second query a Time Exceeded from [`ROUTER`] embedding it.
fn through_a_tun_standing_in_for_the_upstream<G>(engage: impl FnOnce(&tokio::runtime::Runtime) -> G) {
    let rt = runtime();
    let _remove = RemoveAdapter("pinger-reply-tun");
    let (tun, alias) = open_tun(&rt, "pinger-reply-tun", "10.255.237.1/24");
    let route = OwnedRoute::add(PEER_NET, &alias, None);
    route.assert_wins_for(PEER.into());
    let iface_index = crate::gateway::interface_index_by_name(&alias)
        .unwrap_or_else(|e| panic!("HARNESS: the index of {alias}: {e}"));
    let held = engage(&rt);

    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(iface_index, cancel.clone());
    rt.block_on(async {
        let query = echo(PEER.into(), 1, &rand::random::<[u8; 16]>());
        let (answer, ()) = tokio::join!(pinger.forward(&query), async {
            let sent = read_sent_query(&tun, &query).await;
            let mut reply = sent.message().to_vec();
            reply[0] = 0;
            sent.answer(&tun, PEER, &reply).await;
        });
        let answer = answer.expect("the pinger must send the echo and hear back");
        let IcmpAnswer::Reply { message } = answer else {
            panic!("the peer's reply must reach the pinger, got {answer:?}");
        };
        assert_eq!(message[0], 0, "an echo reply");
        assert_eq!(
            message[4..],
            query.message[4..],
            "the host's identifier and sequence number, and the payload"
        );

        let query = echo(PEER.into(), 2, &rand::random::<[u8; 16]>());
        let (answer, ()) = tokio::join!(pinger.forward(&query), async {
            let sent = read_sent_query(&tun, &query).await;
            // RFC 792: the IP header and the first 8 bytes of the datagram.
            let mut error = vec![11, 0, 0, 0, 0, 0, 0, 0];
            error.extend_from_slice(&sent.frame[..sent.header_len + 8]);
            sent.answer(&tun, ROUTER, &error).await;
        });
        assert_eq!(
            answer.expect("the pinger must send the echo and hear back"),
            IcmpAnswer::Relayed {
                from: ROUTER.into(),
                error: RemoteError::TimeExceededInTransit
            },
            "the router's Time Exceeded must reach the pinger"
        );
    });
    cancel.cancel();
    drop(held);
}

/// A query as the pinger's kernel wrote it into the TUN.
struct SentQuery {
    frame: Vec<u8>,
    header_len: usize,
}

impl SentQuery {
    fn message(&self) -> &[u8] {
        &self.frame[self.header_len..]
    }

    /// Writes `message` into `tun` from `from` to the query's source.
    async fn answer(&self, tun: &tun::AsyncDevice, from: Ipv4Addr, message: &[u8]) {
        let to: [u8; 4] = self.frame[12..16].try_into().expect("a 4-byte slice");
        let packet = build_icmp(from.into(), Ipv4Addr::from(to).into(), message).expect("HARNESS: frame the answer");
        tun.send(&packet).await.expect("HARNESS: write the answer into the TUN");
    }
}

/// Reads `tun` until the echo the pinger sent for `query` arrives (other frames are the OS's own), and asserts it is
/// `query` under the pinger's own identifier: the host's sequence number and payload, a valid checksum, and the TTL.
async fn read_sent_query(tun: &tun::AsyncDevice, query: &IcmpQuery) -> SentQuery {
    let mut buf = vec![0u8; 1 << 16];
    let read = async {
        loop {
            let n = tun.recv(&mut buf).await.expect("HARNESS: read the TUN");
            let frame = &buf[..n];
            let header_len = usize::from(frame[0] & 0x0f) * 4;
            let is_ours = frame[0] >> 4 == 4
                && frame.len() >= header_len + 8
                && frame[9] == 1
                && frame[16..20] == PEER.octets()
                && frame[header_len] == 8
                && frame[header_len + 8..] == query.message[8..];
            if is_ours {
                return SentQuery {
                    frame: frame.to_vec(),
                    header_len,
                };
            }
        }
    };
    let sent = tokio::time::timeout(FRAME_BOUND, read)
        .await
        .unwrap_or_else(|_| panic!("the pinger's echo did not reach the TUN within {FRAME_BOUND:?}"));
    assert_eq!(sent.frame[8], QUERY_TTL, "the query leaves with the host's TTL");
    assert_eq!(sent.message()[6..8], query.message[6..8], "the host's sequence number");
    assert!(
        Icmpv4Packet::new_checked(sent.message())
            .expect("an ICMP header")
            .verify_checksum(),
        "the rewritten query's checksum"
    );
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
    let (tun, alias) = open_tun(&rt, "pinger-test-tun", "10.255.239.1/24");
    let routes = SPLIT_ROUTES_V4.map(|prefix| OwnedRoute::add(prefix, &alias, None));
    routes[1].assert_wins_for(OFF_BOX.into());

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
        )
        .expect("HARNESS: engage the real lockdown cover")
    });

    let cancel = CancellationToken::new();
    let pinger = BypassPinger::new(gateway.interface_index, cancel.clone());
    let (probe, tail) = (nonce(), nonce());
    let dir = tempfile::tempdir().expect("HARNESS: tempdir for the capture");
    let mut sent = None;
    let mut on_tun = None;
    let pcap = capture_window(dir.path(), "ICMP", "bypass-query", || {
        rt.block_on(async {
            sent = Some(
                pinger
                    .send(&echo(OFF_BOX.into(), 1, &probe))
                    .map(|pending| pending.is_some()),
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
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn bypass_query_leaves_by_the_upstream_interface() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    // The external-event exception: the kernel may never send the echo out of the interface.
    const CAPTURE_BOUND: Duration = Duration::from_secs(10);

    let rt = runtime();
    // Read before the split routes shadow the default route.
    let gateway = crate::gateway::get_default_gateway_info().expect("HARNESS: the default gateway");
    let (_tun, alias) = open_tun(&rt, "pinger-test-tun", "10.255.239.1/24");
    let routes = SPLIT_ROUTES_V4.map(|prefix| OwnedRoute::add(prefix, &alias, None));
    routes[1].assert_wins_for(OFF_BOX.into());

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
    let pinger = BypassPinger::new(gateway.interface_index, cancel.clone());
    let probe = rand::random::<[u8; 16]>();
    let sent = rt.block_on(async {
        pinger
            .send(&echo(OFF_BOX.into(), 1, &probe))
            .map(|pending| pending.is_some())
    });

    let mut captured = Vec::new();
    let seen = loop {
        if captured.windows(16).any(|w| w == probe) {
            break true;
        }
        match chunks.recv_timeout(CAPTURE_BOUND) {
            Ok(chunk) => captured.extend_from_slice(&chunk),
            Err(_) => break false,
        }
    };
    drop(tcpdump);
    drop(routes);
    cancel.cancel();

    assert!(
        sent.expect("the echo must be sent"),
        "the socket's send buffer must take the echo"
    );
    assert!(
        seen,
        "the echo must leave by {}: tcpdump did not see it within {CAPTURE_BOUND:?}",
        gateway.interface_name
    );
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
