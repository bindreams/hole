//! Privileged-lane proof that [`BypassPinger`] works on the host: raw ICMP send and receive as root or an
//! administrator, and a query leaving by the upstream interface while a TUN holds the split routes (on Windows, also
//! under the kill-switch cover, which permits it by the sending program's App-ID).
//!
//! The pinger's design rests on what these measure. A failure here is a finding about the platform, not a flake: report
//! it, do not weaken the assertion.
//!
//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` filter matches `raw_icmp_echo_to_the_hosts_own_address_`
//! and `bypass_query_leaves_`. Renaming a test without updating that filter silently drops it from the group.
//!
//! A real run installs split routes into a test TUN, which black-hole the host's other traffic for the few seconds the
//! test holds them, and (Windows) engages the real kill-switch cover once.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::{IpAddr, Ipv4Addr};

use tokio_util::sync::CancellationToken;

use super::BypassPinger;
use crate::engine::{IcmpAnswer, IcmpQuery, QueryKind};
use crate::gateway::get_default_gateway_info;
use crate::{GLOBAL_NET_STATE, TUN};

/// TEST-NET-1 (RFC 5737): routed by the default route, answered by no one.
const OFF_BOX: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// The split routes the bridge installs into the TUN for IPv4.
const SPLIT_ROUTES_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];

/// An echo request from the host to `dst` carrying `payload`.
fn echo(dst: IpAddr, payload: &[u8]) -> IcmpQuery {
    let mut message = vec![if dst.is_ipv6() { 128 } else { 8 }, 0, 0, 0, 0x12, 0x34, 0, 7];
    message.extend_from_slice(payload);
    IcmpQuery {
        // The pinger sends from the upstream interface's address, whatever the host's was.
        src: dst,
        dst,
        ttl: 64,
        kind: QueryKind::Echo,
        message,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().expect("HARNESS: tokio runtime")
}

/// The host's own addresses on its upstream interface: its first IPv4 address, and its first IPv6 address that reaches
/// past the link, if it has one.
fn own_addresses(iface_index: u32) -> Vec<IpAddr> {
    let iface = default_net::get_interfaces()
        .into_iter()
        .find(|iface| iface.index == iface_index)
        .unwrap_or_else(|| panic!("HARNESS: the upstream interface {iface_index} is not listed"));
    let v4 = iface.ipv4.first().map(|net| IpAddr::V4(net.addr));
    let v6 = iface
        .ipv6
        .iter()
        .find(|net| !net.addr.is_unicast_link_local() && !net.addr.is_loopback())
        .map(|net| IpAddr::V6(net.addr));
    assert!(
        v4.is_some(),
        "HARNESS: the upstream interface {iface_index} holds no IPv4 address"
    );
    v4.into_iter().chain(v6).collect()
}

/// Raw ICMP sockets send and receive on this host: an echo to each of its own upstream addresses comes back as the
/// reply, under the host's own identifier and sequence number.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn raw_icmp_echo_to_the_hosts_own_address_is_answered() {
    let gateway = get_default_gateway_info().expect("HARNESS: the default gateway");
    let rt = runtime();
    rt.block_on(async {
        let cancel = CancellationToken::new();
        let pinger = BypassPinger::new(gateway.interface_index, cancel.clone());
        for address in own_addresses(gateway.interface_index) {
            let query = echo(address, &rand::random::<[u8; 16]>());
            let answer = pinger
                .forward(&query)
                .await
                .unwrap_or_else(|e| panic!("an echo to {address} must be sent and received: {e}"));
            let IcmpAnswer::Reply { message } = answer else {
                panic!("an echo to {address} must be answered by its reply, got {answer:?}");
            };
            assert_eq!(
                message[0],
                query.kind.reply_type(address.is_ipv6()).unwrap(),
                "{address}: the reply type"
            );
            assert_eq!(
                message[4..],
                query.message[4..],
                "{address}: the host's identifier, sequence number and payload"
            );
        }
        cancel.cancel();
    });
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

/// The test adapter's name. Not `hole-tun*`, so it never collides with a bridge's adapter.
#[cfg(target_os = "windows")]
const WINDOWS_TUN_NAME: &str = "pinger-test-tun";

/// Removes the test adapter on every exit path.
#[cfg(target_os = "windows")]
struct RemoveAdapter;

#[cfg(target_os = "windows")]
impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        crate::test_utils::adapter_cleanup::remove_adapter(WINDOWS_TUN_NAME);
    }
}

/// Sends an echo to [`OFF_BOX`] through the pinger, then a UDP tail into the TUN, and asserts the echo was captured on
/// the NICs and did not reach the TUN ahead of the tail. Both sends are routed when they are made, so a tail read off
/// the TUN means the echo's route was taken already.
#[cfg(target_os = "windows")]
fn windows_leaves_by_the_upstream_nic(engage_cover: bool) {
    use crate::device::{Device, TunName};
    use crate::routing::failclosed::{engage_lockdown, CoverLock, SystemLuidResolver};
    use crate::test_utils::{capture_contains_nonce, capture_window, nonce, EscapeGuard, OwnedRoute, RecordSpec};

    let rt = runtime();
    // Read before the split routes shadow the default route.
    let gateway = get_default_gateway_info().expect("HARNESS: the default gateway");
    let _remove_adapter = RemoveAdapter;
    let device = rt
        .block_on(async {
            Device::build(|c| {
                c.tun_name = TunName::Requested(WINDOWS_TUN_NAME.into());
                c.mtu = 1500;
                c.ipv4 = Some("10.255.239.1/24".parse().expect("literal"));
            })
        })
        .expect("HARNESS: Device::build");
    let alias = device.identity().alias().to_string();
    let (tun, _config) = device.into_inner();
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
                    .send(&echo(OFF_BOX.into(), &probe))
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
    const TAIL_BOUND: std::time::Duration = std::time::Duration::from_secs(10);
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

    use crate::device::{Device, TunName};
    use crate::test_utils::OwnedRoute;

    // The external-event exception: the kernel may never send the echo out of the interface.
    const CAPTURE_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

    let rt = runtime();
    // Read before the split routes shadow the default route.
    let gateway = get_default_gateway_info().expect("HARNESS: the default gateway");
    let device = rt
        .block_on(async {
            Device::build(|c| {
                c.tun_name = TunName::KernelAssigned;
                c.mtu = 1500;
                c.ipv4 = Some("10.255.239.1/24".parse().expect("literal"));
            })
        })
        .expect("HARNESS: Device::build");
    let alias = device.identity().alias().to_string();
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
            .send(&echo(OFF_BOX.into(), &probe))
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
