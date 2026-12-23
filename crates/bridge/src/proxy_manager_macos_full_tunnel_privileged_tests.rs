//! macOS-only privileged tests of a real Full-mode session: what the start installs, and what a lost server route does
//! to it.
//!
//! Every other Full-mode e2e in this crate (`proxy_manager_e2e_tests.rs`'s
//! `mod tun`, `proxy_manager_live_tun_permit_e2e_tests.rs`) is driven through
//! `BridgeRequest::Start`/`Stop` and then judges the session by dialing
//! sockets — never by asking the OS what it actually installed. This file asks: after a real
//! Full-mode start, do the OS's own interface list, routing table, and resolver configuration
//! show what Hole claims to have done?
//!
//! Every fact that smoke test asserts is read from the OS — `ifconfig -l`,
//! `netstat -rn -f inet`, `scutil --dns` — never from a `BridgeResponse`
//! field. `BridgeResponse::Status` exposes no TUN device name/alias/interface
//! (checked exhaustively against `hole_common::protocol::BridgeResponse`),
//! so the new interface is identified by diffing the OS's own interface list
//! before and after `Start`, not by reading anything the dispatcher reports
//! back to us — the point of this test is to catch exactly the case where
//! what we report and what the OS actually did have come apart.
//!
//! **Both DNS reads subscribe to configd's own
//! `com.apple.system.SystemConfiguration.dns_configuration` notification
//! before the mutating call (`Start`, then `Stop`) and block on it before
//! reading `scutil --dns`** — a bare read races configd's own
//! recomputation and can pass vacuously in either direction. The notification
//! and the resolver reads are shared with the tun-engine DNS tests
//! (`tun_engine::test_utils::{DnsConfigNotify, resolver_set}`).
//!
//! **The runner's own network is not under test.** The before and after resolver sets are read with
//! a control host answering around them (`tun_engine::test_utils::resolver_set`), and a Start that
//! fails is run through `egress::rerun_uncovered` with the same control: a lost network is waited out,
//! a failure with the network up is a defect. The control has no bypass route, so a failed Start that
//! leaves its split routes behind would starve it: the Hole-state read ([`held_state`]) counts those
//! routes as held, and a route it cannot read as held too, which makes that failure a defect at once
//! and never a wait.
//!
//! The smoke test uses `DnsConfig::default()` (real Cloudflare resolvers, DoH) rather than a
//! synthetic/unreachable address: the bridge's own start-time forwarder self-test
//! (`docs/contributing/architecture/dns-forwarder.md`) would fail Start outright against a resolver
//! nothing can actually answer through the tunnel. Using the default also sidesteps the macOS IPv6-assignment-fatality question —
//! IPv6 assignment is warn-only there, so this test does not need it to
//! succeed to pass; the assignment attempt itself still runs as a side
//! effect of the device build inside `Start` (`Device::build` assigns
//! `TUN_SUBNET6` to the utun interface; see
//! `docs/contributing/architecture/tun-device.md`). This test does not assert anything about IPv6: what that
//! path actually does must be read out of the run's own logs, not out of
//! any assertion here (see the module doc on
//! `tun_engine::device`/`tun_engine::routing`'s IPv6 handling for the open
//! questions).
//!
//! Requires root (opens a real utun, writes real routes, writes a real
//! dynamic-store DNS key) and needs the staged dist binary (`DIST_BIN`).
//! Runs on the elevated `tun` lane only (`SKULD_LABELS=tun`) — NOT
//! `#[ignore]`d, fails loud unelevated.
//!
//! COUPLED NAME: each test's name carries the literal substrings `e2e_` and
//! `full_tunnel`, which `.config/nextest.toml`'s `global_net_state` filter's
//! `test(/^e2e_.*full_tunnel/)` anchor matches.

#![cfg(target_os = "macos")]
#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::proxy::TUN_SUBNET;
use crate::test_support::dist_fixture::*;
use crate::test_support::dist_harness::DistHarness;
use crate::test_support::port_alloc::allocate_ephemeral_port;
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::*;
use crate::test_support::split_routes::{split_routes_held, utun_address_held, SPLIT_HIGH_PROBE, SPLIT_LOW_PROBE};
use hole_common::config::{DnsConfig, FilterAction, FilterRule, MatchType, ServerEntry};
use hole_common::protocol::{BridgeRequest, BridgeResponse, ProxyConfig, TunnelMode};
use hole_test_observability::egress;
use plugin_e2e::ssserver::{TEST_METHOD_STR, TEST_PASSWORD};
use tun_engine::test_utils::{
    held_covers, lookup_route, nameservers, resolver_set, DnsConfigNotify, RouteLookup, NETWORK_CONTROL,
};
use util::port_alloc::Protocols;

fn budget(secs: u64) -> Instant {
    Instant::now() + Duration::from_secs(secs)
}

// OS-state helpers ====================================================================================================

fn scutil_dns() -> String {
    Command::new("scutil")
        .arg("--dns")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_else(|e| format!("HARNESS: failed to spawn scutil --dns: {e}"))
}

/// What Hole holds right now: a cover, or its split routes through its own TUN. The routes are read
/// from the kernel's lookup and attributed to Hole by the `utun` carrying `TUN_SUBNET`'s address.
fn held_state(state_dir: &Path) -> Option<String> {
    held_covers(state_dir).or_else(split_routes_held)
}

/// [`utun_address_held`] for a caller with no way to continue without the answer.
fn utun_holds_address(iface: &str, addr: &str) -> bool {
    utun_address_held(iface, addr).unwrap_or_else(|why| panic!("HARNESS: {why}"))
}

/// Every interface name `ifconfig -l` currently lists, in the order given.
///
/// Panics rather than yielding an empty list if `ifconfig` cannot be run: an
/// empty result is indistinguishable from "no interfaces", which would make
/// the before/after diff report zero new utuns and fail with a misleading
/// message about the tunnel instead of the missing tool.
fn ifconfig_list() -> Vec<String> {
    let output = Command::new("ifconfig")
        .arg("-l")
        .output()
        .expect("HARNESS: run `ifconfig -l`");
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// The `utunN` interfaces newly present in `after` but absent from `before`.
fn new_utuns(before: &[String], after: &[String]) -> Vec<String> {
    after
        .iter()
        .filter(|name| name.starts_with("utun") && !before.contains(name))
        .cloned()
        .collect()
}

fn netstat_inet() -> String {
    Command::new("netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_else(|e| format!("HARNESS: failed to spawn netstat -rn -f inet: {e}"))
}

/// The interface the kernel's own longest-prefix-match lookup picks for `dest`, per `route -n get` ([`lookup_route`]),
/// or `None` when no route covers it: a real routing-table read, not a rendering of one. Chosen over parsing
/// `netstat -rn -f inet`'s destination column because that column's format is not the production route strings:
/// macOS's netstat elides trailing zero octets (`128.0.0.0/1` prints as `128.0/1`), so matching it verbatim against
/// the prefixes `tun_engine::routing` installs is brittle. `route -n get` asks the kernel directly and needs no
/// un-abbreviating.
///
/// `dest` must be an ordinary address *inside* a split. macOS treats
/// `route get 0.0.0.0` as a request for the default route, and no split holds
/// `0.0.0.0/8` (see `tun_engine::routing::split`), so probing it asks the
/// wrong question and reports a working tunnel as broken. Any address inside
/// a split outranks the machine's default route (`0.0.0.0/0`) by
/// longest-prefix match once the split is installed; when the split is absent
/// (before Start, after Stop) the lookup answers with whatever route already
/// covers it (typically the default), which the caller asserts differs from
/// the TUN interface.
fn route_get_interface(dest: IpAddr) -> Option<String> {
    match lookup_route(dest, None) {
        RouteLookup::Interface(iface) => Some(iface),
        RouteLookup::NotInTable(_) => None,
        RouteLookup::Unreadable(why) => panic!("HARNESS: {why}"),
    }
}

// Config ==============================================================================================================

fn entry_from(ss: &SsServerHandle) -> ServerEntry {
    ServerEntry {
        id: "macos-full-tunnel-privileged-e2e".into(),
        name: "macos-full-tunnel-privileged-e2e".into(),
        server: ss.addr.ip().to_string().into(),
        server_port: ss.addr.port(),
        method: ss.method.into(),
        password: ss.password.clone().into(),
        plugin: ss.plugin.clone(),
        plugin_opts: ss.plugin_opts.clone(),
        validation: None,
    }
}

// The test ============================================================================================================

/// Starts a real Full-mode session with DNS enabled
/// through the production `hole bridge run` subprocess, then asserts three
/// facts read from the OS, not from our return values: a live `utun` the OS
/// did not have before; the IPv4 split routes covering two probe addresses
/// leaving via that interface; and the configured resolver present in the
/// OS's own derived DNS configuration. Stops, then asserts all three are
/// gone and the machine's `nameserver[…]` set is back to its pre-start
/// value.
#[skuld::test(labels = [TUN, DIST_BIN, GLOBAL_NET_STATE], serial = TUN)]
fn e2e_macos_full_tunnel_installs_the_os_state_it_claims(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
) {
    rt().block_on(run_macos_full_tunnel_os_state_e2e(dist, ss));
}

async fn run_macos_full_tunnel_os_state_e2e(dist: &Path, ss: &SsServerHandle) {
    let before_ifaces = ifconfig_list();
    // The harness's state directory does not exist yet; the oracle reads the OS (the live pf ruleset),
    // so a directory of its own names nothing.
    let early_dir = tempfile::tempdir().expect("HARNESS: tempdir for the cover oracle");
    let (before_dns, before_nameservers) = resolver_set("macos full tunnel: the resolver set before", &|| {
        held_state(early_dir.path())
    });
    println!("[macos_full_tunnel] before ifconfig -l: {before_ifaces:?}");
    println!("[macos_full_tunnel] before scutil --dns:\n{before_dns}");

    let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
    let config = ProxyConfig {
        server: entry_from(ss),
        local_port,
        tunnel_mode: TunnelMode::Full,
        filters: Vec::new(),
        dns: DnsConfig::default(),
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    };
    let configured_servers: Vec<String> = config.dns.servers.iter().map(ToString::to_string).collect();

    let mut harness = DistHarness::spawn(dist).await.expect("HARNESS: spawn DistHarness");
    let state_dir = harness.state_dir.path().to_path_buf();
    let held = || held_state(&state_dir);

    // Register for configd's change post BEFORE the mutating call, so the
    // settle below cannot miss the post it causes.
    let start_notify = DnsConfigNotify::register().expect("register for configd's dns_configuration notification");

    // A Full-mode Start needs the default route and an upstream, so it fails when the runner loses its
    // network.
    egress::rerun_uncovered("macos full tunnel: Start", NETWORK_CONTROL, &held, async || {
        let resp = harness
            .send(BridgeRequest::Start {
                config: config.clone(),
                attempt_id: "macos-full-tunnel-os-state-e2e".into(),
                on_startup: Some(hole_common::config::StartupBehavior::default()),
            })
            .await
            .expect("send Start");
        match resp {
            BridgeResponse::Ack => Ok(()),
            other => Err(format!("expected Ack from Start, got {other:?}")),
        }
    })
    .await
    .unwrap_or_else(|why| panic!("{why}"));

    // (a) a live utun the OS did not have before.
    let after_start_ifaces = ifconfig_list();
    let created = new_utuns(&before_ifaces, &after_start_ifaces);
    // Identify OURS positively rather than assuming we are the only thing
    // creating utuns: macOS makes them on its own (iCloud Private Relay, the
    // built-in VPN stack, Personal Hotspot), and this test's serialization
    // has no authority over the OS. Hole's TUN is the one carrying
    // `TUN_SUBNET`'s address.
    let tun_addr = TUN_SUBNET.split('/').next().expect("TUN_SUBNET has an address part");
    let mut ours: Vec<String> = created
        .iter()
        .filter(|iface| utun_holds_address(iface, tun_addr))
        .cloned()
        .collect();
    let iface = match ours.as_slice() {
        [_one] => ours.remove(0),
        [] => panic!(
            "no new utun holds {tun_addr}: new utuns {created:?} (before: {before_ifaces:?}, after: \
             {after_start_ifaces:?})"
        ),
        other => panic!("more than one new utun holds {tun_addr}, which should be impossible: {other:?}"),
    };
    println!("[macos_full_tunnel] new utun after Start: {iface}");

    // (b) the IPv4 split routes covering two probe addresses leaving via
    // that interface. Read via `route -n get` on an ordinary address INSIDE
    // each split — never the split's base address, which macOS answers from
    // the default route (see `route_get_interface`'s doc) — not by parsing
    // the table `netstat_inet` below prints for diagnostic context only.
    let low_half = route_get_interface(SPLIT_LOW_PROBE);
    let high_half = route_get_interface(SPLIT_HIGH_PROBE);
    println!(
        "[macos_full_tunnel] netstat -rn -f inet after Start:\n{}",
        netstat_inet()
    );
    assert_eq!(
        low_half.as_deref(),
        Some(iface.as_str()),
        "expected route -n get {SPLIT_LOW_PROBE} to answer '{iface}', got {low_half:?}"
    );
    assert_eq!(
        high_half.as_deref(),
        Some(iface.as_str()),
        "expected route -n get {SPLIT_HIGH_PROBE} to answer '{iface}', got {high_half:?}"
    );

    // (c) the configured resolver present in the OS's own derived DNS
    // configuration. Settle on configd's own post before reading.
    let merged = start_notify.settle(budget(30), &configured_servers[0], true);
    let dns_after_start = scutil_dns();
    println!(
        "[macos_full_tunnel] configd merged the configured resolver into the DNS configuration: {merged}\n{dns_after_start}"
    );
    let after_start_nameservers = nameservers(&dns_after_start);
    for server in &configured_servers {
        assert!(
            dns_after_start.contains(server.as_str()),
            "expected scutil --dns to list configured resolver {server} after Start:\n{dns_after_start}"
        );
        // Presence alone proves nothing on a machine whose own resolver is
        // already this address — `DnsConfig::default()` is a public one. Where
        // the baseline did NOT list it, presence does prove Hole put it there,
        // so demand the stronger fact exactly where it is available.
        let was_in_baseline = before_nameservers.iter().any(|l| l.contains(server.as_str()));
        if !was_in_baseline {
            assert_ne!(
                before_nameservers, after_start_nameservers,
                "configured resolver {server} was absent before Start, so the nameserver set must have \
                 changed once it was steered; before:\n{before_nameservers:#?}\nafter:\n{after_start_nameservers:#?}"
            );
        }
    }

    // Register a FRESH notification before the next mutating call (Stop).
    let stop_notify = DnsConfigNotify::register().expect("register for configd's dns_configuration notification");

    let resp = harness.send(BridgeRequest::Stop).await.expect("send Stop");
    assert!(
        matches!(resp, BridgeResponse::Ack),
        "expected Ack from Stop, got {resp:?}"
    );

    // All three facts must now be absent.
    let after_stop_ifaces = ifconfig_list();
    println!("[macos_full_tunnel] ifconfig -l after Stop: {after_stop_ifaces:?}");
    assert!(
        !after_stop_ifaces.contains(&iface),
        "expected {iface} to be gone from ifconfig -l after Stop, still present: {after_stop_ifaces:?}"
    );

    println!(
        "[macos_full_tunnel] netstat -rn -f inet after Stop:\n{}",
        netstat_inet()
    );
    let low_half_after_stop = route_get_interface(SPLIT_LOW_PROBE);
    let high_half_after_stop = route_get_interface(SPLIT_HIGH_PROBE);
    assert_ne!(
        low_half_after_stop.as_deref(),
        Some(iface.as_str()),
        "expected route -n get {SPLIT_LOW_PROBE} to no longer answer '{iface}' after Stop, got {low_half_after_stop:?}"
    );
    assert_ne!(
        high_half_after_stop.as_deref(),
        Some(iface.as_str()),
        "expected route -n get {SPLIT_HIGH_PROBE} to no longer answer '{iface}' after Stop, got {high_half_after_stop:?}"
    );

    let unmerged = stop_notify.settle(budget(30), &configured_servers[0], false);
    let (dns_after_stop, after_nameservers) = resolver_set("macos full tunnel: the resolver set after Stop", &held);
    println!(
        "[macos_full_tunnel] configd's DNS configuration no longer lists the configured resolver: {unmerged}\n{dns_after_stop}"
    );
    // No substring check for the configured resolvers here: `DnsConfig::default()`
    // is a public resolver, so on a machine that already uses it the address is
    // still listed after Stop and a `!contains` assertion would fail against a
    // correct implementation. The baseline comparison below is the property that
    // actually matters — the machine is exactly where it started — and it holds
    // either way.
    assert_eq!(
        before_nameservers, after_nameservers,
        "expected the machine's nameserver[…] set to match its pre-start value after Stop; before:\n{before_nameservers:#?}\nafter:\n{after_nameservers:#?}"
    );

    println!(
        "\n========== macos_full_tunnel VERDICT ==========\n\
         utun created & removed  : {iface}\n\
         split routes installed  : true (removed after Stop)\n\
         resolver merged by configd: {merged}\n\
         resolver removal clean  : {unmerged}\n\
         ==================================================\n"
    );
}

// A lost server route =================================================================================================

/// TEST-NET-3. No server is there, and none has to be: once its host route is gone, no packet to it leaves the machine.
const LOST_SERVER: &str = "203.0.113.1";
/// TEST-NET-2: where the test's own connections go.
const OUTSIDE: &str = "198.51.100.1";
const CONNECTIONS: usize = 20;
/// How `EMFILE` reads in the bridge's log.
const OUT_OF_FILES: &str = "Too many open files";
/// What the bridge logs once a Stop has taken the session down.
const STOPPED: &str = "proxy stopped";

/// Caps the bridge at the 256 open files launchd gives it. The hard limit too, so that the bridge cannot raise its own.
fn limit_open_files(command: &mut Command) {
    let limit = libc::rlimit {
        rlim_cur: 256,
        rlim_max: 256,
    };
    // SAFETY: between fork and exec the closure makes one async-signal-safe call and allocates nothing.
    unsafe {
        command.pre_exec(move || match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
}

fn read_log(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("HARNESS: read {}: {e}", path.display()));
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Deletes the server's host route from under a connected session, as macOS does when the interface goes down. The
/// bridge's own connections to the server then arrive on its tunnel; refused there, each connection through Hole ends.
/// Proxied, each would open another until the bridge is out of files and cannot be told to disconnect.
///
/// The filters bypass everything but the server and [`OUTSIDE`], so that a server that is not there does not cut the
/// machine off its network.
#[skuld::test(labels = [TUN, DIST_BIN, GLOBAL_NET_STATE], serial = TUN)]
fn e2e_macos_full_tunnel_a_lost_server_route_does_not_loop(#[fixture(dist_dir)] dist: &Path) {
    rt().block_on(run_macos_lost_server_route_e2e(dist));
}

async fn run_macos_lost_server_route_e2e(dist: &Path) {
    let server: IpAddr = LOST_SERVER.parse().expect("a literal address");
    let rule = |address: String, action| FilterRule {
        address,
        matching: MatchType::Subnet,
        action,
    };
    let config = ProxyConfig {
        server: ServerEntry {
            id: "macos-lost-server-route-e2e".into(),
            name: "macos-lost-server-route-e2e".into(),
            server: LOST_SERVER.into(),
            server_port: 8388,
            method: TEST_METHOD_STR.into(),
            password: TEST_PASSWORD.to_string().into(),
            plugin: None,
            plugin_opts: None,
            validation: None,
        },
        local_port: allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await,
        tunnel_mode: TunnelMode::Full,
        // The last matching rule wins.
        filters: vec![
            rule("0.0.0.0/0".into(), FilterAction::Bypass),
            rule("::/0".into(), FilterAction::Bypass),
            rule(format!("{LOST_SERVER}/32"), FilterAction::Proxy),
            rule(format!("{OUTSIDE}/32"), FilterAction::Proxy),
        ],
        // With DNS on, the start's self-test needs a server that answers.
        dns: DnsConfig {
            enabled: false,
            ..DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    };

    let mut harness = DistHarness::spawn_with(dist, limit_open_files)
        .await
        .expect("HARNESS: spawn DistHarness");
    let state_dir = harness.state_dir.path().to_path_buf();
    let held = || held_state(&state_dir);

    egress::rerun_uncovered("macos lost server route: Start", NETWORK_CONTROL, &held, async || {
        let resp = harness
            .send(BridgeRequest::Start {
                config: config.clone(),
                attempt_id: "macos-lost-server-route-e2e".into(),
                on_startup: Some(hole_common::config::StartupBehavior::default()),
            })
            .await
            .expect("send Start");
        match resp {
            BridgeResponse::Ack => Ok(()),
            other => Err(format!("expected Ack from Start, got {other:?}")),
        }
    })
    .await
    .unwrap_or_else(|why| panic!("{why}"));

    let tun = route_get_interface(SPLIT_LOW_PROBE).expect("a route covers the split probe");
    let tun_addr = TUN_SUBNET.split('/').next().expect("TUN_SUBNET has an address part");
    assert!(
        utun_holds_address(&tun, tun_addr),
        "{tun} is not Hole's TUN:\n{}",
        netstat_inet()
    );
    assert_ne!(
        route_get_interface(server).as_deref(),
        Some(tun.as_str()),
        "the start routes the server around the tunnel:\n{}",
        netstat_inet()
    );

    let deleted = Command::new("route")
        .args(["-n", "delete", "-host", LOST_SERVER])
        .output()
        .expect("HARNESS: run `route delete`");
    println!("[macos_lost_server_route] route delete: {deleted:?}");
    assert_eq!(
        route_get_interface(server).as_deref(),
        Some(tun.as_str()),
        "with its host route gone, the server is reached through the tunnel:\n{}",
        netstat_inet()
    );

    let mut connections = JoinSet::new();
    for _ in 0..CONNECTIONS {
        connections.spawn(async {
            let mut stream = TcpStream::connect((OUTSIDE, 80))
                .await
                .expect("connect into the tunnel");
            // The client dials the server once it has bytes to send. Either call may find the connection already
            // ended, by FIN or by reset, which is what the test waits for.
            let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
            let _ = stream.read_to_end(&mut Vec::new()).await;
        });
    }

    // Every connection ends, or the bridge runs out of files, which a loop does at once and which can leave
    // connections open for good. The log is read again until one of the two has happened.
    let log = harness.log_file();
    let out_of_files = async {
        while !read_log(&log).contains(OUT_OF_FILES) {
            // Paced re-check: no event announces a line in another process's log.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let all_ended = async {
        while let Some(joined) = connections.join_next().await {
            joined.expect("connection task");
        }
    };
    tokio::select! {
        () = out_of_files => panic!("the bridge ran out of files: its own connections to the server loop"),
        () = all_ended => {}
    }

    let resp = harness.send(BridgeRequest::Status).await.expect("send Status");
    assert!(
        matches!(resp, BridgeResponse::Status { running: true, .. }),
        "expected a running Status, got {resp:?}"
    );
    let resp = harness.send(BridgeRequest::Stop).await.expect("send Stop");
    assert!(
        matches!(resp, BridgeResponse::Ack),
        "expected Ack from Stop, got {resp:?}"
    );

    // The bridge writes its log from a queue, in order: once the Stop's line is there, so is every earlier one.
    let text = loop {
        let text = read_log(&log);
        if text.contains(STOPPED) {
            break text;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(
        !text.contains(OUT_OF_FILES),
        "the bridge ran out of files: its own connections to the server loop"
    );
    assert!(
        text.contains("Hole's own server"),
        "no connection to the server was refused, so none arrived on the tunnel:\n{text}"
    );

    assert_eq!(split_routes_held(), None, "a split route is left after Stop");
    let after_stop = ifconfig_list();
    assert!(
        !after_stop.contains(&tun),
        "expected {tun} to be gone after Stop: {after_stop:?}"
    );
}
