//! A Full-mode session whose server route is gone does not proxy its own connections to the server, and its Disconnect
//! does not complain of the routes that are gone.
//!
//! The only test of the server's address on its way from the start through `Dispatcher::new` to the router: a router
//! handed another address proxies those connections, and the refusal this test reads in the log is not there. The
//! port on that way is not covered: it decides only between a server on port 53 and `local_dns`, and DNS is off here.
//!
//! Requires root or an elevated token and the staged dist binary. COUPLED NAME: the test's name holds `e2e_` and
//! `full_tunnel`, which `.config/nextest.toml`'s `global_net_state` filter matches.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use hole_common::config::{DnsConfig, FilterAction, FilterRule, MatchType, ServerEntry};
use hole_common::protocol::{BridgeRequest, BridgeResponse, ConnectionState, ProxyConfig, SessionSource, TunnelMode};
use hole_test_observability::egress::{read_with_network_up, rerun_uncovered};
use plugin_e2e::ssserver::{TEST_METHOD_STR, TEST_PASSWORD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tun_engine::test_utils::{lookup_route, RouteLookup, NETWORK_CONTROL};
use util::port_alloc::Protocols;

use super::proxy_manager_bypass_rule_e2e_tests::hole_state;
use crate::test_support::bridge_log::read_once;
use crate::test_support::dist_fixture::*;
use crate::test_support::dist_harness::DistHarness;
use crate::test_support::port_alloc::allocate_ephemeral_port;
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::*;

/// TEST-NET-3. No server is there, and none has to be: once its host route is gone, no packet to it leaves the machine.
const LOST_SERVER: &str = "203.0.113.1";
/// TEST-NET-2: where the test's own connections go.
const OUTSIDE: &str = "198.51.100.1";
/// In the first split route on either platform, and in no rule of the test's.
const IN_FIRST_SPLIT: &str = "1.1.1.1";
/// What Hole's IPv4 splits go through on Windows.
#[cfg(target_os = "windows")]
const SPLIT_NEXT_HOP: &str = "10.255.0.2";
const CONNECTIONS: usize = 20;
/// How `EMFILE` reads in the bridge's log.
const OUT_OF_FILES: &str = "Too many open files";
/// What the bridge logs once a Stop has taken the session down.
const STOPPED: &str = "proxy stopped";

/// Caps the bridge at the 256 open files launchd gives it. The hard limit too, so that the bridge cannot raise its own.
#[cfg(target_os = "macos")]
fn bridge_command(hole: &Path) -> cosca::Command {
    crate::test_support::dist_harness::command_under_ulimit("-n 256", hole)
}

/// Windows has no such limit. A loop there ends at the engine's connection limit.
#[cfg(target_os = "windows")]
fn bridge_command(hole: &Path) -> cosca::Command {
    crate::test_support::dist_harness::command_for(hole)
}

/// The arguments that make the OS's `route` delete the host route to `server`.
#[cfg(target_os = "macos")]
fn delete_host_route(server: &str) -> Vec<&str> {
    vec!["-n", "delete", "-host", server]
}

/// The arguments that make the OS's `route` delete the host route to `server`.
#[cfg(target_os = "windows")]
fn delete_host_route(server: &str) -> Vec<&str> {
    vec!["delete", server, "mask", "255.255.255.255"]
}

/// The OS's tool and arguments that delete the first split route in the table, which holds neither [`LOST_SERVER`] nor
/// [`OUTSIDE`].
#[cfg(target_os = "macos")]
fn delete_first_split(_tun: &str) -> (&'static str, Vec<&str>) {
    ("route", vec!["-n", "delete", "-net", "1.0.0.0/8"])
}

/// The OS's tool and arguments that delete the first split route in the table, which holds neither [`LOST_SERVER`] nor
/// [`OUTSIDE`].
#[cfg(target_os = "windows")]
fn delete_first_split(tun: &str) -> (&'static str, Vec<&str>) {
    (
        "netsh",
        vec!["interface", "ip", "delete", "route", "0.0.0.0/1", tun, SPLIT_NEXT_HOP],
    )
}

/// The interface the kernel sends `dest` out of, right now.
fn interface_to(dest: IpAddr) -> String {
    match lookup_route(dest, None) {
        RouteLookup::Interface(interface) => interface,
        other => panic!("HARNESS: no interface for {dest}: {other:?}"),
    }
}

/// Deletes the server's host route from under a connected session, as macOS does when the interface goes down. The
/// bridge's own connections to the server then arrive on its tunnel; refused there, each connection through Hole ends.
/// Proxied, each would open another until the bridge is out of files or connections.
///
/// The filters bypass everything but the server and [`OUTSIDE`], so that a server that is not there does not cut the
/// machine off its network.
#[skuld::test(labels = [TUN, DIST_BIN, GLOBAL_NET_STATE], serial = TUN)]
fn e2e_full_tunnel_a_lost_server_route_does_not_loop(#[fixture(dist_dir)] dist: &Path) {
    rt().block_on(run_lost_server_route_e2e(dist));
}

async fn run_lost_server_route_e2e(dist: &Path) {
    let server: IpAddr = LOST_SERVER.parse().expect("a literal address");
    let outside: IpAddr = OUTSIDE.parse().expect("a literal address");
    let rule = |address: String, action| FilterRule {
        address,
        matching: MatchType::Subnet,
        action,
    };
    let config = ProxyConfig {
        server: ServerEntry {
            id: "lost-server-route-e2e".into(),
            name: "lost-server-route-e2e".into(),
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

    let mut harness = DistHarness::spawn_with(dist, bridge_command)
        .await
        .expect("HARNESS: spawn DistHarness");
    let state_dir = harness.files.state_dir.clone();
    let held = || hole_state(&state_dir);
    let upstream = read_with_network_up(
        "lost server route: the default gateway",
        NETWORK_CONTROL,
        &held,
        tun_engine::get_default_gateway_info,
    )
    .interface_name;

    rerun_uncovered("lost server route: Start", NETWORK_CONTROL, &held, async || {
        let resp = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config.clone())),
                attempt_id: "lost-server-route-e2e".parse().unwrap(),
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

    let tun = interface_to(outside);
    assert_ne!(tun, upstream, "the start routes {OUTSIDE} into the tunnel");
    assert_eq!(
        interface_to(server),
        upstream,
        "the start routes the server around the tunnel"
    );

    let deleted = Command::new("route")
        .args(delete_host_route(LOST_SERVER))
        .output()
        .expect("HARNESS: run `route delete`");
    println!("[lost_server_route] route delete: {deleted:?}");
    assert_eq!(
        interface_to(server),
        tun,
        "with its host route gone, the server is reached through the tunnel"
    );

    let mut connections = JoinSet::new();
    for _ in 0..CONNECTIONS {
        connections.spawn(async {
            let mut stream = TcpStream::connect((OUTSIDE, 80))
                .await
                .expect("connect into the tunnel");
            // The bridge dials the server only once there are bytes to send. Either call may find the connection
            // already ended, by FIN or by reset, which is what the test waits for.
            let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
            let _ = stream.read_to_end(&mut Vec::new()).await;
        });
    }

    // Every connection ends, or the bridge runs out of files, which a loop does at once and which can leave
    // connections open for good.
    let log = harness.log_file();
    let out_of_files = async {
        while !read_once(&log).text.contains(OUT_OF_FILES) {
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
        matches!(
            resp,
            BridgeResponse::Status {
                state: ConnectionState::Connected,
                ..
            }
        ),
        "expected a running Status, got {resp:?}"
    );
    let in_first_split: IpAddr = IN_FIRST_SPLIT.parse().expect("a literal address");
    assert_eq!(interface_to(in_first_split), tun, "the start added the first split");
    let (tool, args) = delete_first_split(&tun);
    let deleted = Command::new(tool).args(args).output().expect("HARNESS: delete a split");
    println!("[lost_server_route] split delete: {deleted:?}");
    assert_ne!(interface_to(in_first_split), tun, "HARNESS: the split is still there");

    // The spawned bridge names its record by the same start of the computer.
    let boot = crate::boot_session::this_boot();
    let record = tun_engine::routing::state::own_file(&state_dir, boot.as_ref());
    assert!(record.path().exists(), "a connected session has a route record");
    let resp = harness
        .send(BridgeRequest::Stop { supersedes: Vec::new() })
        .await
        .expect("send Stop");
    assert!(
        matches!(resp, BridgeResponse::Ack),
        "with two of its routes gone already, a Disconnect has nothing to complain of, got {resp:?}"
    );
    assert!(!record.path().exists(), "a route is still recorded after Stop");

    // The bridge writes its log from a queue, in order: once the Stop's line is there, so is every earlier one.
    let read = loop {
        let read = read_once(&log);
        if read.text.contains(STOPPED) {
            break read;
        }
        // Paced re-check, as above.
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(read.failures.is_empty(), "HARNESS: {:?}", read.failures);
    assert!(
        !read.text.contains(OUT_OF_FILES),
        "the bridge ran out of files: its own connections to the server loop"
    );
    assert!(
        read.text.contains("Hole's own server"),
        "no connection to the server was refused, so the router does not know its address:\n{}",
        read.text
    );

    assert_ne!(interface_to(outside), tun, "a split route is left after Stop");
    assert_eq!(hole_state(&state_dir), None, "Hole holds state after Stop");
}
