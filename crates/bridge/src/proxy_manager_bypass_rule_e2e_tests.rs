//! A Bypass rule reaches an internet address under the full tunnel.
//!
//! The test process dials, with plain sockets, two addresses a Bypass rule names. Their flows cross Hole's TUN, and
//! the bridge carries them out through `InterfaceEndpoint`: a socket bound to the upstream interface. On macOS that
//! socket's route is looked up in the interface's scope, which the split routes break when the interface has no scoped
//! default route (`tun_engine::routing`'s `bound_egress_privileged_tests` shows the lookup itself). The test holds
//! `hide_scoped_defaults` on the default interface, so the run has none.
//!
//! It prints how long the Start and the Stop took to answer, on every run, and a failed exchange's message carries the
//! bridge's own error for the bypass dial, read from its log, so a red names its cause.
//!
//! Requires root or an elevated token and the staged dist binary. COUPLED NAME: the test's name holds `e2e_` and
//! `full_tunnel`, which `.config/nextest.toml`'s `global_net_state` filter matches, and `e2e_full_tunnel_bypass_rule_`,
//! which its success-output override matches.

use std::path::{Path, PathBuf};
use std::time::Instant;

use hole_common::config::{DnsConfig, FilterAction, FilterRule, MatchType, StartupBehavior};
use hole_common::protocol::{BridgeRequest, BridgeResponse, ProxyConfig, TunnelMode};
use hole_test_observability::egress::{read_with_network_up, rerun_uncovered};
use tun_engine::test_utils::{
    hide_scoped_defaults, http_exchange, quic_exchange, HTTP_TARGET, NETWORK_CONTROL, QUIC_TARGET,
};
use util::port_alloc::Protocols;

use super::proxy_manager_e2e_tests::entry_from;
use crate::test_support::dist_fixture::*;
use crate::test_support::dist_harness::DistHarness;
use crate::test_support::port_alloc::allocate_ephemeral_port;
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::*;

/// What Hole holds right now: a cover, or (macOS) its split routes through its own TUN.
#[cfg(target_os = "macos")]
fn hole_state(state_dir: &Path) -> Option<String> {
    tun_engine::test_utils::held_covers(state_dir).or_else(crate::test_support::split_routes::split_routes_held)
}

/// What Hole holds right now: a cover. Windows has no reader of the split routes.
#[cfg(target_os = "windows")]
fn hole_state(state_dir: &Path) -> Option<String> {
    tun_engine::test_utils::held_covers(state_dir)
}

/// A rule that sends `address` past the tunnel.
fn bypass(address: std::net::SocketAddr) -> FilterRule {
    FilterRule {
        address: format!("{}/32", address.ip()),
        matching: MatchType::Subnet,
        action: FilterAction::Bypass,
    }
}

/// The HTTP and the QUIC exchange from plain sockets, both run; each failure keeps its `io::Error`.
async fn exchanges() -> Result<(), String> {
    let http = async { http_exchange(tokio::net::TcpStream::connect(HTTP_TARGET).await?).await }.await;
    let quic = async { quic_exchange(&tokio::net::UdpSocket::bind("0.0.0.0:0").await?, QUIC_TARGET).await }.await;
    let failures: Vec<String> = [("HTTP", HTTP_TARGET, http), ("QUIC", QUIC_TARGET, quic)]
        .into_iter()
        .filter_map(|(what, target, outcome)| {
            outcome
                .err()
                .map(|e| format!("the {what} exchange with {target}, which a Bypass rule names, failed: {e}"))
        })
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Send `request` and print how long the bridge took to answer.
async fn timed(harness: &mut DistHarness, what: &str, request: BridgeRequest) -> BridgeResponse {
    let sent = Instant::now();
    let response = harness
        .send(request)
        .await
        .unwrap_or_else(|e| panic!("HARNESS: send {what}: {e}"));
    println!(
        "[bypass_rule_e2e] {what} answered after {} ms: {response:?}",
        sent.elapsed().as_millis()
    );
    response
}

// The bridge's log ====================================================================================================

/// The files a rotation of `bridge.log` leaves its older lines in, oldest first: `bridge.log.1`, or
/// `bridge.log.1.fallback` when the first name cannot take them (`hole_common::logging::dir_rotate`). Both exist only
/// after `bridge.log.1` refused a rotation, so the fallback holds the newer lines; the next rotation `bridge.log.1`
/// takes removes it.
fn rotated_files(log_file: &Path) -> [PathBuf; 2] {
    [
        log_file.with_extension("log.1"),
        log_file.with_extension("log.1.fallback"),
    ]
}

/// The log as read once: the rotated files, then `bridge.log`, oldest first, and a sentence for each file that could
/// not be read.
struct LogRead {
    text: String,
    failures: Vec<String>,
}

/// Reads the rotated files, then `bridge.log`, once as they are now. The read may be incomplete: the bridge's file
/// writer drops a line whose write fails, a line still queued in its worker is not in the file yet, and a line two
/// rotations old is deleted.
fn read_once(log_file: &Path) -> LogRead {
    let mut read = LogRead {
        text: String::new(),
        failures: Vec::new(),
    };
    for file in rotated_files(log_file).into_iter().chain([log_file.to_path_buf()]) {
        match std::fs::read(&file) {
            Ok(bytes) => read.text.push_str(&String::from_utf8_lossy(&bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => read.failures.push(format!("reading {} failed: {e}", file.display())),
        }
    }
    read
}

/// The bridge's errors for flows to the two targets, from the whole log, each event with its field lines: the
/// endpoint's `io::Error` when its bypass dial failed. An earlier run's errors for the same targets are evidence too.
/// A file that could not be read is named after them.
fn bypass_dial_errors(log: &LogRead) -> String {
    let targets = [
        format!("Router error for {HTTP_TARGET}"),
        format!("Router error for {QUIC_TARGET}"),
    ];
    let mut events = Vec::new();
    let mut lines = log.text.lines().peekable();
    while let Some(line) = lines.next() {
        if !targets.iter().any(|t| line.contains(t.as_str())) {
            continue;
        }
        let mut event = vec![line];
        while let Some(field) = lines.next_if(|l| l.starts_with("  ")) {
            event.push(field);
        }
        events.push(event.join("\n"));
    }
    if events.is_empty() {
        events.push("none in the files read".to_string());
    }
    events.extend(log.failures.iter().cloned());
    events.join("\n")
}

// The test ============================================================================================================

#[skuld::test(labels = [TUN, DIST_BIN, GLOBAL_NET_STATE], serial = TUN)]
fn e2e_full_tunnel_bypass_rule_reaches_an_internet_address(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
) {
    rt().block_on(run_bypass_rule_e2e(dist, ss));
}

async fn run_bypass_rule_e2e(dist: &Path, ss: &SsServerHandle) {
    // The harness's state directory does not exist yet; `hole_state` needs some directory, and an empty one records no
    // cover.
    let early_dir = tempfile::tempdir().expect("HARNESS: tempdir for the cover oracle");
    let gateway = read_with_network_up(
        "bypass rule e2e: the default gateway",
        NETWORK_CONTROL,
        &|| hole_state(early_dir.path()),
        tun_engine::get_default_gateway_info,
    );
    let mut hidden = hide_scoped_defaults(&gateway.interface_name);

    let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
    let config = ProxyConfig {
        server: entry_from(ss),
        local_port,
        tunnel_mode: TunnelMode::Full,
        filters: vec![bypass(HTTP_TARGET), bypass(QUIC_TARGET)],
        dns: DnsConfig {
            enabled: false,
            ..DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    };

    let mut harness = DistHarness::spawn(dist).await.expect("HARNESS: spawn DistHarness");
    let state_dir = harness.state_dir.path().to_path_buf();
    let held = || hole_state(&state_dir);

    let outcome = rerun_uncovered("bypass rule e2e", NETWORK_CONTROL, &held, async || {
        let start = BridgeRequest::Start {
            config: config.clone(),
            attempt_id: "bypass-rule-e2e".into(),
            on_startup: Some(StartupBehavior::default()),
        };
        let start = timed(&mut harness, "Start", start).await;
        if !matches!(start, BridgeResponse::Ack) {
            return Err(format!("HARNESS: Start did not Ack, so nothing below ran: {start:?}"));
        }
        // A host event (configd, a router advertisement) can put a scoped default back at any time, and an exchange made
        // while it is there used it, not the fallback: hide it and exchange again, for as long as that recurs. Each pass
        // re-reads the table; no cap, no wait.
        let crossed = loop {
            let crossed = exchanges().await;
            if !hidden.rehide_reappeared(HTTP_TARGET.ip()) {
                break crossed;
            }
        };
        let stop = timed(&mut harness, "Stop", BridgeRequest::Stop).await;
        let stop_acked = matches!(stop, BridgeResponse::Ack);
        let crossed = match crossed {
            Ok(()) => Ok(()),
            Err(why) => {
                // The dial errors are logged when the dial fails, long before the Stop; nothing waits for more lines.
                let exited = if harness.has_exited() {
                    "; the bridge has exited"
                } else {
                    ""
                };
                let dials = bypass_dial_errors(&read_once(&harness.log_file()));
                Err(format!(
                    "with the Start acked, {why}. The bridge's errors for these flows (its log read once, which may \
                     be incomplete{exited}):\n{dials}"
                ))
            }
        };
        if !stop_acked {
            return Err(format!(
                "HARNESS: Stop did not Ack: {stop:?} (the exchanges: {crossed:?})"
            ));
        }
        crossed
    })
    .await;
    outcome.unwrap_or_else(|why| panic!("{why}"));
}
