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
use std::time::{Duration, Instant};

use hole_common::config::{DnsConfig, FilterAction, FilterRule, MatchType, StartupBehavior};
use hole_common::protocol::{BridgeRequest, BridgeResponse, ProxyConfig, TunnelMode};
use hole_test_observability::egress::{read_with_network_up, rerun_uncovered};
use tun_engine::test_utils::{
    hide_scoped_defaults, http_exchange, ntp_exchange, HTTP_TARGET, NETWORK_CONTROL, NTP_TARGET,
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

/// The HTTP and the NTP exchange from plain sockets, both run; each failure keeps its `io::Error`.
async fn exchanges() -> Result<(), String> {
    let http = async { http_exchange(tokio::net::TcpStream::connect(HTTP_TARGET).await?).await }.await;
    let ntp = async { ntp_exchange(&tokio::net::UdpSocket::bind("0.0.0.0:0").await?, NTP_TARGET).await }.await;
    let failures: Vec<String> = [("HTTP", HTTP_TARGET, http), ("NTP", NTP_TARGET, ntp)]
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

/// Send `request` and print how long the bridge took to answer: the connect and stop figures this test measures.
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

/// How often [`read_after_stop`] looks again while the bridge lives and the stop is not in its log yet.
const LOG_RECHECK: Duration = Duration::from_millis(50);

/// The files a rotation of `bridge.log` leaves its older lines in: `bridge.log.1`, or `bridge.log.1.fallback` when
/// the first name cannot take them (`hole_common::logging::dir_rotate`).
fn rotated_files(log_file: &Path) -> [PathBuf; 2] {
    [
        log_file.with_extension("log.1"),
        log_file.with_extension("log.1.fallback"),
    ]
}

/// `bridge.log` as read for a failure message.
struct LogRead {
    text: String,
    /// Why lines the bridge wrote may be missing from `text`; `None` when it holds them all.
    gap: Option<String>,
}

/// The rotated files, then `bridge.log`, read once as they are now.
fn read_once(log_file: &Path, gap: String) -> LogRead {
    let mut text = String::new();
    for file in rotated_files(log_file).into_iter().chain([log_file.to_path_buf()]) {
        match std::fs::read(&file) {
            Ok(bytes) => text.push_str(&String::from_utf8_lossy(&bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => text.push_str(&format!("[reading {} failed: {e}]\n", file.display())),
        }
    }
    LogRead { text, gap: Some(gap) }
}

/// `bridge.log` once it holds every line the bridge wrote before its last session ended.
///
/// `sessions` is the number of Starts the bridge acked: each commits one session, and each session ends with one
/// `proxy stopped` line, whether a Stop or the health check ended it. The file writer is non-blocking but lossless,
/// and one worker writes the lines in order, so once the file holds `sessions` of those lines it holds every line
/// before them. A bridge that has exited writes nothing more. Until the first rotation the file is the bridge's whole
/// log; after one, earlier lines may be gone, so the count proves nothing and the files are read once.
async fn read_after_stop(harness: &mut DistHarness, sessions: usize) -> LogRead {
    let log_file = harness.log_file();
    loop {
        // Before the read: an exit seen here means the read below sees the final file.
        let exited = harness.has_exited();
        let text = match std::fs::read(&log_file) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => return read_once(&log_file, format!("reading {} failed: {e}", log_file.display())),
        };
        // After the read: no rotated file now means none existed when the file was read.
        if rotated_files(&log_file).iter().any(|f| f.exists()) {
            return read_once(
                &log_file,
                "the log rotated, so its earlier lines may be gone".to_string(),
            );
        }
        let stops = text
            .lines()
            .filter(|l| l.trim_end().ends_with(": proxy stopped"))
            .count();
        if exited || stops >= sessions {
            return LogRead { text, gap: None };
        }
        // Paced re-check: the writer announces no line; each wake re-reads the file and the child, with no cap.
        tokio::time::sleep(LOG_RECHECK).await;
    }
}

/// The bridge's errors for flows to the two targets, from the whole log, each event with its field lines: the
/// endpoint's `io::Error` when its bypass dial failed. An earlier run's errors for the same targets are evidence too.
fn bypass_dial_errors(log: &LogRead) -> String {
    let targets = [
        format!("Router error for {HTTP_TARGET}"),
        format!("Router error for {NTP_TARGET}"),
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
    let found = if events.is_empty() {
        "none logged".to_string()
    } else {
        events.join("\n")
    };
    match &log.gap {
        None => found,
        Some(gap) => format!("{found}\n(the read may be incomplete: {gap})"),
    }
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
    // The harness's state directory does not exist yet; the cover oracle reads the OS, so a directory of its own
    // names nothing.
    let early_dir = tempfile::tempdir().expect("HARNESS: tempdir for the cover oracle");
    let gateway = read_with_network_up(
        "bypass rule e2e: the default gateway",
        NETWORK_CONTROL,
        &|| hole_state(early_dir.path()),
        tun_engine::get_default_gateway_info,
    );
    let _hidden = hide_scoped_defaults(&gateway.interface_name);

    let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
    let config = ProxyConfig {
        server: entry_from(ss),
        local_port,
        tunnel_mode: TunnelMode::Full,
        filters: vec![bypass(HTTP_TARGET), bypass(NTP_TARGET)],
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

    // The Starts the bridge has acked: the `proxy stopped` lines its log holds once every session so far has ended.
    let mut sessions = 0;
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
        sessions += 1;
        let crossed = exchanges().await;
        let stop = timed(&mut harness, "Stop", BridgeRequest::Stop).await;
        let stop_acked = matches!(stop, BridgeResponse::Ack);
        let crossed = match crossed {
            Ok(()) => Ok(()),
            Err(why) => {
                let log = if stop_acked {
                    read_after_stop(&mut harness, sessions).await
                } else {
                    read_once(
                        &harness.log_file(),
                        "Stop did not Ack, so the bridge's stop was not waited for".to_string(),
                    )
                };
                let dials = bypass_dial_errors(&log);
                Err(format!(
                    "with the Start acked, {why}. The bridge's errors for these flows:\n{dials}"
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
