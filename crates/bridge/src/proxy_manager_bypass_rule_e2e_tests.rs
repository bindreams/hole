//! A Bypass rule reaches an internet address under the full tunnel.
//!
//! The test process dials, with plain sockets, two addresses a Bypass rule names. Their flows cross Hole's TUN, and
//! the bridge carries them out through `InterfaceEndpoint`: a socket bound to the upstream interface. On macOS that
//! socket's route is looked up in the interface's scope, which the split routes break when the interface has no scoped
//! default route (`tun_engine::routing`'s `bound_egress_privileged_tests` shows the lookup itself). The test holds
//! `hide_scoped_defaults` on the default interface, so the run has none.
//!
//! It also prints, from the bridge's log, how long the install's and the teardown's route commands took.
//!
//! Requires root or an elevated token and the staged dist binary. COUPLED NAME: the test's name holds `e2e_` and
//! `full_tunnel`, which `.config/nextest.toml`'s `global_net_state` filter matches, and `e2e_full_tunnel_bypass_rule_`,
//! which its success-output override matches.

use std::path::Path;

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

// Route-command spans =================================================================================================

/// How many `running route command` lines of `phase` `log` holds, and the time from the first to the last, read from
/// each line's leading timestamp. The phase is a field on the indented lines under the message.
fn route_command_span(log: &str, phase: &str) -> Result<(usize, time::Duration), String> {
    let mut stamps = Vec::new();
    let mut lines = log.lines().peekable();
    while let Some(line) = lines.next() {
        if !line.contains("running route command") {
            continue;
        }
        let mut line_phase = None;
        while let Some(field) = lines.next_if(|l| l.starts_with("  ")) {
            if let Some(value) = field.trim().strip_prefix("phase:") {
                line_phase = Some(value.trim().trim_matches(['"', '\'']).to_string());
            }
        }
        if line_phase.as_deref() != Some(phase) {
            continue;
        }
        let stamp = line.split_whitespace().next().unwrap_or_default();
        let stamp = time::OffsetDateTime::parse(stamp, &time::format_description::well_known::Rfc3339)
            .map_err(|e| format!("the timestamp {stamp:?} does not parse: {e}"))?;
        stamps.push(stamp);
    }
    match (stamps.first(), stamps.last()) {
        (Some(first), Some(last)) => Ok((stamps.len(), *last - *first)),
        _ => Err(format!("no `running route command` line of phase {phase}")),
    }
}

fn print_route_command_spans(log: &str) {
    for phase in ["setup", "teardown"] {
        match route_command_span(log, phase) {
            Ok((count, span)) => println!(
                "[bypass_rule_e2e] route commands of phase {phase}: {count} over {} ms",
                span.whole_milliseconds()
            ),
            Err(why) => println!("[bypass_rule_e2e] route commands of phase {phase}: {why}"),
        }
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
    let log_file = harness.log_file();
    let held = || hole_state(&state_dir);

    // Where the last run's lines start, so the spans are of one Start and its Stop.
    let mut run_log_start = 0;
    let outcome = rerun_uncovered("bypass rule e2e", NETWORK_CONTROL, &held, async || {
        run_log_start = std::fs::metadata(&log_file).map_or(0, |m| m.len() as usize);
        let start = harness
            .send(BridgeRequest::Start {
                config: config.clone(),
                attempt_id: "bypass-rule-e2e".into(),
                on_startup: Some(StartupBehavior::default()),
            })
            .await
            .expect("HARNESS: send Start");
        if !matches!(start, BridgeResponse::Ack) {
            return Err(format!("HARNESS: Start did not Ack, so nothing below ran: {start:?}"));
        }
        let crossed = exchanges().await;
        let stop = harness.send(BridgeRequest::Stop).await.expect("HARNESS: send Stop");
        if !matches!(stop, BridgeResponse::Ack) {
            return Err(format!(
                "HARNESS: Stop did not Ack: {stop:?} (the exchanges: {crossed:?})"
            ));
        }
        crossed.map_err(|why| format!("with the Start acked, {why}"))
    })
    .await;

    // Printed whatever the outcome: the spans of a red run are a measurement too.
    let log = std::fs::read(&log_file).unwrap_or_else(|e| panic!("HARNESS: read {}: {e}", log_file.display()));
    print_route_command_spans(&String::from_utf8_lossy(&log[run_log_start.min(log.len())..]));
    outcome.unwrap_or_else(|why| panic!("{why}"));
}
