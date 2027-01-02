//! End-to-end tests for the bridge, driven as a real subprocess spawned
//! from a staged dist directory.
//!
//! Each test:
//!
//! 1. Takes a reference to the process-scoped `dist_dir` fixture (staged
//!    once per test binary).
//! 2. Spawns a fresh `hole bridge run` subprocess via [`DistHarness::spawn`],
//!    which binds its own ephemeral IPC socket and writes route-recovery
//!    state into a per-test tempdir.
//! 3. Takes references to the process-scoped ssserver / http_target
//!    fixtures (shared across tests for speed).
//! 4. Sends a `BridgeRequest::Start` with an explicit `ProxyConfig { tunnel_mode: SocksOnly, ... }`
//!    over IPC. `SocksOnly` tells the bridge to bind its SOCKS5 listener
//!    without touching TUN, routes, or the wintun/DNS/gateway pipeline,
//!    so the subprocess does not need elevation.
//! 5. Runs a SOCKS5 HTTP round-trip through the bridge's local port to
//!    the `HttpTarget` fixture.
//! 6. Sends `BridgeRequest::Stop` and asserts the result.
//!
//! TUN tests go through the same pipeline with `tunnel_mode: Full` and are
//! `cfg(target_os = "windows")` + `labels = [TUN]` — NOT because macOS CI
//! cannot run elevated (it does: `proxy_manager_live_tun_permit_e2e_tests.rs`
//! and `proxy_manager_macos_full_tunnel_privileged_tests.rs` both do). Extending
//! this `mod tun`'s roundtrip proof to macOS stays explicitly out of scope
//! (); `proxy_manager_macos_full_tunnel_privileged_tests.rs`
//! covers macOS's Full-mode OS-effects seam instead, by a different method
//! (reading the OS's own state back, not a roundtrip).
//!
//! Two of the Full-mode tests prove tunnel *transit* — they dial
//! [`crate::test_support::net_discovery::UNOWNED_DSTS`], which nothing but the
//! in-TUN smoltcp stack can answer, once per address family. The
//! `_local_networking_intact` pair does not: it dials an address the host
//! holds, reached over the host's own on-link `/32`, so the packet never
//! enters `hole-tun`.
//!
//! None of these are vacuous for the `cfg(not(test))` dispatcher
//! substitution's sake: `DistHarness` runs `hole bridge run` as a real
//! subprocess from a staged dist directory, an ordinary non-`cfg(test)` build
//! where driver, device and dispatcher are all compiled in.

use crate::test_support::dist_fixture::*;
use crate::test_support::dist_harness::DistHarness;
use crate::test_support::http_target::HttpTarget;
use crate::test_support::net_discovery::{
    assert_host_does_not_own, block_every_in_tun_flow, probe_tcp, ProbeOutcome, PROBE_BUDGET, UNOWNED_DSTS,
};
use crate::test_support::port_alloc::{allocate_ephemeral_port, wait_for_port};
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::*;
use crate::test_support::socks5_client::{http_get_request, socks5_request};
use hole_common::config::ServerEntry;
use hole_common::protocol::{BridgeRequest, BridgeResponse, ConnectionState, ProxyConfig, SessionSource, TunnelMode};
use plugin_e2e::ssserver::random_password_for;
use shadowsocks::crypto::CipherKind;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use util::port_alloc::Protocols;

// Helpers =============================================================================================================

/// Build a `ServerEntry` from a shared `SsServerHandle` fixture.
pub(super) fn entry_from(ss: &SsServerHandle) -> ServerEntry {
    ServerEntry {
        id: "e2e-test".into(),
        name: "e2e-test".into(),
        server: ss.addr.ip().to_string().into(),
        server_port: ss.addr.port(),
        method: ss.method.into(),
        password: ss.password.clone().into(),
        plugin: ss.plugin.clone(),
        plugin_opts: ss.plugin_opts.clone(),
        validation: None,
    }
}

/// Assert that a SOCKS5 GET to `http` through `proxy_port` returns the
/// `HttpTarget` sentinel body and that the bytes crossed the ss server.
///
/// Sends a `Status` health check before polling the port so that a dead
/// proxy task produces a clear assertion ("proxy reports not running")
/// instead of a blind 10-second timeout on `wait_for_port`.
async fn assert_socks5_roundtrip(harness: &mut DistHarness, proxy_port: u16, http: &HttpTarget) {
    let target_addr = http.addr;
    eprintln!("[test] pid={} polling 127.0.0.1:{proxy_port}", std::process::id());
    // Health check: if the proxy task exited between Start and now,
    // the bridge's check_health() will notice and report another state than connected.
    let status = harness.send(BridgeRequest::Status).await.expect("send Status");
    match &status {
        BridgeResponse::Status { state, error, .. } => {
            assert_eq!(
                *state,
                ConnectionState::Connected,
                "proxy reports not running before SOCKS5 roundtrip (error: {error:?})"
            );
        }
        other => panic!("expected Status response, got {other:?}"),
    }

    let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}").parse().unwrap();
    // The bridge has already returned Ack from Start, but the SOCKS5
    // listener may not have reached `accept()` yet. Poll until it does.
    wait_for_port(proxy_addr, Duration::from_secs(10)).await;

    let totals_before = harness.tunnel_totals().await;
    let accepted_before = http.mark();
    let request = http_get_request(&target_addr, "/");
    let result = socks5_request(proxy_addr, target_addr, &request, 8192).await;

    http.assert_sentinel_roundtrip(accepted_before, "SOCKS5 request through bridge", result);
    harness.assert_tunnel_traffic_since(totals_before).await;
}

/// Full template: start a bridge subprocess, send Start with the given
/// `ProxyConfig`, do a SOCKS5 round-trip, send Stop, assert Ack.
async fn run_socks_only_e2e(dist: &Path, ss: &SsServerHandle, http: &HttpTarget) {
    let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
    let config = ProxyConfig {
        server: entry_from(ss),
        local_port,
        tunnel_mode: TunnelMode::SocksOnly,
        filters: vec![],
        dns: hole_common::config::DnsConfig {
            enabled: false,
            ..hole_common::config::DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    };

    let mut harness = DistHarness::spawn(dist).await.expect("spawn DistHarness");
    let resp = harness
        .send(BridgeRequest::Start {
            source: SessionSource::Explicit(Box::new(config)),
            attempt_id: "e2e".parse().unwrap(),
        })
        .await
        .expect("send Start");
    assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

    assert_socks5_roundtrip(&mut harness, local_port, http).await;

    let resp = harness
        .send(BridgeRequest::Stop { supersedes: Vec::new() })
        .await
        .expect("send Stop");
    assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");
}

// Core flow matrix ====================================================================================================

/// Test 1: SocksOnly mode, no plugin. Baseline — proves the dist harness +
/// SocksOnly config path work end-to-end.
#[skuld::test(labels = [DIST_BIN])]
fn e2e_none_socks_only_roundtrip(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(run_socks_only_e2e(dist, ss, http));
}

/// Metrics report tunnel traffic: after a SOCKS5 roundtrip through
/// a real ss-server, the FlowStat-backed metrics must show nonzero
/// cumulative totals in both directions (wire bytes through the tunnel).
/// A restart on a fresh port must reset the totals — a new `Server` means
/// a new `FlowStat`.
#[skuld::test(labels = [DIST_BIN])]
fn e2e_metrics_report_tunnel_traffic(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(async {
        let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config_template = ProxyConfig {
            server: entry_from(ss),
            local_port,
            tunnel_mode: TunnelMode::SocksOnly,
            filters: vec![],
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.expect("spawn DistHarness");
        let resp = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config_template.clone())),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .expect("send Start");
        assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

        assert_socks5_roundtrip(&mut harness, local_port, http).await;

        let resp = harness.send(BridgeRequest::Metrics).await.expect("send Metrics");
        let BridgeResponse::Metrics {
            bytes_in, bytes_out, ..
        } = resp
        else {
            panic!("expected Metrics response, got {resp:?}");
        };
        assert!(bytes_in > 0, "roundtrip response must register as download, got 0");
        assert!(bytes_out > 0, "roundtrip request must register as upload, got 0");

        let resp = harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .expect("send Stop");
        assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

        // Restart on a fresh port: totals must reset (dns.enabled = false,
        // so no forwarder self-test bytes — exactly zero before traffic).
        let local_port2 = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config2 = ProxyConfig {
            local_port: local_port2,
            ..config_template
        };
        let resp = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config2)),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .expect("send Start 2");
        assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

        let resp = harness.send(BridgeRequest::Metrics).await.expect("send Metrics 2");
        let BridgeResponse::Metrics {
            bytes_in, bytes_out, ..
        } = resp
        else {
            panic!("expected Metrics response, got {resp:?}");
        };
        assert_eq!(bytes_in, 0, "fresh session must start from zero totals");
        assert_eq!(bytes_out, 0, "fresh session must start from zero totals");

        let resp = harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .expect("send Stop 2");
        assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");
    });
}

/// Test 2: SocksOnly mode with galoshes (websocket, no TLS).
#[skuld::test(labels = [DIST_BIN, PORT_ALLOC])]
fn e2e_ws_socks_only_roundtrip(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_ws)] ss: &SsServerHandle,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(run_socks_only_e2e(dist, ss, http));
}

/// The bridge must honor galoshes' authoritative sitrep transports (`tcp,udp`) rather than the
/// readiness self-probe's hardcoded TCP-only, so a galoshes chain reports
/// `udp_proxy_available = true`; otherwise Full-mode galoshes UDP is wrongly dropped. Asserts the
/// start-time chain transports via the Status endpoint, with no data flow, so it is independent of
/// the e2e roundtrip path.
#[skuld::test(labels = [DIST_BIN, PORT_ALLOC])]
fn e2e_galoshes_chain_reports_udp_available(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_ws)] ss: &SsServerHandle,
) {
    rt().block_on(async {
        let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config = ProxyConfig {
            server: entry_from(ss),
            local_port,
            tunnel_mode: TunnelMode::SocksOnly,
            filters: vec![],
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4075,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.expect("spawn DistHarness");
        let resp = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config)),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .expect("send Start");
        assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

        let status = harness.send(BridgeRequest::Status).await.expect("send Status");
        match status {
            BridgeResponse::Status {
                state,
                udp_proxy_available,
                error,
                ..
            } => {
                assert_eq!(
                    state,
                    ConnectionState::Connected,
                    "bridge not running (error: {error:?})"
                );
                assert!(
                    udp_proxy_available,
                    "galoshes chain must report UDP available — the bridge must honor the tcp,udp sitrep (ExpectSitrep)"
                );
            }
            other => panic!("expected Status response, got {other:?}"),
        }

        harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .expect("send Stop");
    });
}

/// Test 3: SocksOnly mode with galoshes (websocket + TLS). `cfg(not(windows))`:
/// the server presents a self-signed cert and v2ray-core's `getCertPool` drops
/// custom certs on Windows (same limit as `plugin-e2e`'s `galoshes_ws_tls_roundtrip`).
#[cfg(not(target_os = "windows"))]
#[skuld::test(labels = [DIST_BIN, PORT_ALLOC])]
fn e2e_ws_tls_socks_only_roundtrip(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_ws_tls)] ss: &SsServerHandle,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(run_socks_only_e2e(dist, ss, http));
}

/// Test 4: SocksOnly mode with galoshes (QUIC, auto-TLS). Off Windows: QUIC
/// auto-enables TLS and v2ray-core's `getCertPool` drops the custom cert on
/// Windows (same limit as `e2e_ws_tls_socks_only_roundtrip`).
#[cfg(not(target_os = "windows"))]
#[skuld::test(labels = [DIST_BIN, PORT_ALLOC])]
fn e2e_quic_socks_only_roundtrip(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_quic)] ss: &SsServerHandle,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(run_socks_only_e2e(dist, ss, http));
}

// Unowned-destination capture =========================================================================================

/// Probe every [`UNOWNED_DSTS`] entry, one blocking connect per address
/// family, concurrently.
///
/// Concurrent because the families are independent and each probe pays the
/// full [`PROBE_BUDGET`] when its destination is dark; serialising them would
/// double that for no signal. `spawn_blocking` because `probe_tcp` is a
/// blocking connect and must not sit on a runtime worker.
async fn probe_unowned_destinations() -> Vec<(SocketAddr, ProbeOutcome)> {
    let probes: Vec<_> = UNOWNED_DSTS
        .into_iter()
        .map(|dst| tokio::task::spawn_blocking(move || (dst, probe_tcp(dst))))
        .collect();
    let mut outcomes = Vec::with_capacity(probes.len());
    for probe in probes {
        outcomes.push(probe.await.expect("probe task"));
    }
    outcomes
}

/// Drive one arm of the capture proof: start a bridge in `mode` and probe
/// [`UNOWNED_DSTS`], destinations this host does not hold and nothing routes.
///
/// Under `TunnelMode::Full` the bridge's split covering each destination
/// captures the SYN (see [`UNOWNED_DSTS`] for which) and the engine's smoltcp
/// stack answers it, `set_any_ip(true)`
/// making it answer for an arbitrary destination, so a connect that gets *any*
/// answer is proof the packet crossed `hole-tun`. Under `SocksOnly` no routes
/// are installed and the destinations stay dark.
///
/// Both arms come from this one function on purpose: they cannot drift, and a
/// change that breaks capture flips exactly one of them. Every probe here —
/// precondition, capture and teardown alike — uses the one [`PROBE_BUDGET`],
/// so the two arms observe over the same window; see that constant for what
/// asymmetric budgets cost.
///
/// Takes no `HttpTarget` — there is no listener to reach, and taking one would
/// invite a reader to think there is. This proves capture-and-answer at the
/// device, not payload delivery to a far side; the latter needs a second host.
async fn run_unowned_destination_e2e(dist: &Path, ss: &SsServerHandle, mode: TunnelMode) {
    for dst in UNOWNED_DSTS {
        assert_host_does_not_own(dst.ip());
    }

    for (dst, before) in probe_unowned_destinations().await {
        assert_eq!(
            before,
            ProbeOutcome::NoAnswer,
            "ENVIRONMENT problem (not the bridge): {dst} must be dark before Start, got {before:?}. \
             Something on this host or network answers documentation address space, which voids the oracle."
        );
    }

    let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
    let config = ProxyConfig {
        server: entry_from(ss),
        local_port,
        tunnel_mode: mode,
        filters: block_every_in_tun_flow(),
        dns: hole_common::config::DnsConfig {
            enabled: false,
            ..hole_common::config::DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    };

    let mut harness = DistHarness::spawn(dist).await.expect("spawn DistHarness");
    let resp = harness
        .send(BridgeRequest::Start {
            source: SessionSource::Explicit(Box::new(config)),
            attempt_id: "e2e".parse().unwrap(),
        })
        .await
        .expect("send Start");
    assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

    // A rule that fails to compile is dropped, not enforced, so a matcher or
    // serialization regression would silently remove the re-entry guard.
    // Caveat: a SocksOnly session has no filter rules, so on the SocksOnly arm it is vacuously empty. Real guard on
    // Full, no-op on the control.
    let status = harness.send(BridgeRequest::Status).await.expect("send Status");
    let BridgeResponse::Status {
        state,
        error,
        invalid_filters,
        ..
    } = status
    else {
        panic!("expected Status response, got {status:?}");
    };
    assert_eq!(
        state,
        ConnectionState::Connected,
        "proxy reports not running after Start (error: {error:?})"
    );
    assert!(
        invalid_filters.is_empty(),
        "the catch-all Block rules must compile, got {invalid_filters:?}"
    );

    for (dst, outcome) in probe_unowned_destinations().await {
        match mode {
            TunnelMode::Full => assert!(
                matches!(
                    outcome,
                    ProbeOutcome::Answered | ProbeOutcome::Refused | ProbeOutcome::Reset
                ),
                "Full mode must capture {dst} and answer its SYN from inside hole-tun, got {outcome:?}. \
                 Either the split routes no longer capture the flow (a real regression), or the host had no \
                 source address for this family to send into hole-tun (`fd00::ff00:1/64` reaches smoltcp's \
                 address list only — nothing assigns an IPv6 address to the adapter), or the runner is starved \
                 and the handshake did not complete within {PROBE_BUDGET:?}."
            ),
            TunnelMode::SocksOnly => assert_eq!(
                outcome,
                ProbeOutcome::NoAnswer,
                "SocksOnly installs no routes, so {dst} must stay dark, got {outcome:?}. \
                 An answer here means something other than this bridge captured the SYN — a concurrently \
                 running Full-mode test, or a host/network that answers documentation address space."
            ),
        }
    }

    let resp = harness
        .send(BridgeRequest::Stop { supersedes: Vec::new() })
        .await
        .expect("send Stop");
    assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

    for (dst, after) in probe_unowned_destinations().await {
        assert_eq!(
            after,
            ProbeOutcome::NoAnswer,
            "{dst} must be dark again after Stop, got {after:?}; a leftover answer means the split routes \
             survived teardown"
        );
    }
}

/// The falsifier for the two capture tests, run unprivileged on every lane
/// they never reach: the same helper, the same probes, the same budget, with
/// only `tunnel_mode` changed. `SocksOnly` installs no routes, so the
/// destinations must stay dark.
///
/// `serial = TUN` without `labels = [TUN]` is deliberate. The capture tests
/// install host-wide splits that make [`UNOWNED_DSTS`] answer for every process
/// on the box; run concurrently, this test would observe those routes and
/// report "the environment answers documentation address space" — the most
/// expensive possible misdiagnosis. skuld evaluates `serial` independently of
/// selection, so this stays unlabelled for filtering (it runs on the
/// unprivileged `!tun` lane) while being mutually excluded from every `TUN`
/// test in the binary.
#[skuld::test(labels = [DIST_BIN], serial = TUN)]
fn e2e_socks_only_leaves_unowned_destination_unreachable(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
) {
    rt().block_on(run_unowned_destination_e2e(dist, ss, TunnelMode::SocksOnly));
}

// TUN matrix (Windows admin only) =====================================================================================

/// COUPLED NAMES: every test in here must be named `e2e_…full_tunnel…`.
/// `.config/nextest.toml`'s `global_net_state` filter selects them by that
/// shape — skuld gives libtest the bare function name, so there is no module
/// path to anchor on.
///
/// What the group buys is nextest's cross-binary thread budget, not mutual
/// exclusion: what keeps these off the tun-engine WFP tests is `serial = TUN`
/// on every member, which skuld enforces through a workspace-shared DB.
/// Dropping the name shape loses the thread budget; dropping `serial = TUN` is
/// what races global OS state, and `max-threads = 1` will not save it.
#[cfg(target_os = "windows")]
mod tun {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Fetch the sentinel over a plain TCP connect, with no proxy configured.
    ///
    /// Loopback stays reachable throughout: the test's shadowsocks server is
    /// loopback-bound, and the bridge installs no gateway bypass for a loopback
    /// server (loopback is on-link via `127.0.0.0/8`, more specific than the
    /// split that covers it — see `tun_engine::routing`).
    async fn direct_http_get(target_addr: SocketAddr) -> Vec<u8> {
        let mut sock = tokio::net::TcpStream::connect(target_addr)
            .await
            .expect("direct TCP connect to http_target");
        let request = http_get_request(&target_addr, "/");
        sock.write_all(&request).await.expect("write HTTP request");
        let mut response = Vec::new();
        sock.read_to_end(&mut response).await.expect("read HTTP response");
        response
    }

    /// Start a bridge in Full mode and prove the host's own primary IPv4 is
    /// still reachable, with the sentinel body coming back over that path.
    ///
    /// Not transit coverage. The host holds that address and reaches it over
    /// its own on-link `/32`, which beats whichever of the bridge's split
    /// routes covers it on longest-prefix match, so the packet never
    /// reaches `hole-tun` — which is also why the catch-all Block rules below
    /// cannot fire on it, and why no companion `Bypass` rule is added (a rule
    /// that can never match would only mislead). For transit see
    /// [`e2e_none_full_tunnel_captures_unowned_destination`].
    async fn run_full_tunnel_local_networking_e2e(dist: &Path, ss: &SsServerHandle, http: &HttpTarget) {
        let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config = ProxyConfig {
            server: entry_from(ss),
            local_port,
            tunnel_mode: TunnelMode::Full,
            filters: block_every_in_tun_flow(),
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.expect("spawn DistHarness");
        let resp = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config)),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .expect("send Start");
        assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");

        // Direct TCP to `http.addr`, the host's own primary non-loopback
        // IPv4. Delivered locally by the host stack, not through the tunnel.
        let accepted_before = http.mark();
        let response = direct_http_get(http.addr).await;
        http.assert_sentinel_response(accepted_before, &response);

        let resp = harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .expect("send Stop");
        assert!(matches!(resp, BridgeResponse::Ack), "expected Ack, got {resp:?}");
    }

    /// Test 5: Full mode (TUN + routing), no plugin. Requires Windows admin.
    ///
    /// Proves exactly three things: Full mode starts under elevation; the
    /// host's own primary IPv4 stays reachable throughout; the sentinel body
    /// comes back over that local path. It is not transit coverage — see
    /// [`run_full_tunnel_local_networking_e2e`].
    ///
    /// Serial because every TUN test binds the hardcoded `hole-tun` device
    /// name. Cross-binary thread budget comes from `.config/nextest.toml`'s
    /// `global_net_state` group — see the note on this module.
    #[skuld::test(labels = [DIST_BIN, TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn e2e_none_full_tunnel_local_networking_intact(
        #[fixture(dist_dir)] dist: &Path,
        #[fixture(ssserver_none)] ss: &SsServerHandle,
        #[fixture(http_target_ipv4)] http: &HttpTarget,
    ) {
        rt().block_on(run_full_tunnel_local_networking_e2e(dist, ss, http));
    }

    /// Test 6: the same local-networking proof with a galoshes (websocket)
    /// chain configured. Windows-admin only — the enclosing `mod tun` is
    /// `cfg(target_os = "windows")` and TUN needs elevation.
    ///
    /// This runs after its `_none_` sibling, and that ordering is why the
    /// bridge must never bypass a loopback server: the sibling's
    /// loopback-bound server would leave a `127.0.0.1/32 → gateway` route
    /// behind, hijacking all loopback and black-holing this test's
    /// galoshes-server readiness self-probe.
    #[skuld::test(labels = [DIST_BIN, PORT_ALLOC, TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn e2e_ws_full_tunnel_local_networking_intact(
        #[fixture(dist_dir)] dist: &Path,
        #[fixture(ssserver_ws)] ss: &SsServerHandle,
        #[fixture(http_target_ipv4)] http: &HttpTarget,
    ) {
        rt().block_on(run_full_tunnel_local_networking_e2e(dist, ss, http));
    }

    /// Full mode, no plugin: a SYN to a destination this host does not hold
    /// and nothing routes — one per address family — is captured by the split
    /// routes and answered from inside `hole-tun`. Requires Windows admin.
    ///
    /// Falsified from the other side by
    /// [`super::e2e_socks_only_leaves_unowned_destination_unreachable`],
    /// which runs the same helper with `SocksOnly` and requires darkness.
    #[skuld::test(labels = [DIST_BIN, TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn e2e_none_full_tunnel_captures_unowned_destination(
        #[fixture(dist_dir)] dist: &Path,
        #[fixture(ssserver_none)] ss: &SsServerHandle,
    ) {
        rt().block_on(run_unowned_destination_e2e(dist, ss, TunnelMode::Full));
    }

    /// The same capture proof with a galoshes (websocket) chain configured.
    ///
    /// This runs after its `_none_` sibling, for the same loopback-bypass
    /// reason documented on `e2e_ws_full_tunnel_local_networking_intact`.
    #[skuld::test(labels = [DIST_BIN, PORT_ALLOC, TUN, GLOBAL_NET_STATE], serial = TUN)]
    fn e2e_ws_full_tunnel_captures_unowned_destination(
        #[fixture(dist_dir)] dist: &Path,
        #[fixture(ssserver_ws)] ss: &SsServerHandle,
    ) {
        rt().block_on(run_unowned_destination_e2e(dist, ss, TunnelMode::Full));
    }
}

// Lifecycle matrix ====================================================================================================

/// Test 7: starting twice without stopping returns the typed `AlreadyRunning`
/// failure from the second start (the dist harness parses the 500 `StartError`).
#[skuld::test(labels = [DIST_BIN])]
fn lifecycle_start_twice_returns_error(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
) {
    rt().block_on(async {
        let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config = ProxyConfig {
            server: entry_from(ss),
            local_port,
            tunnel_mode: TunnelMode::SocksOnly,
            filters: vec![],
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.unwrap();
        let resp1 = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config.clone())),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .unwrap();
        assert!(matches!(resp1, BridgeResponse::Ack));

        let resp2 = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config)),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .unwrap();
        // The second start returns the typed AlreadyRunning (500 StartError).
        assert!(
            matches!(
                resp2,
                BridgeResponse::StartFailed(hole_common::protocol::FailedStart {
                    error: hole_common::protocol::StartError::AlreadyRunning,
                    ..
                })
            ),
            "expected StartFailed(AlreadyRunning) on second start, got {resp2:?}"
        );

        harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .unwrap();
    });
}

/// Test 8: stopping a bridge that never started is a clean noop. The
/// handle subprocess goes straight from its initial Stopped state through
/// another Stopped, returning Ack.
#[skuld::test(labels = [DIST_BIN])]
fn lifecycle_stop_when_idle_is_noop(#[fixture(dist_dir)] dist: &Path) {
    rt().block_on(async {
        let mut harness = DistHarness::spawn(dist).await.unwrap();
        let resp = harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .unwrap();
        assert!(
            matches!(resp, BridgeResponse::Ack),
            "Stop on idle bridge should Ack, got {resp:?}"
        );
    });
}

/// Test 9: a disconnect, then a connect with another local_port. The new
/// port must bind; the subprocess keeps running throughout.
#[skuld::test(labels = [DIST_BIN])]
fn lifecycle_reconnect_changes_local_port(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(async {
        let port1 = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config1 = ProxyConfig {
            server: entry_from(ss),
            local_port: port1,
            tunnel_mode: TunnelMode::SocksOnly,
            filters: vec![],
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.unwrap();
        harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config1.clone())),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .unwrap();
        assert_socks5_roundtrip(&mut harness, port1, http).await;

        let port2 = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        assert_ne!(port1, port2, "ephemeral allocator should give a fresh port");
        let config2 = ProxyConfig {
            local_port: port2,
            ..config1
        };
        harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .unwrap();
        let resp = harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config2)),
                attempt_id: "e2e-again".parse().unwrap(),
            })
            .await
            .unwrap();
        assert!(
            matches!(resp, BridgeResponse::Ack),
            "the reconnect should Ack, got {resp:?}"
        );
        assert_socks5_roundtrip(&mut harness, port2, http).await;

        harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .unwrap();
    });
}

/// Test 10: SocksOnly mode writes no route record.
#[skuld::test(labels = [DIST_BIN])]
fn lifecycle_state_file_absent_in_socks_only_mode(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_none)] ss: &SsServerHandle,
) {
    rt().block_on(async {
        let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config = ProxyConfig {
            server: entry_from(ss),
            local_port,
            tunnel_mode: TunnelMode::SocksOnly,
            filters: vec![],
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.unwrap();
        harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config)),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .unwrap();

        // The spawned bridge names its record by the same start of the computer.
        let boot = crate::boot_session::this_boot();
        for record in tun_engine::routing::state::files(&harness.files.state_dir, boot.as_ref()) {
            let record = record.path();
            assert!(!record.exists(), "SocksOnly mode left a route record at {record:?}");
        }

        harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .unwrap();
    });
}

// Cipher matrix =======================================================================================================

/// Test 11: chacha20-ietf-poly1305 cipher round-trips through a dist-backed
/// SocksOnly bridge. Uses a one-shot real ss-server spawned in-test because
/// the process-scoped `ssserver_*` fixtures are pinned to `aes-256-gcm`.
///
/// `[PORT_ALLOC] + serial = PORT_ALLOC`: the test inline-spawns an SS
/// server (no `ssserver_*` fixture), so it does not inherit the
/// label and must declare it explicitly. See `PORT_ALLOC`'s docstring.
#[skuld::test(labels = [DIST_BIN, PORT_ALLOC], serial = PORT_ALLOC)]
fn cipher_chacha20_ietf_poly1305_roundtrip(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(async {
        let method = CipherKind::CHACHA20_POLY1305;
        let password = random_password_for(method);
        route_ss_server_logs();
        let (ss_addr, _ss_handle) = plugin_e2e::ssserver::start_real_ss_server(method, &password).await;

        let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config = ProxyConfig {
            server: ServerEntry {
                id: "cipher-test".into(),
                name: "cipher-test".into(),
                server: ss_addr.ip().to_string().into(),
                server_port: ss_addr.port(),
                method: "chacha20-ietf-poly1305".into(),
                password: password.into(),
                plugin: None,
                plugin_opts: None,
                validation: None,
            },
            local_port,
            tunnel_mode: TunnelMode::SocksOnly,
            filters: vec![],
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.unwrap();
        harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config)),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .unwrap();
        assert_socks5_roundtrip(&mut harness, local_port, http).await;
        harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .unwrap();
    });
}

/// Test 12: 2022-blake3-aes-256-gcm cipher round-trip. Enabled via the
/// `aead-cipher-2022` feature on `shadowsocks-service`.
///
/// `[PORT_ALLOC] + serial = PORT_ALLOC`: same rationale as
/// `cipher_chacha20_ietf_poly1305_roundtrip` — inline-spawned SS
/// server, no `ssserver_*` fixture to propagate the label from.
#[skuld::test(labels = [DIST_BIN, PORT_ALLOC], serial = PORT_ALLOC)]
fn cipher_2022_blake3_aes_256_gcm_roundtrip(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(http_target_loopback)] http: &HttpTarget,
) {
    rt().block_on(async {
        let method = CipherKind::AEAD2022_BLAKE3_AES_256_GCM;
        let password = random_password_for(method);
        route_ss_server_logs();
        let (ss_addr, _ss_handle) = plugin_e2e::ssserver::start_real_ss_server(method, &password).await;

        let local_port = allocate_ephemeral_port(Protocols::TCP | Protocols::UDP).await;
        let config = ProxyConfig {
            server: ServerEntry {
                id: "cipher-test".into(),
                name: "cipher-test".into(),
                server: ss_addr.ip().to_string().into(),
                server_port: ss_addr.port(),
                method: "2022-blake3-aes-256-gcm".into(),
                password: password.into(),
                plugin: None,
                plugin_opts: None,
                validation: None,
            },
            local_port,
            tunnel_mode: TunnelMode::SocksOnly,
            filters: vec![],
            dns: hole_common::config::DnsConfig {
                enabled: false,
                ..hole_common::config::DnsConfig::default()
            },
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        };

        let mut harness = DistHarness::spawn(dist).await.unwrap();
        harness
            .send(BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(config)),
                attempt_id: "e2e".parse().unwrap(),
            })
            .await
            .unwrap();
        assert_socks5_roundtrip(&mut harness, local_port, http).await;
        harness
            .send(BridgeRequest::Stop { supersedes: Vec::new() })
            .await
            .unwrap();
    });
}

// IPv6 axis ===========================================================================================================

/// Test 13: ws plugin, SocksOnly mode, IPv6 HTTP target on `[::1]`.
#[skuld::test(labels = [DIST_BIN, PORT_ALLOC, IPV6], serial = IPV6)]
fn ipv6_ws_socks_only_roundtrip(
    #[fixture(dist_dir)] dist: &Path,
    #[fixture(ssserver_ws)] ss: &SsServerHandle,
    #[fixture(http_target_ipv6)] http: &HttpTarget,
) {
    rt().block_on(run_socks_only_e2e(dist, ss, http));
}
