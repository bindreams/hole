//! Tests for [`server_test::run_server_test`].
//!
//! Each test stands up a real shadowsocks server fixture (via `shadowsocks-service`
//! with the `server` feature, dev-dep) bound to `127.0.0.1:0`, plus a tiny tokio
//! TCP "fake sentinel" listener. The test runner is then pointed at the fixture
//! and asserted against.
//!
//! The server/sentinel/port helpers live in the crate-wide `test_support`
//! module so `proxy_manager_e2e_tests.rs` can reuse them.

// Sanctioned per-test CancellationToken::new (no caller-side token in these unit
// fixtures). See clippy.toml.
#![allow(clippy::disallowed_methods)]

use super::{run_server_test, Ipv6Blocked, TestConfig, TestEnd};
use crate::dns::bootstrap::BootstrapResolver;
use crate::dns::forwarder::UpstreamCause;
use crate::proxy::{BridgeExe, PluginResolveError};
use crate::test_support::doh_stub::FailingQuerier;
use crate::test_support::plugin_install::{fake_install_with_unspawnable_ex_ray, install_with_built_ex_ray};
use crate::test_support::port_alloc::wait_for_port;
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::PORT_ALLOC;
use hole_common::config::ServerEntry;
use hole_common::protocol::ServerTestOutcome;
use plugin_e2e::locators::locate_ex_ray;
use plugin_e2e::sentinel::start_fake_sentinel;
use plugin_e2e::ssserver::{
    start_real_ss_server, start_real_ss_server_with_plugin_ws, TEST_METHOD, TEST_METHOD_STR, TEST_PASSWORD,
};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Build a [`ServerEntry`] for the runner under test.
fn entry(host: &str, port: u16, method: &str, password: &str) -> ServerEntry {
    ServerEntry {
        id: "test-entry".into(),
        name: "test".into(),
        server: host.into(),
        server_port: port,
        method: method.into(),
        password: password.into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

/// A computer that no network connects.
fn no_uplink() -> tun_engine::gateway::DefaultInterfaces {
    tun_engine::gateway::DefaultInterfaces {
        ipv4: Ok(None),
        ipv6: Ok(None),
    }
}

/// Fast defaults for tests that don't need plugin startup.
///
/// These tests do not touch the routing table, so tight timeouts are
/// safe. If CI fails, investigate root cause rather than bumping these.
fn fast_test_config(sentinel_a: SocketAddr, sentinel_b: SocketAddr) -> TestConfig {
    TestConfig {
        preflight_timeout: Duration::from_millis(500),
        ss_connect_timeout: Duration::from_millis(800),
        sentinel_read_timeout: Duration::from_millis(800),
        sentinels: [sentinel_a.to_string(), sentinel_b.to_string()],
        plugin_source: Default::default(),
        dns: hole_common::config::DnsConfig::default(),
        bootstrap: Default::default(),
        uplinks: no_uplink,
        blocked_ipv6: None,
    }
}

// Tests ===============================================================================================================

/// Sanity test for the [`start_real_ss_server`] fixture: bind it, accept one
/// raw TCP connect (no shadowsocks handshake), and verify both addresses are
/// loopback. This guards against fixture-API drift in `shadowsocks-service`
/// — if it stops compiling, every other test in this file fails too.
///
/// `[PORT_ALLOC] + serial = PORT_ALLOC` because the test inline-calls
/// `start_real_ss_server` (which allocates a loopback port) without
/// going through an `ssserver_*` fixture, so the label does not
/// propagate transitively. See `PORT_ALLOC`'s docstring.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn fixture_starts_real_ss_server() {
    rt().block_on(async {
        let (svr_addr, _svr_handle) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        assert!(svr_addr.ip().is_loopback(), "server bound to non-loopback");
        assert_ne!(svr_addr.port(), 0, "server port not assigned");

        // Raw TCP connect — proves the listener is up. We do NOT speak
        // shadowsocks here; the full-protocol path is exercised by the
        // other tests.
        let stream = tokio::net::TcpStream::connect(svr_addr).await.unwrap();
        assert!(stream.peer_addr().unwrap().ip().is_loopback());
    });
}

/// Build a [`TestConfig`] pointing at a single bogus IP for both sentinels.
/// Used by the pre-flight tests, where the test never reaches Phase 3.
///
/// Empty `servers` + `allow_insecure_bootstrap = true`: the DoH loop has no
/// resolver to try, so the bootstrap skips straight to the OS resolver. No live
/// DoH endpoint is contacted.
fn preflight_only_config() -> TestConfig {
    let bogus: SocketAddr = "127.0.0.1:1".parse().unwrap();
    TestConfig {
        // The production budget: below it, a refusal cannot be typed as one
        // on Windows, which is the whole subject of these tests.
        preflight_timeout: crate::server_test::PREFLIGHT_TIMEOUT,
        ss_connect_timeout: Duration::from_millis(500),
        sentinel_read_timeout: Duration::from_millis(500),
        sentinels: [bogus.to_string(), bogus.to_string()],
        plugin_source: Default::default(),
        dns: hole_common::config::DnsConfig {
            servers: Vec::new(),
            allow_insecure_bootstrap: true,
            ..hole_common::config::DnsConfig::default()
        },
        bootstrap: Default::default(),
        uplinks: no_uplink,
        blocked_ipv6: None,
    }
}

/// Test 1: happy path. Real server, valid credentials, fake sentinel that
/// returns a HTTP-prefixed response. Should produce
/// [`ServerTestOutcome::Reachable`] with `latency_ms >= 1`.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn run_test_returns_reachable_for_valid_credentials() {
    rt().block_on(async {
        let (svr_addr, _svr_handle) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        let (sentinel_a, _sa) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let (sentinel_b, _sb) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;

        let entry = entry(
            &svr_addr.ip().to_string(),
            svr_addr.port(),
            TEST_METHOD_STR,
            TEST_PASSWORD,
        );
        let cfg = fast_test_config(sentinel_a, sentinel_b);

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        match outcome {
            ServerTestOutcome::Reachable { latency_ms } => {
                assert!(latency_ms >= 1, "latency_ms must be clamped to >= 1");
            }
            other => panic!("expected Reachable, got {other:?}"),
        }
    });
}

/// Test 2: DNS failure for unresolvable host.
///
/// Uses the RFC 2606-reserved `.invalid` TLD, which compliant resolvers MUST
/// fail. Caveat: some captive-portal / ISP DNS hijacks return a synthetic
/// A record for unknown names; on those networks the test will reach the
/// TCP-connect phase and fail with `TcpRefused`/`TcpTimeout` instead. CI
/// runners (GitHub Actions) do not hijack DNS, so this is CI-deterministic.
/// On a contributor's hostile-DNS local network, accept any preflight failure.
#[skuld::test]
fn run_test_returns_dns_failed_for_unresolvable_host() {
    rt().block_on(async {
        let entry = entry("no-such-host.invalid", 8388, TEST_METHOD_STR, TEST_PASSWORD);
        let cfg = preflight_only_config();
        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        match outcome {
            ServerTestOutcome::DnsFailed => {}
            // Tolerate the captive-portal hijack case for off-CI runs:
            ServerTestOutcome::TcpRefused | ServerTestOutcome::TcpTimeout => {
                eprintln!(
                    "WARNING: .invalid TLD resolved to a synthetic address — \
                     local DNS appears to hijack NXDOMAIN. Test still passes."
                );
            }
            other => panic!("expected DnsFailed (or hijack-fallback), got {other:?}"),
        }
    });
}

/// Test 3: TCP connection refused for a closed loopback port.
///
/// Every supported platform refuses `127.0.0.1:1` — the kernel sends RST.
/// Windows just bills the connecting socket for its own SYN-retransmission
/// budget before reporting it, which `preflight_timeout` clears
/// (`server_test::PREFLIGHT_TIMEOUT`); see `util::syn_budget`. So the
/// verdict is `TcpRefused` everywhere: a branch accepting `TcpTimeout` too
/// would assert nothing about the classifier under test.
#[skuld::test]
fn run_test_returns_tcp_refused_for_closed_port() {
    rt().block_on(async {
        let entry = entry("127.0.0.1", 1, TEST_METHOD_STR, TEST_PASSWORD);
        let cfg = preflight_only_config();
        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            matches!(outcome, ServerTestOutcome::TcpRefused),
            "expected TcpRefused, got {outcome:?}"
        );
    });
}

/// Test 5: tunnel handshake failed for wrong password.
///
/// Server is started with [`TEST_PASSWORD`]; runner is called with a
/// different password. The server's AEAD decrypt fails on the address frame,
/// it closes the stream, and the runner observes EOF on its first read →
/// [`ServerTestOutcome::TunnelHandshakeFailed`].
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn run_test_returns_tunnel_handshake_failed_for_wrong_password() {
    rt().block_on(async {
        let (svr_addr, _svr) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        let (sentinel_a, _sa) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let (sentinel_b, _sb) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;

        let entry = entry(
            &svr_addr.ip().to_string(),
            svr_addr.port(),
            TEST_METHOD_STR,
            "definitely-not-the-right-password",
        );
        let cfg = fast_test_config(sentinel_a, sentinel_b);

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            matches!(outcome, ServerTestOutcome::TunnelHandshakeFailed),
            "expected TunnelHandshakeFailed, got {outcome:?}"
        );
    });
}

/// Test 6: tunnel handshake failed for wrong cipher.
///
/// Server is started with `aes-256-gcm`; runner uses `chacha20-ietf-poly1305`.
/// Same observable behavior as test 5 — the AEAD frame fails to decrypt and
/// the server closes the stream.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn run_test_returns_tunnel_handshake_failed_for_wrong_cipher() {
    rt().block_on(async {
        let (svr_addr, _svr) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        let (sentinel_a, _sa) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let (sentinel_b, _sb) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;

        let entry = entry(
            &svr_addr.ip().to_string(),
            svr_addr.port(),
            "chacha20-ietf-poly1305",
            TEST_PASSWORD,
        );
        let cfg = fast_test_config(sentinel_a, sentinel_b);

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            matches!(outcome, ServerTestOutcome::TunnelHandshakeFailed),
            "expected TunnelHandshakeFailed, got {outcome:?}"
        );
    });
}

/// Test 7: sentinel mismatch — bytes flow back, but they don't start with
/// `"HTTP"`. The test must encode the first ~5 bytes as hex and report
/// [`ServerTestOutcome::SentinelMismatch`].
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn run_test_returns_sentinel_mismatch_for_garbage_response() {
    rt().block_on(async {
        let (svr_addr, _svr) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        // Six all-zero bytes — definitely not "HTTP".
        let (sentinel_a, _sa) = start_fake_sentinel(vec![0u8, 0, 0, 0, 0, 0]).await;
        let (sentinel_b, _sb) = start_fake_sentinel(vec![0u8, 0, 0, 0, 0, 0]).await;

        let entry = entry(
            &svr_addr.ip().to_string(),
            svr_addr.port(),
            TEST_METHOD_STR,
            TEST_PASSWORD,
        );
        let cfg = fast_test_config(sentinel_a, sentinel_b);

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        match outcome {
            ServerTestOutcome::SentinelMismatch { detail } => {
                assert!(
                    detail.starts_with("000000"),
                    "detail should hex-encode the bytes, got {detail:?}"
                );
            }
            other => panic!("expected SentinelMismatch, got {other:?}"),
        }
    });
}

/// Test 8: server cannot reach internet — handshake succeeds but the
/// upstream sentinel closes the connection immediately (simulating an
/// upstream that cannot service the request).
///
/// The SS server decrypts our address frame successfully, connects to the
/// fake sentinel, forwards the HEAD request, receives EOF on its upstream
/// half, and closes the tunnel side. The runner observes EOF on its first
/// read → [`ServerTestOutcome::ServerCannotReachInternet`].
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn run_test_returns_server_cannot_reach_internet_when_sentinels_close_empty() {
    rt().block_on(async {
        let (svr_addr, _svr) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        // Empty response — fake sentinel reads our HEAD, writes nothing,
        // closes its socket. This is the cleanest simulation of "upstream
        // accepted connection but had nothing to say".
        let (sentinel_a, _sa) = start_fake_sentinel(vec![]).await;
        let (sentinel_b, _sb) = start_fake_sentinel(vec![]).await;

        let entry = entry(
            &svr_addr.ip().to_string(),
            svr_addr.port(),
            TEST_METHOD_STR,
            TEST_PASSWORD,
        );
        let cfg = fast_test_config(sentinel_a, sentinel_b);

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            matches!(outcome, ServerTestOutcome::ServerCannotReachInternet),
            "expected ServerCannotReachInternet, got {outcome:?}"
        );
    });
}

/// Test 9: a plugin Hole does not ship is refused, not looked up.
///
/// The runner asks for a plugin called `plugin-that-does-not-exist`, which
/// Hole does not bundle. Resolution refuses it before any spawn, surfaced as
/// [`ServerTestOutcome::PluginStartFailed`] naming the bundled plugins.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn run_test_returns_plugin_start_failed_for_bad_plugin_path() {
    rt().block_on(async {
        let (svr_addr, _svr) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        let (sentinel_a, _sa) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let (sentinel_b, _sb) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;

        let mut entry = entry(
            &svr_addr.ip().to_string(),
            svr_addr.port(),
            TEST_METHOD_STR,
            TEST_PASSWORD,
        );
        entry.plugin = Some("plugin-that-does-not-exist".into());
        let cfg = fast_test_config(sentinel_a, sentinel_b);

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        match outcome {
            ServerTestOutcome::PluginStartFailed { detail } => {
                assert!(
                    detail.contains("plugin-that-does-not-exist") && detail.contains("Bundled plugins:"),
                    "detail should name the plugin and list the bundled ones: {detail}"
                );
            }
            other => panic!("expected PluginStartFailed, got {other:?}"),
        }
    });
}

/// A name that cannot be resolved and a port that refuses would each be reported if the test dialed first.
#[skuld::test]
fn run_test_refuses_an_option_that_sets_an_end_of_the_handoff() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = preflight_only_config();
        cfg.plugin_source =
            crate::proxy::PluginSource::build_dir(BridgeExe::At(fake_install_with_unspawnable_ex_ray(dir.path())));
        cfg.dns.servers = vec!["1.1.1.1".parse().unwrap()];
        cfg.dns.allow_insecure_bootstrap = false;
        cfg.bootstrap = BootstrapResolver::with_querier(std::sync::Arc::new(FailingQuerier(UpstreamCause::Unreachable)));

        for (server, port) in [("proxy.example", 8388), ("127.0.0.1", 1)] {
            let mut entry = entry(server, port, TEST_METHOD_STR, TEST_PASSWORD);
            entry.plugin = Some("ex-ray".into());
            entry.plugin_opts = Some("remoteAddr=203.0.113.77".into());

            assert_eq!(
                run_server_test(&entry, &cfg).await.unwrap(),
                ServerTestOutcome::PluginStartFailed {
                    detail: "This server's plugin options contain \"remoteAddr\", which overrides the server's address. \
                             In the config file you imported, remove it. If the address in \"remoteAddr\" is the one you \
                             want, put it in the server's address field. Then remove the server from the list and \
                             import the file again."
                        .into()
                },
                "server {server}:{port}"
            );
        }
    });
}

/// Test 11: internal error for an unsupported cipher string.
///
/// The runner is given a non-existent cipher name; `entry.method.parse()`
/// fails. The runner returns
/// [`ServerTestOutcome::InternalError`] with the literal "unsupported
/// cipher" in the detail string.
#[skuld::test]
fn run_test_returns_internal_error_for_unsupported_cipher() {
    rt().block_on(async {
        let entry = entry("127.0.0.1", 8388, "this-cipher-does-not-exist", TEST_PASSWORD);
        let cfg = preflight_only_config();
        // The runner does pre-flight first, but pre-flight to 127.0.0.1:8388
        // is irrelevant — what matters is the cipher parse error happens
        // before sentinel phase. We need a host that DOES preflight-pass so
        // we exercise the cipher parse code. Use a real listener for that.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let preflight_addr = listener.local_addr().unwrap();
        // Hold the listener — drop at end of scope cleans up.
        let mut entry_with_real_addr = entry;
        entry_with_real_addr.server = preflight_addr.ip().to_string().into();
        entry_with_real_addr.server_port = preflight_addr.port();

        let outcome = run_server_test(&entry_with_real_addr, &cfg).await.unwrap();
        drop(listener);
        match outcome {
            ServerTestOutcome::InternalError { detail } => {
                assert!(
                    detail.contains("unsupported cipher"),
                    "detail should mention unsupported cipher, got: {detail}"
                );
            }
            other => panic!("expected InternalError, got {other:?}"),
        }
    });
}

/// Test 10: end-to-end happy path through v2ray-plugin (websocket, no TLS).
///
/// Spins up a real shadowsocks server with a server-mode ex-ray (the binary
/// the friendly `v2ray-plugin` wire name resolves to) in front, then
/// runs the test runner with `entry.plugin = "v2ray-plugin"`. The runner
/// spawns its own client-mode ex-ray via [`Plugin::start`], which talks WS
/// to the server-mode instance, which forwards to the SS server, which
/// forwards to the fake sentinel. End-to-end success →
/// [`ServerTestOutcome::Reachable`].
///
/// **Skip-on-missing rule**: if the ex-ray binary is not built, the test
/// panics with a clear instruction: a test fails loudly on a missing
/// dependency and never skips (docs/contributing/testing.md#fail-do-not-skip).
///
/// `labels = [PORT_ALLOC]` + `serial = PORT_ALLOC`: this test has the same
/// async plugin-bind TOCTOU as the `ssserver_ws/ws_tls/quic` fixtures, but
/// doesn't use the fixture (spawns inline). Both the label and the filter
/// are needed for mutual exclusion with fixture-backed plugin tests — see
/// skuld coordination's `can_start` check.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn run_test_with_v2ray_plugin_happy_path() {
    let plugin_path = locate_ex_ray();
    if !plugin_path.is_file() {
        panic!("ex-ray not built at {plugin_path:?} — run 'cargo xtask ex-ray' before 'cargo test'");
    }

    rt().block_on(async {
        let (svr_addr, _svr) =
            start_real_ss_server_with_plugin_ws(TEST_METHOD, TEST_PASSWORD, plugin_path.to_str().unwrap()).await;
        // The SS server's plugin is spawned async; wait for it to bind the
        // public port before letting the runner attempt preflight.
        wait_for_port(svr_addr, Duration::from_secs(7)).await;
        let (sentinel_a, _sa) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let (sentinel_b, _sb) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;

        let mut entry = entry(
            &svr_addr.ip().to_string(),
            svr_addr.port(),
            TEST_METHOD_STR,
            TEST_PASSWORD,
        );
        entry.plugin = Some("v2ray-plugin".into());

        // Generous plugin window for cold start. fast_test_config's 800 ms
        // SS/sentinel timeouts are too short for the WS handshake.
        let dir = tempfile::tempdir().unwrap();
        let cfg = TestConfig {
            plugin_source: crate::proxy::PluginSource::build_dir(BridgeExe::At(install_with_built_ex_ray(
                dir.path(),
                &plugin_path,
            ))),
            // Generous SS connect/sentinel timeouts because the WS handshake
            // adds latency on top of the raw TCP connect.
            ss_connect_timeout: Duration::from_secs(5),
            sentinel_read_timeout: Duration::from_secs(5),
            ..fast_test_config(sentinel_a, sentinel_b)
        };

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        match outcome {
            ServerTestOutcome::Reachable { latency_ms } => {
                assert!(latency_ms >= 1, "latency_ms must be clamped to >= 1");
            }
            other => panic!("expected Reachable, got {other:?}"),
        }
    });
}

/// An AEAD-2022 EIH password's `identity_keys` must survive
/// [`maybe_start_plugin`]'s address override.
///
/// `svr_cfg.password()` returns only the uPSK half of an EIH password
/// (`iPSK1:...:uPSK`) — upstream splits the identity keys off into their own
/// field. Rebuilding the config from that accessor would
/// silently produce a `ServerConfig` with empty `identity_keys`, so a
/// correctly configured EIH server tested with a plugin would be probed
/// without its identity headers and reported unreachable. `maybe_start_plugin`
/// doesn't dial the real server (only the plugin's local listener needs to
/// come up), so a bogus, unreachable `server_host:server_port` is enough to
/// drive this path.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn maybe_start_plugin_preserves_eih_identity_keys() {
    let plugin_path = locate_ex_ray();
    if !plugin_path.is_file() {
        panic!("ex-ray not built at {plugin_path:?} — run 'cargo xtask ex-ray' before 'cargo test'");
    }

    // 32 zero bytes, base64-encoded: a well-formed key of the right length
    // for `2022-blake3-aes-256-gcm`. `{PSK32}:{PSK32}` is a one-identity EIH
    // password — `iPSK1:uPSK` shape.
    const PSK32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let password = format!("{PSK32}:{PSK32}");

    rt().block_on(async {
        let mut entry = entry("127.0.0.1", 8388, "2022-blake3-aes-256-gcm", &password);
        entry.plugin = Some("v2ray-plugin".into());

        let mut svr_cfg = super::build_server_config(&entry, "127.0.0.1".parse().unwrap())
            .expect("a well-formed EIH password must build");
        assert!(
            !svr_cfg.identity_keys().is_empty(),
            "sanity check: the pre-plugin config must actually carry identity keys"
        );

        let (sentinel_a, _sa) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let (sentinel_b, _sb) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = TestConfig {
            plugin_source: crate::proxy::PluginSource::build_dir(BridgeExe::At(install_with_built_ex_ray(
                dir.path(),
                &plugin_path,
            ))),
            ..fast_test_config(sentinel_a, sentinel_b)
        };
        let plugin = crate::proxy::plugin::admit_plugin(&cfg.plugin_source, &entry)
            .expect("the built ex-ray resolves")
            .expect("the entry names a plugin");

        let _chain = super::maybe_start_plugin(Some(&plugin), &mut svr_cfg, "127.0.0.1", None)
            .await
            .expect("plugin chain must start even though the upstream server is unreachable");

        assert!(
            !svr_cfg.identity_keys().is_empty(),
            "maybe_start_plugin must preserve identity_keys when overriding the address"
        );
    });
}

/// Test 4: TCP connection timeout for an unroutable address.
///
/// `192.0.2.1` is in TEST-NET-1 (RFC 5737), guaranteed unroutable on the
/// public internet. Nothing answers the SYN, so the pre-flight connect
/// reaches `preflight_timeout` — the one case that really is a timeout.
#[skuld::test]
fn run_test_returns_tcp_timeout_for_blackhole() {
    rt().block_on(async {
        let entry = entry("192.0.2.1", 80, TEST_METHOD_STR, TEST_PASSWORD);
        let cfg = preflight_only_config();
        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            matches!(outcome, ServerTestOutcome::TcpTimeout),
            "expected TcpTimeout, got {outcome:?}"
        );
    });
}
/// Drives the full `run_server_test` resolve→preflight path through the DoH
/// querier seam. `entry.server` is a NON-literal host that only the stub can
/// resolve (to loopback). A live loopback listener on `entry.server_port` makes
/// preflight's TCP connect succeed — but ONLY if `run_server_test` connects to
/// the DoH-resolved IP. If the wiring regressed to the unresolved hostname,
/// preflight's `lookup_host("preflight.example")` would fail → `DnsFailed`, so
/// any non-`DnsFailed`/non-`Tcp*` outcome proves the resolved IP was used.
#[skuld::test]
fn preflight_path_uses_doh_resolved_ip() {
    use crate::dns::bootstrap::DohQuerier;
    use hole_common::config::{DnsConfig, DnsProtocol};
    use std::net::{IpAddr, Ipv4Addr};

    // Resolves any A query to loopback so preflight connects to the live
    // listener; the stub keys on hostname (the production resolver prefers A).
    struct LoopbackQuerier;
    #[async_trait::async_trait]
    impl DohQuerier for LoopbackQuerier {
        async fn query(&self, _s: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            crate::dns::forwarder::answered_or_servfail(wire, || {
                use hickory_proto::op::{Message, MessageType, OpCode, Query};
                use hickory_proto::rr::rdata::A;
                use hickory_proto::rr::{Name, RData, Record, RecordType};
                let q = Message::from_vec(wire).ok()?;
                if q.queries.first()?.query_type() != RecordType::A {
                    return None;
                }
                let n = Name::from_ascii("preflight.example.").ok()?;
                let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
                reply.add_query(Query::query(n.clone(), RecordType::A));
                reply.add_answer(Record::from_rdata(n, 60, RData::A(A(Ipv4Addr::LOCALHOST))));
                reply.to_vec().ok()
            })
        }
    }

    rt().block_on(async {
        // Live loopback listener so the post-preflight TCP connect succeeds.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let entry = entry("preflight.example", port, TEST_METHOD_STR, TEST_PASSWORD);
        let bogus: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let cfg = TestConfig {
            preflight_timeout: Duration::from_millis(500),
            ss_connect_timeout: Duration::from_millis(500),
            sentinel_read_timeout: Duration::from_millis(500),
            sentinels: [bogus.to_string(), bogus.to_string()],
            plugin_source: Default::default(),
            dns: DnsConfig {
                enabled: true,
                servers: vec!["1.1.1.1".parse().unwrap()],
                protocol: DnsProtocol::Https,
                allow_insecure_bootstrap: false,
            },
            bootstrap: BootstrapResolver::with_querier(std::sync::Arc::new(LoopbackQuerier)),
            uplinks: no_uplink,
            blocked_ipv6: None,
        };

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        // Preflight reached + passed the DoH-resolved loopback IP; the listener
        // is not a real ss-server, so Phase 3 fails — but NOT at DNS or preflight.
        assert!(
            !matches!(
                outcome,
                ServerTestOutcome::DnsFailed | ServerTestOutcome::TcpRefused | ServerTestOutcome::TcpTimeout
            ),
            "preflight must have connected to the DoH-resolved IP, got {outcome:?}"
        );
    });
}

// `reclassify_blocked` tests ==========================================================================================
//
// These exercise the post-tunnel-failure reclassification helper DIRECTLY: it
// runs only the out-of-band reachability probe (no plugin / SS server), so the
// fixtures are two tiny loopback listeners. The probe upgrades a tunnel failure
// a network block can masquerade as (`TunnelHandshakeFailed` /
// `ServerCannotReachInternet`) to `NetworkBlocked` iff the probe says `Blocked`;
// every other outcome passes through untouched.

/// Fixture: accept, then drop the socket (RST / FIN with zero app bytes) — the
/// probe reads no reply and reports `Blocked`.
async fn accept_then_reset() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            drop(s);
        }
    });
    addr
}

/// Fixture: accept, read the first-flight, write a few bytes (server
/// "answered"), then drain to EOF so the reply lands before the socket closes
/// (closing with unread bytes RSTs on Windows and discards the reply). The
/// probe sees bytes back and reports `Reachable`.
async fn accept_then_answer() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = l.accept().await {
            let mut b = [0u8; 64];
            let _ = s.read(&mut b).await; // wait for the first-flight
            let _ = s.write_all(b"\x15\x03\x03\x00\x02\x02\x28").await; // bytes came back
            let mut drain = [0u8; 256];
            while let Ok(n) = s.read(&mut drain).await {
                if n == 0 {
                    break; // peer closed: reply has been delivered
                }
            }
        }
    });
    addr
}

/// `TunnelHandshakeFailed` + a TLS-WS plugin + a reset endpoint → the probe
/// confirms the block, so the helper upgrades to `NetworkBlocked`.
#[skuld::test]
fn run_test_reclassify_handshake_failed_reset_is_network_blocked() {
    rt().block_on(async {
        let addr = accept_then_reset().await;
        let out = super::reclassify_blocked(
            TestEnd::TunnelHandshakeFailed,
            &addr.ip().to_string(),
            addr.port(),
            "<server:00000000>",
            true,
            Some("tls;host=h"),
            &CancellationToken::new(),
        )
        .await;
        assert!(
            matches!(out, TestEnd::NetworkBlocked),
            "expected NetworkBlocked, got {out:?}"
        );
    });
}

/// Drives the full `run_server_test` Phase-3 tunnel through the DoH seam for a
/// BARE-SS (no-plugin) server with a NON-literal host. The real ss-server
/// fixture is on loopback; only the stub resolves `tunnel.example` to it. A
/// `Reachable` outcome proves the bare-SS connect dialed the DoH-resolved IP —
/// if it regressed to the hostname, shadowsocks-rust would OS-resolve
/// `tunnel.example` (RFC 6761 reserved, non-resolving) and the connect would
/// fail, never reaching `Reachable`.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn bare_ss_tunnel_uses_doh_resolved_ip() {
    use crate::dns::bootstrap::DohQuerier;
    use hole_common::config::{DnsConfig, DnsProtocol};
    use std::net::{IpAddr, Ipv4Addr};

    // Resolves the A query to the fixture's loopback IP (the production resolver
    // prefers A, so answering only A is sufficient).
    struct FixtureQuerier;
    #[async_trait::async_trait]
    impl DohQuerier for FixtureQuerier {
        async fn query(&self, _s: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            crate::dns::forwarder::answered_or_servfail(wire, || {
                use hickory_proto::op::{Message, MessageType, OpCode, Query};
                use hickory_proto::rr::rdata::A;
                use hickory_proto::rr::{Name, RData, Record, RecordType};
                let q = Message::from_vec(wire).ok()?;
                if q.queries.first()?.query_type() != RecordType::A {
                    return None;
                }
                let n = Name::from_ascii("tunnel.example.").ok()?;
                let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
                reply.add_query(Query::query(n.clone(), RecordType::A));
                reply.add_answer(Record::from_rdata(n, 60, RData::A(A(Ipv4Addr::LOCALHOST))));
                reply.to_vec().ok()
            })
        }
    }

    rt().block_on(async {
        let (svr_addr, _svr_handle) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        let (sentinel_a, _sa) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let (sentinel_b, _sb) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;

        // NON-literal host: only the stub can resolve it, and only to the
        // loopback fixture. The fixture's port is the SS port we dial.
        let entry = entry("tunnel.example", svr_addr.port(), TEST_METHOD_STR, TEST_PASSWORD);
        let cfg = TestConfig {
            dns: DnsConfig {
                enabled: true,
                servers: vec!["1.1.1.1".parse().unwrap()],
                protocol: DnsProtocol::Https,
                allow_insecure_bootstrap: false,
            },
            bootstrap: BootstrapResolver::with_querier(std::sync::Arc::new(FixtureQuerier)),
            ..fast_test_config(sentinel_a, sentinel_b)
        };

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        match outcome {
            ServerTestOutcome::Reachable { latency_ms } => {
                assert!(latency_ms >= 1, "latency_ms must be clamped to >= 1");
            }
            other => panic!("bare-SS tunnel must dial the DoH-resolved IP and reach the fixture, got {other:?}"),
        }
    });
}

/// Production-default fail-closed path: `allow_insecure_bootstrap = false` with
/// a configured resolver that fails every query must yield `DnsFailed` with no OS
/// resolver and no network. Mirrors
/// `proxy_manager_tests::full_start_fails_closed_when_doh_cannot_resolve`.
/// Distinct from `run_test_returns_dns_failed_for_unresolvable_host`, which
/// exercises the `allow_insecure_bootstrap = true` OS-fallback path.
#[skuld::test]
fn run_test_fails_closed_when_doh_cannot_resolve() {
    use hole_common::config::{DnsConfig, DnsProtocol};

    rt().block_on(async {
        let bogus: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let entry = entry("proxy.example", 8388, TEST_METHOD_STR, TEST_PASSWORD);
        let cfg = TestConfig {
            dns: DnsConfig {
                enabled: true,
                servers: vec!["1.1.1.1".parse().unwrap()],
                protocol: DnsProtocol::Https,
                allow_insecure_bootstrap: false,
            },
            bootstrap: BootstrapResolver::with_querier(std::sync::Arc::new(FailingQuerier(UpstreamCause::Unreachable))),
            ..fast_test_config(bogus, bogus)
        };

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            matches!(outcome, ServerTestOutcome::DnsFailed),
            "fail-closed DoH unreachable-resolver must be DnsFailed, got {outcome:?}"
        );
    });
}

/// As a connect says it: the remedy is an IPv4 resolver, which "DNS resolution failed" does not tell.
#[skuld::test]
fn run_test_says_that_every_resolver_needs_ipv6_on_a_computer_with_ipv4_alone() {
    use tun_engine::gateway::DefaultInterfaces;
    fn ipv4_alone() -> DefaultInterfaces {
        DefaultInterfaces {
            ipv4: Ok(Some(11)),
            ipv6: Ok(None),
        }
    }
    fn both() -> DefaultInterfaces {
        DefaultInterfaces {
            ipv4: Ok(Some(11)),
            ipv6: Ok(Some(22)),
        }
    }
    rt().block_on(async {
        let entry = entry("proxy.example", 8388, TEST_METHOD_STR, TEST_PASSWORD);
        for (uplinks, expected) in [
            (
                ipv4_alone as fn() -> DefaultInterfaces,
                ServerTestOutcome::OnlyIpv6Resolvers,
            ),
            (both, ServerTestOutcome::DnsFailed),
        ] {
            let mut cfg = preflight_only_config();
            cfg.dns.servers = vec!["2606:4700:4700::1111".parse().unwrap()];
            cfg.dns.allow_insecure_bootstrap = false;
            cfg.bootstrap =
                BootstrapResolver::with_querier(std::sync::Arc::new(FailingQuerier(UpstreamCause::NoRoute)));
            cfg.uplinks = uplinks;
            assert_eq!(run_server_test(&entry, &cfg).await.unwrap(), expected);
        }
    });
}

// While the session blocks IPv6 ---------------------------------------------------------------------------------------

/// [`preflight_only_config`] in a session with a server at 2001:db8::1 that blocks IPv6. Lookups go through `resolvers`
/// to `querier`.
fn blocked_config(resolvers: &[&str], querier: impl crate::dns::bootstrap::DohQuerier + 'static) -> TestConfig {
    let mut cfg = preflight_only_config();
    cfg.dns.servers = resolvers.iter().map(|ip| ip.parse().unwrap()).collect();
    cfg.dns.allow_insecure_bootstrap = false;
    cfg.bootstrap = BootstrapResolver::with_querier(std::sync::Arc::new(querier));
    cfg.blocked_ipv6 = Some(tun_engine::routing::BlockedIpv6 {
        server: "2001:db8::1".parse().unwrap(),
    });
    cfg
}

/// A server with a name, beside a resolver that the block stops: what each end of a test is without the block, and
/// whether it still says something of the server with it.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn a_failure_that_the_network_can_cause_says_nothing_while_a_resolver_is_blocked() {
    use crate::dns::bootstrap::DohQuerier;
    use crate::test_support::doh_stub::WiringStubQuerier;
    use std::sync::Arc;

    const NAME: &str = "proxy.example";
    struct Case<'a> {
        end: &'static str,
        kept: bool,
        server: &'a str,
        port: u16,
        method: &'static str,
        password: &'static str,
        plugin: Option<(&'static str, &'static str)>,
        exe: &'a std::path::Path,
        /// What the public site answers through the server.
        answer: &'static [u8],
        lookup: Arc<dyn DohQuerier>,
        resolvers: &'static [&'static str],
    }
    fn ipv4_alone() -> tun_engine::gateway::DefaultInterfaces {
        tun_engine::gateway::DefaultInterfaces {
            ipv4: Ok(Some(11)),
            ipv6: Ok(None),
        }
    }

    rt().block_on(async {
        let (fake, real) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let unspawnable = fake_install_with_unspawnable_ex_ray(fake.path());
        let built = install_with_built_ex_ray(real.path(), &locate_ex_ray());
        let (server, _server) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        let resets = accept_then_reset().await;
        let bogus: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let no_dns_name = format!("{}.example", "a".repeat(64));

        let kept = |end| Case {
            end,
            kept: true,
            server: NAME,
            port: server.port(),
            method: TEST_METHOD_STR,
            password: TEST_PASSWORD,
            plugin: None,
            exe: &built,
            answer: b"HTTP/1.0 200 OK\r\n\r\n",
            lookup: Arc::new(WiringStubQuerier {
                host: NAME.into(),
                ip: "127.0.0.1".parse().unwrap(),
            }),
            resolvers: &["2001:db8::53", "192.0.2.53"],
        };
        let refused = |end| Case {
            kept: false,
            ..kept(end)
        };
        let cases = [
            kept("reachable"),
            Case {
                answer: &[0; 6],
                ..kept("sentinel_mismatch")
            },
            Case {
                answer: b"",
                ..refused("server_cannot_reach_internet")
            },
            Case {
                password: "another-password",
                ..refused("tunnel_handshake_failed")
            },
            Case {
                port: resets.port(),
                plugin: Some(("ex-ray", "tls;host=h.example;ech=disabled")),
                ..refused("network_blocked")
            },
            Case {
                port: 1,
                ..refused("tcp_refused")
            },
            // Nothing can be dialed at port 0.
            Case {
                port: 0,
                ..refused("tcp_timeout")
            },
            Case {
                lookup: Arc::new(FailingQuerier(UpstreamCause::Unreachable)),
                ..refused("dns_failed")
            },
            Case {
                lookup: Arc::new(FailingQuerier(UpstreamCause::NoRoute)),
                resolvers: &["2001:db8::53"],
                ..refused("only_ipv6_resolvers")
            },
            Case {
                plugin: Some(("ex-ray", "tls;host=h.example;ech=required")),
                exe: &unspawnable,
                ..refused("plugin_start_failed")
            },
            Case {
                plugin: Some(("ex-ray", "tls;host=h.example;ech=advertised")),
                exe: &unspawnable,
                ..refused("plugin_start_failed")
            },
            // Its start needs no lookup, so the fault is on this computer.
            Case {
                plugin: Some(("ex-ray", "tls;host=h.example;ech=disabled")),
                exe: &unspawnable,
                ..kept("plugin_start_failed")
            },
            // The entry itself is at fault in all that follow.
            Case {
                server: &no_dns_name,
                ..kept("dns_failed")
            },
            Case {
                plugin: Some(("not-bundled", "")),
                ..kept("plugin_start_failed")
            },
            Case {
                plugin: Some(("ex-ray", "remoteAddr=203.0.113.77")),
                ..kept("plugin_start_failed")
            },
            Case {
                plugin: Some(("ex-ray", "mode=no-such-mode")),
                ..kept("plugin_start_failed")
            },
            Case {
                method: "no-such-cipher",
                ..kept("internal_error")
            },
        ];
        let block = blocked_config(&[], FailingQuerier(UpstreamCause::Unreachable)).blocked_ipv6;
        let kind = |outcome: ServerTestOutcome| serde_json::to_value(outcome).unwrap()["kind"].clone();
        let mut wrong = Vec::new();
        for case in cases {
            let mut entry = entry(case.server, case.port, case.method, case.password);
            if let Some((plugin, opts)) = case.plugin {
                entry.plugin = Some(plugin.into());
                entry.plugin_opts = Some(opts.into());
            }
            let mut cfg = TestConfig {
                preflight_timeout: crate::server_test::PREFLIGHT_TIMEOUT,
                plugin_source: crate::proxy::PluginSource::build_dir(BridgeExe::At(case.exe.to_owned())),
                bootstrap: BootstrapResolver::with_querier(case.lookup),
                uplinks: ipv4_alone,
                ..fast_test_config(bogus, bogus)
            };
            cfg.dns.servers = case.resolvers.iter().map(|ip| ip.parse().unwrap()).collect();

            let with_block = if case.kept {
                Ok(case.end.into())
            } else {
                Err(Ipv6Blocked)
            };
            for (blocked_ipv6, expected) in [(None, Ok(case.end.into())), (block, with_block)] {
                cfg.blocked_ipv6 = blocked_ipv6;
                // Each serves one connection.
                let (first, _first) = start_fake_sentinel(case.answer.to_vec()).await;
                let (second, _second) = start_fake_sentinel(case.answer.to_vec()).await;
                cfg.sentinels = [first.to_string(), second.to_string()];
                let tested = run_server_test(&entry, &cfg).await.map(kind);
                if tested != expected {
                    let (end, plugin) = (case.end, case.plugin);
                    wrong.push(format!(
                        "{end} {plugin:?}, {blocked_ipv6:?}: {tested:?}, not {expected:?}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    });
}

/// The person reads that a lookup failed, and nothing against the server, which answers.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn a_failed_ech_lookup_is_what_the_person_is_told() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bogus: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let cfg = TestConfig {
            plugin_source: crate::proxy::PluginSource::build_dir(BridgeExe::At(install_with_built_ex_ray(
                dir.path(),
                &locate_ex_ray(),
            ))),
            ..fast_test_config(bogus, bogus)
        };
        let mut entry = entry("127.0.0.1", port, TEST_METHOD_STR, TEST_PASSWORD);
        entry.plugin = Some("ex-ray".into());
        entry.plugin_opts = Some("tls;host=h.example;ech-doh=https://127.0.0.1:1/dns-query".into());

        let tested = run_server_test(&entry, &cfg).await;
        let Ok(ServerTestOutcome::PluginStartFailed { detail }) = &tested else {
            panic!("{tested:?}");
        };
        let told = "the server's ECH config could not be looked up: no usable answer from the DoH resolver";
        assert!(detail.contains(told), "{detail}");
    });
}

/// Nothing listens at port 0, so a test that dials is over at once.
#[skuld::test]
fn a_server_whose_address_the_block_stops_is_not_tested() {
    use crate::test_support::doh_stub::WiringStubQuerier;
    rt().block_on(async {
        for (server, found, refused) in [
            ("2001:db8::2", None, true),
            ("proxy.example", Some("2001:db8::2"), true),
            ("proxy.example", Some("2001:db8::1"), false),
            ("proxy.example", Some("127.0.0.1"), false),
            ("2001:db8::1", None, false),
            ("::1", None, false),
            ("127.0.0.1", None, false),
            ("::ffff:127.0.0.1", None, false),
        ] {
            let finds = WiringStubQuerier {
                host: "proxy.example".into(),
                ip: found.unwrap_or("192.0.2.1").parse().unwrap(),
            };
            let cfg = blocked_config(&["192.0.2.53"], finds);
            let tested = run_server_test(&entry(server, 0, TEST_METHOD_STR, TEST_PASSWORD), &cfg).await;
            assert_eq!(tested.is_err(), refused, "{server} at {found:?}: {tested:?}");
            assert_ne!(tested, Ok(ServerTestOutcome::DnsFailed), "{server} at {found:?}");
        }
    });
}

/// Its endpoint is UDP, so no preflight dials it, and the handshake would wait for an answer that cannot come.
#[skuld::test]
fn a_quic_server_whose_address_the_block_stops_is_refused_before_its_plugin_starts() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = blocked_config(&["192.0.2.53"], FailingQuerier(UpstreamCause::Unreachable));
    cfg.plugin_source =
        crate::proxy::PluginSource::build_dir(BridgeExe::At(fake_install_with_unspawnable_ex_ray(dir.path())));
    let mut entry = entry("2001:db8::2", 443, TEST_METHOD_STR, TEST_PASSWORD);
    entry.plugin = Some("ex-ray".into());
    entry.plugin_opts = Some("mode=quic".into());

    let (tested, log) = with_warn_log(run_server_test(&entry, &cfg));
    assert_eq!(tested, Err(Ipv6Blocked));
    assert!(!log.contains("plugin chain failed to start"), "{log}");
}

/// The server itself is in reach. Each row: whether the test is refused when its plugin does not start, and when the
/// tunnel through a started one fails.
#[skuld::test]
fn a_failed_test_is_refused_where_the_block_stops_a_resolver_it_could_have_needed() {
    use crate::test_support::doh_stub::WiringStubQuerier;
    const BLOCKED: &str = "2001:db8::53";
    const OPEN: &str = "192.0.2.53";
    const DEAD: &str = "192.0.2.55";
    /// Finds the server's name, and has an error of its own for every other lookup.
    const BROKEN: &str = "192.0.2.56";
    const NAME: &str = "proxy.example";
    const ADDRESS: &str = "127.0.0.1";

    /// Finds the server's name through any resolver, and answers nothing else through one that is out of reach or broken.
    struct Resolvers(WiringStubQuerier);
    #[async_trait::async_trait]
    impl crate::dns::bootstrap::DohQuerier for Resolvers {
        async fn query(&self, server: std::net::IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            let question = hickory_proto::op::Message::from_vec(wire).unwrap().queries.remove(0);
            let out_of_reach = [BLOCKED, DEAD].contains(&server.to_string().as_str());
            if out_of_reach && question.name().is_root() {
                return Err(UpstreamCause::Unreachable);
            }
            if question.name().is_root() {
                let mut reply = hickory_proto::op::Message::from_vec(wire).unwrap();
                reply.metadata.message_type = hickory_proto::op::MessageType::Response;
                reply.metadata.response_code = match server.to_string() == BROKEN {
                    true => hickory_proto::op::ResponseCode::ServFail,
                    false => hickory_proto::op::ResponseCode::NoError,
                };
                return Ok(reply.to_vec().unwrap());
            }
            self.0.query(server, wire).await
        }
    }

    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let exe = fake_install_with_unspawnable_ex_ray(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut wrong = Vec::new();
        for (server, resolvers, opts, no_start, no_tunnel) in [
            // Any resolver of the list could have been the one to find the name.
            (NAME, &[BLOCKED][..], "tls;host=h.example;ech=disabled", false, true),
            (NAME, &[OPEN, BLOCKED], "tls;host=h.example;ech=disabled", false, true),
            (NAME, &[OPEN], "tls;host=h.example", false, false),
            (NAME, &[OPEN, "::ffff:192.0.2.54"], "tls;host=h.example", false, false),
            // The one address the connected session may reach.
            (NAME, &["2001:db8::1"], "tls;host=h.example", false, false),
            // An address needs no lookup, so only the plugin's own is left.
            (ADDRESS, &[BLOCKED], "tls;host=h.example;ech=disabled", false, false),
            (ADDRESS, &[BLOCKED], "host=h.example", false, false),
            (ADDRESS, &[BLOCKED], "tls;host=h.example", true, true),
            (ADDRESS, &[BLOCKED], "tls;host=h.example;ech=advertised", true, true),
            (ADDRESS, &[BLOCKED], "tls;host=h.example;ech=auto", true, true),
            (ADDRESS, &[BLOCKED], "tls;host=192.0.2.9;ech=advertised", false, false),
            (ADDRESS, &[BLOCKED], "tls;host=h.example;ech=required", true, true),
            (ADDRESS, &[BLOCKED], "mode=quic;host=h.example;ech=required", true, true),
            (
                ADDRESS,
                &[BLOCKED, OPEN],
                "tls;host=h.example;ech=required",
                false,
                false,
            ),
            // None answers, so any of them could have been needed.
            (ADDRESS, &[DEAD, BLOCKED], "tls;host=h.example", true, true),
            (ADDRESS, &[DEAD], "tls;host=h.example", false, false),
            // Nor does an error help the lookup.
            (ADDRESS, &[BLOCKED, BROKEN], "tls;host=h.example", true, true),
            (ADDRESS, &[BROKEN], "tls;host=h.example", false, false),
            (ADDRESS, &[BLOCKED, BROKEN, OPEN], "tls;host=h.example", false, false),
            (
                ADDRESS,
                &["2001:db8::1"],
                "tls;host=h.example;ech=required",
                false,
                false,
            ),
            // ex-ray looks nothing up for a name that is no domain: it refuses the options.
            (ADDRESS, &[BLOCKED], "tls;host=192.0.2.9;ech=required", false, false),
            // The person's own resolver is the one asked, as none of Hole's answered a lookup.
            (
                ADDRESS,
                &[OPEN],
                "tls;host=h.example;ech-doh=https://[2001:db8::54]/dns-query",
                true,
                true,
            ),
            (
                ADDRESS,
                &[BLOCKED],
                "tls;host=h.example;ech-doh=https://192.0.2.54/dns-query",
                false,
                false,
            ),
            // Hole does not know where a name leads. Its own resolver replaces it where there is one.
            (
                ADDRESS,
                &[],
                "tls;host=h.example;ech-doh=https://dns.example/dns-query",
                true,
                true,
            ),
            (
                ADDRESS,
                &[OPEN],
                "tls;host=h.example;ech-doh=https://dns.example/dns-query",
                false,
                false,
            ),
        ] {
            let finds = Resolvers(WiringStubQuerier {
                host: NAME.into(),
                ip: ADDRESS.parse().unwrap(),
            });
            let mut cfg = blocked_config(resolvers, finds);
            cfg.plugin_source = crate::proxy::PluginSource::build_dir(BridgeExe::At(exe.clone()));
            let mut entry = entry(server, port, TEST_METHOD_STR, TEST_PASSWORD);
            entry.plugin = Some("ex-ray".into());
            entry.plugin_opts = Some(opts.into());
            let plugin = super::admit_plugin(&cfg.plugin_source, &entry).unwrap();
            let via = super::bootstrap_server(&entry, &cfg).await.unwrap().via;
            let ech_doh = super::choose_ech_doh(plugin.as_ref(), &cfg.dns, via, &cfg.bootstrap).await;
            let mut needed = super::name_resolvers(&entry, &cfg);
            needed.extend(super::ech_resolvers(plugin.as_ref().unwrap(), ech_doh.as_ref(), &cfg));
            let refused_later =
                super::tells_nothing(&TestEnd::TunnelHandshakeFailed, &needed, cfg.blocked_ipv6.unwrap());

            let tested = run_server_test(&entry, &cfg).await;
            let as_expected = match &tested {
                Err(Ipv6Blocked) => no_start,
                Ok(ServerTestOutcome::PluginStartFailed { .. }) => !no_start,
                Ok(_) => false,
            };
            if !as_expected || refused_later != no_tunnel {
                wrong.push(format!(
                    "{server} {resolvers:?} {opts}: {tested:?}, later refused: {refused_later}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    });
}

/// The computer's own DNS still works then, through the tunnel.
#[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
fn with_insecure_bootstrap_on_a_server_is_reached_beside_blocked_resolvers() {
    rt().block_on(async {
        let (server, _server) = start_real_ss_server(TEST_METHOD, TEST_PASSWORD).await;
        let (sentinel, _sentinel) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
        let blocked = blocked_config(&["2001:db8::53"], FailingQuerier(UpstreamCause::Unreachable));
        let mut cfg = TestConfig {
            dns: blocked.dns,
            bootstrap: blocked.bootstrap,
            blocked_ipv6: blocked.blocked_ipv6,
            ..fast_test_config(sentinel, sentinel)
        };
        cfg.dns.allow_insecure_bootstrap = true;
        let test = async |name| {
            let entry = entry(name, server.port(), TEST_METHOD_STR, TEST_PASSWORD);
            run_server_test(&entry, &cfg).await
        };

        let found = test("localhost").await;
        assert!(matches!(found, Ok(ServerTestOutcome::Reachable { .. })), "{found:?}");
        assert_eq!(test("no-such-host.invalid").await, Err(Ipv6Blocked));
    });
}

/// `TunnelHandshakeFailed` + a TLS-WS plugin + an answering endpoint → the probe
/// reports `Reachable`, so the original `TunnelHandshakeFailed` is preserved.
#[skuld::test]
fn run_test_reclassify_handshake_failed_answered_stays_handshake_failed() {
    rt().block_on(async {
        let addr = accept_then_answer().await;
        let out = super::reclassify_blocked(
            TestEnd::TunnelHandshakeFailed,
            &addr.ip().to_string(),
            addr.port(),
            "<server:00000000>",
            true,
            Some("tls;host=h"),
            &CancellationToken::new(),
        )
        .await;
        assert!(
            matches!(out, TestEnd::TunnelHandshakeFailed),
            "expected TunnelHandshakeFailed (probe Reachable), got {out:?}"
        );
    });
}

/// Resolves any AAAA query to `::1` so preflight connects to an IPv6 loopback
/// listener; answers no A so the v6 fallback branch is exercised.
struct Ipv6LoopbackQuerier;
#[async_trait::async_trait]
impl crate::dns::bootstrap::DohQuerier for Ipv6LoopbackQuerier {
    async fn query(&self, _s: std::net::IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
        crate::dns::forwarder::answered_or_servfail(wire, || {
            use hickory_proto::op::{Message, MessageType, OpCode, Query};
            use hickory_proto::rr::rdata::AAAA;
            use hickory_proto::rr::{Name, RData, Record, RecordType};
            let q = Message::from_vec(wire).ok()?;
            if q.queries.first()?.query_type() != RecordType::AAAA {
                return None;
            }
            let n = Name::from_ascii("v6.example.").ok()?;
            let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
            reply.add_query(Query::query(n.clone(), RecordType::AAAA));
            reply.add_answer(Record::from_rdata(
                n,
                60,
                RData::AAAA(AAAA(std::net::Ipv6Addr::LOCALHOST)),
            ));
            reply.to_vec().ok()
        })
    }
}

fn ipv6_doh_config(sentinel_a: SocketAddr, sentinel_b: SocketAddr) -> TestConfig {
    use hole_common::config::{DnsConfig, DnsProtocol};
    TestConfig {
        dns: DnsConfig {
            enabled: true,
            servers: vec!["1.1.1.1".parse().unwrap()],
            protocol: DnsProtocol::Https,
            allow_insecure_bootstrap: false,
        },
        bootstrap: BootstrapResolver::with_querier(std::sync::Arc::new(Ipv6LoopbackQuerier)),
        ..fast_test_config(sentinel_a, sentinel_b)
    }
}

/// Preflight must connect to the RAW IPv6 address `::1`, not the bracketed
/// `handoff_host` string. A live `[::1]:port` listener makes the TCP connect
/// succeed; if `run_server_test` fed `"[::1]"` to preflight, `IpAddr::parse`
/// would reject the brackets and the value would be (mis)treated as a hostname
/// — `lookup_host(("[::1]", port))` fails on macOS getaddrinfo → `DnsFailed`.
/// A non-DnsFailed/non-Tcp outcome proves the raw IP was used.
#[skuld::test]
fn preflight_uses_raw_ipv6_not_bracketed_host() {
    use tokio::net::TcpListener;
    rt().block_on(async {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bogus: SocketAddr = "127.0.0.1:1".parse().unwrap();

        let entry = entry("v6.example", port, TEST_METHOD_STR, TEST_PASSWORD);
        let cfg = ipv6_doh_config(bogus, bogus);

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            !matches!(
                outcome,
                ServerTestOutcome::DnsFailed | ServerTestOutcome::TcpRefused | ServerTestOutcome::TcpTimeout
            ),
            "preflight must connect to the raw IPv6 ::1, got {outcome:?}"
        );
    });
}

/// `ServerCannotReachInternet` + a TLS-WS plugin + a reset endpoint → upgraded
/// to `NetworkBlocked`.
#[skuld::test]
fn run_test_reclassify_cannot_reach_reset_is_network_blocked() {
    rt().block_on(async {
        let addr = accept_then_reset().await;
        let out = super::reclassify_blocked(
            TestEnd::ServerCannotReachInternet,
            &addr.ip().to_string(),
            addr.port(),
            "<server:00000000>",
            true,
            Some("tls;host=h"),
            &CancellationToken::new(),
        )
        .await;
        assert!(
            matches!(out, TestEnd::NetworkBlocked),
            "expected NetworkBlocked, got {out:?}"
        );
    });
}

/// The plugin path runs the same IPv6 preflight before spawning the plugin. A
/// live `[::1]:port` listener makes preflight pass; the plugin (a bundled one
/// whose staged binary cannot run) then fails to start → `PluginStartFailed`. Reaching
/// plugin-start proves preflight connected to the raw IPv6 IP rather than failing
/// `DnsFailed` on the bracket.
#[skuld::test]
fn plugin_preflight_uses_raw_ipv6_not_bracketed_host() {
    use tokio::net::TcpListener;
    rt().block_on(async {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bogus: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();

        let mut entry = entry("v6.example", port, TEST_METHOD_STR, TEST_PASSWORD);
        entry.plugin = Some("v2ray-plugin".into());
        let cfg = TestConfig {
            plugin_source: crate::proxy::PluginSource::build_dir(BridgeExe::At(fake_install_with_unspawnable_ex_ray(
                dir.path(),
            ))),
            ..ipv6_doh_config(bogus, bogus)
        };

        let outcome = run_server_test(&entry, &cfg).await.unwrap();
        assert!(
            matches!(outcome, ServerTestOutcome::PluginStartFailed { .. }),
            "plugin preflight must pass on raw IPv6 then fail at plugin start, got {outcome:?}"
        );
    });
}

/// A plugin Hole does not ship is refused before anything is dialed: against a
/// closed port, the preflight would have answered `TcpRefused`.
#[skuld::test]
fn an_unbundled_plugin_is_refused_before_the_preflight_dials() {
    rt().block_on(async {
        let mut entry = entry("127.0.0.1", 1, TEST_METHOD_STR, TEST_PASSWORD);
        entry.plugin = Some("kcptun".into());

        let outcome = run_server_test(&entry, &preflight_only_config()).await.unwrap();

        match outcome {
            ServerTestOutcome::PluginStartFailed { detail } => assert_eq!(
                detail,
                PluginResolveError::NotBundled { name: "kcptun".into() }.to_string()
            ),
            other => panic!("expected PluginStartFailed before any dial, got {other:?}"),
        }
    });
}

// A refused plugin start leaves a record in the bridge log ------------------------------------------------------------
//
// The privileged bridge's refusal (a damaged install, an unbundled name, bad
// options) otherwise reaches only the GUI, so a bug report would carry no
// bridge-side signal.

/// Run `fut` under a WARN-capturing subscriber. Returns its output and
/// everything logged.
fn with_warn_log<T>(fut: impl std::future::Future<Output = T>) -> (T, String) {
    use crate::test_support::log_capture::VecWriter;
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let writer = VecWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    // Current-thread runtime: `set_default_in_current_thread` is thread-local.
    let out = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
            fut.await
        });
    (out, writer.snapshot_string())
}

#[skuld::test]
fn a_refused_plugin_resolution_is_logged() {
    let mut entry = entry("127.0.0.1", 8388, TEST_METHOD_STR, TEST_PASSWORD);
    entry.plugin = Some("kcptun".into());
    let cfg = preflight_only_config();

    let (outcome, log) = with_warn_log(run_server_test(&entry, &cfg));

    let Ok(ServerTestOutcome::PluginStartFailed { detail }) = outcome else {
        panic!("expected PluginStartFailed, got {outcome:?}");
    };
    assert!(
        log.contains(&detail),
        "the refusal must reach the bridge log; got:\n{log}"
    );
}

#[skuld::test]
fn a_failed_plugin_chain_start_is_logged() {
    let dir = tempfile::tempdir().unwrap();
    let mut entry = entry("127.0.0.1", 8388, TEST_METHOD_STR, TEST_PASSWORD);
    entry.plugin = Some("v2ray-plugin".into());
    let cfg = TestConfig {
        // The plugin resolves but cannot be spawned, so the chain fails to start.
        plugin_source: crate::proxy::PluginSource::build_dir(BridgeExe::At(fake_install_with_unspawnable_ex_ray(
            dir.path(),
        ))),
        ..preflight_only_config()
    };
    let plugin = crate::proxy::plugin::admit_plugin(&cfg.plugin_source, &entry)
        .expect("the fake install resolves")
        .expect("the entry names a plugin");
    let mut svr_cfg = super::build_server_config(&entry, "127.0.0.1".parse().unwrap()).expect("a plain entry builds");

    let (outcome, log) = with_warn_log(super::maybe_start_plugin(
        Some(&plugin),
        &mut svr_cfg,
        "127.0.0.1",
        None,
    ));

    let Err(TestEnd::PluginStartFailed { detail }) = outcome else {
        panic!("expected PluginStartFailed, got {outcome:?}");
    };
    assert!(
        log.contains(&detail),
        "the refusal must reach the bridge log; got:\n{log}"
    );
}

/// A `Reachable` outcome is not one a block can masquerade as: the probe must
/// NOT run and the outcome passes through unchanged. Points at a reset endpoint
/// to prove the probe is never consulted (a probe would have said `Blocked`).
#[skuld::test]
fn run_test_reclassify_reachable_passes_through() {
    rt().block_on(async {
        let addr = accept_then_reset().await;
        let out = super::reclassify_blocked(
            TestEnd::Reachable { latency_ms: 5 },
            &addr.ip().to_string(),
            addr.port(),
            "<server:00000000>",
            true,
            Some("tls;host=h"),
            &CancellationToken::new(),
        )
        .await;
        assert!(
            matches!(out, TestEnd::Reachable { latency_ms: 5 }),
            "expected unchanged Reachable, got {out:?}"
        );
    });
}

/// A `PluginStartFailed` outcome passes through unchanged (probe must NOT run).
#[skuld::test]
fn run_test_reclassify_plugin_start_failed_passes_through() {
    rt().block_on(async {
        let addr = accept_then_reset().await;
        let out = super::reclassify_blocked(
            TestEnd::PluginStartFailed { detail: "x".into() },
            &addr.ip().to_string(),
            addr.port(),
            "<server:00000000>",
            true,
            Some("tls;host=h"),
            &CancellationToken::new(),
        )
        .await;
        match out {
            TestEnd::PluginStartFailed { detail } => assert_eq!(detail, "x"),
            other => panic!("expected unchanged PluginStartFailed, got {other:?}"),
        }
    });
}

// Key-material classification -----------------------------------------------------------------------------------------
//
// Same defect as `build_ss_config`'s, one module over: `ServerConfigError`'s
// `Display` names the offending base64 symbol and its offset, and this
// runner's failure string reaches the GUI as `ServerTestOutcome`.

#[skuld::test]
fn a_key_decode_failure_leaks_no_decode_detail() {
    // `@` is the symbol upstream would name; 2022-blake3 takes the password
    // as base64 key material, so this fails before anything is dialed.
    let entry = entry("127.0.0.1", 8388, "2022-blake3-aes-256-gcm", "abc@def");
    let detail = super::build_server_config(&entry, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .expect_err("a password that is not base64 must be rejected");
    // Equality, not a substring hunt: upstream renders the offending byte as
    // a *number* ("Invalid symbol 64, offset 3."), so `!contains('@')` passes
    // vacuously. The message is `build_ss_config`'s, from the same classifier.
    assert_eq!(
        detail,
        "invalid key for cipher 2022-blake3-aes-256-gcm: the password is not valid base64"
    );
}

/// Paired positive: a well-formed PSK still builds, so the guard above is not
/// passing because everything fails.
#[skuld::test]
fn a_well_formed_psk_still_builds_a_server_config() {
    let entry = entry(
        "127.0.0.1",
        8388,
        "2022-blake3-aes-256-gcm",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    );
    super::build_server_config(&entry, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .expect("a correct PSK must build");
}
