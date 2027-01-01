//! galoshes server↔client roundtrip per transport — proves galoshes *serves*
//! WS/WS-TLS/QUIC, with no `DistHarness` and no `hole` binary in the path:
//! a `shadowsocks` client (via the `roundtrip` driver, with the galoshes
//! binary as the client plugin) → galoshes-client → (transport) →
//! galoshes-server (fronting a real ss-server) → fake sentinel.
//!
//! Plain **WS** runs on all platforms. **WS-TLS** and **QUIC** are gated off
//! Windows (`#[cfg(not(target_os = "windows"))]`): both present a self-signed
//! cert the client trusts via ex-ray's `AUTHORITY_VERIFY`, and v2ray-core's
//! `getCertPool` drops custom certs on Windows — the same limitation that gates
//! `interop.rs::mod quic`. macOS + Linux run all three. The galoshes-server
//! fixture is the garter-based launcher in `ssserver.rs`; readiness is
//! deterministic, so there is no `wait_for_port`.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

// skuld's harness (`harness = false`) needs a `main` on every platform.
hole_test_observability::register!();

fn main() {
    skuld::run_all();
}

// A skuld label is declared exactly once per binary; every module in this
// file that gates a test on ephemeral-port contention names this one.
#[skuld::label]
const PORT_ALLOC: skuld::Label;

/// Class-2 subprocess failure bound, matching `spawn_ss_with_plugin`'s. If a
/// guard this file relies on regresses and a spawned galoshes runs forever,
/// this names that instead of hanging the suite with no captured output.
const EXIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Focused launcher smoke check (all platforms): the garter-based fixture
/// returns a LIVE, bound loopback public TCP address for a galoshes WS server —
/// no `PluginConfig`, no `wait_for_port`. Isolates "did the launcher come up"
/// from the full client roundtrip below.
mod launcher_smoke {
    use plugin_e2e::locators::locate_built_galoshes;
    use plugin_e2e::ssserver::{start_real_ss_server_with_plugin_ws, TEST_METHOD, TEST_PASSWORD};
    use plugin_e2e::util::{require_binary, rt};
    use tokio::net::TcpStream;

    #[skuld::test]
    fn galoshes_ws_server_launcher_returns_live_public_addr() {
        let g = locate_built_galoshes();
        require_binary(&g, "run `cargo xtask galoshes`");
        let g = g.to_str().expect("galoshes path is valid utf-8").to_string();
        rt().block_on(async {
            let (public, _server) = start_real_ss_server_with_plugin_ws(TEST_METHOD, TEST_PASSWORD, &g).await;
            assert!(public.ip().is_loopback(), "public addr must be loopback: {public}");
            assert_ne!(public.port(), 0, "public port must be concrete");
            // The returned addr must be the REAL bound public port: a TCP connect
            // to it must succeed (WS is TCP). Proves the launcher returned the
            // plugin's actual listener, not a stale/garbage addr.
            TcpStream::connect(public)
                .await
                .expect("public WS port must accept connections");
        });
    }
}

/// A malformed options string must stop galoshes at startup with a diagnosable
/// message — before ever reaching the embedded ex-ray, which would itself
/// fail fatally on the same string, but only after spawning and without
/// galoshes' own framing. The bridge relays this stderr into its own log.
mod malformed_options {
    use plugin_e2e::locators::locate_built_galoshes;
    use plugin_e2e::ports;
    use plugin_e2e::util::{require_binary, rt};
    use tokio::process::Command;

    use super::EXIT_BUDGET;

    #[skuld::test]
    fn a_dangling_escape_stops_galoshes_with_a_named_reason() {
        let g = locate_built_galoshes();
        require_binary(&g, "run `cargo xtask ex-ray && cargo xtask galoshes`");
        rt().block_on(async {
            let local = ports::reserve_ss_local().await.expect("reserve SS_LOCAL");
            let remote = ports::reserve_unbound().await.expect("reserve SS_REMOTE");
            let child = Command::new(&g)
                .env("SS_LOCAL_HOST", "127.0.0.1")
                .env("SS_LOCAL_PORT", local.port().to_string())
                .env("SS_REMOTE_HOST", "127.0.0.1")
                .env("SS_REMOTE_PORT", remote.port().to_string())
                .env("SS_PLUGIN_OPTIONS", "host=cloudfront.com;path=/a\\")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .expect("galoshes must be spawnable");

            let out = tokio::time::timeout(EXIT_BUDGET, child.wait_with_output())
                .await
                .expect("galoshes did not exit within the budget — the malformed-options guard did not fire")
                .expect("galoshes output");

            assert!(!out.status.success(), "galoshes must refuse to start: {:?}", out.status);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("malformed SS_PLUGIN_OPTIONS") && stderr.contains("unpaired backslash"),
                "stderr must name the malformed options as the reason, got: {stderr}"
            );
        });
    }
}

mod roundtrips {
    use plugin_e2e::locators::locate_built_galoshes;
    use plugin_e2e::roundtrip::{run_roundtrip, ClientChain, NotReachableKind, Roundtrip, RoundtripConfig};
    use plugin_e2e::sentinel::start_fake_sentinel;
    use plugin_e2e::ssserver::{
        start_real_ss_server_with_plugin_ws, start_real_ss_server_with_plugin_ws_opts, TEST_METHOD, TEST_PASSWORD,
        WS_SERVER_OPTS,
    };
    use plugin_e2e::util::{require_binary, rt};
    use shadowsocks::config::{ServerAddr, ServerConfig, ServerType};
    use shadowsocks::context::Context;
    use shadowsocks::ProxyClientStream;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    // WS-TLS + QUIC present a self-signed cert; v2ray-core's getCertPool drops
    // custom certs on Windows, so those two transports are gated off Windows (see
    // the file header). These imports are used only by those gated tests.
    #[cfg(not(target_os = "windows"))]
    use plugin_e2e::certs::{generate_test_certs, path_for_plugin_opts};
    #[cfg(not(target_os = "windows"))]
    use plugin_e2e::ssserver::{start_real_ss_server_with_plugin_quic, start_real_ss_server_with_plugin_ws_tls};

    use super::PORT_ALLOC;

    fn require_galoshes() -> String {
        let p = locate_built_galoshes();
        require_binary(&p, "run `cargo xtask galoshes`");
        p.to_str().expect("galoshes path is valid utf-8").to_string()
    }

    /// galoshes server↔client over websocket (the baseline TCP transport) — all platforms.
    #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
    fn galoshes_ws_roundtrip() {
        let g = require_galoshes();
        rt().block_on(async {
            let (svr, _h) = start_real_ss_server_with_plugin_ws(TEST_METHOD, TEST_PASSWORD, &g).await;
            let (sentinel, _s) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
            let outcome = run_roundtrip(
                &g,
                Some("host=cloudfront.com;path=/"),
                &svr.ip().to_string(),
                svr.port(),
                TEST_METHOD,
                TEST_PASSWORD,
                sentinel,
                &RoundtripConfig::default(),
            )
            .await;
            assert!(matches!(outcome, Roundtrip::Reachable { .. }), "ws: {outcome:?}");
        });
    }

    /// The premise of `HalfClose::Carried`: the server sees the end of what an app sent, and the app still gets an answer
    /// that starts only after that.
    #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
    fn galoshes_carries_a_half_close() {
        let g = require_galoshes();
        let answer: Vec<u8> = (0..500_000u32).map(|i| (i % 251) as u8).collect();
        rt().block_on(async {
            let (svr, _h) = start_real_ss_server_with_plugin_ws(TEST_METHOD, TEST_PASSWORD, &g).await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let cfg = RoundtripConfig::default();
            let chain = ClientChain::start(&g, Some(WS_CLIENT_OPTS), &svr.ip().to_string(), svr.port(), &cfg)
                .await
                .expect("the client chain starts");

            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                stream.write_all(&answer).await.unwrap();
                stream.shutdown().await.unwrap();
                request
            };
            let app = async {
                let svr_cfg =
                    ServerConfig::new(ServerAddr::SocketAddr(chain.listen), TEST_PASSWORD, TEST_METHOD).unwrap();
                let context = Context::new_shared(ServerType::Local);
                let mut stream = ProxyClientStream::connect(context, &svr_cfg, target).await.unwrap();
                stream.write_all(b"request").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                received
            };
            // Two plugin processes stand between the ends; `read_timeout` is the bound on a wedged one.
            let (request, received) = tokio::join!(timeout(cfg.read_timeout, server), timeout(cfg.read_timeout, app));

            assert_eq!(request.expect("the server sees the end of the request"), b"request");
            let received = received.expect("the app sees the end of the answer");
            assert!(
                received == answer,
                "{} of {} bytes, or altered",
                received.len(),
                answer.len()
            );
            chain.stop().await;
        });
    }

    /// Client options for the plain-WS fixture, mirroring `WS_SERVER_OPTS`.
    const WS_CLIENT_OPTS: &str = "host=cloudfront.com;path=/";

    /// `mux` also selects the server's dokodemo destination, so a default client
    /// and a `mux=1` server cannot speak the same wire format. Proving the
    /// tunnel BREAKS is what shows the default actually changed.
    #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
    fn galoshes_ws_mux_default_cannot_reach_a_mux1_server() {
        let g = require_galoshes();
        rt().block_on(async {
            let server_opts = format!("{WS_SERVER_OPTS};mux=1");
            let (svr, _h) =
                start_real_ss_server_with_plugin_ws_opts(TEST_METHOD, TEST_PASSWORD, &g, &server_opts).await;
            let (sentinel, _s) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
            let outcome = run_roundtrip(
                &g,
                Some(&format!("mux=1;{WS_CLIENT_OPTS}")),
                &svr.ip().to_string(),
                svr.port(),
                TEST_METHOD,
                TEST_PASSWORD,
                sentinel,
                &RoundtripConfig::default(),
            )
            .await;
            assert!(
                matches!(outcome, Roundtrip::Reachable { .. }),
                "mux=1 on both ends must still tunnel (control): {outcome:?}"
            );

            let (svr, _h) =
                start_real_ss_server_with_plugin_ws_opts(TEST_METHOD, TEST_PASSWORD, &g, &server_opts).await;
            let (sentinel, _s) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
            // The server stops reading without closing, so the close arrives only
            // after the keepalive declares the transport dead (see
            // docs/contributing/architecture/galoshes-transport.md). Outlive that
            // bound so the assertion observes the teardown instead of racing it.
            let config = RoundtripConfig {
                read_timeout: Duration::from_secs(90),
                ..RoundtripConfig::default()
            };
            let outcome = run_roundtrip(
                &g,
                Some(WS_CLIENT_OPTS),
                &svr.ip().to_string(),
                svr.port(),
                TEST_METHOD,
                TEST_PASSWORD,
                sentinel,
                &config,
            )
            .await;
            // ReadTimeout is excluded on purpose: it is the driver's transient
            // signal, so accepting it would let a slow-but-working tunnel stand in
            // for the break this test exists to prove.
            let Roundtrip::NotReachable { kind, detail } = &outcome else {
                panic!("a mux=0 client must NOT reach a mux=1 server: {outcome:?}");
            };
            assert!(
                matches!(kind, NotReachableKind::PeerClosed),
                "mux mismatch must tear the connection down, got {kind:?}: {detail}"
            );
        });
    }

    /// galoshes server↔client over websocket + TLS (off Windows — see file header).
    #[cfg(not(target_os = "windows"))]
    #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
    fn galoshes_ws_tls_roundtrip() {
        let g = require_galoshes();
        rt().block_on(async {
            let certs = generate_test_certs();
            let (svr, _h) = start_real_ss_server_with_plugin_ws_tls(TEST_METHOD, TEST_PASSWORD, &g, &certs).await;
            let (sentinel, _s) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
            let opts = format!(
                "host=cloudfront.com;path=/;tls;cert={}",
                path_for_plugin_opts(&certs.cert_path)
            );
            let outcome = run_roundtrip(
                &g,
                Some(&opts),
                &svr.ip().to_string(),
                svr.port(),
                TEST_METHOD,
                TEST_PASSWORD,
                sentinel,
                &RoundtripConfig::default(),
            )
            .await;
            assert!(matches!(outcome, Roundtrip::Reachable { .. }), "ws_tls: {outcome:?}");
        });
    }

    /// galoshes server↔client over QUIC (off Windows — see file header).
    /// Readiness is deterministic — the launcher returns only after galoshes'
    /// sitrep `ready` — so a single roundtrip suffices, no retry/sleep.
    #[cfg(not(target_os = "windows"))]
    #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
    fn galoshes_quic_roundtrip() {
        let g = require_galoshes();
        rt().block_on(async {
            let certs = generate_test_certs();
            let (svr, _h) = start_real_ss_server_with_plugin_quic(TEST_METHOD, TEST_PASSWORD, &g, &certs).await;
            let opts = format!(
                "host=cloudfront.com;mode=quic;cert={}",
                path_for_plugin_opts(&certs.cert_path)
            );
            let (sentinel, _s) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
            let outcome = run_roundtrip(
                &g,
                Some(&opts),
                &svr.ip().to_string(),
                svr.port(),
                TEST_METHOD,
                TEST_PASSWORD,
                sentinel,
                &RoundtripConfig::default(),
            )
            .await;
            assert!(matches!(outcome, Roundtrip::Reachable { .. }), "quic: {outcome:?}");
        });
    }
}

/// When ex-ray's ECH lookup stops a tunnel, per `ech` mode. ex-ray decides it in its own client, so both ends are ex-ray.
/// What its ClientHello then shows, on every platform, is ex-ray's `TestEchModeDecidesTheServerNameOnTheWire`.
mod ech {
    use plugin_e2e::locators::locate_ex_ray;
    use plugin_e2e::roundtrip::{run_roundtrip, ChainFailure, Roundtrip, RoundtripConfig};
    use plugin_e2e::ssserver::{TEST_METHOD, TEST_PASSWORD};
    use plugin_e2e::util::{require_binary, rt};

    use super::PORT_ALLOC;

    fn require_ex_ray() -> String {
        let p = locate_ex_ray();
        require_binary(&p, "run `cargo xtask ex-ray`");
        p.to_str().expect("ex-ray path is valid utf-8").to_string()
    }

    /// A resolver nobody runs: the connection is refused, so the lookup fails at once.
    const NO_RESOLVER: &str = "ech-doh=https://127.0.0.1:1/dns-query";

    /// The client readiness the bridge gives ex-ray. A probe would ready on the
    /// listener ex-ray binds before its ECH lookup, racing the refusal.
    fn sitrep_readiness() -> RoundtripConfig {
        RoundtripConfig {
            client_readiness: garter::ReadinessMode::ExpectSitrep,
            ..RoundtripConfig::default()
        }
    }

    /// No server: the start ends before ex-ray dials one.
    #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
    fn a_failed_ech_lookup_ends_the_start() {
        let ex_ray = require_ex_ray();
        rt().block_on(async {
            for transport in ["path=/;tls", "mode=quic"] {
                for mode in ["advertised", "required"] {
                    let opts = format!("host=cloudfront.com;{transport};ech={mode};{NO_RESOLVER}");
                    let nobody = "127.0.0.1:1".parse().unwrap();
                    let outcome = run_roundtrip(
                        &ex_ray,
                        Some(&opts),
                        "127.0.0.1",
                        1,
                        TEST_METHOD,
                        TEST_PASSWORD,
                        nobody,
                        &sitrep_readiness(),
                    )
                    .await;
                    assert!(
                        matches!(
                            &outcome,
                            Roundtrip::ChainFailed(ChainFailure::Start(garter::StartError::Fatal { detail, .. }))
                                if detail.starts_with("the server's ECH config could not be looked up")
                        ),
                        "{opts}: {outcome:?}"
                    );
                }
            }
        });
    }

    /// Off Windows: see the file header.
    #[cfg(not(target_os = "windows"))]
    mod tunnels {
        use plugin_e2e::certs::{generate_test_certs, path_for_plugin_opts};
        use plugin_e2e::sentinel::start_fake_sentinel;
        use plugin_e2e::ssserver::{start_real_ss_server_with_plugin_quic, start_real_ss_server_with_plugin_ws_tls};

        use super::*;

        #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
        fn disabled_ech_needs_no_lookup() {
            let ex_ray = require_ex_ray();
            rt().block_on(async {
                let certs = generate_test_certs();
                let cert = path_for_plugin_opts(&certs.cert_path);
                for quic in [false, true] {
                    let (svr, _h) = if quic {
                        start_real_ss_server_with_plugin_quic(TEST_METHOD, TEST_PASSWORD, &ex_ray, &certs).await
                    } else {
                        start_real_ss_server_with_plugin_ws_tls(TEST_METHOD, TEST_PASSWORD, &ex_ray, &certs).await
                    };
                    let transport = if quic { "mode=quic" } else { "path=/;tls" };
                    let opts = format!("host=cloudfront.com;{transport};cert={cert};ech=disabled;{NO_RESOLVER}");
                    let (sentinel, _s) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
                    let outcome = run_roundtrip(
                        &ex_ray,
                        Some(&opts),
                        &svr.ip().to_string(),
                        svr.port(),
                        TEST_METHOD,
                        TEST_PASSWORD,
                        sentinel,
                        &sitrep_readiness(),
                    )
                    .await;
                    assert!(matches!(outcome, Roundtrip::Reachable { .. }), "{opts}: {outcome:?}");
                }
            });
        }

        /// On Linux alone: `SSL_CERT_FILE` makes ex-ray trust the test's resolver, and Go reads it neither on macOS nor
        /// on Windows.
        #[cfg(target_os = "linux")]
        #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
        fn a_server_without_ech_is_reached_unless_it_is_required() {
            use plugin_e2e::certs::generate_test_certs_for;
            use plugin_e2e::doh::start_doh_without_records;

            let ex_ray = require_ex_ray();
            rt().block_on(async {
                let certs = generate_test_certs();
                let cert = path_for_plugin_opts(&certs.cert_path);
                let resolver_certs = generate_test_certs_for("127.0.0.1");
                let (resolver, _r) = start_doh_without_records(&resolver_certs).await;
                let cfg = RoundtripConfig {
                    client_env: vec![(
                        "SSL_CERT_FILE".into(),
                        resolver_certs.cert_path.to_str().expect("a UTF-8 path").into(),
                    )],
                    ..sitrep_readiness()
                };
                for (mode, connects) in [("advertised", true), ("required", false)] {
                    let (svr, _h) =
                        start_real_ss_server_with_plugin_ws_tls(TEST_METHOD, TEST_PASSWORD, &ex_ray, &certs).await;
                    let (sentinel, _s) = start_fake_sentinel(b"HTTP/1.0 200 OK\r\n\r\n".to_vec()).await;
                    let opts = format!(
                        "host=cloudfront.com;path=/;tls;cert={cert};ech={mode};ech-doh=https://{resolver}/dns-query"
                    );
                    let outcome = run_roundtrip(
                        &ex_ray,
                        Some(&opts),
                        &svr.ip().to_string(),
                        svr.port(),
                        TEST_METHOD,
                        TEST_PASSWORD,
                        sentinel,
                        &cfg,
                    )
                    .await;
                    let as_expected = match &outcome {
                        Roundtrip::Reachable { .. } => connects,
                        Roundtrip::ChainFailed(ChainFailure::Start(garter::StartError::Fatal { detail, .. })) => {
                            !connects && detail.starts_with("the server's domain publishes no ECH config")
                        }
                        _ => false,
                    };
                    assert!(as_expected, "{opts}: {outcome:?}");
                }
            });
        }
    }
}

/// Pin the premise that makes SS_LOCAL's TCP+UDP reservation necessary: a
/// galoshes client really does bind UDP there, unconditionally. A deterministic
/// pin on the premise, not a regression test: it fails loudly the day galoshes
/// stops binding UDP on SS_LOCAL, which is the day the reservation could be
/// narrowed.
mod ss_local {
    use std::net::{Ipv4Addr, SocketAddr};

    use plugin_e2e::locators::locate_built_galoshes;
    use plugin_e2e::ports;
    use plugin_e2e::util::{require_binary, rt};
    use tokio::net::UdpSocket;
    use tokio::process::Command;
    use util::port_alloc::{self, Protocols};

    use super::{EXIT_BUDGET, PORT_ALLOC};

    /// galoshes' yamux client (`run_client`) binds UDP after TCP, wrapped in
    /// `.context("bind local UDP")`. The anyhow context string is the only
    /// observable that separates a UDP-half bind failure from a TCP-half one.
    const UDP_BIND_PHRASE: &str = "bind local UDP";
    /// The TCP-half counterpart, `.context("bind local TCP")` around
    /// `run_client`'s `TcpListener::bind`. Used as a negative check, so a
    /// UDP-phrase match can't be a coincidental substring of a TCP failure.
    const TCP_BIND_PHRASE: &str = "bind local TCP";

    #[skuld::test(labels = [PORT_ALLOC], serial = PORT_ALLOC)]
    fn galoshes_client_fails_when_ss_local_is_taken_on_udp() {
        let g = locate_built_galoshes();
        require_binary(&g, "run `cargo xtask ex-ray && cargo xtask galoshes`");
        let g = g.to_str().expect("galoshes path is valid utf-8").to_string();

        rt().block_on(async {
            loop {
                // Probe TCP free, verify UDP free, then bind-and-HOLD the UDP
                // half for the whole galoshes run below — the TCP half stays
                // free, so a real regression can't hide behind a TCP failure
                // instead.
                let (port, _udp_occupier) = port_alloc::bind_ephemeral(
                    Ipv4Addr::LOCALHOST.into(),
                    Protocols::TCP | Protocols::UDP,
                    |p| async move { UdpSocket::bind((Ipv4Addr::LOCALHOST, p)).await },
                )
                .await
                .expect("allocate a loopback port with the UDP half held");
                let local: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();

                let remote = ports::reserve_unbound().await.expect("reserve SS_REMOTE");

                let child = Command::new(&g)
                    .env("SS_LOCAL_HOST", "127.0.0.1")
                    .env("SS_LOCAL_PORT", port.to_string())
                    .env("SS_REMOTE_HOST", remote.ip().to_string())
                    .env("SS_REMOTE_PORT", remote.port().to_string())
                    .env("SS_PLUGIN_OPTIONS", "host=cloudfront.com;path=/")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .expect("galoshes must be spawnable");

                let out = tokio::time::timeout(EXIT_BUDGET, child.wait_with_output())
                    .await
                    .expect("galoshes did not exit within the budget — the SS_LOCAL UDP-bind guard did not fire")
                    .expect("galoshes output");

                assert!(!out.status.success(), "galoshes must refuse to start: {:?}", out.status);
                let stderr = String::from_utf8_lossy(&out.stderr);

                if stderr.contains(UDP_BIND_PHRASE) && !stderr.contains(TCP_BIND_PHRASE) {
                    break;
                }

                // The child didn't name the UDP bind. Distinguish a spurious
                // TCP-half race (another allocator in the workspace took the
                // TCP half in the window between our probe and galoshes'
                // bind) from a real regression, by evidence, not by a string:
                // retry only if TCP is observably NOT free right now.
                drop(_udp_occupier);
                match port_alloc::ensure_port_free(local, Protocols::TCP).await {
                    Err(_) => continue,
                    Ok(()) => panic!(
                        "galoshes did not name the UDP bind as its failure reason, and TCP was free \
                         the whole time (so this isn't the probe-vs-child TCP race) — this is a real \
                         regression in galoshes' SS_LOCAL UDP bind. stderr:\n{stderr}"
                    ),
                }
            }
        });
    }
}
