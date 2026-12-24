//! Unit tests for [`super::server_endpoint_is_udp`] — the transport-aware
//! preflight gate.
//!
//! Kept separate from `server_test_tests.rs`: these are pure, I/O-free table
//! assertions that must run on every platform, whereas `server_test_tests` does
//! real connectivity I/O. The QUIC interop tests that depend on the preflight
//! skip run on Windows too.

use super::{preflight, server_endpoint_is_udp};
use crate::proxy::plugin::AdmittedPlugin;
use crate::proxy::BundledPlugin;
use hole_common::protocol::ServerTestOutcome;
use std::net::SocketAddr;
use std::time::Duration;

/// [`server_endpoint_is_udp`] for a server with a plugin and these options.
fn is_udp(plugin_opts: Option<&str>) -> bool {
    let plugin = BundledPlugin::for_test("ex-ray", std::env::temp_dir().join("never-spawned"));
    let admitted = AdmittedPlugin::new(plugin, plugin_opts).expect("accepted options");
    server_endpoint_is_udp(Some(&admitted), "placeholder.example")
}

#[skuld::test]
fn quic_endpoint_is_udp() {
    // Direct v2ray-plugin/ex-ray QUIC server.
    assert!(is_udp(Some("host=cloudfront.com;mode=quic;cert=/x;key=/y")));
    // galoshes passes `mode=quic` through to its embedded ex-ray.
    assert!(is_udp(Some("server;mode=quic;host=cdn")));
}

#[skuld::test]
fn non_quic_endpoint_is_tcp() {
    // websocket (the default transport) is TCP.
    assert!(!is_udp(Some("host=cloudfront.com;path=/")));
    // Plugin configured but no options at all.
    assert!(!is_udp(None));
    // No plugin → plain shadowsocks, always TCP-fronted.
    assert!(!server_endpoint_is_udp(None, "placeholder.example"));
    // A key that merely contains "mode" must not match (exact-key parse).
    assert!(!is_udp(Some("servermode=quic")));
}

// preflight ===========================================================================================================
//
// `preflight` takes a resolved `SocketAddr` (DoH already resolved the
// hostname), so it does no DNS and connects to the raw IP. This is the
// platform-independent guard for the IPv6 bug: a bracketed-string target would
// fail `IpAddr::parse` and be mistreated as a hostname.

use crate::test_support::rt;
use tokio::net::TcpListener;

#[skuld::test]
fn preflight_connects_to_raw_ipv6_socketaddr() {
    rt().block_on(async {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        assert!(addr.is_ipv6(), "listener bound to IPv6 loopback");
        let res = preflight(addr, Duration::from_millis(500)).await;
        assert!(
            res.is_ok(),
            "preflight to a live raw [::1] target must succeed, got {res:?}"
        );
    });
}

/// A closed port is refused on every supported platform; Windows just bills
/// the connecting socket for its SYN-retransmission budget first, which
/// `PREFLIGHT_TIMEOUT` clears. Accepting `TcpTimeout` here as well would
/// leave `preflight`'s refusal arm unasserted — it was dead on Windows for
/// exactly that reason.
#[skuld::test]
fn preflight_reports_tcp_refused_for_closed_ipv6_port() {
    rt().block_on(async {
        let addr: SocketAddr = "[::1]:1".parse().unwrap();
        let res = preflight(addr, super::PREFLIGHT_TIMEOUT).await;
        assert!(
            matches!(res, Err(ServerTestOutcome::TcpRefused)),
            "closed IPv6 port must surface a refusal, got {res:?}"
        );
    });
}
