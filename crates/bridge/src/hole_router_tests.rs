//! Unit tests for [`HoleRouter`].
//!
//! The cascade's `resolve_*` methods are driven directly, without a TUN
//! device, over a table of `(FilterAction, L4Proto, dst, proxy_udp,
//! bypass_v6)` rows, asserting which endpoint (or drop reason) it chose.
//! Real socket plumbing is exercised indirectly by the ProxyManager e2e
//! tests.

#![allow(clippy::disallowed_methods)] // fixtures build their own root CancellationToken; see clippy.toml

use super::*;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use std::sync::Arc;

use garter::tracing_test::set_default_in_current_thread;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tun_engine::helpers::{BypassPinger, PingerError};

use crate::dns::connector::DirectConnector;
use crate::dns::forwarder::DnsForwarder;
use crate::drop_sink::block_log::SUPPRESS_DURATION;
use crate::drop_sink::{FlowProto, LoggingDropSink};
use crate::endpoint::{InterfaceEndpoint, LocalDnsEndpoint, Socks5Endpoint};
use crate::filter::rules::RuleSet;
use crate::test_support::log_capture::VecWriter;
use hole_common::config::{DnsConfig, DnsProtocol, FilterAction, FilterRule, MatchType};
use hole_common::plugin::HalfClose;
use tun_engine::gateway::BypassUpstream;

fn v4(s: &str, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(s.parse::<Ipv4Addr>().unwrap()), port)
}

fn v6(s: &str, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(s.parse::<Ipv6Addr>().unwrap()), port)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn bypass_upstream(bypass_v4: bool, bypass_v6: bool) -> BypassUpstream {
    BypassUpstream {
        ipv4_index: bypass_v4.then_some(1),
        ipv6_index: bypass_v6.then_some(2),
    }
}

/// The address of the server every router here is connected to.
const OWN_SERVER: &str = "203.0.113.7";

fn router_with(proxy_udp: bool, bypass_v6: bool) -> HoleRouter {
    router_with_bypass(proxy_udp, bypass_upstream(true, bypass_v6))
}

fn router_with_bypass(proxy_udp: bool, bypass: BypassUpstream) -> HoleRouter {
    let proxy = Socks5Endpoint::new(
        v4("127.0.0.1", 1080),
        Some("test-plugin".into()),
        proxy_udp,
        HalfClose::Carried,
    );
    let pinger = BypassPinger::new(bypass, CancellationToken::new());
    let bypass = InterfaceEndpoint::new(bypass);
    let drops = LoggingDropSink::new();
    HoleRouter::new(proxy, bypass, pinger, drops, v4(OWN_SERVER, 8388), RuleSet::default())
}

// Lifecycle smoke =====================================================================================================

#[skuld::test]
fn swapped_rules_are_the_rules_in_force() {
    let r = router_with(true, true);
    let rules = r.rules();
    assert!(rules.load().dropped.is_empty());
    r.swap_rules(RuleSet::from_user_rules(&[FilterRule {
        address: "not-a-cidr".into(),
        matching: MatchType::Subnet,
        action: FilterAction::Block,
    }]));
    assert_eq!(rules.load().dropped.len(), 1);
}

// Capability flags on the real endpoint types =========================================================================

#[skuld::test]
fn socks5_endpoint_capabilities_reflect_constructor() {
    let to_ipv6 = v6("2001:db8::1", 443).ip();
    let with_udp = Socks5Endpoint::new(v4("127.0.0.1", 1080), Some("galoshes".into()), true, HalfClose::Carried);
    assert!(with_udp.supports_udp());
    assert!(with_udp.supports_dst_family(to_ipv6));
    assert_eq!(with_udp.name(), "socks5(galoshes)");
    assert_eq!(with_udp.plugin_name(), Some("galoshes"));

    let without_udp = Socks5Endpoint::new(
        v4("127.0.0.1", 1080),
        Some("v2ray-plugin".into()),
        false,
        HalfClose::Lost,
    );
    assert!(!without_udp.supports_udp());
    assert!(without_udp.supports_dst_family(to_ipv6)); // SOCKS5 always supports v6 dst.
    assert_eq!(without_udp.name(), "socks5(v2ray-plugin)");

    let no_plugin = Socks5Endpoint::new(v4("127.0.0.1", 1080), None, true, HalfClose::Carried);
    assert_eq!(no_plugin.name(), "socks5");
    assert_eq!(no_plugin.plugin_name(), None);
}

#[skuld::test]
fn interface_endpoint_reaches_a_family_only_with_an_upstream_of_that_family() {
    let to_ipv4 = v4("198.51.100.1", 443).ip();
    let to_ipv6 = v6("2001:db8::1", 443).ip();
    let endpoint = |ipv4_index, ipv6_index| InterfaceEndpoint::new(BypassUpstream { ipv4_index, ipv6_index });

    let both = endpoint(Some(5), Some(6));
    assert!(both.supports_udp()); // Raw socket always supports UDP.
    assert!(both.supports_dst_family(to_ipv4));
    assert!(both.supports_dst_family(to_ipv6));

    let without_v6 = endpoint(Some(5), None);
    assert!(without_v6.supports_dst_family(to_ipv4));
    assert!(!without_v6.supports_dst_family(to_ipv6));

    let without_v4 = endpoint(None, Some(6));
    assert!(!without_v4.supports_dst_family(to_ipv4));
    assert!(without_v4.supports_dst_family(to_ipv6));
}

// Cascade table =======================================================================================================
//
// Drives `HoleRouter::resolve_*` directly (the private methods are
// reachable here because `hole_router_tests` is nested under
// `hole_router`). Each row covers a `(FilterAction, l4, dst, proxy_udp,
// bypass_v6)` combination and asserts which cascade output we expect.
// This is the primary unit-level regression gate for the UDP-drop
// privacy invariant.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Proxy,
    Bypass,
    LocalDns,
    Pinger,
    Drop { reason: &'static str },
}

/// The slot of `router` that holds `endpoint`.
fn slot_of(endpoint: &dyn Endpoint, router: &HoleRouter) -> Expected {
    let is = |slot: &dyn Endpoint| std::ptr::addr_eq(endpoint, slot);
    if is(router.proxy.as_ref()) {
        Expected::Proxy
    } else if is(router.bypass.as_ref()) {
        Expected::Bypass
    } else if router.local_dns.as_deref().is_some_and(is) {
        Expected::LocalDns
    } else {
        panic!("the cascade returned an endpoint the router does not hold")
    }
}

/// What the cascade of `l4` resolves `action` to for `dst`.
fn resolve(router: &HoleRouter, action: FilterAction, l4: L4Proto, dst: SocketAddr) -> Expected {
    let rule_index = Some(0);
    let reason = match l4 {
        L4Proto::Tcp => match router.resolve_tcp(action, dst.ip(), rule_index) {
            Ok(endpoint) => return slot_of(endpoint, router),
            Err(TcpDrop::RuleBlock { .. }) => "rule_block",
            Err(TcpDrop::BypassUnreachable { .. }) => "bypass_unreachable",
            Err(TcpDrop::OwnServer { .. }) => "own_server",
        },
        L4Proto::Udp => match router.resolve_udp(action, dst, rule_index) {
            Ok(endpoint) => return slot_of(endpoint, router),
            Err(UdpDrop::RuleBlock { .. }) => "rule_block",
            Err(UdpDrop::ProxyUnavailable { .. }) => "proxy_unavailable",
            Err(UdpDrop::BypassUnreachable { .. }) => "bypass_unreachable",
            Err(UdpDrop::OwnServer { .. }) => "own_server",
        },
        L4Proto::Icmp => match router.resolve_icmp(action, dst.ip(), rule_index) {
            Ok(_) => return Expected::Pinger,
            Err(IcmpDrop::RuleBlock { .. }) => "rule_block",
            Err(IcmpDrop::ProxyUnavailable { .. }) => "proxy_unavailable",
            Err(IcmpDrop::BypassUnreachable { .. }) => "bypass_unreachable",
        },
    };
    Expected::Drop { reason }
}

fn sample_dns_cfg() -> DnsConfig {
    DnsConfig {
        enabled: true,
        servers: vec!["192.0.2.1".parse().unwrap()],
        protocol: DnsProtocol::PlainUdp,
        allow_insecure_bootstrap: false,
    }
}

fn router_with_local_dns(proxy_udp: bool, bypass_v6: bool) -> HoleRouter {
    let proxy = Socks5Endpoint::new(
        v4("127.0.0.1", 1080),
        Some("test-plugin".into()),
        proxy_udp,
        HalfClose::Carried,
    );
    let upstream = bypass_upstream(true, bypass_v6);
    let bypass = InterfaceEndpoint::new(upstream);
    let pinger = BypassPinger::new(upstream, CancellationToken::new());
    let drops = LoggingDropSink::new();
    let fwd = Arc::new(DnsForwarder::new(sample_dns_cfg(), Arc::new(DirectConnector), true));
    let local_dns = LocalDnsEndpoint::new(fwd);
    HoleRouter::with_local_dns(
        proxy,
        bypass,
        pinger,
        drops,
        Some(local_dns),
        v4(OWN_SERVER, 8388),
        RuleSet::default(),
    )
}

#[skuld::test]
fn cascade_table() {
    let ipv4 = v4("1.2.3.4", 443);
    let ipv6 = v6("2001:db8::1", 443);
    let ipv4_icmp = v4("1.2.3.4", 0);
    let ipv6_icmp = v6("2001:db8::1", 0);
    let own = v4(OWN_SERVER, 8388);
    let own_icmp = v4(OWN_SERVER, 0);

    use Expected as E;
    use FilterAction::{Block, Bypass, Proxy};
    use L4Proto::{Icmp, Tcp, Udp};

    // (action, l4, dst, proxy_udp, bypass_v6, expected)
    let rows: &[(FilterAction, L4Proto, SocketAddr, bool, bool, Expected)] = &[
        (Proxy, Tcp, ipv4, true, true, E::Proxy),
        (Proxy, Tcp, ipv6, true, true, E::Proxy),
        (Proxy, Tcp, ipv6, true, false, E::Proxy), // bypass_v6 doesn't gate proxy
        (Proxy, Udp, ipv4, true, true, E::Proxy),
        (
            Proxy,
            Udp,
            ipv4,
            false,
            true,
            E::Drop {
                reason: "proxy_unavailable",
            },
        ), // privacy invariant
        (
            Proxy,
            Udp,
            ipv4,
            false,
            false,
            E::Drop {
                reason: "proxy_unavailable",
            },
        ),
        (
            Proxy,
            Udp,
            ipv6,
            false,
            true,
            E::Drop {
                reason: "proxy_unavailable",
            },
        ),
        (
            Proxy,
            Udp,
            ipv6,
            false,
            false,
            E::Drop {
                reason: "proxy_unavailable",
            },
        ),
        (Bypass, Tcp, ipv4, true, true, E::Bypass),
        (
            Bypass,
            Tcp,
            ipv6,
            true,
            false,
            E::Drop {
                reason: "bypass_unreachable",
            },
        ),
        (Bypass, Tcp, ipv6, true, true, E::Bypass),
        (Bypass, Udp, ipv4, true, true, E::Bypass),
        (Bypass, Udp, ipv6, true, true, E::Bypass),
        (
            Bypass,
            Udp,
            ipv6,
            true,
            false,
            E::Drop {
                reason: "bypass_unreachable",
            },
        ),
        (Block, Tcp, ipv4, true, true, E::Drop { reason: "rule_block" }),
        (Block, Udp, ipv6, true, true, E::Drop { reason: "rule_block" }),
        // ICMP never rides the proxy, whatever the plugin carries, and is never bypassed instead.
        (
            Proxy,
            Icmp,
            ipv4_icmp,
            true,
            true,
            E::Drop {
                reason: "proxy_unavailable",
            },
        ),
        (
            Proxy,
            Icmp,
            ipv6_icmp,
            false,
            true,
            E::Drop {
                reason: "proxy_unavailable",
            },
        ),
        (Bypass, Icmp, ipv4_icmp, true, false, E::Pinger),
        (Bypass, Icmp, ipv6_icmp, true, true, E::Pinger),
        (
            Bypass,
            Icmp,
            ipv6_icmp,
            true,
            false,
            E::Drop {
                reason: "bypass_unreachable",
            },
        ),
        (Block, Icmp, ipv4_icmp, true, true, E::Drop { reason: "rule_block" }),
        (Block, Icmp, ipv6_icmp, true, true, E::Drop { reason: "rule_block" }),
        // Hole's own server is never proxied, and that reason wins over the privacy drop.
        (Proxy, Tcp, own, true, true, E::Drop { reason: "own_server" }),
        (Proxy, Udp, own, true, true, E::Drop { reason: "own_server" }),
        (Proxy, Udp, own, false, true, E::Drop { reason: "own_server" }),
        (Bypass, Tcp, own, true, true, E::Bypass),
        (Block, Tcp, own, true, true, E::Drop { reason: "rule_block" }),
        (
            Proxy,
            Icmp,
            own_icmp,
            true,
            true,
            E::Drop {
                reason: "proxy_unavailable",
            },
        ),
    ];

    for (action, l4, dst, proxy_udp, bypass_v6, expected) in rows {
        let router = router_with(*proxy_udp, *bypass_v6);
        let got = resolve(&router, *action, *l4, *dst);
        assert_eq!(
            got, *expected,
            "resolve({action:?}, {l4:?}, {dst}, proxy_udp={proxy_udp}, bypass_v6={bypass_v6})"
        );
    }
}

/// With no IPv4 upstream, an IPv4 `Bypass` flow or ICMP query is dropped as an IPv6 one is with no IPv6 upstream; IPv6
/// `Bypass` and `Proxy` are untouched.
#[skuld::test]
fn cascade_without_an_ipv4_upstream_drops_ipv4_bypass() {
    let ipv4 = v4("1.2.3.4", 443);
    let ipv6 = v6("2001:db8::1", 443);
    let ipv4_icmp = v4("1.2.3.4", 0);
    let ipv6_icmp = v6("2001:db8::1", 0);
    let unreachable = Expected::Drop {
        reason: "bypass_unreachable",
    };
    let rows = [
        (FilterAction::Bypass, L4Proto::Tcp, ipv4, unreachable),
        (FilterAction::Bypass, L4Proto::Udp, ipv4, unreachable),
        (FilterAction::Bypass, L4Proto::Icmp, ipv4_icmp, unreachable),
        (FilterAction::Bypass, L4Proto::Tcp, ipv6, Expected::Bypass),
        (FilterAction::Bypass, L4Proto::Icmp, ipv6_icmp, Expected::Pinger),
        (FilterAction::Proxy, L4Proto::Tcp, ipv4, Expected::Proxy),
    ];
    for (action, l4, dst, expected) in rows {
        let router = router_with_bypass(true, bypass_upstream(false, true));
        let got = resolve(&router, action, l4, dst);
        assert_eq!(got, expected, "resolve({action:?}, {l4:?}, {dst})");
    }
}

// LocalDns interception ===============================================================================================

#[skuld::test]
fn udp53_to_external_ip_intercepted_when_local_dns_present() {
    let r = router_with_local_dns(false, true);
    // UDP/53 to an external resolver — normally this would be dropped by
    // the UDP-proxy-unavailable invariant (proxy_udp=false), but the
    // LocalDnsEndpoint precedes the action cascade.
    let got = resolve(&r, FilterAction::Proxy, L4Proto::Udp, v4("8.8.8.8", 53));
    assert_eq!(got, Expected::LocalDns);
}

#[skuld::test]
fn udp53_intercepted_even_when_rule_says_block() {
    // The hardcoded-DoH case: user has a rule `Block 1.1.1.1`, but Chrome
    // hits 1.1.1.1:53 for DoH. We still serve via local DNS.
    let r = router_with_local_dns(true, true);
    let got = resolve(&r, FilterAction::Block, L4Proto::Udp, v4("1.1.1.1", 53));
    assert_eq!(got, Expected::LocalDns);
}

#[skuld::test]
fn udp53_intercepted_even_when_rule_says_bypass() {
    let r = router_with_local_dns(true, true);
    let got = resolve(&r, FilterAction::Bypass, L4Proto::Udp, v4("8.8.4.4", 53));
    assert_eq!(got, Expected::LocalDns);
}

#[skuld::test]
fn tcp53_not_intercepted_even_with_local_dns() {
    // TCP/53 is out of scope for LocalDnsEndpoint (could be AXFR etc.).
    let r = router_with_local_dns(true, true);
    let got = resolve(&r, FilterAction::Proxy, L4Proto::Tcp, v4("1.1.1.1", 53));
    assert_eq!(got, Expected::Proxy);
}

#[skuld::test]
fn udp53_v6_destination_also_intercepted() {
    let r = router_with_local_dns(false, false);
    let got = resolve(&r, FilterAction::Proxy, L4Proto::Udp, v6("2001:4860:4860::8888", 53));
    assert_eq!(got, Expected::LocalDns);
}

#[skuld::test]
fn udp53_without_local_dns_keeps_existing_behavior() {
    // When local_dns is None (DNS disabled or SocksOnly), UDP/53 follows
    // the normal cascade: Proxy + UDP + !proxy_udp drops via the privacy
    // invariant.
    let r = router_with(false, true);
    let got = resolve(&r, FilterAction::Proxy, L4Proto::Udp, v4("8.8.8.8", 53));
    assert_eq!(
        got,
        Expected::Drop {
            reason: "proxy_unavailable"
        }
    );
}

#[skuld::test]
fn udp_non53_not_intercepted_by_local_dns() {
    // Non-53 UDP should not hit LocalDnsEndpoint even when it's present.
    let r = router_with_local_dns(true, true);
    let got = resolve(&r, FilterAction::Proxy, L4Proto::Udp, v4("8.8.8.8", 443));
    assert_eq!(got, Expected::Proxy);
}

// LoggingDropSink — rate-limit and one-shot behavior ==================================================================
//
// Both limits are observable only as log lines, so both tests capture a
// subscriber and count. Anything less passes with the limit removed.

/// Collect every event at or above `level`. Bind the guard — it uninstalls
/// the subscriber on drop, and a `_` binding drops it immediately.
pub(super) fn capture(level: LevelFilter) -> (VecWriter, tracing::subscriber::DefaultGuard) {
    let writer = VecWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(level),
    );
    (writer, set_default_in_current_thread(subscriber))
}

#[skuld::test]
fn bypass_unreachable_warn_is_one_shot_per_family() {
    let (log, _guard) = capture(LevelFilter::WARN);
    let drops = LoggingDropSink::new();

    drops.bypass_unreachable(Some(0), v6("2001:db8::1", 443), FlowProto::Tcp);
    // A different (rule_index, dst), so BlockLog's per-flow dedup is not
    // what holds the second warn back — only the one-shot flag can be.
    drops.bypass_unreachable(Some(1), v6("2001:db8::2", 443), FlowProto::Udp);
    drops.bypass_unreachable(Some(2), v4("198.51.100.1", 443), FlowProto::Tcp);
    drops.bypass_unreachable(Some(3), v4("198.51.100.2", 443), FlowProto::Udp);

    let log = log.snapshot_string();
    for family in ["IPv4", "IPv6"] {
        assert_eq!(
            log.matches(&format!("upstream interface has no {family} connectivity"))
                .count(),
            1,
            "the interface-level warn describes the NIC, not a flow, so it fires once per family:\n{log}"
        );
    }
}

#[skuld::test]
async fn logging_drop_sink_rate_limits_rule_block_logs() {
    // One BlockLog window, keyed on (rule_index, dst), covers every
    // reason — so a repeat of any of them under the same key is silent.
    // The paused clock keeps the repeats inside the window.
    tokio::time::pause();
    let (log, _guard) = capture(LevelFilter::DEBUG);
    let drops = LoggingDropSink::new();
    let dst = v4("1.2.3.4", 80);

    for _ in 0..8 {
        drops.rule_block_tcp(Some(7), dst, Some("example.com"));
    }
    drops.rule_block_udp(Some(7), dst);
    drops.udp_proxy_unavailable(Some(7), dst, Some("v2ray-plugin"));
    // A different rule index is a different key, so this one still lands.
    drops.rule_block_udp(Some(8), dst);
    tokio::time::advance(SUPPRESS_DURATION).await;
    drops.rule_block_tcp(Some(7), dst, Some("example.com"));

    let log = log.snapshot_string();
    assert_eq!(
        log.matches("blocked example.com").count(),
        2,
        "eight identical blocks, one line; then the window expires:\n{log}"
    );
    assert_eq!(
        log.matches("UDP proxy unavailable").count(),
        0,
        "the privacy drop shares rule 7's window:\n{log}"
    );
    assert_eq!(
        log.matches("blocked UDP flow").count(),
        1,
        "rule 7 suppressed, rule 8 logged:\n{log}"
    );
}

#[skuld::test]
async fn logging_drop_sink_rate_limits_own_server_logs_per_port() {
    // A lost server route repeats the drop on one port without end. The paused clock keeps the repeats inside the
    // window.
    tokio::time::pause();
    let (log, _guard) = capture(LevelFilter::WARN);
    let drops = LoggingDropSink::new();

    for _ in 0..8 {
        drops.own_server(None, 8388, FlowProto::Tcp);
    }
    drops.own_server(None, 22, FlowProto::Tcp);
    tokio::time::advance(SUPPRESS_DURATION).await;
    drops.own_server(None, 8388, FlowProto::Tcp);

    let log = log.snapshot_string();
    assert_eq!(log.matches("port=8388").count(), 2, "one line per window:\n{log}");
    assert_eq!(log.matches("port=22").count(), 1, "another port still logs:\n{log}");
}

#[skuld::test]
fn a_block_log_line_names_its_rule_or_the_default_action() {
    let (log, _guard) = capture(LevelFilter::DEBUG);
    let drops = LoggingDropSink::new();
    let dst = v4("1.2.3.4", 80);

    drops.rule_block_tcp(Some(0), dst, None);
    drops.rule_block_tcp(None, dst, Some("example.com"));

    let log = log.snapshot_string();
    assert!(log.contains("blocked 1.2.3.4:80 by rule #0"), "{log}");
    assert!(
        log.contains("blocked example.com (1.2.3.4:80) by the default action"),
        "{log}"
    );
}

#[skuld::test]
async fn bypass_icmp_failures_log_once_per_window_per_destination() {
    // One BlockLog window, keyed on (rule_index, dst), as the ICMP drop records are. The paused clock keeps the burst
    // inside the window however slowly the test runs.
    tokio::time::pause();
    let (log, _guard) = capture(LevelFilter::WARN);
    let drops = LoggingDropSink::new();

    for _ in 0..8 {
        drops.bypass_icmp_failed(Some(3), ip("198.51.100.7"), &PingerError::ReaderStopped);
    }
    drops.bypass_icmp_failed(Some(3), ip("198.51.100.8"), &PingerError::ReaderStopped);
    tokio::time::advance(SUPPRESS_DURATION).await;
    drops.bypass_icmp_failed(Some(3), ip("198.51.100.7"), &PingerError::ReaderStopped);

    let log = log.snapshot_string();
    assert_eq!(
        log.matches(" WARN ").count(),
        3,
        "one line per destination per window:\n{log}"
    );
    assert_eq!(
        log.matches("198.51.100.7").count(),
        2,
        "eight failures, one line; then the window expires:\n{log}"
    );
    assert_eq!(
        log.matches("198.51.100.8").count(),
        1,
        "another destination still logs:\n{log}"
    );
}

#[skuld::test]
fn a_query_ended_by_the_pingers_shutdown_logs_at_debug_and_a_failure_at_warn() {
    let (log, _guard) = capture(LevelFilter::DEBUG);
    let drops = LoggingDropSink::new();

    drops.bypass_icmp_failed(Some(0), ip("198.51.100.1"), &PingerError::Cancelled);
    drops.bypass_icmp_failed(Some(0), ip("198.51.100.2"), &PingerError::ReaderStopped);
    drops.bypass_icmp_failed(
        Some(0),
        ip("198.51.100.3"),
        &PingerError::Io(io::ErrorKind::PermissionDenied.into()),
    );

    let text = log.snapshot_string();
    let lines: Vec<&str> = text.lines().collect();
    let level_of = |dst: &str| {
        let line = lines
            .iter()
            .find(|l| l.contains(dst))
            .unwrap_or_else(|| panic!("no line for {dst}: {lines:#?}"));
        if line.contains(" WARN ") {
            "warn"
        } else if line.contains("DEBUG ") {
            "debug"
        } else {
            panic!("{dst} logged at another level: {line}")
        }
    };
    assert_eq!(level_of("198.51.100.1"), "debug", "shutdown is teardown, not a failure");
    assert_eq!(level_of("198.51.100.2"), "warn");
    assert_eq!(level_of("198.51.100.3"), "warn", "an OS error is a failure");
    let denied = io::Error::from(io::ErrorKind::PermissionDenied).to_string();
    assert!(
        text.contains(&denied),
        "the line renders the OS error behind the failure:\n{text}"
    );
}

/// Whether a pinger failure is its shutdown is decided by `PingerError::is_shutdown`, never by a bridge site matching
/// a variant. Same scan as below.
#[skuld::test]
fn pinger_error_policy_lives_on_the_type_not_at_call_sites() {
    let logging =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/drop_sink/logging.rs"))
            .expect("failed to read drop_sink/logging.rs");
    assert!(
        logging.contains("error.is_shutdown()"),
        "the drop sink no longer asks `PingerError::is_shutdown` how to log a pinger failure"
    );

    let offenders = crate::reconciler::reconciler_tests::decisions_outside(&[], "PingerError::");
    assert!(
        offenders.is_empty(),
        "per-variant PingerError policy decided in the bridge:\n  {}\n\
         Add a method to `PingerError` (one exhaustive match, in tun-engine) and ask it here instead.",
        offenders.join("\n  ")
    );
}

// Drop policy lives on the type =======================================================================================

/// What an ICMP query is refused with, and how each drop is recorded, are decided once per variant of [`TcpDrop`],
/// [`UdpDrop`] and [`IcmpDrop`] in `hole_router/drop_reason.rs`. A call site matching a variant itself would decide
/// again, and a variant added later would silently fall into whatever group that site chose. The scan is
/// `reconciler_tests::decisions_outside`, a line scan: a decision wrapped across lines, a variant imported unqualified,
/// or a comparison written as `assert_eq!` or `.eq(` goes unseen.
#[skuld::test]
fn drop_policy_lives_on_the_types_not_at_call_sites() {
    let router = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/hole_router.rs"))
        .expect("failed to read hole_router.rs");
    // Somebody outside the types must still ask them, or this guard has nothing to be the alternative to.
    for question in ["reason.refusal()", "reason.record("] {
        assert!(
            router.contains(question),
            "the router no longer asks a drop type `{question}`"
        );
    }

    for token in ["TcpDrop::", "UdpDrop::", "IcmpDrop::"] {
        let offenders = crate::reconciler::reconciler_tests::decisions_outside(&["hole_router/drop_reason.rs"], token);
        assert!(
            offenders.is_empty(),
            "per-variant `{token}` policy decided outside `hole_router/drop_reason.rs`:\n  {}\n\
             Add a method to the type (one exhaustive match, in one place) and ask it here instead.",
            offenders.join("\n  ")
        );
    }
}
