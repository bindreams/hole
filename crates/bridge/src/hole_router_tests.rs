//! Unit tests for [`HoleRouter`].
//!
//! The cascade's `resolve_endpoint` is driven directly, without a TUN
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
use crate::drop_sink::LoggingDropSink;
use crate::endpoint::{InterfaceEndpoint, LocalDnsEndpoint, Socks5Endpoint};
use crate::filter::rules::RuleSet;
use crate::test_support::log_capture::VecWriter;
use hole_common::config::{DnsConfig, DnsProtocol, FilterAction};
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

fn router_with(proxy_udp: bool, bypass_v6: bool) -> HoleRouter {
    router_with_bypass(proxy_udp, bypass_upstream(true, bypass_v6))
}

fn router_with_bypass(proxy_udp: bool, bypass: BypassUpstream) -> HoleRouter {
    let proxy = Socks5Endpoint::new(v4("127.0.0.1", 1080), Some("test-plugin".into()), proxy_udp);
    let pinger = BypassPinger::new(bypass, CancellationToken::new());
    let bypass = InterfaceEndpoint::new(bypass);
    let drops = LoggingDropSink::new();
    HoleRouter::new(proxy, bypass, pinger, drops, RuleSet::default())
}

// Lifecycle smoke =====================================================================================================

#[skuld::test]
fn swap_rules_updates_and_invalid_filters_reads() {
    let r = router_with(true, true);
    assert!(r.invalid_filters().is_empty());
    r.swap_rules(RuleSet::default());
    assert!(r.invalid_filters().is_empty());
}

// Capability flags on the real endpoint types =========================================================================

#[skuld::test]
fn socks5_endpoint_capabilities_reflect_constructor() {
    let to_ipv6 = v6("2001:db8::1", 443).ip();
    let with_udp = Socks5Endpoint::new(v4("127.0.0.1", 1080), Some("galoshes".into()), true);
    assert!(with_udp.supports_udp());
    assert!(with_udp.supports_dst_family(to_ipv6));
    assert_eq!(with_udp.name(), "socks5(galoshes)");
    assert_eq!(with_udp.plugin_name(), Some("galoshes"));

    let without_udp = Socks5Endpoint::new(v4("127.0.0.1", 1080), Some("v2ray-plugin".into()), false);
    assert!(!without_udp.supports_udp());
    assert!(without_udp.supports_dst_family(to_ipv6)); // SOCKS5 always supports v6 dst.
    assert_eq!(without_udp.name(), "socks5(v2ray-plugin)");

    let no_plugin = Socks5Endpoint::new(v4("127.0.0.1", 1080), None, true);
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
// Drives `HoleRouter::resolve_endpoint` directly (the private method is
// reachable here because `hole_router_tests` is nested under
// `hole_router`). Each row covers a `(FilterAction, l4, dst, proxy_udp,
// bypass_v6)` combination and asserts which cascade output we expect.
// This is the primary unit-level regression gate for the UDP-drop
// privacy invariant.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedEndpoint {
    Proxy,
    Bypass,
    Drop { reason: &'static str },
}

#[derive(Debug, PartialEq, Eq)]
enum DnsExpectedEndpoint {
    Proxy,
    Bypass,
    LocalDns,
    Drop { reason: &'static str },
}

fn classify(d: Dispatch<'_>, router: &HoleRouter) -> ExpectedEndpoint {
    match d {
        Dispatch::Endpoint(e) => {
            if std::ptr::eq(
                e as *const _ as *const (),
                router.proxy.as_ref() as *const _ as *const (),
            ) {
                ExpectedEndpoint::Proxy
            } else if std::ptr::eq(
                e as *const _ as *const (),
                router.bypass.as_ref() as *const _ as *const (),
            ) {
                ExpectedEndpoint::Bypass
            } else {
                panic!("resolve_endpoint returned an unknown &dyn Endpoint")
            }
        }
        Dispatch::Drop(r) => {
            let reason = match r {
                DropReason::RuleBlock { .. } => "rule_block",
                DropReason::UdpProxyUnavailable { .. } => "udp_proxy_unavailable",
                DropReason::IcmpProxyUnavailable { .. } => "icmp_proxy_unavailable",
                DropReason::BypassUnreachable { .. } => "bypass_unreachable",
            };
            ExpectedEndpoint::Drop { reason }
        }
    }
}

fn classify_with_dns(d: Dispatch<'_>, router: &HoleRouter) -> DnsExpectedEndpoint {
    match d {
        Dispatch::Endpoint(e) => {
            if std::ptr::eq(
                e as *const _ as *const (),
                router.proxy.as_ref() as *const _ as *const (),
            ) {
                DnsExpectedEndpoint::Proxy
            } else if std::ptr::eq(
                e as *const _ as *const (),
                router.bypass.as_ref() as *const _ as *const (),
            ) {
                DnsExpectedEndpoint::Bypass
            } else {
                DnsExpectedEndpoint::LocalDns
            }
        }
        Dispatch::Drop(r) => {
            let reason = match r {
                DropReason::RuleBlock { .. } => "rule_block",
                DropReason::UdpProxyUnavailable { .. } => "udp_proxy_unavailable",
                DropReason::IcmpProxyUnavailable { .. } => "icmp_proxy_unavailable",
                DropReason::BypassUnreachable { .. } => "bypass_unreachable",
            };
            DnsExpectedEndpoint::Drop { reason }
        }
    }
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
    let proxy = Socks5Endpoint::new(v4("127.0.0.1", 1080), Some("test-plugin".into()), proxy_udp);
    let upstream = bypass_upstream(true, bypass_v6);
    let bypass = InterfaceEndpoint::new(upstream);
    let pinger = BypassPinger::new(upstream, CancellationToken::new());
    let drops = LoggingDropSink::new();
    let fwd = Arc::new(DnsForwarder::new(sample_dns_cfg(), Arc::new(DirectConnector), true));
    let local_dns = LocalDnsEndpoint::new(fwd);
    HoleRouter::with_local_dns(proxy, bypass, pinger, drops, Some(local_dns), RuleSet::default())
}

#[skuld::test]
fn cascade_table() {
    let ipv4 = v4("1.2.3.4", 443);
    let ipv6 = v6("2001:db8::1", 443);
    let ipv4_icmp = v4("1.2.3.4", 0);
    let ipv6_icmp = v6("2001:db8::1", 0);

    use ExpectedEndpoint as E;
    use FilterAction::{Block, Bypass, Proxy};
    use L4Proto::{Icmp, Tcp, Udp};

    // (action, l4, dst, proxy_udp, bypass_v6, expected)
    let rows: &[(FilterAction, L4Proto, SocketAddr, bool, bool, ExpectedEndpoint)] = &[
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
                reason: "udp_proxy_unavailable",
            },
        ), // privacy invariant
        (
            Proxy,
            Udp,
            ipv4,
            false,
            false,
            E::Drop {
                reason: "udp_proxy_unavailable",
            },
        ),
        (
            Proxy,
            Udp,
            ipv6,
            false,
            true,
            E::Drop {
                reason: "udp_proxy_unavailable",
            },
        ),
        (
            Proxy,
            Udp,
            ipv6,
            false,
            false,
            E::Drop {
                reason: "udp_proxy_unavailable",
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
                reason: "icmp_proxy_unavailable",
            },
        ),
        (
            Proxy,
            Icmp,
            ipv6_icmp,
            false,
            true,
            E::Drop {
                reason: "icmp_proxy_unavailable",
            },
        ),
        (Bypass, Icmp, ipv4_icmp, true, false, E::Bypass),
        (Bypass, Icmp, ipv6_icmp, true, true, E::Bypass),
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
    ];

    for (action, l4, dst, proxy_udp, bypass_v6, expected) in rows {
        let router = router_with(*proxy_udp, *bypass_v6);
        let got = classify(router.resolve_endpoint(*action, *l4, *dst, Some(0)), &router);
        assert_eq!(
            got, *expected,
            "resolve_endpoint({action:?}, {l4:?}, {dst}, proxy_udp={proxy_udp}, bypass_v6={bypass_v6})"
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
    let unreachable = ExpectedEndpoint::Drop {
        reason: "bypass_unreachable",
    };
    let rows = [
        (FilterAction::Bypass, L4Proto::Tcp, ipv4, unreachable),
        (FilterAction::Bypass, L4Proto::Udp, ipv4, unreachable),
        (FilterAction::Bypass, L4Proto::Icmp, ipv4_icmp, unreachable),
        (FilterAction::Bypass, L4Proto::Tcp, ipv6, ExpectedEndpoint::Bypass),
        (FilterAction::Bypass, L4Proto::Icmp, ipv6_icmp, ExpectedEndpoint::Bypass),
        (FilterAction::Proxy, L4Proto::Tcp, ipv4, ExpectedEndpoint::Proxy),
    ];
    for (action, l4, dst, expected) in rows {
        let router = router_with_bypass(true, bypass_upstream(false, true));
        let got = classify(router.resolve_endpoint(action, l4, dst, Some(0)), &router);
        assert_eq!(got, expected, "resolve_endpoint({action:?}, {l4:?}, {dst})");
    }
}

// LocalDns interception ===============================================================================================

#[skuld::test]
fn udp53_to_external_ip_intercepted_when_local_dns_present() {
    let r = router_with_local_dns(false, true);
    // UDP/53 to an external resolver — normally this would be dropped by
    // the UDP-proxy-unavailable invariant (proxy_udp=false), but the
    // LocalDnsEndpoint precedes the action cascade.
    let got = classify_with_dns(
        r.resolve_endpoint(FilterAction::Proxy, L4Proto::Udp, v4("8.8.8.8", 53), Some(0)),
        &r,
    );
    assert_eq!(got, DnsExpectedEndpoint::LocalDns);
}

#[skuld::test]
fn udp53_intercepted_even_when_rule_says_block() {
    // The hardcoded-DoH case: user has a rule `Block 1.1.1.1`, but Chrome
    // hits 1.1.1.1:53 for DoH. We still serve via local DNS.
    let r = router_with_local_dns(true, true);
    let got = classify_with_dns(
        r.resolve_endpoint(FilterAction::Block, L4Proto::Udp, v4("1.1.1.1", 53), Some(0)),
        &r,
    );
    assert_eq!(got, DnsExpectedEndpoint::LocalDns);
}

#[skuld::test]
fn udp53_intercepted_even_when_rule_says_bypass() {
    let r = router_with_local_dns(true, true);
    let got = classify_with_dns(
        r.resolve_endpoint(FilterAction::Bypass, L4Proto::Udp, v4("8.8.4.4", 53), Some(0)),
        &r,
    );
    assert_eq!(got, DnsExpectedEndpoint::LocalDns);
}

#[skuld::test]
fn tcp53_not_intercepted_even_with_local_dns() {
    // TCP/53 is out of scope for LocalDnsEndpoint (could be AXFR etc.).
    let r = router_with_local_dns(true, true);
    let got = classify_with_dns(
        r.resolve_endpoint(FilterAction::Proxy, L4Proto::Tcp, v4("1.1.1.1", 53), Some(0)),
        &r,
    );
    assert_eq!(got, DnsExpectedEndpoint::Proxy);
}

#[skuld::test]
fn udp53_v6_destination_also_intercepted() {
    let r = router_with_local_dns(false, false);
    let got = classify_with_dns(
        r.resolve_endpoint(
            FilterAction::Proxy,
            L4Proto::Udp,
            v6("2001:4860:4860::8888", 53),
            Some(0),
        ),
        &r,
    );
    assert_eq!(got, DnsExpectedEndpoint::LocalDns);
}

#[skuld::test]
fn udp53_without_local_dns_keeps_existing_behavior() {
    // When local_dns is None (DNS disabled or SocksOnly), UDP/53 follows
    // the normal cascade: Proxy + UDP + !proxy_udp drops via the privacy
    // invariant.
    let r = router_with(false, true);
    let got = classify(
        r.resolve_endpoint(FilterAction::Proxy, L4Proto::Udp, v4("8.8.8.8", 53), Some(0)),
        &r,
    );
    assert_eq!(
        got,
        ExpectedEndpoint::Drop {
            reason: "udp_proxy_unavailable"
        }
    );
}

#[skuld::test]
fn udp_non53_not_intercepted_by_local_dns() {
    // Non-53 UDP should not hit LocalDnsEndpoint even when it's present.
    let r = router_with_local_dns(true, true);
    let got = classify_with_dns(
        r.resolve_endpoint(FilterAction::Proxy, L4Proto::Udp, v4("8.8.8.8", 443), Some(0)),
        &r,
    );
    assert_eq!(got, DnsExpectedEndpoint::Proxy);
}

// LoggingDropSink — rate-limit and one-shot behavior ==================================================================
//
// Both limits are observable only as log lines, so both tests capture a
// subscriber and count. Anything less passes with the limit removed.

/// Collect every event at or above `level`. Bind the guard — it uninstalls
/// the subscriber on drop, and a `_` binding drops it immediately.
fn capture(level: LevelFilter) -> (VecWriter, tracing::subscriber::DefaultGuard) {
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

    drops.bypass_unreachable(0, v6("2001:db8::1", 443), "tcp");
    // A different (rule_index, dst), so BlockLog's per-flow dedup is not
    // what holds the second warn back — only the one-shot flag can be.
    drops.bypass_unreachable(1, v6("2001:db8::2", 443), "udp");
    drops.bypass_unreachable(2, v4("198.51.100.1", 443), "tcp");
    drops.bypass_unreachable(3, v4("198.51.100.2", 443), "udp");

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
        drops.rule_block_tcp(7, dst, Some("example.com"));
    }
    drops.rule_block_udp(7, dst);
    drops.udp_proxy_unavailable(7, dst, Some("v2ray-plugin"));
    // A different rule index is a different key, so this one still lands.
    drops.rule_block_udp(8, dst);
    tokio::time::advance(SUPPRESS_DURATION).await;
    drops.rule_block_tcp(7, dst, Some("example.com"));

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
async fn bypass_icmp_failures_log_once_per_window_per_destination() {
    // One BlockLog window, keyed on (rule_index, dst), as the ICMP drop records are. The paused clock keeps the burst
    // inside the window however slowly the test runs.
    tokio::time::pause();
    let (log, _guard) = capture(LevelFilter::WARN);
    let drops = LoggingDropSink::new();
    let stopped = || io::Error::other(PingerError::ReaderStopped);

    for _ in 0..8 {
        drops.bypass_icmp_failed(3, ip("198.51.100.7"), &stopped());
    }
    drops.bypass_icmp_failed(3, ip("198.51.100.8"), &stopped());
    tokio::time::advance(SUPPRESS_DURATION).await;
    drops.bypass_icmp_failed(3, ip("198.51.100.7"), &stopped());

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

    drops.bypass_icmp_failed(0, ip("198.51.100.1"), &io::Error::other(PingerError::Cancelled));
    drops.bypass_icmp_failed(0, ip("198.51.100.2"), &io::Error::other(PingerError::ReaderStopped));
    drops.bypass_icmp_failed(0, ip("198.51.100.3"), &io::Error::from(io::ErrorKind::PermissionDenied));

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
}

/// Whether a pinger failure is its shutdown is decided by `PingerError::is_shutdown`, never by a bridge site matching
/// a variant. Same scan as below.
#[skuld::test]
fn pinger_error_policy_lives_on_the_type_not_at_call_sites() {
    let logging =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/drop_sink/logging.rs"))
            .expect("failed to read drop_sink/logging.rs");
    assert!(
        logging.contains("PingerError::is_shutdown"),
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

// DropReason policy lives on the type =================================================================================

/// What an ICMP query is refused with, and how each drop is recorded, are decided once per [`DropReason`] variant in
/// `hole_router/drop_reason.rs`. A call site matching a variant itself would decide again, and a variant added later
/// would silently fall into whatever group that site chose. The scan is `reconciler_tests::decisions_outside`, a line
/// scan: a decision wrapped across lines, a variant imported unqualified, or a comparison written as `assert_eq!` or
/// `.eq(` goes unseen.
#[skuld::test]
fn drop_reason_icmp_policy_lives_on_the_type_not_at_call_sites() {
    let router = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/hole_router.rs"))
        .expect("failed to read hole_router.rs");
    // Somebody outside the type must still ask it, or this guard has nothing to be the alternative to.
    assert!(
        router.contains(".icmp_refusal()"),
        "the router no longer asks `DropReason::icmp_refusal` what an ICMP query is refused with"
    );

    let offenders =
        crate::reconciler::reconciler_tests::decisions_outside(&["hole_router/drop_reason.rs"], "DropReason::");
    assert!(
        offenders.is_empty(),
        "per-variant DropReason policy decided outside `hole_router/drop_reason.rs`:\n  {}\n\
         Add a method to `DropReason` (one exhaustive match, in one place) and ask it here instead.",
        offenders.join("\n  ")
    );
}
