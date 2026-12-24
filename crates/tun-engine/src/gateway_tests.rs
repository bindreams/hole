use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use tracing_subscriber::filter::LevelFilter;

#[skuld::test]
#[ignore] // Requires network — run manually with `cargo test -- --ignored`
fn get_default_gateway_info_returns_valid_result() {
    let info = get_default_gateway_info().expect("should detect default gateway info");
    assert!(
        info.gateway_ip.is_ipv4(),
        "expected IPv4 gateway, got {}",
        info.gateway_ip
    );
    assert!(!info.interface_name.is_empty(), "interface name should not be empty");
    assert!(info.interface_index > 0, "interface index should be non-zero");
    // ipv6_available is informational — just ensure it doesn't panic.
    let _ = info.ipv6_available;
}

// BypassUpstream ======================================================================================================

#[skuld::test]
fn a_bypass_flow_leaves_by_the_interface_of_its_own_family() {
    let both = BypassUpstream {
        ipv4_index: Some(11),
        ipv6_index: Some(22),
    };
    let ipv4_only = BypassUpstream {
        ipv4_index: Some(11),
        ipv6_index: None,
    };
    let ipv6_only = BypassUpstream {
        ipv4_index: None,
        ipv6_index: Some(22),
    };
    let to_ipv4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let to_ipv6 = IpAddr::V6("2001:db8::1".parse().unwrap());

    assert_eq!(both.interface_for(to_ipv4), Some(11));
    assert_eq!(both.interface_for(to_ipv6), Some(22));
    assert_eq!(ipv4_only.interface_for(to_ipv4), Some(11));
    assert_eq!(
        ipv4_only.interface_for(to_ipv6),
        None,
        "no IPv6 upstream: no IPv6 Bypass"
    );
    assert_eq!(ipv6_only.interface_for(to_ipv6), Some(22));
    assert_eq!(
        ipv6_only.interface_for(to_ipv4),
        None,
        "no IPv4 upstream: no IPv4 Bypass"
    );
}

/// A family's default interface is kept only where that family's probe passes on it; no route, or a failed read,
/// passes through without a probe.
#[skuld::test]
fn a_default_interface_is_kept_only_where_its_family_is_reached() {
    // (IPv4 probe passes, IPv6 probe passes) -> (IPv4 default, IPv6 default)
    let cases = [
        ((true, true), (Some(4), Some(6))),
        ((false, true), (None, Some(6))),
        ((true, false), (Some(4), None)),
        ((false, false), (None, None)),
    ];
    for ((reaches_ipv4, reaches_ipv6), expected) in cases {
        let found = reachable_defaults(
            Ok(Some(4)),
            Ok(Some(6)),
            |index| {
                assert_eq!(index, 4, "the IPv4 probe runs on the IPv4 default");
                reaches_ipv4
            },
            |index| {
                assert_eq!(index, 6, "the IPv6 probe runs on the IPv6 default");
                reaches_ipv6
            },
        );
        assert_eq!(
            (found.ipv4.unwrap(), found.ipv6.unwrap()),
            expected,
            "IPv4 probe passes: {reaches_ipv4}, IPv6 probe passes: {reaches_ipv6}"
        );
    }

    let unprobed = |_: u32| -> bool { panic!("no interface to probe") };
    let none = reachable_defaults(Ok(None), Ok(None), unprobed, unprobed);
    assert_eq!((none.ipv4.unwrap(), none.ipv6.unwrap()), (None, None));
    let failed = reachable_defaults(
        Err(GatewayError::NoDefaultRoute),
        Err(GatewayError::NoDefaultRoute),
        unprobed,
        unprobed,
    );
    assert!(matches!(failed.ipv4, Err(GatewayError::NoDefaultRoute)), "{failed:?}");
    assert!(matches!(failed.ipv6, Err(GatewayError::NoDefaultRoute)), "{failed:?}");
}

/// On Windows each family's default interface is read from the routing table, and named only when it reaches the
/// family; `server_route` names none of them.
#[cfg(target_os = "windows")]
#[skuld::test]
fn windows_default_interfaces_are_the_routing_tables_defaults() {
    let unrelated = GatewayInfo {
        gateway_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        next_hop: NextHop::Via(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        interface_name: "not-an-adapter".into(),
        interface_index: u32::MAX,
        ipv4_available: true,
        ipv6_available: true,
    };

    let found = default_interfaces(&unrelated);

    let ipv4 = found
        .ipv4
        .expect("HARNESS: this test needs an IPv4 default route, which every CI runner has");
    assert!(
        ipv4.is_some(),
        "HARNESS: this test needs an IPv4 default route that reaches IPv4, as every CI runner's does"
    );
    // The two reads agree unless the host's default route changes between them.
    let route = get_default_gateway_info().expect("HARNESS: the IPv4 default route, read again");
    assert_eq!(
        ipv4,
        Some(route.interface_index),
        "the IPv4 default is the routing table's"
    );
    match found.ipv6 {
        Ok(None) => {}
        Ok(Some(index)) => assert!(probe_ipv6(index), "IPv6 default #{index} fails the IPv6 probe"),
        Err(e) => panic!("the IPv6 default lookup failed: {e:?}"),
    }
}

/// On macOS the default interfaces are the server route's own, not a second `default-net` read.
#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_default_interfaces_are_the_server_routes() {
    let route = |ipv4_available, ipv6_available| GatewayInfo {
        gateway_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        next_hop: NextHop::Via(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        interface_name: "en7".into(),
        interface_index: 7,
        ipv4_available,
        ipv6_available,
    };

    // (reaches IPv4, reaches IPv6) -> (IPv4 default, IPv6 default)
    let cases = [
        ((true, true), (Some(7), Some(7))),
        ((true, false), (Some(7), None)),
        ((false, true), (None, Some(7))),
        ((false, false), (None, None)),
    ];
    for ((ipv4_available, ipv6_available), expected) in cases {
        let found = default_interfaces(&route(ipv4_available, ipv6_available));
        assert_eq!(
            (found.ipv4.unwrap(), found.ipv6.unwrap()),
            expected,
            "reaches IPv4: {ipv4_available}, IPv6: {ipv6_available}"
        );
    }
}

// tun_ipv6_available probes the TUN's OWN interface, not upstream =====================================================

#[skuld::test]
fn interface_index_by_name_errs_for_an_unknown_name() {
    let result = interface_index_by_name("definitely-not-a-real-adapter-xyz");
    assert!(
        result.is_err(),
        "expected an error for a nonexistent interface, got {result:?}"
    );
}

#[skuld::test]
fn tun_ipv6_available_is_false_when_the_adapter_cannot_be_resolved() {
    // No adapter of this name exists on this host, so resolution fails —
    // `false` is the safe default (the IPv6 route commands stop being fatal for
    // the runner, and are never skipped; see `SetupCommand`).
    assert!(!tun_ipv6_available("definitely-not-a-real-adapter-xyz"));
}

/// The interface of the route to `127.0.0.1`.
#[cfg(target_os = "windows")]
fn loopback_index() -> u32 {
    platform::best_route_interface(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("HARNESS: the route to 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1")
}

#[cfg(target_os = "macos")]
fn loopback_index() -> u32 {
    interface_index_by_name("lo0").expect("HARNESS: lo0's index")
}

/// Loopback holds no route off the box, so the IPv4 probe fails there: the route to a loopback server never stands in
/// for the IPv4 default.
#[skuld::test]
fn probe_ipv4_fails_on_the_loopback_interface() {
    assert!(!probe_ipv4(loopback_index()));
}

#[skuld::test]
fn probe_ipv6_bound_is_false_for_an_interface_index_that_does_not_exist() {
    // No live NIC has this index — the IPV6_UNICAST_IF/IPV6_BOUND_IF scoping
    // call itself must fail, before any network I/O.
    assert!(!probe_ipv6_bound(u32::MAX));
}

// classify_hop ========================================================================================================
//
// These drive the refusal branches over FABRICATED hops. They are honest
// classification tests and prove nothing about detection — that the lookup can
// see a wintun adapter at all is `tests/gateway_privileged.rs`.

fn hop(next_hop: IpAddr) -> RouteHop {
    RouteHop {
        next_hop,
        interface_index: 42,
        interface_alias: "ProtonVPN TUN".into(),
    }
}

#[skuld::test]
fn classify_hop_maps_no_route_to_no_default_route() {
    let err = classify_hop(None, false, false).expect_err("no route must be an error");
    assert!(matches!(err, GatewayError::NoDefaultRoute), "got {err:?}");
}

/// An on-link default route is a route **form**, not a refusal — the
/// interface-scoped bypass (`routing.rs`) is what makes it usable. Run for
/// both families: reading the on-link marker with the wrong address family
/// would silently mis-handle a dual-stack host, which is exactly the cohort
/// this exists for.
#[skuld::test]
fn an_on_link_default_classifies_as_on_link_not_an_error() {
    let info =
        classify_hop(Some(hop(IpAddr::V4(Ipv4Addr::UNSPECIFIED))), false, false).expect("on-link must not be refused");
    assert_eq!(info.next_hop, NextHop::OnLink);
}

#[skuld::test]
fn an_on_link_ipv6_default_classifies_as_on_link() {
    let info =
        classify_hop(Some(hop(IpAddr::V6(Ipv6Addr::UNSPECIFIED))), false, false).expect("on-link must not be refused");
    assert_eq!(info.next_hop, NextHop::OnLink);
}

/// The regression guard that matters most: an ordinary gateway must keep
/// classifying as `Via`, never `OnLink` — this is the common case every VPN
/// user relies on.
#[skuld::test]
fn a_gateway_default_still_classifies_as_via() {
    let gateway = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));
    let info = classify_hop(Some(hop(gateway)), false, false).expect("a real next hop is usable");
    assert_eq!(info.next_hop, NextHop::Via(gateway));
}

#[skuld::test]
fn a_gateway_ipv6_default_classifies_as_via() {
    let gateway: IpAddr = "2001:db8::1".parse().unwrap();
    let info = classify_hop(Some(hop(gateway)), false, false).expect("a real next hop is usable");
    assert_eq!(info.next_hop, NextHop::Via(gateway));
}

#[skuld::test]
fn classify_hop_maps_empty_alias_to_interface_name_unavailable() {
    let nameless = RouteHop {
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        interface_index: 7,
        interface_alias: String::new(),
    };
    let err = classify_hop(Some(nameless), false, false).expect_err("an unnamed adapter must be refused");
    assert!(
        matches!(err, GatewayError::InterfaceNameUnavailable { interface_index: 7, .. }),
        "got {err:?}"
    );
}

#[skuld::test]
fn classify_hop_accepts_a_real_next_hop() {
    let gateway = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));
    let info = classify_hop(Some(hop(gateway)), false, true).expect("a real next hop is usable");
    assert_eq!(info.gateway_ip, gateway);
    assert_eq!(info.next_hop, NextHop::Via(gateway));
    assert_eq!(info.interface_name, "ProtonVPN TUN");
    assert_eq!(info.interface_index, 42);
    assert!(!info.ipv4_available);
    assert!(info.ipv6_available);
}

// macOS's on-link mapping =============================================================================================
//
// Pure and platform-independent, so it is testable on every host regardless
// of which platform's `get_default_gateway_info` calls it. An on-link default
// must stay a refusal on macOS even though Windows accepts it.

#[skuld::test]
fn reject_macos_on_link_refuses_on_link_as_no_default_route() {
    let info = classify_hop(Some(hop(IpAddr::V4(Ipv4Addr::UNSPECIFIED))), false, false).unwrap();
    let err = reject_macos_on_link(info).expect_err("macOS must still refuse on-link");
    assert!(matches!(err, GatewayError::NoDefaultRoute), "got {err:?}");
}

#[skuld::test]
fn reject_macos_on_link_passes_a_real_gateway_through_unchanged() {
    let gateway = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1));
    let info = classify_hop(Some(hop(gateway)), true, true).unwrap();
    let passed = reject_macos_on_link(info.clone()).expect("a real gateway must not be refused");
    assert_eq!(passed, info);
}

/// A server that is the default gateway, in either form of its address, is marked as such, keeps the gateway's
/// address, and is logged once, without it. Every other server's route is the default route.
#[skuld::test]
fn a_server_that_is_the_default_gateway_is_marked() {
    let gateway: IpAddr = "192.168.64.1".parse().unwrap();
    let default_route = classify_hop(Some(hop(gateway)), true, true).unwrap();
    let the_gateway = GatewayInfo {
        next_hop: NextHop::ServerIsGateway(gateway),
        ..default_route.clone()
    };
    let cases = [
        ("192.168.64.1", &the_gateway),
        ("::ffff:192.168.64.1", &the_gateway),
        ("192.168.64.2", &default_route),
        ("203.0.113.7", &default_route),
        ("2001:db8::1", &default_route),
    ];
    for (server, expected) in cases {
        let mut found = None;
        let log = captured(LevelFilter::INFO, || {
            found = Some(route_to(server.parse().unwrap(), default_route.clone()));
        });
        assert_eq!(found.as_ref(), Some(expected), "server {server}");
        let said = log.matches("the server is the default gateway: it needs no route of its own");
        assert_eq!(
            said.count(),
            usize::from(expected == &the_gateway),
            "server {server}: {log}"
        );
        assert!(!log.contains("192.168.64.1"), "server {server}: address logged: {log}");
    }
}

#[cfg(debug_assertions)]
#[skuld::test]
#[should_panic(expected = "macOS's default route names a gateway")]
fn a_default_route_with_no_gateway_is_a_contract_violation() {
    let on_link = classify_hop(Some(hop(Ipv4Addr::UNSPECIFIED.into())), true, true).unwrap();
    route_to("203.0.113.7".parse().unwrap(), on_link);
}

// macOS default-interface lookup ======================================================================================
//
// The macOS arm of `get_default_gateway_info` is two pure steps over what
// `default-net` and `if_nametoindex` return; these drive them on any host.

/// Capture records of `level` and above for the duration of `body`.
fn captured(level: LevelFilter, body: impl FnOnce()) -> String {
    use tracing_subscriber::layer::{Layer, SubscriberExt};
    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(level),
    );
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        body();
    }
    writer.snapshot()
}

/// `default-net` hands back a `String`; it is the only diagnostic there is, so
/// it must survive as the error's `source()`.
#[skuld::test]
fn a_default_net_failure_keeps_its_text_as_the_source() {
    let err = default_net_query_failed("no default interface from the routing socket".to_string());

    assert!(
        matches!(err, GatewayError::RouteQueryFailed { code: 0, .. }),
        "got {err:?}"
    );
    let source = std::error::Error::source(&err).expect("the default-net text must be the source");
    assert_eq!(source.to_string(), "no default interface from the routing socket");
    assert_eq!(
        err.to_string(),
        "Could not read the system routing table. See bridge.log for details.",
        "the toast sentence must not change"
    );
}

#[skuld::test]
fn an_unnameable_default_interface_is_logged_with_its_index() {
    let mut result = None;
    let log = captured(LevelFilter::WARN, || {
        result = Some(index_or_unavailable("en0", 17, |_| {
            Err(std::io::Error::other("if_nametoindex failed for 'en0'"))
        }));
    });

    let err = result.unwrap().expect_err("a failed lookup is an error");
    assert!(
        matches!(
            err,
            GatewayError::InterfaceNameUnavailable {
                interface_index: 17,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(
        std::error::Error::source(&err)
            .expect("lookup error is the source")
            .to_string(),
        "if_nametoindex failed for 'en0'"
    );
    assert!(
        log.contains("interface_index=17"),
        "bridge.log must name the index: {log}"
    );
}

#[skuld::test]
fn a_nameable_default_interface_returns_the_os_index_not_the_default_net_one() {
    let log = captured(LevelFilter::WARN, || {
        assert_eq!(
            index_or_unavailable("en0", 17, |name| {
                assert_eq!(name, "en0");
                Ok(4)
            })
            .unwrap(),
            4
        );
    });
    assert!(log.is_empty(), "success must log nothing at WARN: {log}");
}
