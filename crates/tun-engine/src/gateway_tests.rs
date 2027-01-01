use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::GLOBAL_NET_STATE;

#[skuld::test]
#[ignore] // Requires network — run manually with `cargo test -- --ignored`
fn get_default_gateway_info_returns_valid_result() {
    let info = get_default_gateway_info().expect("should detect default gateway info");
    let gateway = info.gateway_ip().expect("the default route names a gateway");
    assert!(gateway.is_ipv4(), "expected IPv4 gateway, got {gateway}");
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

/// Each family's default interface is read from the routing table, and named only when it reaches the family.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_default_interfaces_are_the_routing_tables_defaults() {
    let found = default_interfaces();

    let ipv4 = found
        .ipv4
        .expect("HARNESS: this test needs an IPv4 default route, which every CI runner has");
    assert!(
        ipv4.is_some(),
        "HARNESS: this test needs an IPv4 default route that reaches IPv4, as every CI runner's does"
    );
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

// tun_ipv6_available probes the TUN's OWN interface, not upstream =====================================================

#[skuld::test]
fn interface_index_by_name_errs_for_an_unknown_name() {
    let result = interface_index_by_name("definitely-not-a-real-adapter-xyz");
    assert!(
        result.is_err(),
        "expected an error for a nonexistent interface, got {result:?}"
    );
}

/// `false` makes a failed IPv6 split route non-fatal for the runner (`SetupCommand`; the command still runs). A lookup
/// that fails must not read in the log like an adapter without IPv6.
#[skuld::test]
fn tun_ipv6_available_is_false_and_says_why_when_the_adapter_is_gone() {
    let gone = TunIdentity::synthetic(1, "definitely-not-a-real-adapter-xyz");
    let why = tun_index(&gone).unwrap_err().to_string();
    let mut available = true;
    let logs = garter::tracing_test::captured(|| available = tun_ipv6_available(&gone));
    assert!(!available);
    assert!(
        logs.contains("WARN") && logs.contains(&why),
        "{why:?} is not in {logs:?}"
    );
}

/// A person renamed the adapter after Hole opened it.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_tuns_ipv6_is_read_by_its_luid_and_not_by_its_name() {
    let loopback = best_route(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1");
    let tun = TunIdentity::synthetic(loopback.interface_luid, "the-name-before");
    assert!(tun_ipv6_available(&tun));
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
fn no_ipv6_socket_is_bound_to_an_interface_index_that_does_not_exist() {
    // No live NIC has this index — the IPV6_UNICAST_IF/IPV6_BOUND_IF scoping
    // call itself must fail, before any network I/O.
    assert!(bound_ipv6_socket(u32::MAX).is_err());
}

#[skuld::test]
fn why_a_family_is_unavailable_is_logged() {
    for (probe, interface_index, family) in [
        (probe_ipv4 as fn(u32) -> bool, loopback_index(), "IPv4"),
        (probe_ipv6, u32::MAX, "IPv6"),
    ] {
        let logs = garter::tracing_test::captured(|| assert!(!probe(interface_index)));

        let what = format!("{family} is unavailable on the interface");
        assert!(
            logs.contains(&what) && logs.contains("INFO") && logs.contains("os error"),
            "{family}: {logs:?}"
        );
    }
}

// upstream_route ======================================================================================================

/// The machine's own network and its own addresses have routes narrower than the splits. The internet has only the
/// default route.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_only_a_server_behind_the_default_route_needs_a_bypass() {
    let default = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let gateway = default
        .gateway_ip()
        .expect("HARNESS: this test needs a default route that names a gateway");
    let own = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect((IPV4_REACH_TARGET, 443))?;
            socket.local_addr()
        })
        .expect("HARNESS: the source address towards the internet")
        .ip();
    let loopback = [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
    for (what, server) in [
        ("the default gateway", gateway),
        ("this machine", own),
        ("loopback", loopback[0]),
        ("IPv6 loopback", loopback[1]),
    ] {
        let route = upstream_route(server).expect("a route on this machine");
        assert!(matches!(route, ServerRoute::Stands(_)), "{what}: {route:?}");
    }

    let route = upstream_route(IPV4_REACH_TARGET.into()).expect("the default route covers it");
    let ServerRoute::NeedsBypass(hop) = &route else {
        panic!("the splits replace a default route: {route:?}");
    };
    assert_eq!(
        (hop.next_hop, hop.interface_index),
        (default.next_hop, default.interface_index)
    );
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
        #[cfg(target_os = "windows")]
        interface_luid: 42 << 24,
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
        #[cfg(target_os = "windows")]
        interface_luid: 7 << 24,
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
    assert_eq!(info.next_hop, NextHop::Via(gateway));
    assert_eq!(info.interface_name, "ProtonVPN TUN");
    assert_eq!(info.interface_index, 42);
    assert!(!info.ipv4_available);
    assert!(info.ipv6_available);
}
