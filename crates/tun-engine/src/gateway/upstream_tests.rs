use std::net::IpAddr;

use super::*;
use crate::gateway::get_default_gateway_info;
use crate::GLOBAL_NET_STATE;

fn hop(interface_index: u32, next_hop: &str) -> RouteHop {
    RouteHop {
        next_hop: next_hop.parse().unwrap(),
        interface_index,
        #[cfg(target_os = "windows")]
        interface_luid: u64::from(interface_index) << 24,
        interface_alias: format!("if{interface_index}"),
    }
}

#[skuld::test]
fn only_a_family_that_leaves_another_way_is_a_difference() {
    let v4 = || Some(hop(4, "192.168.1.1"));
    let v6 = || Some(hop(4, "fe80::1"));
    let v4_on_5 = Some(hop(5, "192.168.1.1"));
    let v4_other_gateway = Some(hop(4, "192.168.1.254"));
    let v6_on_5 = Some(hop(5, "fe80::1"));
    let v6_other_gateway = Some(hop(4, "fe80::2"));
    let v4_renamed = Some(RouteHop {
        interface_alias: "renamed".into(),
        ..hop(4, "192.168.1.1")
    });

    // (what, the session's, now, differs)
    let cases = [
        ("equal", (v4(), v6()), (v4(), v6()), false),
        ("another interface", (v4(), None), (v4_on_5, None), true),
        (
            "another gateway, same interface",
            (v4(), None),
            (v4_other_gateway, None),
            true,
        ),
        ("another IPv6 gateway", (v4(), v6()), (v4(), v6_other_gateway), true),
        ("the interface was renamed", (v4(), None), (v4_renamed, None), false),
        ("IPv6 appears", (v4(), None), (v4(), v6()), false),
        ("IPv6 goes", (v4(), v6()), (v4(), None), false),
        ("IPv4 goes, IPv6 stays", (v4(), v6()), (None, v6()), false),
        ("both go", (v4(), v6()), (None, None), false),
        ("IPv4 goes, IPv6 moves", (v4(), v6()), (None, v6_on_5), true),
    ];
    for (what, (ipv4, ipv6), (now4, now6), differs) in cases {
        let built_on = Upstream { ipv4, ipv6 };
        let now = Upstream { ipv4: now4, ipv6: now6 };
        assert_eq!(now.differs_from(&built_on), differs, "{what}");
    }
}

#[skuld::test]
fn only_a_prefix_longer_than_the_split_over_the_server_outlasts_the_splits() {
    // (the server, the prefix length of its route, whether that route stays in force)
    let cases = [
        ("192.168.1.7", 32, true),
        ("192.168.1.7", 24, true),
        ("192.168.1.7", 2, true),
        ("192.168.1.7", 1, false),
        ("192.168.1.7", 0, false),
        ("2001:db8::7", 128, true),
        ("2001:db8::7", 64, true),
        ("2001:db8::7", 0, false),
    ];
    for (server, length, outlasts) in cases {
        assert_eq!(
            outlasts_the_splits(server.parse().unwrap(), length),
            outlasts,
            "{server} by a /{length}"
        );
    }
}

/// With no TUN to leave out, the read agrees with the one a start makes.
///
/// It reads the real table twice, and no other test may change it in between.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_upstream_agrees_with_the_starts_own_read() {
    let start = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let read = upstream(None).expect("the default routes can be read");
    let ipv4 = read.ipv4.expect("the start found an IPv4 default route");
    assert_eq!(
        (ipv4.interface_index, Some(ipv4.next_hop), ipv4.interface_alias),
        (start.interface_index, start.gateway_ip(), start.interface_name)
    );
}

/// The positive control is `routing_global_net_state_upstream_is_the_same_with_the_splits_in`, which has a TUN.
#[skuld::test]
fn nothing_enters_a_tun_with_no_routes() {
    let tun = TunIdentity::synthetic(u64::MAX, "no-such-tun");
    for dest in ["127.0.0.1", "::1", "1.1.1.1", "::ffff:1.1.1.1", "2606:4700:4700::1111"] {
        let dest: IpAddr = dest.parse().unwrap();
        let enters = enters_tun(dest, &tun).unwrap_or_else(|e| panic!("{dest}: {e:?}"));
        assert!(!enters, "{dest}");
    }
}
