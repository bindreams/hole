use super::*;
use crate::gateway::{best_route, IPV6_REACH_TARGET};
use crate::GLOBAL_NET_STATE;
use ::windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

const HOLE: u64 = 100;
const V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

fn route(luid: u64, prefix: &str, next_hop: &str, metric: u64) -> TableRoute {
    TableRoute {
        luid,
        interface_index: luid as u32,
        prefix: prefix.parse().unwrap(),
        next_hop: next_hop.parse().unwrap(),
        metric,
    }
}

#[skuld::test]
fn the_default_is_the_best_route_without_the_tuns() {
    let wifi = || route(4, "0.0.0.0/0", "192.168.1.1", 50);
    let ethernet = || route(5, "0.0.0.0/0", "10.0.0.1", 25);
    let hole = || route(HOLE, "0.0.0.0/1", "0.0.0.0", 1);
    let vpn = || route(7, "0.0.0.0/1", "10.8.0.1", 300);
    let upper_half = || route(4, "128.0.0.0/1", "192.168.1.1", 1);
    let wifi6 = || route(4, "::/0", "fe80::1", 50);
    let hole6 = || route(HOLE, "::/1", "::", 1);

    // (what, the table, the family, the winner)
    let cases = [
        ("no routes", vec![], V4, None),
        ("the tunnel is up", vec![hole(), wifi()], V4, Some(wifi())),
        ("the tunnel is up, IPv6", vec![hole6(), wifi6()], V6, Some(wifi6())),
        ("only the tunnel has a route", vec![hole()], V4, None),
        ("another VPN's half", vec![wifi(), vpn(), hole()], V4, Some(vpn())),
        ("the lower metric", vec![wifi(), ethernet()], V4, Some(ethernet())),
        ("IPv6 does not stand in for IPv4", vec![wifi6()], V4, None),
        ("IPv4 does not stand in for IPv6", vec![wifi()], V6, None),
        ("a route that is no default", vec![upper_half()], V4, None),
    ];
    for (what, table, family, winner) in cases {
        assert_eq!(best_default(&table, Some(HOLE), family), winner.as_ref(), "{what}");
    }
}

/// A machine with one family that works has a way out, whatever the read of the other says.
#[skuld::test]
fn one_family_with_a_default_route_is_enough() {
    let wifi = || Ok(vec![route(4, "0.0.0.0/0", "192.168.1.1", 50)]);
    let wifi6 = || Ok(vec![route(4, "::/0", "fe80::1", 50)]);
    let only_hole = || Ok(vec![route(HOLE, "0.0.0.0/1", "0.0.0.0", 1)]);
    let none = || Ok(vec![]);
    let failed = || {
        Err(GatewayError::RouteQueryFailed {
            code: 50,
            source: std::io::Error::from_raw_os_error(50),
        })
    };

    type Read = Result<Vec<TableRoute>, GatewayError>;
    // (what, the IPv4 read, the IPv6 read, the answer; `None` is an error)
    let cases: [(&str, Read, Read, Option<bool>); 7] = [
        ("IPv4 alone", wifi(), none(), Some(true)),
        ("IPv6 alone", none(), wifi6(), Some(true)),
        ("IPv4, and IPv6 cannot be read", wifi(), failed(), Some(true)),
        ("IPv6, and IPv4 cannot be read", failed(), wifi6(), Some(true)),
        ("only the tunnel", only_hole(), none(), Some(false)),
        ("no IPv4, and IPv6 cannot be read", none(), failed(), None),
        ("no IPv6, and IPv4 cannot be read", failed(), none(), None),
    ];
    for (what, ipv4, ipv6, answer) in cases {
        let (ipv4, ipv6) = (std::cell::Cell::new(Some(ipv4)), std::cell::Cell::new(Some(ipv6)));
        let read = has_default_route_among(Some(HOLE), |family| {
            let table = if family.is_ipv4() { &ipv4 } else { &ipv6 };
            table.take().expect("each family is read once")
        });
        assert_eq!(read.ok(), answer, "{what}");
    }
}

/// A row counts only while its interface carries traffic for the family, a default route only where the interface
/// allows one, and its metric is the sum `GetBestRoute2` compares.
#[skuld::test]
fn a_row_is_a_route_only_where_its_interface_carries_it() {
    let interface = |connected, no_defaults, metric| MIB_IPINTERFACE_ROW {
        Connected: connected,
        DisableDefaultRoutes: no_defaults,
        Metric: metric,
        ..Default::default()
    };
    let up = |metric| interface(true, false, metric);
    // (what, the prefix, the row's metric, its interface, the total metric of the route)
    let cases = [
        ("both metrics count", "0.0.0.0/0", 5, up(25), Some(30)),
        (
            "the largest metrics",
            "0.0.0.0/0",
            u32::MAX,
            up(u32::MAX),
            Some(2 * u64::from(u32::MAX)),
        ),
        (
            "a disconnected interface",
            "0.0.0.0/0",
            5,
            interface(false, false, 25),
            None,
        ),
        (
            "a disconnected interface's half",
            "0.0.0.0/1",
            5,
            interface(false, false, 25),
            None,
        ),
        (
            "an interface that takes no default",
            "0.0.0.0/0",
            5,
            interface(true, true, 25),
            None,
        ),
        ("a half there", "0.0.0.0/1", 5, interface(true, true, 25), Some(30)),
        ("an IPv6 default there", "::/0", 5, interface(true, true, 25), None),
    ];
    for (what, prefix, metric, interface, total) in cases {
        let row = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: 4 },
            InterfaceIndex: 4,
            Metric: metric,
            ..Default::default()
        };
        let expected = total.map(|total| route(4, prefix, "0.0.0.0", total));
        assert_eq!(
            table_route(&row, prefix.parse().unwrap(), &interface),
            expected,
            "{what}"
        );
    }
}

#[skuld::test]
fn with_no_tunnel_no_route_is_left_out() {
    let table = [
        route(4, "0.0.0.0/0", "192.168.1.1", 50),
        route(HOLE, "0.0.0.0/1", "0.0.0.0", 1),
    ];
    assert_eq!(best_default(&table, None, V4), Some(&table[1]));
}

/// Two reads of one table may list it in another order.
#[skuld::test]
fn equal_routes_are_chosen_between_the_same_way_in_any_order() {
    let first = route(4, "0.0.0.0/0", "192.168.1.1", 50);
    let other_gateway = route(4, "0.0.0.0/0", "192.168.1.2", 50);
    let other_interface = route(5, "0.0.0.0/0", "192.168.1.1", 50);
    let forward = [first.clone(), other_gateway.clone(), other_interface.clone()];
    let backward = [other_interface, other_gateway, first.clone()];
    assert_eq!(best_default(&forward, None, V4), Some(&first));
    assert_eq!(best_default(&backward, None, V4), Some(&first));
}

/// Windows holds the loopback network on-link.
#[skuld::test]
fn the_tables_rows_are_found_by_their_exact_prefix() {
    let prefix: IpNet = "127.0.0.0/8".parse().unwrap();
    let rows = rows_to(prefix).expect("the table can be read");
    let [row] = rows.as_slice() else {
        panic!("one row for the loopback network, got {rows:?}");
    };
    assert_eq!((row.destination, row.next_hop), (prefix, None));
    for held_only_by_a_wider_one in ["127.0.0.0/9", "2001:db8::/64"] {
        let rows = rows_to(held_only_by_a_wider_one.parse().unwrap()).expect("the table can be read");
        assert_eq!(rows, [], "{held_only_by_a_wider_one}");
    }
}

/// `GetBestRoute2` is the oracle for the rule.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_upstream_agrees_with_get_best_route() {
    let read = upstream(None).expect("the default routes can be read");
    assert_eq!(read.ipv4, best_route(V4).expect("GetBestRoute2, IPv4"), "IPv4");
    let ipv6 = best_route(IPV6_REACH_TARGET.into()).expect("GetBestRoute2, IPv6");
    assert_eq!(read.ipv6, ipv6, "IPv6");
}
