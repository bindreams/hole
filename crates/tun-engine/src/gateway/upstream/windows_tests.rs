use super::*;
use crate::gateway::{best_route, IPV6_REACH_TARGET};
use crate::GLOBAL_NET_STATE;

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

/// `GetBestRoute2` is the oracle for the rule.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_upstream_agrees_with_get_best_route() {
    let read = upstream(None).expect("the default routes can be read");
    assert_eq!(read.ipv4, best_route(V4).expect("GetBestRoute2, IPv4"), "IPv4");
    let ipv6 = best_route(IPV6_REACH_TARGET.into()).expect("GetBestRoute2, IPv6");
    assert_eq!(read.ipv6, ipv6, "IPv6");
}
