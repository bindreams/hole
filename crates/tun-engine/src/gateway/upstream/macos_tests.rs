use libc::{RTA_DST, RTA_GATEWAY, RTA_IFP, RTA_NETMASK};
use tracing_subscriber::filter::LevelFilter;

use super::*;
use crate::device::{Device, MutDeviceConfig, TunName};
use crate::gateway::gateway_tests::captured;
use crate::gateway::get_default_gateway_info;
use crate::test_utils::OwnedRoute;
use crate::{GLOBAL_NET_STATE, TUN};

const GATEWAY: c_int = libc::RTF_GATEWAY;
const HOST: c_int = libc::RTF_HOST;

/// One address of a message, with the bit that announces it.
type Address = (c_int, Vec<u8>);

/// A `sockaddr` of `length` bytes padded to four, with `octets` at `offset`.
fn sockaddr(length: u8, family: c_int, offset: usize, octets: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; usize::from(length).max(1).next_multiple_of(4)];
    bytes[0] = length;
    bytes[1] = family as u8;
    bytes[offset..offset + octets.len()].copy_from_slice(octets);
    bytes
}

fn ip(address: &str) -> Vec<u8> {
    match address.parse().unwrap() {
        IpAddr::V4(address) => sockaddr(16, libc::AF_INET, 4, &address.octets()),
        IpAddr::V6(address) => sockaddr(28, libc::AF_INET6, 8, &address.octets()),
    }
}

/// `en0`'s link address.
fn en0() -> Vec<u8> {
    let mut bytes = sockaddr(20, libc::AF_LINK, 8, b"en0");
    bytes[5] = 3;
    bytes
}

/// An `RTM_GET` answer over interface 11 with these addresses.
fn answer(flags: c_int, addresses: &[Address]) -> Vec<u8> {
    // SAFETY: all zeroes is a valid `rt_msghdr`.
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_index = 11;
    header.rtm_flags = flags;
    header.rtm_addrs = addresses.iter().map(|(bit, _)| bit).sum();
    let mut message = bytes_of(&header).to_vec();
    message.extend(addresses.iter().flat_map(|(_, address)| address.clone()));
    message
}

#[skuld::test]
fn an_answer_is_read_as_the_route_it_describes() {
    let to = |address: &str| (RTA_DST, ip(address));
    let via = |address: &str| (RTA_GATEWAY, ip(address));
    let link = || (RTA_GATEWAY, sockaddr(20, libc::AF_LINK, 8, &[]));
    // The kernel's own forms: an empty mask is four zero bytes, a longer one ends after its last set byte.
    let mask_0 = || (RTA_NETMASK, vec![0; 4]);
    let mask_24 = (RTA_NETMASK, vec![7, 0, 0, 0, 255, 255, 255, 0]);
    let mask_64 = (RTA_NETMASK, sockaddr(16, 0, 8, &[255; 8]));

    // (what, flags, addresses, the network, the next hop)
    let cases: Vec<(&str, c_int, Vec<Address>, &str, &str)> = vec![
        (
            "the IPv4 default",
            GATEWAY,
            vec![to("0.0.0.0"), via("192.168.1.1"), mask_0()],
            "0.0.0.0/0",
            "192.168.1.1",
        ),
        (
            "the IPv6 default, its gateway holding the interface index",
            GATEWAY,
            vec![to("::"), via("fe80:b::1"), mask_0()],
            "::/0",
            "fe80::1",
        ),
        (
            "a default with no gateway",
            0,
            vec![to("0.0.0.0"), link(), mask_0()],
            "0.0.0.0/0",
            "0.0.0.0",
        ),
        (
            "an on-link network",
            0,
            vec![to("192.168.1.0"), link(), mask_24],
            "192.168.1.0/24",
            "0.0.0.0",
        ),
        (
            "an on-link IPv6 network",
            0,
            vec![to("2001:db8::"), link(), mask_64],
            "2001:db8::/64",
            "::",
        ),
        (
            "a host through a gateway",
            GATEWAY | HOST,
            vec![to("203.0.113.7"), via("192.168.1.1")],
            "203.0.113.7/32",
            "192.168.1.1",
        ),
        (
            "loopback, whose gateway field is an address and no gateway",
            HOST,
            vec![to("127.0.0.1"), via("127.0.0.1")],
            "127.0.0.1/32",
            "0.0.0.0",
        ),
    ];
    for (what, flags, mut addresses, network, next_hop) in cases {
        addresses.push((RTA_IFP, en0()));
        let route = parse(&answer(flags, &addresses)).unwrap_or_else(|e| panic!("{what}: {e}"));
        let expected = KernelRoute {
            network: network.parse().unwrap(),
            hop: RouteHop {
                next_hop: next_hop.parse().unwrap(),
                interface_index: 11,
                interface_alias: "en0".into(),
            },
            flags,
        };
        assert_eq!(route, expected, "{what}");
    }
}

/// A read that fails is an error, never a missing route.
#[skuld::test]
fn an_answer_that_cannot_be_read_is_an_error() {
    let host = || (RTA_DST, ip("203.0.113.7"));
    let whole = answer(HOST, &[host(), (RTA_IFP, en0())]);
    let no_interface = answer(HOST, &[host()]);
    let no_gateway = answer(HOST | GATEWAY, &[host(), (RTA_GATEWAY, en0()), (RTA_IFP, en0())]);
    for (what, message) in [
        ("shorter than its header", &whole[..20]),
        ("shorter than its addresses", &whole[..whole.len() - 8]),
        ("no interface", &no_interface[..]),
        ("a gateway that is no IP address", &no_gateway[..]),
    ] {
        assert!(parse(message).is_err(), "{what}");
    }
}

// The route to a server ===============================================================================================

const CLONED: c_int = HOST | libc::RTF_WASCLONED;

fn route(network: &str, next_hop: &str, interface: &str, flags: c_int) -> KernelRoute {
    KernelRoute {
        network: network.parse().unwrap(),
        hop: RouteHop {
            next_hop: next_hop.parse().unwrap(),
            interface_index: 11,
            interface_alias: interface.into(),
        },
        flags,
    }
}

/// The kernel's answer where the table holds `route`.
fn found(route: Option<KernelRoute>) -> Answer {
    route.map_or(Answer::NoRoute, Answer::Route)
}

/// A route that discards its traffic leads nowhere, and an answer keyed on another network is no answer.
#[skuld::test]
fn an_answer_counts_only_for_its_own_key_and_when_it_carries_traffic() {
    let host = Query::Host("203.0.113.7".parse().unwrap());
    let network = |network: &str| Query::Network(network.parse().unwrap());
    let with = |prefix: &str, flags| route(prefix, "0.0.0.0", "en0", flags);
    let (carries, discards, none) = ("carries", "discards", "none");
    let cases = [
        ("a host's network", host, with("203.0.113.0/24", 0), carries),
        ("a host's default", host, with("0.0.0.0/0", GATEWAY), carries),
        (
            "a rejecting route",
            host,
            with("203.0.113.0/24", libc::RTF_REJECT),
            discards,
        ),
        (
            "a black hole",
            host,
            with("203.0.113.7/32", HOST | libc::RTF_BLACKHOLE),
            discards,
        ),
        (
            "the network itself",
            network("203.0.113.0/24"),
            with("203.0.113.0/24", 0),
            carries,
        ),
        (
            "the default instead",
            network("203.0.113.0/24"),
            with("0.0.0.0/0", GATEWAY),
            none,
        ),
        (
            "a host for a network of one",
            network("203.0.113.7/32"),
            with("203.0.113.7/32", HOST),
            none,
        ),
        (
            "a rejecting network",
            network("203.0.113.0/24"),
            with("203.0.113.0/24", libc::RTF_REJECT),
            discards,
        ),
        (
            "a rejecting default instead",
            network("203.0.113.0/24"),
            with("0.0.0.0/0", libc::RTF_REJECT),
            none,
        ),
    ];
    for (what, query, route, expected) in cases {
        let answer = match expected {
            "carries" => Answer::Route(route.clone()),
            "discards" => Answer::Discards(route.clone()),
            _ => Answer::NoRoute,
        };
        assert_eq!(answer_to(query, route), answer, "{what}");
    }
}

/// The start then fails for want of a route, and the log says why. It does not name the server.
#[skuld::test]
fn a_server_whose_route_discards_its_traffic_is_warned_about() {
    let log = captured(LevelFilter::WARN, || {
        let discards = route("203.0.113.7/32", "0.0.0.0", "en0", HOST | libc::RTF_REJECT);
        let found = server_route_with("203.0.113.7".parse().unwrap(), |_| {
            Ok(Answer::Discards(discards.clone()))
        });
        assert_eq!(found.expect("the lookup"), None);
    });
    assert!(log.contains("discards"), "{log}");
    assert!(log.contains("en0"), "{log}");
    assert!(!log.contains("203.0.113.7"), "{log}");
}

/// Hole's TUN in the tests of the machine's default route.
const HOLE: &str = "utun7";

/// Whether the kernel's one answer for `0.0.0.0` or `::` is the machine's default route.
#[skuld::test]
fn an_answer_names_the_default_unless_a_shorter_route_may_stand_behind_it() {
    const SCOPED: c_int = libc::RTF_IFSCOPE;
    let on = |interface: &str, network: &str, flags| Answer::Route(route(network, "0.0.0.0", interface, flags));
    let discards = |network: &str| Answer::Discards(route(network, "0.0.0.0", "utun4", libc::RTF_REJECT));

    // (what, the answer, whether it names the default)
    let cases = [
        ("no route", Answer::NoRoute, true),
        ("the default route", on("en0", "0.0.0.0/0", GATEWAY), true),
        ("a scoped default route", on("en0", "0.0.0.0/0", GATEWAY | SCOPED), true),
        ("another VPN's half", on("utun4", "0.0.0.0/1", 0), true),
        ("a scoped half", on("utun4", "0.0.0.0/1", SCOPED), false),
        ("a cloned host", on("en0", "0.0.0.0/32", CLONED), false),
        ("a host route", on("en0", "0.0.0.0/32", HOST), false),
        ("a half on Hole's TUN", on(HOLE, "0.0.0.0/1", 0), false),
        ("a default route on Hole's TUN", on(HOLE, "0.0.0.0/0", 0), false),
        ("a half that discards", discards("0.0.0.0/1"), false),
    ];
    for (what, answer, names) in cases {
        assert_eq!(names_the_default(&answer, Some(HOLE)), names, "{what}");
    }
    assert!(
        names_the_default(&on(HOLE, "0.0.0.0/1", 0), None),
        "with no TUN none is left out"
    );
}

/// Windows' rule: the longest prefix that holds the unspecified address, Hole's TUN left out. The kernel sends each
/// answer to every routing socket on the machine, so the usual read is one question.
#[skuld::test]
fn the_default_is_the_longest_route_outside_the_tun() {
    const V4: IpAddr = DEFAULT_V4;
    const V6: IpAddr = DEFAULT_V6;
    /// The address itself, then each prefix length down to 0.
    const WALK_V4: usize = 1 + 33;
    const WALK_V6: usize = 1 + 129;
    let wifi = || route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let wifi6 = || route("::/0", "fe80::1", "en0", GATEWAY);
    let vpn = |flags| route("0.0.0.0/1", "0.0.0.0", "utun4", flags);
    let vpn6 = || route("::/1", "::", "utun4", 0);
    let hole = || route("0.0.0.0/1", "0.0.0.0", HOLE, 0);
    let hole6 = || route("::/1", "::", HOLE, 0);
    let upper_half = || route("128.0.0.0/1", "0.0.0.0", "utun4", 0);
    let clone = || route("0.0.0.0/32", "0.0.0.0", "en0", CLONED);
    let scoped = || route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY | libc::RTF_IFSCOPE);
    let rejecting = || route("0.0.0.0/0", "0.0.0.0", "lo0", libc::RTF_REJECT);

    // (what, the family, the route its unspecified address takes, the table, the winner, the questions)
    let cases = [
        ("no routes", V4, None, vec![], None, 1),
        ("the default route", V4, Some(wifi()), vec![wifi()], Some(wifi()), 1),
        (
            "the IPv6 default route",
            V6,
            Some(wifi6()),
            vec![wifi6()],
            Some(wifi6()),
            1,
        ),
        (
            "another VPN's half",
            V4,
            Some(vpn(0)),
            vec![wifi(), vpn(0)],
            Some(vpn(0)),
            1,
        ),
        (
            "another VPN's IPv6 half",
            V6,
            Some(vpn6()),
            vec![wifi6(), vpn6()],
            Some(vpn6()),
            1,
        ),
        (
            "a default held scoped beside the general one",
            V4,
            Some(scoped()),
            vec![scoped()],
            Some(scoped()),
            1,
        ),
        (
            "the tunnel holds the address",
            V4,
            Some(hole()),
            vec![hole(), wifi()],
            Some(wifi()),
            WALK_V4,
        ),
        (
            "the tunnel holds the IPv6 address",
            V6,
            Some(hole6()),
            vec![hole6(), wifi6()],
            Some(wifi6()),
            WALK_V6,
        ),
        (
            "only the tunnel has a route",
            V4,
            Some(hole()),
            vec![hole()],
            None,
            WALK_V4,
        ),
        (
            "IPv6 does not stand in for IPv4",
            V4,
            Some(hole()),
            vec![hole(), wifi6()],
            None,
            WALK_V4,
        ),
        (
            "a route that is no default",
            V4,
            Some(hole()),
            vec![hole(), upper_half()],
            None,
            WALK_V4,
        ),
        (
            "a half only interface-bound sockets look up",
            V4,
            Some(vpn(libc::RTF_IFSCOPE)),
            vec![wifi(), vpn(libc::RTF_IFSCOPE)],
            Some(wifi()),
            WALK_V4,
        ),
        (
            "a cloned route to the address itself",
            V4,
            Some(clone()),
            vec![clone(), wifi()],
            Some(wifi()),
            WALK_V4,
        ),
        (
            "a half that discards its traffic",
            V4,
            Some(vpn(libc::RTF_REJECT)),
            vec![wifi(), vpn(libc::RTF_REJECT)],
            Some(wifi()),
            WALK_V4,
        ),
        (
            "a default that discards its traffic",
            V4,
            Some(rejecting()),
            vec![rejecting()],
            None,
            WALK_V4,
        ),
    ];
    for (what, family, host, table, winner, questions) in cases {
        let asked = std::cell::Cell::new(0);
        let hop = default_hop(family, Some(HOLE), |query| {
            asked.set(asked.get() + 1);
            let route = match query {
                Query::Host(address) => {
                    assert_eq!(address, family, "{what}");
                    host.as_ref()
                }
                Query::Network(network) => table.iter().find(|route| route.network == network),
            };
            Ok(route.map_or(Answer::NoRoute, |route| answer_to(query, route.clone())))
        });
        assert_eq!(hop.expect(what), winner.map(|route| route.hop), "{what}");
        assert_eq!(asked.get(), questions, "{what}: the questions");
    }
}

/// What the server needs once the splits are in: nothing where its own route is narrower than they are, else a route
/// of its own. Only a machine with no route to it has no answer.
#[skuld::test]
fn a_server_keeps_a_route_narrower_than_the_splits_and_gets_its_own_otherwise() {
    const SCOPED: c_int = libc::RTF_IFSCOPE;
    enum Needs {
        /// No bypass: the route on this interface stands.
        Nothing(&'static str),
        /// A bypass through this next hop, on this interface.
        Bypass(&'static str, &'static str),
        Unreachable,
    }
    use Needs::{Bypass, Nothing, Unreachable};

    let direct = |network: &str, flags| route(network, "0.0.0.0", "en0", flags);
    let direct6 = |network: &str, flags| route(network, "::", "en0", flags);
    let gateway = || route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let gateway6 = || route("::/0", "fe80::1", "en0", GATEWAY);
    let neighbour = || direct("192.168.1.7/32", CLONED | SCOPED);
    let own_address = || route("192.168.1.7/32", "0.0.0.0", "lo0", CLONED | SCOPED);
    let vpn_default = || route("0.0.0.0/0", "0.0.0.0", "utun4", 0);
    let vpn_default6 = || route("::/0", "::", "utun4", 0);

    // (what, the server, the route its lookup answers, the networks in the table, what it needs)
    let cases = [
        ("no route", "203.0.113.7", None, vec![], Unreachable),
        (
            "through the gateway",
            "203.0.113.7",
            Some(gateway()),
            vec![gateway()],
            Bypass("192.168.1.1", "en0"),
        ),
        (
            "through the IPv6 gateway",
            "2001:db8::7",
            Some(gateway6()),
            vec![gateway6()],
            Bypass("fe80::1", "en0"),
        ),
        (
            "a neighbour",
            "192.168.1.7",
            Some(neighbour()),
            vec![gateway(), direct("192.168.1.0/24", 0)],
            Nothing("en0"),
        ),
        (
            "an IPv6 neighbour",
            "2001:db8::7",
            Some(direct6("2001:db8::7/128", CLONED | SCOPED)),
            vec![gateway6(), direct6("2001:db8::/64", 0)],
            Nothing("en0"),
        ),
        (
            "loopback",
            "127.0.0.1",
            Some(route("127.0.0.1/32", "0.0.0.0", "lo0", HOST)),
            vec![],
            Nothing("lo0"),
        ),
        (
            "a single address another VPN routes",
            "10.0.0.2",
            Some(route("10.0.0.2/32", "0.0.0.0", "utun4", 0)),
            vec![],
            Nothing("utun4"),
        ),
        (
            "a neighbour with a one-address network, as macOS gives the default gateway",
            "192.168.1.7",
            Some(neighbour()),
            vec![gateway(), direct("192.168.1.7/32", 0)],
            Nothing("en0"),
        ),
        (
            "an address of this machine, on lo0 while its network is on en0",
            "192.168.1.7",
            Some(own_address()),
            vec![gateway(), direct("192.168.1.0/24", 0)],
            Nothing("lo0"),
        ),
        (
            "a neighbour on a network only interface-bound sockets look up",
            "192.168.1.7",
            Some(neighbour()),
            vec![gateway(), direct("192.168.1.0/24", SCOPED)],
            Bypass("192.168.1.1", "en0"),
        ),
        (
            "the default gateway on such a network",
            "192.168.1.1",
            Some(direct("192.168.1.1/32", CLONED | SCOPED)),
            vec![gateway(), direct("192.168.1.0/24", SCOPED)],
            Bypass("0.0.0.0", "en0"),
        ),
        (
            "an address of this machine on such a network",
            "192.168.1.7",
            Some(own_address()),
            vec![gateway(), direct("192.168.1.0/24", SCOPED)],
            Bypass("0.0.0.0", "lo0"),
        ),
        (
            "another VPN's half, no longer than the split, beside a gateway",
            "203.0.113.7",
            Some(route("128.0.0.0/1", "0.0.0.0", "utun4", 0)),
            vec![gateway(), route("128.0.0.0/1", "0.0.0.0", "utun4", 0)],
            Bypass("192.168.1.1", "en0"),
        ),
        (
            "another VPN's default route, which names no gateway",
            "203.0.113.7",
            Some(vpn_default()),
            vec![vpn_default()],
            Bypass("0.0.0.0", "utun4"),
        ),
        (
            "another VPN's IPv6 default route",
            "2001:db8::7",
            Some(vpn_default6()),
            vec![vpn_default6()],
            Bypass("::", "utun4"),
        ),
    ];
    for (what, server, host, networks, needs) in cases {
        let expected = match needs {
            Nothing(interface) => Some((None, interface.to_string())),
            Bypass(next_hop, interface) => Some((Some(next_hop.parse::<IpAddr>().unwrap()), interface.to_string())),
            Unreachable => None,
        };
        let found = server_route_with(server.parse().unwrap(), |query| {
            Ok(found(match query {
                Query::Host(_) => host.clone(),
                Query::Network(network) => networks.iter().find(|route| route.network == network).cloned(),
            }))
        })
        .expect(what)
        .map(|route| ((!route.stands).then_some(route.hop.next_hop), route.hop.interface_alias));
        assert_eq!(found, expected, "{what}");
    }
}

/// The networks are read after the server's route, so a change between the two is read again, not mixed.
#[skuld::test]
fn a_server_route_that_changes_while_it_is_read_is_read_again() {
    let left = route("192.168.1.7/32", "0.0.0.0", "en0", CLONED);
    let now = route("0.0.0.0/0", "10.0.0.1", "en1", GATEWAY);
    let reads = std::cell::Cell::new(0);
    let found = server_route_with("192.168.1.7".parse().unwrap(), |query| match query {
        Query::Host(_) => {
            reads.set(reads.get() + 1);
            Ok(Answer::Route(if reads.get() == 1 { left.clone() } else { now.clone() }))
        }
        Query::Network(_) => Ok(Answer::NoRoute),
    });
    assert_eq!(found.unwrap().map(|route| route.hop), Some(now.hop));
}

// The real kernel =====================================================================================================

/// Routes every Mac has.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_the_kernel_answers_for_loopback_and_the_default() {
    for (loopback, on_link) in [("127.0.0.1", "0.0.0.0"), ("::1", "::")] {
        let route = lookup(Query::Host(loopback.parse().unwrap()))
            .expect("the lookup")
            .route()
            .unwrap_or_else(|| panic!("no route to {loopback}"));
        assert_eq!(route.hop.interface_alias, "lo0", "{loopback}");
        assert_eq!(route.hop.next_hop, on_link.parse::<IpAddr>().unwrap(), "{loopback}");
    }

    let start = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let host = lookup(Query::Host(crate::gateway::IPV4_REACH_TARGET.into()))
        .expect("the lookup")
        .route()
        .expect("the default route covers it");
    assert_eq!(Some(host.hop.next_hop), start.gateway_ip());
    assert_eq!(host.hop.interface_alias, start.interface_name);

    // The question `default_hop` asks: on a machine with an ordinary default route its answer needs no walk.
    let unspecified = lookup(Query::Host(DEFAULT_V4)).expect("the lookup");
    println!("{DEFAULT_V4}: {unspecified:x?}");
    println!(
        "{DEFAULT_V6}: {:x?}",
        lookup(Query::Host(DEFAULT_V6)).expect("the lookup")
    );
    assert!(names_the_default(&unspecified, None), "{unspecified:?}");
    assert_eq!(unspecified.route().map(|route| route.hop), Some(host.hop));
}

/// A server on this machine itself is never refused. The kernel's answers are printed: `stands` reads the flags macOS
/// gives these routes.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_a_server_on_this_machine_needs_no_bypass() {
    let mut addresses = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    for interface in default_net::get_interfaces() {
        addresses.extend(interface.ipv4.iter().map(|net| IpAddr::V4(net.addr)));
        // A link-local address says nothing without its interface, so no server is given by one.
        let ipv6 = interface.ipv6.iter().map(|net| net.addr);
        addresses.extend(ipv6.filter(|a| !a.is_unicast_link_local()).map(IpAddr::V6));
    }
    assert!(
        addresses.iter().any(|address| !address.is_loopback()),
        "HARNESS: this test needs an address of this machine other than loopback"
    );
    for address in addresses {
        println!("{address}: {:x?}", lookup(Query::Host(address)).expect("the lookup"));
        for length in (0..=IpNet::from(address).prefix_len()).rev() {
            let network = IpNet::new(address, length).expect("no longer than the address").trunc();
            if let Answer::Route(route) = lookup(Query::Network(network)).expect("the lookup") {
                println!("{address}: in the table: {route:x?}");
            }
        }
        let route = crate::gateway::upstream_route(address);
        println!("{address}: {route:?}");
        assert!(
            matches!(route, Ok(crate::gateway::ServerRoute::Stands(_))),
            "{address}: {route:?}"
        );
    }
}

/// The kernel falls back to the default route for a network no route is keyed on; the reader does not.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_an_exact_lookup_does_not_answer_with_the_default() {
    let documentation = Query::Network("198.51.100.0/24".parse().unwrap());
    assert_eq!(lookup(documentation).expect("the lookup"), Answer::NoRoute);
}

/// A network held once for every socket and once for the sockets bound to an interface (Wi-Fi and a cable on one
/// network; another VPN's default route beside the router's): the lookups answer the general one unless both are on
/// one interface. Then they answer the scoped one, which [`stands`] and [`default_hop`] take as "cannot be told".
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_scoped_route_on_another_interface_hides_no_general_one() {
    const NETWORK: &str = "198.51.100.0/24";
    let host: IpAddr = "198.51.100.7".parse().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime");
    let _entered = runtime.enter();
    let device = Device::build(|c: &mut MutDeviceConfig| {
        c.tun_name = TunName::KernelAssigned;
        c.mtu = 1400;
        c.ipv4 = Some("10.255.236.1/24".parse().expect("literal"));
    })
    .expect("HARNESS: Device::build");
    let tunnel = device.identity().alias().to_owned();
    let upstream = get_default_gateway_info().expect("the default gateway").interface_name;

    for (general, scoped) in [(&tunnel, &upstream), (&upstream, &tunnel)] {
        let route = OwnedRoute::add(NETWORK, general, None);
        let _twin = route.add_scoped_twin(scoped);
        let exact = lookup(Query::Network(NETWORK.parse().unwrap())).expect("the exact lookup");
        println!("general on {general}, scoped on {scoped}: {exact:?}");
        let exact = exact.route().expect("the network is in the table");
        assert_eq!(&exact.hop.interface_alias, general);
        assert_eq!(exact.flags & libc::RTF_IFSCOPE, 0, "{exact:?}");
        let server = server_route(host).expect("the server's route").expect("a route");
        assert!(server.stands, "{server:?}");
        assert_eq!(&server.hop.interface_alias, general);
    }

    for interface in [&tunnel, &upstream] {
        let route = OwnedRoute::add(NETWORK, interface, None);
        let _twin = route.add_scoped_twin(interface);
        let exact = lookup(Query::Network(NETWORK.parse().unwrap())).expect("the exact lookup");
        println!("general and scoped on {interface}: {exact:?}");
        let exact = exact.route().expect("the network is in the table");
        assert_eq!(&exact.hop.interface_alias, interface);
        assert_ne!(exact.flags & libc::RTF_IFSCOPE, 0, "{exact:?}");
    }
}
