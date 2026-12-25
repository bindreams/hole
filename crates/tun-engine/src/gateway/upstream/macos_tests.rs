use std::cell::{Cell, RefCell};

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
const SCOPED: c_int = libc::RTF_IFSCOPE;
const REJECT: c_int = libc::RTF_REJECT;
const CLONED: c_int = HOST | libc::RTF_WASCLONED;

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

/// An `RTM_GET` message about a route over interface 11, with these addresses.
fn message(flags: c_int, addresses: &[Address]) -> Vec<u8> {
    // SAFETY: all zeroes is a valid `rt_msghdr`.
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_index = 11;
    header.rtm_flags = flags;
    header.rtm_addrs = addresses.iter().map(|(bit, _)| bit).sum();
    let addresses: Vec<u8> = addresses.iter().flat_map(|(_, address)| address.clone()).collect();
    header.rtm_msglen = (size_of::<libc::rt_msghdr>() + addresses.len()) as u16;
    [bytes_of(&header), &addresses].concat()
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

    /// What, the flags, the addresses, the network, the next hop.
    type Case = (&'static str, c_int, Vec<Address>, &'static str, Option<&'static str>);
    let cases: Vec<Case> = vec![
        (
            "the IPv4 default",
            GATEWAY,
            vec![to("0.0.0.0"), via("192.168.1.1"), mask_0()],
            "0.0.0.0/0",
            Some("192.168.1.1"),
        ),
        (
            "the IPv6 default, its gateway holding the interface index",
            GATEWAY,
            vec![to("::"), via("fe80:b::1"), mask_0()],
            "::/0",
            Some("fe80::1"),
        ),
        (
            "a default with no gateway",
            0,
            vec![to("0.0.0.0"), link(), mask_0()],
            "0.0.0.0/0",
            Some("0.0.0.0"),
        ),
        (
            "an on-link network",
            0,
            vec![to("192.168.1.0"), link(), mask_24],
            "192.168.1.0/24",
            Some("0.0.0.0"),
        ),
        (
            "an on-link IPv6 network",
            0,
            vec![to("2001:db8::"), link(), mask_64],
            "2001:db8::/64",
            Some("::"),
        ),
        (
            "a host through a gateway",
            GATEWAY | HOST,
            vec![to("203.0.113.7"), via("192.168.1.1")],
            "203.0.113.7/32",
            Some("192.168.1.1"),
        ),
        (
            "loopback, whose gateway field is an address and no gateway",
            HOST,
            vec![to("127.0.0.1"), via("127.0.0.1")],
            "127.0.0.1/32",
            Some("0.0.0.0"),
        ),
        (
            "a gateway that is no IP address",
            GATEWAY | HOST,
            vec![to("203.0.113.7"), link()],
            "203.0.113.7/32",
            None,
        ),
    ];
    for (what, flags, mut addresses, network, next_hop) in cases {
        addresses.push((RTA_IFP, en0()));
        let found = parse_answer(&message(flags, &addresses)).unwrap_or_else(|e| panic!("{what}: {e}"));
        let expected = FoundRoute {
            route: TableRoute {
                network: network.parse().unwrap(),
                next_hop: next_hop.map(|next_hop| next_hop.parse().unwrap()),
                interface_index: 11,
                flags,
            },
            interface_alias: "en0".into(),
        };
        assert_eq!(found, expected, "{what}");
    }
}

/// A dumped message names no interface, only its index.
#[skuld::test]
fn a_dump_is_read_as_the_routes_in_it() {
    let to = |address: &str| (RTA_DST, ip(address));
    let default = message(
        GATEWAY,
        &[
            to("0.0.0.0"),
            (RTA_GATEWAY, ip("192.168.1.1")),
            (RTA_NETMASK, vec![0; 4]),
        ],
    );
    let host = message(HOST, &[to("203.0.113.7")]);
    let read = |dump: &[u8]| {
        let routes = parse_table(dump)?.into_iter();
        Ok(routes.map(|route| (route.network.to_string(), route.flags)).collect())
    };
    let routes: std::io::Result<Vec<_>> = read(&[default.clone(), host.clone()].concat());
    let expected = [("0.0.0.0/0".to_string(), GATEWAY), ("203.0.113.7/32".to_string(), HOST)];
    assert_eq!(routes.expect("two routes"), expected);
    assert_eq!(read(&[]).expect("no routes"), []);

    let cut = [&default[..], &host[..host.len() - 4]].concat();
    let mut no_length = host;
    no_length[..2].fill(0);
    for (what, dump) in [("cut short", cut), ("a message of no length", no_length)] {
        assert!(read(&dump).is_err(), "{what}");
    }
}

/// A read that fails is an error, never a missing route.
#[skuld::test]
fn an_answer_that_cannot_be_read_is_an_error() {
    let host = || (RTA_DST, ip("203.0.113.7"));
    let whole = message(HOST, &[host(), (RTA_IFP, en0())]);
    let no_interface = message(HOST, &[host()]);
    for (what, message) in [
        ("shorter than its header", &whole[..20]),
        ("shorter than its addresses", &whole[..whole.len() - 8]),
        ("no interface", &no_interface[..]),
    ] {
        assert!(parse_answer(message).is_err(), "{what}");
    }
}

// The choices =========================================================================================================

/// Hole's TUN.
const HOLE: &str = "utun7";

/// The interfaces of the tables below; each one's index is its place here.
const INTERFACES: [&str; 5] = ["lo0", "en0", "en1", "utun4", HOLE];

fn name_of(interface_index: u32) -> Result<Option<String>, GatewayError> {
    Ok(Some(INTERFACES[interface_index as usize].into()))
}

fn route(network: &str, next_hop: &str, interface: &str, flags: c_int) -> TableRoute {
    let interface_index = INTERFACES.iter().position(|&name| name == interface).expect(interface);
    TableRoute {
        network: network.parse().unwrap(),
        next_hop: Some(next_hop.parse().unwrap()),
        interface_index: interface_index as u32,
        flags,
    }
}

/// `route` as the kernel's lookup answers it.
fn found(route: &TableRoute) -> FoundRoute {
    FoundRoute {
        interface_alias: INTERFACES[route.interface_index as usize].into(),
        route: TableRoute {
            flags: route.flags | libc::RTF_DONE,
            ..route.clone()
        },
    }
}

fn hop(route: &TableRoute) -> RouteHop {
    route.hop(INTERFACES[route.interface_index as usize].into()).unwrap()
}

/// The start then fails for want of a route, and the log says why. It does not name the server.
#[skuld::test]
fn a_server_whose_route_discards_its_traffic_is_warned_about() {
    let log = captured(LevelFilter::WARN, || {
        let discards = route("203.0.113.7/32", "0.0.0.0", "en0", HOST | REJECT);
        let found = server_route_with(
            "203.0.113.7".parse().unwrap(),
            || Ok(Answer::Discards(found(&discards))),
            || panic!("the table is not needed"),
            name_of,
        );
        assert_eq!(found.expect("the lookup"), None);
    });
    assert!(log.contains("discards"), "{log}");
    assert!(log.contains("en0"), "{log}");
    assert!(!log.contains("203.0.113.7"), "{log}");
}

#[skuld::test]
fn the_default_is_the_longest_route_outside_the_tun() {
    let wifi = || route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let wifi_scoped = || route("0.0.0.0/0", "192.168.1.254", "en0", GATEWAY | SCOPED);
    let wifi6 = || route("::/0", "fe80::1", "en0", GATEWAY);
    let vpn = |flags| route("0.0.0.0/1", "0.0.0.0", "utun4", flags);
    let vpn6 = |flags| route("::/1", "::", "utun4", flags);
    let hole = || route("0.0.0.0/1", "0.0.0.0", HOLE, 0);
    let hole6 = || route("::/1", "::", HOLE, 0);

    // (what, the table, the IPv4 default, the IPv6 default)
    let cases = [
        ("no routes", vec![], None, None),
        ("the default routes", vec![wifi(), wifi6()], Some(wifi()), Some(wifi6())),
        (
            "another VPN's halves",
            vec![wifi(), vpn(0), wifi6(), vpn6(0)],
            Some(vpn(0)),
            Some(vpn6(0)),
        ),
        (
            "the tunnel holds the addresses",
            vec![hole(), wifi(), hole6(), wifi6()],
            Some(wifi()),
            Some(wifi6()),
        ),
        ("only the tunnel has routes", vec![hole(), hole6()], None, None),
        (
            "a clone hides another VPN's half from the lookup",
            vec![route("0.0.0.0/32", "0.0.0.0", "en0", CLONED), vpn(0), wifi()],
            Some(vpn(0)),
            None,
        ),
        (
            "the tunnel's longer route beside another VPN's half",
            vec![route("0.0.0.0/8", "0.0.0.0", HOLE, 0), vpn(0), wifi()],
            Some(vpn(0)),
            None,
        ),
        (
            "a route that holds other addresses only",
            vec![route("128.0.0.0/1", "0.0.0.0", "utun4", 0)],
            None,
            None,
        ),
        (
            "a host route to the address itself",
            vec![route("0.0.0.0/32", "0.0.0.0", "en1", HOST), wifi()],
            Some(wifi()),
            None,
        ),
        (
            "halves that discard their traffic",
            vec![wifi(), vpn(REJECT), wifi6(), vpn6(libc::RTF_BLACKHOLE)],
            Some(wifi()),
            Some(wifi6()),
        ),
        (
            "a default that discards its traffic",
            vec![route("0.0.0.0/0", "127.0.0.1", "lo0", GATEWAY | REJECT)],
            None,
            None,
        ),
        // The scoped routes.
        (
            "a half held general and scoped on another VPN, beside the default route",
            vec![vpn(0), vpn(SCOPED), wifi()],
            Some(vpn(SCOPED)),
            None,
        ),
        (
            "a scoped half on another interface",
            vec![wifi(), vpn(SCOPED)],
            Some(wifi()),
            None,
        ),
        (
            "a scoped default beside a general half of the same interface",
            vec![route("0.0.0.0/1", "192.168.1.1", "en0", GATEWAY), wifi_scoped()],
            Some(wifi_scoped()),
            None,
        ),
        (
            "the same with a clone of the address",
            vec![
                route("0.0.0.0/32", "0.0.0.0", "en0", CLONED),
                route("0.0.0.0/1", "192.168.1.1", "en0", GATEWAY),
                wifi_scoped(),
            ],
            Some(wifi_scoped()),
            None,
        ),
        (
            "the longest scoped route of the interface",
            vec![
                wifi(),
                wifi_scoped(),
                route("0.0.0.0/2", "192.168.1.2", "en0", GATEWAY | SCOPED),
            ],
            Some(route("0.0.0.0/2", "192.168.1.2", "en0", GATEWAY | SCOPED)),
            None,
        ),
        (
            "a scoped twin that discards its traffic",
            vec![wifi(), route("0.0.0.0/0", "0.0.0.0", "en0", SCOPED | REJECT)],
            Some(wifi()),
            None,
        ),
        ("only scoped defaults", vec![wifi_scoped()], None, None),
    ];
    for (what, table, ipv4, ipv6) in cases {
        let read = upstream_with(Some(HOLE), || Ok(table.clone()), name_of).expect(what);
        let expected = Upstream {
            ipv4: ipv4.as_ref().map(hop),
            ipv6: ipv6.as_ref().map(hop),
        };
        assert_eq!(read, expected, "{what}");
    }

    let read = upstream_with(None, || Ok(vec![hole(), wifi()]), name_of).expect("no TUN");
    assert_eq!(read.ipv4, Some(hop(&hole())), "with no TUN none is left out");
}

/// The kernel takes an interface's name away before its routes. Whenever that happens, the next route is taken.
#[skuld::test]
fn a_default_route_whose_interface_is_gone_does_not_count() {
    let cable = route("0.0.0.0/1", "192.168.2.1", "en1", GATEWAY);
    let wifi = route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    for named_for in [0, 1] {
        let looks = Cell::new(0);
        let name_until_gone = |index| {
            if index != cable.interface_index {
                return name_of(index);
            }
            looks.set(looks.get() + 1);
            if looks.get() <= named_for {
                name_of(index)
            } else {
                Ok(None)
            }
        };
        let read = upstream_with(None, || Ok(vec![cable.clone(), wifi.clone()]), name_until_gone);
        assert_eq!(
            read.expect("the read").ipv4,
            Some(hop(&wifi)),
            "named for {named_for} looks"
        );
    }
}

/// Such a route is an error, never a missing one.
#[skuld::test]
fn a_default_route_whose_interface_name_cannot_be_read_is_an_error() {
    let read = upstream_with(
        None,
        || Ok(vec![route("0.0.0.0/0", "192.168.2.1", "en1", GATEWAY)]),
        |interface_index| {
            Err(GatewayError::InterfaceNameUnavailable {
                interface_index,
                source: Error::from_raw_os_error(libc::EMFILE),
            })
        },
    );
    assert!(
        matches!(read, Err(GatewayError::InterfaceNameUnavailable { .. })),
        "{read:?}"
    );
}

/// Routes with such a gateway that nobody asks for do no harm.
#[skuld::test]
fn a_gateway_that_is_no_ip_address_is_an_error_only_for_the_route_that_is_taken() {
    let odd = |network: &str| TableRoute {
        next_hop: None,
        ..route(network, "0.0.0.0", "en0", GATEWAY)
    };
    let wifi = route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let read = |table: Vec<TableRoute>| upstream_with(None, || Ok(table.clone()), name_of);
    let beside = read(vec![odd("10.0.0.0/8"), wifi.clone()]).expect("the default route");
    assert_eq!(beside.ipv4, Some(hop(&wifi)));
    let taken = read(vec![odd("0.0.0.0/0")]);
    assert!(matches!(taken, Err(GatewayError::RouteQueryFailed { .. })), "{taken:?}");
}

/// What the server needs once the splits are in: nothing where its own route is narrower than they are, else a route
/// of its own. Only a machine with no route to it has no answer.
#[skuld::test]
fn a_server_keeps_a_route_narrower_than_the_splits_and_gets_its_own_otherwise() {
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

    // (what, the server, the route its lookup answers, the rest of the table, what it needs)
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
            "another VPN's two halves beside a gateway",
            "203.0.113.7",
            Some(route("128.0.0.0/1", "0.0.0.0", "utun4", 0)),
            vec![gateway(), route("0.0.0.0/1", "0.0.0.0", "utun4", 0)],
            Bypass("192.168.1.1", "en0"),
        ),
        (
            "a network held general and scoped on one interface",
            "192.168.1.7",
            Some(direct("192.168.1.0/24", SCOPED)),
            vec![gateway(), direct("192.168.1.0/24", 0)],
            Nothing("en0"),
        ),
        (
            "only a scoped route, on the kernel's primary interface",
            "203.0.113.7",
            Some(route("0.0.0.0/0", "0.0.0.0", "utun4", SCOPED)),
            vec![route("0.0.0.0/1", "0.0.0.0", "utun4", 0)],
            Bypass("0.0.0.0", "utun4"),
        ),
        (
            "no route holds the server, and the default route is on the kernel's primary interface",
            "203.0.113.7",
            Some(route("0.0.0.0/1", "0.0.0.0", "utun4", 0)),
            vec![],
            Bypass("0.0.0.0", "utun4"),
        ),
        (
            "an answer that no rule gives, from a table that does not change",
            "192.168.1.7",
            Some(route("0.0.0.0/0", "0.0.0.0", "utun4", 0)),
            vec![gateway(), direct("192.168.1.0/24", 0)],
            Bypass("0.0.0.0", "utun4"),
        ),
        (
            "a narrow scoped answer that no rule gives: the splits' lookup starts from the general routes",
            "192.168.1.7",
            Some(direct("192.168.1.0/24", SCOPED)),
            vec![vpn_default()],
            Bypass("0.0.0.0", "en0"),
        ),
        (
            "an answer that no rule gives and that does not hold the server",
            "203.0.113.7",
            Some(route("0.0.0.0/2", "0.0.0.0", "utun4", 0)),
            vec![route("0.0.0.0/3", "0.0.0.0", "en1", 0)],
            Bypass("0.0.0.0", "utun4"),
        ),
        (
            "a narrow answer that no rule gives, from a table that does not change",
            "192.168.1.7",
            Some(route("192.168.0.0/16", "0.0.0.0", "utun4", 0)),
            vec![gateway(), direct("192.168.1.0/24", 0)],
            Nothing("utun4"),
        ),
        (
            "a general network beside the interface's scoped default",
            "192.168.1.7",
            Some(direct("192.168.1.0/24", 0)),
            vec![gateway(), route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY | SCOPED)],
            Nothing("en0"),
        ),
        (
            "a loopback network held general and scoped",
            "127.0.0.2",
            Some(route("127.0.0.0/8", "0.0.0.0", "lo0", 0)),
            vec![route("127.0.0.0/16", "0.0.0.0", "lo0", SCOPED)],
            Nothing("lo0"),
        ),
        (
            "a neighbour whose network discards its traffic",
            "192.168.1.7",
            Some(neighbour()),
            vec![gateway(), direct("192.168.1.0/24", REJECT)],
            Bypass("192.168.1.1", "en0"),
        ),
        (
            "a gateway that discards its traffic",
            "203.0.113.7",
            Some(route("128.0.0.0/1", "0.0.0.0", "utun4", 0)),
            vec![route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY | REJECT)],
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
    for (what, server, host, rest, needs) in cases {
        let expected = match needs {
            Nothing(interface) => Some((None, interface.to_string())),
            Bypass(next_hop, interface) => Some((Some(next_hop.parse::<IpAddr>().unwrap()), interface.to_string())),
            Unreachable => None,
        };
        let table: Vec<_> = host.iter().cloned().chain(rest).collect();
        let answer = host.map_or(Answer::NoRoute, |host| Answer::Route(found(&host)));
        let found = server_route_with(
            server.parse().unwrap(),
            || Ok(answer.clone()),
            || Ok(table.clone()),
            name_of,
        )
        .expect(what)
        .map(|route| ((!route.stands).then_some(route.hop.next_hop), route.hop.interface_alias));
        assert_eq!(found, expected, "{what}");
    }
}

/// The table is read after the server's route, so a change between the two is read again, not mixed.
#[skuld::test]
fn a_server_route_that_changes_while_it_is_read_is_read_again() {
    let direct = |network, interface| route(network, "0.0.0.0", interface, 0);
    let neighbour = route("192.168.1.7/32", "0.0.0.0", "en0", CLONED);
    let vpn = || direct("0.0.0.0/0", "utun4");
    let other = || direct("192.168.1.0/24", "en1");
    // (what, the route the first lookup answers, the table read after it)
    let cases = [
        ("the route has gone", neighbour, vec![direct("192.168.1.0/24", "en0")]),
        ("a longer one has come", vpn(), vec![vpn(), other()]),
        (
            "a longer one has come, on the same interface",
            vpn(),
            vec![vpn(), direct("192.168.0.0/16", "utun4")],
        ),
    ];
    for (what, before, between) in cases {
        let lookups = RefCell::new(vec![other(), before]);
        let tables = RefCell::new(vec![vec![vpn(), other()], between]);
        let found = server_route_with(
            "192.168.1.7".parse().unwrap(),
            || Ok(Answer::Route(found(&lookups.borrow_mut().pop().expect("two lookups")))),
            || Ok(tables.borrow_mut().pop().expect("two reads")),
            name_of,
        );
        let expected = ServerHop {
            hop: hop(&other()),
            stands: true,
        };
        assert_eq!(found.expect(what), Some(expected), "{what}");
        assert!(lookups.borrow().is_empty() && tables.borrow().is_empty(), "{what}");
    }
}

// The real kernel =====================================================================================================

/// The parsed table, for the log of a run on a real Mac.
fn printed_table() -> Vec<TableRoute> {
    let table = read_table().expect("the route table");
    for route in &table {
        println!("in the table: {route:x?}");
    }
    table
}

/// Asserts that the choice from the table is the route the kernel's own lookup of `0.0.0.0` finds, and of `::` where
/// the machine has an IPv6 default route. With Hole's splits in it is so too: they leave both addresses out.
pub(crate) fn assert_the_choice_is_the_kernels(tun: Option<&TunIdentity>) {
    printed_table();
    let read = upstream(tun).expect("the default routes");
    println!("the choice: {read:x?}");
    for (unspecified, chosen) in [(DEFAULT_V4, read.ipv4), (DEFAULT_V6, read.ipv6)] {
        let answer = lookup(unspecified).expect("the lookup");
        println!("{unspecified}: {answer:x?}");
        let own = answer.route().filter(|found| found.route.network.prefix_len() == 0);
        assert!(
            own.is_some() || unspecified.is_ipv6(),
            "HARNESS: this test needs an IPv4 default route"
        );
        if let Some(FoundRoute { route, interface_alias }) = own {
            assert_eq!(chosen, Some(route.hop(interface_alias).unwrap()), "{unspecified}");
        }
    }
}

/// Routes every Mac has.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_the_kernel_answers_for_loopback_and_the_default() {
    for (loopback, on_link) in [("127.0.0.1", "0.0.0.0"), ("::1", "::")] {
        let found = lookup(loopback.parse().unwrap())
            .expect("the lookup")
            .route()
            .unwrap_or_else(|| panic!("no route to {loopback}"));
        assert_eq!(found.interface_alias, "lo0", "{loopback}");
        assert_eq!(found.route.next_hop, Some(on_link.parse().unwrap()), "{loopback}");
    }

    let start = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let host = lookup(crate::gateway::IPV4_REACH_TARGET.into())
        .expect("the lookup")
        .route()
        .expect("the default route covers it");
    assert_eq!(host.route.next_hop, start.gateway_ip());
    assert_eq!(host.interface_alias, start.interface_name);
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_the_default_from_the_table_is_the_kernels_own() {
    assert_the_choice_is_the_kernels(None);
}

/// `server_route` ends only once the table gives the answer of the kernel's lookup.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_a_server_behind_the_router_and_the_router_itself_have_a_route() {
    printed_table();
    let start = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let router = start.gateway_ip().expect("HARNESS: this test needs a router");
    for server in [router, crate::gateway::IPV4_REACH_TARGET.into()] {
        println!("{server}: {:x?}", lookup(server).expect("the lookup"));
        let route = server_route(server).expect("the read").expect("a route");
        println!("{server}: {route:?}");
        assert_eq!(route.hop.interface_alias, start.interface_name, "{server}");
    }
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
    printed_table();
    for address in addresses {
        println!("{address}: {:x?}", lookup(address).expect("the lookup"));
        let route = crate::gateway::upstream_route(address);
        println!("{address}: {route:?}");
        assert!(
            matches!(route, Ok(crate::gateway::ServerRoute::Stands(_))),
            "{address}: {route:?}"
        );
    }
}

/// A network held once for every socket and once for the sockets bound to an interface (Wi-Fi and a cable on one
/// network; another VPN's default route beside the router's): the table has both, and the general one keeps carrying
/// the server, on whichever interface the scoped one is.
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

    for (general, scoped) in [
        (&tunnel, &upstream),
        (&upstream, &tunnel),
        (&tunnel, &tunnel),
        (&upstream, &upstream),
    ] {
        let route = OwnedRoute::add(NETWORK, general, None);
        let _twin = route.add_scoped_twin(scoped);
        println!(
            "general on {general}, scoped on {scoped}: {:x?}",
            lookup(host).expect("the lookup")
        );
        let network: IpNet = NETWORK.parse().unwrap();
        let mut held: Vec<_> = printed_table()
            .into_iter()
            .filter(|route| route.network == network)
            .map(|route| (route.is_scoped(), alias_of(route.interface_index).expect("its name")))
            .collect();
        held.sort();
        assert_eq!(held, [(false, Some(general.clone())), (true, Some(scoped.clone()))]);
        let server = server_route(host).expect("the server's route").expect("a route");
        assert!(server.stands, "{server:?}");
        assert_eq!(&server.hop.interface_alias, general);
    }
}
