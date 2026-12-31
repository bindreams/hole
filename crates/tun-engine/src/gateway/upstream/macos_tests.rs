use std::cell::RefCell;

use libc::{RTA_DST, RTA_GATEWAY, RTA_IFP, RTA_NETMASK};
use tracing_subscriber::filter::LevelFilter;

use super::TableNextHop::{NotIp, OnLink, Via};
use super::*;
use crate::device::{Device, MutDeviceConfig, TunName};
use crate::gateway::get_default_gateway_info;
use crate::test_utils::OwnedRoute;
use crate::{GLOBAL_NET_STATE, TUN};

const GATEWAY: c_int = libc::RTF_GATEWAY;
const HOST: c_int = libc::RTF_HOST;
const SCOPED: c_int = libc::RTF_IFSCOPE;
const REJECT: c_int = libc::RTF_REJECT;
const CLONED: c_int = HOST | libc::RTF_WASCLONED;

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

    let gateway = |address: &str| Via(address.parse().unwrap());

    /// What, the flags, the addresses, the network, the next hop.
    type Case = (&'static str, c_int, Vec<Address>, &'static str, TableNextHop);
    let cases: Vec<Case> = vec![
        (
            "the IPv4 default",
            GATEWAY,
            vec![to("0.0.0.0"), via("192.168.1.1"), mask_0()],
            "0.0.0.0/0",
            gateway("192.168.1.1"),
        ),
        (
            "the IPv6 default, its gateway holding the interface index",
            GATEWAY,
            vec![to("::"), via("fe80:b::1"), mask_0()],
            "::/0",
            gateway("fe80::1"),
        ),
        (
            "a default with no gateway",
            0,
            vec![to("0.0.0.0"), link(), mask_0()],
            "0.0.0.0/0",
            OnLink,
        ),
        (
            "an on-link network",
            0,
            vec![to("192.168.1.0"), link(), mask_24],
            "192.168.1.0/24",
            OnLink,
        ),
        (
            "an on-link IPv6 network",
            0,
            vec![to("2001:db8::"), link(), mask_64],
            "2001:db8::/64",
            OnLink,
        ),
        (
            "a host through a gateway",
            GATEWAY | HOST,
            vec![to("203.0.113.7"), via("192.168.1.1")],
            "203.0.113.7/32",
            gateway("192.168.1.1"),
        ),
        (
            "loopback, whose gateway field is an address and no gateway",
            HOST,
            vec![to("127.0.0.1"), via("127.0.0.1")],
            "127.0.0.1/32",
            OnLink,
        ),
        (
            "a gateway that is no IP address",
            GATEWAY | HOST,
            vec![to("203.0.113.7"), link()],
            "203.0.113.7/32",
            NotIp,
        ),
    ];
    for (what, flags, mut addresses, network, next_hop) in cases {
        addresses.push((RTA_IFP, en0()));
        let found = parse_answer(&message(flags, &addresses)).unwrap_or_else(|e| panic!("{what}: {e}"));
        let expected = TableRoute {
            network: network.parse().unwrap(),
            next_hop,
            interface_index: 11,
            interface: Ok("en0".into()),
            flags,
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
        let routes = parse_table(dump, |_| Ok("en0".into()))?.into_iter();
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

/// The dumped `0.0.0.0/1` on interface 4 and the default route on interface 1.
fn two_default_routes() -> Vec<u8> {
    let on = |interface_index: u16, flags, addresses: &[Address]| {
        let mut message = message(flags, addresses);
        let index = offset_of!(libc::rt_msghdr, rtm_index);
        message[index..index + 2].copy_from_slice(&interface_index.to_ne_bytes());
        message
    };
    let to_zero = || (RTA_DST, ip("0.0.0.0"));
    let half = [to_zero(), (RTA_NETMASK, vec![5, 0, 0, 0, 128, 0, 0, 0])];
    let whole = [to_zero(), (RTA_GATEWAY, ip("192.168.1.1")), (RTA_NETMASK, vec![0; 4])];
    let twin = on(4, SCOPED, &half);
    [on(4, 0, &half), twin, on(1, GATEWAY, &whole)].concat()
}

/// The kernel takes an interface's name away before its routes.
#[skuld::test]
fn a_route_whose_interface_is_gone_is_left_out() {
    let table = parse_table(&two_default_routes(), |index| match index {
        4 => Err(Error::from_raw_os_error(libc::ENXIO)),
        index => name_of(index),
    });
    let expected = route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    assert_eq!(table.expect("the table"), [expected]);
}

/// Every route of an interface holds the first answer, so an interface cannot have a name for one route and none for
/// the next: Hole's TUN would then be the machine's default.
#[skuld::test]
fn an_interface_whose_name_cannot_be_read_is_an_error_for_the_route_that_is_taken() {
    let fails_first = RefCell::new(vec![Ok(HOLE.into()), Err(Error::from_raw_os_error(libc::EMFILE))]);
    let table = parse_table(&two_default_routes(), |index| match index {
        4 => fails_first.borrow_mut().pop().expect("asked again"),
        index => name_of(index),
    })
    .expect("the table");
    let names: Vec<_> = table.iter().map(|route| route.interface.clone()).collect();
    assert_eq!(names, [Err(libc::EMFILE), Err(libc::EMFILE), Ok("en0".into())]);

    let mut read = None;
    let log = captured(LevelFilter::WARN, || read = Some(upstream_in(&table, Some(HOLE))));
    let read = read.unwrap();
    assert!(
        matches!(
            read,
            Err(GatewayError::InterfaceNameUnavailable { interface_index: 4, .. })
        ),
        "{read:?}"
    );
    assert!(log.contains("interface_index=4"), "{log}");

    let beside = TableRoute {
        interface: Err(libc::EMFILE),
        ..route("10.0.0.0/8", "0.0.0.0", "utun4", 0)
    };
    let wifi = route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let read = upstream_in(&[beside, wifi.clone()], None).expect("the default route");
    assert_eq!(read.ipv4, Some(hop(&wifi)), "a route that is not taken does no harm");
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

fn name_of(interface_index: u32) -> std::io::Result<String> {
    Ok(INTERFACES[interface_index as usize].into())
}

/// The route to `network` through `next_hop`, which is the unspecified address for a route with no gateway.
fn route(network: &str, next_hop: &str, interface: &str, flags: c_int) -> TableRoute {
    let next_hop: IpAddr = next_hop.parse().unwrap();
    let interface_index = INTERFACES.iter().position(|&name| name == interface).expect(interface);
    TableRoute {
        network: network.parse().unwrap(),
        next_hop: if next_hop.is_unspecified() {
            OnLink
        } else {
            Via(next_hop)
        },
        interface_index: interface_index as u32,
        interface: Ok(interface.into()),
        flags,
    }
}

/// `route` as the kernel's lookup answers it.
fn answer(route: &TableRoute) -> Answer {
    let route = TableRoute {
        flags: route.flags | libc::RTF_DONE,
        ..route.clone()
    };
    if route.discards() {
        Answer::Discards(route)
    } else {
        Answer::Route(route)
    }
}

fn hop(route: &TableRoute) -> RouteHop {
    route.hop().unwrap()
}

/// The start then fails for want of a route, and the log says why. It does not name the server.
#[skuld::test]
fn a_server_whose_route_discards_its_traffic_is_warned_about() {
    let log = captured(LevelFilter::WARN, || {
        let discards = route("203.0.113.7/32", "0.0.0.0", "en0", HOST | REJECT);
        let found = server_route_with(
            "203.0.113.7".parse().unwrap(),
            || Ok(answer(&discards)),
            || panic!("the table is not needed"),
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
        let read = upstream_in(&table, Some(HOLE)).expect(what);
        let expected = Upstream {
            ipv4: ipv4.as_ref().map(hop),
            ipv6: ipv6.as_ref().map(hop),
        };
        assert_eq!(read, expected, "{what}");
    }

    let read = upstream_in(&[hole(), wifi()], None).expect("no TUN");
    assert_eq!(read.ipv4, Some(hop(&hole())), "with no TUN none is left out");
}

/// Routes with such a gateway that nobody asks for do no harm.
#[skuld::test]
fn a_gateway_that_is_no_ip_address_is_an_error_only_for_the_route_that_is_taken() {
    let odd = |network: &str| TableRoute {
        next_hop: NotIp,
        ..route(network, "0.0.0.0", "en0", GATEWAY)
    };
    let wifi = route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let read = |table: Vec<TableRoute>| upstream_in(&table, None);
    let beside = read(vec![odd("10.0.0.0/8"), wifi.clone()]).expect("the default route");
    assert_eq!(beside.ipv4, Some(hop(&wifi)));
    let taken = read(vec![odd("0.0.0.0/0")]);
    assert!(matches!(taken, Err(GatewayError::RouteQueryFailed { .. })), "{taken:?}");
}

/// Another VPN's default route may have no IP gateway. It is a way out all the same, and no harm to the other family's.
#[skuld::test]
fn one_family_with_a_default_route_is_enough() {
    let wifi = || route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let vpn6 = || TableRoute {
        next_hop: NotIp,
        ..route("::/0", "::", "utun4", 0)
    };
    let hole = || route("0.0.0.0/1", "10.255.0.1", HOLE, GATEWAY);
    // It may be Hole's.
    let unnamed = || TableRoute {
        interface: Err(libc::EMFILE),
        ..hole()
    };
    // `None` is an error.
    for (what, table, answer) in [
        ("IPv4, and IPv6 with no IP gateway", vec![wifi(), vpn6()], Some(true)),
        ("only IPv6 with no IP gateway", vec![vpn6()], Some(true)),
        ("only the tunnel", vec![hole()], Some(false)),
        ("no routes", vec![], Some(false)),
        ("only one with no name", vec![unnamed()], None),
        ("one with no name, and IPv6", vec![unnamed(), vpn6()], Some(true)),
        (
            "one with no name before a named one",
            vec![unnamed(), wifi()],
            Some(true),
        ),
    ] {
        assert_eq!(has_default_route_in(&table, Some(HOLE)).ok(), answer, "{what}");
    }

    let no_tun = has_default_route_in(&[unnamed()], None);
    assert_eq!(no_tun.ok(), Some(true), "with no TUN no route is Hole's");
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

    let no_ip_gateway = || TableRoute {
        next_hop: NotIp,
        ..gateway()
    };

    // (what, the server, the route its lookup answers, the rest of the table, what it needs)
    let cases = [
        ("no route", "203.0.113.7", None, vec![], Unreachable),
        (
            "through the gateway",
            "203.0.113.7",
            Some(gateway()),
            vec![direct("192.168.1.0/24", 0)],
            Bypass("192.168.1.1", "en0"),
        ),
        (
            "a host route through a gateway",
            "203.0.113.7",
            Some(route("203.0.113.7/32", "192.168.1.1", "en0", GATEWAY | HOST)),
            vec![gateway()],
            Nothing("en0"),
        ),
        (
            "a network through a gateway",
            "10.1.2.3",
            Some(route("10.0.0.0/8", "192.168.1.2", "en0", GATEWAY)),
            vec![gateway()],
            Nothing("en0"),
        ),
        (
            "another VPN's half through its gateway, beside the router's default route",
            "203.0.113.7",
            Some(route("128.0.0.0/1", "10.8.0.1", "utun4", GATEWAY)),
            vec![gateway()],
            Bypass("10.8.0.1", "utun4"),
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
            vec![gateway()],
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
            "a neighbour's general clone on a network only interface-bound sockets look up",
            "192.168.1.7",
            Some(direct("192.168.1.7/32", CLONED)),
            vec![gateway(), direct("192.168.1.0/24", SCOPED)],
            Bypass("192.168.1.1", "en0"),
        ),
        (
            "another VPN's half, beside a default route whose gateway is no IP address",
            "203.0.113.7",
            Some(route("128.0.0.0/1", "0.0.0.0", "utun4", 0)),
            vec![no_ip_gateway()],
            Bypass("0.0.0.0", "utun4"),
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
        let answer = host.map_or(Answer::NoRoute, |host| answer(&host));
        let found = server_route_with(server.parse().unwrap(), || Ok(answer.clone()), || Ok(table.clone()))
            .expect(what)
            .map(|route| ((!route.stands).then_some(route.hop.next_hop), route.hop.interface_alias));
        assert_eq!(found, expected, "{what}");
    }
}

/// The log says what the server gets, with the hop it gets it by.
#[skuld::test]
fn the_log_names_the_way_a_server_is_reached() {
    let half = route("128.0.0.0/1", "0.0.0.0", "utun4", 0);
    let gateway = route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let direct = route("203.0.113.0/24", "0.0.0.0", "en0", 0);
    let cases = [
        (vec![direct.clone(), gateway.clone()], ["machine's own route", "en0"]),
        (vec![half.clone(), gateway], ["through the gateway", "192.168.1.1"]),
        (vec![half], ["by the interface", "utun4"]),
    ];
    for (table, said) in cases {
        let log = captured(LevelFilter::INFO, || {
            let read = server_route_with(
                "203.0.113.7".parse().unwrap(),
                || Ok(answer(&table[0])),
                || Ok(table.clone()),
            );
            read.expect("the read");
        });
        for part in said {
            assert!(log.contains(part), "{part}: {log}");
        }
    }
}

/// The hop and `stands` come from two reads. Whatever changes in the server's route between them, both are read again.
#[skuld::test]
fn a_server_route_that_changes_while_it_is_read_is_read_again() {
    let via = |next_hop, interface| route("192.168.1.0/24", next_hop, interface, GATEWAY);
    let now = || via("192.168.1.1", "en0");
    // (what, the first lookup's answer)
    let cases = [
        ("the interface", via("192.168.1.1", "en1")),
        ("the next hop", via("192.168.1.2", "en0")),
        ("the network", route("192.168.0.0/16", "192.168.1.1", "en0", GATEWAY)),
        (
            "the flags",
            route("192.168.1.0/24", "192.168.1.1", "en0", GATEWAY | SCOPED),
        ),
        (
            "a clone hid another VPN's route to the address",
            route("192.168.1.7/32", "0.0.0.0", "en0", CLONED | SCOPED),
        ),
    ];
    for (what, first) in cases {
        // Popped from the end: the first lookup, its table, then `now` for good.
        let lookups = RefCell::new(vec![answer(&now()), answer(&now()), answer(&now()), answer(&first)]);
        let tables = RefCell::new(vec![vec![now()], vec![first.clone(), now()]]);
        let mut found = None;
        let log = captured(LevelFilter::DEBUG, || {
            found = Some(server_route_with(
                "192.168.1.7".parse().unwrap(),
                || Ok(lookups.borrow_mut().pop().expect("four lookups")),
                || Ok(tables.borrow_mut().pop().expect("two reads")),
            ));
        });
        let expected = ServerHop {
            hop: hop(&now()),
            stands: true,
        };
        assert_eq!(found.unwrap().expect(what), Some(expected), "{what}");
        assert!(lookups.borrow().is_empty() && tables.borrow().is_empty(), "{what}");
        for seen in [&first, &now()] {
            assert!(log.contains(&answer(seen).to_string()), "{what}: {log}");
        }
        assert!(!log.contains("192.168.1.7"), "{what}: {log}");
    }
}

/// Routes that come and go beside the server's own, as clones do, do not start the read over.
#[skuld::test]
fn a_change_beside_the_servers_route_is_not_waited_out() {
    let own = route("192.168.1.0/24", "0.0.0.0", "en0", 0);
    let clone = route("192.168.1.9/32", "0.0.0.0", "en0", CLONED);
    let tables = RefCell::new(vec![vec![own.clone(), clone]]);
    let found = server_route_with(
        "192.168.1.7".parse().unwrap(),
        || Ok(answer(&own)),
        || Ok(tables.borrow_mut().pop().expect("one read")),
    );
    assert!(found.expect("the read").expect("a route").stands);
}

/// The answer after the table is a new read's first: a route that has gone, or discards its traffic now, ends it.
#[skuld::test]
fn a_server_route_that_goes_while_it_is_read_is_no_route() {
    let own = route("192.168.1.0/24", "0.0.0.0", "en0", 0);
    let discards = route("192.168.1.7/32", "0.0.0.0", "en0", HOST | REJECT);
    for gone in [Answer::NoRoute, answer(&discards)] {
        let lookups = RefCell::new(vec![gone.clone(), gone.clone(), answer(&own)]);
        let found = server_route_with(
            "192.168.1.7".parse().unwrap(),
            || Ok(lookups.borrow_mut().pop().expect("three lookups")),
            || Ok(vec![own.clone()]),
        );
        assert_eq!(found.expect("the read"), None, "{gone}");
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
        let is_default = |route: &TableRoute| route.network.prefix_len() == 0;
        assert!(
            unspecified.is_ipv6() || matches!(&answer, Answer::Route(route) if is_default(route)),
            "HARNESS: this test needs an IPv4 default route"
        );
        match answer {
            Answer::Route(route) if is_default(&route) => assert_eq!(chosen, Some(hop(&route)), "{unspecified}"),
            Answer::NoRoute => assert_eq!(chosen, None, "{unspecified}"),
            // A route that is not a choice for a default: the kernel's answer does not tell what the choice is.
            Answer::Route(_) => {}
            Answer::Discards(_) => {}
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
        assert!(found.is_on("lo0"), "{loopback}: {found:?}");
        assert_eq!(hop(&found).next_hop, on_link.parse::<IpAddr>().unwrap(), "{loopback}");
    }

    let start = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let host = lookup(crate::gateway::IPV4_REACH_TARGET.into())
        .expect("the lookup")
        .route()
        .expect("the default route covers it");
    assert_eq!(Some(hop(&host).next_hop), start.gateway_ip());
    assert_eq!(host.interface, Ok(start.interface_name));
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_the_default_from_the_table_is_the_kernels_own() {
    assert_the_choice_is_the_kernels(None);
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_a_server_behind_the_router_and_the_router_itself_have_a_route() {
    printed_table();
    let start = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let router = start.gateway_ip().expect("HARNESS: this test needs a router");
    let behind = crate::gateway::IPV4_REACH_TARGET.into();
    for (server, next_hop, stands) in [(router, DEFAULT_V4, true), (behind, router, false)] {
        println!("{server}: {:x?}", lookup(server).expect("the lookup"));
        let route = server_route(server).expect("the read").expect("a route");
        println!("{server}: {route:?}");
        assert_eq!(route.hop.interface_alias, start.interface_name, "{server}");
        assert_eq!((route.hop.next_hop, route.stands), (next_hop, stands), "{server}");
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
            .map(|route| (route.is_scoped(), route.interface))
            .collect();
        held.sort();
        assert_eq!(held, [(false, Ok(general.clone())), (true, Ok(scoped.clone()))]);
        let server = server_route(host).expect("the server's route").expect("a route");
        assert!(server.stands, "{server:?}");
        assert_eq!(&server.hop.interface_alias, general);
    }
}
