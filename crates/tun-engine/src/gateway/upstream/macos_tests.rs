use libc::{RTA_DST, RTA_GATEWAY, RTA_IFP, RTA_NETMASK};

use super::*;
use crate::gateway::get_default_gateway_info;
use crate::GLOBAL_NET_STATE;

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

/// A direct route is an answer only when it still carries the server once the splits are in.
#[skuld::test]
fn a_server_is_reached_through_its_gateway_or_on_a_network_narrower_than_the_splits() {
    let direct = |network: &str, flags| route(network, "0.0.0.0", "en0", flags);
    let direct6 = |network: &str, flags| route(network, "::", "en0", flags);
    let through = || route("0.0.0.0/0", "192.168.1.1", "en0", GATEWAY);
    let neighbour = || direct("192.168.1.7/32", CLONED);

    // (what, the server, the route its lookup answers, the networks in the table, reached)
    let cases = [
        ("no route", "203.0.113.7", None, vec![], false),
        ("through the gateway", "203.0.113.7", Some(through()), vec![], true),
        (
            "through the IPv6 gateway",
            "2001:db8::7",
            Some(route("::/0", "fe80::1", "en0", GATEWAY)),
            vec![],
            true,
        ),
        (
            "a neighbour",
            "192.168.1.7",
            Some(neighbour()),
            vec![direct("192.168.1.0/24", 0)],
            true,
        ),
        (
            "an IPv6 neighbour",
            "2001:db8::7",
            Some(direct6("2001:db8::7/128", CLONED)),
            vec![direct6("2001:db8::/64", 0)],
            true,
        ),
        (
            "an address of this machine",
            "192.168.1.7",
            Some(direct("192.168.1.7/32", HOST)),
            vec![],
            true,
        ),
        (
            "a default route with no gateway",
            "192.168.1.7",
            Some(neighbour()),
            vec![direct("0.0.0.0/0", 0)],
            false,
        ),
        (
            "another VPN's half, no longer than the split",
            "192.168.1.7",
            Some(neighbour()),
            vec![direct("128.0.0.0/1", 0)],
            false,
        ),
        (
            "a network only interface-bound sockets look up",
            "192.168.1.7",
            Some(neighbour()),
            vec![direct("192.168.1.0/24", libc::RTF_IFSCOPE)],
            false,
        ),
        (
            "a narrower network on another interface",
            "192.168.1.7",
            Some(neighbour()),
            vec![route("192.168.0.0/16", "0.0.0.0", "utun4", 0)],
            false,
        ),
    ];
    for (what, server, host, networks, reached) in cases {
        let expected = host.clone().filter(|_| reached).map(|route| route.hop);
        let found = best_route_with(server.parse().unwrap(), |query| {
            Ok(match query {
                Query::Host(_) => host.clone(),
                Query::Network(network) => networks.iter().find(|route| route.network == network).cloned(),
            })
        });
        assert_eq!(found.expect(what), expected, "{what}");
    }
}

/// The networks are read after the server's route, so a change between the two is read again, not mixed.
#[skuld::test]
fn a_server_route_that_changes_while_it_is_read_is_read_again() {
    let left = route("192.168.1.7/32", "0.0.0.0", "en0", CLONED);
    let now = route("0.0.0.0/0", "10.0.0.1", "en1", GATEWAY);
    let reads = std::cell::Cell::new(0);
    let found = best_route_with("192.168.1.7".parse().unwrap(), |query| match query {
        Query::Host(_) => {
            reads.set(reads.get() + 1);
            Ok(Some(if reads.get() == 1 { left.clone() } else { now.clone() }))
        }
        Query::Network(_) => Ok(None),
    });
    assert_eq!(found.unwrap(), Some(now.hop));
}

// The real kernel =====================================================================================================

/// Routes every Mac has.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_the_kernel_answers_for_loopback_and_the_default() {
    for (loopback, on_link) in [("127.0.0.1", "0.0.0.0"), ("::1", "::")] {
        let route = lookup(Query::Host(loopback.parse().unwrap()))
            .expect("the lookup")
            .unwrap_or_else(|| panic!("no route to {loopback}"));
        assert_eq!(route.hop.interface_alias, "lo0", "{loopback}");
        assert_eq!(route.hop.next_hop, on_link.parse::<IpAddr>().unwrap(), "{loopback}");
    }

    let start = get_default_gateway_info().expect("HARNESS: this test needs an IPv4 default route");
    let host = lookup(Query::Host(crate::gateway::IPV4_REACH_TARGET.into()))
        .expect("the lookup")
        .expect("the default route covers it");
    assert_eq!(host.hop.next_hop, start.gateway_ip);
    assert_eq!(host.hop.interface_alias, start.interface_name);
}

/// The kernel falls back to the default route for a network no route is keyed on; the reader does not.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn gateway_global_net_state_an_exact_lookup_does_not_answer_with_the_default() {
    let documentation = Query::Network("198.51.100.0/24".parse().unwrap());
    assert_eq!(lookup(documentation).expect("the lookup"), None);
}
