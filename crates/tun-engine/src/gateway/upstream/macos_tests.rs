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

/// The real kernel, on routes every Mac has.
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
