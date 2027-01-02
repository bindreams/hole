//! The messages by which a computer finds its neighbours and its router on a link and keeps its own addresses there. A
//! filter set that blocks all else must let them out. Without them a server on the local network, or the router to one,
//! is out of reach once its neighbour entry is gone, and a short loss of the link takes the computer's IPv6 with it.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};

/// IANA protocol numbers.
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// Link-local unicast and multicast (RFC 4291, 2.5.6 and 2.7): no router forwards what goes there.
const LINK_LOCAL: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
const LINK_MULTICAST: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16);
const LINK_SCOPE: &[Ipv6Net] = &[LINK_LOCAL, LINK_MULTICAST];

/// The addresses that a neighbour can have: link-local, global (RFC 4291, 2.5.4) and unique local (RFC 4193), and the
/// link's multicast. A router is asked for at the address that its route names, which can be any of these.
const NEIGHBOURS: &[Ipv6Net] = &[
    LINK_LOCAL,
    LINK_MULTICAST,
    Ipv6Net::new_assert(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3),
    Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
];

/// All_DHCP_Relay_Agents_and_Servers (RFC 8415, 7.1).
const DHCPV6_SERVERS: &[Ipv6Net] = &[Ipv6Net::new_assert(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2), 128)];

const BROADCAST: &[Ipv4Net] = &[Ipv4Net::new_assert(Ipv4Addr::BROADCAST, 32)];

/// Where a message can go: to an address in any of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destinations {
    V4(&'static [Ipv4Net]),
    V6(&'static [Ipv6Net]),
}

/// One kind of message, by what the firewall can match of it. It sees no hop limit, the 255 that keeps most of these on
/// the link, so the destination has to where it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkMessage {
    /// IANA protocol number.
    pub protocol: u8,
    /// The port it leaves from, for ICMPv6 its type.
    pub from: u16,
    /// The port it goes to, for ICMPv6 its code.
    pub to: u16,
    pub destinations: Destinations,
}

impl LinkMessage {
    /// An ICMPv6 message of type `kind`. All those here have the code 0.
    const fn icmpv6(kind: u16, destinations: &'static [Ipv6Net]) -> Self {
        Self {
            protocol: ICMPV6,
            from: kind,
            to: 0,
            destinations: Destinations::V6(destinations),
        }
    }
}

/// Every kind that is let out. The keys of the standing cover's filters go by the place in this list
/// (`routing::failclosed`): a new entry goes at the end, and none is changed or moved.
pub const LINK_MESSAGES: &[LinkMessage] = &[
    // Router solicitation (RFC 4861, 4.1): the answer holds the default route and the prefix of the addresses.
    LinkMessage::icmpv6(133, LINK_SCOPE),
    // Neighbour solicitation and advertisement (RFC 4861, 4.3 and 4.4).
    LinkMessage::icmpv6(135, NEIGHBOURS),
    LinkMessage::icmpv6(136, NEIGHBOURS),
    // Version 2 multicast listener report (RFC 3810, 5.2): a switch may forward solicitations only to who reported.
    LinkMessage::icmpv6(143, LINK_SCOPE),
    // DHCPv6, client to server (RFC 8415, 7).
    LinkMessage {
        protocol: UDP,
        from: 546,
        to: 547,
        destinations: Destinations::V6(DHCPV6_SERVERS),
    },
    // DHCPv4, client to server (RFC 2131, 4.1 and 4.4.5). A renewal goes to the server's own address first, and is
    // broadcast before the lease ends if no answer came.
    LinkMessage {
        protocol: UDP,
        from: 68,
        to: 67,
        destinations: Destinations::V4(BROADCAST),
    },
];

#[cfg(target_os = "windows")]
#[path = "link/windows.rs"]
pub(crate) mod platform;

#[cfg(test)]
#[path = "link_tests.rs"]
mod link_tests;
#[cfg(all(test, target_os = "windows"))]
#[path = "link/privileged_tests.rs"]
mod privileged_tests;
