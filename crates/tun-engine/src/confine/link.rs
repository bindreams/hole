//! The messages by which a computer finds its neighbours on a link. A filter set that blocks all else must let them out:
//! without them a server on the local network, or the router to one, is out of reach once its neighbour entry is gone.

use std::net::Ipv6Addr;

/// IANA protocol number of ICMPv6.
const ICMPV6: u8 = 58;

/// One kind of message, by what the firewall can match of it. It sees no hop limit, the 255 that keeps these on the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkMessage {
    /// IANA protocol number.
    pub protocol: u8,
    /// The port it leaves from, for ICMPv6 its type.
    pub from: u16,
    /// The port it goes to, for ICMPv6 its code.
    pub to: u16,
    /// The one address it goes to. `None`: it can go to any.
    pub address: Option<Ipv6Addr>,
}

impl LinkMessage {
    pub const fn new(protocol: u8, from: u16, to: u16, address: Option<Ipv6Addr>) -> Self {
        Self {
            protocol,
            from,
            to,
            address,
        }
    }
}

/// Every kind that a filter set blocking IPv6 lets out.
pub const LINK_MESSAGES: &[LinkMessage] = &[
    // Neighbour solicitation. It goes to the multicast group of the address it asks for, or to a known neighbour.
    LinkMessage::new(ICMPV6, 135, 0, None),
];
