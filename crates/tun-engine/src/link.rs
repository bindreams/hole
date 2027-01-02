//! The messages by which a computer gets and keeps its addresses and finds its neighbours and router on a link. A filter
//! set that blocks all else must let them out.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

/// The addresses by which a program reaches several over loopback and that the connect layer does not take for loopback's:
/// multicast (RFC 5771, 3; RFC 4291, 2.7) and, for IPv4, the limited broadcast. Loopback's own broadcast address is
/// listed with them. By address, because a condition on the broadcast type does not match the limited broadcast at that
/// layer.
pub const fn groups(family: Family) -> Destinations {
    const V4: &[Ipv4Net] = &[
        Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
        Ipv4Net::new_assert(Ipv4Addr::BROADCAST, 32),
        Ipv4Net::new_assert(Ipv4Addr::new(127, 255, 255, 255), 32),
    ];
    const V6: &[Ipv6Net] = &[Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8)];
    match family {
        Family::V4 => Destinations::V4(V4),
        Family::V6 => Destinations::V6(V6),
    }
}

/// All_DHCP_Relay_Agents_and_Servers (RFC 8415, 7.1).
const DHCPV6_SERVERS: &[Ipv6Net] = &[Ipv6Net::new_assert(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2), 128)];

const BROADCAST: &[Ipv4Net] = &[Ipv4Net::new_assert(Ipv4Addr::BROADCAST, 32)];

/// An IP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const ALL: [Self; 2] = [Self::V4, Self::V6];

    pub const fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// Where a message can go: to an address in any of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destinations {
    V4(&'static [Ipv4Net]),
    V6(&'static [Ipv6Net]),
}

/// Which message of the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    RouterSolicitation,
    NeighbourSolicitation,
    NeighbourAdvertisement,
    ListenerReport,
    Dhcpv6,
    Dhcpv4,
}

/// One kind of message, by what the firewall can match of it. It sees no hop limit, the 255 that keeps most of these on
/// the link, so the destination has to where it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkMessage {
    pub kind: MessageKind,
    /// IANA protocol number.
    pub protocol: u8,
    /// The port it leaves from, for ICMPv6 its type.
    pub from: u16,
    /// The port it goes to, for ICMPv6 its code.
    pub to: u16,
    pub destinations: Destinations,
}

impl LinkMessage {
    /// An ICMPv6 message of type `icmp_type`. All those here have the code 0.
    const fn icmpv6(kind: MessageKind, icmp_type: u16, destinations: &'static [Ipv6Net]) -> Self {
        Self {
            kind,
            protocol: ICMPV6,
            from: icmp_type,
            to: 0,
            destinations: Destinations::V6(destinations),
        }
    }

    pub const fn family(&self) -> Family {
        match self.destinations {
            Destinations::V4(_) => Family::V4,
            Destinations::V6(_) => Family::V6,
        }
    }
}

/// Every message that is let out.
pub const LINK_MESSAGES: &[LinkMessage] = &[
    // Router solicitation (RFC 4861, 4.1): the answer holds the default route and the prefix of the addresses.
    LinkMessage::icmpv6(MessageKind::RouterSolicitation, 133, LINK_SCOPE),
    // Neighbour solicitation and advertisement (RFC 4861, 4.3 and 4.4).
    LinkMessage::icmpv6(MessageKind::NeighbourSolicitation, 135, NEIGHBOURS),
    LinkMessage::icmpv6(MessageKind::NeighbourAdvertisement, 136, NEIGHBOURS),
    // Version 2 multicast listener report (RFC 3810, 5.2): a switch may forward solicitations only to who reported.
    LinkMessage::icmpv6(MessageKind::ListenerReport, 143, LINK_SCOPE),
    // DHCPv6, client to server (RFC 8415, 7).
    LinkMessage {
        kind: MessageKind::Dhcpv6,
        protocol: UDP,
        from: 546,
        to: 547,
        destinations: Destinations::V6(DHCPV6_SERVERS),
    },
    // DHCPv4, client to server (RFC 2131, 4.1 and 4.4.5). A renewal goes to the server's own address first, and is
    // broadcast before the lease ends if no answer came.
    LinkMessage {
        kind: MessageKind::Dhcpv4,
        protocol: UDP,
        from: 68,
        to: 67,
        destinations: Destinations::V4(BROADCAST),
    },
];

/// The Windows Filtering Platform layer a filter is installed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    /// Inbound accept side (`ALE_AUTH_RECV_ACCEPT`). A loopback connect is authorized here as well as at CONNECT.
    RecvAcceptV4,
    RecvAcceptV6,
    /// Every outgoing packet with a transport header (`OUTBOUND_TRANSPORT`).
    PacketV4,
    PacketV6,
}

impl Layer {
    pub const fn connect(family: Family) -> Self {
        match family {
            Family::V4 => Self::ConnectV4,
            Family::V6 => Self::ConnectV6,
        }
    }

    pub const fn recv_accept(family: Family) -> Self {
        match family {
            Family::V4 => Self::RecvAcceptV4,
            Family::V6 => Self::RecvAcceptV6,
        }
    }

    pub const fn packet(family: Family) -> Self {
        match family {
            Family::V4 => Self::PacketV4,
            Family::V6 => Self::PacketV6,
        }
    }
}

/// What a matching filter does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

/// Where on its way out a message is filtered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Connect,
    Packet,
}

/// What a filter of [`entries`] matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    /// To a group by the loopback interface: at the connect layer to any of [`groups`], and for a packet to whatever
    /// [`Self::Group`] matches, so that this permits all that the block behind it would stop there. Unicast over loopback is matched by its flag and address, and is
    /// none of this. Unicast to an adapter's own address has the flag alone: in a Windows 11 VM, TCP and UDP to the IPv4,
    /// the routable and the link-local IPv6 ones passed both sets, from elevated programs and from others.
    LoopbackGroup(Stage, Family),
    /// A packet to a multicast or broadcast address.
    Group,
    Message(LinkMessage),
}

/// One filter of [`entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub family: Family,
    pub stage: Stage,
    pub action: Action,
    pub condition: Condition,
}

impl Entry {
    pub const fn layer(&self) -> Layer {
        match self.stage {
            Stage::Connect => Layer::connect(self.family),
            Stage::Packet => Layer::packet(self.family),
        }
    }
}

/// The filters that a set which blocks all connects of `family` needs beside that block: they permit multicast and
/// broadcast over loopback and the messages of the link, and no other multicast or broadcast behind these. The connect
/// layer answers once for all that a socket sends to such addresses within a few seconds, so after a permitted one any
/// other from the same port would pass. Hence the second block and the second permits, packet by packet.
pub fn entries(family: Family) -> Vec<Entry> {
    let entry = |stage, action, condition| Entry {
        family,
        stage,
        action,
        condition,
    };
    let mut entries = vec![
        entry(
            Stage::Connect,
            Action::Permit,
            Condition::LoopbackGroup(Stage::Connect, family),
        ),
        entry(
            Stage::Packet,
            Action::Permit,
            Condition::LoopbackGroup(Stage::Packet, family),
        ),
        entry(Stage::Packet, Action::Block, Condition::Group),
    ];
    for message in LINK_MESSAGES.iter().filter(|message| message.family() == family) {
        for stage in [Stage::Connect, Stage::Packet] {
            entries.push(entry(stage, Action::Permit, Condition::Message(*message)));
        }
    }
    entries
}

#[cfg(target_os = "windows")]
#[path = "link/windows.rs"]
pub(crate) mod platform;

#[cfg(test)]
#[path = "link_tests.rs"]
mod link_tests;
#[cfg(all(test, target_os = "windows"))]
#[path = "link/privileged_tests.rs"]
mod privileged_tests;
