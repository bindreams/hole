//! Pure data description of the confinements' filter sets. No FFI, so
//! it compiles and is fully testable on every target. The platform `windows`
//! module is the only place that turns this into live WFP objects.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::link::{Destinations, LinkMessage, LINK_MESSAGES};

/// The one port the DNS confinement ever names in a `Block` filter. See
/// `Condition::RemoteIp` for the permit that is deliberately port-agnostic
/// instead.
pub const DNS_PORT: u16 = 53;

/// A plain 128-bit GUID value, independent of the `windows` crate's
/// `windows::core::GUID` (which only exists on Windows) — keeps this module
/// compilable on every target. The platform `windows` module converts
/// to/from `windows::core::GUID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid(pub u128);

/// The DNS confinement's provider and sublayer GUIDs, minted for it alone and
/// disjoint from every fixed-GUID array the fail-closed covers sweep by key
/// (`crate::routing::failclosed::windows`), so a cover's sweep cannot delete
/// a confinement's filters, or the reverse. The IPv6 confinement has its own,
/// because both can be engaged at once and each adds its objects.
/// `spec_guids_are_disjoint_from_the_cover_guids` pins this; a new cover GUID
/// array must be added to that test. Individual filters carry no fixed GUID:
/// a dynamic session needs none.
pub const DNS_PROVIDER_GUID: Guid = Guid(0x8f1c6a2e_3d47_4b1a_9e02_7c5f3a1b6d40);
/// See [`DNS_PROVIDER_GUID`].
pub const DNS_SUBLAYER_GUID: Guid = Guid(0x1b9d4e73_6a52_4c8f_b310_2e6d9a4c7f81);
/// See [`DNS_PROVIDER_GUID`].
pub const IPV6_PROVIDER_GUID: Guid = Guid(0xe67754e7_57ce_4bb1_980d_f02da4a94ebb);
/// See [`DNS_PROVIDER_GUID`].
pub const IPV6_SUBLAYER_GUID: Guid = Guid(0xc06f7ac1_b9db_4acb_bb50_15d30853707e);

/// The transport protocols a filter matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4 {
    Udp,
    Tcp,
}

/// The WFP connect layer a filter is installed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    /// Every outgoing packet with a transport header. The connect layers answer once for all that a socket sends to
    /// multicast addresses within a few seconds.
    PacketV6,
}

/// What a matching filter does with the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// Match the local interface by LUID, protocol, and remote port — the
    /// positive half: DNS is allowed to leave over `hole-tun` itself.
    OnInterface { luid: u64, l4: L4, remote_port: u16 },
    /// Match the loopback network range (127.0.0.0/8 for v4, ::1/128 for
    /// v6 — `addr`'s family selects which), protocol, and remote port. A
    /// local stub resolver (dnscrypt-proxy, Acrylic, a local Pi-hole) is
    /// permitted to receive queries; ITS own upstream query is still
    /// confined by the same rule, so this opens nothing.
    LoopbackNet { addr: IpAddr, l4: L4, remote_port: u16 },
    /// Match the WFP loopback flag.
    LoopbackFlag,
    /// Match one remote address, on ANY port. For the Shadowsocks server the
    /// missing port condition is deliberate: `server_port` has no validation
    /// forbidding 53 (a standard censorship-evasion configuration), and
    /// without this permit a confinement would block the tunnel's own
    /// handshake.
    RemoteIp(IpAddr),
    /// No local-interface / address condition — protocol + remote port
    /// only. The block-all-else half.
    AnyTo { l4: L4, remote_port: u16 },
    /// Match one kind of message of the link.
    Link(LinkMessage),
    /// Match every multicast and broadcast address.
    Group,
    /// Everything at the filter's layer.
    Any,
}

/// One filter of a confinement.
#[derive(Debug, Clone)]
pub struct FilterSpec {
    pub name: &'static str,
    pub layer: Layer,
    pub action: Action,
    pub condition: Condition,
    pub weight: u8,
}

/// A whole confinement: its provider, sublayer and filters.
#[derive(Debug, Clone)]
pub struct ConfineSpec {
    /// What a person who lists the firewall's objects reads.
    pub name: &'static str,
    pub provider: Guid,
    pub sublayer: Guid,
    pub filters: Vec<FilterSpec>,
}

/// Weight for every `Permit` filter. Higher than [`BLOCK_WEIGHT`] so a permit
/// outranks the block-all within a confinement's own sublayer.
pub const PERMIT_WEIGHT: u8 = 15;
/// Weight for every `Block` filter.
pub const BLOCK_WEIGHT: u8 = 0;

/// Build the DNS-egress confinement: permit UDP+TCP/53 on `tun_luid` and on
/// loopback, permit the Shadowsocks server on any port, block UDP+TCP/53
/// everywhere else. Pure: no FFI; `windows::engage` submits it in one
/// transaction inside a dynamic (process-scoped) FWPM session.
pub fn dns(tun_luid: u64, server_ip: IpAddr) -> ConfineSpec {
    let mut filters = Vec::with_capacity(13);

    for l4 in [L4::Udp, L4::Tcp] {
        for (layer, loopback_addr) in [
            (Layer::ConnectV4, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            (Layer::ConnectV6, IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            filters.push(FilterSpec {
                name: "dns-confine-tun-permit",
                layer,
                action: Action::Permit,
                condition: Condition::OnInterface {
                    luid: tun_luid,
                    l4,
                    remote_port: DNS_PORT,
                },
                weight: PERMIT_WEIGHT,
            });
            filters.push(FilterSpec {
                name: "dns-confine-loopback-permit",
                layer,
                action: Action::Permit,
                condition: Condition::LoopbackNet {
                    addr: loopback_addr,
                    l4,
                    remote_port: DNS_PORT,
                },
                weight: PERMIT_WEIGHT,
            });
            filters.push(FilterSpec {
                name: "dns-confine-block",
                layer,
                action: Action::Block,
                condition: Condition::AnyTo {
                    l4,
                    remote_port: DNS_PORT,
                },
                weight: BLOCK_WEIGHT,
            });
        }
    }

    let server_layer = match server_ip {
        IpAddr::V4(_) => Layer::ConnectV4,
        IpAddr::V6(_) => Layer::ConnectV6,
    };
    filters.push(FilterSpec {
        name: "dns-confine-server-permit",
        layer: server_layer,
        action: Action::Permit,
        condition: Condition::RemoteIp(server_ip),
        weight: PERMIT_WEIGHT,
    });

    ConfineSpec {
        name: "Hole DNS-egress confinement",
        provider: DNS_PROVIDER_GUID,
        sublayer: DNS_SUBLAYER_GUID,
        filters,
    }
}

/// Build the IPv6 confinement: permit IPv6 on loopback, the
/// [`LINK_MESSAGES`], and an IPv6 Shadowsocks server on any port, block every
/// other IPv6 connect. IPv4 is untouched.
pub fn ipv6(server_ip: IpAddr) -> ConfineSpec {
    let permit_at = |layer, name, condition| FilterSpec {
        name,
        layer,
        action: Action::Permit,
        condition,
        weight: PERMIT_WEIGHT,
    };
    let permit = |name, condition| permit_at(Layer::ConnectV6, name, condition);
    let mut filters = vec![
        permit("ipv6-confine-loopback-flag-permit", Condition::LoopbackFlag),
        // The flag is not reliably set at ALE_AUTH_CONNECT in every elevated
        // environment, so the address is matched too.
        permit(
            "ipv6-confine-loopback-permit",
            Condition::RemoteIp(Ipv6Addr::LOCALHOST.into()),
        ),
        FilterSpec {
            name: "ipv6-confine-block",
            layer: Layer::ConnectV6,
            action: Action::Block,
            condition: Condition::Any,
            weight: BLOCK_WEIGHT,
        },
        // Behind a multicast message that a permit below lets out, any other from the same port would pass.
        permit_at(
            Layer::PacketV6,
            "ipv6-confine-loopback-multicast-permit",
            Condition::LoopbackFlag,
        ),
        FilterSpec {
            name: "ipv6-confine-multicast-block",
            layer: Layer::PacketV6,
            action: Action::Block,
            condition: Condition::Group,
            weight: BLOCK_WEIGHT,
        },
    ];
    for message in LINK_MESSAGES {
        // IPv4 is not blocked here.
        if let Destinations::V4(_) = message.destinations {
            continue;
        }
        for layer in [Layer::ConnectV6, Layer::PacketV6] {
            filters.push(permit_at(layer, "ipv6-confine-link-permit", Condition::Link(*message)));
        }
    }
    if server_ip.is_ipv6() {
        filters.push(permit("ipv6-confine-server-permit", Condition::RemoteIp(server_ip)));
    }

    ConfineSpec {
        name: "Hole IPv6 confinement",
        provider: IPV6_PROVIDER_GUID,
        sublayer: IPV6_SUBLAYER_GUID,
        filters,
    }
}

#[cfg(test)]
#[path = "spec_tests.rs"]
mod spec_tests;
