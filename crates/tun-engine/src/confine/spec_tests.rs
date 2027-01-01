use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

const TUN_LUID: u64 = 0x1234_5678_9abc_def0;
const SERVER_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

#[skuld::test]
fn spec_permits_dns_only_on_the_named_interface() {
    let spec = dns(TUN_LUID, SERVER_V4);

    let on_interface_permits: Vec<&FilterSpec> = spec
        .filters
        .iter()
        .filter(|f| matches!(f.condition, Condition::OnInterface { .. }))
        .collect();

    // 2 families x 2 protocols.
    assert_eq!(on_interface_permits.len(), 4);
    for f in on_interface_permits {
        assert_eq!(f.action, Action::Permit);
        let Condition::OnInterface { luid, remote_port, .. } = f.condition else {
            unreachable!()
        };
        assert_eq!(luid, TUN_LUID);
        assert_eq!(remote_port, DNS_PORT);
    }
}

#[skuld::test]
fn spec_blocks_both_families_and_both_l4() {
    let spec = dns(TUN_LUID, SERVER_V4);

    let blocks: Vec<&FilterSpec> = spec.filters.iter().filter(|f| f.action == Action::Block).collect();
    assert_eq!(blocks.len(), 4, "expected exactly one block per (family, l4) pair");

    let mut seen: Vec<(Layer, L4)> = Vec::new();
    for f in &blocks {
        let Condition::AnyTo { l4, remote_port } = f.condition else {
            panic!("every Block filter must carry Condition::AnyTo, got {:?}", f.condition);
        };
        assert_eq!(remote_port, DNS_PORT);
        seen.push((f.layer, l4));
    }
    for layer in [Layer::ConnectV4, Layer::ConnectV6] {
        for l4 in [L4::Udp, L4::Tcp] {
            assert!(
                seen.contains(&(layer, l4)),
                "missing block for {layer:?}/{l4:?}; got {seen:?}"
            );
        }
    }
}

#[skuld::test]
fn spec_permits_outrank_blocks() {
    // A compile-time invariant, not a runtime comparison — clippy flags
    // asserting on two `const`s as dead weight; `const { }` makes the
    // check happen at compile time instead, which is what it actually is.
    const { assert!(PERMIT_WEIGHT > BLOCK_WEIGHT) };
}

#[skuld::test]
fn spec_blocks_only_port_53() {
    let spec = dns(TUN_LUID, SERVER_V4);
    for f in spec.filters.iter().filter(|f| f.action == Action::Block) {
        let Condition::AnyTo { remote_port, .. } = f.condition else {
            panic!("Block filter with non-AnyTo condition: {:?}", f.condition);
        };
        assert_eq!(remote_port, 53);
    }
}

#[skuld::test]
fn spec_permits_the_server_ip_on_any_port() {
    let spec = dns(TUN_LUID, SERVER_V4);
    let server_permits: Vec<&FilterSpec> = spec
        .filters
        .iter()
        .filter(|f| matches!(f.condition, Condition::RemoteIp(_)))
        .collect();
    assert_eq!(server_permits.len(), 1);
    let f = server_permits[0];
    assert_eq!(f.action, Action::Permit);
    assert_eq!(f.weight, PERMIT_WEIGHT);
    assert_eq!(f.condition, Condition::RemoteIp(SERVER_V4));
    assert_eq!(f.layer, Layer::ConnectV4);
}

#[skuld::test]
fn spec_permits_the_server_ip_v6_on_its_own_layer() {
    let server_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    let spec = dns(TUN_LUID, server_v6);
    let server_permits: Vec<&FilterSpec> = spec
        .filters
        .iter()
        .filter(|f| matches!(f.condition, Condition::RemoteIp(_)))
        .collect();
    assert_eq!(server_permits.len(), 1);
    assert_eq!(server_permits[0].layer, Layer::ConnectV6);
}

/// Every other `Condition` variant gets a structural test; this is
/// `LoopbackNet`'s: count, action, weight, port, and that the address
/// matches the family's loopback constant per layer.
#[skuld::test]
fn spec_permits_loopback_dns_per_family() {
    let spec = dns(TUN_LUID, SERVER_V4);
    let loopback_permits: Vec<&FilterSpec> = spec
        .filters
        .iter()
        .filter(|f| matches!(f.condition, Condition::LoopbackNet { .. }))
        .collect();

    // 2 families x 2 protocols.
    assert_eq!(loopback_permits.len(), 4);
    for f in &loopback_permits {
        assert_eq!(f.action, Action::Permit);
        assert_eq!(f.weight, PERMIT_WEIGHT);
        let Condition::LoopbackNet { addr, remote_port, .. } = f.condition else {
            unreachable!()
        };
        assert_eq!(remote_port, DNS_PORT);
        let expected_addr = match f.layer {
            Layer::ConnectV4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Layer::ConnectV6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
            Layer::PacketV6 => panic!("no DNS filter is for packets"),
        };
        assert_eq!(
            addr, expected_addr,
            "loopback address must match its own layer's family"
        );
    }
    for layer in [Layer::ConnectV4, Layer::ConnectV6] {
        for l4 in [L4::Udp, L4::Tcp] {
            assert!(
                loopback_permits.iter().any(|f| f.layer == layer
                    && matches!(f.condition, Condition::LoopbackNet { l4: c_l4, .. } if c_l4 == l4)),
                "missing loopback permit for {layer:?}/{l4:?}"
            );
        }
    }
}

/// What the IPv6 confinement to `server` does, in its filters' order.
fn ipv6_filters(server: IpAddr) -> Vec<(Layer, Action, Condition)> {
    ipv6(server)
        .filters
        .into_iter()
        .map(|f| {
            assert_eq!(f.weight > BLOCK_WEIGHT, f.action == Action::Permit, "{}", f.name);
            (f.layer, f.action, f.condition)
        })
        .collect()
}

#[skuld::test]
fn the_ipv6_confinement_blocks_all_ipv6_but_loopback_the_link_and_the_server() {
    use Action::{Block, Permit};
    use Layer::{ConnectV6, PacketV6};
    let server: IpAddr = "2001:db8::1".parse().unwrap();
    let link = LINK_MESSAGES
        .iter()
        .flat_map(|m| [ConnectV6, PacketV6].map(|layer| (layer, Permit, Condition::Link(*m))));
    let to_an_ipv4_server: Vec<_> = [
        (ConnectV6, Permit, Condition::LoopbackFlag),
        (ConnectV6, Permit, Condition::RemoteIp(Ipv6Addr::LOCALHOST.into())),
        (ConnectV6, Block, Condition::Any),
        (PacketV6, Permit, Condition::LoopbackFlag),
        (PacketV6, Block, Condition::Multicast),
    ]
    .into_iter()
    .chain(link)
    .collect();
    let mut to_an_ipv6_server = to_an_ipv4_server.clone();
    to_an_ipv6_server.push((ConnectV6, Permit, Condition::RemoteIp(server)));

    assert_eq!(ipv6_filters(SERVER_V4), to_an_ipv4_server);
    assert_eq!(ipv6_filters(server), to_an_ipv6_server);
}

/// A neighbour, such as a router with an address set by hand, is asked for at any of its addresses.
#[skuld::test]
fn a_neighbour_is_found_at_any_of_its_addresses_and_the_rest_stays_on_the_link() {
    // (destination, neighbour messages go there, router solicitations and listener reports go there)
    let table = [
        ("fe80::1", true, true),
        ("ff02::1:ff00:1", true, true),
        ("2001:db8:1::1", true, false),
        ("fd00::1", true, false),
        ("ff05::2", false, false),
        ("ff0e::1", false, false),
    ];
    for (address, neighbour, link) in table {
        let address: Ipv6Addr = address.parse().unwrap();
        for (kind, expected) in [(133, link), (135, neighbour), (136, neighbour), (143, link)] {
            let leaves = LINK_MESSAGES
                .iter()
                .any(|m| (m.protocol, m.from) == (58, kind) && m.destinations.iter().any(|net| net.contains(&address)));
            assert_eq!(leaves, expected, "type {kind} to {address}");
        }
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn spec_guids_are_disjoint_from_the_cover_guids() {
    use crate::routing::failclosed::platform::{
        FILTER_GUIDS, LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS, LOCKDOWN_FILTER_GUIDS, PROVIDER_GUID as COVER_PROVIDER_GUID,
        SUBLAYER_GUID as COVER_SUBLAYER_GUID,
    };

    let confinements = [
        DNS_PROVIDER_GUID,
        DNS_SUBLAYER_GUID,
        IPV6_PROVIDER_GUID,
        IPV6_SUBLAYER_GUID,
    ]
    .map(|guid| windows::core::GUID::from_u128(guid.0));
    let covers: Vec<windows::core::GUID> = FILTER_GUIDS
        .iter()
        .chain(LOCKDOWN_FILTER_GUIDS.iter())
        // The boot-time twins are fixed GUIDs swept by the same by-key deletes
        // as the rest of the lockdown set, so a collision here has the same
        // consequence — this array belongs in the chain for the same reason
        // `LOCKDOWN_FILTER_GUIDS` does.
        .chain(LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS.iter())
        .chain([COVER_PROVIDER_GUID, COVER_SUBLAYER_GUID].iter())
        .copied()
        .collect();
    for (i, guid) in confinements.iter().enumerate() {
        assert!(!covers.contains(guid), "{guid:?} is a cover's");
        assert!(!confinements[..i].contains(guid), "{guid:?} is another confinement's");
    }
}
