use std::net::IpAddr;

use super::{groups, Destinations, Family, LINK_MESSAGES};

const UDP: u8 = 17;
const ICMPV6: u8 = 58;

fn holds(destinations: Destinations, address: IpAddr) -> bool {
    match (destinations, address) {
        (Destinations::V4(nets), IpAddr::V4(address)) => nets.iter().any(|net| net.contains(&address)),
        (Destinations::V6(nets), IpAddr::V6(address)) => nets.iter().any(|net| net.contains(&address)),
        _ => false,
    }
}

#[skuld::test]
fn groups_are_multicast_and_the_broadcasts_of_loopback_and_no_address_of_one_computer() {
    let table = [
        ("224.0.0.0", true),
        ("239.255.255.255", true),
        ("223.255.255.255", false),
        ("240.0.0.0", false),
        ("255.255.255.255", true),
        ("255.255.255.254", false),
        ("127.255.255.255", true),
        ("127.0.0.1", false),
        ("192.168.1.255", false),
        ("ff02::fb", true),
        ("ff0e::1", true),
        ("fe80::1", false),
        ("2001:db8::1", false),
        ("::1", false),
    ];
    for (address, expected) in table {
        let address: IpAddr = address.parse().unwrap();
        assert_eq!(holds(groups(Family::of(address)), address), expected, "{address}");
    }
}

/// Whether a message of `protocol` from port `from` to port `to` of `address` is let out.
fn leaves(protocol: u8, from: u16, to: u16, address: &str) -> bool {
    let address: IpAddr = address.parse().unwrap();
    LINK_MESSAGES
        .iter()
        .filter(|m| (m.protocol, m.from, m.to) == (protocol, from, to))
        .any(|m| holds(m.destinations, address))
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
        for (kind, expected) in [(133, link), (135, neighbour), (136, neighbour), (143, link)] {
            assert_eq!(leaves(ICMPV6, kind, 0, address), expected, "type {kind} to {address}");
        }
    }
}

/// An address is asked for where any server of the link hears it, and nowhere else.
#[skuld::test]
fn a_dhcp_client_reaches_the_servers_of_its_link_only() {
    let table = [
        (68, 67, "255.255.255.255", true),
        (68, 67, "192.168.1.255", false),
        (68, 67, "192.168.1.1", false),
        (68, 67, "224.0.0.1", false),
        (68, 53, "255.255.255.255", false),
        (67, 68, "255.255.255.255", false),
        (546, 547, "ff02::1:2", true),
        (546, 547, "ff05::1:3", false),
        (546, 547, "fe80::1", false),
        (546, 53, "ff02::1:2", false),
        (547, 546, "ff02::1:2", false),
    ];
    for (from, to, address, expected) in table {
        assert_eq!(leaves(UDP, from, to, address), expected, "{from} to {address} {to}");
    }
}

/// What the packet block would stop over loopback, the permit before it lets through: they match a group alike.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_packet_permit_over_loopback_matches_every_group_that_the_packet_block_does() {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_CONDITION0;

    use super::platform::{loopback_to_a_group, to_a_group, Masks};
    use super::Stage;

    /// The condition's field and the address type that it compares it with.
    fn of(condition: &FWPM_FILTER_CONDITION0) -> (windows::core::GUID, u8) {
        // SAFETY: each condition compared here is one of `to_a_group`'s, which hold a `uint8`, or differs in its field.
        (condition.fieldKey, unsafe { condition.conditionValue.Anonymous.uint8 })
    }
    for family in Family::ALL {
        let mut masks = Masks::default();
        let permit = loopback_to_a_group(Stage::Packet, family, &mut masks);
        let (_by_the_interface, groups) = permit.split_first().unwrap();
        let (permitted, blocked): (Vec<_>, Vec<_>) =
            (groups.iter().map(of).collect(), to_a_group().iter().map(of).collect());
        assert_eq!(permitted, blocked, "{family:?}");
    }
}
