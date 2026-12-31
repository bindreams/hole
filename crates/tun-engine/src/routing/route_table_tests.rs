use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT};

use super::*;
use crate::gateway::from_sockaddr_inet;
use crate::routing::routing_tests::{V4_LOW, V6_HIGH};

fn key(luid: u64, destination: &str, next_hop: Option<&str>) -> RouteKey {
    RouteKey {
        luid,
        destination: destination.parse().expect("literal"),
        next_hop: next_hop.map(|hop| hop.parse().expect("literal")),
    }
}

// The row =============================================================================================================

/// An on-link route has the unspecified address of its own family for its next hop.
#[skuld::test]
fn the_row_names_the_route_by_its_luid_prefix_and_next_hop() {
    const NO_HOP_V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    const NO_HOP_V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let cases = [
        (key(10, "0.0.0.0/1", None), AF_INET, "0.0.0.0", 1, NO_HOP_V4),
        (
            key(6, "1.2.3.4/32", Some("192.168.1.1")),
            AF_INET,
            "1.2.3.4",
            32,
            "192.168.1.1".parse().unwrap(),
        ),
        (key(10, "8000::/1", None), AF_INET6, "8000::", 1, NO_HOP_V6),
        (key(6, "2001:db8::1/128", None), AF_INET6, "2001:db8::1", 128, NO_HOP_V6),
        (
            key(6, "2001:db8::1/128", Some("fe80::1")),
            AF_INET6,
            "2001:db8::1",
            128,
            "fe80::1".parse().unwrap(),
        ),
    ];
    for (key, family, prefix, prefix_len, next_hop) in cases {
        let row = row(&key);
        // SAFETY: `NET_LUID_LH` is a union whose `.Value` is its u64 representation, and `si_family` is readable
        // from every variant of `SOCKADDR_INET`.
        let (luid, prefix_family, hop_family) = unsafe {
            (
                row.InterfaceLuid.Value,
                row.DestinationPrefix.Prefix.si_family,
                row.NextHop.si_family,
            )
        };
        assert_eq!(luid, key.luid, "{key}: the interface");
        assert_eq!(row.InterfaceIndex, 0, "{key}: the interface is named by its LUID alone");
        assert_eq!(prefix_family, family, "{key}: the prefix's family");
        assert_eq!(
            from_sockaddr_inet(&row.DestinationPrefix.Prefix),
            prefix.parse::<IpAddr>().unwrap(),
            "{key}"
        );
        assert_eq!(row.DestinationPrefix.PrefixLength, prefix_len, "{key}");
        assert_eq!(hop_family, family, "{key}: the next hop's family");
        assert_eq!(from_sockaddr_inet(&row.NextHop), next_hop, "{key}: the next hop");
    }
}

#[skuld::test]
fn the_row_is_a_static_route_that_is_not_advertised_and_does_not_expire() {
    let row = row(&key(10, "0.0.0.0/1", None));
    assert_eq!(row.Protocol, MIB_IPPROTO_NETMGMT);
    assert!(!row.Publish);
    assert_eq!(row.ValidLifetime, u32::MAX);
}

// The deletion ========================================================================================================

#[skuld::test]
fn not_found_is_gone_and_other_statuses_are_not() {
    let cases = [
        (NO_ERROR, Ok(())),
        (ERROR_NOT_FOUND, Ok(())),
        (ERROR_ACCESS_DENIED, Err(Some(5))),
        (ERROR_INVALID_PARAMETER, Err(Some(87))),
    ];
    for (status, expected) in cases {
        let gone = DeleteOutcome::of(status).gone().map_err(|failure| match failure {
            CommandFailure::Call(e) => e.raw_os_error(),
            other => panic!("status {}: {other:?}", status.0),
        });
        assert_eq!(gone, expected, "status {}", status.0);
    }
}

/// An adapter's LUID can pass to another one once it is gone, so a split's is asked for its owner first. The bypass is
/// on the machine's own interface.
#[skuld::test]
fn a_split_is_deleted_only_from_holes_own_adapter() {
    let holes = GUID::from_u128(HOLE_ADAPTER_GUID);
    let anothers = GUID::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
    // (the route, who holds the LUID, whether the delete is made, what a delete that succeeds then reports)
    let cases = [
        (V4_LOW, Ok(Some(holes)), true, Ok(())),
        (V6_HIGH, Ok(Some(holes)), true, Ok(())),
        (V4_LOW, Ok(Some(anothers)), false, Ok(())),
        (V6_HIGH, Ok(Some(anothers)), false, Ok(())),
        (V4_LOW, Ok(None), false, Ok(())),
        (V4_LOW, Err(5), false, Err(Some(5))),
        (RouteId::ServerBypass, Ok(Some(anothers)), true, Ok(())),
    ];
    for (id, holder, deletes, expected) in cases {
        let key = key(10, "0.0.0.0/1", None);
        let mut deleted = Vec::new();
        let gone = delete_recorded_with(
            id,
            &key,
            |luid| {
                assert_eq!(luid, key.luid);
                holder.map_err(std::io::Error::from_raw_os_error)
            },
            |key| {
                deleted.push(key.clone());
                DeleteOutcome::Deleted
            },
        );
        let gone = gone.map_err(|failure| match failure {
            CommandFailure::Call(e) => e.raw_os_error(),
            other => panic!("{id:?}, {holder:?}: {other:?}"),
        });
        assert_eq!(gone, expected, "{id:?}, {holder:?}");
        let made = if deletes { vec![key.clone()] } else { Vec::new() };
        assert_eq!(deleted, made, "{id:?}, {holder:?}");
    }
}

#[skuld::test]
fn a_delete_from_holes_own_adapter_that_fails_is_not_gone() {
    let holes = GUID::from_u128(HOLE_ADAPTER_GUID);
    let gone = delete_recorded_with(
        V4_LOW,
        &key(10, "0.0.0.0/1", None),
        |_| Ok(Some(holes)),
        |_| DeleteOutcome::Failed(ERROR_ACCESS_DENIED),
    );
    assert!(matches!(gone, Err(CommandFailure::Call(_))), "{gone:?}");
}

// The addition ========================================================================================================

#[skuld::test]
fn a_bypass_that_exists_fails_the_install() {
    let outcome = CreateOutcome::of(ERROR_OBJECT_ALREADY_EXISTS).installed(RouteId::ServerBypass);
    assert!(matches!(outcome, Err(CommandFailure::AlreadyThere)), "{outcome:?}");
}

#[skuld::test]
fn a_split_that_exists_on_holes_own_adapter_is_holes() {
    for split in [V4_LOW, V6_HIGH] {
        let outcome = CreateOutcome::of(ERROR_OBJECT_ALREADY_EXISTS).installed(split);
        assert!(outcome.is_ok(), "{split:?}: {outcome:?}");
    }
}

#[skuld::test]
fn an_add_is_in_only_on_success() {
    for id in [V4_LOW, RouteId::ServerBypass] {
        let answered = |status| CreateOutcome::of(status).installed(id);
        assert!(answered(NO_ERROR).is_ok());
        let missing = answered(ERROR_NOT_FOUND);
        assert!(matches!(missing, Err(CommandFailure::NoInterface)), "{missing:?}");
        for (status, code) in [(ERROR_ACCESS_DENIED, 5), (ERROR_NOT_SUPPORTED, 50)] {
            match answered(status) {
                Err(CommandFailure::Call(e)) => assert_eq!(e.raw_os_error(), Some(code)),
                other => panic!("status {code}: {other:?}"),
            }
        }
    }
}
