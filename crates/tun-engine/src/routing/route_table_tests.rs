use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT};

use super::*;
use crate::gateway::from_sockaddr_inet;

fn op(luid: u64, destination: &str, next_hop: Option<&str>) -> RouteOp {
    RouteOp {
        luid,
        destination: destination.parse().expect("literal"),
        next_hop: next_hop.map(|hop| hop.parse().expect("literal")),
    }
}

// The row =============================================================================================================

/// The row names the route by the op's LUID, prefix and next hop, an on-link route by the unspecified address of its
/// own family.
#[skuld::test]
fn the_row_names_the_route_by_its_luid_prefix_and_next_hop() {
    let cases = [
        (
            op(10, "0.0.0.0/1", None),
            AF_INET,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            1,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ),
        (
            op(6, "1.2.3.4/32", Some("192.168.1.1")),
            AF_INET,
            "1.2.3.4".parse().unwrap(),
            32,
            "192.168.1.1".parse().unwrap(),
        ),
        (
            op(10, "8000::/1", None),
            AF_INET6,
            "8000::".parse().unwrap(),
            1,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ),
        (
            op(6, "2001:db8::1/128", None),
            AF_INET6,
            "2001:db8::1".parse().unwrap(),
            128,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ),
    ];
    for (op, family, prefix, prefix_len, next_hop) in cases {
        let row = row(&op);
        // SAFETY: `NET_LUID_LH` is a union whose `.Value` is its u64 representation, and `si_family` is readable
        // from every variant of `SOCKADDR_INET`.
        let (luid, prefix_family, hop_family) = unsafe {
            (
                row.InterfaceLuid.Value,
                row.DestinationPrefix.Prefix.si_family,
                row.NextHop.si_family,
            )
        };
        assert_eq!(luid, op.luid, "{op:?}: the interface");
        assert_eq!(prefix_family, family, "{op:?}: the prefix's family");
        assert_eq!(from_sockaddr_inet(&row.DestinationPrefix.Prefix), prefix, "{op:?}");
        assert_eq!(row.DestinationPrefix.PrefixLength, prefix_len, "{op:?}");
        assert_eq!(hop_family, family, "{op:?}: the next hop's family is the route's");
        assert_eq!(from_sockaddr_inet(&row.NextHop), next_hop, "{op:?}: the next hop");
    }
}

/// What a route has besides its key: a static route, not advertised, with a legal metric, valid forever.
#[skuld::test]
fn the_row_is_a_static_route_that_is_not_advertised() {
    let row = row(&op(10, "0.0.0.0/1", None));
    assert_eq!(row.Protocol, MIB_IPPROTO_NETMGMT);
    assert!(!row.Publish, "a client's route is not advertised");
    assert_eq!(row.Metric, METRIC);
    assert_eq!(row.ValidLifetime, u32::MAX, "valid forever");
    assert_eq!(row.InterfaceIndex, 0, "the interface is named by its LUID alone");
}

// The deletion ========================================================================================================

#[skuld::test]
fn a_deletion_is_judged_by_its_status() {
    let cases = [
        (NO_ERROR, Deletion::Deleted, Ok(())),
        (ERROR_NOT_FOUND, Deletion::NotFound, Ok(())),
        (
            ERROR_ACCESS_DENIED,
            Deletion::Failed(ERROR_ACCESS_DENIED),
            Err(ERROR_ACCESS_DENIED),
        ),
        (
            ERROR_INVALID_PARAMETER,
            Deletion::Failed(ERROR_INVALID_PARAMETER),
            Err(ERROR_INVALID_PARAMETER),
        ),
    ];
    for (status, deletion, confirmed) in cases {
        assert_eq!(Deletion::of(status), deletion, "status {}", status.0);
        assert_eq!(deletion.confirmed(), confirmed, "{deletion:?}");
    }
}

// The addition ========================================================================================================

#[skuld::test]
fn an_addition_is_judged_by_its_status() {
    let cases = [
        (NO_ERROR, Ok(AddRouteOutcome::Added)),
        (ERROR_OBJECT_ALREADY_EXISTS, Ok(AddRouteOutcome::Present)),
        (ERROR_NOT_FOUND, Err(ERROR_NOT_FOUND)),
        (ERROR_ACCESS_DENIED, Err(ERROR_ACCESS_DENIED)),
    ];
    for (status, outcome) in cases {
        assert_eq!(addition(status), outcome, "status {}", status.0);
    }
}
