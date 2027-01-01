use std::net::{Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED,
};

use super::*;

/// Any failure but those for a missing row says nothing about the row.
#[skuld::test]
fn a_missing_row_is_an_answer_and_any_other_failure_is_an_error() {
    let cases = [
        ("success", ERROR_SUCCESS, Ok(true)),
        ("no row for this LUID", ERROR_NOT_FOUND, Ok(false)),
        ("Windows runs without the family", ERROR_NOT_SUPPORTED, Ok(false)),
        ("no interface at this index", ERROR_FILE_NOT_FOUND, Ok(false)),
        ("a refused read", ERROR_ACCESS_DENIED, Err(ERROR_ACCESS_DENIED)),
        ("a bad key", ERROR_INVALID_PARAMETER, Err(ERROR_INVALID_PARAMETER)),
    ];
    for (what, status, expected) in cases {
        assert_eq!(row_found(status), expected, "{what}");
    }
}

/// The real lookups, by LUID and by index. They find no row, so nothing is set.
#[skuld::test]
fn an_interface_that_is_not_there_has_no_row() {
    // Interface type 0, which this LUID names, is reserved.
    const NOBODYS_LUID: u64 = 1;
    const NOBODYS_INDEX: u32 = u32::MAX;
    for family in [Family::V4, Family::V6] {
        let row = interface_row(NOBODYS_LUID, family.address_family()).unwrap();
        assert!(row.is_none(), "{family:?}");
        let outcome = set_interface_metric(NOBODYS_LUID, TUNNEL_INTERFACE_METRIC, family).unwrap();
        assert_eq!(outcome, MetricOutcome::NoInterfaceRow, "{family:?}");
        let by_index = MIB_IPINTERFACE_ROW {
            Family: family.address_family(),
            InterfaceIndex: NOBODYS_INDEX,
            ..Default::default()
        };
        assert!(read_row(by_index).unwrap().is_none(), "{family:?}");
        let mtu = interface_mtu(NOBODYS_INDEX, family).map_err(|e| e.kind());
        assert_eq!(mtu, Err(io::ErrorKind::NotFound), "{family:?}");
    }
}

#[skuld::test]
fn tunnel_metric_is_the_minimum() {
    assert_eq!(
        TUNNEL_INTERFACE_METRIC, 1,
        "the tunnel's metric must be the minimum possible value"
    );
}

/// The kernel enforces the smallest of the interface's MTU and every path MTU it holds for the destination on that
/// interface from the query's source. An entry on another interface, from another source, or below the family's minimum
/// MTU does not apply.
#[skuld::test]
fn the_smallest_mtu_on_the_interface_from_the_source_wins() {
    const V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    const OTHER_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20));
    let entry = |interface_index, mtu, source| PathEntry {
        interface_index,
        mtu,
        source: Some(source),
    };
    let cases: [(&str, IpAddr, &[PathEntry], u32); 11] = [
        ("no path entry", V4, &[], 1500),
        ("a smaller path MTU", V4, &[entry(7, 1400, V4)], 1400),
        ("a larger path MTU", V4, &[entry(7, 9000, V4)], 1500),
        (
            "the smallest of several",
            V4,
            &[entry(7, 1450, V4), entry(7, 1300, V4), entry(7, 1400, V4)],
            1300,
        ),
        (
            "a smaller path MTU on another interface",
            V4,
            &[entry(8, 1280, V4)],
            1500,
        ),
        (
            "a smaller path MTU from another source",
            V4,
            &[entry(7, 1280, OTHER_V4)],
            1500,
        ),
        (
            "an entry with no source",
            V4,
            &[PathEntry {
                interface_index: 7,
                mtu: 1280,
                source: None,
            }],
            1500,
        ),
        // RFC 791: 68 is IPv4's minimum MTU; RFC 8200 §5: 1280 is IPv6's.
        ("IPv4's minimum", V4, &[entry(7, 68, V4)], 68),
        (
            "an IPv4 MTU below the minimum",
            V4,
            &[entry(7, 67, V4), entry(7, 0, V4)],
            1500,
        ),
        ("IPv6's minimum", V6, &[entry(7, 1280, V6)], 1280),
        (
            "an IPv6 MTU below the minimum",
            V6,
            &[entry(7, 1279, V6), entry(7, 0, V6)],
            1500,
        ),
    ];
    for (what, source, paths, expected) in cases {
        assert_eq!(smallest_mtu(1500, 7, source, paths), expected, "{what}");
    }
}
