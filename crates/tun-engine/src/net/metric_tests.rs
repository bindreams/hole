use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

#[skuld::test]
fn absent_interface_row_is_an_outcome_not_an_error() {
    let result = classify_metric_status(ERROR_NOT_FOUND.0);
    assert!(
        matches!(result, Ok(MetricOutcome::NoInterfaceRow)),
        "ERROR_NOT_FOUND must classify as Ok(NoInterfaceRow), not Err — the caller must be able to \
         distinguish 'no IPv6 stack yet' from 'the call failed'; got {result:?}"
    );
}

#[skuld::test]
fn other_errors_propagate() {
    // ERROR_ACCESS_DENIED (5) — any status that isn't SUCCESS or NOT_FOUND
    // must propagate as Err, never be silently swallowed.
    let result = classify_metric_status(5);
    assert!(
        result.is_err(),
        "a non-NOT_FOUND failure status must propagate as Err, got {result:?}"
    );
}

#[skuld::test]
fn success_status_applies() {
    let result = classify_metric_status(ERROR_SUCCESS.0);
    assert!(
        matches!(result, Ok(MetricOutcome::Applied)),
        "ERROR_SUCCESS must classify as Ok(Applied), got {result:?}"
    );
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
