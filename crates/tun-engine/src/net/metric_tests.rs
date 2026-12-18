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
/// interface; a path entry on another interface does not apply.
#[skuld::test]
fn the_smallest_mtu_on_the_interface_wins() {
    let entry = |interface_index, mtu| PathEntry {
        interface_index,
        mtu,
        source: None,
    };
    let cases: [(&str, &[PathEntry], u32); 5] = [
        ("no path entry", &[], 1500),
        ("a smaller path MTU", &[entry(7, 1400)], 1400),
        ("a larger path MTU", &[entry(7, 9000)], 1500),
        (
            "the smallest of several",
            &[entry(7, 1450), entry(7, 1300), entry(7, 1400)],
            1300,
        ),
        ("a smaller path MTU on another interface", &[entry(8, 1280)], 1500),
    ];
    for (what, paths, expected) in cases {
        assert_eq!(smallest_mtu(1500, 7, paths), expected, "{what}");
    }
}
