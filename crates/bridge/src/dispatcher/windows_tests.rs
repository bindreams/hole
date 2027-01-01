use super::*;

/// Only an IPv6 interface that is not there is done without.
#[skuld::test]
fn a_start_goes_on_without_the_metric_of_an_ipv6_that_is_not_there() {
    const ACCESS_DENIED: i32 = 5;
    let call = |family| MetricFailure::Call {
        family,
        source: io::Error::from_raw_os_error(ACCESS_DENIED),
    };
    let cases = [
        (MetricFailure::NoInterface(Family::V4), Some(None)),
        (MetricFailure::NoInterface(Family::V6), None),
        (call(Family::V4), Some(Some(ACCESS_DENIED))),
        (call(Family::V6), Some(Some(ACCESS_DENIED))),
    ];
    for (failure, expected) in cases {
        let case = format!("{failure:?}");
        let code = goes_on_after(failure).err().map(|e| util::error::raw_os_error(&e));
        assert_eq!(code, expected, "{case}");
    }
}
