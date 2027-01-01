use super::*;

#[derive(Debug, PartialEq)]
enum Step {
    GoesOn,
    Lost,
    Fails,
}

/// Only an IPv6 interface that is not there is done without, and only while the adapter has IPv4.
#[skuld::test]
fn a_start_goes_on_without_the_metric_of_an_ipv6_that_is_not_there() {
    let itself: fn() -> DeviceError = || DeviceError::TunOpen(io::ErrorKind::PermissionDenied.into());
    let lost: fn() -> DeviceError = || DeviceError::Lost("gone".into());
    let no_ipv4: fn() -> DeviceError = || DeviceError::NoIpv4;
    let cases = [
        (Family::V4, true, itself, Step::Fails),
        (Family::V4, false, itself, Step::Fails),
        (Family::V4, true, lost, Step::Lost),
        (Family::V4, true, no_ipv4, Step::Fails),
        (Family::V6, true, itself, Step::GoesOn),
        (Family::V6, false, itself, Step::Fails),
        (Family::V6, true, lost, Step::Lost),
        (Family::V6, true, no_ipv4, Step::Fails),
    ];
    for (family, has_no_row, e, expected) in cases {
        let step = match goes_on_after(family, has_no_row, e()) {
            Ok(()) => Step::GoesOn,
            Err(DispatcherStartError::DeviceLost(_)) => Step::Lost,
            Err(_) => Step::Fails,
        };
        assert_eq!(step, expected, "{family:?}, no row: {has_no_row}, {:?}", e());
    }
}
