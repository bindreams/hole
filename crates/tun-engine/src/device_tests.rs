//! Unprivileged unit tests for [`Device`](super::Device)'s pure helpers. The
//! device lifecycle itself needs elevation and a real driver; it is covered by
//! `device/ipv6_addr_privileged_tests.rs`.

use super::*;

#[skuld::test]
fn interface_index_from_accepts_a_positive_index() {
    assert_eq!(interface_index_from(Ok(42)).unwrap(), 42);
}

#[skuld::test]
fn interface_index_from_rejects_a_negative_index() {
    let err = interface_index_from(Ok(-1)).unwrap_err();
    let DeviceError::InterfaceIndex { message } = &err else {
        panic!("expected InterfaceIndex, got {err:?}");
    };
    assert!(
        message.contains("-1"),
        "the message names the rejected value: {message}"
    );
}

/// `0` is a reserved sentinel — real interface indices start at 1 — so it is a
/// broken device handle, not a host without IPv6. Folding it into the tolerate
/// branch would read the two as the same thing.
#[skuld::test]
fn interface_index_from_rejects_the_zero_sentinel() {
    let err = interface_index_from(Ok(0)).unwrap_err();
    assert!(
        matches!(err, DeviceError::InterfaceIndex { .. }),
        "expected InterfaceIndex, got {err:?}"
    );
}

#[skuld::test]
fn interface_index_from_carries_a_failed_query_message() {
    let err = interface_index_from(Err("adapter handle closed".into())).unwrap_err();
    let DeviceError::InterfaceIndex { message } = &err else {
        panic!("expected InterfaceIndex, got {err:?}");
    };
    assert!(
        message.contains("adapter handle closed"),
        "the driver's own message survives: {message}"
    );
}

/// A failed index read is reported as what it is, not as an IPv6 assignment on a made-up interface `0`.
#[skuld::test]
fn interface_index_from_names_the_index_read_in_its_message() {
    let err = interface_index_from(Err("The system cannot find the file specified. (os error 2)".into())).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("interface index"), "got {text:?}");
    assert!(
        !text.contains("IPv6"),
        "the index read is not an IPv6 assignment: {text:?}"
    );
}

// An index read on a deleted adapter ----------------------------------------------------------------------------------

/// The index read B2 measured after `pnputil /remove-device` deleted the held adapter (5 of 5), and IP Helper's other
/// code for an absent object: the read names a deleted adapter, so the build reports the device's loss and keeps the
/// read's own error beneath it.
#[cfg(target_os = "windows")]
#[skuld::test]
fn an_index_read_that_finds_no_adapter_is_the_device_lost() {
    for code in [2, 1168] {
        let read = tun::Error::WintunError(wintun_bindings::Error::Io(std::io::Error::from_raw_os_error(code)));
        let err = interface_index_from(Err(read)).unwrap_err();
        let DeviceError::Lost(inner) = &err else {
            panic!("os error {code}: expected Lost, got {err:?}");
        };
        assert!(
            matches!(**inner, DeviceError::InterfaceIndex { .. }),
            "os error {code}: got {inner:?}"
        );
    }
}

/// Any other failed read is the read's failure, never a lost device: a lost device starts again, and a persistent
/// failure would then start again forever.
#[cfg(target_os = "windows")]
#[skuld::test]
fn an_index_read_that_fails_otherwise_is_the_reads_failure() {
    let read = tun::Error::WintunError(wintun_bindings::Error::Io(std::io::Error::from_raw_os_error(5)));
    let err = interface_index_from(Err(read)).unwrap_err();
    assert!(matches!(err, DeviceError::InterfaceIndex { .. }), "got {err:?}");
}

/// An empty `Requested` name is still rejected before any OS call — the
/// validation this test guards runs ahead of `tun::create_as_async`, so it
/// needs no elevation to exercise.
#[skuld::test]
fn build_rejects_an_empty_requested_name() {
    let result = Device::build(|c| {
        c.tun_name = TunName::Requested(String::new());
        c.mtu = 1400;
        c.ipv4 = Some("10.255.0.1/24".parse().unwrap());
    });
    let err = match result {
        Ok(_) => panic!("expected InvalidConfig, got Ok"),
        Err(e) => e,
    };
    assert!(
        matches!(err, DeviceError::InvalidConfig(_)),
        "expected InvalidConfig, got {err:?}"
    );
}

/// `TunName::KernelAssigned` exists as a variant on every platform (so
/// matching on it is refutable everywhere), but only macOS's
/// `utun` driver actually grants one. This validation runs before any OS
/// call, so it needs no elevation to exercise — unlike macOS's acceptance
/// path, covered instead by the elevated
/// `device::privileged_tests::device_opens_a_kernel_assigned_utun`, which
/// this test must not attempt (it would need a real driver open).
#[cfg(not(target_os = "macos"))]
#[skuld::test]
fn build_rejects_kernel_assigned_off_macos() {
    let result = Device::build(|c| {
        c.tun_name = TunName::KernelAssigned;
        c.mtu = 1400;
        c.ipv4 = Some("10.255.0.1/24".parse().unwrap());
    });
    let err = match result {
        Ok(_) => panic!("expected InvalidConfig, got Ok"),
        Err(e) => e,
    };
    assert!(
        matches!(err, DeviceError::InvalidConfig(_)),
        "expected InvalidConfig, got {err:?}"
    );
}
