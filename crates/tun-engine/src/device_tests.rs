//! Unprivileged unit tests for [`Device`](super::Device)'s pure helpers. The
//! device lifecycle itself needs elevation and a real driver; it is covered by
//! `device/ipv6_addr_privileged_tests.rs`.

#![allow(clippy::disallowed_methods)] // no device is opened here; the tokens are the tests' own

use super::*;

/// Until the I/O has closed, a route may still lead into the TUN.
#[skuld::test]
fn the_identity_outlives_the_io_and_goes_with_the_device() {
    struct Io<'a>(Weak<TunIdentity>, &'a std::cell::Cell<Option<bool>>);
    impl Drop for Io<'_> {
        fn drop(&mut self) {
            self.1.set(Some(self.0.upgrade().is_some()));
        }
    }

    let identity = Arc::new(TunIdentity::synthetic(7, "sim0"));
    let known_at_close = std::cell::Cell::new(None);
    let io = Io(Arc::downgrade(&identity), &known_at_close);
    let device = Device::from_io(io, identity, MutDeviceConfig::default().freeze());
    let while_open = device.identity_while_open();

    drop(device);

    assert_eq!(known_at_close.get(), Some(true));
    assert_eq!(while_open.upgrade(), None);
}

/// An empty `Requested` name is still rejected before any OS call — the
/// validation this test guards runs ahead of the open, so it
/// needs no elevation to exercise.
#[skuld::test]
fn build_rejects_an_empty_requested_name() {
    let result = Device::build(&CancellationToken::new(), |c| {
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
    let result = Device::build(&CancellationToken::new(), |c| {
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

/// A Disconnect can come before the blocking thread runs. Without elevation an open that went on would fail otherwise.
#[skuld::test]
fn a_build_that_is_cancelled_before_it_runs_opens_nothing() {
    let cancel = CancellationToken::new();
    cancel.cancel();

    let built = Device::build(&cancel, |c| {
        c.tun_name = match cfg!(target_os = "macos") {
            true => TunName::KernelAssigned,
            false => "cancelled-tun".into(),
        };
        c.mtu = 1400;
        c.ipv4 = Some("10.255.0.1/24".parse().unwrap());
    });

    assert!(matches!(built.map(|_| ()), Err(DeviceError::Cancelled)));
}
