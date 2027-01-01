//! Unprivileged unit tests for [`Device`](super::Device)'s pure helpers. The
//! device lifecycle itself needs elevation and a real driver; it is covered by
//! `device/ipv6_addr_privileged_tests.rs`.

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

#[skuld::test]
fn interface_index_from_accepts_a_positive_index() {
    assert_eq!(interface_index_from(Ok(42)).unwrap(), 42);
}

#[skuld::test]
fn interface_index_from_rejects_a_negative_index() {
    let err = interface_index_from(Ok(-1)).unwrap_err();
    let DeviceError::Ipv6Assign { message, .. } = &err else {
        panic!("expected Ipv6Assign, got {err:?}");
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
        matches!(err, DeviceError::Ipv6Assign { .. }),
        "expected Ipv6Assign, got {err:?}"
    );
}

#[skuld::test]
fn interface_index_from_carries_a_failed_query_message() {
    let err = interface_index_from(Err("adapter handle closed".into())).unwrap_err();
    let DeviceError::Ipv6Assign { message, .. } = &err else {
        panic!("expected Ipv6Assign, got {err:?}");
    };
    assert!(
        message.contains("adapter handle closed"),
        "the driver's own message survives: {message}"
    );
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

/// The loopback interface is one Hole did not make.
#[cfg(target_os = "windows")]
#[skuld::test]
fn an_opened_adapter_is_refused_only_if_it_is_known_to_be_another_programs() {
    use crate::routing::routing_unreadable_tests::logs_of;

    // Interface type 0 is reserved.
    const NOBODYS_LUID: u64 = 1;
    let loopback = crate::gateway::best_route(std::net::Ipv4Addr::LOCALHOST.into())
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1");

    let answer = refuse_opened_if_foreign(loopback.interface_luid, "hole-tun");
    assert!(
        matches!(&answer, Err(DeviceError::ForeignAdapter { alias }) if *alias == loopback.interface_alias),
        "{answer:?}"
    );

    let mut answer = Err(DeviceError::InvalidConfig("not asked"));
    let logs = logs_of(|| answer = refuse_opened_if_foreign(NOBODYS_LUID, "hole-tun"));
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(logs.matches("it is taken to be Hole's").count(), 1, "{logs}");
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_foreign_adapter_whose_name_cannot_be_read_is_named_as_asked_for_with_a_warning() {
    let mut refusal = None;
    let logs = crate::routing::routing_unreadable_tests::logs_of(|| refusal = Some(foreign_adapter(1, "hole-tun")));
    assert!(
        matches!(&refusal, Some(DeviceError::ForeignAdapter { alias }) if alias == "hole-tun"),
        "{refusal:?}"
    );
    assert_eq!(logs.matches("the foreign adapter").count(), 1, "{logs}");
}
