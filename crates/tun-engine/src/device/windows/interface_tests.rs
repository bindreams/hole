//! Unprivileged unit tests: they ask about interfaces and build rows, and change nothing.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;
use crate::device::interface::{condition, Condition};

/// Interface type 0, which this LUID names, is reserved.
const NOBODYS_LUID: u64 = 1;

/// The loopback interface, which every Windows has.
fn loopback_luid() -> u64 {
    crate::gateway::best_route(Ipv4Addr::LOCALHOST.into())
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1")
        .interface_luid
}

/// Three of these fields bite. `SkipAsSource = true` would assign an address
/// the kernel never selects. A `DadState` left at `IpDadStateInvalid` (zero)
/// puts the address on the tentative path. And an origin left `Unchanged` is
/// no manual address.
#[skuld::test]
fn an_address_is_preferred_manual_and_infinite() {
    let v4: Ipv4Addr = "10.255.0.1".parse().unwrap();
    let v6: Ipv6Addr = "fda6:578a:3ba8::1".parse().unwrap();
    let rows = [
        unicast_row(42, "10.255.0.1/24".parse().unwrap()),
        unicast_row(42, "fda6:578a:3ba8::1/64".parse().unwrap()),
    ];

    // SAFETY: `si_family` is readable from every arm, and each address is read from the arm its family names.
    unsafe {
        assert_eq!(rows[0].Address.si_family, AF_INET);
        assert_eq!(Ipv4Addr::from(rows[0].Address.Ipv4.sin_addr), v4);
        assert_eq!(rows[1].Address.si_family, AF_INET6);
        assert_eq!(Ipv6Addr::from(rows[1].Address.Ipv6.sin6_addr), v6);
    }
    for (row, prefix) in rows.iter().zip([24, 64]) {
        // SAFETY: every bit pattern of the union is a `u64`.
        assert_eq!(unsafe { row.InterfaceLuid.Value }, 42);
        assert_eq!(row.OnLinkPrefixLength, prefix);
        assert_eq!(row.ValidLifetime, u32::MAX);
        assert_eq!(row.PreferredLifetime, u32::MAX);
        assert!(!row.SkipAsSource);
        assert_eq!(row.DadState, IpDadStatePreferred);
        assert_eq!(row.PrefixOrigin, IpPrefixOriginManual);
        assert_eq!(row.SuffixOrigin, IpSuffixOriginManual);
    }
}

/// The loopback interface has 127.0.0.1/8 and ::1/128.
#[skuld::test]
fn an_address_that_exists_counts_only_on_the_adapter_itself_with_its_prefix() {
    let loopback = loopback_luid();
    let conflict = |needed: &str, prefix_len| {
        let needed: IpCidr = needed.parse().unwrap();
        Err(AddressError::Conflict(AddressConflict {
            alias: luid_alias(loopback).unwrap().expect("HARNESS: the loopback's name"),
            address: needed.address().into(),
            prefix_len,
            needed_prefix_len: needed.prefix_len(),
        }))
    };
    let cases = [
        (loopback, "127.0.0.1/8", Ok(CreateAddressOutcome::Done)),
        (loopback, "::1/128", Ok(CreateAddressOutcome::Done)),
        (loopback, "127.0.0.1/24", conflict("127.0.0.1/24", 8)),
        (loopback, "::1/64", conflict("::1/64", 128)),
        (NOBODYS_LUID, "127.0.0.1/8", conflict("127.0.0.1/8", 8)),
        (NOBODYS_LUID, "::1/128", conflict("::1/128", 128)),
        // Whoever had it has gone since Windows refused it.
        (loopback, "192.0.2.1/24", Ok(CreateAddressOutcome::HolderGone)),
    ];
    for (luid, cidr, expected) in cases {
        assert_eq!(
            already_exists(luid, cidr.parse().unwrap()),
            expected,
            "{luid:#x} {cidr}"
        );
    }
}

#[skuld::test]
fn only_an_interface_that_is_not_there_is_waited_for() {
    assert!(appearance(loopback_luid(), Family::V4).unwrap().is_none());
    for family in [Family::V4, Family::V6] {
        assert!(appearance(NOBODYS_LUID, family).unwrap().is_some(), "{family:?}");
    }
}

#[skuld::test]
fn an_adapter_misses_the_interfaces_it_needs_and_has_not() {
    let missing = |luid, families: &[Family]| {
        let families = families.to_vec();
        let addresses = Vec::new();
        AdapterInterfaces {
            luid,
            families,
            addresses,
        }
        .missing()
        .map(|missing| missing.ipv4)
    };
    assert_eq!(missing(loopback_luid(), &[Family::V4]), None);
    assert_eq!(missing(NOBODYS_LUID, &[Family::V4]), Some(true));
    assert_eq!(missing(NOBODYS_LUID, &[Family::V6]), Some(false));
    assert_eq!(missing(NOBODYS_LUID, &[Family::V6, Family::V4]), Some(true));
}

/// The interface is there, as one that is about to go with its adapter, and only the end of the session can tell. So
/// nothing that is there already ends the wait.
#[skuld::test]
async fn an_interface_without_its_address_is_missing() {
    let cases = [
        (&["127.0.0.1/8", "::1/128"][..], None),
        (&["127.0.0.1/24"], Some(false)),
        (&["192.0.2.1/24"], Some(false)),
        (&["127.0.0.1/8", "2001:db8::1/64"], Some(false)),
        (&["192.0.2.1/24", "::1/128"], Some(false)),
    ];
    for (addresses, expected) in cases {
        let interfaces = AdapterInterfaces {
            luid: loopback_luid(),
            families: vec![Family::V4],
            addresses: addresses.iter().map(|cidr| cidr.parse().unwrap()).collect(),
        };
        let missing = interfaces.missing();
        assert_eq!(missing.as_ref().map(|missing| missing.ipv4), expected, "{addresses:?}");
        if let Some(missing) = missing {
            tokio::select! {
                biased;
                () = missing.back => panic!("{addresses:?}: taken to be back"),
                () = std::future::ready(()) => {}
            }
        }
    }
}

/// The real notification, for an interface that no adapter has.
#[skuld::test]
fn an_interface_that_never_comes_ends_the_wait_at_the_bound() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("HARNESS: build tokio runtime");
    let back = appearance(NOBODYS_LUID, Family::V4).unwrap().expect("nobody has it");
    let missing = Some(Missing { ipv4: true, back });
    let found = runtime.block_on(condition::<()>(missing, std::future::pending()));
    assert_eq!(found, Condition::NoIpv4);
}
