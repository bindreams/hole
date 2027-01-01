use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_MEMORY, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED};

use super::*;
use crate::net::metric::interface_row;
use crate::routing::routing_unreadable_tests::logs_of;

/// Types of interface, as `ifdef.h` numbers them. Wintun's is `IF_TYPE_PROP_VIRTUAL`.
const LOOPBACK: u32 = 24;
const ETHERNET: u32 = 6;
const WINTUN: u32 = 53;
const TUNNEL: u32 = 131;

type Interfaces = Result<Vec<u64>, WIN32_ERROR>;

/// The LUIDs of interfaces of these types: the type is in the top 16 bits, the index above the 24 reserved ones.
fn listed(types: &[u32]) -> Interfaces {
    let luid = |(index, &kind): (usize, &u32)| (u64::from(kind) << 48) | ((index as u64 + 1) << 24);
    Ok(types.iter().enumerate().map(luid).collect())
}

fn an_adapter() -> [Interfaces; 3] {
    [
        listed(&[LOOPBACK, ETHERNET]),
        listed(&[LOOPBACK, WINTUN]),
        listed(&[LOOPBACK, TUNNEL, ETHERNET]),
    ]
}

fn no_adapter() -> [Interfaces; 5] {
    [
        listed(&[LOOPBACK]),
        listed(&[LOOPBACK, TUNNEL]),
        listed(&[]),
        Err(ERROR_NOT_FOUND),
        Err(ERROR_NOT_SUPPORTED),
    ]
}

fn lacks_ipv6(ipv4: &Interfaces, ipv6: &Interfaces) -> bool {
    host_lacks_ipv6_from(|family| if family == AF_INET6 { ipv6.clone() } else { ipv4.clone() })
}

/// Without any network adapter the computer is offline, and its IPv6 is not why.
#[skuld::test]
fn a_computer_lacks_ipv6_where_it_has_network_adapters_and_none_of_them_has_it() {
    let logs = logs_of(|| {
        for with in an_adapter() {
            for without in no_adapter() {
                assert!(lacks_ipv6(&with, &without), "IPv4 {with:x?}, IPv6 {without:x?}");
                assert!(!lacks_ipv6(&without, &without), "{without:x?}");
                assert!(!lacks_ipv6(&without, &with), "IPv4 {without:x?}, IPv6 {with:x?}");
            }
            assert!(!lacks_ipv6(&with, &with), "{with:x?}");
        }
    });
    assert_eq!(logs, "", "an answer is no failure");
}

#[skuld::test]
fn a_table_that_cannot_be_read_says_nothing_about_ipv6_and_is_logged() {
    for status in [ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_MEMORY] {
        let (with, without) = (listed(&[ETHERNET]), listed(&[LOOPBACK]));
        for (ipv4, ipv6) in [(Err(status), without), (with, Err(status))] {
            let logs = logs_of(|| assert!(!lacks_ipv6(&ipv4, &ipv6), "IPv4 {ipv4:x?}, IPv6 {ipv6:x?}"));
            assert!(logs.contains(&format!("status={}", status.0)), "{logs}");
        }
    }
}

// Windows' own answers ================================================================================================

/// Needs a computer with IPv6 on, where loopback has it.
#[skuld::test]
fn the_ipv6_interfaces_hold_loopback_by_its_type() {
    let listed = interfaces(AF_INET6).expect("the table is read");
    let loopback: Vec<u64> = listed
        .into_iter()
        .filter(|luid| (luid >> 48) as u32 == LOOPBACK)
        .collect();
    let [loopback] = loopback[..] else {
        panic!("loopback interfaces with IPv6: {loopback:x?}");
    };
    assert!(interface_row(loopback, AF_INET6).expect("the row is read").is_some());
}

/// Needs a computer whose network adapter has IPv6.
#[skuld::test]
fn this_computer_has_ipv6() {
    for family in [AF_INET, AF_INET6] {
        let listed = interfaces(family).expect("the table is read");
        assert!(
            listed.iter().copied().any(is_network_adapter),
            "{family:?}: {listed:x?}"
        );
    }
    assert!(!host_lacks_ipv6());
}
