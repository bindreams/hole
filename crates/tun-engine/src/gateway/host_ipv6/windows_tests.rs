use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_MEMORY, ERROR_UNSUPPORTED_TYPE};

use super::*;
use crate::net::metric::interface_row;

/// Types of interface, as `ifdef.h` numbers them. Wintun's is `IF_TYPE_PROP_VIRTUAL`.
const LOOPBACK: u32 = 24;
const ETHERNET: u32 = 6;
const WINTUN: u32 = 53;
const TUNNEL: u32 = 131;

const ABSENT: Result<u32, WIN32_ERROR> = Err(ERROR_FILE_NOT_FOUND);

type Interfaces = Result<Vec<u64>, WIN32_ERROR>;

/// The LUIDs of interfaces of these types: the type is in the top 16 bits, the index above the 24 reserved ones.
fn interfaces(types: &[u32]) -> Interfaces {
    let luid = |(index, &kind): (usize, &u32)| (u64::from(kind) << 48) | ((index as u64 + 1) << 24);
    Ok(types.iter().enumerate().map(luid).collect())
}

fn no_adapter() -> Vec<Interfaces> {
    vec![
        interfaces(&[LOOPBACK]),
        interfaces(&[]),
        Err(ERROR_NOT_FOUND),
        Err(ERROR_NOT_SUPPORTED),
    ]
}

fn a_tunnel_alone() -> Vec<Interfaces> {
    vec![interfaces(&[LOOPBACK, TUNNEL])]
}

fn an_adapter() -> Vec<Interfaces> {
    vec![
        interfaces(&[LOOPBACK, ETHERNET]),
        interfaces(&[LOOPBACK, WINTUN]),
        interfaces(&[LOOPBACK, TUNNEL, ETHERNET]),
    ]
}

/// Each pair of `tables` and `values` reads as `expected` says for the value.
fn check(tables: Vec<Interfaces>, values: &[Result<u32, WIN32_ERROR>], expected: impl Fn(Option<u32>) -> HostIpv6) {
    for table in tables {
        for &value in values {
            assert_eq!(
                host_ipv6_from(table.clone(), value),
                expected(value.ok()),
                "interfaces {table:x?}, DisabledComponents {value:x?}"
            );
        }
    }
}

#[skuld::test]
fn ipv6_is_off_where_the_setting_and_the_interfaces_agree() {
    check(no_adapter(), &[Ok(0xFF), Ok(0x11), Ok(u32::MAX)], |_| HostIpv6::Off);
}

/// Windows may list a tunnel interface there, or none yet.
#[skuld::test]
fn ipv6_off_on_adapters_alone_reads_with_the_value() {
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    check(tables, &[Ok(0x10), Ok(0x30), Ok(0x1E)], |value| HostIpv6::AdaptersOff {
        disabled_components: value.unwrap(),
    });
}

/// The setting was changed since Windows started, or IPv6 is unbound from every adapter.
#[skuld::test]
fn no_adapter_with_ipv6_is_unexplained_where_the_setting_leaves_it_on() {
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    let values = [ABSENT, Ok(0), Ok(0x01), Ok(0x20), Ok(0xEE)];
    check(tables, &values, |disabled_components| HostIpv6::Unexplained {
        disabled_components,
    });
}

#[skuld::test]
fn a_tunnel_with_ipv6_says_that_off_everywhere_is_not_in_effect() {
    let values = [Ok(0xFF), Ok(0x11)];
    check(a_tunnel_alone(), &values, |disabled_components| HostIpv6::Unexplained {
        disabled_components,
    });
}

/// An adapter that has it says that the setting is not in effect, whatever its value.
#[skuld::test]
fn ipv6_is_on_where_an_adapter_has_it() {
    let values = [ABSENT, Ok(0), Ok(0x01), Ok(0x10), Ok(0x20), Ok(0xFF)];
    check(an_adapter(), &values, |_| HostIpv6::Enabled);
}

#[skuld::test]
fn ipv6_counts_as_on_where_a_read_fails() {
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    let unreadable = [Err(ERROR_ACCESS_DENIED), Err(ERROR_UNSUPPORTED_TYPE)];
    check(tables, &unreadable, |_| HostIpv6::Enabled);
    let values = [ABSENT, Ok(0x10), Ok(0xFF)];
    check(vec![Err(ERROR_NOT_ENOUGH_MEMORY)], &values, |_| HostIpv6::Enabled);
}

// Windows' own answers ================================================================================================

/// By values that every Windows 10 and 11 has.
#[skuld::test]
fn a_machine_dword_reads_as_its_number_and_anything_else_says_what_it_is() {
    let current = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    assert_eq!(machine_dword(current, "CurrentMajorVersionNumber"), Ok(10));
    assert_eq!(machine_dword(current, "ProductName"), Err(ERROR_UNSUPPORTED_TYPE));
    assert_eq!(machine_dword(current, "hole-no-such-value"), Err(ERROR_FILE_NOT_FOUND));
    assert_eq!(
        machine_dword(r"SOFTWARE\hole-no-such-key", "any"),
        Err(ERROR_FILE_NOT_FOUND)
    );
}

/// Needs a computer with IPv6 on, where loopback has it.
#[skuld::test]
fn the_ipv6_interfaces_hold_loopback_by_its_type() {
    let listed = ipv6_interfaces().expect("the table is read");
    let loopback: Vec<u64> = listed
        .into_iter()
        .filter(|&luid| interface_type(luid) == LOOPBACK)
        .collect();
    let [loopback] = loopback[..] else {
        panic!("loopback interfaces with IPv6: {loopback:x?}");
    };
    assert!(interface_row(loopback, AF_INET6).expect("the row is read").is_some());
}
