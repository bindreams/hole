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
fn listed(types: &[u32]) -> Interfaces {
    let luid = |(index, &kind): (usize, &u32)| (u64::from(kind) << 48) | ((index as u64 + 1) << 24);
    Ok(types.iter().enumerate().map(luid).collect())
}

fn no_adapter() -> Vec<Interfaces> {
    vec![
        listed(&[LOOPBACK]),
        listed(&[]),
        Err(ERROR_NOT_FOUND),
        Err(ERROR_NOT_SUPPORTED),
    ]
}

fn a_tunnel_alone() -> Vec<Interfaces> {
    vec![listed(&[LOOPBACK, TUNNEL])]
}

fn an_adapter() -> Vec<Interfaces> {
    vec![
        listed(&[LOOPBACK, ETHERNET]),
        listed(&[LOOPBACK, WINTUN]),
        listed(&[LOOPBACK, TUNNEL, ETHERNET]),
    ]
}

/// The answers to whether the setting's key was written since Windows started.
const NOT_SINCE: Result<bool, WIN32_ERROR> = Ok(false);
const SINCE: Result<bool, WIN32_ERROR> = Ok(true);
const UNREADABLE: Result<bool, WIN32_ERROR> = Err(ERROR_ACCESS_DENIED);

/// Each of `tables` with each of `values` and of `written` reads as `expected` says for the value.
fn check(
    tables: Vec<Interfaces>,
    values: &[Result<u32, WIN32_ERROR>],
    written: &[Result<bool, WIN32_ERROR>],
    expected: impl Fn(Option<u32>) -> HostIpv6,
) {
    for table in tables {
        for &value in values {
            for &written in written {
                assert_eq!(
                    host_ipv6_from(table.clone(), value, written),
                    expected(value.ok()),
                    "interfaces {table:x?}, DisabledComponents {value:x?}, written since start {written:?}"
                );
            }
        }
    }
}

const ANY_TIME: &[Result<bool, WIN32_ERROR>] = &[NOT_SINCE, SINCE, UNREADABLE];

#[skuld::test]
fn ipv6_is_off_where_the_setting_of_the_start_and_the_interfaces_agree() {
    let values = [Ok(0xFF), Ok(0x11), Ok(u32::MAX)];
    check(no_adapter(), &values, &[NOT_SINCE], |value| HostIpv6::Off {
        setting: Ipv6Setting::DisabledComponents(value),
    });
}

/// Windows started with another value, so a tunnel adapter can still have it, and one that IPv6 is bound to again can
/// get it.
#[skuld::test]
fn off_everywhere_written_since_windows_started_waits_for_the_restart() {
    let values = [Ok(0xFF), Ok(0x11), Ok(u32::MAX)];
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    check(tables, &values, &[SINCE], |value| HostIpv6::PendingRestart {
        disabled_components: value.unwrap(),
    });
}

/// Windows started with the value, so no restart is pending.
#[skuld::test]
fn a_tunnel_with_ipv6_is_unexplained_by_off_everywhere_of_the_start() {
    let values = [Ok(0xFF), Ok(0x11)];
    check(a_tunnel_alone(), &values, &[NOT_SINCE], |disabled_components| {
        HostIpv6::Unexplained { disabled_components }
    });
}

/// Windows may list a tunnel interface there, or none yet.
#[skuld::test]
fn ipv6_off_on_adapters_alone_reads_with_the_value() {
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    check(tables, &[Ok(0x10), Ok(0x30), Ok(0x1E)], ANY_TIME, |value| {
        HostIpv6::AdaptersOff {
            disabled_components: value.unwrap(),
        }
    });
}

/// The setting was changed since Windows started, or IPv6 is unbound from every adapter.
#[skuld::test]
fn no_adapter_with_ipv6_is_unexplained_where_the_setting_leaves_it_on() {
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    let values = [ABSENT, Ok(0), Ok(0x01), Ok(0x20), Ok(0xEE)];
    check(tables, &values, ANY_TIME, |disabled_components| HostIpv6::Unexplained {
        disabled_components,
    });
}

/// An adapter that has it says that the setting is not in effect, whatever its value.
#[skuld::test]
fn ipv6_is_on_where_an_adapter_has_it() {
    let values = [ABSENT, Ok(0), Ok(0x01), Ok(0x10), Ok(0x20), Ok(0xFF)];
    check(an_adapter(), &values, ANY_TIME, |_| HostIpv6::Enabled);
}

#[skuld::test]
fn ipv6_counts_as_on_where_a_read_fails() {
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    let unreadable = [Err(ERROR_ACCESS_DENIED), Err(ERROR_UNSUPPORTED_TYPE)];
    check(tables, &unreadable, ANY_TIME, |_| HostIpv6::Enabled);
    let values = [ABSENT, Ok(0x10), Ok(0xFF)];
    check(vec![Err(ERROR_NOT_ENOUGH_MEMORY)], &values, ANY_TIME, |_| {
        HostIpv6::Enabled
    });
}

#[skuld::test]
fn off_everywhere_counts_as_on_where_the_time_of_its_writing_cannot_be_read() {
    let tables = [no_adapter(), a_tunnel_alone()].concat();
    check(tables, &[Ok(0xFF), Ok(0x11)], &[UNREADABLE], |_| HostIpv6::Enabled);
}

#[skuld::test]
fn a_network_adapter_is_one_that_is_neither_loopback_nor_a_tunnel() {
    for table in an_adapter() {
        assert!(has_network_adapter_from(table.clone()), "{table:x?}");
    }
    let none = [no_adapter(), a_tunnel_alone(), vec![Err(ERROR_NOT_ENOUGH_MEMORY)]].concat();
    for table in none {
        assert!(!has_network_adapter_from(table.clone()), "{table:x?}");
    }
}

/// 2027-01-01 00:00 UTC, in `FILETIME` ticks of 100 ns.
const NEW_YEAR: u64 = 134_432_352_000_000_000;
const SECOND: u64 = 10_000_000;

#[skuld::test]
fn a_write_counts_as_since_the_start_by_the_clock_less_the_time_windows_runs() {
    // Windows has run for an hour.
    let uptime_ms = 3_600_000;
    let start = NEW_YEAR - 3_600 * SECOND;
    for (written, expected) in [
        (start - SECOND, false),
        (start, true),
        (start + SECOND, true),
        (NEW_YEAR, true),
        // The clock was set back since.
        (NEW_YEAR + SECOND, true),
        (0, false),
    ] {
        assert_eq!(
            is_since_start(written, NEW_YEAR, uptime_ms),
            expected,
            "written {written}"
        );
    }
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
    let listed = interfaces(AF_INET6).expect("the table is read");
    let loopback: Vec<u64> = listed
        .into_iter()
        .filter(|&luid| interface_type(luid) == LOOPBACK)
        .collect();
    let [loopback] = loopback[..] else {
        panic!("loopback interfaces with IPv6: {loopback:x?}");
    };
    assert!(interface_row(loopback, AF_INET6).expect("the row is read").is_some());
}

/// Needs a computer with a network adapter.
#[skuld::test]
fn this_computer_has_a_network_adapter() {
    let listed = interfaces(AF_INET).expect("the table is read");
    assert!(has_network_adapter(), "{listed:x?}");
}

/// Windows has the key from its installation on.
#[skuld::test]
fn the_key_of_the_setting_has_a_time_of_writing_and_a_missing_key_has_none() {
    // SAFETY: the call has no precondition.
    let now = ticks(unsafe { GetSystemTimeAsFileTime() });
    let written = machine_key_written(TCPIP6_PARAMETERS).expect("the key is read");
    let year_2015 = NEW_YEAR - 12 * 366 * 86_400 * SECOND;
    assert!((year_2015..=now).contains(&written), "{written}, now {now}");
    assert_eq!(
        machine_key_written(r"SOFTWARE\hole-no-such-key"),
        Err(ERROR_FILE_NOT_FOUND)
    );
}
