use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use smoltcp::wire::{IpAddress, IpCidr};

use super::*;

fn target(luid: u64, address: IpAddr, prefix_len: u8) -> RouteTarget {
    RouteTarget::new(luid, IpCidr::new(IpAddress::from(address), prefix_len))
}

/// The LUID wintun adapters get, as measured for `hole-tun`.
const TUN_LUID: u64 = 0x0035_0080_0000_0000;
/// IfType 0 is reserved: no interface has a LUID of that type.
const NO_SUCH_LUID: u64 = 0x0000_0000_0000_0001;

fn split_target() -> RouteTarget {
    target(TUN_LUID, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1)
}

/// The process result of a real command that only sets its exit code.
#[allow(clippy::disallowed_methods)] // a shell that only sets an exit code is not an OS route tool
fn exited_with(code: i32) -> Output {
    Command::new("cmd")
        .args(["/c", &format!("exit {code}")])
        .output()
        .expect("HARNESS: spawn cmd")
}

// The decision ========================================================================================================

#[skuld::test]
fn confirms_gone_answers_per_presence() {
    let cases = [
        (RoutePresence::InterfaceAbsent, true),
        (RoutePresence::RouteAbsent, true),
        (RoutePresence::RoutePresent, false),
    ];
    for (presence, gone) in cases {
        assert_eq!(presence.confirms_gone(), gone, "for {presence:?}");
    }
}

// The oracle ==========================================================================================================

/// A delete that exits 1 is judged by what the table says about the route it names, and only by that.
#[skuld::test]
fn a_failed_delete_is_gone_exactly_when_the_table_says_so() {
    let failed = exited_with(1);
    let cases = [
        (RoutePresence::InterfaceAbsent, true),
        (RoutePresence::RouteAbsent, true),
        (RoutePresence::RoutePresent, false),
    ];
    for (presence, gone) in cases {
        let asked = Cell::new(0);
        let judged = confirmed_absent(&failed, &split_target(), |t| {
            asked.set(asked.get() + 1);
            assert_eq!(
                t,
                &split_target(),
                "the table is asked about the route the delete named"
            );
            Ok(presence)
        });
        assert_eq!(
            judged, gone,
            "a failed delete whose route the table reports {presence:?}"
        );
        assert_eq!(asked.get(), 1, "the table is read once per failed delete");
    }
}

#[skuld::test]
fn a_failed_delete_stays_recorded_when_the_table_cannot_be_read() {
    let judged = confirmed_absent(&exited_with(1), &split_target(), |_| {
        Err(io::Error::from_raw_os_error(5))
    });
    assert!(!judged, "an unreadable table confirms nothing");
}

#[skuld::test]
fn a_delete_that_exits_zero_is_gone_without_a_table_read() {
    let judged = confirmed_absent(&exited_with(0), &split_target(), |_| {
        panic!("a delete that exited 0 removed its route; the table is not asked")
    });
    assert!(judged);
}

// The real table ======================================================================================================

/// The loopback adapter's routes are in every Windows table, so the read is checked against them without adding a
/// route: unprivileged, on every Windows run. Its LUID comes from the OS, not from a literal.
#[skuld::test]
fn lookup_route_reads_the_loopback_routes() {
    let loopback = crate::gateway::best_route(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1")
        .interface_luid;

    let cases = [
        (
            target(loopback, IpAddr::V4(Ipv4Addr::LOCALHOST), 32),
            RoutePresence::RoutePresent,
        ),
        (
            target(loopback, IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
            RoutePresence::RoutePresent,
        ),
        // The same address under another prefix length is another route.
        (
            target(loopback, IpAddr::V4(Ipv4Addr::LOCALHOST), 31),
            RoutePresence::RouteAbsent,
        ),
        // RFC 5737 TEST-NET-1: never routed.
        (
            target(loopback, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24),
            RoutePresence::RouteAbsent,
        ),
        (
            target(
                loopback,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1416, 0, 0, 0, 0, 0)),
                48,
            ),
            RoutePresence::RouteAbsent,
        ),
        (
            target(NO_SUCH_LUID, IpAddr::V4(Ipv4Addr::LOCALHOST), 32),
            RoutePresence::InterfaceAbsent,
        ),
    ];
    for (t, expected) in cases {
        let answer = lookup_route(&t);
        assert!(
            matches!(answer, Ok(p) if p == expected),
            "{t:?}: expected {expected:?}, got {answer:?}"
        );
    }
}
