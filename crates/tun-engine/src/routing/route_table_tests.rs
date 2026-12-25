use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;

use super::super::state::RouteForm;
use super::super::{
    platform_bypass_teardown_command, route_confirmed_absent, split_teardown_command, RouteCommand, SplitPrefix,
};
use super::*;

/// Interfaces, by LUID.
const HOLE: u64 = 100;
const ETHERNET: u64 = 6;
const OTHER: u64 = 7;

fn exited(code: u32) -> Output {
    Output {
        status: ExitStatus::from_raw(code),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

fn row(luid: u64, prefix: &str, next_hop: &str) -> ForwardRow {
    ForwardRow {
        luid,
        prefix: prefix.parse().unwrap(),
        next_hop: next_hop.parse().unwrap(),
    }
}

fn split(prefix: SplitPrefix) -> RouteCommand {
    split_teardown_command("hole-tun", prefix)
}

/// The delete of the bypass a record describes, installed on the adapter then named "Ethernet".
fn bypass(server: &str, gateway: Option<&str>, form: RouteForm) -> RouteCommand {
    let gateway = gateway.map(|gateway| gateway.parse().unwrap());
    platform_bypass_teardown_command(server.parse().unwrap(), "Ethernet", gateway, form).unwrap()
}

/// What a delete exits with. `route.exe` exits 0 for one that failed, `netsh` 1 for a route that is not there, so neither
/// code may change an answer.
const EXIT_CODES: [u32; 2] = [0, 1];

const LOW: SplitPrefix = SplitPrefix::v4(Ipv4Addr::UNSPECIFIED, 1);
const LOW_V6: SplitPrefix = SplitPrefix::v6(Ipv6Addr::UNSPECIFIED, 1);

// The decision ========================================================================================================

/// (what, the prefix, what its interface's name finds, the table, whether it is gone)
#[skuld::test]
fn a_split_is_gone_when_its_own_interface_has_no_row_for_it() {
    let found = |luid| Ok(Some(luid));
    let cases = [
        ("an empty table", LOW, found(HOLE), vec![], true),
        (
            "it is still there",
            LOW,
            found(HOLE),
            vec![row(HOLE, "0.0.0.0/1", "0.0.0.0")],
            false,
        ),
        (
            "it is still there, IPv6",
            LOW_V6,
            found(HOLE),
            vec![row(HOLE, "::/1", "::")],
            false,
        ),
        (
            "another VPN's half on its own interface",
            LOW,
            found(HOLE),
            vec![row(OTHER, "0.0.0.0/1", "0.0.0.0")],
            true,
        ),
        (
            "only other prefixes on its interface",
            LOW,
            found(HOLE),
            vec![row(HOLE, "128.0.0.0/1", "0.0.0.0"), row(HOLE, "0.0.0.0/2", "0.0.0.0")],
            true,
        ),
        (
            "its interface is gone",
            LOW,
            Ok(None),
            vec![row(OTHER, "0.0.0.0/1", "0.0.0.0")],
            true,
        ),
        ("its interface cannot be looked up", LOW, Err(5), vec![], false),
    ];
    for (what, prefix, interface, rows, gone) in cases {
        for code in EXIT_CODES {
            let answer = confirmed_absent(
                &exited(code),
                &split(prefix).target,
                |name| {
                    assert_eq!(name, "hole-tun", "{what}");
                    interface.map_err(io::Error::from_raw_os_error)
                },
                |_| Ok(rows.clone()),
            );
            assert_eq!(answer.is_ok(), gone, "{what}, exit {code}: {answer:?}");
        }
    }
}

/// (what, the delete, the table, whether it is gone)
#[skuld::test]
fn a_bypass_is_gone_when_no_interface_has_a_row_for_it() {
    let via = || bypass("203.0.113.7", Some("192.168.1.1"), RouteForm::Via);
    let via_v6 = || bypass("2001:db8::7", Some("fe80::1"), RouteForm::Via);
    let of_unknown_gateway = || bypass("203.0.113.7", None, RouteForm::Via);
    let on_link = || bypass("203.0.113.7", None, RouteForm::OnLink);
    // Releases before schema 5 added it by the interface and recorded a gateway all the same.
    let older_v6 = || bypass("2001:db8::7", Some("fe80::1"), RouteForm::OnLink);
    let ours = || row(ETHERNET, "203.0.113.7/32", "192.168.1.1");

    let cases = [
        ("an empty table", via(), vec![], true),
        ("it is still there", via(), vec![ours()], false),
        (
            "its adapter was renamed, and another has the old name",
            via(),
            vec![
                row(OTHER, "0.0.0.0/0", "10.0.0.1"),
                row(ETHERNET, "203.0.113.7/32", "192.168.1.1"),
            ],
            false,
        ),
        (
            "another program's, through another gateway",
            via(),
            vec![row(OTHER, "203.0.113.7/32", "10.8.0.1")],
            true,
        ),
        (
            "wider and other routes through its gateway",
            via(),
            vec![
                row(ETHERNET, "203.0.113.0/24", "192.168.1.1"),
                row(ETHERNET, "203.0.113.8/32", "192.168.1.1"),
            ],
            true,
        ),
        (
            "it is still there, IPv6",
            via_v6(),
            vec![row(ETHERNET, "2001:db8::7/128", "fe80::1")],
            false,
        ),
        (
            "another gateway's, IPv6",
            via_v6(),
            vec![row(ETHERNET, "2001:db8::7/128", "fe80::2")],
            true,
        ),
        (
            "a record that names no gateway",
            of_unknown_gateway(),
            vec![ours()],
            false,
        ),
        (
            "a direct route",
            on_link(),
            vec![row(OTHER, "203.0.113.7/32", "0.0.0.0")],
            false,
        ),
        (
            "an older release's",
            older_v6(),
            vec![row(ETHERNET, "2001:db8::7/128", "::")],
            false,
        ),
    ];
    for (what, delete, rows, gone) in cases {
        for code in EXIT_CODES {
            let answer = confirmed_absent(
                &exited(code),
                &delete.target,
                |name| panic!("{what}: the interface {name} does not decide"),
                |_| Ok(rows.clone()),
            );
            assert_eq!(answer.is_ok(), gone, "{what}, exit {code}: {answer:?}");
        }
    }
}

#[skuld::test]
fn a_table_that_cannot_be_read_confirms_nothing() {
    for delete in [split(LOW), bypass("203.0.113.7", Some("192.168.1.1"), RouteForm::Via)] {
        for code in EXIT_CODES {
            let answer = confirmed_absent(
                &exited(code),
                &delete.target,
                |_| Ok(Some(HOLE)),
                |_| {
                    Err(GatewayError::RouteQueryFailed {
                        code: 5,
                        source: io::Error::from_raw_os_error(5),
                    })
                },
            );
            assert!(answer.is_err(), "exit {code}: {delete:?}");
        }
    }
}

// The real table ======================================================================================================

/// Windows gives its loopback interface a route to each loopback address, so the read is checked without adding one.
#[skuld::test]
fn a_delete_is_judged_by_the_machines_own_table() {
    let loopback = crate::gateway::best_route(Ipv4Addr::LOCALHOST.into())
        .expect("GetBestRoute2")
        .expect("a route to 127.0.0.1")
        .interface_alias;
    let on = |interface: Option<&str>, prefix: &str, next_hop: Option<&str>| RouteTarget {
        prefix: prefix.parse().unwrap(),
        interface: interface.map(str::to_owned),
        next_hop: next_hop.map(|next_hop| next_hop.parse().unwrap()),
    };
    let loopback = Some(loopback.as_str());
    // (the route, whether it is gone)
    let cases = [
        (on(loopback, "127.0.0.1/32", None), false),
        (on(loopback, "::1/128", None), false),
        (on(None, "127.0.0.1/32", None), false),
        (on(None, "127.0.0.1/32", Some("0.0.0.0")), false),
        (on(None, "127.0.0.1/32", Some("192.0.2.1")), true),
        (on(loopback, "192.0.2.0/24", None), true),
        (on(None, "2001:db8:1416::/48", None), true),
        (on(Some("hole-test-no-such-adapter"), "127.0.0.1/32", None), true),
    ];
    for (target, gone) in cases {
        for code in EXIT_CODES {
            let answer = route_confirmed_absent(&exited(code), &target);
            assert_eq!(answer.is_ok(), gone, "{target:?}, exit {code}: {answer:?}");
        }
    }
}
