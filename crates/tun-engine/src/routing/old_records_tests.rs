use std::cell::{Cell, RefCell};

use super::*;

const LAN: Interface = Interface {
    luid: 6 << 48,
    index: 4,
};
const OTHER: Interface = Interface {
    luid: 7 << 48,
    index: 7,
};
const TUN: Interface = Interface {
    luid: 53 << 48,
    index: 9,
};
const V4_SERVER: &str = "203.0.113.1/32";
const V6_SERVER: &str = "2001:db8::1/128";
const GATEWAY: &str = "192.168.1.1";
const OTHER_GATEWAY: &str = "192.168.1.2";

fn ip(address: &str) -> IpAddr {
    address.parse().expect("literal")
}

fn on_link(interface: Interface, prefix: &str) -> RouteKey {
    RouteKey {
        luid: interface.luid,
        destination: prefix.parse().expect("literal"),
        next_hop: None,
    }
}

fn via(interface: Interface, prefix: &str, gateway: &str) -> RouteKey {
    RouteKey {
        next_hop: Some(ip(gateway)),
        ..on_link(interface, prefix)
    }
}

fn bypass_v4(next_hop: Option<NextHop>) -> OldRoute {
    OldRoute::BypassV4 {
        server_ip: "203.0.113.1".parse().expect("literal"),
        interface_name: "Ethernet".into(),
        next_hop,
    }
}

fn bypass_v6(interface_name: &str) -> OldRoute {
    OldRoute::BypassV6 {
        server_ip: "2001:db8::1".parse().expect("literal"),
        interface_name: interface_name.into(),
    }
}

fn split(prefix: &str) -> OldRoute {
    OldRoute::Split {
        prefix: SplitPrefix::try_from(prefix.parse::<IpNet>().expect("literal")).expect("a split"),
        tun_name: "hole-tun".into(),
    }
}

/// What the test states of the machine. Nobody may ask for an answer that is `None`.
#[derive(Default)]
struct Machine {
    /// The interface that has the recorded name now.
    named: Option<Interface>,
    /// The active table's rows for the route's prefix, or that it cannot be read.
    table: Option<Result<Vec<RouteKey>, GatewayError>>,
    netsh: Option<Result<(), CommandFailure>>,
    /// The rows whose delete fails.
    undeletable: Vec<RouteKey>,
}

/// What [`delete_old`] did, and whether it called the route gone.
#[derive(Debug)]
struct Done {
    netsh: Option<String>,
    rows: Vec<RouteKey>,
    gone: Result<(), CommandFailure>,
}

/// Every answer `machine` states must have been asked for.
fn delete(route: &OldRoute, machine: Machine) -> Done {
    let table = Cell::new(machine.table);
    let netsh = Cell::new(machine.netsh);
    let ran = RefCell::new(None);
    let rows = RefCell::new(Vec::new());
    let gone = delete_old(
        route,
        |name| {
            assert_eq!(name, route.interface_name());
            Ok(machine.named)
        },
        |prefix| {
            assert_eq!(prefix, route.prefix());
            table.take().expect("a read of the table nobody stated")
        },
        |row| {
            rows.borrow_mut().push(row.clone());
            if machine.undeletable.contains(row) {
                return Err(CommandFailure::Call(io::Error::from_raw_os_error(5)));
            }
            Ok(())
        },
        |args| {
            *ran.borrow_mut() = Some(args.join("|"));
            netsh.take().expect("a run of netsh nobody stated")
        },
    );
    assert!(table.take().is_none(), "{route}: the table was not read");
    assert!(netsh.take().is_none(), "{route}: netsh did not run");
    Done {
        netsh: ran.into_inner(),
        rows: rows.into_inner(),
        gone,
    }
}

// The bypass of an IPv4 server ========================================================================================

/// The rows that a route to the server can have, on its own adapter and on another program's.
fn rows_to_the_v4_server() -> Vec<RouteKey> {
    vec![
        via(OTHER, V4_SERVER, GATEWAY),
        on_link(OTHER, V4_SERVER),
        on_link(LAN, V4_SERVER),
        via(LAN, V4_SERVER, GATEWAY),
        via(LAN, V4_SERVER, OTHER_GATEWAY),
    ]
}

/// A record of schema 1 or 2 names no gateway, so each row on the adapter may be Hole's.
#[skuld::test]
fn an_old_ipv4_bypass_is_every_row_of_the_recorded_form_on_the_named_adapter() {
    let cases = [
        (Some(NextHop::Via(ip(GATEWAY))), vec![via(LAN, V4_SERVER, GATEWAY)]),
        (Some(NextHop::OnLink), vec![on_link(LAN, V4_SERVER)]),
        (
            None,
            vec![
                on_link(LAN, V4_SERVER),
                via(LAN, V4_SERVER, GATEWAY),
                via(LAN, V4_SERVER, OTHER_GATEWAY),
            ],
        ),
    ];
    for (next_hop, expected) in cases {
        let done = delete(
            &bypass_v4(next_hop),
            Machine {
                named: Some(LAN),
                table: Some(Ok(rows_to_the_v4_server())),
                ..Machine::default()
            },
        );
        assert_eq!(done.rows, expected, "{next_hop:?}");
        assert!(done.gone.is_ok(), "{next_hop:?}: {done:?}");
    }
}

#[skuld::test]
fn an_old_ipv4_bypass_with_a_row_left_is_not_gone() {
    let done = delete(
        &bypass_v4(None),
        Machine {
            named: Some(LAN),
            table: Some(Ok(rows_to_the_v4_server())),
            undeletable: vec![on_link(LAN, V4_SERVER)],
            ..Machine::default()
        },
    );
    assert_eq!(done.rows.len(), 3, "the rows after the failed one were not tried");
    assert!(matches!(done.gone, Err(CommandFailure::Call(_))), "{done:?}");
}

/// Another program's route to the server is not Hole's, whether Hole's went first or its adapter did.
#[skuld::test]
fn an_equal_route_on_another_adapter_is_left_alone() {
    let anothers = || Some(Ok(vec![via(OTHER, V4_SERVER, GATEWAY)]));
    for (named, table) in [(Some(LAN), anothers()), (None, None)] {
        let done = delete(
            &bypass_v4(Some(NextHop::Via(ip(GATEWAY)))),
            Machine {
                named,
                table,
                ..Machine::default()
            },
        );
        assert_eq!(done.rows, [], "named {named:?}");
        assert!(done.gone.is_ok(), "named {named:?}: {done:?}");
    }
}

// The routes of both stores: the command ==============================================================================

/// The command that runs when `named` has the recorded name.
fn command(route: &OldRoute, named: Option<Interface>) -> String {
    let done = delete(
        route,
        Machine {
            named,
            netsh: Some(Ok(())),
            ..Machine::default()
        },
    );
    assert!(done.gone.is_ok(), "netsh deleted it: {done:?}");
    done.netsh.expect("netsh ran")
}

/// The index is the named interface's, whoever holds an equal route. The name is for one that Windows does not find.
#[skuld::test]
fn a_stored_old_route_is_deleted_by_its_adapters_index_or_the_recorded_name() {
    let cases = [
        (
            split("0.0.0.0/1"),
            Some(TUN),
            "interface|ip|delete|route|prefix=0.0.0.0/1|interface=9",
        ),
        (
            split("8000::/1"),
            Some(TUN),
            "interface|ipv6|delete|route|prefix=8000::/1|interface=9",
        ),
        (
            bypass_v6("Ethernet"),
            Some(LAN),
            "interface|ipv6|delete|route|prefix=2001:db8::1/128|interface=4",
        ),
        (
            split("0.0.0.0/1"),
            None,
            "interface|ip|delete|route|prefix=0.0.0.0/1|interface=hole-tun",
        ),
        (
            bypass_v6("Ethernet"),
            None,
            "interface|ipv6|delete|route|prefix=2001:db8::1/128|interface=Ethernet",
        ),
    ];
    for (route, named, expected) in cases {
        assert_eq!(command(&route, named), expected, "{route}, named {named:?}");
    }
}

/// `netsh` would read `LAN=home` as a tag and its value, and split `a b` in two.
#[skuld::test]
fn a_recorded_name_is_one_tagged_operand() {
    for name in ["LAN=home", "a b", "4x", "0x4", "4294967300"] {
        let expected = format!("interface|ipv6|delete|route|prefix=2001:db8::1/128|interface={name}");
        assert_eq!(command(&bypass_v6(name), None), expected);
    }
}

/// `netsh` reads these as an index, and would delete another adapter's route.
#[skuld::test]
fn an_absent_adapter_named_like_an_index_is_not_given_to_netsh() {
    for name in ["4", "04", "+4", " 4"] {
        let done = delete(&bypass_v6(name), Machine::default());
        assert!(done.gone.is_ok(), "{name:?}: {done:?}");
    }
    let present = command(&bypass_v6("7"), Some(LAN));
    assert!(present.ends_with("interface=4"), "{present}");
}

// The routes of both stores: gone or not ==============================================================================

#[skuld::test]
fn only_a_netsh_that_exits_with_1_can_have_found_no_route() {
    const ENDED: i32 = 0x4001_0004;
    let ours = || Some(vec![on_link(LAN, V6_SERVER)]);
    let anothers = || Some(vec![on_link(OTHER, V6_SERVER)]);
    // (what, the interface with the name, the exit code, the table if it is read, whether the route is gone)
    let cases = [
        ("it was not there", Some(LAN), 1, Some(vec![]), true),
        ("only another adapter has one", Some(LAN), 1, anothers(), true),
        ("it is still there", Some(LAN), 1, ours(), false),
        ("the adapter and the stored route are gone", None, 1, None, true),
        ("netsh was ended, adapter present", Some(LAN), ENDED, None, false),
        ("netsh was ended, adapter absent", None, ENDED, None, false),
    ];
    for (what, named, code, table, expected) in cases {
        let done = delete(
            &bypass_v6("Ethernet"),
            Machine {
                named,
                table: table.map(Ok),
                netsh: Some(Err(CommandFailure::Exit(code))),
                ..Machine::default()
            },
        );
        assert_eq!(done.gone.is_ok(), expected, "{what}: {done:?}");
    }
}

/// Nothing says whether the route is there.
#[skuld::test]
fn an_old_route_is_not_gone_when_its_state_cannot_be_read() {
    let denied = || {
        let source = io::Error::from_raw_os_error(5);
        Some(Err(GatewayError::RouteQueryFailed { code: 5, source }))
    };
    let done = delete(
        &bypass_v4(None),
        Machine {
            named: Some(LAN),
            table: denied(),
            ..Machine::default()
        },
    );
    assert!(matches!(done.gone, Err(CommandFailure::Table(_))), "{done:?}");

    let done = delete(
        &split("0.0.0.0/1"),
        Machine {
            named: Some(TUN),
            table: denied(),
            netsh: Some(Err(CommandFailure::Exit(1))),
            ..Machine::default()
        },
    );
    assert!(matches!(done.gone, Err(CommandFailure::Table(_))), "{done:?}");

    let done = delete(
        &split("0.0.0.0/1"),
        Machine {
            netsh: Some(Err(CommandFailure::Spawn(io::ErrorKind::NotFound.into()))),
            ..Machine::default()
        },
    );
    assert!(matches!(done.gone, Err(CommandFailure::Spawn(_))), "{done:?}");
}

#[skuld::test]
fn an_old_route_is_not_gone_when_its_adapter_cannot_be_looked_up() {
    for route in [split("::/1"), bypass_v4(None), bypass_v6("Ethernet")] {
        let gone = delete_old(
            &route,
            |_| Err(io::Error::from_raw_os_error(5)),
            |_| panic!("the table was read"),
            |_| panic!("a row was deleted"),
            |_| panic!("netsh ran"),
        );
        assert!(matches!(gone, Err(CommandFailure::Call(_))), "{route}: {gone:?}");
    }
}
