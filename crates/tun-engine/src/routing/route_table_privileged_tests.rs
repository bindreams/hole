//! Privileged-lane proof of the IP Helper route adds and deletes on a real wintun adapter, and of the facts their
//! judgement rests on: `DeleteIpForwardEntry2` answers `ERROR_NOT_FOUND` for a route that is not there and for a LUID
//! no interface has; `CreateIpForwardEntry2` writes nothing to the persistent store, answers
//! `ERROR_OBJECT_ALREADY_EXISTS` for a route identical to one in the table, and adds a second route for the same
//! interface and prefix through another next hop. An IPv6 route through a link-local next hop goes in and comes out
//! with the next hop named without a scope: the LUID names its interface, as the IPv6 server bypass does.
//!
//! Runs on the elevated `tun` lane only (creating a wintun adapter and adding routes need elevation). Isolation is
//! `serial = TUN` plus `.config/nextest.toml`'s `global_net_state` group. COUPLED NAMES: each test name carries
//! `route_table_global_net_state_`, which that group's filter matches; the `GLOBAL_NET_STATE` label and
//! `cargo xtask verify-global-net-state-labels` catch a rename that leaves them apart.
//!
//! The device is `rtable-hole`, outside `hole-tun*`, so neither it nor `remove_adapter`'s `<name>*` sweep can touch a
//! bridge's adapter on the box.

#![allow(clippy::disallowed_methods)] // attended test: reads the persistent store through netsh

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use smoltcp::wire::IpCidr;
use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::super::{
    exec_one, exec_teardown, AddRouteOutcome, BestEffortPhase, FatalPhase, RouteCommand, RouteId, RouteOp,
};
use super::{create, delete};
use crate::device::identity::luid_index;
use crate::device::{Device, MutDeviceConfig};
use crate::gateway::from_sockaddr_inet;
use crate::{GLOBAL_NET_STATE, TUN};

const DEVICE_NAME: &str = "rtable-hole";
/// RFC 5737 TEST-NET-3 and RFC 3849 documentation space: never routed, so their only routes are the probes.
const PROBES: [&str; 2] = ["203.0.113.0/24", "2001:db8:1416::/48"];
/// RFC 5737 TEST-NET-2: the persistent route that shows the persistent-store read can see one.
const PERSISTENT_PROBE: &str = "198.51.100.0/24";
/// Next hops on the adapter's own `10.255.240.0/24`.
const NEXT_HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 255, 240, 2));
const OTHER_HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 255, 240, 3));
/// Link-local next hops, the form an IPv6 router's address takes in a default route.
const LINK_LOCAL_HOP: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
const OTHER_LINK_LOCAL_HOP: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3));
/// IfType 0 is reserved: no interface ever has a LUID of that type.
const NEVER_A_LUID: u64 = 0x0000_0000_0000_0001;

struct RemoveAdapter;
impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        crate::test_utils::adapter_cleanup::remove_adapter(DEVICE_NAME);
    }
}

fn build_device() -> Device {
    crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
    Device::build(|c: &mut MutDeviceConfig| {
        c.tun_name = DEVICE_NAME.into();
        c.mtu = 1400;
        c.ipv4 = Some("10.255.240.1/24".parse().expect("literal"));
        c.ipv6 = Some("fda6:578a:3ba9::1/64".parse().expect("literal"));
    })
    .expect("HARNESS: Device::build")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime")
}

fn op(luid: u64, destination: &str, next_hop: Option<IpAddr>) -> RouteOp {
    RouteOp {
        luid,
        destination: destination.parse().expect("literal"),
        next_hop,
    }
}

/// Another next hop of `hop`'s family.
fn other_hop(hop: IpAddr) -> IpAddr {
    match hop {
        IpAddr::V4(_) => OTHER_HOP,
        IpAddr::V6(_) => OTHER_LINK_LOCAL_HOP,
    }
}

fn delete_command(op: &RouteOp) -> RouteCommand {
    RouteCommand {
        id: RouteId::SplitV4Low,
        op: op.clone(),
    }
}

/// Whether the active route table holds `op`'s route: its interface, prefix and next hop.
fn in_active_table(op: &RouteOp) -> bool {
    let family = match op.destination {
        IpCidr::Ipv4(_) => AF_INET,
        IpCidr::Ipv6(_) => AF_INET6,
    };
    let destination = IpAddr::from(op.destination.address());
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: `table` is an owned out-param; on success it points at a table this function frees.
    let status = unsafe { GetIpForwardTable2(family, &mut table) };
    if status == ERROR_NOT_FOUND {
        return false; // the family has no route at all
    }
    assert_eq!(status, NO_ERROR, "HARNESS: GetIpForwardTable2");
    // SAFETY: on `NO_ERROR` the table is non-null and `Table` is a flexible array of `NumEntries` rows, read before it
    // is freed. `InterfaceLuid` is a union whose `.Value` is its u64 representation.
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let present = rows.iter().any(|row| {
            let hop = from_sockaddr_inet(&row.NextHop);
            row.InterfaceLuid.Value == op.luid
                && row.DestinationPrefix.PrefixLength == op.destination.prefix_len()
                && from_sockaddr_inet(&row.DestinationPrefix.Prefix) == destination
                && op.next_hop.map_or(hop.is_unspecified(), |want| hop == want)
        });
        FreeMibTable(table.cast());
        present
    }
}

fn netsh(args: &[&str]) -> std::process::Output {
    Command::new("netsh")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("HARNESS: spawn netsh {args:?}: {e}"))
}

fn netsh_family(prefix: &str) -> &'static str {
    if prefix.contains(':') {
        "ipv6"
    } else {
        "ipv4"
    }
}

/// Whether the persistent store holds a route to `prefix`, on any interface.
fn in_persistent_store(prefix: &str) -> bool {
    let out = netsh(&["interface", netsh_family(prefix), "show", "route", "store=persistent"]);
    assert!(
        out.status.success(),
        "HARNESS: netsh show route store=persistent: {out:?}"
    );
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .any(|word| word == prefix)
}

/// A persistent route the test added through netsh, deleted from the persistent store on drop.
struct PersistentProbe {
    index: String,
}

impl PersistentProbe {
    fn add(index: u32) -> Self {
        let index = index.to_string();
        let out = netsh(&[
            "interface",
            "ipv4",
            "add",
            "route",
            PERSISTENT_PROBE,
            &index,
            "store=persistent",
        ]);
        assert!(
            out.status.success(),
            "HARNESS: netsh add route store=persistent: {out:?}"
        );
        Self { index }
    }
}

impl Drop for PersistentProbe {
    fn drop(&mut self) {
        let out = netsh(&[
            "interface",
            "ipv4",
            "delete",
            "route",
            PERSISTENT_PROBE,
            &self.index,
            "store=persistent",
        ]);
        if !out.status.success() {
            eprintln!("HARNESS: the persistent probe {PERSISTENT_PROBE} may be left: {out:?}");
        }
    }
}

/// The production add and delete, on-link and through a next hop, on a live adapter: each route is in the active table
/// exactly between its add and its delete, never in the persistent store, and a delete naming another next hop leaves
/// it. A delete of a route that is not there answers `ERROR_NOT_FOUND`, which confirms it gone.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn route_table_global_net_state_adds_and_deletes_a_route_on_its_interface_in_the_active_store_only() {
    runtime().block_on(async move {
        let _cleanup = RemoveAdapter;
        let device = build_device();
        let luid = device.identity().luid();
        let index = luid_index(luid)
            .expect("HARNESS: luid_index")
            .expect("HARNESS: the adapter has an index");

        // The read below sees a persistent route when there is one.
        {
            let _probe = PersistentProbe::add(index);
            assert!(
                in_persistent_store(PERSISTENT_PROBE),
                "HARNESS: the persistent-store read does not see a persistent route"
            );
        }

        let on_link = PROBES.map(|prefix| op(luid, prefix, None));
        let via = [
            op(luid, PROBES[0], Some(NEXT_HOP)),
            op(luid, PROBES[1], Some(LINK_LOCAL_HOP)),
        ];
        for route in on_link.iter().chain(&via) {
            assert!(!in_active_table(route), "{route} before its add");
            let added = exec_one(route, FatalPhase::Setup);
            assert!(
                matches!(added, Ok(AddRouteOutcome::Added)),
                "{route}: the add: {added:?}"
            );
            assert!(in_active_table(route), "{route} after its add");
            assert!(
                !in_persistent_store(&route.destination.to_string()),
                "{route}: CreateIpForwardEntry2 wrote the route to the persistent store"
            );

            if let Some(hop) = route.next_hop {
                let other = RouteOp {
                    next_hop: Some(other_hop(hop)),
                    ..route.clone()
                };
                let judged = exec_teardown(&delete_command(&other), BestEffortPhase::Teardown);
                assert!(judged.is_ok(), "{other}: no such route, so none is left: {judged:?}");
                assert!(in_active_table(route), "{route}: the delete of {other} removed it");
            }

            let deleted = exec_teardown(&delete_command(route), BestEffortPhase::Teardown);
            assert!(deleted.is_ok(), "{route}: the delete did not confirm: {deleted:?}");
            assert!(!in_active_table(route), "{route} after its delete");

            let status = delete(route);
            assert_eq!(
                status, ERROR_NOT_FOUND,
                "{route}: DeleteIpForwardEntry2's status for a route that is not there (raw {})",
                status.0
            );
            let again = exec_teardown(&delete_command(route), BestEffortPhase::Teardown);
            assert!(again.is_ok(), "{route}: a route that is not there is gone: {again:?}");
        }
        drop(device);
    });
}

/// A delete on a LUID no interface has, one whose adapter was deleted and one no interface ever had, answers
/// `ERROR_NOT_FOUND`, which confirms the route gone: the adapter took its routes with it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn route_table_global_net_state_a_delete_on_a_luid_no_interface_has_confirms_the_route_gone() {
    let deleted_luid = runtime().block_on(async move {
        let _cleanup = RemoveAdapter;
        let device = build_device();
        let luid = device.identity().luid();
        drop(device);
        luid
    });
    for luid in [deleted_luid, NEVER_A_LUID] {
        assert_eq!(
            luid_index(luid).expect("HARNESS: luid_index"),
            None,
            "HARNESS: an interface still has LUID {luid:#x}"
        );
        let route = op(luid, PROBES[0], None);
        let status = delete(&route);
        assert_eq!(
            status, ERROR_NOT_FOUND,
            "{route}: DeleteIpForwardEntry2's status for a LUID no interface has (raw {})",
            status.0
        );
        let judged = exec_teardown(&delete_command(&route), BestEffortPhase::Teardown);
        assert!(
            judged.is_ok(),
            "{route}: the interface is gone, so the route is: {judged:?}"
        );
    }
}

/// An add of a route identical to one in the table (same interface, prefix and next hop) answers
/// `ERROR_OBJECT_ALREADY_EXISTS`, which the install reads as already there. The same interface and prefix through
/// another next hop is another route: it goes in beside the first.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn route_table_global_net_state_an_identical_route_is_already_there_and_another_next_hop_is_another_route() {
    runtime().block_on(async move {
        let _cleanup = RemoveAdapter;
        let device = build_device();
        let luid = device.identity().luid();
        let first = op(luid, PROBES[0], Some(NEXT_HOP));
        let second = op(luid, PROBES[0], Some(OTHER_HOP));

        let added = exec_one(&first, FatalPhase::Setup);
        assert!(
            matches!(added, Ok(AddRouteOutcome::Added)),
            "{first}: the add: {added:?}"
        );
        let status = create(&first);
        assert_eq!(
            status, ERROR_OBJECT_ALREADY_EXISTS,
            "{first}: CreateIpForwardEntry2's status for a route identical to one in the table (raw {})",
            status.0
        );
        let again = exec_one(&first, FatalPhase::Setup);
        assert!(
            matches!(again, Ok(AddRouteOutcome::Present)),
            "{first}: an identical route is already there: {again:?}"
        );

        let status = create(&second);
        assert_eq!(
            status, NO_ERROR,
            "{second}: CreateIpForwardEntry2's status beside {first} (raw {})",
            status.0
        );
        assert!(
            in_active_table(&first) && in_active_table(&second),
            "{first} and {second} are two routes"
        );

        for route in [&first, &second] {
            let deleted = exec_teardown(&delete_command(route), BestEffortPhase::Teardown);
            assert!(deleted.is_ok(), "{route}: the delete did not confirm: {deleted:?}");
            assert!(!in_active_table(route), "{route} after its delete");
        }
        drop(device);
    });
}
