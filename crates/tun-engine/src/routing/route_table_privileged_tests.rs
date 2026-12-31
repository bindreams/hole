//! What `CreateIpForwardEntry2` and `DeleteIpForwardEntry2` do and answer on a real wintun adapter: the facts that
//! [`CreateOutcome`] and [`DeleteOutcome`] rest on.
//!
//! Runs on the elevated `tun` lane. `serial = TUN` and `.config/nextest.toml`'s `global_net_state` group serialize it
//! across binaries. COUPLED NAMES: every test name holds `route_table_global_net_state_`, which that group's filter
//! matches.
//!
//! The device is `rtable-hole`, outside `hole-tun*`, so neither it nor `remove_adapter`'s `<name>*` sweep can touch a
//! bridge's adapter on the box.

#![allow(clippy::disallowed_methods)] // attended test: reads and writes the persistent store through netsh

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use ipnet::IpNet;
use windows::Win32::Foundation::ERROR_NOT_FOUND;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::{create, delete, CreateOutcome, DeleteOutcome, RouteKey};
use crate::device::identity::luid_index;
use crate::device::{Device, MutDeviceConfig};
use crate::gateway::from_sockaddr_inet;
use crate::mib_table::ForwardTable;
use crate::test_utils::adapter_cleanup::wait_until_removed;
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
const NEVER_A_LUID: u64 = 1;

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

fn key(luid: u64, destination: &str, next_hop: Option<IpAddr>) -> RouteKey {
    RouteKey {
        luid,
        destination: destination.parse().expect("literal"),
        next_hop,
    }
}

/// Whether the active route table holds `key`'s route: its interface, prefix and next hop.
fn in_active_table(key: &RouteKey) -> bool {
    let family = match key.destination {
        IpNet::V4(_) => AF_INET,
        IpNet::V6(_) => AF_INET6,
    };
    let table = match ForwardTable::read(family) {
        Ok(table) => table,
        Err(ERROR_NOT_FOUND) => return false, // the family has no route at all
        Err(status) => panic!("HARNESS: GetIpForwardTable2: {status:?}"),
    };
    table.rows().iter().any(|row| {
        let hop = from_sockaddr_inet(&row.NextHop);
        // SAFETY: `NET_LUID_LH` is a union whose `.Value` is its u64 representation.
        (unsafe { row.InterfaceLuid.Value }) == key.luid
            && row.DestinationPrefix.PrefixLength == key.destination.prefix_len()
            && from_sockaddr_inet(&row.DestinationPrefix.Prefix) == key.destination.addr()
            && key.next_hop.map_or(hop.is_unspecified(), |want| hop == want)
    })
}

pub(in crate::routing) fn netsh(args: &[&str]) -> std::process::Output {
    Command::new("netsh")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("HARNESS: spawn netsh {args:?}: {e}"))
}

pub(in crate::routing) fn netsh_family(prefix: &str) -> &'static str {
    if prefix.contains(':') {
        "ipv6"
    } else {
        "ipv4"
    }
}

/// Whether the persistent store holds a route to `prefix`, on any interface.
fn in_persistent_store(prefix: &str) -> bool {
    in_store("persistent", prefix)
}

/// Whether `store` (`active` or `persistent`) holds a route to `prefix`, on any interface. `netsh` lists the persistent
/// routes of an adapter that is gone; `Get-NetRoute` does not.
pub(in crate::routing) fn in_store(store: &str, prefix: &str) -> bool {
    let store = format!("store={store}");
    let out = netsh(&["interface", netsh_family(prefix), "show", "route", &store]);
    assert!(out.status.success(), "HARNESS: netsh show route {store}: {out:?}");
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
        let probe = Self {
            index: index.to_string(),
        };
        let out = probe.netsh("add");
        assert!(
            out.status.success(),
            "HARNESS: netsh add route store=persistent: {out:?}"
        );
        probe
    }

    fn netsh(&self, verb: &str) -> std::process::Output {
        netsh(&[
            "interface",
            "ipv4",
            verb,
            "route",
            PERSISTENT_PROBE,
            &self.index,
            "store=persistent",
        ])
    }
}

impl Drop for PersistentProbe {
    fn drop(&mut self) {
        let out = self.netsh("delete");
        if !out.status.success() {
            eprintln!("HARNESS: the persistent probe {PERSISTENT_PROBE} may be left: {out:?}");
        }
    }
}

/// On-link and through a next hop, each route is in the active table exactly between its add and its delete, and never
/// in the persistent store. A delete that names another next hop leaves it.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn route_table_global_net_state_adds_and_deletes_a_route_on_its_interface_in_the_active_store_only() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let _cleanup = RemoveAdapter;
    let device = build_device();
    let luid = device.identity().luid();
    {
        let index = luid_index(luid)
            .expect("HARNESS: luid_index")
            .expect("HARNESS: the adapter has an index");
        let _probe = PersistentProbe::add(index);
        assert!(
            in_persistent_store(PERSISTENT_PROBE),
            "HARNESS: the persistent-store read does not see a persistent route"
        );
    }

    // (the prefix, its next hop, another next hop)
    let cases = [
        (PROBES[0], None, NEXT_HOP),
        (PROBES[1], None, LINK_LOCAL_HOP),
        (PROBES[0], Some(NEXT_HOP), OTHER_HOP),
        (PROBES[1], Some(LINK_LOCAL_HOP), OTHER_LINK_LOCAL_HOP),
    ];
    for (prefix, next_hop, other_hop) in cases {
        let route = key(luid, prefix, next_hop);
        assert!(!in_active_table(&route), "{route} before its add");
        assert_eq!(create(&route), CreateOutcome::Created, "{route}");
        assert!(in_active_table(&route), "{route} after its add");
        assert!(!in_persistent_store(prefix), "{route} is in the persistent store");

        let other = key(luid, prefix, Some(other_hop));
        assert_eq!(delete(&other), DeleteOutcome::NotFound, "{other}");
        assert!(in_active_table(&route), "{route}: the delete of {other} removed it");

        assert_eq!(delete(&route), DeleteOutcome::Deleted, "{route}");
        assert!(!in_active_table(&route), "{route} after its delete");
        assert_eq!(delete(&route), DeleteOutcome::NotFound, "{route} once it is gone");
    }
}

/// Neither a LUID whose adapter was deleted nor one no interface ever had takes a route or holds one.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn route_table_global_net_state_a_luid_no_interface_has_takes_no_route_and_holds_none() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let _cleanup = RemoveAdapter;
    let deleted_luid = build_device().identity().luid();
    for luid in [deleted_luid, NEVER_A_LUID] {
        wait_until_removed(luid);
        for prefix in PROBES {
            let route = key(luid, prefix, None);
            assert_eq!(create(&route), CreateOutcome::NoInterface, "{route}");
            assert_eq!(delete(&route), DeleteOutcome::NotFound, "{route}");
        }
    }
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn route_table_global_net_state_an_identical_route_is_already_there_and_another_next_hop_is_another_route() {
    let runtime = runtime();
    let _entered = runtime.enter();
    let _cleanup = RemoveAdapter;
    let device = build_device();
    let luid = device.identity().luid();
    let on_link = key(luid, PROBES[0], None);
    let first = key(luid, PROBES[0], Some(NEXT_HOP));
    let second = key(luid, PROBES[0], Some(OTHER_HOP));
    let routes = [&on_link, &first, &second];

    for route in routes {
        assert_eq!(create(route), CreateOutcome::Created, "{route}");
        assert_eq!(create(route), CreateOutcome::AlreadyThere, "{route} again");
    }
    for route in routes {
        assert!(in_active_table(route), "{route} beside the others");
    }
    for route in routes {
        assert_eq!(delete(route), DeleteOutcome::Deleted, "{route}");
        assert!(!in_active_table(route), "{route} after its delete");
    }
}
