//! Privileged-lane proof that [`lookup_route`] sees a route exactly while it is on the interface it names, and that a
//! teardown deletes it by the index its LUID has: it builds a real wintun adapter, adds probe routes on it, deletes
//! them with the production delete, and reads the table between.
//!
//! Runs on the elevated `tun` lane only (creating a wintun adapter and adding routes need elevation). Isolation is
//! `serial = TUN` plus `.config/nextest.toml`'s `global_net_state` group. COUPLED NAMES: the test name carries
//! `route_table_global_net_state_`, which that group's filter matches; the `GLOBAL_NET_STATE` label and
//! `cargo xtask verify-global-net-state-labels` catch a rename that leaves them apart.
//!
//! The device is `rtable-hole`, outside `hole-tun*`, so neither it nor `remove_adapter`'s `<name>*` sweep can touch a
//! bridge's adapter on the box.

use std::net::{IpAddr, Ipv4Addr};

use smoltcp::wire::IpCidr;

use super::super::{exec_teardown, netsh_delete, BestEffortPhase, RouteId};
use super::{lookup_route, RoutePresence, RouteTarget};
use crate::device::{Device, MutDeviceConfig};
use crate::test_utils::OwnedRoute;
use crate::{GLOBAL_NET_STATE, TUN};

const DEVICE_NAME: &str = "rtable-hole";
/// RFC 5737 TEST-NET-3 and RFC 3849 documentation space: never routed, so their only routes are the probes.
const PROBES: [&str; 2] = ["203.0.113.0/24", "2001:db8:1416::/48"];

struct RemoveAdapter;
impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        crate::test_utils::adapter_cleanup::remove_adapter(DEVICE_NAME);
    }
}

fn presence(luid: u64, prefix: IpCidr) -> RoutePresence {
    let target = RouteTarget::new(luid, prefix);
    lookup_route(&target).unwrap_or_else(|e| panic!("reading the route table for {target:?} failed: {e}"))
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn route_table_global_net_state_sees_a_route_only_on_its_own_interface_while_it_is_there() {
    let loopback = crate::gateway::best_route(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1")
        .interface_luid;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime");
    rt.block_on(async move {
        crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
        let _cleanup = RemoveAdapter;
        let device = Device::build(|c: &mut MutDeviceConfig| {
            c.tun_name = DEVICE_NAME.into();
            c.mtu = 1400;
            c.ipv4 = Some("10.255.240.1/24".parse().expect("literal"));
            c.ipv6 = Some("fda6:578a:3ba9::1/64".parse().expect("literal"));
        })
        .expect("HARNESS: Device::build");
        let alias = device.identity().alias().to_string();
        let luid = device.identity().luid();

        for text in PROBES {
            let prefix: IpCidr = text.parse().expect("literal");
            assert_eq!(
                presence(luid, prefix),
                RoutePresence::RouteAbsent,
                "{text} before its add"
            );

            let route = OwnedRoute::add(text, &alias, None);
            assert_eq!(
                presence(luid, prefix),
                RoutePresence::RoutePresent,
                "{text} after its add"
            );
            assert_eq!(
                presence(loopback, prefix),
                RoutePresence::RouteAbsent,
                "{text} is on {alias}, not on loopback: the read keys on the interface"
            );

            // The delete a teardown issues: netsh naming the interface by the index the LUID has now.
            let delete = netsh_delete(RouteId::SplitV4Low, RouteTarget::new(luid, prefix), None);
            let deleted = exec_teardown(&delete, BestEffortPhase::Teardown);
            assert!(
                deleted.is_ok(),
                "{text}: the delete by index did not confirm: {deleted:?}"
            );
            assert_eq!(
                presence(luid, prefix),
                RoutePresence::RouteAbsent,
                "{text} after its delete"
            );
            // The production delete removed it; the harness has nothing left to remove.
            std::mem::forget(route);
        }
    });
}
