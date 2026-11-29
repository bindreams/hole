//! Privileged-lane proof that the host IPv6 read sees a wintun adapter: an adapter holding IPv6 is one of the host's
//! IPv6 interfaces, so a host whose only IPv6 interface besides loopback is a TUN (Hole's own, or another VPN's) reads
//! as having IPv6.
//!
//! Runs on the elevated `tun` lane only (creating a wintun adapter needs elevation). Isolation is `serial = TUN` plus
//! `.config/nextest.toml`'s `global_net_state` group: the test reads the host's whole IPv6 interface table. COUPLED
//! NAME: the test name carries `gateway_global_net_state_`, which that group's filter matches; the `GLOBAL_NET_STATE`
//! label and `cargo xtask verify-global-net-state-labels` catch a rename that leaves them apart.
//!
//! The device is `gw6t-hole`, outside `hole-tun*`, so neither it nor `remove_adapter`'s `<name>*` sweep can touch a
//! bridge's adapter on the box.

use super::{host_ipv6_from, ipv6_interface_luids, HostIpv6};
use crate::device::{Assigned, Device, MutDeviceConfig};
use crate::{GLOBAL_NET_STATE, TUN};

const DEVICE_NAME: &str = "gw6t-hole";

struct RemoveAdapter;
impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        crate::test_utils::adapter_cleanup::remove_adapter(DEVICE_NAME);
    }
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn gateway_global_net_state_a_wintun_adapter_with_ipv6_is_an_ipv6_interface_of_the_host() {
    crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
    let _cleanup = RemoveAdapter;
    let device = Device::build(|c: &mut MutDeviceConfig| {
        c.tun_name = DEVICE_NAME.into();
        c.mtu = 1400;
        c.ipv4 = Some("10.255.244.1/24".parse().expect("literal"));
        c.ipv6 = Some("fda6:578a:3ba7::1/64".parse().expect("literal"));
    })
    .expect("HARNESS: Device::build");
    assert_eq!(
        device.ipv6_assigned(),
        Some(Assigned::Address),
        "precondition: the adapter holds its IPv6 address"
    );
    let luid = device.identity().luid();

    let luids = ipv6_interface_luids().expect("the IPv6 interface table must be readable");
    assert!(
        luids.contains(&luid),
        "the adapter {luid:#x} must be listed among the host's IPv6 interfaces: {luids:x?}"
    );
    assert_eq!(
        host_ipv6_from(Ok(vec![luid]), Ok(0xFF)),
        HostIpv6::Enabled,
        "a wintun adapter is not loopback, whatever DisabledComponents says"
    );
}
