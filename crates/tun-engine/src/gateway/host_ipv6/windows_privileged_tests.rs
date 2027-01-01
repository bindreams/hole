//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` group matches `gateway_global_net_state_`.

use super::*;
use crate::test_utils::open_test_tun;
use crate::{GLOBAL_NET_STATE, TUN};

/// Hole's own adapter keeps IPv6 where a person took it off every other one, so a tunnel goes up there.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn gateway_global_net_state_holes_open_adapter_is_a_network_adapter_with_ipv6() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime");
    let _entered = runtime.enter();
    let tun = open_test_tun();
    let luid = tun.device.identity().luid();

    let listed = interfaces(AF_INET6).expect("the table is read");
    assert!(listed.contains(&luid), "{luid:#x} is not in {listed:x?}");
    assert_eq!(host_ipv6_from(Ok(vec![luid]), Ok(0xFF), Ok(false)), HostIpv6::Enabled);
}
