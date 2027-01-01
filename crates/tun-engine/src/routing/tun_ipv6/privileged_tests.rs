//! COUPLED NAMES: `.config/nextest.toml`'s `global_net_state` group matches `routing_global_net_state_`.

use super::*;
use crate::test_utils::open_test_tun;
use crate::{GLOBAL_NET_STATE, TUN};

/// Needs a computer with IPv6 on.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_holes_open_adapter_has_ipv6() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime");
    let _entered = runtime.enter();
    let tun = open_test_tun();
    assert!(SystemTunIpv6.is_there(tun.device.identity()).expect("the row is read"));
}
