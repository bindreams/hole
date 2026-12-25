//! The subscription against the real kernel. Adding a route needs elevation, so these run on the `tun` lane.
//! COUPLED NAMES: `routing_global_net_state_` puts them in `.config/nextest.toml`'s `global_net_state` group.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Waker};
use std::time::Duration;

use super::*;
use crate::test_utils::OwnedRoute;
use crate::{GLOBAL_NET_STATE, TUN};

/// TEST-NET-3: no traffic of the machine goes there.
const NETWORK: &str = "203.0.113.0/24";
const LOOPBACK: &str = if cfg!(target_os = "macos") {
    "lo0"
} else {
    "Loopback Pseudo-Interface 1"
};

/// The failure bound on the kernel's notification, which might never come.
const KERNEL_BOUND: Duration = Duration::from_secs(30);

/// Subscribes, and takes the wakes the machine's own changes already left.
fn subscribe_quietly() -> NetChanges {
    let mut changes = NetChanges::subscribe().expect("the subscription");
    let mut context = Context::from_waker(Waker::noop());
    while pin!(changes.next()).poll(&mut context).is_ready() {}
    changes
}

async fn assert_wakes(changes: &mut NetChanges, change: &str) {
    tokio::time::timeout(KERNEL_BOUND, changes.next())
        .await
        .unwrap_or_else(|_| panic!("{change} woke nobody within {KERNEL_BOUND:?}"))
        .expect("the wait");
}

fn block_on(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime")
        .block_on(test);
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_route_change_wakes_the_watcher() {
    block_on(async {
        let mut changes = subscribe_quietly();
        let waiting = tokio::spawn(async move { assert_wakes(&mut changes, "an added route").await });
        let route = OwnedRoute::add(NETWORK, LOOPBACK, None);
        waiting.await.expect("the waiting task");
        drop(route);
    });
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_change_before_the_wait_wakes_the_watcher() {
    block_on(async {
        let mut changes = subscribe_quietly();
        let route = OwnedRoute::add(NETWORK, LOOPBACK, None);
        assert_wakes(&mut changes, "a route added before the wait").await;
        drop(route);
    });
}
