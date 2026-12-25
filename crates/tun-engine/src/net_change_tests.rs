//! The subscription over changes the test makes up, and against the real kernel. Changing the real kernel's routes and
//! interfaces needs elevation, so those tests run on the `tun` lane.
//! COUPLED NAMES: `routing_global_net_state_` puts them in `.config/nextest.toml`'s `global_net_state` group.

use std::cell::RefCell;
use std::future::{poll_fn, Future};
use std::pin::{pin, Pin};
use std::task::Poll;
use std::time::Duration;

use tun::AbstractDevice;

use super::platform::platform_tests::{source, Kernel};
use super::*;
use crate::test_utils::{open_test_tun, route_in_table, OwnedRoute};
use crate::{GLOBAL_NET_STATE, TUN};

pub(super) fn block_on(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("HARNESS: build tokio runtime")
        .block_on(test);
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    poll_fn(|context| Poll::Ready(future.as_mut().poll(context))).await
}

// Made-up changes =====================================================================================================

/// Whether what `kernel` has announced so far wakes the reader.
pub(super) async fn wakes(changes: &mut NetChanges, kernel: &Kernel) -> bool {
    let mut wait = pin!(changes.next());
    poll_fn(|context| match wait.as_mut().poll(context) {
        Poll::Ready(outcome) => {
            outcome.expect("the wait");
            Poll::Ready(true)
        }
        Poll::Pending if kernel.is_heard() => Poll::Ready(false),
        Poll::Pending => Poll::Pending,
    })
    .await
}

#[skuld::test]
fn changes_nobody_waited_for_are_one_wake() {
    block_on(async {
        let (source, kernel) = source();
        let mut changes = NetChanges(source);
        kernel.change();
        kernel.change();
        assert!(wakes(&mut changes, &kernel).await, "two changes woke nobody");
        assert!(
            !wakes(&mut changes, &kernel).await,
            "a second wake for changes already answered"
        );
    });
}

/// The wait is dropped after the change was announced and before it could return.
#[skuld::test]
fn a_dropped_wait_leaves_its_change_to_the_next() {
    block_on(async {
        let (source, kernel) = source();
        let mut changes = NetChanges(source);
        {
            let mut wait = pin!(changes.next());
            assert!(poll_once(wait.as_mut()).await.is_pending());
            kernel.change();
        }
        assert!(
            wakes(&mut changes, &kernel).await,
            "the change went with the dropped wait"
        );
    });
}

// The real kernel =====================================================================================================

/// TEST-NET-3: no traffic of the machine goes there.
const NETWORK: &str = "203.0.113.0/24";
const LOOPBACK: &str = if cfg!(target_os = "macos") {
    "lo0"
} else {
    "Loopback Pseudo-Interface 1"
};

/// The failure bound on the kernel's notification, which might never come.
const KERNEL_BOUND: Duration = Duration::from_secs(30);

/// Reads the state after each wake, as the subscription asks, until `changed` finds the test's own change in it.
async fn read_until(changes: &mut NetChanges, changed: impl Fn() -> bool) {
    loop {
        changes.next().await.expect("the wait");
        if changed() {
            return;
        }
    }
}

async fn assert_seen(reader: impl Future<Output = ()>, change: &str) {
    tokio::time::timeout(KERNEL_BOUND, reader)
        .await
        .unwrap_or_else(|_| panic!("no wake led the reader to {change} within {KERNEL_BOUND:?}"));
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_route_change_wakes_the_watcher() {
    block_on(async {
        let mut changes = NetChanges::subscribe().expect("the subscription");
        let mut reader = pin!(read_until(&mut changes, || route_in_table(NETWORK).is_some()));
        assert!(
            poll_once(reader.as_mut()).await.is_pending(),
            "the reader is not waiting"
        );
        let _route = OwnedRoute::add(NETWORK, LOOPBACK, None);
        assert_seen(reader, "the added route").await;
    });
}

#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_a_change_before_the_wait_wakes_the_watcher() {
    block_on(async {
        let mut changes = NetChanges::subscribe().expect("the subscription");
        let _route = OwnedRoute::add(NETWORK, LOOPBACK, None);
        let reader = read_until(&mut changes, || route_in_table(NETWORK).is_some());
        assert_seen(reader, "the route added before the wait").await;
    });
}

/// A new MTU changes the interface and no route.
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn routing_global_net_state_an_interface_change_wakes_the_watcher() {
    /// Not the test TUN's own, and enough for IPv6.
    const MTU: u16 = 1300;
    block_on(async {
        let tun = open_test_tun();
        let _adapter = tun.adapter;
        let device = RefCell::new(tun.device.into_inner().0);
        let mtu = || device.borrow().mtu().expect("HARNESS: read the MTU");
        assert_ne!(mtu(), MTU, "HARNESS: the TUN has the new MTU already");

        let mut changes = NetChanges::subscribe().expect("the subscription");
        let mut reader = pin!(read_until(&mut changes, || mtu() == MTU));
        assert!(
            poll_once(reader.as_mut()).await.is_pending(),
            "the reader is not waiting"
        );
        device.borrow_mut().set_mtu(MTU).expect("HARNESS: set the MTU");
        assert_seen(reader, "the new MTU").await;
    });
}
