//! What the production callback does with each kind of notification. The kernel's own calls are
//! `net_change_tests.rs`'s.

use std::future::Future;
use std::pin::pin;
use std::ptr::{from_ref, null};
use std::task::{Context, Waker};

use windows::Win32::NetworkManagement::IpHelper::MibInitialNotification;

use super::*;

fn notify(changed: &Arc<Notify>, kind: MIB_NOTIFICATION_TYPE) {
    // SAFETY: the context is what `Source::open` registers, and the callback never reads the row.
    unsafe { on_change::<MIB_IPFORWARD_ROW2>(from_ref(changed).cast(), null(), kind) };
}

fn has_wake(changed: &Notify) -> bool {
    let mut context = Context::from_waker(Waker::noop());
    pin!(changed.notified()).poll(&mut context).is_ready()
}

#[skuld::test]
fn only_a_change_wakes_the_reader() {
    for (kind, wakes) in [
        (MibAddInstance, true),
        (MibDeleteInstance, true),
        (MibParameterNotification, true),
        (MibInitialNotification, false),
        (MIB_NOTIFICATION_TYPE(4), false),
    ] {
        let changed = Arc::new(Notify::new());
        notify(&changed, kind);
        assert_eq!(has_wake(&changed), wakes, "{kind:?}");
    }
}

#[skuld::test]
fn changes_nobody_waited_for_are_one_wake() {
    let changed = Arc::new(Notify::new());
    notify(&changed, MibAddInstance);
    notify(&changed, MibDeleteInstance);
    assert!(has_wake(&changed));
    assert!(!has_wake(&changed));
}

/// The wait is dropped after the change reached it and before it could return.
#[skuld::test]
fn a_dropped_wait_leaves_its_change_to_the_next() {
    let changed = Arc::new(Notify::new());
    {
        let mut wait = pin!(changed.notified());
        let mut context = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut context).is_pending());
        notify(&changed, MibAddInstance);
    }
    assert!(has_wake(&changed));
}
