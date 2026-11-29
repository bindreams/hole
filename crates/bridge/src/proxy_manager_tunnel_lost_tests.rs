//! A start whose TUN device is lost runs again (bindreams/hole#1429). Windows can restart or delete Hole's adapter
//! right after it is created; after the start answered, the supervisor restarts the session (`supervisor_tests.rs`).
//! `MockTunnel` states what each device does; what the manager does about it is production code.

use super::*;
use crate::test_support::mock_tunnel::{DeviceFate, HeldPoint, MockTunnel, MockTunnelState};

struct Harness {
    pm: ProxyManager<MockProxy, MockRouting>,
    tunnel: Arc<MockTunnelState>,
    routing: Arc<MockRoutingState>,
    dir: tempfile::TempDir,
}

fn harness(tunnel: MockTunnel) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let proxy = MockProxy::new();
    Harness {
        tunnel: tunnel.state_handle(),
        routing: routing.state(),
        pm: ProxyManager::new(proxy, routing, tunnel),
        dir,
    }
}

/// The target a Connect leaves behind (`ipc::persist_after_start` writes it), so the restart's cover decision reads
/// what it reads in production.
fn connected(h: &Harness) -> Target {
    let target = Target::Connected {
        config: Box::new(test_config()),
    };
    target_records::save(h.dir.path(), &target, None).unwrap();
    target
}

// During the start ====================================================================================================

/// Outcome A: wintun's orphan sweep deletes the adapter while it restarts, so the split routes name an interface
/// that is gone and the install fails. The start opens a fresh device and connects.
#[skuld::test]
fn a_device_deleted_during_the_start_is_opened_again() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([DeviceFate::Deleted]));
        h.routing.fail_next_installs.store(1, Ordering::SeqCst);

        let result = h.pm.start(&test_config()).await;

        assert!(
            result.is_ok(),
            "the start must connect over a fresh device, got {result:?}"
        );
        assert_eq!(h.tunnel.opens(), 2, "the lost device is replaced by a second open");
        assert_eq!(h.routing.install_calls.load(Ordering::SeqCst), 2);
        assert_eq!(h.pm.check_health(), None, "the session runs over a live device");
        h.pm.stop().await.unwrap();
    });
}

/// Outcome A inside the open: the adapter is deleted while the open still holds it, so the step after the deletion
/// fails. At each such step the start opens a fresh device and connects.
#[skuld::test]
fn a_device_deleted_while_it_is_opened_is_opened_again() {
    for point in HeldPoint::ALL {
        current_thread_rt().block_on(async {
            let mut h = harness(MockTunnel::with_fates([DeviceFate::DeletedDuringOpen(point)]));

            let result = h.pm.start(&test_config()).await;

            assert!(
                result.is_ok(),
                "{point:?}: the start must connect over a fresh device, got {result:?}"
            );
            assert_eq!(
                h.tunnel.opens(),
                2,
                "{point:?}: the lost device is replaced by a second open"
            );
            assert_eq!(
                h.pm.check_health(),
                None,
                "{point:?}: the session runs over a live device"
            );
            h.pm.stop().await.unwrap();
        });
    }
}

/// An open that fails over a device the OS still has is the start's failure, not a lost device: the start does not
/// run again.
#[skuld::test]
fn an_open_that_fails_over_a_live_device_fails_the_start() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([DeviceFate::FailsToOpen]));

        let result = h.pm.start(&test_config()).await;

        assert!(matches!(result, Err(ProxyError::RouteSetup(_))), "got {result:?}");
        assert_eq!(h.tunnel.opens(), 1);
        assert_eq!(h.pm.state(), ProxyState::Stopped);
    });
}

/// Outcome B before the answer: the restart kills the engine's session while the start runs, and the routes still
/// go in. The start does not answer for a dead engine: it opens a fresh device.
#[skuld::test]
fn an_engine_that_ends_during_the_start_is_not_acknowledged() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([DeviceFate::EngineEnded]));

        let result = h.pm.start(&test_config()).await;

        assert!(result.is_ok(), "got {result:?}");
        assert_eq!(h.tunnel.opens(), 2, "the start must not answer over the ended engine");
        assert_eq!(h.pm.check_health(), None, "the session runs over a live engine");
        h.pm.stop().await.unwrap();
    });
}

/// With the kill switch on and the target Connected (a reconnect), the lockdown block stays while the start runs
/// again: the lost attempt's cover is settled as a lost session's, not released as a failed start's.
#[skuld::test]
fn a_start_that_runs_again_keeps_the_lockdown_block() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([DeviceFate::EngineEnded]));
        lockdown_state::set_enabled(&CoverLock::acquire(h.dir.path()), true, None).unwrap();
        connected(&h);

        h.pm.start(&test_config()).await.unwrap();

        assert_eq!(h.tunnel.opens(), 2, "HARNESS: the start ran again");
        assert_eq!(h.routing.lockdown_engage_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            h.routing.lockdown_disengage_calls.load(Ordering::SeqCst),
            0,
            "the first attempt's lockdown block must not be lifted"
        );
        assert_eq!(h.routing.release_all_calls.load(Ordering::SeqCst), 0);
        h.pm.stop().await.unwrap();
    });
}

/// A Connect from `Off` with the kill switch on: the target the start moves toward is `Connected`, so the lost run's
/// block is kept for the next run, not released because the record still reads `Off`.
#[skuld::test]
fn a_connect_that_runs_again_keeps_the_lockdown_block() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([DeviceFate::EngineEnded]));
        lockdown_state::set_enabled(&CoverLock::acquire(h.dir.path()), true, None).unwrap();
        assert_eq!(target::load(h.dir.path()), Target::Off, "HARNESS: a Connect from Off");

        h.pm.start(&test_config()).await.unwrap();

        assert_eq!(h.tunnel.opens(), 2, "HARNESS: the start ran again");
        assert_eq!(h.routing.lockdown_engage_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            h.routing.release_all_calls.load(Ordering::SeqCst),
            0,
            "the block must not be lifted between the runs"
        );
        assert_eq!(h.routing.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
        assert_eq!(h.pm.cover_presence(), CoverPresence::Live);
        h.pm.stop().await.unwrap();
    });
}

/// A start whose lost run kept its block, and whose next run then fails, leaves no block: a failed start lifts what
/// it installed (T6), the lost run's included.
#[skuld::test]
fn a_start_that_ran_again_and_failed_leaves_no_block() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([
            DeviceFate::EngineEnded,
            DeviceFate::FailsToOpen,
        ]));
        lockdown_state::set_enabled(&CoverLock::acquire(h.dir.path()), true, None).unwrap();

        let result = h.pm.start(&test_config()).await;

        assert!(matches!(result, Err(ProxyError::RouteSetup(_))), "got {result:?}");
        assert_eq!(h.tunnel.opens(), 2, "HARNESS: the start ran again");
        assert_eq!(
            h.pm.cover_presence(),
            CoverPresence::Absent,
            "the failed start lifts its block"
        );
    });
}

/// The user's Cancel of a start whose lost run kept its block lifts that block too, as a cancelled start's own is.
#[skuld::test]
fn a_cancel_of_a_start_that_ran_again_lifts_its_block() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([
            DeviceFate::EngineEnded,
            DeviceFate::ParksUntilCancelled,
        ]));
        lockdown_state::set_enabled(&CoverLock::acquire(h.dir.path()), true, None).unwrap();
        let cancel = CancellationToken::new();
        let tunnel = Arc::clone(&h.tunnel);

        let config = test_config();
        let result = {
            let start = h.pm.start_cancellable(&config, Coverage::Uncovered, cancel.clone());
            tokio::pin!(start);
            tokio::select! {
                result = &mut start => result,
                () = tunnel.opens_reach(2) => {
                    cancel.cancel();
                    start.await
                }
            }
        };

        assert!(matches!(result, Err(ProxyError::Cancelled)), "got {result:?}");
        assert_eq!(
            h.pm.cover_presence(),
            CoverPresence::Absent,
            "the Cancel lifts the block"
        );
    });
}

/// A cancel ends a start that is running again; the start has no other limit.
#[skuld::test]
fn a_cancel_ends_a_start_that_runs_again() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::with_fates([
            DeviceFate::Deleted,
            DeviceFate::ParksUntilCancelled,
        ]));
        h.routing.fail_next_installs.store(1, Ordering::SeqCst);
        let cancel = CancellationToken::new();
        let tunnel = Arc::clone(&h.tunnel);

        let config = test_config();
        let result = {
            let start = h.pm.start_cancellable(&config, Coverage::Uncovered, cancel.clone());
            tokio::pin!(start);
            tokio::select! {
                result = &mut start => result,
                () = tunnel.opens_reach(2) => {
                    cancel.cancel();
                    start.await
                }
            }
        };

        assert!(matches!(result, Err(ProxyError::Cancelled)), "got {result:?}");
        assert_eq!(h.tunnel.opens(), 2);
        assert_eq!(h.pm.state(), ProxyState::Stopped);
    });
}

/// A route install that fails over a live device is the start's failure, not a lost device: the start does not run
/// again.
#[skuld::test]
fn a_failed_install_over_a_live_device_fails_the_start() {
    current_thread_rt().block_on(async {
        let mut h = harness(MockTunnel::new());
        h.routing.fail_install.store(true, Ordering::SeqCst);

        let result = h.pm.start(&test_config()).await;

        assert!(matches!(result, Err(ProxyError::RouteSetup(_))), "got {result:?}");
        assert_eq!(h.tunnel.opens(), 1);
        assert_eq!(h.pm.state(), ProxyState::Stopped);
    });
}
