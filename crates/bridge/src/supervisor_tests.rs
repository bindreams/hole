//! The supervisor acts on a session's death with no request in flight (bindreams/hole#1429, #1285). Each test drives
//! the supervisor by hand ([`ManualTask`]): it asserts that the death woke it, then drives it beside the test's own
//! lock of the manager. The supervisor is polled first, so it takes the free lock for its settle, and the test's lock
//! (FIFO) is taken once the settle is done. A missing wake fails by assertion, never by a hang. `MockTunnel` and
//! `MockProxy` state what dies; what the manager does about it is production code. Current-thread runtime.
#![allow(clippy::disallowed_methods)] // a test's root token stands in for an entry point's

use std::future::Future;
use std::sync::atomic::Ordering;

use tokio::sync::MutexGuard;
use tun_engine::routing::failclosed::{lockdown_state, CoverLock};
use tun_engine::routing::CoverPresence;

use super::*;
use crate::coverage::Coverage;
use crate::proxy::ProxyError;
use crate::proxy_manager::proxy_manager_tests::{
    test_config, MockProxy, MockProxyState, MockRouting, MockRoutingState,
};
use crate::proxy_manager::{ProxyState, DEATH_REASON, TUNNEL_LOST_REASON};
use crate::target::{self, SessionEvent, Target};
use crate::test_support::current_thread_rt;
use crate::test_support::manual_task::ManualTask;
use crate::test_support::mock_tunnel::{DeviceFate, MockTunnel, MockTunnelState};
use crate::test_support::target_records;

type Pm = ProxyManager<MockProxy, MockRouting>;

struct Harness {
    proxy: Arc<Mutex<Pm>>,
    tunnel: Arc<MockTunnelState>,
    routing: Arc<MockRoutingState>,
    proxy_state: Arc<MockProxyState>,
    dir: tempfile::TempDir,
    root: CancellationToken,
}

/// Lockdown on and the target `Connected`, as a Connect leaves them.
fn harness(tunnel: MockTunnel) -> Harness {
    harness_with(tunnel, MockProxy::new())
}

fn harness_with(tunnel: MockTunnel, proxy: MockProxy) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    Harness {
        tunnel: tunnel.state_handle(),
        routing: routing.state(),
        proxy_state: proxy.state_handle(),
        proxy: Arc::new(Mutex::new(ProxyManager::new(proxy, routing, tunnel))),
        dir,
        root: CancellationToken::new(),
    }
}

impl Harness {
    /// Start a session and record the target a Connect records.
    async fn connect(&self) {
        self.proxy.lock().await.start(&test_config()).await.unwrap();
        target_records::save(self.dir.path(), &connected(), None).unwrap();
    }

    /// The supervisor, polled once so it waits on the session committed last.
    fn supervisor(&self) -> ManualTask<impl Future<Output = ()>> {
        let watches = self.proxy.try_lock().unwrap().session_watches();
        let mut supervisor = ManualTask::new(supervise(Arc::clone(&self.proxy), watches, self.root.clone()));
        assert!(supervisor.poll().is_pending(), "HARNESS: the supervisor waits");
        supervisor
    }

    fn presence(&self) -> CoverPresence {
        *self.routing.cover_presence.lock().unwrap()
    }

    /// End the supervisor through the root token, and the session it left.
    async fn finish<F: Future<Output = ()>>(self, mut supervisor: ManualTask<F>) {
        self.root.cancel();
        assert!(supervisor.poll().is_ready(), "the root token ends the supervisor");
        self.proxy.lock().await.stop().await.unwrap();
    }
}

/// A log of what the current thread traces from here on, while the guard lives.
fn capture_log() -> (garter::test_utils::WaitableWriter, tracing::subscriber::DefaultGuard) {
    let writer = garter::test_utils::WaitableWriter::new();
    let sink = writer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_ansi(false)
        .finish();
    (writer, garter::tracing_test::set_default_in_current_thread(subscriber))
}

fn connected() -> Target {
    Target::Connected {
        config: Box::new(test_config()),
    }
}

/// The death woke `supervisor`: drive it through its settle and return the lock taken after it. The supervisor is
/// left waiting on the next session, polled by hand again.
async fn after_the_settle<'a, F: Future<Output = ()>>(
    supervisor: &mut ManualTask<F>,
    proxy: &'a Mutex<Pm>,
) -> MutexGuard<'a, Pm> {
    assert!(
        supervisor.woken(),
        "the death must wake the supervisor; no request is in flight"
    );
    let pm = supervisor.run_until(proxy.lock()).await;
    assert!(
        supervisor.poll().is_pending(),
        "the supervisor waits on the next session"
    );
    pm
}

/// Drive the woken `supervisor` until its restart has lost two devices. The restart holds the proxy lock; a
/// supervisor that did not restart lets go of it, and the test's lock fails the wait by assertion.
pub(crate) async fn until_the_restart_loops<P: Proxy, R: Routing, D: Dns, F: Future<Output = ()>>(
    supervisor: &mut ManualTask<F>,
    proxy: &Mutex<ProxyManager<P, R, D>>,
    tunnel: &MockTunnelState,
) {
    assert!(supervisor.woken(), "HARNESS: the death woke the supervisor");
    supervisor
        .run_until(async {
            tokio::select! {
                () = tunnel.opens_reach(3) => {}
                _ = proxy.lock() => panic!("the supervisor did not restart the session"),
            }
        })
        .await;
}

/// Outcome B after the answer: the engine ends under a running session. The supervisor restarts the session toward
/// the same target, and reports no death.
#[skuld::test]
fn an_engine_that_ends_restarts_the_session() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();

        h.tunnel.end_engine(0).await;
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(h.tunnel.opens(), 2, "the session runs over a second device");
        assert_eq!(
            h.proxy_state.start_calls.load(Ordering::SeqCst),
            2,
            "the whole session restarted"
        );
        assert_eq!(pm.state(), ProxyState::Running);
        assert_eq!(pm.death_reason(), None);
        assert_eq!(target::load(h.dir.path()), connected(), "the target stays Connected");
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// A restarted session is watched too: its own death restarts it again.
#[skuld::test]
fn a_restarted_session_is_watched() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();
        h.tunnel.end_engine(0).await;
        drop(after_the_settle(&mut supervisor, &h.proxy).await);
        assert_eq!(h.tunnel.opens(), 2, "HARNESS: the first restart");

        h.tunnel.end_engine(1).await;
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(h.tunnel.opens(), 3);
        assert_eq!(pm.state(), ProxyState::Running);
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// The adapter is deleted under a running session. The deletion's one signal is the engine's end (its read fails at
/// once, as measured on Windows), and the supervisor restarts the session.
#[skuld::test]
fn a_device_deleted_under_a_running_session_restarts_it() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();

        h.tunnel.delete_device(0).await;
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(h.tunnel.opens(), 2);
        assert_eq!(pm.state(), ProxyState::Running);
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// With the kill switch on, the lockdown block stays across the restart: the teardown keeps the cover, and the
/// restarted session installs its own.
#[skuld::test]
fn a_lost_tunnel_keeps_the_lockdown_block_across_the_restart() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        assert_eq!(h.presence(), CoverPresence::Live, "HARNESS: the start engaged lockdown");
        let mut supervisor = h.supervisor();

        h.tunnel.end_engine(0).await;
        drop(after_the_settle(&mut supervisor, &h.proxy).await);

        assert_eq!(h.tunnel.opens(), 2, "the session restarted");
        assert_eq!(
            h.routing.release_all_calls.load(Ordering::SeqCst),
            0,
            "the restart must not open the host"
        );
        assert_eq!(h.routing.lockdown_engage_calls.load(Ordering::SeqCst), 2);
        assert_eq!(h.presence(), CoverPresence::Live);
        h.finish(supervisor).await;
    });
}

/// A dead proxy is a give-up, not a lost tunnel: the session stops, does not start again, the target is `Off`, and
/// the block is lifted (`cover_step` over `Off`).
#[skuld::test]
fn a_dead_proxy_gives_the_target_up() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();

        h.proxy_state.crash();
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(pm.state(), ProxyState::Stopped);
        assert_eq!(h.proxy_state.start_calls.load(Ordering::SeqCst), 1, "no restart");
        assert_eq!(pm.death_reason(), Some(DEATH_REASON));
        assert_eq!(target::load(h.dir.path()), Target::Off);
        assert_eq!(h.presence(), CoverPresence::Absent);
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// A restart that fails gives the target up: the session stays stopped, the target is `Off`, the block is lifted, and
/// the reason says the tunnel was lost.
#[skuld::test]
fn a_restart_that_fails_gives_the_target_up() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::with_fates([DeviceFate::Works, DeviceFate::FailsToOpen]));
        h.connect().await;
        let mut supervisor = h.supervisor();

        h.tunnel.end_engine(0).await;
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(h.tunnel.opens(), 2, "HARNESS: the restart ran");
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert_eq!(pm.death_reason(), Some(TUNNEL_LOST_REASON));
        assert_eq!(
            target::load(h.dir.path()),
            Target::Off,
            "the next boot does not reconnect"
        );
        assert_eq!(
            h.presence(),
            CoverPresence::Absent,
            "the block does not outlive the give-up"
        );
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// The process stops while the supervisor's restart keeps losing its device: the exit cancels the restart through the
/// start slot, the supervisor returns, and the block stays for the next bridge.
#[skuld::test]
fn an_exit_ends_a_restart_that_keeps_losing_its_device() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::with_fates([DeviceFate::Works]).then_every(DeviceFate::EngineEnded));
        h.connect().await;
        let slot = h.proxy.lock().await.start_cancel_handle();
        let mut supervisor = h.supervisor();
        h.tunnel.end_engine(0).await;
        until_the_restart_loops(&mut supervisor, &h.proxy, &h.tunnel).await;

        slot.exit(&h.root);
        let opens = h.tunnel.opens() + 2;
        let ended = supervisor
            .finish_or(async {
                tokio::select! {
                    biased;
                    () = h.tunnel.opens_reach(opens) => panic!("the exit did not end the restart"),
                    _ = h.proxy.lock() => {}
                }
            })
            .await;
        assert!(
            ended.is_ok(),
            "the supervisor must return once the exit has ended its restart"
        );

        let mut pm = h.proxy.lock().await;
        assert_eq!(pm.state(), ProxyState::Stopped);
        pm.stop_with(SessionEvent::ProcessExiting).await.unwrap();
        assert_eq!(target::load(h.dir.path()), connected());
        assert_eq!(
            h.presence(),
            CoverPresence::Live,
            "the block must stay for the next bridge"
        );
    });
}

/// A session the user stopped ends too, and its end is that stop's: the supervisor wakes, finds it is not the running
/// session, and starts nothing.
#[skuld::test]
fn a_stopped_session_is_not_restarted() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();

        h.proxy.lock().await.stop().await.unwrap();
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(pm.state(), ProxyState::Stopped);
        assert_eq!(h.tunnel.opens(), 1);
        assert_eq!(h.proxy_state.start_calls.load(Ordering::SeqCst), 1);
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// The user stops a session and connects again before the supervisor runs: the old session's end belongs to that
/// stop, and the supervisor leaves the new session alone and watches it.
#[skuld::test]
fn the_end_of_a_session_the_user_replaced_leaves_the_new_one_alone() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();

        h.proxy.lock().await.stop().await.unwrap();
        h.connect().await;
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(pm.state(), ProxyState::Running);
        assert_eq!(h.tunnel.opens(), 2, "only the user's two connects opened a device");
        assert_eq!(
            h.proxy_state.stop_calls.load(Ordering::SeqCst),
            1,
            "only the user's stop"
        );
        drop(pm);
        h.tunnel.end_engine(1).await;
        drop(after_the_settle(&mut supervisor, &h.proxy).await);
        assert_eq!(h.tunnel.opens(), 3, "the new session is watched");
        h.finish(supervisor).await;
    });
}

/// A teardown that fails after a death is logged with its cause, where the supervisor runs it.
#[skuld::test]
fn a_failed_teardown_after_a_death_logs_the_cause() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        h.proxy_state.fail_stop.store(true, Ordering::SeqCst);
        let (writer, _g) = capture_log();
        let mut supervisor = h.supervisor();

        h.proxy_state.crash();
        drop(after_the_settle(&mut supervisor, &h.proxy).await);

        let log = writer.snapshot();
        assert!(
            log.contains("error tearing down proxy after the session died")
                && log.contains(crate::test_support::MOCK_ROOT_CAUSE),
            "bridge.log must name the cause: {log}"
        );
        h.root.cancel();
        assert!(supervisor.poll().is_ready());
    });
}

/// A settle that panics (here the restart's proxy start) is logged, and the supervisor goes on supervising: the next
/// session's death is settled too.
#[skuld::test]
fn a_settle_that_panics_is_logged_and_a_later_death_is_still_settled() {
    current_thread_rt().block_on(async {
        let starts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counted = Arc::clone(&starts);
        // The second start is the first death's restart.
        let proxy = MockProxy::new().with_start_hook(move || {
            if counted.fetch_add(1, Ordering::SeqCst) == 1 {
                panic!("HARNESS: the restart's proxy start panics");
            }
        });
        let h = harness_with(MockTunnel::new(), proxy);
        h.connect().await;
        let (writer, _g) = capture_log();
        let mut supervisor = h.supervisor();

        h.tunnel.end_engine(0).await;
        drop(after_the_settle(&mut supervisor, &h.proxy).await);
        assert_eq!(
            starts.load(Ordering::SeqCst),
            2,
            "HARNESS: the restart ran and panicked"
        );
        let log = writer.snapshot();
        assert!(
            log.contains("settling a session's death panicked"),
            "bridge.log must record the panic: {log}"
        );

        h.connect().await;
        let last = h.tunnel.opens() - 1;
        h.tunnel.end_engine(last).await;
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;

        assert_eq!(pm.state(), ProxyState::Running, "the later death was settled");
        assert_eq!(h.tunnel.opens(), last + 2, "the later session was restarted");
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// A Connect that takes the manager after the engine ended and before the supervisor does: it starts a new session
/// instead of answering "already running" for the dead one, the block stays, and the supervisor then leaves the new
/// session alone.
#[skuld::test]
fn a_start_before_the_supervisor_settles_a_lost_tunnel_starts_a_new_session() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();
        h.tunnel.end_engine(0).await;

        let started = h.proxy.lock().await.start(&test_config()).await;

        assert!(
            started.is_ok(),
            "the start must replace the dead session, got {started:?}"
        );
        assert_eq!(h.tunnel.opens(), 2, "the start ran over a new device");
        assert_eq!(
            h.proxy_state.stop_calls.load(Ordering::SeqCst),
            1,
            "the dead session was torn down"
        );
        assert_eq!(
            h.routing.release_all_calls.load(Ordering::SeqCst),
            0,
            "the start must not open the host"
        );
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;
        assert_eq!(pm.state(), ProxyState::Running);
        assert_eq!(h.tunnel.opens(), 2, "the supervisor leaves the new session alone");
        assert_eq!(h.presence(), CoverPresence::Live);
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// The same for a dead proxy: the Connect starts a new session, and the death's reason does not outlive it.
#[skuld::test]
fn a_start_before_the_supervisor_settles_a_dead_proxy_starts_a_new_session() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();
        h.proxy_state.crash();

        let started = h.proxy.lock().await.start(&test_config()).await;

        assert!(
            started.is_ok(),
            "the start must replace the dead session, got {started:?}"
        );
        assert_eq!(h.proxy_state.start_calls.load(Ordering::SeqCst), 2);
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;
        assert_eq!(pm.state(), ProxyState::Running);
        assert_eq!(pm.death_reason(), None);
        assert_eq!(
            h.proxy_state.start_calls.load(Ordering::SeqCst),
            2,
            "the supervisor leaves the new session alone"
        );
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// With the kill switch on, a Connect that replaces a dead proxy's session settles its block against the `Connected`
/// target the Connect moves toward, not the `Off` the death recorded: the host stays blocked from the teardown to the
/// new install.
#[skuld::test]
fn a_start_that_replaces_a_dead_session_keeps_the_lockdown_block() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();
        h.proxy_state.crash();

        let started = h.proxy.lock().await.start(&test_config()).await;

        assert!(started.is_ok(), "got {started:?}");
        assert_eq!(
            h.proxy_state.stop_calls.load(Ordering::SeqCst),
            1,
            "PRECONDITION: the dead session was torn down"
        );
        assert_eq!(
            h.routing.release_all_calls.load(Ordering::SeqCst),
            0,
            "the block must not be lifted between the dead session's teardown and the new install"
        );
        assert_eq!(h.presence(), CoverPresence::Live);
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// The same Connect, failing over a live device: it leaves no block, the one it kept from the dead session included.
#[skuld::test]
fn a_start_that_replaces_a_dead_session_and_fails_leaves_no_block() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::with_fates([DeviceFate::Works, DeviceFate::FailsToOpen]));
        h.connect().await;
        let mut supervisor = h.supervisor();
        h.proxy_state.crash();

        let started = h.proxy.lock().await.start(&test_config()).await;

        assert!(started.is_err(), "PRECONDITION: the second open fails, got {started:?}");
        assert_eq!(h.tunnel.opens(), 2, "PRECONDITION: the start reached its open");
        assert_eq!(h.presence(), CoverPresence::Absent, "a failed Connect leaves no block");
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;
        drop(pm);
        h.finish(supervisor).await;
    });
}

/// The same Connect, cancelled by the user before it runs: the Cancel lifts the block it kept, as for a start that
/// ran.
#[skuld::test]
fn a_cancelled_start_that_replaces_a_dead_session_lifts_the_block() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new());
        h.connect().await;
        let mut supervisor = h.supervisor();
        h.proxy_state.crash();
        let cancel = h.root.child_token();
        cancel.cancel();

        let started = h
            .proxy
            .lock()
            .await
            .start_cancellable(&test_config(), Coverage::Uncovered, cancel)
            .await;

        assert!(matches!(started, Err(ProxyError::Cancelled)), "got {started:?}");
        assert_eq!(
            h.proxy_state.stop_calls.load(Ordering::SeqCst),
            1,
            "PRECONDITION: the dead session was torn down"
        );
        assert_eq!(h.tunnel.opens(), 1, "PRECONDITION: the cancelled start opened nothing");
        assert_eq!(h.presence(), CoverPresence::Absent, "the Cancel lifts the block");
        let pm = after_the_settle(&mut supervisor, &h.proxy).await;
        drop(pm);
        h.finish(supervisor).await;
    });
}
