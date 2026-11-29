//! A stop reaches a start that keeps losing its TUN device (bindreams/hole#1429). Such a start runs again with no cap
//! while it holds the proxy lock, so a stop that waited for the lock would wait for as long as the device keeps being
//! lost. `MockTunnel` loses every device the start opens; each test fails by assertion, on a count of further opens,
//! if the stop does not end the start. Current-thread runtime: the start runs only while the test awaits.

use super::*;
use crate::proxy_manager::proxy_manager_tests::{
    test_config, MockProxy as PmProxy, MockProxyState, MockRouting as PmRouting, MockRoutingState,
};
use crate::supervisor::supervise;
use crate::supervisor::supervisor_tests::until_the_restart_loops;
use crate::target::SessionEvent;
use crate::test_support::current_thread_rt;
use crate::test_support::manual_task::ManualTask;
use crate::test_support::mock_tunnel::{DeviceFate, MockTunnel, MockTunnelState};
use crate::test_support::target_records;
use tun_engine::routing::CoverPresence;

type Pm = ProxyManager<PmProxy, PmRouting>;

struct Harness {
    proxy: Arc<Mutex<Pm>>,
    tunnel: Arc<MockTunnelState>,
    routing: Arc<MockRoutingState>,
    proxy_state: Arc<MockProxyState>,
    dir: tempfile::TempDir,
}

/// Lockdown on and the target `Connected` (a reconnect), so the lost attempts keep their block and only a stop's own
/// event decides it.
fn harness(tunnel: MockTunnel) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let routing = PmRouting::new(dir.path().to_path_buf());
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    target_records::save(
        dir.path(),
        &Target::Connected {
            config: Box::new(test_config()),
        },
        None,
    )
    .unwrap();
    let proxy = PmProxy::new();
    Harness {
        tunnel: tunnel.state_handle(),
        routing: routing.state(),
        proxy_state: proxy.state_handle(),
        proxy: Arc::new(Mutex::new(ProxyManager::new(proxy, routing, tunnel))),
        dir,
    }
}

impl Harness {
    fn ipc_state(&self) -> Arc<IpcState<PmProxy, PmRouting>> {
        Arc::new(IpcState::new(
            Arc::clone(&self.proxy),
            "test",
            self.dir.path().to_path_buf(),
            PathBuf::new(),
        ))
    }

    fn presence(&self) -> CoverPresence {
        *self.routing.cover_presence.lock().unwrap()
    }
}

/// A Disconnect during a Connect whose every device is lost: the Disconnect returns, the session is stopped, and the
/// block is lifted (the target is now `Off`).
#[skuld::test]
fn a_disconnect_ends_a_connect_that_keeps_losing_its_device() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new().then_every(DeviceFate::EngineEnded));
        let state = h.ipc_state();
        let start = tokio::spawn(handle_start(
            axum::extract::State(Arc::clone(&state)),
            axum::http::HeaderMap::new(),
            Json(test_config()),
        ));
        h.tunnel.opens_reach(3).await;

        let stopped = h
            .tunnel
            .before_two_more_opens(handle_stop(axum::extract::State(Arc::clone(&state))))
            .await;

        assert!(stopped.is_ok(), "the Disconnect must succeed");
        let started = start.await.unwrap();
        assert!(
            matches!(started, Err(StartHandlerError::Failed(StartError::Cancelled))),
            "got {started:?}"
        );
        assert_eq!(h.proxy.lock().await.state(), ProxyState::Stopped);
        assert_eq!(target::load(h.dir.path()), Target::Off);
        assert_eq!(
            h.presence(),
            CoverPresence::Absent,
            "the Disconnect must lift the block"
        );
    });
}

/// A Disconnect during the supervisor's restart of a session whose every new device is lost.
#[skuld::test]
fn a_disconnect_ends_a_session_restart_that_keeps_losing_its_device() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::with_fates([DeviceFate::Works]).then_every(DeviceFate::EngineEnded));
        let state = h.ipc_state();
        h.proxy.lock().await.start(&test_config()).await.unwrap();
        #[allow(clippy::disallowed_methods)] // the test's stand-in for an entry point's root token
        let root = CancellationToken::new();
        let watches = h.proxy.lock().await.session_watches();
        let mut supervisor = ManualTask::new(supervise(Arc::clone(&h.proxy), watches, root.clone()));
        assert!(supervisor.poll().is_pending(), "HARNESS: the supervisor waits");
        h.tunnel.end_engine(0).await;
        until_the_restart_loops(&mut supervisor, &h.proxy, &h.tunnel).await;

        let stopped = supervisor
            .run_until(
                h.tunnel
                    .before_two_more_opens(handle_stop(axum::extract::State(Arc::clone(&state)))),
            )
            .await;

        assert!(stopped.is_ok(), "the Disconnect must succeed");
        let pm = h.proxy.lock().await;
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert_eq!(pm.death_reason(), None, "a Disconnect is not a lost tunnel");
        drop(pm);
        assert_eq!(target::load(h.dir.path()), Target::Off);
        assert_eq!(
            h.presence(),
            CoverPresence::Absent,
            "the Disconnect must lift the block"
        );
        root.cancel();
        assert!(supervisor.poll().is_ready());
    });
}

/// A Disconnect whose request goes away (the app quits, the request times out) once it has cancelled a Connect that
/// keeps losing its device: the Connect kept its block for this stop to settle, and the stop still runs and lifts it.
#[skuld::test]
fn a_disconnect_whose_request_goes_away_still_lifts_the_block() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new().then_every(DeviceFate::EngineEnded));
        let state = h.ipc_state();
        let start = tokio::spawn(handle_start(
            axum::extract::State(Arc::clone(&state)),
            axum::http::HeaderMap::new(),
            Json(test_config()),
        ));
        h.tunnel.opens_reach(3).await;

        // The request cancels the Connect and waits for the lock, which the Connect holds until it has ended.
        let mut stop = ManualTask::new(handle_stop(axum::extract::State(Arc::clone(&state))));
        assert!(stop.poll().is_pending());
        let opens = h.tunnel.opens() + 2;
        let started = tokio::select! {
            biased;
            started = start => started.unwrap(),
            () = h.tunnel.opens_reach(opens) => panic!("the Disconnect did not end the Connect"),
        };
        assert!(
            matches!(started, Err(StartHandlerError::Failed(StartError::Cancelled))),
            "HARNESS: the Disconnect cancelled the Connect, got {started:?}"
        );
        drop(stop);

        // Taken after whatever already waited for the lock (it is FIFO).
        let pm = h.proxy.lock().await;
        assert_eq!(pm.state(), ProxyState::Stopped);
        drop(pm);
        assert_eq!(target::load(h.dir.path()), Target::Off, "the Disconnect ran");
        assert_eq!(
            h.presence(),
            CoverPresence::Absent,
            "the Disconnect must lift the block"
        );
    });
}

/// The service stopping (or a cutover) during such a Connect: the server stops only after the start has ended through
/// its own teardown, not by being dropped with its connection, and the block stays for the next bridge. The server is
/// driven beside an idle connection: it must have returned by the time that connection is closed, and a start the
/// exit did not end opens more devices.
#[skuld::test]
fn a_service_stop_ends_a_connect_that_keeps_losing_its_device() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new().then_every(DeviceFate::EngineEnded));
        let slot = h.proxy.lock().await.start_cancel_handle();
        let path = test_socket_path("stop-ends-lost-start");
        #[allow(clippy::disallowed_methods)] // the test's stand-in for an entry point's root token
        let shutdown = CancellationToken::new();
        let server = IpcServer::bind_with_log_dir(
            &path,
            Arc::clone(&h.proxy),
            "test",
            h.dir.path().to_path_buf(),
            &shutdown,
        )
        .unwrap();
        let mut run = ManualTask::new(server.run());
        let mut idle = run.run_until(TestClient::connect(&path)).await;
        run.run_until(get_status(&mut idle)).await;
        let mut client = TestClient::connect(&path).await;
        let start = tokio::spawn(async move { consume(post_start(&mut client, &test_config(), "a").await).await });
        run.run_until(h.tunnel.opens_reach(3)).await;

        slot.exit(&shutdown);
        let opens = h.tunnel.opens() + 2;
        let ran = run
            .finish_or(async {
                tokio::select! {
                    biased;
                    () = h.tunnel.opens_reach(opens) => panic!("the exit did not end the Connect"),
                    _ = &mut idle._conn => {}
                }
            })
            .await;
        assert!(
            matches!(ran, Ok(Ok(()))),
            "the server must return once it has closed its connections, got {ran:?}"
        );
        start.abort();

        assert_eq!(
            h.proxy_state.stop_calls.load(Ordering::SeqCst),
            h.proxy_state.start_calls.load(Ordering::SeqCst),
            "every proxy the start ran must be stopped by its teardown"
        );
        h.proxy
            .lock()
            .await
            .stop_with(SessionEvent::ProcessExiting)
            .await
            .unwrap();
        assert_eq!(
            h.presence(),
            CoverPresence::Live,
            "the block must stay for the next bridge"
        );
    });
}
