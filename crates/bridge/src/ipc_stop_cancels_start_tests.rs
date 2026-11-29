//! A stop reaches a start that keeps losing its TUN device (bindreams/hole#1429). Such a start runs again with no cap
//! while it holds the proxy lock, so a stop that waited for the lock would wait for as long as the device keeps being
//! lost. `MockTunnel` loses every device the start opens; each test fails by assertion, on a count of further opens,
//! if the stop does not end the start. Current-thread runtime: the start runs only while the test awaits.

use super::*;
use crate::proxy_manager::proxy_manager_tests::{
    test_config, MockProxy as PmProxy, MockProxyState, MockRouting as PmRouting, MockRoutingState,
};
use crate::target::SessionEvent;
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

fn current_thread_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// `stop`'s output, if it finishes before the tunnel sees two more opens: a start that opens another device after the
/// stop began went on after it. The count is taken as the stop begins; the start runs on until the test is polled.
async fn before_two_more_opens<T>(tunnel: &MockTunnelState, stop: impl std::future::Future<Output = T>) -> T {
    let opens = tunnel.opens() + 2;
    tokio::select! {
        biased;
        out = stop => out,
        () = tunnel.opens_reach(opens) => panic!("the stop waited behind a start that kept losing its device"),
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

        let stopped = before_two_more_opens(&h.tunnel, handle_stop(axum::extract::State(Arc::clone(&state)))).await;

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

/// A Disconnect during a session restart whose every new device is lost (the status poll found the device gone).
#[skuld::test]
fn a_disconnect_ends_a_session_restart_that_keeps_losing_its_device() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::with_fates([DeviceFate::Works]).then_every(DeviceFate::EngineEnded));
        let state = h.ipc_state();
        h.proxy.lock().await.start(&test_config()).await.unwrap();
        h.tunnel.end_engine(0).await;
        let status = tokio::spawn(handle_status(axum::extract::State(Arc::clone(&state))));
        h.tunnel.opens_reach(3).await;

        let stopped = before_two_more_opens(&h.tunnel, handle_stop(axum::extract::State(Arc::clone(&state)))).await;

        assert!(stopped.is_ok(), "the Disconnect must succeed");
        let Json(status) = status.await.unwrap();
        assert_eq!(status.error, None, "a Disconnect is not a lost tunnel");
        assert_eq!(h.proxy.lock().await.state(), ProxyState::Stopped);
        assert_eq!(
            h.presence(),
            CoverPresence::Absent,
            "the Disconnect must lift the block"
        );
    });
}

/// The service stopping (or a cutover) during such a Connect: the server stops only after the start has ended through
/// its own teardown, not by being dropped with its connection, and the block stays for the next bridge. The server
/// stops either way (it aborts its connections), so this test needs no bound on the opens.
#[skuld::test]
fn a_service_stop_ends_a_connect_that_keeps_losing_its_device() {
    current_thread_rt().block_on(async {
        let h = harness(MockTunnel::new().then_every(DeviceFate::EngineEnded));
        let slot = h.proxy.lock().await.start_cancel_handle();
        let path = test_socket_path("stop-ends-lost-start");
        let server = IpcServer::bind(&path, Arc::clone(&h.proxy), "test").unwrap();
        #[allow(clippy::disallowed_methods)] // the test's stand-in for an entry point's root token
        let shutdown = CancellationToken::new();
        let run = tokio::spawn({
            let shutdown = shutdown.clone();
            async move { server.run_until(shutdown.cancelled()).await }
        });
        let mut client = TestClient::connect(&path).await;
        let start = tokio::spawn(async move { consume(post_start(&mut client, &test_config(), "a").await).await });
        h.tunnel.opens_reach(3).await;

        slot.exit(&shutdown);
        run.await.unwrap().unwrap();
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
