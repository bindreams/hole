//! Status, Metrics and Diagnostics while a start or a stop has the proxy.

use super::ownership_tests::start;
use super::*;

type Manager = Arc<Mutex<ProxyManager<MockProxy, MockRouting>>>;

/// As in [`an_unblock_does_not_queue_for_the_proxy`]: a handler that queues for the proxy gets it, and the `try_lock`
/// fails.
async fn never_queues<T: Send + 'static>(
    manager: &Mutex<ProxyManager<MockProxy, MockRouting>>,
    answer: impl std::future::Future<Output = T> + Send + 'static,
) {
    let mut held = manager.lock().await;
    let answer = tokio::spawn(answer);
    while !answer.is_finished() {
        tokio::task::yield_now().await;
        drop(held);
        held = manager.try_lock().expect("the request does not wait for the proxy");
    }
    answer.await.unwrap();
}

#[skuld::test]
async fn status_does_not_queue_for_the_proxy() {
    let manager = mock_proxy();
    let state = ipc_state(Arc::clone(&manager));
    never_queues(&manager, handle_status(State(state))).await;
}

#[skuld::test]
async fn metrics_does_not_queue_for_the_proxy() {
    let manager = mock_proxy();
    let state = ipc_state(Arc::clone(&manager));
    never_queues(&manager, handle_metrics(State(state))).await;
}

#[skuld::test]
async fn diagnostics_does_not_queue_for_the_proxy() {
    let manager = mock_proxy();
    let state = ipc_state(Arc::clone(&manager));
    never_queues(&manager, handle_diagnostics(State(state))).await;
}

/// A bridge that serves until the test ends.
struct Serving {
    socket: crate::test_support::socket_path::TestSocketPath,
    manager: Manager,
    serving: JoinHandle<()>,
}

impl Serving {
    fn new(name: &str, proxy: MockProxy) -> Self {
        let routing = MockRouting::new(tempfile::tempdir().unwrap().keep());
        let manager = Arc::new(Mutex::new(ProxyManager::new(proxy, routing, OwnGroup::unneeded())));
        let socket = test_socket_path(name);
        let server = IpcServer::bind(&socket, Arc::clone(&manager), "test", lifecycle()).unwrap();
        let serving = tokio::spawn(server.run_until(std::future::pending(), |_| {}));
        Self {
            socket,
            manager,
            serving,
        }
    }

    async fn client(&self) -> TestClient {
        TestClient::connect(&self.socket).await
    }

    async fn state(&self) -> ConnectionState {
        get_status(&mut self.client().await).await.state
    }

    /// Asks all three on one connection, as the app does, while the proxy is taken.
    async fn assert_answers(&self, state: ConnectionState) {
        let mut client = self.client().await;
        assert_eq!(get_status(&mut client).await.state, state);
        let metrics = get_metrics(&mut client).await;
        assert_eq!((metrics.uptime_secs, metrics.filter), (0, None));
        assert_eq!(get_diagnostics(&mut client).await.bridge, "ok");
        assert!(self.manager.try_lock().is_err(), "the proxy is still taken");
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

#[skuld::test]
fn a_client_is_answered_while_a_start_is_under_way() {
    rt().block_on(async {
        let (entered_tx, entered) = oneshot::channel();
        let gate = Arc::new(tokio::sync::Notify::new());
        let bridge = Serving::new(
            "busy-start",
            MockProxy::gated(Arc::clone(&gate)).with_entered_signal(entered_tx),
        );
        assert_eq!(bridge.state().await, ConnectionState::Stopped);
        let mut client = bridge.client().await;
        let starting = tokio::spawn(async move { consume(post_start(&mut client, &sample_config(), "a").await).await });
        entered.await.expect("the start reaches the proxy");

        bridge.assert_answers(ConnectionState::Connecting).await;
        assert_eq!(consume(post_unblock(&mut bridge.client().await).await).await, 200);
        bridge.assert_answers(ConnectionState::Connecting).await;

        gate.notify_one();
        assert_eq!(starting.await.unwrap(), 200);
        assert_eq!(bridge.state().await, ConnectionState::Connected);
    });
}

#[skuld::test]
fn a_client_is_answered_while_a_stop_is_under_way() {
    rt().block_on(async {
        let held = Arc::new(HeldStop::default());
        let bridge = Serving::new(
            "busy-stop",
            MockProxy {
                held_stop: Some(Arc::clone(&held)),
                ..MockProxy::new()
            },
        );
        let mut client = bridge.client().await;
        assert_eq!(consume(post_start(&mut client, &sample_config(), "a").await).await, 200);
        let stopping = tokio::spawn(async move { consume(post_stop(&mut client).await).await });
        held.entered.notified().await;

        bridge.assert_answers(ConnectionState::Disconnecting).await;

        held.gate.notify_one();
        assert_eq!(stopping.await.unwrap(), 200);
        assert_eq!(bridge.state().await, ConnectionState::Stopped);
    });
}

#[skuld::test]
fn a_restart_for_new_settings_is_told_as_connecting_from_its_stop_on() {
    rt().block_on(async {
        let held = Arc::new(HeldStop::default());
        let bridge = Serving::new(
            "busy-restart",
            MockProxy {
                held_stop: Some(Arc::clone(&held)),
                ..MockProxy::new()
            },
        );
        let mut client = bridge.client().await;
        assert_eq!(consume(post_start(&mut client, &sample_config(), "a").await).await, 200);
        let reloading =
            tokio::spawn(async move { consume(post_reload(&mut client, &restarting_config()).await).await });
        held.entered.notified().await;

        bridge.assert_answers(ConnectionState::Connecting).await;

        held.gate.notify_one();
        assert_eq!(reloading.await.unwrap(), 200);
        assert_eq!(bridge.state().await, ConnectionState::Connected);
    });
}

#[skuld::test]
fn a_start_that_fails_or_panics_is_no_longer_connecting() {
    for (name, proxy) in [
        ("busy-failed", MockProxy::failing()),
        (
            "busy-panicked",
            MockProxy {
                panic_next_start: AtomicBool::new(true),
                ..MockProxy::new()
            },
        ),
    ] {
        rt().block_on(async {
            let bridge = Serving::new(name, proxy);
            let mut client = bridge.client().await;
            assert_eq!(consume(post_start(&mut client, &sample_config(), "a").await).await, 500);
            assert_eq!(bridge.state().await, ConnectionState::Stopped, "{name}");
        });
    }
}

/// A Reload that came while a start was under way finds what the start left.
#[skuld::test]
fn a_reload_behind_a_start_that_fails_starts_nothing() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let state = ipc_state_with_dir_and_proxy(dir.path().to_owned(), MockProxy::failing());
        assert!(start(&state).await.is_err());

        let answer = handle_reload(State(Arc::clone(&state)), Json(sample_config())).await;

        assert!(answer.is_ok(), "there is nothing to apply it to");
        assert_eq!(state.connection.report().state, ConnectionState::Stopped);
        assert_eq!(target::load(dir.path()), Target::Off, "it recorded a connection");
    });
}

/// The teardown is held, so a Status that waited for it would hang.
#[skuld::test]
fn status_begins_to_end_a_dead_session_and_is_answered_before_it_has_ended() {
    rt().block_on(async {
        let held = Arc::new(HeldStop::default());
        let proxy = MockProxy {
            held_stop: Some(Arc::clone(&held)),
            ..MockProxy::new()
        };
        let crashed = Arc::clone(&proxy.crashed);
        let bridge = Serving::new("busy-dead", proxy);
        let mut client = bridge.client().await;
        assert_eq!(consume(post_start(&mut client, &sample_config(), "a").await).await, 200);
        crashed.store(true, Ordering::SeqCst);

        let status = get_status(&mut client).await;
        assert_eq!(status.state, ConnectionState::Disconnecting);
        assert!(status.error.is_some(), "the user is told why");
        held.entered.notified().await;
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Disconnecting);
        assert_eq!(get_diagnostics(&mut client).await.bridge, "error");

        held.gate.notify_one();
        drop(bridge.manager.lock().await);
        let status = get_status(&mut client).await;
        assert_eq!(status.state, ConnectionState::Stopped);
        assert!(status.error.is_some(), "the user is still told why");
    });
}
