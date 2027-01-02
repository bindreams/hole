//! What a client that goes away, or a stop of the bridge, does to work that has the proxy: it ends the waiting only.

use super::*;

type State = IpcState<MockProxy, MockRouting>;
pub(super) type Manager = Arc<Mutex<ProxyManager<MockProxy, MockRouting>>>;

pub(super) fn manager(proxy: MockProxy, routing: MockRouting) -> Manager {
    Arc::new(Mutex::new(ProxyManager::new(
        proxy,
        routing,
        MockTun::new(),
        crate::own_group::OwnGroup::unneeded(),
    )))
}

pub(super) fn request(method: &str, route: &str, body: Option<&ProxyConfig>) -> http::Request<axum::body::Body> {
    let body = body.map_or_else(axum::body::Body::empty, |config| {
        axum::body::Body::from(serde_json::to_vec(&explicit(config)).unwrap())
    });
    http::Request::builder()
        .method(method)
        .uri(route)
        .header("content-type", "application/json")
        .body(body)
        .unwrap()
}

/// A request a client has sent. To drop it is what hyper does with the request of a client that closed its connection.
pub(super) type Sent =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<axum::response::Response, Infallible>> + Send>>;

pub(super) fn send(router: &axum::Router, request: http::Request<axum::body::Body>) -> Sent {
    Box::pin(router.clone().oneshot(request))
}

/// Runs `sent` until `event`, which must come before its answer.
pub(super) async fn until(sent: &mut Sent, event: impl std::future::Future) {
    tokio::select! {
        biased;
        _ = event => {}
        answer = sent => panic!("answered early: {:?}", answer.unwrap().status()),
    }
}

pub(super) async fn start(state: &Arc<State>) -> Result<(), StartHandlerError> {
    let answer = handle_start(
        axum::extract::State(Arc::clone(state)),
        axum::http::HeaderMap::new(),
        Json(explicit(&sample_config())),
    );
    answer.await.map(|_| ())
}

pub(super) fn connected(config: ProxyConfig) -> Target {
    Target::Connected {
        source: SessionSource::Explicit(Box::new(config)),
    }
}

/// A server over `manager`, and the process's root token.
pub(super) fn server(name: &str, manager: &Manager, log_dir: &Path) -> (IpcServer, CancellationToken) {
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let shutdown = CancellationToken::new();
    let lifecycle = Lifecycle::new(shutdown.clone(), crate::test_support::stated_boot::first_start());
    let path = test_socket_path(name);
    let server = IpcServer::bind_with_log_dir(&path, Arc::clone(manager), "test", log_dir.to_owned(), lifecycle, None);
    (server.unwrap(), shutdown)
}

#[skuld::test]
async fn a_start_outlives_the_client_that_asked_for_it() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered) = oneshot::channel();
    let state = ipc_state(gated_proxy(Arc::clone(&gate), entered_tx));
    let mut sent = send(
        &build_router(Arc::clone(&state), "test"),
        request("POST", ROUTE_START, Some(&sample_config())),
    );
    until(&mut sent, entered).await;

    drop(sent);
    gate.notify_one();
    // Its turn comes after that start.
    state.proxy.run(|_| async {}).await.unwrap();

    let saved = target::load(state.routing.state_dir());
    let next = start(&state).await;
    assert!(
        saved == connected(sample_config())
            && matches!(
                next,
                Err(StartHandlerError::Failed(FailedStart {
                    error: StartError::AlreadyRunning,
                    ..
                }))
            ),
        "saved {saved:?}, and the next start is answered {next:?}"
    );
}

/// The start has a running proxy when the stop comes. Only a teardown that is awaited stops that proxy; a start that is
/// dropped does not.
#[skuld::test]
async fn a_stop_during_a_start_waits_for_the_teardown_of_that_start() {
    // The start is held at its DNS self-test, whose query goes through the proxy's own port: this listener takes the
    // connection and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = sample_config();
    config.local_port = listener.local_addr().unwrap().port();
    config.dns.enabled = true;

    let dir = tempfile::tempdir().unwrap();
    let before = connected(sample_config());
    target::apply(dir.path(), &crate::test_support::OWN, |_| before.clone()).unwrap();
    let held = Arc::new(HeldStop::default());
    let proxy = MockProxy {
        held_stop: Some(Arc::clone(&held)),
        ..MockProxy::new()
    };
    // A live cover keeps the start from probing the server.
    let routing = MockRouting::new(dir.path().to_owned()).with_cover_presence(CoverPresence::Live);
    let manager = manager(proxy, routing);
    let (server, shutdown) = server("stop-during-start", &manager, dir.path());
    let mut sent = send(&server.router, request("POST", ROUTE_START, Some(&config)));
    let mut taken = None;
    until(&mut sent, async { taken = Some(listener.accept().await.unwrap()) }).await;

    drop(sent);
    shutdown.cancel();
    let mut serve = Box::pin(crate::foreground::serve_until_shutdown(
        server,
        &shutdown,
        &manager,
        dir.path(),
        |_| {},
    ));
    tokio::select! {
        biased;
        () = held.entered.notified() => {}
        () = &mut serve => panic!("the stop did not wait for the start to put back what it had done"),
    }
    assert!(poll_once(serve.as_mut()).is_pending());
    held.gate.notify_one();
    serve.await;

    assert!(held.finished.load(Ordering::SeqCst));
    assert_eq!(target::load(dir.path()), before);
}

/// Lockdown is on, and the block of an earlier connection is up while the next one starts.
#[skuld::test]
async fn a_stop_during_a_start_keeps_the_kill_switch_block() {
    let dir = tempfile::tempdir().unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    let before = connected(sample_config());
    target::apply(dir.path(), &crate::test_support::OWN, |_| before.clone()).unwrap();
    // Nothing opens this gate: the start ends by its cancel.
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered) = oneshot::channel();
    let proxy = MockProxy::gated(gate).with_entered_signal(entered_tx);
    let routing = MockRouting::new(dir.path().to_owned()).with_cover_presence(CoverPresence::Live);
    let released = Arc::clone(&routing.release_all_calls);
    let manager = manager(proxy, routing);
    let (server, shutdown) = server("stop-during-blocked-start", &manager, dir.path());
    let mut sent = send(&server.router, request("POST", ROUTE_START, Some(&sample_config())));
    until(&mut sent, entered).await;

    drop(sent);
    shutdown.cancel();
    crate::foreground::serve_until_shutdown(server, &shutdown, &manager, dir.path(), |_| {}).await;

    assert_eq!(released.load(Ordering::SeqCst), 0, "the stop lifted the block");
    assert_eq!(target::load(dir.path()), before);
}

#[skuld::test]
async fn the_teardown_of_a_dead_session_outlives_the_poll_that_found_it() {
    for route in [ROUTE_STATUS, ROUTE_METRICS] {
        let held = Arc::new(HeldStop::default());
        let proxy = MockProxy {
            held_stop: Some(Arc::clone(&held)),
            ..MockProxy::new()
        };
        let crashed = Arc::clone(&proxy.crashed);
        let manager = manager(proxy, MockRouting::new(tempfile::tempdir().unwrap().keep()));
        manager.lock().await.start(&sample_config()).await.unwrap();
        crashed.store(true, Ordering::SeqCst);
        let state = ipc_state(manager);

        let sent = send(&build_router(Arc::clone(&state), "test"), request("GET", route, None));
        assert_eq!(sent.await.unwrap().status(), 200, "{route}");
        held.gate.notify_one();
        state.detached.finish(|_| {}).await;

        assert!(held.finished.load(Ordering::SeqCst), "{route}: cut short");
    }
}

/// The write of `Connected` waits for the runtime's one blocking thread when its client leaves and a Disconnect comes.
#[skuld::test]
fn a_disconnect_waits_for_the_write_of_a_start_whose_client_left() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap().keep();
        let (state, persist_gate, persist_entered) = ipc_state_with_persist_gate(dir.clone());
        let router = build_router(Arc::clone(&state), "test");
        let mut starting = send(&router, request("POST", ROUTE_START, Some(&sample_config())));
        until(&mut starting, persist_entered).await;
        let (release, held) = hold_blocking_thread();
        held.await.unwrap();
        persist_gate.notify_one();
        // Whichever of the two runs the start, its write is queued behind the held thread after this.
        assert!(poll_once(starting.as_mut()).is_pending());
        tokio::task::yield_now().await;
        drop(starting);

        let mut stopping = send(&router, request("POST", ROUTE_STOP, None));
        assert!(poll_once(stopping.as_mut()).is_pending());
        tokio::task::yield_now().await;
        let phases = std::cell::RefCell::new(Vec::new());
        let mut finish = Box::pin(state.detached.finish(|phase| phases.borrow_mut().push(phase)));
        assert!(poll_once(finish.as_mut()).is_pending());
        assert_eq!(
            *phases.borrow(),
            [StopPhase::AcquireProxy],
            "the Disconnect has the proxy while the start's write is still to come"
        );

        release.send(()).unwrap();
        finish.await;
        assert_eq!(stopping.await.unwrap().status(), 200);
        assert_eq!(target::load(&dir), Target::Off);
    });
}

#[skuld::test]
async fn a_start_that_panics_leaves_the_next_one_admitted() {
    let proxy = MockProxy::new();
    proxy.panic_next_start.store(true, Ordering::SeqCst);
    let state = ipc_state_with_dir_and_proxy(tempfile::tempdir().unwrap().keep(), proxy);

    let first = tokio::spawn({
        let state = Arc::clone(&state);
        async move { start(&state).await }
    })
    .await;
    assert!(!matches!(first, Ok(Ok(()))), "the start did not panic");

    let next = start(&state).await;
    assert!(next.is_ok(), "{next:?}");
}

/// The client has gone. The Unblock asks for the connection to be tried once it has released the block, and that has the
/// proxy manager.
#[skuld::test]
async fn a_stop_waits_for_an_unblock_and_for_the_work_it_leads_to() {
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(MockProxy::new(), MockRouting::new(dir.path().to_owned()));
    let (server, shutdown) = server("stop-during-unblock", &manager, dir.path());
    let covers = tun_engine::routing::failclosed::CoverLock::acquire(dir.path());
    let proxy = Arc::clone(&manager).lock_owned().await;
    let mut unblock = send(&server.router, request("POST", ROUTE_UNBLOCK, None));
    assert!(poll_once(unblock.as_mut()).is_pending());
    drop(unblock);

    shutdown.cancel();
    let (phase, mut phases) = tokio::sync::mpsc::unbounded_channel();
    let mut serve = Box::pin(server.run_until(shutdown.cancelled(), move |entered| phase.send(entered).unwrap()));
    assert!(
        poll_once(serve.as_mut()).is_pending(),
        "it did not wait for the Unblock"
    );
    drop(covers);
    tokio::select! {
        biased;
        () = &mut serve => panic!("it did not wait for the work with the proxy"),
        entered = phases.recv() => assert_eq!(entered, Some(StopPhase::AcquireProxy)),
    }
    drop(proxy);
    serve.await;

    assert_eq!(Arc::strong_count(&manager), 1, "somebody still has the proxy manager");
}
