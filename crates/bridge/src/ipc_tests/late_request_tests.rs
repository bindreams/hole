//! A request the person made before an Unblock or a Disconnect has no effect when the bridge reads it after that one.

use super::*;
use hole_common::protocol::UnblockRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn explicit() -> SessionSource {
    SessionSource::Explicit(Box::new(sample_config()))
}

/// A request on a connection of its own, on its way: all of it but the end of its body has been written, so the bridge
/// cannot act on it yet.
struct HeldRequest {
    stream: LocalStream,
    rest: Vec<u8>,
}

impl HeldRequest {
    async fn write(socket: &Path, route: &str, attempt_id: &str, body: &impl serde::Serialize) -> Self {
        let body = serde_json::to_vec(body).unwrap();
        let (written, rest) = body.split_at(1);
        let head = format!(
            "POST {route} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-type: application/json\r\n\
             {ATTEMPT_ID_HEADER}: {attempt_id}\r\ncontent-length: {}\r\n\r\n",
            body.len()
        );
        let mut stream = LocalStream::connect(socket).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(written).await.unwrap();
        Self {
            stream,
            rest: rest.to_vec(),
        }
    }

    async fn start(socket: &Path, attempt_id: &str) -> Self {
        Self::write(socket, ROUTE_START, attempt_id, &explicit()).await
    }

    async fn lockdown_on(socket: &Path, attempt_id: &str) -> Self {
        Self::write(socket, ROUTE_LOCKDOWN, attempt_id, &LockdownRequest { enabled: true }).await
    }

    /// Writes the rest. Returns the status of the bridge's answer, and its body.
    async fn finish(mut self) -> (u16, String) {
        self.stream.write_all(&self.rest).await.unwrap();
        let mut answer = String::new();
        self.stream.read_to_string(&mut answer).await.unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").expect("an answer has a head");
        let status = head.split(' ').nth(1).expect("a status line").parse().unwrap();
        (status, body.to_owned())
    }
}

/// `answer` is a Start's that the bridge took for cancelled.
fn assert_cancelled((status, body): (u16, String)) {
    assert_eq!(status, 500, "{body}");
    assert_eq!(
        serde_json::from_str::<StartError>(&body).unwrap(),
        StartError::Cancelled
    );
}

pub(super) async fn unblock_naming(socket: &Path, ids: &[&str]) {
    let supersedes = ids.iter().map(|id| id.parse().unwrap()).collect();
    let body = serde_json::to_vec(&UnblockRequest { supersedes }).unwrap();
    assert_eq!(unblock_with(socket, &body).await, 200);
}

/// The status an Unblock with this body is answered with.
async fn unblock_with(socket: &Path, body: &[u8]) -> u16 {
    post_body(socket, ROUTE_UNBLOCK, body).await
}

/// The status a `POST` of this body is answered with.
async fn post_body(socket: &Path, route: &str, body: &[u8]) -> u16 {
    let mut client = TestClient::connect(socket).await;
    let request = http::Request::builder()
        .method("POST")
        .uri(route)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    consume(client.send(request).await).await
}

/// Runs `test` against a bridge whose proxy connects at once, given its socket and its state folder.
fn with_bridge<F: std::future::Future<Output = ()>>(name: &str, test: impl FnOnce(PathBuf, PathBuf) -> F) {
    rt().block_on(async {
        let socket = test_socket_path(name);
        let dir = tempfile::tempdir().unwrap();
        let server = IpcServer::bind(&socket, mock_proxy_in(dir.path().to_owned()), "test", lifecycle()).unwrap();
        tokio::select! {
            () = server.run_until(std::future::pending(), |_| {}) => unreachable!("nothing stops it"),
            () = test(socket.to_path_buf(), dir.path().to_owned()) => {}
        }
    });
}

async fn is_running(socket: &Path) -> bool {
    get_status(&mut TestClient::connect(socket).await).await.state == ConnectionState::Connected
}

#[skuld::test]
fn a_start_read_after_the_unblock_that_names_it_connects_nothing() {
    with_bridge("late-start", |socket, dir| async move {
        let start = HeldRequest::start(&socket, "a").await;

        unblock_naming(&socket, &["a"]).await;

        assert_cancelled(start.finish().await);
        assert!(!is_running(&socket).await);
        assert_eq!(target::load(&dir), Target::Off);
    });
}

/// The elevated helper that has the Connect is slow, and the Disconnect overtakes it. A Start that the Disconnect does not
/// name was asked for after it.
#[skuld::test]
fn a_start_read_after_the_disconnect_that_names_it_connects_nothing() {
    with_bridge("late-start-stop", |socket, dir| async move {
        let first = HeldRequest::start(&socket, "a").await;
        let second = HeldRequest::start(&socket, "b").await;

        let stop = post_body(&socket, ROUTE_STOP, br#"{"supersedes":["a","b"]}"#).await;

        assert_eq!(stop, 200);
        assert_cancelled(second.finish().await);
        assert_cancelled(first.finish().await);
        assert!(!is_running(&socket).await);
        assert_eq!(target::load(&dir), Target::Off);

        let later = HeldRequest::start(&socket, "later").await;
        assert_eq!(later.finish().await.0, 200);
        assert!(is_running(&socket).await);
    });
}

/// A Disconnect can name a Start that was answered already, and one that never comes.
#[skuld::test]
fn a_name_that_no_start_takes_up_stops_no_other_start() {
    with_bridge("stale-names", |socket, _| async move {
        assert_eq!(HeldRequest::start(&socket, "a").await.finish().await.0, 200);
        let stop = post_body(&socket, ROUTE_STOP, br#"{"supersedes":["a","never"]}"#).await;
        assert_eq!(stop, 200);

        assert_eq!(HeldRequest::start(&socket, "b").await.finish().await.0, 200);

        assert!(is_running(&socket).await);
    });
}

/// The body is no condition of a Disconnect. One from before the list, and one from the command line, names nothing.
#[skuld::test]
fn a_disconnect_without_a_usable_list_still_disconnects() {
    for body in [&b""[..], b"{}", b"[", br#"{"supersedes":7}"#, br#"{"supersedes":[""]}"#] {
        with_bridge("stop-no-list", |socket, _| async move {
            let start = HeldRequest::start(&socket, "a").await;
            assert_eq!(start.finish().await.0, 200);

            assert_eq!(post_body(&socket, ROUTE_STOP, body).await, 200, "{body:?}");

            assert!(!is_running(&socket).await, "{body:?}");
        });
    }
}

#[skuld::test]
fn lockdown_on_read_after_the_unblock_that_names_it_stays_off() {
    with_bridge("late-lockdown", |socket, dir| async move {
        let on = HeldRequest::lockdown_on(&socket, "a").await;

        unblock_naming(&socket, &["a"]).await;

        assert_eq!(on.finish().await.0, 409);
        assert_eq!(lockdown_state::load_intent(&dir), lockdown_state::Intent::Off);
    });
}

/// Another Unblock, and a Start it does not name, come between an Unblock and what it names.
#[skuld::test]
fn every_request_an_unblock_names_is_refused_however_late_it_comes() {
    with_bridge("late-many", |socket, dir| async move {
        let first = HeldRequest::start(&socket, "a").await;
        let second = HeldRequest::start(&socket, "b").await;
        let on = HeldRequest::lockdown_on(&socket, "c").await;
        let third = HeldRequest::start(&socket, "d").await;
        unblock_naming(&socket, &["a", "b", "c"]).await;
        unblock_naming(&socket, &["d"]).await;

        let later = HeldRequest::start(&socket, "later").await;
        assert_eq!(later.finish().await.0, 200);
        let mut client = TestClient::connect(&socket).await;
        assert_eq!(consume(post_stop(&mut client).await).await, 200);

        for start in [second, first, third] {
            assert_cancelled(start.finish().await);
        }
        assert_eq!(on.finish().await.0, 409);
        assert!(!is_running(&socket).await);
        assert_eq!(target::load(&dir), Target::Off);
        assert_eq!(lockdown_state::load_intent(&dir), lockdown_state::Intent::Off);
    });
}

/// What was asked for after the Unblock is not named, and a client from before the ids gives none.
#[skuld::test]
fn a_request_the_unblock_does_not_name_is_carried_out() {
    for id in ["b", ""] {
        with_bridge("late-other", |socket, dir| async move {
            unblock_naming(&socket, &["a"]).await;

            let on = HeldRequest::lockdown_on(&socket, id).await;
            assert_eq!(on.finish().await.0, 200, "id {id:?}");
            let start = HeldRequest::start(&socket, id).await;
            assert_eq!(start.finish().await.0, 200, "id {id:?}");

            assert!(is_running(&socket).await, "id {id:?}");
            assert_eq!(
                lockdown_state::load_intent(&dir),
                lockdown_state::Intent::On,
                "id {id:?}"
            );
        });
    }
}

/// The gate stands for the server's answer, which comes after the Unblock.
#[skuld::test]
fn a_start_under_way_when_the_unblock_that_names_it_comes_connects_nothing() {
    rt().block_on(async {
        let socket = test_socket_path("unblock-names-in-flight");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered) = oneshot::channel();
        let manager = gated_proxy(Arc::clone(&gate), entered_tx);
        let server = IpcServer::bind(&socket, Arc::clone(&manager), "test", lifecycle()).unwrap();
        let test = async {
            let start = tokio::spawn(HeldRequest::start(&socket, "a").await.finish());
            entered.await.expect("the start reaches the proxy");

            unblock_naming(&socket, &["a"]).await;
            gate.notify_one();

            assert_cancelled(start.await.unwrap());
            assert!(!is_running(&socket).await);
        };
        tokio::select! {
            () = server.run_until(std::future::pending(), |_| {}) => unreachable!("nothing stops it"),
            () = test => {}
        }
    });
}

/// A Disconnect ends whatever start is under way. An Unblock ends only what it names.
#[skuld::test]
fn a_start_under_way_when_an_unblock_names_another_goes_on() {
    rt().block_on(async {
        let socket = test_socket_path("unblock-names-another");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered) = oneshot::channel();
        let manager = gated_proxy(Arc::clone(&gate), entered_tx);
        let server = IpcServer::bind(&socket, Arc::clone(&manager), "test", lifecycle()).unwrap();
        let test = async {
            let start = tokio::spawn(HeldRequest::start(&socket, "b").await.finish());
            entered.await.expect("the start reaches the proxy");

            unblock_naming(&socket, &["a"]).await;
            gate.notify_one();

            assert_eq!(start.await.unwrap().0, 200);
            assert!(is_running(&socket).await);
        };
        tokio::select! {
            () = server.run_until(std::future::pending(), |_| {}) => unreachable!("nothing stops it"),
            () = test => {}
        }
    });
}

/// The start has its slot and waits for the proxy.
#[skuld::test]
async fn a_start_that_waits_for_the_proxy_past_an_unblock_that_names_it_connects_nothing() {
    let manager = mock_proxy();
    let state = ipc_state(Arc::clone(&manager));
    let held = manager.lock().await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(ATTEMPT_ID_HEADER, "a".parse().unwrap());
    let mut start = Box::pin(handle_start(State(Arc::clone(&state)), headers, Json(explicit())));
    let mut unwoken = Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(start.as_mut(), &mut unwoken).is_pending());

    let named = UnblockRequest {
        supersedes: vec!["a".parse().unwrap()],
    };
    assert!(handle_unblock(State(state), Ok(Json(named))).await.is_ok());
    drop(held);

    let answer = start.await;
    assert_eq!(manager.lock().await.state(), ProxyState::Stopped);
    assert!(
        matches!(
            answer,
            Err(StartHandlerError::Failed(FailedStart {
                error: StartError::Cancelled,
                ..
            }))
        ),
        "it is cancelled"
    );
}

/// A session comes up while the start waits, so the start finds it running. The Unblock fails, so it records nothing
/// either.
#[skuld::test]
async fn a_start_taken_back_that_finds_a_session_running_records_nothing() {
    let (manager, _, fail_release, dir) = mock_proxy_with_release_state();
    fail_release.store(true, Ordering::SeqCst);
    let state = ipc_state(Arc::clone(&manager));
    let mut held = manager.lock().await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(ATTEMPT_ID_HEADER, "a".parse().unwrap());
    let mut start = Box::pin(handle_start(State(Arc::clone(&state)), headers, Json(explicit())));
    let mut unwoken = Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(start.as_mut(), &mut unwoken).is_pending());

    let named = UnblockRequest {
        supersedes: vec!["a".parse().unwrap()],
    };
    assert!(handle_unblock(State(state), Ok(Json(named))).await.is_err());
    held.start(&sample_config()).await.unwrap();
    drop(held);
    let _ = start.await;

    assert_eq!(target::load(&dir), Target::Off);
}

/// The cover lock is held, so the Unblock has not released anything yet.
#[skuld::test]
async fn a_start_that_comes_while_the_unblock_that_names_it_releases_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let state = ipc_state_over(MockRouting::new(dir.path().to_owned()));
    let releasing = tun_engine::routing::failclosed::CoverLock::acquire(dir.path());
    let named = UnblockRequest {
        supersedes: vec!["a".parse().unwrap()],
    };
    let mut unblock = Box::pin(handle_unblock(State(Arc::clone(&state)), Ok(Json(named))));
    let mut unwoken = Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(unblock.as_mut(), &mut unwoken).is_pending());

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(ATTEMPT_ID_HEADER, "a".parse().unwrap());
    let mut start = Box::pin(handle_start(State(state), headers, Json(explicit())));
    let answer = std::future::Future::poll(start.as_mut(), &mut unwoken);

    assert!(
        matches!(
            answer,
            Poll::Ready(Err(StartHandlerError::Failed(FailedStart {
                error: StartError::Cancelled,
                ..
            })))
        ),
        "it is refused at once"
    );
    drop(releasing);
    assert!(unblock.await.is_ok());
}

/// The person asked for the Unblock last, whatever became of it.
#[skuld::test]
fn a_failed_unblock_still_withdraws_what_it_names() {
    rt().block_on(async {
        let socket = test_socket_path("late-failed-unblock");
        let (proxy, _, fail_release, dir) = mock_proxy_with_release_state();
        fail_release.store(true, Ordering::SeqCst);
        let server = IpcServer::bind(&socket, proxy, "test", lifecycle()).unwrap();
        let test = async {
            assert_eq!(unblock_with(&socket, br#"{"supersedes":["a","b"]}"#).await, 500);

            assert_cancelled(HeldRequest::start(&socket, "a").await.finish().await);
            assert_eq!(HeldRequest::lockdown_on(&socket, "b").await.finish().await.0, 409);

            assert!(!is_running(&socket).await);
            assert_ne!(lockdown_state::load_intent(&dir), lockdown_state::Intent::On);
        };
        tokio::select! {
            () = server.run_until(std::future::pending(), |_| {}) => unreachable!("nothing stops it"),
            () = test => {}
        }
    });
}

/// Lockdown is turned on, waits in the bridge for a start that hangs, and Unblock is clicked after it.
#[skuld::test]
async fn lockdown_on_that_waits_for_the_proxy_past_an_unblock_stays_off() {
    let dir = tempfile::tempdir().unwrap();
    let manager = mock_proxy_in(dir.path().to_owned());
    let state = ipc_state(Arc::clone(&manager));
    let held = manager.lock().await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(ATTEMPT_ID_HEADER, "a".parse().unwrap());
    let mut on = Box::pin(handle_lockdown(
        State(Arc::clone(&state)),
        headers,
        Json(LockdownRequest { enabled: true }),
    ));
    // The bridge has read it.
    let mut unwoken = Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(on.as_mut(), &mut unwoken).is_pending());

    let named = UnblockRequest {
        supersedes: vec!["a".parse().unwrap()],
    };
    assert!(handle_unblock(State(state), Ok(Json(named))).await.is_ok());
    drop(held);

    let answer = on.await;
    assert_eq!(lockdown_state::load_intent(dir.path()), lockdown_state::Intent::Off);
    assert_eq!(answer.expect_err("it is refused").0, StatusCode::CONFLICT);
}

/// The body is no condition of the way out. An app from before the list sends an empty one.
#[skuld::test]
fn an_unblock_without_a_usable_list_still_unblocks() {
    for body in [&b""[..], b"{}", b"[", br#"{"supersedes":7}"#, br#"{"supersedes":[""]}"#] {
        with_bridge("late-no-list", |socket, dir| async move {
            let on = HeldRequest::lockdown_on(&socket, "").await;
            assert_eq!(on.finish().await.0, 200);

            assert_eq!(unblock_with(&socket, body).await, 200, "{body:?}");

            assert_eq!(
                lockdown_state::load_intent(&dir),
                lockdown_state::Intent::Off,
                "{body:?}"
            );
        });
    }
}
