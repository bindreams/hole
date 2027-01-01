//! What the service publishes for every account, over a real place.

use super::disconnect_tests::{Bridge, Serving};
use super::ownership_tests::{request, send, until};
use super::*;
use crate::proxy_manager::proxy_manager_tests::{test_config, MockRoutingState};
use crate::public_status::public_status_tests::StatusPlace;
use crate::public_status::{PublicBlock, PublicConnection, PublicStatus, Publication};
use crate::status_publisher::{RunningPublisher, StatusPublisher};
use hole_common::edition::Edition;
use hole_common::protocol::SUPERSEDED_HEADER;

const fn status(connection: PublicConnection, block: PublicBlock) -> PublicStatus {
    PublicStatus { connection, block }
}

const IDLE: PublicStatus = status(PublicConnection::Disconnected, PublicBlock::Off);
const IDLE_BLOCKED: PublicStatus = status(PublicConnection::Disconnected, PublicBlock::On);
const CONNECTED: PublicStatus = status(PublicConnection::Connected, PublicBlock::Off);
const CONNECTED_BLOCKED: PublicStatus = status(PublicConnection::Connected, PublicBlock::On);

struct Publishing {
    place: StatusPlace,
    publisher: StatusPublisher,
    running: RunningPublisher,
}

impl Publishing {
    fn of<P: Proxy + 'static, R: Routing + 'static>(state: &IpcState<P, R>, test: &str) -> Self {
        let place = StatusPlace::new(test);
        let running = state.publish_status(place.writer());
        let publisher = state.publisher.get().expect("it was just started").clone();
        Self {
            place,
            publisher,
            running,
        }
    }

    /// What is published once all that has happened so far is, as a reader finds it.
    async fn line(&self) -> Option<Publication> {
        tokio::task::yield_now().await;
        assert!(!self.running.has_ended(), "the publisher ended");
        let line = self.publisher.settled().await;
        assert_eq!(
            self.place.reader().read(),
            line,
            "what the publisher knows of the place"
        );
        line
    }

    /// Runs the publisher until `event`.
    async fn until(&mut self, event: oneshot::Receiver<()>) {
        tokio::select! {
            biased;
            told = event => told.unwrap(),
            () = self.running.ended() => panic!("the publisher ended"),
        }
    }

    async fn status(&self) -> Option<PublicStatus> {
        self.line().await.map(|line| line.status)
    }
}

/// The publisher's next answer about the block, which waits until this drops.
struct HeldAnswer {
    _go: std::sync::mpsc::Sender<()>,
}

/// Holds the next answer about the block. What is returned with it fires once somebody waits for that answer.
fn hold_the_next_answer(routing: &MockRoutingState) -> (HeldAnswer, oneshot::Receiver<()>) {
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let (asked, was_asked) = oneshot::channel();
    *routing.on_presence_probe.lock().unwrap() = Some(Box::new(move || {
        let _ = asked.send(());
        // Ends with an error, when the sender drops.
        let _ = wait.recv();
    }));
    (HeldAnswer { _go: go }, was_asked)
}

fn superseded(answer: &axum::response::Response) -> Vec<Edition> {
    let Some(named) = answer.headers().get(SUPERSEDED_HEADER) else {
        return Vec::new();
    };
    let named = named.to_str().unwrap().split(',');
    named.map(|edition| edition.parse().unwrap()).collect()
}

#[skuld::test]
async fn a_connect_and_a_disconnect_are_published() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered) = oneshot::channel();
    let held = Arc::new(HeldStop::default());
    let proxy = MockProxy {
        held_stop: Some(Arc::clone(&held)),
        ..MockProxy::gated(Arc::clone(&gate)).with_entered_signal(entered_tx)
    };
    let state = ipc_state_with_dir_and_proxy(tempfile::tempdir().unwrap().keep(), proxy);
    let router = build_router(Arc::clone(&state), "test");
    let publishing = Publishing::of(&state, "connect");
    assert_eq!(publishing.status().await, Some(IDLE));

    let mut start = send(&router, request("POST", ROUTE_START, Some(&sample_config())));
    until(&mut start, entered).await;
    let connecting = status(PublicConnection::Connecting, PublicBlock::Off);
    assert_eq!(publishing.status().await, Some(connecting));

    gate.notify_one();
    assert_eq!(start.await.unwrap().status(), 200);
    assert_eq!(publishing.status().await, Some(CONNECTED));

    let mut stop = send(&router, request("POST", ROUTE_STOP, None));
    until(&mut stop, held.entered.notified()).await;
    let disconnecting = status(PublicConnection::Disconnecting, PublicBlock::Off);
    assert_eq!(publishing.status().await, Some(disconnecting));

    held.gate.notify_one();
    assert_eq!(stop.await.unwrap().status(), 200);
    assert_eq!(publishing.status().await, Some(IDLE));
}

#[skuld::test]
async fn a_lifted_block_is_published_with_no_status_request() {
    for route in [ROUTE_UNBLOCK, ROUTE_LOCKDOWN] {
        let bridge = Bridge::blocked().serve();
        let publishing = Publishing::of(&bridge.state, "lifted");
        assert_eq!(publishing.status().await, Some(IDLE_BLOCKED), "{route}");

        bridge.release(route).await;

        assert_eq!(publishing.status().await, Some(IDLE), "{route}");
    }
}

/// As [`a_lifted_block_is_published_with_no_status_request`], of a release that no answer follows.
#[skuld::test]
async fn a_block_that_goes_without_a_request_is_published() {
    let bridge = Bridge::blocked().serve();
    let publishing = Publishing::of(&bridge.state, "no-request");
    assert_eq!(publishing.status().await, Some(IDLE_BLOCKED));

    bridge
        .state
        .routing
        .release_all_covers(&bridge.state.routing.lock_covers())
        .unwrap();

    assert_eq!(publishing.status().await, Some(IDLE));
}

#[skuld::test]
async fn a_block_that_stays_is_published() {
    let bridge = Bridge::blocked();
    bridge.routing.fail_install.store(true, Ordering::SeqCst);
    let bridge = bridge.serve();
    let publishing = Publishing::of(&bridge.state, "stays");
    let before = publishing.line().await.expect("a line");

    assert_eq!(bridge.connect().await, 500);

    let after = publishing.line().await.expect("a line");
    assert_eq!(after.status, IDLE_BLOCKED);
    assert_ne!(after.edition, before.edition, "read after the connect");
}

#[skuld::test]
async fn a_block_removed_by_another_program_is_published_after_a_status() {
    let bridge = Bridge::blocked().serve();
    let publishing = Publishing::of(&bridge.state, "removed");
    assert_eq!(publishing.status().await, Some(IDLE_BLOCKED));
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Absent;

    bridge.status().await;

    assert_eq!(publishing.status().await, Some(IDLE));
}

#[skuld::test]
async fn a_status_that_says_the_same_publishes_nothing() {
    let bridge = Bridge::blocked().serve();
    let publishing = Publishing::of(&bridge.state, "same");
    let before = publishing.line().await;

    bridge.status().await;

    assert_eq!(publishing.line().await, before);
}

#[skuld::test]
async fn a_change_during_a_reading_is_read_again() {
    let bridge = Bridge::new().serve();
    let (held, asked) = hold_the_next_answer(&bridge.routing);
    let mut publishing = Publishing::of(&bridge.state, "during");
    publishing.until(asked).await;

    // No answer that asks for a new line.
    let start = |mut manager: ProxyGuard<_, _>| async move { manager.start(&test_config()).await };
    bridge.state.proxy.run(start).await.unwrap().unwrap();
    drop(held);

    assert_eq!(publishing.status().await, Some(CONNECTED));
}

type Setup = fn(&Serving);

/// Each of the four requests: one that succeeds, one that fails and one that changes nothing. A reading is under way from
/// before the request to after its answer.
#[skuld::test]
async fn an_answer_names_every_edition_from_before_it() {
    async fn blocked() -> Bridge {
        Bridge::blocked()
    }
    async fn idle() -> Bridge {
        Bridge::new()
    }
    let nothing: Setup = |_| {};
    let no_install: Setup = |bridge| bridge.routing.fail_install.store(true, Ordering::SeqCst);
    let no_release: Setup = |bridge| bridge.routing.fail_release.store(true, Ordering::SeqCst);
    let lockdown = |enabled| Some(serde_json::to_vec(&LockdownRequest { enabled }).unwrap());
    let start = || Some(serde_json::to_vec(&explicit(&test_config())).unwrap());
    let cases = [
        ("a start", idle().await, nothing, ROUTE_START, start(), true, CONNECTED),
        (
            "a failed start",
            idle().await,
            no_install,
            ROUTE_START,
            start(),
            false,
            IDLE,
        ),
        (
            "a start of what runs",
            Bridge::connected().await,
            nothing,
            ROUTE_START,
            start(),
            false,
            CONNECTED_BLOCKED,
        ),
        (
            "a stop",
            Bridge::connected().await,
            nothing,
            ROUTE_STOP,
            None,
            true,
            IDLE,
        ),
        (
            "a failed stop",
            blocked().await,
            no_release,
            ROUTE_STOP,
            None,
            false,
            IDLE_BLOCKED,
        ),
        ("a stop of nothing", idle().await, nothing, ROUTE_STOP, None, true, IDLE),
        ("an unblock", blocked().await, nothing, ROUTE_UNBLOCK, None, true, IDLE),
        (
            "a failed unblock",
            blocked().await,
            no_release,
            ROUTE_UNBLOCK,
            None,
            false,
            IDLE_BLOCKED,
        ),
        (
            "an unblock of nothing",
            idle().await,
            nothing,
            ROUTE_UNBLOCK,
            None,
            true,
            IDLE,
        ),
        (
            "lockdown off",
            blocked().await,
            nothing,
            ROUTE_LOCKDOWN,
            lockdown(false),
            true,
            IDLE,
        ),
        (
            "lockdown not off",
            blocked().await,
            no_release,
            ROUTE_LOCKDOWN,
            lockdown(false),
            false,
            IDLE_BLOCKED,
        ),
        (
            "lockdown on",
            idle().await,
            nothing,
            ROUTE_LOCKDOWN,
            lockdown(true),
            true,
            IDLE,
        ),
    ];
    for (what, bridge, setup, route, body, succeeds, after) in cases {
        let bridge = bridge.serve();
        setup(&bridge);
        let mut publishing = Publishing::of(&bridge.state, "names");
        let before = publishing.line().await.expect("a line");
        let (held, asked) = hold_the_next_answer(&bridge.routing);
        // A reading that somebody else took, and that is no longer so.
        let other = status(PublicConnection::Connecting, PublicBlock::Unknown);
        publishing.publisher.told(other);
        publishing.until(asked).await;
        let being_made = publishing.publisher.being_made().expect("a reading is under way");

        let mut asks = request("POST", route, None);
        *asks.body_mut() = body.map_or_else(axum::body::Body::empty, axum::body::Body::from);
        let answer = send(&bridge.router, asks).await.unwrap();

        assert_eq!(answer.status().is_success(), succeeds, "{what}: {}", answer.status());
        let named = superseded(&answer);
        assert_eq!(named, [before.edition, being_made], "{what}");
        drop(held);
        let line = publishing.line().await.expect("a line");
        assert!(
            !named.contains(&line.edition),
            "{what}: no edition from after the answer"
        );
        assert_eq!(line.status, after, "{what}");
    }
}

#[skuld::test]
async fn an_answer_to_any_other_request_names_no_edition() {
    let bridge = Bridge::new().serve();
    let publishing = Publishing::of(&bridge.state, "others");
    let before = publishing.line().await;
    assert!(before.is_some());

    for route in [ROUTE_STATUS, ROUTE_METRICS, ROUTE_VERSION, ROUTE_SETTINGS] {
        let answer = send(&bridge.router, request("GET", route, None)).await.unwrap();
        assert_eq!(
            (answer.status().as_u16(), superseded(&answer)),
            (200, vec![]),
            "{route}"
        );
    }

    assert_eq!(publishing.line().await, before);
}

#[skuld::test]
async fn a_bridge_that_publishes_nothing_names_no_edition() {
    let bridge = Bridge::new().serve();

    let answer = send(&bridge.router, request("POST", ROUTE_STOP, None)).await.unwrap();

    assert_eq!(answer.status(), 200);
    assert!(!answer.headers().contains_key(SUPERSEDED_HEADER));
}

#[skuld::test]
async fn a_measurement_that_never_returns_holds_up_nothing() {
    let bridge = Bridge::new().serve();
    let (_never, asked) = hold_the_next_answer(&bridge.routing);
    let mut publishing = Publishing::of(&bridge.state, "never");
    publishing.until(asked).await;

    let connection = || async { bridge.status().await.state };
    assert_eq!(connection().await, ConnectionState::Stopped);
    assert_eq!(bridge.connect().await, 200);
    assert_eq!(connection().await, ConnectionState::Connected);
    assert_eq!(bridge.send("POST", ROUTE_UNBLOCK).await.0, 200);
    assert_eq!(bridge.set_lockdown(true).await, 200);
    assert_eq!(bridge.disconnect().await, []);
    assert_eq!(connection().await, ConnectionState::Stopped);

    publishing.running.end().await;

    assert_eq!(publishing.place.text(), None);
}

/// Neither the new line nor the removal of the old one is let in.
#[skuld::test]
async fn a_failed_write_leaves_the_connection() {
    let bridge = Bridge::new().serve();
    let publishing = Publishing::of(&bridge.state, "refused");
    let old = publishing.line().await.expect("a line");
    let refused = publishing.place.refuse();

    let start = request("POST", ROUTE_START, Some(&test_config()));
    let answer = send(&bridge.router, start).await.unwrap();

    assert_eq!(answer.status(), 200);
    let named = superseded(&answer);
    assert!(named.contains(&old.edition), "{named:?} does not name {old:?}");
    assert_eq!(publishing.line().await, Some(old), "the old line could not go");

    drop(refused);
    assert_eq!(bridge.disconnect().await, []);
    let line = publishing.line().await.expect("a line");
    assert_eq!(line.status, IDLE);
    assert!(!named.contains(&line.edition));
}

#[skuld::test]
async fn a_clean_end_leaves_no_line() {
    let bridge = Bridge::new().serve();
    let publishing = Publishing::of(&bridge.state, "clean-end");
    assert_eq!(publishing.status().await, Some(IDLE));

    publishing.running.end().await;

    assert_eq!(publishing.place.text(), None);
}

/// Through the call the service makes.
#[skuld::test]
async fn a_server_publishes_before_it_serves() {
    let path = test_socket_path("publishes");
    let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
    let place = StatusPlace::new("server");

    let publisher = server.publish_status(place.writer());
    while place.text().is_none() {
        assert!(!publisher.has_ended(), "it ended and published nothing");
        tokio::task::yield_now().await;
    }

    assert_eq!(place.reader().read().map(|line| line.status), Some(IDLE));
    publisher.end().await;
    assert_eq!(place.text(), None);
}

/// A bridge started by hand with the folders of nobody's service has no place of its own.
#[skuld::test]
async fn a_bridge_of_other_folders_publishes_nothing() {
    use crate::own_folders::service::{service_tests::Service, OuterFolders};
    let service = Service::installed();
    let other = Service::new();
    std::fs::create_dir(&other.own.root).unwrap();
    let path = test_socket_path("other-folders");
    for (folders, publishes) in [(&service.own, true), (&other.own, false)] {
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let outer = OuterFolders::of_a_start(service.own.clone(), &folders.state, &folders.logs, true);
        let start = outer.root_usable().unwrap();

        let (_lock, status_folder) = start.enter_state(&folders.state, &server).await.unwrap();

        assert_eq!(status_folder.is_some(), publishes, "{}", folders.state.display());
    }
}
