//! Reading and changing the system-wide settings over the bridge's routes.

use super::*;

use futures::FutureExt;
use hole_common::settings::{Revision, SystemSettings};

use util::versioned_file::{Change, VersionedFile};

use crate::settings::{self, Settings, SettingsFile};
use crate::state_placement::SecretStatePlacement;
use crate::test_support::while_its_reads_fail;

type State = IpcState<MockProxy, MockRouting>;

const ADDRESS: &str = "vpn.settings-secret.example";
const PASSWORD: &str = "hunter2-settings";

/// A bridge over a state dir of its own.
struct Bridge {
    state: Arc<State>,
    router: axum::Router,
    dir: tempfile::TempDir,
}

fn bridge() -> Bridge {
    let dir = tempfile::tempdir().unwrap();
    let state = ipc_state(mock_proxy_in(dir.path().to_owned()));
    let router = build_router(Arc::clone(&state), "test");
    Bridge { state, router, dir }
}

fn change_request(change: &SettingsChange) -> http::Request<axum::body::Body> {
    http::Request::post(ROUTE_SETTINGS)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(change).unwrap().into())
        .unwrap()
}

impl Bridge {
    /// The status and the body of the answer to `request`.
    async fn send(&self, request: http::Request<axum::body::Body>) -> (StatusCode, String) {
        let answer = self.router.clone().oneshot(request).await.unwrap();
        let status = answer.status();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn get(&self, route: &str) -> (StatusCode, String) {
        self.send(http::Request::get(route).body(axum::body::Body::empty()).unwrap())
            .await
    }

    async fn change(&self, change: &SettingsChange) -> (StatusCode, String) {
        self.send(change_request(change)).await
    }

    async fn revision_in_status(&self) -> Revision {
        let (_, body) = self.get(ROUTE_STATUS).await;
        serde_json::from_str::<StatusResponse>(&body).unwrap().settings_revision
    }

    fn stored(&self) -> (Revision, SystemSettings) {
        match &*SettingsStore::new(self.dir.path(), None).settings() {
            Settings::Read { revision, settings, .. } => (revision.clone(), settings.clone()),
            unread => panic!("the settings are not read: {unread:?}"),
        }
    }
}

fn server() -> ServerEntry {
    ServerEntry {
        id: "5e771465-0000-4000-8000-000000000000".to_owned(),
        server: ADDRESS.into(),
        password: PASSWORD.to_owned().into(),
        ..sample_config().server
    }
}

fn add_server() -> SettingsChange {
    SettingsChange::AddServers(vec![server()])
}

fn view(body: &str) -> SettingsView {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

#[skuld::test]
async fn a_change_answers_the_new_view() {
    let bridge = bridge();

    let (status, changed) = bridge.change(&add_server()).await;
    let (_, read) = bridge.get(ROUTE_SETTINGS).await;

    assert_eq!(status, 200, "{changed}");
    let (revision, settings) = bridge.stored();
    assert_eq!(settings.servers, [server()]);
    let expected = SettingsView::of(&revision, &settings, &[]);
    assert_eq!((view(&changed), view(&read)), (expected.clone(), expected));
}

#[skuld::test]
async fn no_answer_carries_a_password() {
    let bridge = bridge();

    let (_, changed) = bridge.change(&add_server()).await;
    let (_, read) = bridge.get(ROUTE_SETTINGS).await;

    for body in [changed, read] {
        assert!(!body.contains(PASSWORD), "{body}");
        assert!(body.contains(r#""has_password":true"#), "the server is listed: {body}");
    }
}

#[skuld::test]
async fn status_carries_the_revision() {
    let bridge = bridge();
    let before = bridge.revision_in_status().await;

    bridge.change(&add_server()).await;

    let after = bridge.revision_in_status().await;
    assert_eq!((before, after), (Revision::absent(), bridge.stored().0));
}

#[skuld::test]
async fn settings_the_bridge_cannot_read_are_answered_as_such() {
    let bridge = bridge();
    std::fs::write(bridge.dir.path().join(settings::STATE_FILE_NAME), "not json").unwrap();

    let (status, body) = bridge.get(ROUTE_SETTINGS).await;

    assert_eq!((status, view(&body)), (StatusCode::OK, SettingsView::Unreadable));
    assert_eq!(bridge.revision_in_status().await, SettingsView::Unreadable.revision());
}

#[skuld::test]
async fn a_rejected_change_is_400_and_writes_nothing() {
    let bridge = bridge();
    // A password typed into the plugin field.
    let entry = ServerEntry {
        plugin: Some(format!("{PASSWORD}/x")),
        ..server()
    };

    let (status, body) = bridge.change(&SettingsChange::AddServers(vec![entry])).await;

    assert_eq!(status, 400, "{body}");
    let message = serde_json::from_str::<ErrorResponse>(&body).unwrap().message;
    assert!(message.contains("plugin name"), "says what is wrong: {message}");
    assert!(!body.contains(PASSWORD) && !body.contains(ADDRESS), "{body}");
    assert!(!bridge.dir.path().join(settings::STATE_FILE_NAME).exists());
}

#[skuld::test]
async fn a_change_that_cannot_be_stored_is_500() {
    let bridge = bridge();
    std::fs::create_dir(bridge.dir.path().join(settings::STATE_FILE_NAME)).unwrap();

    let (status, body) = bridge.change(&add_server()).await;

    assert_eq!(status, 500, "{body}");
    let message = serde_json::from_str::<ErrorResponse>(&body).unwrap().message;
    assert_eq!(message, "Hole could not save the change.");
}

/// Only a test of a listed server is kept, and with that server.
#[skuld::test]
async fn a_test_of_a_stored_server_keeps_its_result() {
    let bridge = bridge();
    // Nothing listens at port 0, so the test is over at once.
    let entry = ServerEntry {
        server: "127.0.0.1".into(),
        server_port: 0,
        ..server()
    };
    let id = entry.id.clone();
    bridge.change(&SettingsChange::AddServers(vec![entry.clone()])).await;
    let test = async |target: TestTarget| {
        let request = http::Request::post(ROUTE_TEST_SERVER)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&target).unwrap().into())
            .unwrap();
        bridge.send(request).await
    };
    let kept = || bridge.stored().1.servers[0].validation.clone().map(|v| v.outcome);

    let explicit = TestTarget::Explicit {
        entry: Box::new(entry),
        dns: DnsConfig::default(),
    };
    let (status, body) = test(explicit).await;
    assert_eq!((status, kept()), (StatusCode::OK, None), "{body}");

    let (status, body) = test(TestTarget::Stored { id: "gone".into() }).await;
    let message = serde_json::from_str::<ErrorResponse>(&body).unwrap().message;
    assert_eq!((status.as_u16(), &*message), (500, "the settings hold no such server"));
    assert_eq!(kept(), None);

    let before = bridge.revision_in_status().await;
    let (status, body) = test(TestTarget::Stored { id }).await;
    assert_eq!(status, 200, "{body}");
    let answered = serde_json::from_str::<TestServerResponse>(&body).unwrap().outcome;
    assert_eq!(kept(), Some(answered));
    assert_ne!(bridge.revision_in_status().await, before, "the apps fetch it");
}

/// A server whose test is over at once: nothing listens at port 0.
fn quick_server() -> ServerEntry {
    ServerEntry {
        server: "127.0.0.1".into(),
        server_port: 0,
        ..server()
    }
}

fn test_request(id: &str) -> http::Request<axum::body::Body> {
    let target = TestTarget::Stored { id: id.to_owned() };
    http::Request::post(ROUTE_TEST_SERVER)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&target).unwrap().into())
        .unwrap()
}

/// The first test ends before the second begins, so the newer result is the one that stays.
#[skuld::test]
async fn a_test_has_its_turn_at_the_server() {
    let bridge = bridge();
    let id = quick_server().id;
    bridge.change(&SettingsChange::AddServers(vec![quick_server()])).await;
    let earlier = bridge.state.server_turns.take(&id).await;
    let mut test = Box::pin(bridge.send(test_request(&id)));
    assert!(poll_once(test.as_mut()).is_pending());
    let mut next = Box::pin(bridge.state.server_turns.take(&id));
    assert!(poll_once(next.as_mut()).is_pending());
    // A test that began already stores nothing yet.
    let (let_go, holder) = hold_the_settings_file(&bridge);

    drop(earlier);

    assert!(poll_once(next.as_mut()).is_pending(), "the test did not ask for a turn");
    let_go.send(()).unwrap();
    holder.join().unwrap();
    let ((status, body), _turn) = tokio::join!(test, next);
    assert_eq!(status, 200, "{body}");
    assert!(bridge.stored().1.servers[0].validation.is_some());
}

/// The bridge knows the settings, and the file is not what it was when the test ends.
#[skuld::test]
fn a_test_whose_result_is_not_kept_is_an_error() {
    type Meanwhile = fn(&std::path::Path);
    let deleted: Meanwhile = |dir| {
        let delete = SettingsChange::DeleteServer { id: server().id };
        SettingsStore::new(dir, None).apply_change(delete).unwrap();
    };
    let corrupted: Meanwhile = |dir| std::fs::write(dir.join(settings::STATE_FILE_NAME), "not json").unwrap();
    let unchanged: Meanwhile = |_| {};
    let rows = [
        (
            "deleted",
            deleted,
            "The server was deleted while it was tested, so the result is not kept.",
        ),
        (
            "not JSON",
            corrupted,
            "Hole could not keep the result of the test: its settings cannot be read.",
        ),
        (
            "a failed read",
            unchanged,
            "Hole could not keep the result of the test: its settings could not be saved.",
        ),
    ];
    for (name, meanwhile, message) in rows {
        let bridge = bridge();
        rt().block_on(bridge.change(&SettingsChange::AddServers(vec![quick_server()])));
        meanwhile(bridge.dir.path());
        let test = || {
            let (status, body) = rt().block_on(bridge.send(test_request(&server().id)));
            assert_eq!(status, 500, "{name}: {body}");
            let answer = serde_json::from_str::<ErrorResponse>(&body).unwrap();
            assert_eq!(answer.message, message, "{name}");
        };
        match name {
            "a failed read" => while_its_reads_fail(&bridge.dir.path().join(settings::STATE_FILE_NAME), test),
            _ => test(),
        }
    }
}

#[skuld::test]
fn a_test_of_a_listed_server_needs_settings_that_can_be_read() {
    let test = |bridge: &Bridge, case: &str| {
        let (status, body) = rt().block_on(bridge.send(test_request("a")));
        assert_eq!(status, 500, "{case}: {body}");
        let answer = serde_json::from_str::<ErrorResponse>(&body).unwrap();
        assert_eq!(answer.message, "the settings cannot be read", "{case}");
    };
    let corrupt = bridge();
    std::fs::write(corrupt.dir.path().join(settings::STATE_FILE_NAME), "not json").unwrap();
    test(&corrupt, "not JSON");

    let denied = bridge();
    save_settings(denied.dir.path(), [SettingsChange::AddServers(vec![server()])]);
    let file = denied.dir.path().join(settings::STATE_FILE_NAME);
    while_its_reads_fail(&file, || test(&denied, "a failed read"));
}

/// The file, held by a write of another until the sender sends or is dropped, as a failed assertion does.
fn hold_the_settings_file(bridge: &Bridge) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (let_go, let_go_rx) = std::sync::mpsc::channel::<()>();
    let dir = bridge.dir.path().to_owned();
    let holder = std::thread::spawn(move || {
        VersionedFile::<SettingsFile>::new(&dir)
            .update(&SecretStatePlacement { owner: None }, |_| {
                entered_tx.send(()).unwrap();
                let _ = let_go_rx.recv();
                (Change::Keep, ())
            })
            .unwrap();
    });
    entered.recv().unwrap();
    (let_go, holder)
}

/// The change waits for the file when its client goes away and the bridge begins to stop.
#[skuld::test]
async fn an_accepted_change_is_stored_though_its_client_and_the_server_end() {
    let bridge = bridge();
    let (let_go, holder) = hold_the_settings_file(&bridge);
    let mut sent = Box::pin(bridge.router.clone().oneshot(change_request(&add_server())));
    assert!(sent.as_mut().now_or_never().is_none(), "the change waits for the file");

    drop(sent);
    let mut finish = Box::pin(bridge.state.detached.finish_settings_changes());
    let ended_early = finish.as_mut().now_or_never().is_some();
    let_go.send(()).unwrap();
    holder.join().unwrap();
    if !ended_early {
        finish.await;
    }

    assert!(!ended_early, "the stop waits for the change");
    assert_eq!(bridge.stored().1.servers, [server()]);
}

/// Its own work, not the proxy's: the stop does not say that it waits for the proxy.
#[skuld::test]
async fn a_stopping_server_waits_for_an_accepted_change() {
    let path = test_socket_path("settings-stop");
    let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
    let (finish, finished) = std::sync::mpsc::channel::<()>();
    server.detached.spawn_settings_change(move || finished.recv());

    let mut run = Box::pin(server.run_until(std::future::ready(()), |phase| panic!("{phase:?}")));
    assert!(
        poll_once(run.as_mut()).is_pending(),
        "the server stopped over an unfinished change"
    );

    finish.send(()).unwrap();
    run.await;
}

#[skuld::test]
async fn a_change_is_served_while_the_bridge_exits() {
    let bridge = bridge();
    bridge.state.lifecycle.begin_exit(|| false).unwrap();

    let (status, body) = bridge.change(&SettingsChange::SetProxyHttp(true)).await;

    assert_eq!(status, 200, "{body}");
    assert!(bridge.stored().1.proxy_http);
}

/// The log holds the token where the address would be, from the request on.
#[skuld::test]
async fn a_change_arms_the_addresses_it_brings() {
    let bridge = bridge();
    let entry = ServerEntry {
        id: "a43e5000-0000-4000-8000-000000000000".to_owned(),
        server: "armed.settings-secret.example".into(),
        ..server()
    };

    bridge.change(&SettingsChange::AddServers(vec![entry])).await;

    let logged = util::redact::redact_str("dialing armed.settings-secret.example").into_owned();
    assert_eq!(logged, "dialing <server:a43e5000>");
}

/// Every one is 400, the status a client takes for a refused change. The log says what kind of failure it was, and
/// quotes nothing.
#[skuld::test]
async fn a_body_that_is_no_change_is_refused_without_a_quote() {
    const JSON: &str = "application/json";
    let bridge = bridge();
    let quoted = format!(r#"{{"add_servers":"{PASSWORD}"}}"#);
    let cases = [
        (JSON, r#"{"set_local_port":0}"#, "not a settings change"),
        (JSON, r#"{"no_such_change":1}"#, "not a settings change"),
        (JSON, "{}", "JSON that does not parse"),
        (JSON, &quoted, "not a settings change"),
        (JSON, "{", "JSON that does not parse"),
        ("text/plain", r#"{"set_proxy_http":true}"#, "not sent as JSON"),
    ];
    for (content_type, body, reason) in cases {
        let request = http::Request::post(ROUTE_SETTINGS)
            .header("content-type", content_type)
            .body(axum::body::Body::from(body.to_owned()))
            .unwrap();
        let log = crate::test_support::log_capture::VecWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();

        let (status, answer) = {
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
            bridge.send(request).await
        };

        assert_eq!(status, 400, "{body}");
        let message = serde_json::from_str::<ErrorResponse>(&answer).unwrap().message;
        assert_eq!(message, "the settings change could not be read", "{body}");
        let log = log.snapshot_string();
        assert!(log.contains(reason), "{body}: {log}");
        assert!(!log.contains(PASSWORD), "{log}");
    }
    assert!(!bridge.dir.path().join(settings::STATE_FILE_NAME).exists());
}

/// The app imports files of up to 10 MiB, and an import is one change.
#[skuld::test]
async fn a_change_of_any_size_is_stored() {
    let bridge = bridge();
    let large = ServerEntry {
        name: "x".repeat(10 * 1024 * 1024),
        ..server()
    };

    let (status, _) = bridge.change(&SettingsChange::AddServers(vec![large.clone()])).await;

    assert_eq!(status, 200);
    assert!(bridge.stored().1.servers == [large], "the server is stored whole");
}

/// The file is the bridge's own: it is read once, and again only to change it.
#[skuld::test]
async fn an_answer_does_not_wait_for_the_disk_again() {
    let bridge = bridge();
    bridge.change(&add_server()).await;
    let (_, before) = bridge.get(ROUTE_SETTINGS).await;
    let (revision, _) = bridge.stored();
    std::fs::remove_file(bridge.dir.path().join(settings::STATE_FILE_NAME)).unwrap();

    let (_, after) = bridge.get(ROUTE_SETTINGS).await;

    assert_eq!(after, before);
    assert_eq!(bridge.revision_in_status().await, revision);
}

/// A connect holds the proxy for as long as it takes.
#[skuld::test]
fn the_settings_are_read_and_changed_while_the_proxy_is_held() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let proxy = mock_proxy_in(dir.path().to_owned());
        let router = build_router(ipc_state(Arc::clone(&proxy)), "test");
        let connect = proxy.lock().await;
        let read = http::Request::get(ROUTE_SETTINGS)
            .body(axum::body::Body::empty())
            .unwrap();
        for (name, request) in [("read", read), ("change", change_request(&add_server()))] {
            let mut sent = Box::pin(router.clone().oneshot(request));
            let mut answer = poll_once(sent.as_mut());
            if answer.is_pending() {
                // The runtime's one blocking thread is done with the request's file work once it has run this.
                tokio::task::spawn_blocking(|| {}).await.unwrap();
                answer = poll_once(sent.as_mut());
            }
            let std::task::Poll::Ready(answer) = answer else {
                panic!("the {name} waits for the proxy");
            };
            assert_eq!(answer.unwrap().status(), 200, "{name}");
        }
        drop(connect);
    });
}
