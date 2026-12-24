//! Reading and changing the system-wide settings over the bridge's routes.

use super::*;

use futures::FutureExt;
use hole_common::settings::SystemSettings;

use util::versioned_file::{Change, VersionedFile};

use crate::settings::{Settings, SettingsFile};
use crate::state_placement::TargetPlacement;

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
        match settings::load(self.dir.path()) {
            Settings::Read { revision, settings } => (revision, settings),
            Settings::Unreadable => panic!("the settings cannot be read"),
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
    let expected = SettingsView::of(&revision, &settings);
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

    assert_eq!((status, view(&body)), (StatusCode::OK, SettingsView::unreadable()));
    assert_eq!(bridge.revision_in_status().await, Revision::unreadable());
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
    assert_eq!(message, "the settings could not be saved");
}

/// The change waits for the file when its client goes away and the bridge begins to stop.
#[skuld::test]
async fn an_accepted_change_is_stored_though_its_client_and_the_server_end() {
    let bridge = bridge();
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (let_go, let_go_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let dir = bridge.dir.path().to_owned();
        // It ends when `let_go` is dropped too, as a failed assertion does.
        move || {
            VersionedFile::<SettingsFile>::new(&dir)
                .update(&TargetPlacement { owner: None }, |_| {
                    entered_tx.send(()).unwrap();
                    let _ = let_go_rx.recv();
                    (Change::Keep, ())
                })
                .unwrap();
        }
    });
    entered.recv().unwrap();
    let mut sent = Box::pin(bridge.router.clone().oneshot(change_request(&add_server())));
    assert!(sent.as_mut().now_or_never().is_none(), "the change waits for the file");

    drop(sent);
    let mut finish = Box::pin(bridge.state.detached.finish_proxy_work(|_| {}));
    let ended_early = finish.as_mut().now_or_never().is_some();
    let_go.send(()).unwrap();
    holder.join().unwrap();
    if !ended_early {
        finish.await;
    }

    assert!(!ended_early, "the stop waits for the change");
    assert_eq!(bridge.stored().1.servers, [server()]);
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

#[skuld::test]
async fn a_body_that_is_no_change_is_refused_without_a_quote() {
    let bridge = bridge();
    let quoted = format!(r#"{{"add_servers":"{PASSWORD}"}}"#);
    for body in [r#"{"set_local_port":0}"#, r#"{"no_such_change":1}"#, "{}", "{", &quoted] {
        let request = http::Request::post(ROUTE_SETTINGS)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_owned()))
            .unwrap();

        let (status, answer) = bridge.send(request).await;

        assert!(status.is_client_error(), "{body}: {status}");
        let message = serde_json::from_str::<ErrorResponse>(&answer).unwrap().message;
        assert_eq!(message, "the settings change could not be read", "{body}");
    }
    assert!(!bridge.dir.path().join(settings::STATE_FILE_NAME).exists());
}
