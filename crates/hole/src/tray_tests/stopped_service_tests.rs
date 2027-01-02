//! What the app does about a service that does not run, or not yet.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use axum::routing::post;
use axum::{Json, Router};
use hole_bridge::service_scm::call_error::{ScmCall, ScmCallError};
use hole_bridge::service_scm::Observed;
use hole_common::protocol::{EmptyResponse, StopRequest, ROUTE_STOP};
use hole_common::settings::SettingsChange;

use super::*;
use crate::bridge_connection::bridge_connection_tests::{at, pending, seen, Table};
use crate::bridge_connection::Starter;
use crate::bridge_state::ServiceState;
use crate::settings_change::{send_change, ChangeFailure};
use crate::setup::BridgeInstallStatus;
use crate::state::state_tests::{admit, serve_router, test_link_to, test_socket_path};
use crate::state::SettingsCell;

const STOPPED: ServiceState = ServiceState::Managed(BridgeInstallStatus::Installed);
const NOT_RUNNING: &str = "Hole's service is not running";
const MAY_NOT_START: &str = "Hole's service is not running, and your account may not start it";

/// What the stopped service answers to a request for its start.
#[derive(Debug, Clone, Copy)]
enum StartEnd {
    Fails,
    IsRefused,
}

impl StartEnd {
    fn table(self) -> Table {
        let table = Table::of(Starter::ServiceManager).look(seen(STOPPED));
        table.start(move || match self {
            Self::Fails => Err(std::io::Error::other("it stopped again")),
            Self::IsRefused => Err(ScmCallError {
                call: ScmCall::OpenService,
                code: 5,
            }
            .into_io()),
        })
    }

    /// [`table`](Self::table) for a request after which the app shows the state of the service: it asks for it if the start
    /// was refused.
    fn table_of_a_shown_request(self) -> Table {
        match self {
            Self::Fails => self.table(),
            Self::IsRefused => self.table().look(seen(STOPPED)),
        }
    }

    fn why(self) -> &'static str {
        match self {
            Self::Fails => NOT_RUNNING,
            Self::IsRefused => MAY_NOT_START,
        }
    }
}

/// Carries out a Connect or a Disconnect for an account that no administrator helps.
async fn carried_out(link: &BridgeLink, errand: Errand) -> ToggleResult {
    carry_out(
        link,
        errand,
        false,
        Prompts::Allowed,
        async |start: ElevatedStart<'_>| panic!("an administrator was asked: {start:?}"),
        async |stop: ElevatedStop<'_>| panic!("an administrator was asked: {stop:?}"),
        || {},
    )
    .await
}

fn disconnect(link: &BridgeLink) -> Errand {
    match link.asks().ask_disconnect() {
        AskedDisconnect::Sent(open) => Errand::Disconnect(open),
        other => panic!("{other:?}"),
    }
}

/// The socket of a stopped bridge: its file is there and refuses the account, which a running bridge may admit. So nobody
/// asks an administrator for a request that nothing can receive.
struct RefusingSocket {
    path: std::path::PathBuf,
    _bridge: tokio::task::JoinHandle<()>,
}

impl RefusingSocket {
    async fn new(name: &str) -> Self {
        let path = test_socket_path(name);
        let _bridge = serve_router(&path, Router::new()).await;
        admit(&path, false);
        Self { path, _bridge }
    }

    fn link(&self, service: &Table) -> BridgeLink {
        test_link_to(at(self.path.clone(), service.source()))
    }
}

#[skuld::test]
async fn a_refusal_from_a_stopped_service_is_no_refusal() {
    let socket = RefusingSocket::new("stopped-status").await;
    let service = Table::of(Starter::ServiceManager).look(seen(STOPPED));
    let app = socket.link(&service);
    let status = app.send(PlainRequest::Status).await;
    assert!(matches!(status, Err(ClientError::Unavailable(STOPPED))), "{status:?}");
    assert_eq!(app.cell().snapshot().bridge.status_text(), "Bridge stopped");
    service.assert_used();
}

#[skuld::test]
async fn a_refusal_from_a_stopped_service_is_no_refusal_of_a_connect() {
    let socket = RefusingSocket::new("stopped-connect").await;
    for end in [StartEnd::Fails, StartEnd::IsRefused] {
        let service = end.table_of_a_shown_request();
        let app = socket.link(&service);
        let connect = Errand::Connect(app.asks().ask(Ask::Connect));
        let failed = format!("Failed to connect to bridge: {}", end.why());
        assert_eq!(carried_out(&app, connect).await, Err(failed), "{end:?}");
        assert_eq!(app.cell().snapshot().bridge.status_text(), "Bridge stopped");
        service.assert_used();
    }
}

#[skuld::test]
async fn a_refusal_from_a_stopped_service_is_no_refusal_of_a_disconnect() {
    let socket = RefusingSocket::new("stopped-disconnect").await;
    for end in [StartEnd::Fails, StartEnd::IsRefused] {
        let service = end.table_of_a_shown_request();
        let app = socket.link(&service);
        let disconnect = disconnect(&app);
        let failed = format!("Failed to connect to bridge: {}", end.why());
        assert_eq!(carried_out(&app, disconnect).await, Err(failed), "{end:?}");
        assert_eq!(app.cell().snapshot().bridge.status_text(), "Bridge stopped");
        service.assert_used();
    }
}

#[skuld::test]
async fn a_refusal_from_a_stopped_service_is_no_refusal_of_an_unblock() {
    let socket = RefusingSocket::new("stopped-unblock").await;
    for end in [StartEnd::Fails, StartEnd::IsRefused] {
        let service = end.table();
        let app = socket.link(&service);
        let told = RefCell::new(Vec::new());
        let asked = app.asks().ask_unblock();
        unblock_telling(
            &app,
            asked,
            false,
            std::future::pending::<()>,
            async |unblock: ElevatedUnblock<'_>| panic!("an administrator was asked: {unblock:?}"),
            |text, _told| told.borrow_mut().push(text),
        )
        .await;
        assert_eq!(told.take(), [UnblockProblem::Unreachable.message()], "{end:?}");
        service.assert_used();
    }
}

#[skuld::test]
async fn a_refusal_from_a_stopped_service_is_no_refusal_of_a_settings_change() {
    let socket = RefusingSocket::new("stopped-settings").await;
    for end in [StartEnd::Fails, StartEnd::IsRefused] {
        let service = end.table();
        let app = socket.link(&service);
        let settings = SettingsCell::new(Box::new(|| {}));
        let change = send_change(&app, &settings, SettingsChange::DeleteServer { id: "a".into() }).await;
        assert_eq!(change, Err(ChangeFailure::NotRunning(end.why().into())), "{end:?}");
        service.assert_used();
    }
}

/// A bridge that takes the Stops, at a place where it can be made to come up. The ids each Stop names are kept.
fn stoppable_bridge() -> (Router, Arc<Mutex<Vec<Vec<String>>>>) {
    let stops = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&stops);
    let stop = move |Json(request): Json<StopRequest>| async move {
        let ids = request.supersedes.iter().map(ToString::to_string).collect();
        kept.lock().unwrap().push(ids);
        Json(EmptyResponse {})
    };
    (Router::new().route(ROUTE_STOP, post(stop)), stops)
}

/// The bridge may be making the connection of the system startup, which the app has not been told of.
#[skuld::test]
async fn a_disconnect_before_the_first_status_reaches_a_connecting_bridge() {
    let path = test_socket_path("first-status");
    let (router, stops) = stoppable_bridge();
    let runtime = tokio::runtime::Handle::current();
    let socket = path.clone();
    let service = Table::of(Starter::ServiceManager)
        .look(pending(Observed::StartPending))
        .wait(move || {
            runtime.block_on(serve_router(&socket, router));
            Ok(())
        });
    let app = test_link_to(at(path, service.source()));
    let _connect = app.asks().ask(Ask::Connect);

    let disconnect = disconnect(&app);
    let ended = carried_out(&app, disconnect).await;

    assert_eq!(ended, Ok(ToggleOutcome::Stopped));
    assert_eq!(stops.lock().unwrap().len(), 1);
    service.assert_used();
}

/// Before the first Status, a Disconnect that took a Connect back is done without the bridge only if none runs.
#[skuld::test]
async fn a_disconnect_before_the_first_status_is_done_if_no_service_runs() {
    let running = seen(ServiceState::Managed(BridgeInstallStatus::Running));
    let none_listens = |name: &str| test_socket_path(&format!("first-status-{name}"));
    for end in [StartEnd::Fails, StartEnd::IsRefused] {
        let service = end.table_of_a_shown_request();
        let app = test_link_to(at(none_listens("none"), service.source()));
        let _connect = app.asks().ask(Ask::Connect);
        let disconnect = disconnect(&app);
        assert_eq!(carried_out(&app, disconnect).await, Ok(ToggleOutcome::Cancelled));
        service.assert_used();
    }

    let service = Table::of(Starter::ServiceManager)
        .look(running)
        .look(running)
        .look(running);
    let app = test_link_to(at(none_listens("deaf"), service.source()));
    let _connect = app.asks().ask(Ask::Connect);
    let disconnect = disconnect(&app);
    let ended = carried_out(&app, disconnect).await;
    assert!(ended.is_err(), "the bridge may be connecting: {ended:?}");
    service.assert_used();
}

/// Nothing is left to end in a service that does not run.
#[skuld::test]
async fn an_exit_starts_no_service() {
    let service = Table::of(Starter::ServiceManager).look(seen(STOPPED));
    let app = test_link_to(at(test_socket_path("exit-stopped"), service.source()));
    let let_out = app.asks().begin_exit(|| {}).unwrap();
    let stopped = crate::exit::stop_connection(&app, &let_out).await;
    assert!(matches!(stopped, Err(ClientError::Unavailable(STOPPED))), "{stopped:?}");
    service.assert_used();
}
