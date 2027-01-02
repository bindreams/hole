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

pub(super) const STOPPED: ServiceState = ServiceState::Managed(BridgeInstallStatus::Installed);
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
        let table = Table::of(Starter::ServiceManager)
            .look(seen(STOPPED))
            .start(move || self.result());
        match self {
            Self::Fails => table.look(seen(STOPPED)),
            Self::IsRefused => table,
        }
    }

    fn result(self) -> std::io::Result<()> {
        match self {
            Self::Fails => Err(std::io::Error::other("it stopped again")),
            Self::IsRefused => Err(ScmCallError {
                call: ScmCall::OpenService,
                code: 5,
            }
            .into_io()),
        }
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
pub(super) fn stoppable_bridge() -> (Router, Arc<Mutex<Vec<Vec<String>>>>) {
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

/// The bridge may be about to make the connection of the system startup.
#[skuld::test]
async fn an_exit_during_a_start_stops_the_bridge_that_comes_up() {
    let path = test_socket_path("exit-starting");
    let (router, stops) = stoppable_bridge();
    let (runtime, socket) = (tokio::runtime::Handle::current(), path.clone());
    let service = Table::of(Starter::ServiceManager)
        .look(pending(Observed::StartPending))
        .wait(move || {
            runtime.block_on(serve_router(&socket, router));
            Ok(())
        });
    let app = test_link_to(at(path, service.source()));
    let let_out = app.asks().begin_exit(|| {}).unwrap();

    let stopped = crate::exit::stop_connection(&app, &let_out).await;

    assert!(matches!(stopped, Ok(BridgeResponse::Ack)), "{stopped:?}");
    assert_eq!(stops.lock().unwrap().len(), 1);
    service.assert_used();
}

#[skuld::test]
async fn an_exit_during_a_start_that_fails_asks_for_no_other() {
    let service = Table::of(Starter::ServiceManager)
        .look(pending(Observed::StartPending))
        .wait(|| Ok(()))
        .look(seen(STOPPED));
    let app = test_link_to(at(test_socket_path("exit-start-fails"), service.source()));
    let let_out = app.asks().begin_exit(|| {}).unwrap();
    let stopped = crate::exit::stop_connection(&app, &let_out).await;
    assert!(matches!(stopped, Err(ClientError::Unavailable(STOPPED))), "{stopped:?}");
    service.assert_used();
}

/// Where a connect starts the bridge, and nobody can say whether it runs: an Exit leaves no tunnel up for that, and the
/// poll brings back no bridge that somebody has ended.
#[skuld::test]
async fn a_service_that_cannot_be_read_is_sent_the_stop_of_an_exit_and_no_status() {
    let path = test_socket_path("unread");
    let (router, stops) = stoppable_bridge();
    let _bridge = serve_router(&path, router).await;
    let service = Table::of(Starter::Connect).unreadable().unreadable();
    let app = test_link_to(at(path, service.source()));

    let status = app.send(PlainRequest::Status).await;
    let unread = ServiceState::Unreadable;
    assert!(
        matches!(&status, Err(ClientError::Unavailable(state)) if *state == unread),
        "{status:?}"
    );
    assert_eq!(app.cell().snapshot().bridge.status_text(), "Bridge not responding");

    let let_out = app.asks().begin_exit(|| {}).unwrap();
    let stopped = crate::exit::stop_connection(&app, &let_out).await;
    assert!(matches!(stopped, Ok(BridgeResponse::Ack)), "{stopped:?}");
    assert_eq!(stops.lock().unwrap().len(), 1);
    service.assert_used();
}

/// What the start does that a request waits for when the person takes the request back.
#[derive(Debug, Clone, Copy)]
enum Fate {
    /// The wait for it is over.
    Ends,
    Fails,
    IsRefused,
    TakesLong,
}

/// Every request that can be taken back while the service starts, with every click that does it.
#[skuld::test]
async fn a_request_taken_back_while_the_service_starts_ends_so_whatever_the_start_does() {
    type TakeBack = fn(&crate::asked::Asks) -> Box<dyn std::any::Any>;
    let a_disconnect: TakeBack = |asks| Box::new(asks.ask_disconnect());
    let an_unblock: TakeBack = |asks| Box::new(asks.ask_unblock());
    let an_exit: TakeBack = |asks| Box::new(asks.begin_exit(|| {}).unwrap());
    let orders = [
        (Ask::Connect, "disconnect", a_disconnect),
        (Ask::Connect, "unblock", an_unblock),
        (Ask::Connect, "exit", an_exit),
        (Ask::LockdownOn, "unblock", an_unblock),
    ];
    let waits_for = [
        seen(STOPPED),
        pending(Observed::StartPending),
        pending(Observed::StopPending),
    ];
    for (ask, click, take_back) in orders {
        for found in waits_for {
            for fate in [Fate::Ends, Fate::Fails, Fate::IsRefused, Fate::TakesLong] {
                let case = format!("{ask:?}, {click}, {:?}, {fate:?}", found.observed);
                let (begins, begun) = tokio::sync::oneshot::channel();
                let (release, held) = std::sync::mpsc::channel::<()>();
                let start = move || {
                    begins.send(()).unwrap();
                    // Over when the test lets go of `release`.
                    let _ = held.recv();
                    match fate {
                        Fate::Ends => Ok(()),
                        Fate::Fails => StartEnd::Fails.result(),
                        Fate::IsRefused => StartEnd::IsRefused.result(),
                        Fate::TakesLong => Ok(()),
                    }
                };
                // One request to the service manager is stated, so another one fails the test.
                let service = Table::of(Starter::ServiceManager).look(found);
                let service = match found.observed {
                    Some(Observed::Stopped) => service.start(start),
                    _ => service.wait(start),
                };
                let app = test_link_to(at(test_socket_path("taken-back"), service.source()));
                let mut asked = app.asks().ask(ask);
                let mut sent = Box::pin(app.send_asked(&mut asked));
                tokio::select! {
                    ended = &mut sent => panic!("{case}: {ended:?}"),
                    begun = begun => begun.unwrap(),
                }

                let _click = take_back(app.asks());
                let ended = match fate {
                    Fate::TakesLong => match crate::state::state_tests::poll_once(sent.as_mut()) {
                        std::task::Poll::Ready(ended) => ended,
                        std::task::Poll::Pending => panic!("{case}: it waits for the start"),
                    },
                    Fate::Ends | Fate::Fails | Fate::IsRefused => {
                        drop(release);
                        sent.await
                    }
                };

                assert!(matches!(ended, Err(ClientError::WithdrawnUnsent)), "{case}: {ended:?}");
                service.assert_used();
            }
        }
    }
}
