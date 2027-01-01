//! A bridge that accepts connections and answers nothing, and what the person then sees.

use super::*;
use crate::bridge_state::{NoAnswer, ServiceState};
use crate::setup::BridgeInstallStatus;
use crate::state::state_tests::{
    marker_in, noop_hook, poll_once, serve_router, standing, status_response, test_socket_path,
};
use crate::state::{poll_status, SettingsCell};
use axum::routing::{get, post};
use axum::Json;
use hole_common::protocol::{
    EmptyResponse, StatusResponse, ROUTE_METRICS, ROUTE_SETTINGS, ROUTE_STATUS, ROUTE_STOP, ROUTE_UNBLOCK,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};

/// A bridge that answers a Status when the test says so. It answers a Stop and an Unblock at once, and never shows its
/// settings or its metrics. The service manager says that its service runs.
struct Bridge {
    link: BridgeLink,
    settings: SettingsCell,
    requests: Requests,
    bound: Bound,
    marker_dir: tempfile::TempDir,
    _serving: tokio::task::JoinHandle<()>,
}

async fn bridge(name: &str) -> Bridge {
    let path = test_socket_path(name);
    let (answers, next) = mpsc::unbounded_channel::<StatusResponse>();
    let next = Arc::new(tokio::sync::Mutex::new(next));
    let (arrives, arrived) = mpsc::unbounded_channel();
    let status = move || async move { Json(next.lock().await.recv().await.unwrap()) };
    let hang = move |uri: axum::http::Uri| async move {
        arrives.send(uri.path().to_owned()).unwrap();
        std::future::pending::<()>().await
    };
    let ack = || post(|| async { Json(EmptyResponse {}) });
    let router = axum::Router::new()
        .route(ROUTE_STATUS, get(status))
        .route(ROUTE_METRICS, get(hang.clone()))
        .route(ROUTE_SETTINGS, get(hang))
        .route(ROUTE_STOP, ack())
        .route(ROUTE_UNBLOCK, ack());
    let _serving = serve_router(&path, router).await;
    let marker_dir = tempfile::tempdir().unwrap();
    Bridge {
        link: BridgeLink::with_service_log_dir_and_liveness(
            path,
            marker_dir.path().to_path_buf(),
            noop_hook(),
            Arc::new(|_| cosca::identity::Liveness::Alive),
            Arc::new(|| ServiceState::Managed(BridgeInstallStatus::Running)),
        ),
        settings: SettingsCell::new(Box::new(|| {})),
        requests: Requests { answers, arrived },
        bound: Bound::new(),
        marker_dir,
        _serving,
    }
}

struct Requests {
    /// The answers to each Status, in turn.
    answers: mpsc::UnboundedSender<StatusResponse>,
    /// The path of each request that the bridge has read and never answers.
    arrived: mpsc::UnboundedReceiver<String>,
}

impl Requests {
    /// The bridge answers the Status that `poll` waits for. `poll` has shown the answer, and asks for the settings.
    async fn answer(&mut self, poll: Pin<&mut impl Future<Output = ()>>, status: StatusResponse) {
        self.answers.send(status).unwrap();
        self.until_read(poll, ROUTE_SETTINGS).await;
    }

    async fn until_read<T>(&mut self, request: Pin<&mut impl Future<Output = T>>, path: &str) {
        tokio::select! {
            _ = request => panic!("{path} was answered"),
            read = self.arrived.recv() => assert_eq!(read.as_deref(), Some(path)),
        }
    }
}

/// The time that an answer may take. It passes when the test says so.
struct Bound {
    begins: mpsc::UnboundedSender<()>,
    begun: mpsc::UnboundedReceiver<()>,
    over: Arc<Notify>,
}

impl Bound {
    fn new() -> Self {
        let (begins, begun) = mpsc::unbounded_channel();
        Self {
            begins,
            begun,
            over: Arc::default(),
        }
    }

    fn handle(&self) -> impl Fn() -> Pin<Box<dyn Future<Output = ()>>> {
        let (begins, over) = (self.begins.clone(), Arc::clone(&self.over));
        move || {
            begins.send(()).unwrap();
            let over = Arc::clone(&over);
            Box::pin(async move { over.notified().await })
        }
    }

    /// `poll` starts, and its bound with it.
    fn begin(&mut self, poll: Pin<&mut impl Future<Output = ()>>) {
        assert!(poll_once(poll).is_pending());
        self.has_begun();
    }

    fn has_begun(&mut self) {
        assert!(self.begun.try_recv().is_ok(), "nothing bounds the wait for an answer");
    }

    /// The bound passes, and `poll` has done what follows from that: it begins the next one.
    async fn pass(&mut self, poll: Pin<&mut impl Future<Output = ()>>) {
        self.over.notify_one();
        tokio::select! {
            () = poll => panic!("the poll has ended"),
            _ = self.begun.recv() => {}
        }
    }
}

/// What the tray shows: the status line, the Lockdown item with its tick, and whether Unblock Network is there.
fn tray(link: &BridgeLink) -> (&'static str, String, bool, bool) {
    let snap = link.cell().snapshot();
    let acts = tray_actions(snap.bridge, snap.own, snap.block());
    let unblock = connection_items(&acts, snap.lockdown_enabled(), snap.block())
        .iter()
        .any(|item| item.id == ID_UNBLOCK);
    let lockdown = lockdown_menu_label(snap.lockdown_enabled(), snap.cover().standing);
    (acts.status, lockdown, snap.lockdown_enabled(), unblock)
}

/// What every dashboard shows: the state, the text that names a silent bridge, and whether Hole may block the network.
fn dashboard(link: &BridgeLink) -> (String, Option<String>, bool) {
    let shown = serde_json::to_value(link.cell().snapshot()).unwrap();
    (
        shown["state"].as_str().unwrap().to_owned(),
        shown["bridge_notice"].as_str().map(str::to_owned),
        shown["block_in_force"].as_bool().unwrap(),
    )
}

/// What the bridge has told of before it falls silent.
#[derive(Debug, Clone, Copy)]
enum Before {
    Nothing,
    /// It was connected.
    LockdownOff,
    /// It was connected, and the block was up.
    LockdownOn,
    /// It held the block of a connect that failed.
    ConnectFailed,
}

impl Before {
    fn commit(self, link: &BridgeLink) {
        let cell = link.cell();
        let (connected, none) = (ConnectionState::Connected, CoverReport::NONE);
        match self {
            Self::Nothing => {}
            Self::LockdownOff => cell.commit_status(connected, None, false, none, false),
            Self::LockdownOn => cell.commit_status(connected, None, true, standing(CoverPresence::Live), false),
            Self::ConnectFailed => cell.commit_status(ConnectionState::Stopped, None, false, none, true),
        }
    }
}

const SILENT: &str = "Bridge not responding";
const ON: &str = "Lockdown: On";
const OFF: &str = "Lockdown";

/// An answer that the bridge made while it was connected under Lockdown.
fn connected_under_lockdown() -> StatusResponse {
    StatusResponse {
        lockdown_enabled: true,
        cover_presence: CoverPresence::Live,
        ..status_response(ConnectionState::Connected)
    }
}

#[skuld::test]
async fn a_bridge_that_never_answers_is_shown_as_not_responding_until_it_answers() {
    use OwnChange::{Connecting, Disconnecting};
    // (before, this app's own change, the status line, the Lockdown item, Unblock Network, the dashboard's state)
    let table = [
        (Before::LockdownOn, None, SILENT, ON, true, "stopped"),
        (Before::LockdownOff, None, SILENT, OFF, false, "stopped"),
        (Before::ConnectFailed, None, SILENT, OFF, true, "stopped"),
        (Before::Nothing, None, SILENT, ON, true, "stopped"),
        (
            Before::Nothing,
            Some(Connecting),
            "Connecting...",
            ON,
            true,
            "connecting",
        ),
        (
            Before::LockdownOn,
            Some(Connecting),
            "Connecting...",
            ON,
            true,
            "connecting",
        ),
        (
            Before::LockdownOff,
            Some(Connecting),
            "Connecting...",
            OFF,
            false,
            "connecting",
        ),
        (
            Before::LockdownOn,
            Some(Disconnecting),
            "Disconnecting...",
            ON,
            true,
            "disconnecting",
        ),
    ];
    for (before, own, status, lockdown, unblock, state) in table {
        let case = format!("{before:?}, {own:?}");
        let mut bridge = bridge("silent").await;
        let link = &bridge.link;
        before.commit(link);
        let connect = (own == Some(Connecting)).then(|| link.asks().ask(Ask::Connect));
        let disconnect = (own == Some(Disconnecting)).then(|| link.asks().ask_disconnect());
        let mut poll = Box::pin(poll_status(link, &bridge.settings, bridge.bound.handle()));

        bridge.bound.begin(poll.as_mut());
        bridge.bound.pass(poll.as_mut()).await;

        let shown = (status, lockdown.to_owned(), lockdown == ON, unblock);
        assert_eq!(tray(link), shown, "{case}");
        let notice = Some(SILENT.to_owned());
        assert_eq!(dashboard(link), (state.to_owned(), notice, unblock), "{case}");

        drop((connect, disconnect));
        let answer = status_response(ConnectionState::Connected);
        bridge.requests.answer(poll.as_mut(), answer).await;
        let snap = link.cell().snapshot();
        assert_eq!(snap.bridge, BridgeState::Answered(ConnectionState::Connected), "{case}");
        let (_, lockdown, ticked, unblock) = tray(link);
        assert_eq!((&*lockdown, ticked, unblock), (OFF, false, false), "{case}");
    }
}

/// The bridge carries out a Disconnect while its answer to an older Status is still out.
#[skuld::test]
async fn a_late_answer_does_not_take_back_a_newer_one() {
    let mut bridge = bridge("silent-stop").await;
    let link = &bridge.link;
    Before::LockdownOn.commit(link);
    let mut poll = Box::pin(poll_status(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.begin(poll.as_mut());
    link.stop(&[]).await.unwrap();
    let disconnected = tray(link);
    assert_eq!(disconnected.0, "Disconnected");

    bridge.bound.pass(poll.as_mut()).await;
    assert_eq!(tray(link), disconnected, "the bridge has answered since the Status");

    bridge.requests.answer(poll.as_mut(), connected_under_lockdown()).await;
    assert_eq!(tray(link), disconnected);
}

#[skuld::test]
async fn an_unblock_takes_the_block_of_a_silent_bridge_off_the_screen() {
    for before in [Before::Nothing, Before::LockdownOn, Before::ConnectFailed] {
        let mut bridge = bridge("silent-unblock").await;
        let link = &bridge.link;
        before.commit(link);
        let mut poll = Box::pin(poll_status(link, &bridge.settings, bridge.bound.handle()));
        bridge.bound.begin(poll.as_mut());
        bridge.bound.pass(poll.as_mut()).await;
        assert!(tray(link).3, "{before:?}: Unblock Network is offered");

        link.unblock(&link.asks().ask_unblock()).await.unwrap();
        assert_eq!(tray(link), (SILENT, OFF.to_owned(), false, false), "{before:?}");

        // The older Status does not bring it back.
        bridge.requests.answer(poll.as_mut(), connected_under_lockdown()).await;
        assert_eq!(tray(link), ("Connected", OFF.to_owned(), false, false), "{before:?}");
    }
}

#[skuld::test]
async fn a_bridge_that_falls_silent_while_its_settings_are_awaited_is_noticed() {
    let mut bridge = bridge("silent-settings").await;
    let link = &bridge.link;
    let mut poll = Box::pin(poll_status(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.begin(poll.as_mut());
    let answer = status_response(ConnectionState::Connected);
    bridge.requests.answer(poll.as_mut(), answer).await;
    assert_eq!(tray(link).0, "Connected");
    bridge.bound.has_begun();

    // The Status is asked for again, and then that one is not answered.
    bridge.bound.pass(poll.as_mut()).await;
    bridge.bound.pass(poll.as_mut()).await;

    assert_eq!(tray(link).0, SILENT);
}

#[skuld::test]
async fn a_status_that_waits_behind_an_unanswered_request_is_bounded_too() {
    let mut bridge = bridge("silent-metrics").await;
    let link = &bridge.link;
    Before::LockdownOn.commit(link);
    let mut metrics = Box::pin(link.send(PlainRequest::Metrics));
    bridge.requests.until_read(metrics.as_mut(), ROUTE_METRICS).await;
    let mut poll = Box::pin(poll_status(link, &bridge.settings, bridge.bound.handle()));

    bridge.bound.begin(poll.as_mut());
    bridge.bound.pass(poll.as_mut()).await;

    assert_eq!(tray(link).0, SILENT);
}

/// An update stops the bridge for a while.
#[skuld::test]
async fn a_bridge_that_an_update_replaces_is_not_shown_as_not_responding() {
    let mut bridge = bridge("silent-update").await;
    let link = &bridge.link;
    Before::LockdownOn.commit(link);
    let before = tray(link);
    marker_in(bridge.marker_dir.path());
    let mut poll = Box::pin(poll_status(link, &bridge.settings, bridge.bound.handle()));

    bridge.bound.begin(poll.as_mut());
    bridge.bound.pass(poll.as_mut()).await;

    assert_eq!(tray(link), before);
}

#[skuld::test]
fn a_bridge_that_never_told_of_a_block_is_shown_as_blocking_if_it_may_run() {
    use BridgeInstallStatus::{ChangeInProgress, Disabled, Installed, NotInstalled, Running};
    use ServiceState::{Managed, Unmanaged, Unreadable};
    for why in every_no_answer() {
        let may_block = match why {
            NoAnswer::NoAccess => false,
            NoAnswer::Unreachable(Managed(Running)) => true,
            NoAnswer::Unreachable(Unmanaged) => true,
            NoAnswer::Unreachable(Unreadable) => true,
            NoAnswer::Unreachable(Managed(Installed)) => false,
            NoAnswer::Unreachable(Managed(NotInstalled)) => false,
            NoAnswer::Unreachable(Managed(Disabled(_))) => false,
            NoAnswer::Unreachable(Managed(ChangeInProgress)) => false,
        };
        let shown = |told: bool| {
            let cell = crate::state::ProxyStateCell::new();
            if told {
                cell.commit_status(ConnectionState::Stopped, None, false, CoverReport::NONE, false);
            }
            match why {
                NoAnswer::NoAccess => cell.commit_refused(),
                NoAnswer::Unreachable(service) => cell.commit_unanswered(service),
            }
            let snap = cell.snapshot();
            (snap.lockdown_enabled(), snap.block().in_force())
        };
        assert_eq!(shown(false), (may_block, may_block), "{why:?}");
        assert_eq!(
            shown(true),
            (false, false),
            "{why:?}, after the bridge told of no block"
        );
    }
}
