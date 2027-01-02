//! A bridge that accepts connections and answers nothing, and what the person then sees.

use super::*;
use crate::bridge_state::{NoAnswer, PublicReading, ServiceState};
use crate::setup::BridgeInstallStatus;
use crate::state::state_tests::{
    marker_in, noop_hook, nothing_published, poll_once, record_all, record_status, serve_router, standing, status_of,
    status_response, test_link, test_socket_path, transport_err, Outcome,
};
use crate::state::{poll_status, ReqKind, SettingsCell};
use axum::routing::{get, post};
use axum::Json;
use hole_common::protocol::{
    EmptyResponse, StatusResponse, ROUTE_METRICS, ROUTE_SETTINGS, ROUTE_START, ROUTE_STATUS, ROUTE_STOP, ROUTE_UNBLOCK,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};

/// A bridge that answers a Status when the test says so. It answers a Start, a Stop and an Unblock at once, and never shows its
/// settings or its metrics. The service manager is not asked about it.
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
    let status = move || async move {
        match next.lock().await.recv().await {
            Some(answer) => Json(answer),
            // The test is over.
            None => std::future::pending().await,
        }
    };
    let hang = move |uri: axum::http::Uri| async move {
        arrives.send(uri.path().to_owned()).unwrap();
        std::future::pending::<()>().await
    };
    let ack = || post(|| async { Json(EmptyResponse {}) });
    let router = axum::Router::new()
        .route(ROUTE_STATUS, get(status))
        .route(ROUTE_METRICS, get(hang.clone()))
        .route(ROUTE_SETTINGS, get(hang))
        .route(ROUTE_START, ack())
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
            Arc::new(|| panic!("a bridge that takes the connection was reached")),
            nothing_published(),
        ),
        settings: SettingsCell::new(Box::new(|| {})),
        requests: Requests { answers, arrived },
        bound: Bound::new(),
        marker_dir,
        _serving,
    }
}

/// What the app runs: its status poll, one after the other, and the task that follows the settings.
async fn poll_on<F: Future<Output = ()>>(link: &BridgeLink, settings: &SettingsCell, bound: impl Fn() -> F) {
    let polls = async {
        loop {
            poll_status(link, settings, &bound).await;
        }
    };
    tokio::join!(settings.follow(link), polls);
}

struct Requests {
    /// The answers to each Status, in turn.
    answers: mpsc::UnboundedSender<StatusResponse>,
    /// The path of each request that the bridge has read and never answers.
    arrived: mpsc::UnboundedReceiver<String>,
}

impl Requests {
    /// The bridge answers the first Status that `poll` waits for. `poll` has shown the answer, and asks for the settings.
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

    /// `poll` starts, and the bridge leaves its Status unanswered for as long as the bound lasts.
    async fn fall_silent(&mut self, mut poll: Pin<&mut impl Future<Output = ()>>) {
        self.begin(poll.as_mut());
        self.pass(poll).await;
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

/// What the person sees, in the tray and on every dashboard.
#[derive(Debug, PartialEq)]
struct Shown {
    status: &'static str,
    /// The items that act on the connection or the block.
    items: Vec<&'static str>,
    /// The Lockdown item: its text, its tick, and whether it can be clicked.
    lockdown: Lockdown,
    /// The dashboard: the state, the text that names a bridge that does not answer, and whether Disconnect lifts a block.
    dashboard: (String, Option<String>, bool),
    /// Why the connection ended, if it is told.
    reason: Option<String>,
}

fn shown(link: &BridgeLink) -> Shown {
    let snap = link.cell().snapshot();
    let TrayView {
        acts,
        connection: items,
        lockdown,
    } = TrayView::of(&snap);
    let wire = serde_json::to_value(&snap).unwrap();
    Shown {
        status: acts.status,
        items: items.iter().map(|item| item.id).collect(),
        lockdown: (lockdown.text, lockdown.ticked, lockdown.clickable),
        dashboard: (
            wire["state"].as_str().unwrap().to_owned(),
            wire["bridge_notice"].as_str().map(str::to_owned),
            wire["disconnect_lifts_block"].as_bool().unwrap(),
        ),
        reason: wire["breakdown"]["reason"].as_str().map(str::to_owned),
    }
}

/// What the bridge told of last.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Told {
    Nothing,
    Disconnected,
    /// Nothing runs and nothing is blocked, with Lockdown on.
    DisconnectedUnderLockdown,
    Connected,
    ConnectedUnderLockdown,
    /// Its own connect at the start of the computer, with Lockdown on and no block yet.
    ConnectingUnderLockdown,
    /// It holds the block of a try that failed.
    ReconnectingUnderLockdown,
    Disconnecting,
    DisconnectingUnderLockdown,
    /// It holds the block of a connect that failed.
    ConnectFailed,
}

impl Told {
    fn commit(self, link: &BridgeLink) {
        use ConnectionState::{Connected, Connecting, Disconnecting, Reconnecting, Stopped};
        let (none, live) = (CoverReport::NONE, standing(CoverPresence::Live));
        let (connection, lockdown, cover, connect_failed) = match self {
            Self::Nothing => return,
            Self::Disconnected => (Stopped, false, none, false),
            Self::DisconnectedUnderLockdown => (Stopped, true, none, false),
            Self::Connected => (Connected, false, none, false),
            Self::ConnectedUnderLockdown => (Connected, true, live, false),
            Self::ConnectingUnderLockdown => (Connecting, true, none, false),
            Self::ReconnectingUnderLockdown => (Reconnecting, true, live, false),
            Self::Disconnecting => (Disconnecting, false, none, false),
            Self::DisconnectingUnderLockdown => (Disconnecting, true, live, false),
            Self::ConnectFailed => (Stopped, false, none, true),
        };
        let answer = status_of(connection, lockdown, cover.standing, connect_failed);
        record_status(link, Ok(answer));
    }
}

const SILENT: &str = "Bridge not responding";
/// The text of the item, whether it is ticked, and whether it can be clicked.
type Lockdown = (&'static str, bool, bool);

const ON: Lockdown = ("Lockdown: On", true, true);
const NOT_ENGAGED: Lockdown = ("Lockdown: On (warning: not engaged)", true, true);
const OFF: Lockdown = ("Lockdown", false, true);
const UNKNOWN: Lockdown = ("Lockdown: Unknown", false, false);
const RETRY: &str = ID_BLOCKED_RETRY;
const CONNECT: &str = ID_CONNECT;
const DISCONNECT: &str = ID_DISCONNECT;
const UNBLOCK: &str = ID_UNBLOCK;

/// An answer that the bridge made while it was connected under Lockdown.
fn connected_under_lockdown() -> StatusResponse {
    StatusResponse {
        lockdown_enabled: true,
        cover_presence: CoverPresence::Live,
        ..status_response(ConnectionState::Connected)
    }
}

const REASON: &str = "the connection broke";

/// An answer that the connection has ended by itself.
fn broke_off() -> StatusResponse {
    StatusResponse {
        error: Some(REASON.into()),
        ..status_response(ConnectionState::Stopped)
    }
}

/// How the bridge meets the app after it told of something.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Then {
    /// It leaves a Status unanswered.
    Silent,
    /// Its service is stopped.
    Unreachable,
    /// It does not admit this account any more.
    Refused,
    /// It answers, after it was silent, that the connection ended by itself. Lockdown is off.
    AnsweredLate,
}

#[skuld::test]
async fn what_is_shown_of_a_bridge_that_does_not_answer_follows_from_what_it_told_last() {
    use Then::*;
    use Told::*;
    const STOPPED: &str = "Bridge stopped";
    const NO_ACCESS: &str = "No access to the bridge";
    const GONE: &str = "Disconnected";
    type Row = (
        Told,
        Then,
        &'static str,
        &'static [&'static str],
        Lockdown,
        (&'static str, bool),
        bool,
    );
    // (told last, then, the status line, the items, the Lockdown item, the dashboard's state and whether its Disconnect
    // lifts a block, whether the reason of the end is told)
    #[rustfmt::skip]
    let table: [Row; 36] = [
        (Nothing, Silent,       SILENT,    &[CONNECT, UNBLOCK], UNKNOWN, ("stopped", false), false),
        (Nothing, Unreachable,  STOPPED,   &[CONNECT, UNBLOCK], UNKNOWN, ("stopped", false), false),
        (Nothing, Refused,      NO_ACCESS, &[CONNECT], UNKNOWN, ("stopped", false), false),
        (Nothing, AnsweredLate, GONE,      &[CONNECT],          OFF,     ("stopped", false), false),

        (Disconnected, Silent,       SILENT,    &[CONNECT], OFF, ("stopped", false), false),
        (Disconnected, Unreachable,  STOPPED,   &[CONNECT], OFF, ("stopped", false), false),
        (Disconnected, Refused,      NO_ACCESS, &[CONNECT, UNBLOCK], UNKNOWN, ("stopped", false), false),
        (Disconnected, AnsweredLate, GONE,      &[CONNECT], OFF, ("stopped", false), false),

        (Connected, Silent,       SILENT,    &[DISCONNECT], OFF, ("silent", false),  false),
        (Connected, Unreachable,  STOPPED,   &[CONNECT],    OFF, ("stopped", false), false),
        (Connected, Refused,      NO_ACCESS, &[CONNECT, UNBLOCK], UNKNOWN, ("stopped", false), false),
        (Connected, AnsweredLate, GONE,      &[CONNECT],    OFF, ("stopped", false), true),

        (ConnectedUnderLockdown, Silent,       SILENT,    &[DISCONNECT, UNBLOCK],          ON,  ("silent", true),   false),
        (ConnectedUnderLockdown, Unreachable,  STOPPED,   &[CONNECT, DISCONNECT, UNBLOCK], ON,  ("stopped", true),  false),
        (ConnectedUnderLockdown, Refused,      NO_ACCESS, &[CONNECT, DISCONNECT, UNBLOCK], UNKNOWN, ("stopped", true),  false),
        (ConnectedUnderLockdown, AnsweredLate, GONE,      &[CONNECT],                      OFF, ("stopped", false), true),

        (ConnectingUnderLockdown, Silent,       SILENT,    &[DISCONNECT, UNBLOCK], ON,  ("silent", false),  false),
        (ConnectingUnderLockdown, Unreachable,  STOPPED,   &[CONNECT, UNBLOCK],    ON,  ("stopped", false), false),
        (ConnectingUnderLockdown, Refused,      NO_ACCESS, &[CONNECT, UNBLOCK], UNKNOWN, ("stopped", false), false),
        (ConnectingUnderLockdown, AnsweredLate, GONE,      &[CONNECT],             OFF, ("stopped", false), true),

        (ReconnectingUnderLockdown, Silent,       SILENT,    &[DISCONNECT, UNBLOCK],          ON,  ("silent", true),   false),
        (ReconnectingUnderLockdown, Unreachable,  STOPPED,   &[CONNECT, DISCONNECT, UNBLOCK], ON,  ("stopped", true),  false),
        (ReconnectingUnderLockdown, Refused,      NO_ACCESS, &[CONNECT, DISCONNECT, UNBLOCK], UNKNOWN, ("stopped", true),  false),
        (ReconnectingUnderLockdown, AnsweredLate, GONE,      &[CONNECT],                      OFF, ("stopped", false), true),

        (Disconnecting, Silent,       SILENT,    &[CONNECT, DISCONNECT], OFF, ("silent", false),  false),
        (Disconnecting, Unreachable,  STOPPED,   &[CONNECT],             OFF, ("stopped", false), false),
        (Disconnecting, Refused,      NO_ACCESS, &[CONNECT, UNBLOCK], UNKNOWN, ("stopped", false), false),
        (Disconnecting, AnsweredLate, GONE,      &[CONNECT],             OFF, ("stopped", false), false),

        (DisconnectingUnderLockdown, Silent,       SILENT,    &[CONNECT, DISCONNECT, UNBLOCK], ON,  ("silent", true),   false),
        (DisconnectingUnderLockdown, Unreachable,  STOPPED,   &[CONNECT, DISCONNECT, UNBLOCK], ON,  ("stopped", true),  false),
        (DisconnectingUnderLockdown, Refused,      NO_ACCESS, &[CONNECT, DISCONNECT, UNBLOCK], UNKNOWN, ("stopped", true),  false),
        (DisconnectingUnderLockdown, AnsweredLate, GONE,      &[CONNECT],                      OFF, ("stopped", false), false),

        (ConnectFailed, Silent,       SILENT,  &[RETRY, DISCONNECT, UNBLOCK], OFF, ("stopped", true),  false),
        (ConnectFailed, Unreachable,  STOPPED, &[RETRY, DISCONNECT, UNBLOCK], OFF, ("stopped", true),  false),
        (ConnectFailed, Refused,      NO_ACCESS, &[RETRY, DISCONNECT, UNBLOCK], UNKNOWN, ("stopped", true),  false),
        (ConnectFailed, AnsweredLate, GONE,    &[CONNECT],                    OFF, ("stopped", false), false),
    ];
    let mut wrong = Vec::new();
    for (told, then, status, items, lockdown, (state, lifts), reason) in table {
        let mut bridge = bridge("silent").await;
        let link = &bridge.link;
        told.commit(link);
        let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
        let notice = match then {
            Unreachable => {
                let stopped = ServiceState::Managed(BridgeInstallStatus::Installed);
                commit_no_answer(link, NoAnswer::Unreachable(stopped));
                Some(STOPPED)
            }
            Refused => {
                commit_no_answer(link, NoAnswer::NoAccess(PublicReading::NothingCurrent));
                Some(NO_ACCESS)
            }
            Silent => {
                bridge.bound.fall_silent(poll.as_mut()).await;
                Some(SILENT)
            }
            AnsweredLate => {
                bridge.bound.fall_silent(poll.as_mut()).await;
                bridge.requests.answer(poll.as_mut(), broke_off()).await;
                None
            }
        };
        let expected = Shown {
            status,
            items: items.to_vec(),
            lockdown,
            dashboard: (state.to_owned(), notice.map(str::to_owned), lifts),
            reason: reason.then(|| REASON.to_owned()),
        };
        let shown = shown(link);
        if shown != expected {
            wrong.push(format!(
                "{told:?}, {then:?}:\n  shown    {shown:?}\n  expected {expected:?}"
            ));
        }
        // The dashboard sends a Disconnect from its power button over a silent connection (`commandFor` in
        // `ui/connection-state.ts`), and otherwise from its Disconnect button over a block.
        let tray_disconnects = shown.items.contains(&DISCONNECT);
        let dashboard_disconnects = shown.dashboard.0 == "silent" || shown.dashboard.2;
        if tray_disconnects != dashboard_disconnects {
            wrong.push(format!(
                "{told:?}, {then:?}: Disconnect in the tray: {tray_disconnects}, on the dashboard: {dashboard_disconnects}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The icon shows a connection only while the bridge tells of it.
#[skuld::test]
async fn a_silent_bridge_has_no_connected_icon() {
    let mut bridge = bridge("silent-icon").await;
    let link = &bridge.link;
    Told::Connected.commit(link);
    assert!(link.cell().snapshot().running());
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.fall_silent(poll.as_mut()).await;
    assert!(!link.cell().snapshot().running());
}

/// The bridge was gone after an update that broke off, came back and fell silent.
#[skuld::test]
async fn an_end_that_was_told_is_not_told_again_after_a_silence() {
    let mut bridge = bridge("silent-told").await;
    let link = &bridge.link;
    Told::Connected.commit(link);
    let gone = crate::state::Stopped::Unreachable(ServiceState::Managed(BridgeInstallStatus::Running));
    link.cell()
        .commit_update_failed("the update broke off", gone, None, None);
    let told = link.cell().snapshot().breakdown;
    assert!(told.is_some());
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.fall_silent(poll.as_mut()).await;
    bridge.requests.answer(poll.as_mut(), broke_off()).await;
    assert_eq!(link.cell().snapshot().breakdown, told);
}

#[skuld::test]
async fn this_apps_own_connect_or_disconnect_is_named_over_a_silent_bridge() {
    use OwnChange::{Connecting, Disconnecting};
    use Told::*;
    // (told last, this app's own change, the status line, the items, the dashboard's state)
    #[rustfmt::skip]
    let table: [(Told, OwnChange, &str, &[&str], &str); 7] = [
        (Nothing,                Connecting,    "Connecting...",    &[DISCONNECT, UNBLOCK], "connecting"),
        (Connected,              Connecting,    "Connecting...",    &[DISCONNECT],          "connecting"),
        (ConnectedUnderLockdown, Connecting,    "Connecting...",    &[DISCONNECT, UNBLOCK], "connecting"),
        (ConnectFailed,          Connecting,    "Connecting...",    &[DISCONNECT, UNBLOCK], "connecting"),
        (Connected,              Disconnecting, "Disconnecting...", &[CONNECT],             "disconnecting"),
        (ConnectedUnderLockdown, Disconnecting, "Disconnecting...", &[CONNECT, UNBLOCK],    "disconnecting"),
        // This app's Disconnect is under way: none is offered beside it.
        (Told::Disconnecting,    Disconnecting, "Disconnecting...", &[CONNECT],             "disconnecting"),
    ];
    for (told, own, status, items, state) in table {
        let case = format!("{told:?}, {own:?}");
        let mut bridge = bridge("silent-own").await;
        let link = &bridge.link;
        told.commit(link);
        let _connect = (own == Connecting).then(|| link.asks().ask(Ask::Connect));
        let _disconnect = (own == Disconnecting).then(|| link.asks().ask_disconnect());
        let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
        bridge.bound.fall_silent(poll.as_mut()).await;

        let shown = shown(link);
        assert_eq!((shown.status, &*shown.items), (status, items), "{case}");
        let (dashboard, notice, _) = shown.dashboard;
        assert_eq!((&*dashboard, notice.as_deref()), (state, Some(SILENT)), "{case}");
    }
}

/// A bridge that fell silent while it disconnected may never end that, so Disconnect is beside Connect.
#[skuld::test]
async fn the_disconnect_beside_connect_says_that_it_lifts_a_block_only_where_there_is_one() {
    const LIFTS: &str = "Disconnect (lifts the block)";
    for (told, items) in [
        (Told::Disconnecting, &["Connect", "Disconnect"][..]),
        (
            Told::DisconnectingUnderLockdown,
            &["Connect", LIFTS, UNBLOCK_ITEM_LABEL][..],
        ),
    ] {
        let mut bridge = bridge("silent-disconnecting").await;
        let link = &bridge.link;
        told.commit(link);
        let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
        bridge.bound.fall_silent(poll.as_mut()).await;

        let texts: Vec<_> = TrayView::of(&link.cell().snapshot())
            .connection
            .iter()
            .map(|item| item.text)
            .collect();
        assert_eq!(texts, items, "{told:?}");
    }
}

/// What the person can do while the bridge leaves a Status unanswered. Each request has a connection of its own.
#[derive(Debug, Clone, Copy)]
enum Act {
    Connect,
    Disconnect,
    Unblock,
}

impl Act {
    async fn carry_out(self, link: &BridgeLink) {
        let answer = match self {
            Self::Connect => link.send_asked(&mut link.asks().ask(Ask::Connect)).await,
            Self::Disconnect => link.stop(&[]).await,
            Self::Unblock => link.unblock(&link.asks().ask_unblock().request().unwrap()).await,
        };
        assert!(matches!(answer, Ok(BridgeResponse::Ack)), "{self:?}: {answer:?}");
    }
}

#[skuld::test]
async fn what_a_silent_bridge_carries_out_is_shown_and_is_what_it_told_last() {
    use Act::*;
    use Told::*;
    type Items = &'static [&'static str];
    // (told last, what the person does, the items after it, those once the bridge is silent again, the Lockdown item then)
    #[rustfmt::skip]
    let table: [(Told, &[Act], Items, Items, Lockdown); 13] = [
        // A connect may have installed a block.
        (Nothing, &[Connect],             &[DISCONNECT, UNBLOCK], &[DISCONNECT, UNBLOCK], UNKNOWN),
        (Nothing, &[Disconnect],          &[CONNECT],             &[CONNECT, UNBLOCK],    UNKNOWN),
        (Nothing, &[Disconnect, Connect], &[DISCONNECT, UNBLOCK], &[DISCONNECT, UNBLOCK], UNKNOWN),
        (Nothing, &[Unblock],             &[CONNECT],             &[CONNECT],             OFF),
        (Nothing, &[Disconnect, Unblock], &[CONNECT],             &[CONNECT],             OFF),
        (Connected, &[Disconnect],          &[CONNECT],    &[CONNECT],    OFF),
        (Connected, &[Disconnect, Connect], &[DISCONNECT], &[DISCONNECT], OFF),
        (ConnectFailed, &[Connect],    &[DISCONNECT], &[DISCONNECT], OFF),
        (ConnectFailed, &[Disconnect], &[CONNECT],    &[CONNECT],    OFF),
        (ConnectFailed, &[Unblock],    &[CONNECT],    &[CONNECT],    OFF),
        (ConnectedUnderLockdown, &[Disconnect],          &[CONNECT],             &[CONNECT, UNBLOCK],    ON),
        (ConnectedUnderLockdown, &[Disconnect, Connect], &[DISCONNECT, UNBLOCK], &[DISCONNECT, UNBLOCK], ON),
        (ConnectedUnderLockdown, &[Unblock],             &[DISCONNECT],          &[DISCONNECT],          OFF),
    ];
    let mut wrong = Vec::new();
    for (told, acts, after, later, lockdown) in table {
        let mut bridge = bridge("silent-acts").await;
        let link = &bridge.link;
        told.commit(link);
        let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
        bridge.bound.fall_silent(poll.as_mut()).await;

        for act in acts {
            act.carry_out(link).await;
        }
        let at_once = shown(link).items;
        // The bridge was heard from during the first of the two.
        bridge.bound.pass(poll.as_mut()).await;
        bridge.bound.pass(poll.as_mut()).await;

        let again = shown(link);
        assert_eq!(again.status, SILENT, "{told:?}, {acts:?}");
        if (&*at_once, &*again.items, again.lockdown) != (after, later, lockdown) {
            let (items, lockdown) = (again.items, again.lockdown);
            wrong.push(format!("{told:?}, {acts:?}: {at_once:?}, then {items:?} {lockdown:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The bridge carries out a Disconnect while its answer to an older Status is still out.
#[skuld::test]
async fn a_late_answer_does_not_take_back_a_newer_one() {
    let mut bridge = bridge("silent-stop").await;
    let link = &bridge.link;
    Told::ConnectedUnderLockdown.commit(link);
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.begin(poll.as_mut());
    link.stop(&[]).await.unwrap();
    let disconnected = shown(link);
    assert_eq!(disconnected.status, "Disconnected");

    bridge.bound.pass(poll.as_mut()).await;
    assert_eq!(shown(link), disconnected, "the bridge has answered since the Status");

    bridge.requests.answer(poll.as_mut(), connected_under_lockdown()).await;
    assert_eq!(shown(link), disconnected);
}

/// What it says of the connection and the block is from before the Disconnect, which leaves the Lockdown setting alone.
#[skuld::test]
async fn the_first_status_tells_only_of_lockdown_if_a_disconnect_came_before_its_answer() {
    let mut bridge = bridge("silent-first-stop").await;
    let link = &bridge.link;
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.begin(poll.as_mut());
    Act::Disconnect.carry_out(link).await;

    bridge.requests.answer(poll.as_mut(), connected_under_lockdown()).await;

    let shown = shown(link);
    let on = ("Lockdown: On (warning: not engaged)", true, true);
    assert_eq!((shown.status, shown.lockdown), ("Disconnected", on));
    assert_eq!(shown.items, [CONNECT]);
}

/// The bridge carries out an Unblock while its answer to an older Status is still out.
#[skuld::test]
async fn a_late_answer_does_not_bring_back_a_block_that_an_unblock_took() {
    for told in [Told::Nothing, Told::ConnectedUnderLockdown, Told::ConnectFailed] {
        let mut bridge = bridge("silent-unblock").await;
        let link = &bridge.link;
        told.commit(link);
        let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
        bridge.bound.fall_silent(poll.as_mut()).await;
        Act::Unblock.carry_out(link).await;

        bridge.requests.answer(poll.as_mut(), connected_under_lockdown()).await;

        let shown = shown(link);
        assert_eq!((shown.status, shown.lockdown), ("Connected", OFF), "{told:?}");
        assert_eq!(shown.items, [DISCONNECT], "{told:?}");
    }
}

#[skuld::test]
async fn a_bridge_that_falls_silent_while_its_settings_are_awaited_is_noticed() {
    let mut bridge = bridge("silent-settings").await;
    let link = &bridge.link;
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.begin(poll.as_mut());
    let answer = status_response(ConnectionState::Connected);
    bridge.requests.answer(poll.as_mut(), answer).await;
    assert_eq!(shown(link).status, "Connected");
    bridge.bound.has_begun();

    for (state, status) in [
        (ConnectionState::Stopped, "Disconnected"),
        (ConnectionState::Connected, "Connected"),
    ] {
        bridge.requests.answers.send(status_response(state)).unwrap();
        tokio::select! {
            _ = poll.as_mut() => panic!("the polls have ended"),
            _ = bridge.bound.begun.recv() => {}
        }
        assert_eq!(shown(link).status, status);
    }
    bridge.bound.pass(poll.as_mut()).await;

    assert_eq!(shown(link).status, SILENT);
}

#[skuld::test]
async fn a_status_that_waits_behind_an_unanswered_request_is_bounded_too() {
    let mut bridge = bridge("silent-metrics").await;
    let link = &bridge.link;
    Told::ConnectedUnderLockdown.commit(link);
    let mut metrics = Box::pin(link.send(PlainRequest::Metrics));
    bridge.requests.until_read(metrics.as_mut(), ROUTE_METRICS).await;
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));

    bridge.bound.begin(poll.as_mut());
    bridge.bound.pass(poll.as_mut()).await;

    assert_eq!(shown(link).status, SILENT);
}

/// An update stops the bridge for a while.
#[skuld::test]
async fn a_bridge_that_an_update_replaces_is_not_shown_as_not_responding() {
    let mut bridge = bridge("silent-update").await;
    let link = &bridge.link;
    Told::ConnectedUnderLockdown.commit(link);
    let before = shown(link);
    marker_in(bridge.marker_dir.path());
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));

    bridge.bound.begin(poll.as_mut());
    bridge.bound.pass(poll.as_mut()).await;

    assert_eq!(shown(link), before);
}

/// The service manager is asked about a bridge that could not be reached, and may take long.
#[skuld::test]
async fn the_wait_for_the_service_manager_is_no_silence_of_the_bridge() {
    let (asked, mut is_asked) = mpsc::unbounded_channel();
    let (answer, answered) = std::sync::mpsc::channel();
    let answered = Mutex::new(answered);
    let marker_dir = tempfile::tempdir().unwrap();
    let link = BridgeLink::with_service_log_dir(
        test_socket_path("slow-service-manager"),
        marker_dir.path().to_path_buf(),
        noop_hook(),
        Arc::new(move || {
            asked.send(()).unwrap();
            answered.lock().unwrap().recv().unwrap()
        }),
        nothing_published(),
    );
    let settings = SettingsCell::new(Box::new(|| {}));
    let bound = Bound::new();
    let mut poll = Box::pin(poll_status(&link, &settings, bound.handle()));
    tokio::select! {
        _ = poll.as_mut() => panic!("the service manager has not answered"),
        _ = is_asked.recv() => {}
    }

    for _ in 0..2 {
        bound.over.notify_one();
        assert!(poll_once(poll.as_mut()).is_pending());
    }
    let meanwhile = shown(&link).status;
    answer
        .send(ServiceState::Managed(BridgeInstallStatus::Installed))
        .unwrap();
    poll.await;

    assert_eq!(
        (meanwhile, shown(&link).status),
        ("Checking status...", "Bridge stopped")
    );
}

/// The bound passes again and again while the bridge is silent.
#[skuld::test]
async fn a_silence_is_logged_where_it_begins_and_where_it_ends() {
    let log = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(log.clone())
        .with_ansi(false)
        .finish();
    let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
    let lines = |of: &str| {
        let log = log.snapshot();
        let lines = log.lines().filter(|line| line.contains(of));
        lines
            .map(|line| line.split_whitespace().nth(1).unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    const BEGINS: &str = "the bridge leaves a request unanswered";
    const ENDS: &str = "the silence of the bridge has ended";

    let mut bridge = bridge("silent-log").await;
    let link = &bridge.link;
    Told::Connected.commit(link);
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
    marker_in(bridge.marker_dir.path());
    bridge.bound.fall_silent(poll.as_mut()).await;
    assert_eq!((lines(BEGINS), lines(ENDS)), (vec!["DEBUG".to_owned()], vec![]));

    hole_common::update_marker::clear(bridge.marker_dir.path()).unwrap();
    bridge.bound.pass(poll.as_mut()).await;
    bridge.bound.pass(poll.as_mut()).await;
    assert_eq!(lines(BEGINS), ["DEBUG", "WARN"]);
    assert!(lines(ENDS).is_empty());

    let answer = status_response(ConnectionState::Connected);
    bridge.requests.answer(poll.as_mut(), answer).await;
    assert_eq!((lines(BEGINS).len(), lines(ENDS)), (2, vec!["INFO".to_owned()]));
}

/// A possible block brings Unblock Network and no Disconnect, which ends only what the bridge told of.
#[skuld::test]
fn a_block_that_nobody_told_of_is_possible_unless_there_is_no_service_or_it_refuses_the_account() {
    use BridgeInstallStatus::{ChangeInProgress, Disabled, Installed, NotInstalled, Running};
    use ServiceState::{Managed, Unmanaged, Unreadable};
    for why in every_no_answer() {
        let may_block = match why {
            // The bridge has told of something by then.
            NoAnswer::NotYet(_) => continue,
            NoAnswer::NoAccess(PublicReading::Current(_)) => unreachable!("it is among the answers"),
            NoAnswer::NoAccess(PublicReading::NothingCurrent) => false,
            NoAnswer::NoAccess(PublicReading::OnlyOld) => true,
            NoAnswer::Silent(_) => true,
            NoAnswer::Unreachable(Managed(NotInstalled)) => false,
            NoAnswer::Unreachable(Managed(Running)) => true,
            NoAnswer::Unreachable(Unmanaged) => true,
            NoAnswer::Unreachable(Unreadable) => true,
            NoAnswer::Unreachable(Managed(Installed)) => true,
            NoAnswer::Unreachable(Managed(Disabled(_))) => true,
            NoAnswer::Unreachable(Managed(ChangeInProgress)) => true,
        };
        for told in [Told::Nothing, Told::Disconnected] {
            let link = test_link(test_socket_path("untold"), noop_hook());
            told.commit(&link);
            commit_no_answer(&link, why);
            let shown = shown(&link);
            let (items, lockdown): (&[&str], _) = match (told, may_block) {
                (Told::Nothing, true) => (&[CONNECT, UNBLOCK], UNKNOWN),
                (Told::Nothing, false) => (&[CONNECT], UNKNOWN),
                // What it told of Lockdown may have changed since.
                _ if matches!(why, NoAnswer::NoAccess(_)) => (&[CONNECT, UNBLOCK], UNKNOWN),
                _ => (&[CONNECT], OFF),
            };
            assert_eq!((&*shown.items, shown.lockdown), (items, lockdown), "{told:?}, {why:?}");
            assert!(!shown.dashboard.2, "{told:?}, {why:?}: the dashboard's Disconnect");
        }
    }
}

/// What the app learns of the bridge after it told of something.
#[derive(Debug, Clone, Copy)]
enum Event {
    Silent,
    Unreachable,
    Refused,
    /// A Status finds nobody, and another request is answered before the service manager has named the service's state.
    UnreachableUnnamed,
    /// A request that says nothing of the connection or the block is answered.
    Metrics,
    /// The Status is answered with the bridge's own failure to report.
    NoStatus,
    /// The Status tells of this.
    Status(Told),
    Connected,
    ConnectFailed,
    /// Another connect is under way.
    ConnectNotTaken,
    /// The answer to the Connect cannot be read.
    ConnectUnread,
    Disconnected,
    Unblocked,
    LockdownOn,
    LockdownOff,
}

impl Event {
    async fn happens(self, link: &BridgeLink) {
        let metrics = async || (ReqKind::Other, Outcome::Metrics.make().await);
        let (kind, answer) = match self {
            Self::Silent => return link.cell().commit_silent(),
            Self::Unreachable => {
                let stopped = ServiceState::Managed(BridgeInstallStatus::Installed);
                return commit_no_answer(link, NoAnswer::Unreachable(stopped));
            }
            Self::Status(told) => return told.commit(link),
            Self::UnreachableUnnamed => {
                let nobody = std::io::ErrorKind::ConnectionRefused.into();
                let unreached = (ReqKind::Status, Err(ClientError::Connection(nobody)));
                return record_all(link, None, vec![unreached, metrics().await]).await;
            }
            Self::Refused => (ReqKind::Status, Err(ClientError::PermissionDenied)),
            Self::Metrics => metrics().await,
            Self::NoStatus => (ReqKind::Status, Outcome::BridgeError.make().await),
            Self::Connected => (ReqKind::Start, Ok(BridgeResponse::Ack)),
            Self::ConnectFailed => {
                let failed = BridgeResponse::StartFailed(StartError::NoServerSelected.not_tried_again());
                (ReqKind::Start, Ok(failed))
            }
            Self::ConnectNotTaken => (ReqKind::Start, Err(ClientError::ConcurrentStart)),
            Self::ConnectUnread => (ReqKind::Start, Outcome::Undecodable.make().await),
            Self::Disconnected => (ReqKind::Stop, Ok(BridgeResponse::Ack)),
            Self::Unblocked => (ReqKind::Unblock, Ok(BridgeResponse::Ack)),
            Self::LockdownOn => (ReqKind::LockdownOn, Ok(BridgeResponse::Ack)),
            Self::LockdownOff => (ReqKind::LockdownOff, Ok(BridgeResponse::Ack)),
        };
        record_all(link, None, vec![(kind, answer)]).await;
    }
}

/// A report of no block ends where a block may have come since, unless Lockdown is known to be off. A connection is not
/// current once the bridge could not be reached, refused the account or left open what became of a Connect. Only a Status, or
/// an answer that says so itself, brings either back. What may still run can be disconnected until then.
#[skuld::test]
async fn an_event_that_makes_a_report_old_ends_it_until_the_bridge_reports_again() {
    use Event as E;
    use Told::{Connected, ConnectedUnderLockdown, Disconnected, DisconnectedUnderLockdown as Uncovered, Nothing};
    const CHECKING: &str = "Checking status...";
    const GONE: &str = "Disconnected";
    const STOPPED: &str = "Bridge stopped";
    const NO_ACCESS: &str = "No access to the bridge";
    const RUNS: &str = "Connected";
    type Row = (
        Told,
        &'static [Event],
        &'static str,
        &'static [&'static str],
        Lockdown,
        bool,
    );
    // (told, what happens then, the status line, the items, the Lockdown item, whether an Exit has something to end)
    #[rustfmt::skip]
    let table: &[Row] = &[
        // A report of no block.
        (Uncovered, &[],                                  GONE,      &[CONNECT],             NOT_ENGAGED, false),
        (Uncovered, &[E::Metrics],                        GONE,      &[CONNECT],             NOT_ENGAGED, false),
        (Uncovered, &[E::NoStatus],                       GONE,      &[CONNECT],             NOT_ENGAGED, false),
        (Uncovered, &[E::Silent],                         SILENT,    &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::Unreachable],                    STOPPED,   &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::Refused],                        NO_ACCESS, &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        (Uncovered, &[E::Silent, E::Metrics],             GONE,      &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::Silent, E::NoStatus],            GONE,      &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::Unreachable, E::Metrics],        CHECKING,  &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::Refused, E::Metrics],            CHECKING,  &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        (Uncovered, &[E::UnreachableUnnamed],             CHECKING,  &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::Silent, E::Status(Uncovered)],   GONE,      &[CONNECT],             NOT_ENGAGED, false),
        (Uncovered, &[E::Connected],                      RUNS,      &[DISCONNECT, UNBLOCK], ON,          true),
        (Uncovered, &[E::ConnectFailed],                  GONE,      &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::ConnectNotTaken],                CHECKING,  &[CONNECT, DISCONNECT, UNBLOCK], ON,   true),
        (Uncovered, &[E::ConnectUnread],                  CHECKING,  &[CONNECT, DISCONNECT, UNBLOCK], ON,   true),
        (Uncovered, &[E::Unreachable, E::ConnectFailed],  GONE,      &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::ConnectFailed, E::Metrics],      GONE,      &[CONNECT, UNBLOCK],    ON,          false),
        (Uncovered, &[E::ConnectFailed, E::Disconnected], GONE,      &[CONNECT],             NOT_ENGAGED, false),
        (Uncovered, &[E::ConnectFailed, E::Unblocked],    GONE,      &[CONNECT],             OFF,         false),
        (Uncovered, &[E::Silent, E::LockdownOff],         GONE,      &[CONNECT],             OFF,         false),
        // The same while Lockdown is known to be off, and once it is turned on.
        (Disconnected, &[E::Silent],                      SILENT,    &[CONNECT],             OFF,         false),
        (Disconnected, &[E::Refused],                     NO_ACCESS, &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        (Disconnected, &[E::ConnectFailed],               GONE,      &[CONNECT],             OFF,         false),
        (Disconnected, &[E::LockdownOn],                  GONE,      &[CONNECT, UNBLOCK],    ON,          false),
        (Disconnected, &[E::Unreachable, E::LockdownOn],  CHECKING,  &[CONNECT, UNBLOCK],    ON,          false),
        // A Disconnect tells of no block, and nothing of Lockdown.
        (Nothing, &[E::Metrics],                          CHECKING,  &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        (Nothing, &[E::Disconnected],                     GONE,      &[CONNECT],             UNKNOWN,     false),
        (Nothing, &[E::Disconnected, E::Silent],          SILENT,    &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        (Nothing, &[E::Disconnected, E::Unreachable],     STOPPED,   &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        (Nothing, &[E::Disconnected, E::Refused],         NO_ACCESS, &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        (Nothing, &[E::Disconnected, E::ConnectFailed],   GONE,      &[CONNECT, UNBLOCK],    UNKNOWN,     false),
        // A connection.
        (Connected, &[E::Silent, E::Metrics],                                       RUNS,     &[DISCONNECT], OFF, true),
        (Connected, &[E::Silent, E::NoStatus],                                      RUNS,     &[DISCONNECT], OFF, true),
        (Connected, &[E::Unreachable, E::Metrics],                                  CHECKING, &[CONNECT, DISCONNECT], OFF, true),
        (Connected, &[E::Refused, E::Metrics],                                      CHECKING, &[CONNECT, DISCONNECT, UNBLOCK], UNKNOWN, true),
        (Connected, &[E::Unreachable, E::NoStatus],                                 CHECKING, &[CONNECT, DISCONNECT], OFF, true),
        (Connected, &[E::Unreachable, E::Unblocked],                                CHECKING, &[CONNECT, DISCONNECT], OFF, true),
        (Connected, &[E::Unreachable, E::Silent],                                   SILENT,   &[DISCONNECT], OFF, true),
        (Connected, &[E::Unreachable, E::Silent, E::Metrics],                       CHECKING, &[CONNECT, DISCONNECT], OFF, true),
        (Connected, &[E::Refused, E::Silent, E::Metrics],                           CHECKING, &[CONNECT, DISCONNECT, UNBLOCK], UNKNOWN, true),
        (Connected, &[E::Unreachable, E::Silent, E::NoStatus],                      CHECKING, &[CONNECT, DISCONNECT], OFF, true),
        (Connected, &[E::UnreachableUnnamed, E::Silent, E::Metrics],                CHECKING, &[CONNECT, DISCONNECT], OFF, true),
        (Connected, &[E::Unreachable, E::Metrics, E::Silent, E::Metrics],           CHECKING, &[CONNECT, DISCONNECT], OFF, true),
        (Connected, &[E::Unreachable, E::Metrics, E::Disconnected],                 GONE,     &[CONNECT],    OFF, false),
        (Connected, &[E::Unreachable, E::Metrics, E::Status(Connected)],            RUNS,     &[DISCONNECT], OFF, true),
        (Connected, &[E::Unreachable, E::Status(Connected), E::Silent, E::Metrics], RUNS,     &[DISCONNECT], OFF, true),
        (Connected, &[E::UnreachableUnnamed, E::Status(Connected), E::Silent, E::Metrics], RUNS, &[DISCONNECT], OFF, true),
        // A report that a block may be there stays.
        (ConnectedUnderLockdown, &[E::Silent, E::Metrics],                 RUNS,     &[DISCONNECT, UNBLOCK],          ON, true),
        (ConnectedUnderLockdown, &[E::Unreachable, E::Silent, E::Metrics], CHECKING, &[CONNECT, DISCONNECT, UNBLOCK], ON, true),
        (ConnectedUnderLockdown, &[E::ConnectFailed],                      GONE,     &[CONNECT, DISCONNECT, UNBLOCK], ON, true),
    ];
    let mut wrong = Vec::new();
    for (told, events, status, items, lockdown, ends) in table {
        let link = test_link(test_socket_path("reports"), noop_hook());
        told.commit(&link);
        for event in *events {
            event.happens(&link).await;
        }
        let shown = shown(&link);
        let has_an_end = link.cell().snapshot().has_what_a_stop_ends();
        let seen = (shown.status, &*shown.items, shown.lockdown, has_an_end);
        if seen != (*status, *items, *lockdown, *ends) {
            wrong.push(format!("{told:?}, {events:?}: {seen:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The bridge was out of reach before it fell silent.
#[skuld::test]
async fn an_end_that_a_status_tells_after_a_silence_is_told() {
    let mut bridge = bridge("silent-end").await;
    let link = &bridge.link;
    Told::Connected.commit(link);
    Event::Unreachable.happens(link).await;
    let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
    bridge.bound.fall_silent(poll.as_mut()).await;
    bridge.requests.answer(poll.as_mut(), broke_off()).await;
    assert_eq!(shown(link).reason.as_deref(), Some(REASON));
}

#[skuld::test]
async fn until_something_is_known_of_the_bridge_the_app_says_that_it_checks() {
    const CHECKING: &str = "Checking status...";
    for (then, status) in [
        (Then::Silent, SILENT),
        (Then::Unreachable, "Bridge stopped"),
        (Then::Refused, "No access to the bridge"),
        (Then::AnsweredLate, "Disconnected"),
    ] {
        let mut bridge = bridge("checking").await;
        let link = &bridge.link;
        let mut poll = Box::pin(poll_on(link, &bridge.settings, bridge.bound.handle()));
        bridge.bound.begin(poll.as_mut());
        let checking = Shown {
            status: CHECKING,
            items: vec![CONNECT, UNBLOCK],
            lockdown: UNKNOWN,
            dashboard: ("checking".to_owned(), Some(CHECKING.to_owned()), false),
            reason: None,
        };
        assert_eq!(shown(link), checking);

        match then {
            Then::Silent => bridge.bound.pass(poll.as_mut()).await,
            Then::Unreachable => {
                let stopped = ServiceState::Managed(BridgeInstallStatus::Installed);
                link.cell().commit_unanswered(stopped);
            }
            Then::Refused => link.cell().commit_refused(PublicReading::NothingCurrent),
            Then::AnsweredLate => {
                let answer = status_response(ConnectionState::Stopped);
                bridge.requests.answer(poll.as_mut(), answer).await;
            }
        }
        let shown = shown(link);
        assert_eq!((shown.status, &*shown.dashboard.0), (status, "stopped"), "{then:?}");
    }
}

/// Commits that the bridge does not answer, and `why`, as an exchange that shows it does.
fn commit_no_answer(link: &BridgeLink, why: NoAnswer) {
    match why {
        NoAnswer::NotYet(_) => unreachable!("no exchange shows it"),
        NoAnswer::NoAccess(reading) => {
            record_status(link, Err(ClientError::PermissionDenied));
            link.cell().commit_refused(reading);
        }
        NoAnswer::Unreachable(service) => {
            record_status(link, Err(transport_err()));
            link.cell().commit_unanswered(service);
        }
        NoAnswer::Silent(_) => link.cell().commit_silent(),
    }
}
