//! What the person clicks takes effect in the order of the clicks, whichever task runs first, and a Connect that hangs
//! holds nothing else up.

use super::*;
use crate::asked::{Ask, Asked, Change};
use crate::state::state_tests::{noop_hook, poll_once, serve_router, status_response, test_link, test_socket_path};
use crate::state::ShownConnection;
use axum::routing::{get, post};
use axum::{http::StatusCode, Json};
use hole_common::protocol::{self as wire, EmptyResponse};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};

/// A bridge that reports each request as it arrives, and a link to it. It answers at once, except a Start that
/// it is to hold: a Start ends when `answer_start` fires or with a Stop that names a Connect.
struct Bridge {
    link: BridgeLink,
    requests: mpsc::UnboundedReceiver<&'static str>,
    answer_start: Arc<Notify>,
    _server: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    Nothing,
    Starts,
}

impl Bridge {
    async fn start(name: &str, holds: Holds) -> Self {
        let path = test_socket_path(name);
        let (arrived, requests) = mpsc::unbounded_channel();
        let answer_start = Arc::<Notify>::default();
        let cancelled = Arc::<Notify>::default();
        let report = move |what| {
            let arrived = arrived.clone();
            move || arrived.send(what).unwrap()
        };
        let ack = || Json(EmptyResponse {});
        let start = {
            let (arrives, answer, cancelled) = (report("start"), Arc::clone(&answer_start), Arc::clone(&cancelled));
            move || async move {
                arrives();
                if holds != Holds::Starts {
                    return Ok(ack());
                }
                tokio::select! {
                    () = answer.notified() => Ok(ack()),
                    () = cancelled.notified() => {
                        Err((StatusCode::INTERNAL_SERVER_ERROR, Json(StartError::Cancelled.not_tried_again())))
                    }
                }
            }
        };
        let stop = {
            let (plain, naming) = (report("stop"), report("stop naming a connect"));
            move |Json(stop): Json<wire::StopRequest>| async move {
                if stop.supersedes.is_empty() {
                    plain();
                } else {
                    naming();
                    cancelled.notify_one();
                }
                ack()
            }
        };
        let (on, off, unblock) = (report("lockdown on"), report("lockdown off"), report("unblock"));
        let lockdown = move |Json(change): Json<wire::LockdownRequest>| async move {
            if change.enabled {
                on()
            } else {
                off()
            }
            ack()
        };
        let unblock = move || async move {
            unblock();
            ack()
        };
        let metrics = || async {
            Json(wire::MetricsResponse {
                bytes_in: 0,
                bytes_out: 0,
                speed_in_bps: 0,
                speed_out_bps: 0,
                uptime_secs: 0,
                filter: None,
            })
        };
        let router = axum::Router::new()
            .route(wire::ROUTE_START, post(start))
            .route(wire::ROUTE_STOP, post(stop))
            .route(wire::ROUTE_LOCKDOWN, post(lockdown))
            .route(wire::ROUTE_UNBLOCK, post(unblock))
            .route(
                wire::ROUTE_STATUS,
                get(|| async { Json(status_response(ConnectionState::Connecting)) }),
            )
            .route(wire::ROUTE_METRICS, get(metrics));
        let _server = serve_router(&path, router).await;
        Self {
            link: test_link(path, noop_hook()),
            requests,
            answer_start,
            _server,
        }
    }

    /// The requests that have arrived and were not looked at yet.
    fn arrived(&mut self) -> Vec<&'static str> {
        std::iter::from_fn(|| self.requests.try_recv().ok()).collect()
    }
}

/// Runs `task` until the next request arrives.
async fn until_arrived<T: std::fmt::Debug>(
    task: impl Future<Output = T>,
    requests: &mut mpsc::UnboundedReceiver<&'static str>,
) -> &'static str {
    tokio::select! {
        biased;
        request = requests.recv() => request.unwrap(),
        ended = task => panic!("it has ended: {ended:?}"),
    }
}

fn nobody<R>(request: impl std::fmt::Debug) -> ElevationResult<R> {
    panic!("no administrator is needed: {request:?}")
}

fn connect(link: &BridgeLink, asked: Asked) -> impl Future<Output = ToggleResult> + '_ {
    carry_out(
        link,
        Errand::Connect(asked),
        false,
        Prompts::Allowed,
        async |start: ElevatedStart<'_>| nobody(start),
        async |stop| nobody(stop),
        || {},
    )
}

/// A Disconnect clicked now.
fn disconnect(link: &BridgeLink) -> impl Future<Output = ToggleResult> + '_ {
    let AskedDisconnect::Sent(open) = link.asks().ask_disconnect() else {
        panic!("no other is under way");
    };
    carry_out(
        link,
        Errand::Disconnect(open),
        false,
        Prompts::Allowed,
        async |start: ElevatedStart<'_>| nobody(start),
        async |stop| nobody(stop),
        || {},
    )
}

#[derive(Debug, Clone, Copy)]
enum Click {
    Ask(Ask),
    Disconnect,
}

const CONNECT: Click = Click::Ask(Ask::Connect);
const LOCKDOWN_ON: Click = Click::Ask(Ask::LockdownOn);
const LOCKDOWN_OFF: Click = Click::Ask(Ask::LockdownOff);

/// The task of a click that is made now.
fn click(link: &BridgeLink, click: Click) -> Pin<Box<dyn Future<Output = ()> + '_>> {
    let ask = match click {
        Click::Ask(ask) => ask,
        Click::Disconnect => {
            let disconnect = disconnect(link);
            return Box::pin(async { assert_eq!(disconnect.await, Ok(ToggleOutcome::Stopped)) });
        }
    };
    let asked = link.asks().ask(ask);
    match ask {
        Ask::Connect => Box::pin(async { assert_eq!(connect(link, asked).await, Ok(ToggleOutcome::Running)) }),
        Ask::LockdownOn | Ask::LockdownOff => Box::pin(change_lockdown(link, asked, || {}, |text, _| panic!("{text}"))),
    }
}

/// Two clicks, whose tasks run in the reverse order. A settings change before them can hold the first one up.
#[skuld::test]
async fn requests_arrive_in_the_order_of_the_clicks() {
    let clicks = [
        (true, CONNECT, LOCKDOWN_ON, ["start", "lockdown on"]),
        (true, CONNECT, LOCKDOWN_OFF, ["start", "lockdown off"]),
        (false, LOCKDOWN_ON, LOCKDOWN_OFF, ["lockdown on", "lockdown off"]),
        (false, LOCKDOWN_OFF, LOCKDOWN_ON, ["lockdown off", "lockdown on"]),
        (false, LOCKDOWN_ON, CONNECT, ["lockdown on", "start"]),
        (false, LOCKDOWN_OFF, CONNECT, ["lockdown off", "start"]),
        (false, Click::Disconnect, CONNECT, ["stop", "start"]),
        (false, Click::Disconnect, LOCKDOWN_ON, ["stop", "lockdown on"]),
        (false, Click::Disconnect, LOCKDOWN_OFF, ["stop", "lockdown off"]),
    ];
    let mut wrong = Vec::new();
    for (change_before, first, second, order) in clicks {
        let mut bridge = Bridge::start("click-order", Holds::Nothing).await;
        let change = change_before.then(|| bridge.link.asks().ask_change(Change::Settings, None));
        let (mut first_runs, mut second_runs) = (click(&bridge.link, first), click(&bridge.link, second));
        assert!(poll_once(second_runs.as_mut()).is_pending());
        assert!(poll_once(first_runs.as_mut()).is_pending());
        drop(change);
        tokio::join!(second_runs, first_runs);
        let arrived = bridge.arrived();
        if arrived != order {
            wrong.push(format!("{first:?}, {second:?}: {arrived:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// However little the bridge says of this app's own Connect, the menu has the way out of it.
#[skuld::test]
fn disconnect_is_offered_while_this_app_connects() {
    let answered = EVERY_CONNECTION.map(BridgeState::Answered).into_iter();
    let silent = every_no_answer().into_iter().map(BridgeState::Unanswered);
    for bridge in answered.chain(silent) {
        for block in EVERY_BLOCK {
            let acts = tray_actions(bridge, Some(OwnChange::Connecting), block, false);
            let items = connection_items(&acts, Some(false), block);
            let disconnects = items.iter().filter(|item| item.id == ID_DISCONNECT);
            assert_eq!(disconnects.count(), 1, "{bridge:?} {block:?} {items:?}");
        }
    }
}

/// The Stop takes the Connect back, over a connection that the Connect does not hold.
#[skuld::test]
async fn a_disconnect_ends_a_connect_that_hangs_at_the_bridge() {
    let mut bridge = Bridge::start("disconnect-hung", Holds::Starts).await;
    let link = &bridge.link;
    let mut connecting = Box::pin(connect(link, link.asks().ask(Ask::Connect)));
    assert_eq!(until_arrived(connecting.as_mut(), &mut bridge.requests).await, "start");
    assert_eq!(link.cell().snapshot().connection(), ShownConnection::Connecting);

    assert_eq!(disconnect(link).await, Ok(ToggleOutcome::Stopped));

    let requests = std::iter::from_fn(|| bridge.requests.try_recv().ok());
    assert_eq!(requests.collect::<Vec<_>>(), ["stop naming a connect"]);
    assert_eq!(connecting.await, Ok(ToggleOutcome::Cancelled));
    assert_eq!(link.cell().snapshot().own, None);
}

/// It was too late to take the Connect back, and the Stop ended the connection. The Connect does not show one.
#[skuld::test]
async fn a_connect_that_succeeds_after_a_disconnect_is_told_as_cancelled() {
    let mut bridge = Bridge::start("disconnect-late", Holds::Starts).await;
    let link = &bridge.link;
    let mut connecting = Box::pin(connect(link, link.asks().ask(Ask::Connect)));
    assert_eq!(until_arrived(connecting.as_mut(), &mut bridge.requests).await, "start");

    let AskedDisconnect::Sent(open) = link.asks().ask_disconnect() else {
        panic!("no other is under way");
    };
    bridge.answer_start.notify_one();
    assert_eq!(connecting.await, Ok(ToggleOutcome::Cancelled));
    let errand = Errand::Disconnect(open);
    let disconnected = carry_out(
        link,
        errand,
        false,
        Prompts::Allowed,
        async |start: ElevatedStart<'_>| nobody(start),
        async |stop| nobody(stop),
        || {},
    )
    .await;

    assert_eq!(disconnected, Ok(ToggleOutcome::Stopped));
    assert!(!link.cell().snapshot().running());
}

/// A Connect that waits for an earlier request, say. The service does not run, and does not start.
#[skuld::test]
async fn a_disconnect_without_a_bridge_ends_a_connect_that_was_not_sent() {
    use crate::bridge_connection::bridge_connection_tests::{at, stopped_service};
    use crate::bridge_state::ServiceState;
    use crate::state::state_tests::test_link_to;
    use ConnectionState::{Connected, Stopped};
    /// What the app learned after the bridge told that.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Since {
        Nothing,
        Gone,
        Silent,
    }
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum TakenBack {
        Nothing,
        Unsent,
        OneOfTwoSent,
    }
    // (what the bridge told last, what was learned since, the Connects, whether the Disconnect is done)
    let table = [
        (None, Since::Gone, TakenBack::Unsent, true),
        (None, Since::Silent, TakenBack::Unsent, true),
        (
            Some((Connected, HostBlock::Open)),
            Since::Silent,
            TakenBack::Unsent,
            false,
        ),
        (None, Since::Nothing, TakenBack::Unsent, true),
        (
            Some((Stopped, HostBlock::Open)),
            Since::Nothing,
            TakenBack::Unsent,
            true,
        ),
        (Some((Stopped, HostBlock::Open)), Since::Gone, TakenBack::Unsent, true),
        (
            Some((Connected, HostBlock::Open)),
            Since::Gone,
            TakenBack::Unsent,
            false,
        ),
        (
            Some((Connected, HostBlock::Open)),
            Since::Nothing,
            TakenBack::Unsent,
            false,
        ),
        (
            Some((Stopped, HostBlock::KillSwitch)),
            Since::Gone,
            TakenBack::Unsent,
            false,
        ),
        (
            Some((Stopped, HostBlock::Open)),
            Since::Gone,
            TakenBack::OneOfTwoSent,
            false,
        ),
        (Some((Stopped, HostBlock::Open)), Since::Gone, TakenBack::Nothing, false),
    ];
    for row in table {
        let (told, since, connects, done) = row;
        let link = test_link_to(at(test_socket_path("disconnect-no-bridge"), stopped_service()));
        if let Some((connection, block)) = told {
            let cover = match block {
                HostBlock::KillSwitch => crate::state::state_tests::standing(CoverPresence::Live),
                HostBlock::ConnectFailed | HostBlock::Open | HostBlock::Untold => crate::state::CoverReport::NONE,
            };
            link.cell().commit_status(connection, None, false, cover, false);
        }
        match since {
            Since::Nothing => {}
            Since::Gone => link.cell().commit_unanswered(ServiceState::Unmanaged),
            Since::Silent => link.cell().commit_silent(),
        }
        let ask = || link.asks().ask(Ask::Connect);
        let _sent = (connects == TakenBack::OneOfTwoSent).then(|| {
            let mut sent = ask();
            sent.let_out().unwrap();
            sent
        });
        let _unsent = (connects != TakenBack::Nothing).then(ask);

        let disconnected = disconnect(&link).await;

        match done {
            true => assert_eq!(disconnected, Ok(ToggleOutcome::Cancelled), "{row:?}"),
            false => assert!(disconnected.is_err(), "{row:?}: {disconnected:?}"),
        }
    }
}

/// No administrator is asked, and the bridge never hears of it.
#[skuld::test]
async fn a_connect_that_was_not_sent_is_not_sent_after_a_disconnect() {
    let mut bridge = Bridge::start("disconnect-unsent", Holds::Nothing).await;
    let link = &bridge.link;
    let change = link.asks().ask_change(Change::Settings, None);
    let mut connecting = Box::pin(connect(link, link.asks().ask(Ask::Connect)));
    assert!(poll_once(connecting.as_mut()).is_pending());

    let disconnecting = disconnect(link);

    assert_eq!(
        poll_once(connecting.as_mut()),
        std::task::Poll::Ready(Ok(ToggleOutcome::Cancelled))
    );
    assert_eq!(disconnecting.await, Ok(ToggleOutcome::Stopped));
    drop((change, connecting));
    assert_eq!(bridge.arrived(), ["stop"]);
}
