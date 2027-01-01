//! What came of a click is settled and told before the Status that follows it, which the bridge may never answer.

use super::*;
use crate::state::state_tests::{noop_hook, serve_router, test_link, test_socket_path};
use axum::routing::{get, post};
use axum::{http::StatusCode, Json};
use hole_common::protocol::{ErrorResponse, ROUTE_LOCKDOWN, ROUTE_START, ROUTE_STATUS, ROUTE_STOP};
use std::future::Future;
use tokio::sync::mpsc;

/// A bridge that fails what it is asked for, a Stop because of what it `left`, and answers no Status.
struct Bridge {
    link: BridgeLink,
    status_arrived: mpsc::UnboundedReceiver<()>,
    _serving: tokio::task::JoinHandle<()>,
}

async fn bridge(name: &str, left: Leftover) -> Bridge {
    const FAILED: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
    let path = test_socket_path(name);
    let (arrives, status_arrived) = mpsc::unbounded_channel();
    let status = move || async move {
        arrives.send(()).unwrap();
        std::future::pending::<()>().await
    };
    let stop = move || async move { (FAILED, Json(StopError::Incomplete { left: vec![left] })) };
    let message = || "it could not be done".to_owned();
    let lockdown = move || async move { (FAILED, Json(ErrorResponse { message: message() })) };
    let router = axum::Router::new()
        .route(ROUTE_STATUS, get(status))
        .route(
            ROUTE_START,
            post(|| async { (FAILED, Json(StartError::NoServerSelected)) }),
        )
        .route(ROUTE_STOP, post(stop))
        .route(ROUTE_LOCKDOWN, post(lockdown));
    let _serving = serve_router(&path, router).await;
    Bridge {
        link: test_link(path, noop_hook()),
        status_arrived,
        _serving,
    }
}

/// What `click` came to, or `None` if it waits for the Status.
async fn before_the_status<T>(
    click: impl Future<Output = T>,
    status_arrived: &mut mpsc::UnboundedReceiver<()>,
) -> Option<T> {
    tokio::select! {
        came_to = click => Some(came_to),
        _ = status_arrived.recv() => None,
    }
}

async fn carried_out(link: &BridgeLink, errand: Errand, recheck: impl Fn()) -> ToggleResult {
    carry_out(
        link,
        errand,
        false,
        Prompts::Allowed,
        async |start: ElevatedStart<'_>| panic!("nobody was asked: {start:?}"),
        async |stop| panic!("nobody was asked: {stop:?}"),
        recheck,
    )
    .await
}

#[skuld::test]
async fn a_connect_or_a_disconnect_that_failed() {
    for is_connect in [true, false] {
        let mut bridge = bridge("told-first", Leftover::Routes).await;
        let link = &bridge.link;
        link.cell().commit(ConnectionState::Stopped);
        let errand = if is_connect {
            Errand::Connect(link.asks().ask(Ask::Connect))
        } else {
            let AskedDisconnect::Sent(open) = link.asks().ask_disconnect() else {
                panic!("no other is under way");
            };
            Errand::Disconnect(open)
        };
        let rechecks = std::cell::Cell::new(0);
        let recheck = || rechecks.set(rechecks.get() + 1);

        let result = before_the_status(carried_out(link, errand, recheck), &mut bridge.status_arrived).await;

        match result.expect("it waits for the Status") {
            Err(_) => assert!(is_connect),
            Ok(outcome) => assert!(matches!(outcome, ToggleOutcome::Incomplete(_)), "{outcome:?}"),
        }
        assert_eq!(link.cell().snapshot().own, None);
        assert_eq!(rechecks.get(), 1, "what it left is asked for");
    }
}

#[skuld::test]
async fn a_change_of_lockdown_that_failed() {
    let mut bridge = bridge("told-first-lockdown", Leftover::Routes).await;
    let asked = bridge.link.asks().ask(Ask::LockdownOff);
    let (repaints, told) = (std::cell::Cell::new(0), Mutex::new(Vec::new()));
    let change = change_lockdown(
        &bridge.link,
        asked,
        || repaints.set(repaints.get() + 1),
        |text, _message| told.lock().unwrap().push(text),
    );

    let ended = before_the_status(change, &mut bridge.status_arrived).await;

    assert!(ended.is_none(), "the Status follows");
    assert_eq!(told.into_inner().unwrap(), ["Bridge error: it could not be done"]);
    assert_eq!(repaints.get(), 1);
}

/// The message sends the person to an item that the Status after it would bring, and that can take long.
#[skuld::test]
async fn a_disconnect_that_names_unblock_network_has_it_in_the_menu() {
    use Leftover::*;
    for left in [Target, Routes, RoutesUnknown, Cover, CoverUnknown] {
        let bridge = bridge("told-first-left", left).await;
        let link = &bridge.link;
        link.cell()
            .commit_status(ConnectionState::Connected, None, false, CoverReport::NONE, false);
        let AskedDisconnect::Sent(open) = link.asks().ask_disconnect() else {
            panic!("no other is under way");
        };

        let Ok(ToggleOutcome::Incomplete(text)) = carried_out(link, Errand::Disconnect(open), || {}).await else {
            panic!("the connection has ended");
        };

        let snap = link.cell().snapshot();
        let acts = tray_actions(snap.bridge, snap.own, snap.block(), snap.may_still_run());
        let items = connection_items(&acts, snap.lockdown.shown(), snap.block());
        assert_eq!(
            items.iter().any(|item| item.id == ID_UNBLOCK),
            text.contains("Unblock Network"),
            "{left:?}: {text:?}, {items:?}"
        );
    }
}
