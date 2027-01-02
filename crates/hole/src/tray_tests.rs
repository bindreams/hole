//! Unit tests for the tray's pure decision logic (outcome mapping, the
//! intended-enabled persist rule). The remaining handler glue (menu event
//! dispatch, tray rebuilds, dialogs) requires a full Tauri app context and
//! has no automated coverage; the Start-at-Login toggle logic is unit-tested
//! in autostart_tests.rs, and the app-wide menu's structure in
//! window_menu_tests.rs.

use super::*;
use crate::bridge_client::ClientError;
use hole_common::protocol::{BridgeResponse, CoverPresence, StartError, NETWORK_BLOCKED_MESSAGE};
use std::sync::Mutex;

#[skuld::test]
fn tray_actions_blocked_offers_retry_and_disconnect() {
    // A covered start failed → host fail-closed while not running: a distinct
    // blocked state (never silent Disconnected), Retry + Disconnect.
    let a = tray_actions(
        BridgeState::Answered(ConnectionState::Stopped),
        None,
        HostBlock::ConnectFailed,
        false,
    );
    assert_eq!(a.status, "Blocked — connect failed");
    assert_eq!(a.action_id, ID_BLOCKED_RETRY);
    assert_eq!(a.action_text, "Retry");
    assert!(a.show_disconnect, "blocked state must offer the cover-release escape");
}

const EVERY_BLOCK: [HostBlock; 4] = [
    HostBlock::Open,
    HostBlock::ConnectFailed,
    HostBlock::KillSwitch,
    HostBlock::Untold,
];

/// Connecting under the kill switch's block keeps the network blocked until the tunnel is up, so Connect stays.
#[skuld::test]
fn the_kill_switch_block_offers_disconnect_beside_connect() {
    let answered = BridgeState::Answered(ConnectionState::Stopped);
    let silent = every_no_answer().into_iter().map(BridgeState::Unanswered);
    for bridge in silent.chain([answered]) {
        let a = tray_actions(bridge, None, HostBlock::KillSwitch, false);
        assert!(a.show_disconnect, "{bridge:?}");
        assert_eq!((a.action_id, a.action_text), (ID_CONNECT, "Connect"), "{bridge:?}");
        assert_eq!(a.status, bridge.status_text());
    }
}

#[skuld::test]
fn disconnect_is_offered_once_with_a_connection_and_not_at_all_with_nothing_to_end() {
    for block in EVERY_BLOCK {
        let a = tray_actions(BridgeState::Answered(ConnectionState::Connected), None, block, false);
        assert_eq!((a.action_id, a.show_disconnect), (ID_DISCONNECT, false), "{block:?}");
    }
    let a = tray_actions(
        BridgeState::Answered(ConnectionState::Stopped),
        None,
        HostBlock::Open,
        false,
    );
    assert_eq!((a.action_id, a.show_disconnect), (ID_CONNECT, false));
}

#[skuld::test]
fn tray_actions_running_and_transition_take_precedence_over_blocked() {
    // A live transition or a running proxy is never overridden by a stale blocked
    // flag (blocked applies only when not running and not mid-transition).
    let running = tray_actions(
        BridgeState::Answered(ConnectionState::Connected),
        None,
        HostBlock::ConnectFailed,
        false,
    );
    assert_eq!(running.action_id, ID_DISCONNECT);
    assert!(!running.show_disconnect);
    let connecting = tray_actions(
        BridgeState::Answered(ConnectionState::Stopped),
        Some(OwnChange::Connecting),
        HostBlock::ConnectFailed,
        false,
    );
    assert_eq!(connecting.status, "Connecting...");
    assert!(!connecting.show_disconnect);
}

#[skuld::test]
fn tray_actions_normal_states_unchanged() {
    assert_eq!(
        tray_actions(
            BridgeState::Answered(ConnectionState::Stopped),
            None,
            HostBlock::Open,
            false
        )
        .action_id,
        ID_CONNECT
    );
    assert_eq!(
        tray_actions(
            BridgeState::Answered(ConnectionState::Stopped),
            None,
            HostBlock::Open,
            false
        )
        .status,
        "Disconnected"
    );
    assert_eq!(
        tray_actions(
            BridgeState::Answered(ConnectionState::Connected),
            None,
            HostBlock::Open,
            false
        )
        .action_id,
        ID_DISCONNECT
    );
    assert_eq!(
        tray_actions(
            BridgeState::Answered(ConnectionState::Connected),
            None,
            HostBlock::Open,
            false
        )
        .status,
        "Connected"
    );
}

fn err_resp(msg: &str) -> BridgeResponse {
    BridgeResponse::Error { message: msg.into() }
}

fn transport_err() -> ClientError {
    ClientError::Connection(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"))
}

const UNRECORDED: &str = "Hole could not record this connection. After a restart it may do what it did before.";

#[skuld::test]
fn start_response_outcomes() {
    use StartDecision::*;
    let sf = |e: StartError| outcome_for_start_response(&Ok(BridgeResponse::StartFailed(e.not_tried_again())));
    assert!(matches!(
        outcome_for_start_response(&Ok(BridgeResponse::Ack)),
        Outcome(ToggleOutcome::Running)
    ));
    assert!(matches!(sf(StartError::Cancelled), Outcome(ToggleOutcome::Cancelled)));
    assert!(matches!(
        sf(StartError::AlreadyRunning),
        Outcome(ToggleOutcome::Running)
    ));
    assert!(matches!(sf(StartError::NetworkBlocked), Fail(_)));
    let Fail(exiting) = sf(StartError::Exiting) else {
        panic!("a start refused by an Exit is a failure");
    };
    assert_eq!(exiting, "Hole is exiting.");
    for error in [StartError::NoServerSelected, StartError::SettingsUnreadable] {
        assert!(matches!(sf(error), Fail(_)));
    }
    assert!(
        matches!(sf(StartError::TargetNotRecorded), Outcome(ToggleOutcome::Unrecorded(text)) if text == UNRECORDED),
        "the connection is up"
    );
    assert!(matches!(sf(StartError::Failed { message: "boom".into() }), Fail(_)));
    assert!(matches!(
        outcome_for_start_response(&Err(ClientError::PermissionDenied)),
        NeedsElevation
    ));
    assert!(matches!(
        outcome_for_start_response(&Err(ClientError::ConcurrentStart)),
        Fail(_)
    ));
    assert!(matches!(outcome_for_start_response(&Err(transport_err())), Fail(_)));
    // An unexpected variant on the Start path fails gracefully (no panic).
    assert!(matches!(
        outcome_for_start_response(&Ok(status_resp(ConnectionState::Connected))),
        Fail(_)
    ));
}

/// A `NetworkBlocked` start error renders a CLEAN toast — the host-free censorship
/// sentence standalone, NOT wrapped in `Bridge error:`.
#[skuld::test]
fn network_blocked_renders_clean_toast() {
    use StartDecision::*;
    let blocked = BridgeResponse::StartFailed(StartError::NetworkBlocked.not_tried_again());
    let Fail(toast) = outcome_for_start_response(&Ok(blocked)) else {
        panic!("expected StartDecision::Fail with the clean message");
    };
    assert_eq!(
        toast, NETWORK_BLOCKED_MESSAGE,
        "the censorship toast must be standalone"
    );
    assert!(!toast.contains("Bridge error:"), "no Bridge error: prefix: {toast}");
    assert!(toast.contains("firewall or censorship"), "{toast}");

    // The elevated path takes its texts from here too: NetworkBlocked clean, Failed wrapped.
    let toast = |error| outcome_for_start_error(&error).unwrap_err();
    assert_eq!(toast(StartError::NetworkBlocked), NETWORK_BLOCKED_MESSAGE);
    assert_eq!(
        toast(StartError::Reconnecting),
        hole_common::protocol::RECONNECTING_MESSAGE
    );
    assert_eq!(
        toast(StartError::NoServerSelected),
        "Import a server first, or select one in the list."
    );
    assert_eq!(
        toast(StartError::SettingsUnreadable),
        "Hole's settings file could not be read. Change any setting to start a new one; the old file is kept."
    );
    let unfinished = hole_common::protocol::UnfinishedUpdate {
        file: "bridge-target.json".into(),
        problem: hole_common::protocol::FileProblem::NotRead,
    };
    let text = unfinished.message();
    assert_eq!(toast(StartError::UpdateUnfinished(unfinished)), text);
    assert_eq!(
        toast(StartError::Failed {
            message: "plugin failed".into()
        }),
        "Bridge error: plugin failed"
    );
}

#[skuld::test]
fn stop_response_outcomes() {
    use StartDecision::*;
    assert!(matches!(
        outcome_for_stop_response(&Ok(BridgeResponse::Ack)),
        Outcome(ToggleOutcome::Stopped)
    ));
    let stopped = |error| outcome_for_stop_response(&Ok(BridgeResponse::StopFailed(error)));
    let failed = StopError::Failed { message: "m".into() };
    assert!(matches!(stopped(failed), Fail(msg) if msg == "Bridge error: m"));
    let left = vec![Leftover::Target, Leftover::Cover];
    let Outcome(ToggleOutcome::Incomplete(text)) = stopped(StopError::Incomplete { left }) else {
        panic!("the connection has ended");
    };
    assert_eq!(
        text,
        "Hole could not save that you disconnected. It may connect again when it next starts. \
         The network is still blocked. Choose Unblock Network."
    );
    assert!(matches!(
        outcome_for_stop_response(&Err(ClientError::PermissionDenied)),
        NeedsElevation
    ));
    assert!(matches!(outcome_for_stop_response(&Err(transport_err())), Fail(_)));
}

/// A toast of the dashboard. What the power button says by itself has none.
#[skuld::test]
fn a_dashboard_is_told_what_its_power_button_does_not_say() {
    let text = || "text".to_owned();
    let table = [
        (Ok(ToggleOutcome::Running), None),
        (Ok(ToggleOutcome::Stopped), None),
        (Ok(ToggleOutcome::Cancelled), None),
        (Ok(ToggleOutcome::Incomplete(text())), Some(text())),
        (Ok(ToggleOutcome::Unrecorded(text())), Some(text())),
        (Err(text()), Some(text())),
    ];
    for (result, told) in table {
        assert_eq!(told_in_page(result.clone()), told, "{result:?}");
    }
}

/// The connection an elevated run made is up, whatever the bridge could not save about it.
#[skuld::test]
fn an_elevated_connect_that_was_not_recorded_is_running() {
    use crate::state::state_tests::{noop_hook, test_link, test_socket_path};
    let path = test_socket_path("elevated-unrecorded");
    let link = test_link(path, noop_hook());

    let asked = link.asks().ask(crate::asked::Ask::Connect);

    let reply = StartReply::Error(StartError::TargetNotRecorded.not_tried_again());
    let outcome = settle_elevated_start(&link, link.begin_elevated_run(), &asked, reply, &|| {});

    assert_eq!(outcome, Ok(ToggleOutcome::Unrecorded(UNRECORDED.into())));
    assert!(link.cell().snapshot().running(), "the app shows the connection");
}

/// The bridge never answers the settings change that holds the Connect back.
#[skuld::test]
async fn a_connect_taken_back_while_it_waits_ends_at_once() {
    use crate::asked::Asks;
    use crate::state::state_tests::{noop_hook, poll_once, serve_router, test_link, test_socket_path};
    use axum::routing::any;
    use hole_common::settings::SettingsChange;
    type TakeBack = fn(&Asks);
    let unblock: TakeBack = |asks| drop(asks.ask_unblock());
    let disconnect: TakeBack = |asks| drop(asks.ask_disconnect());
    let cases = [("unblock", unblock), ("disconnect", disconnect)];
    for (name, take_back) in cases {
        let path = test_socket_path(&format!("taken-back-{name}"));
        let (asked_tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let mute = move || {
            asked_tx.send(()).unwrap();
            std::future::pending::<()>()
        };
        let bridge = axum::Router::new().route(hole_common::protocol::ROUTE_SETTINGS, any(mute));
        let _bridge = serve_router(&path, bridge).await;
        let link = test_link(path, noop_hook());
        let settings = crate::state::SettingsCell::new(Box::new(|| {}));
        let mut under_way = Box::pin(async {
            let _asked = link.asks().ask_change(crate::asked::Change::Settings, None);
            let change = SettingsChange::SetProxyHttp(true);
            settings.send(&link, PlainRequest::ChangeSettings(change)).await
        });
        tokio::select! {
            _ = requests.recv() => {}
            answer = under_way.as_mut() => panic!("{name}: {answer:?}"),
        }
        let asked = crate::asked::asked_tests::ask_as(link.asks(), crate::asked::Ask::Connect, "a");
        let mut connect = Box::pin(carry_out(
            &link,
            Errand::Connect(asked),
            false,
            Prompts::Allowed,
            async |start: ElevatedStart<'_>| panic!("nobody was asked: {start:?}"),
            async |stop| panic!("nobody was asked: {stop:?}"),
            || {},
        ));
        assert!(poll_once(connect.as_mut()).is_pending(), "{name}: it waits");

        take_back(link.asks());

        let ended = poll_once(connect.as_mut());
        assert_eq!(ended, std::task::Poll::Ready(Ok(ToggleOutcome::Cancelled)), "{name}");
    }
}

/// The Status that follows a failed Start is held while the person unblocks the network. The Unblock came last.
#[skuld::test]
async fn a_failed_connect_is_not_shown_over_an_unblock_after_it() {
    use crate::state::state_tests::{noop_hook, serve_router, status_response, test_link, test_socket_path};
    use axum::routing::{get, post};
    use axum::{http::StatusCode, Json};
    use hole_common::protocol::{EmptyResponse, ROUTE_START, ROUTE_STATUS, ROUTE_UNBLOCK};
    let path = test_socket_path("failed-then-unblocked");
    let (arrived_tx, mut status_arrived) = tokio::sync::mpsc::unbounded_channel();
    let answer = std::sync::Arc::new(tokio::sync::Notify::new());
    let answered = std::sync::Arc::clone(&answer);
    let bridge = axum::Router::new()
        .route(
            ROUTE_START,
            post(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(StartError::NoServerSelected.not_tried_again()),
                )
            }),
        )
        .route(ROUTE_UNBLOCK, post(|| async { Json(EmptyResponse {}) }))
        .route(
            ROUTE_STATUS,
            get(move || async move {
                arrived_tx.send(()).unwrap();
                answered.notified().await;
                Json(status_response(ConnectionState::Stopped))
            }),
        );
    let _bridge = serve_router(&path, bridge).await;
    let link = test_link(path, noop_hook());
    let connect = carry_out(
        &link,
        Errand::Connect(link.asks().ask(crate::asked::Ask::Connect)),
        false,
        Prompts::Allowed,
        async |start: ElevatedStart<'_>| panic!("nobody was asked: {start:?}"),
        async |stop| panic!("nobody was asked: {stop:?}"),
        || {},
    );
    connect.await.unwrap_err();
    let mut status = Box::pin(link.send(PlainRequest::Status));
    tokio::select! {
        answer = status.as_mut() => panic!("it was answered: {answer:?}"),
        _ = status_arrived.recv() => {}
    }

    let unblocked = link.unblock(&link.asks().ask_unblock()).await;

    assert!(matches!(unblocked, Ok(BridgeResponse::Ack)), "{unblocked:?}");
    answer.notify_one();
    status.await.unwrap();
    assert_eq!(
        link.cell().snapshot().connection(),
        crate::state::ShownConnection::Stopped
    );
}

/// The status poll catches up with the settings, in which the bridge records that it reached the server. A question for
/// them here would hold the transition for as long as the bridge does not answer it.
#[skuld::test]
async fn a_connect_waits_for_a_change_and_asks_for_no_settings_after_it() {
    use crate::state::state_tests::{noop_hook, poll_once, serve_router, test_link, test_socket_path};
    use axum::routing::{get, post};
    let path = test_socket_path("waits-for-a-change");
    let (asked_tx, mut settings_asked) = tokio::sync::mpsc::unbounded_channel();
    let mute = move || {
        asked_tx.send(()).unwrap();
        std::future::pending::<()>()
    };
    let bridge = axum::Router::new()
        .route(
            hole_common::protocol::ROUTE_START,
            post(|| async { axum::Json(hole_common::protocol::EmptyResponse {}) }),
        )
        .route(hole_common::protocol::ROUTE_SETTINGS, get(mute));
    let _bridge = serve_router(&path, bridge).await;
    let link = test_link(path, noop_hook());
    let change = link.asks().ask_change(crate::asked::Change::Settings, None);
    let mut connect = Box::pin(carry_out(
        &link,
        Errand::Connect(link.asks().ask(crate::asked::Ask::Connect)),
        false,
        Prompts::Allowed,
        async |start: ElevatedStart<'_>| panic!("nobody was asked: {start:?}"),
        async |stop| panic!("nobody was asked: {stop:?}"),
        || {},
    ));
    assert!(poll_once(connect.as_mut()).is_pending(), "it waits for the change");

    drop(change);

    tokio::select! {
        ended = connect => assert_eq!(ended, Ok(ToggleOutcome::Running)),
        _ = settings_asked.recv() => panic!("the settings were asked for"),
    }
}

/// The answer that the run brought back is shown at once, and the Status that is asked for tells of the block.
#[skuld::test]
fn an_elevated_success_is_shown_before_the_status_after_it() {
    use crate::state::state_tests::{noop_hook, standing, test_link, test_socket_path};
    let cases = [
        (false, ToggleOutcome::Running, HostBlock::KillSwitch),
        (true, ToggleOutcome::Stopped, HostBlock::Open),
    ];
    for (is_stop, outcome, block) in cases {
        let link = test_link(test_socket_path("elevated-shown"), noop_hook());
        let rechecks = std::cell::Cell::new(0);
        let recheck = || rechecks.set(rechecks.get() + 1);
        link.cell().commit_status(
            ConnectionState::Stopped,
            None,
            true,
            standing(CoverPresence::Live),
            false,
        );

        let settled = if is_stop {
            settle_elevated_stop(&link, StopReply::Stopped, &recheck)
        } else {
            let asked = link.asks().ask(crate::asked::Ask::Connect);
            let began = link.begin_elevated_run();
            settle_elevated_start(&link, began, &asked, StartReply::Started, &recheck)
        };

        assert_eq!((settled, rechecks.get()), (Ok(outcome), 1), "stop: {is_stop}");
        let snap = link.cell().snapshot();
        assert_eq!((snap.running(), snap.block()), (!is_stop, block), "stop: {is_stop}");
    }
}

/// The helper brings its answer back after the connection was ended by a Stop.
#[skuld::test]
async fn an_elevated_connect_that_a_disconnect_overtook_is_not_shown_as_connected() {
    use crate::state::state_tests::{noop_hook, serve_router, test_link, test_socket_path};
    use axum::{routing::post, Json, Router};
    let path = test_socket_path("elevated-overtaken");
    let bridge = Router::new().route(
        hole_common::protocol::ROUTE_STOP,
        post(|| async { Json(hole_common::protocol::EmptyResponse {}) }),
    );
    let _bridge = serve_router(&path, bridge).await;
    let link = test_link(path, noop_hook());
    let asked = link.asks().ask(crate::asked::Ask::Connect);
    let began = link.begin_elevated_run();
    let _disconnect = link.asks().ask_disconnect();
    let stopped = link.stop(&[]).await;
    assert!(matches!(stopped, Ok(BridgeResponse::Ack)), "{stopped:?}");

    let _ = settle_elevated_start(&link, began, &asked, StartReply::Started, &|| {});

    assert!(!link.cell().snapshot().running());
}

/// A bridge that could not ask about the block may still answer a Disconnect with success. Neither the success nor the
/// Status after it takes a way out of the menu. Over a block it did see, the success takes both at once.
#[skuld::test]
async fn a_disconnect_withdraws_the_ways_out_only_from_a_block_the_bridge_could_see() {
    use crate::state::state_tests::{noop_hook, serve_router, status_response, test_link, test_socket_path};
    use axum::{
        routing::{get, post},
        Json, Router,
    };
    #[derive(Debug)]
    enum Sends {
        Status,
        Stop,
    }
    use hole_common::protocol::{EmptyResponse, StatusResponse, ROUTE_STATUS, ROUTE_STOP};
    use Sends::{Status, Stop};
    let both = EscapeItems {
        disconnect: true,
        unblock: true,
    };
    let neither = EscapeItems {
        disconnect: false,
        unblock: false,
    };
    // (what Status reports, then each request and the items offered after it)
    let cases = [
        (
            CoverPresence::Unreachable,
            vec![(Status, both), (Stop, both), (Status, both)],
        ),
        (CoverPresence::Live, vec![(Status, both), (Stop, neither)]),
    ];
    for (presence, steps) in cases {
        let report = move || async move {
            Json(StatusResponse {
                cover_presence: presence,
                ..status_response(ConnectionState::Stopped)
            })
        };
        let bridge = Router::new()
            .route(ROUTE_STATUS, get(report))
            .route(ROUTE_STOP, post(|| async { Json(EmptyResponse {}) }));
        let path = test_socket_path(&format!("disconnect-over-{presence:?}"));
        let _bridge = serve_router(&path, bridge).await;
        let link = test_link(path, noop_hook());
        for (step, (request, offered)) in steps.into_iter().enumerate() {
            let case = format!("{presence:?}, step {step} ({request:?})");
            let answer = match request {
                Status => link.send(PlainRequest::Status).await,
                Stop => link.stop(&[]).await,
            };
            answer.expect(&case);
            let snap = link.cell().snapshot();
            let acts = tray_actions(snap.bridge, None, snap.block(), snap.may_still_run());
            let escapes = escape_items(
                snap.block(),
                acts.under_way,
                snap.lockdown.shown(),
                acts.show_disconnect,
            );
            assert_eq!(escapes, offered, "{case}");
        }
    }
}

// lockdown_item =======================================================================================================

#[skuld::test]
fn the_lockdown_item_shows_the_setting_and_warns_of_a_missing_cover() {
    use crate::state::state_tests::standing;
    use CoverPresence::{Absent, Indeterminate, Live, Recorded, Unreachable};
    let on = ("lockdown_off", "Lockdown: On", true, true);
    let not_engaged = ("lockdown_off", "Lockdown: On (warning: not engaged)", true, true);
    let off = ("lockdown_on", "Lockdown", false, true);
    let unknown = ("lockdown_unknown", "Lockdown: Unknown", false, false);
    // (the setting, the standing cover, what a click asks for, the item's text, its tick, whether it can be clicked)
    let table = [
        (Some(true), Some(Live), on),
        (Some(true), Some(Recorded), on),
        (Some(true), Some(Indeterminate), on),
        (Some(true), Some(Unreachable), on),
        (Some(true), None, on),
        (Some(true), Some(Absent), not_engaged),
        (Some(false), Some(Absent), off),
        (Some(false), Some(Live), off),
        (Some(false), None, off),
        (None, None, unknown),
        (None, Some(Absent), unknown),
        (None, Some(Unreachable), unknown),
    ];
    for (enabled, cover, (id, text, ticked, clickable)) in table {
        let item = LockdownItem {
            id,
            text,
            ticked,
            clickable,
        };
        assert_eq!(
            lockdown_item(enabled, cover.map(standing)),
            item,
            "{enabled:?} {cover:?}"
        );
    }
}

/// A transient cover that may still block does not stand in for the kill switch's own: the label still warns, and the
/// person is offered the way out.
#[skuld::test]
fn an_unconfirmed_release_offers_unblock_and_keeps_the_lockdown_warning() {
    let answer = |release_unconfirmed| {
        let mut status = status_resp(ConnectionState::Stopped);
        if let BridgeResponse::Status {
            lockdown_enabled,
            release_unconfirmed: unconfirmed,
            ..
        } = &mut status
        {
            (*lockdown_enabled, *unconfirmed) = (true, release_unconfirmed);
        }
        let (enabled, cover, connect_failed) =
            crate::state::observed_lockdown(&Ok(status)).expect("a Status tells the covers");
        (
            lockdown_item(Some(enabled), Some(cover)).text,
            unblock_in_menu(ConnectionState::Stopped, None, enabled, cover, connect_failed),
        )
    };
    let not_engaged = "Lockdown: On (warning: not engaged)";
    assert_eq!(answer(false), (not_engaged, false));
    assert_eq!(answer(true), (not_engaged, true));
}

// update_items ========================================================================================================

fn offer(version: &str) -> hole::update::UpdateInfo {
    offer_with_page(version, Some("https://example.com/releases/page"))
}

fn offer_with_page(version: &str, html_url: Option<&str>) -> hole::update::UpdateInfo {
    hole::update::UpdateInfo {
        asset: hole_common::update_asset::UpdateAsset::new(
            (*hole_common::version::ReleaseVersion::parse(version).unwrap()).clone(),
            hole_common::update_asset::PlatformKind::WindowsAmd64,
        ),
        asset_url: String::new(),
        sha256sums_url: String::new(),
        sha256sums_minisig_url: String::new(),
        html_url: html_url.map(str::to_string),
    }
}

fn withdrawal(version: &str, reason: &str) -> hole::update::Withdrawal {
    hole::update::Withdrawal {
        version: hole_common::version::ReleaseVersion::parse(version).unwrap(),
        platforms: None,
        reason: reason.to_string(),
        url: "https://example.com/why".to_string(),
    }
}

#[skuld::test]
fn the_update_items_follow_the_offer_and_the_withdrawal_independently() {
    // The offer is absent, present with a release page, or present without one.
    for (offered, linked) in [(false, false), (true, true), (true, false)] {
        for withdrawn in [false, true] {
            let update = hole::update::UpdateCheck {
                offer: offered.then(|| offer_with_page("0.8.0", linked.then_some("https://example.com/page"))),
                running_withdrawn: withdrawn.then(|| withdrawal("0.7.0", "r")),
            };

            let items = update_items(&update);

            assert_eq!(items.install.is_some(), offered, "install, offered={offered}");
            assert_eq!(
                items.whats_new.is_some(),
                linked,
                "what's new follows the link, offered={offered} linked={linked}"
            );
            assert_eq!(items.withdrawn.is_some(), withdrawn, "withdrawn, withdrawn={withdrawn}");
        }
    }
}

#[skuld::test]
fn the_update_item_labels_carry_only_version_numbers() {
    let update = hole::update::UpdateCheck {
        offer: Some(offer("0.8.0")),
        running_withdrawn: Some(withdrawal("0.7.0", "a reason that must never reach a menu")),
    };

    let items = update_items(&update);

    assert_eq!(
        items.install.as_ref().map(|i| i.label.as_str()),
        Some("Install Update (v0.8.0)")
    );
    assert_eq!(
        items.whats_new.as_ref().map(|i| i.label.as_str()),
        Some("What's New in v0.8.0...")
    );
    assert_eq!(
        items.withdrawn.as_ref().map(|i| i.label.as_str()),
        Some("Version 0.7.0 Was Withdrawn...")
    );
}

fn version(s: &str) -> hole_common::version::ReleaseVersion {
    hole_common::version::ReleaseVersion::parse(s).unwrap()
}

#[skuld::test]
fn an_update_item_carries_the_version_its_label_shows() {
    let update = hole::update::UpdateCheck {
        offer: Some(offer("0.8.0")),
        running_withdrawn: None,
    };

    let items = update_items(&update);

    let install = items.install.unwrap();
    let whats_new = items.whats_new.unwrap();
    assert_eq!(
        UpdateItemId::parse(&install.id),
        Some(UpdateItemId::Install(version("0.8.0")))
    );
    assert_eq!(
        UpdateItemId::parse(&whats_new.id),
        Some(UpdateItemId::WhatsNew(version("0.8.0")))
    );
}

#[skuld::test]
fn an_update_item_id_round_trips_and_names_its_kind() {
    for shown in ["0.8.0", "10.20.30"] {
        for item in [
            UpdateItemId::Install(version(shown)),
            UpdateItemId::WhatsNew(version(shown)),
        ] {
            assert_eq!(UpdateItemId::parse(&item.id()), Some(item.clone()));
        }
    }
    assert_ne!(
        UpdateItemId::Install(version("0.8.0")).id(),
        UpdateItemId::WhatsNew(version("0.8.0")).id()
    );
}

#[skuld::test]
fn an_id_that_is_not_an_update_item_is_not_parsed() {
    for id in [
        "install_update",
        "install_update:",
        "install_update:not-a-version",
        "install_update:0.8.0-rc.1",
        "whats_new",
        "whats_new:0.8",
        "connect",
        "version_withdrawn",
        "",
    ] {
        assert_eq!(UpdateItemId::parse(id), None, "{id:?}");
    }
}

#[skuld::test]
fn whats_new_opens_the_page_only_of_the_version_it_showed() {
    let stored = |offer: Option<hole::update::UpdateInfo>| hole::update::UpdateCheck {
        offer,
        running_withdrawn: None,
    };

    assert_eq!(
        whats_new_target(&version("0.8.0"), &stored(Some(offer("0.8.0")))),
        WhatsNewTarget::Page("https://example.com/releases/page".to_string())
    );
    assert_eq!(
        whats_new_target(&version("0.8.0"), &stored(Some(offer("0.9.0")))),
        WhatsNewTarget::NotOffered,
        "another version's page is never opened"
    );
    assert_eq!(
        whats_new_target(&version("0.8.0"), &stored(None)),
        WhatsNewTarget::NotOffered
    );
    assert_eq!(
        whats_new_target(&version("0.8.0"), &stored(Some(offer_with_page("0.8.0", None)))),
        WhatsNewTarget::NoPage
    );
}

// escape_items ========================================================================================================

#[skuld::test]
fn escape_items_offers_unblock_and_disconnect_independently() {
    let covers = [
        // (standing cover, a release that was not confirmed, expect_unblock)
        (CoverPresence::Absent, false, false),
        (CoverPresence::Absent, true, true),
        (CoverPresence::Live, false, true),
        (CoverPresence::Live, true, true),
        (CoverPresence::Recorded, false, true),
        (CoverPresence::Recorded, true, true),
        (CoverPresence::Indeterminate, false, true),
        (CoverPresence::Indeterminate, true, true),
        (CoverPresence::Unreachable, false, true),
        (CoverPresence::Unreachable, true, true),
    ];
    for (standing, release_unconfirmed, unblock) in covers {
        let cover = CoverReport {
            standing,
            release_unconfirmed,
        };
        let cell = crate::state::ProxyStateCell::new();
        cell.commit_status(ConnectionState::Stopped, None, false, cover, false);
        let block = cell.snapshot().block();
        for disconnect in [false, true] {
            assert_eq!(
                escape_items(block, false, Some(false), disconnect),
                EscapeItems { disconnect, unblock },
                "{cover:?} offers_disconnect={disconnect}"
            );
        }
    }
}

/// Whether the menu offers Unblock.
fn unblock_in_menu(
    connection: ConnectionState,
    own: Option<OwnChange>,
    lockdown_enabled: bool,
    cover: CoverReport,
    connect_failed: bool,
) -> bool {
    let cell = crate::state::ProxyStateCell::new();
    cell.commit_status(connection, None, lockdown_enabled, cover, connect_failed);
    let snap = cell.snapshot();
    let acts = tray_actions(snap.bridge, own, snap.block(), snap.may_still_run());
    connection_items(&acts, snap.lockdown.shown(), snap.block())
        .iter()
        .any(|item| item.id == ID_UNBLOCK)
}

/// Connecting, disconnecting and neither.
const EVERY_OWN_CHANGE: [Option<OwnChange>; 3] = [Some(OwnChange::Connecting), Some(OwnChange::Disconnecting), None];

#[skuld::test]
fn unblock_is_offered_over_a_block_whatever_is_under_way() {
    use crate::state::state_tests::standing;
    let unconfirmed = CoverReport {
        standing: CoverPresence::Absent,
        release_unconfirmed: true,
    };
    // (what the bridge last reported of its covers, a failed connect holds a block)
    let blocks = [
        (standing(CoverPresence::Live), false),
        (standing(CoverPresence::Unreachable), false),
        (unconfirmed, false),
        (CoverReport::NONE, true),
    ];
    for own in EVERY_OWN_CHANGE {
        for (cover, connect_failed) in blocks {
            for (connection, lockdown) in EVERY_CONNECTION.into_iter().flat_map(|c| [(c, false), (c, true)]) {
                assert!(
                    unblock_in_menu(connection, own, lockdown, cover, connect_failed),
                    "{own:?} {cover:?} connect_failed={connect_failed} {connection:?} lockdown={lockdown}"
                );
            }
        }
    }
}

/// With Lockdown on, a connect installs a block that no Status reports before the connect ends.
#[skuld::test]
fn a_connect_or_disconnect_under_lockdown_offers_unblock_before_the_bridge_reports_a_block() {
    for connection in EVERY_CONNECTION {
        for own in EVERY_OWN_CHANGE {
            let offered = |lockdown| unblock_in_menu(connection, own, lockdown, CoverReport::NONE, false);
            let under_way = own.is_some()
                || matches!(
                    connection,
                    ConnectionState::Connecting | ConnectionState::Reconnecting | ConnectionState::Disconnecting
                );
            assert_eq!(offered(true), under_way, "{connection:?} {own:?}");
            assert!(!offered(false), "{connection:?} {own:?}");
        }
    }
}

const EVERY_CONNECTION: [ConnectionState; 5] = [
    ConnectionState::Stopped,
    ConnectionState::Connecting,
    ConnectionState::Reconnecting,
    ConnectionState::Connected,
    ConnectionState::Disconnecting,
];

/// The connect at system startup is the bridge's own, and so is the end of a session that died: the menu names them,
/// offers the way out of each, and does not call the block they work under a failed connect.
#[skuld::test]
fn a_connect_or_disconnect_of_the_bridges_own_is_named_and_can_be_countered() {
    for block in EVERY_BLOCK {
        for (connection, status, action) in [
            (
                ConnectionState::Connecting,
                "Connecting...",
                (ID_DISCONNECT, "Disconnect"),
            ),
            (
                ConnectionState::Reconnecting,
                "Reconnecting...",
                (ID_DISCONNECT, "Disconnect"),
            ),
            (
                ConnectionState::Disconnecting,
                "Disconnecting...",
                (ID_CONNECT, "Connect"),
            ),
        ] {
            let acts = tray_actions(BridgeState::Answered(connection), None, block, false);
            assert_eq!(acts.status, status, "{block:?}");
            assert_eq!((acts.action_id, acts.action_text), action, "{connection:?} {block:?}");
            assert!(!acts.show_disconnect, "{connection:?} {block:?}");
        }
    }
}

/// The app's own Connect keeps its name while the bridge still reports what came before it, and the reverse.
#[skuld::test]
fn this_apps_own_change_names_the_status_over_what_the_bridge_reports() {
    for connection in EVERY_CONNECTION {
        for (own, status) in [
            (OwnChange::Connecting, "Connecting..."),
            (OwnChange::Disconnecting, "Disconnecting..."),
        ] {
            let acts = tray_actions(BridgeState::Answered(connection), Some(own), HostBlock::Open, false);
            assert_eq!(acts.status, status, "{connection:?}");
        }
    }
}

#[cfg(target_os = "windows")]
const UNLOCK_BY_HAND: &str = "\
In PowerShell:
Stop-Service -Name HoleBridge -Force
(Start-Process -Wait -PassThru -FilePath hole -ArgumentList 'bridge', 'unlock').ExitCode

The number it prints is the result. 0 means the block is lifted. Anything else means unlock refused, could not lift \
the block, or could not save that the kill switch is off: run both lines again.";

#[cfg(target_os = "macos")]
const UNLOCK_BY_HAND: &str = "\
In Terminal:
sudo launchctl bootout system/com.hole.bridge
sudo /Applications/Hole.app/Contents/MacOS/hole bridge unlock

If the first one answers that it could not find the service, it is already stopped: run the next one.
If the last one answers that a bridge is running, wait a moment and run it again.";

const NO_ANSWER_YET: &str = "Hole has not answered, so the network may still be blocked.";
const UNREACHABLE: &str = "Hole's background service could not be reached, so the network may still be blocked.";

fn unblock_text(what: &str) -> String {
    format!(
        "{what}\n\n\
         1. If an uninstall, a repair or an update of Hole is in progress, let it finish. Then choose Unblock Network \
         again.\n\
         2. If none is in progress, or it does not finish, write down the commands of step 3, because a restart closes \
         this message. Then restart the computer and choose Unblock Network again.\n\
         3. If you still have no internet after that, or you cannot restart, run these as \
         an administrator. {UNLOCK_BY_HAND}"
    )
}

/// An Unblock that the bridge does not refuse, so nobody asks for an administrator.
async fn unblock_unelevated<F: std::future::Future<Output = ()>>(
    link: &BridgeLink,
    bound: impl Fn() -> F,
    tell: impl Fn(String, Message),
) {
    let elevate = async |unblock: ElevatedUnblock<'_>| panic!("{unblock:?}");
    unblock_telling(link, link.asks().ask_unblock(), false, bound, elevate, tell).await
}

/// An Unblock clicked in the tray against `bridge`, whose person is told of the silence at once: the bound is over
/// before any answer can come. Returns what they were told before `answer` was called and after it.
async fn told_of_a_late_answer(name: &str, bridge: axum::Router, answer: impl FnOnce()) -> (Vec<String>, Vec<String>) {
    use crate::state::state_tests::{noop_hook, poll_once, serve_router, standing, test_link, test_socket_path};
    let path = test_socket_path(name);
    let _bridge = serve_router(&path, bridge).await;
    let link = test_link(path, noop_hook());
    link.cell().commit_status(
        ConnectionState::Stopped,
        None,
        true,
        standing(CoverPresence::Live),
        false,
    );
    let told = Mutex::new(Vec::new());
    let mut click = Box::pin(unblock_unelevated(
        &link,
        || std::future::ready(()),
        |text, _told| told.lock().unwrap().push(text),
    ));
    assert!(poll_once(click.as_mut()).is_pending());
    let at_the_bound = std::mem::take(&mut *told.lock().unwrap());
    assert_eq!(
        link.cell().snapshot().block(),
        HostBlock::KillSwitch,
        "nothing is concluded"
    );
    answer();
    click.await;
    let late = std::mem::take(&mut *told.lock().unwrap());
    (at_the_bound, late)
}

#[skuld::test]
async fn an_unblock_without_an_answer_is_told_and_a_late_answer_still_counts() {
    use axum::{http::StatusCode, response::IntoResponse, routing::post, Json, Router};
    use hole_common::protocol::{EmptyResponse, ErrorResponse, ROUTE_UNBLOCK};
    let failed = || {
        let message = "the network could not be fully unblocked".to_owned();
        (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { message })).into_response()
    };
    type Reply = fn() -> axum::response::Response;
    let cases: [(&str, Reply, &[&str]); 3] = [
        ("unblock-late-ack", || Json(EmptyResponse {}).into_response(), &[]),
        (
            "unblock-late-failure",
            failed,
            &["the network could not be fully unblocked"],
        ),
        // The person has the advice already.
        ("unblock-late-garble", || StatusCode::IM_A_TEAPOT.into_response(), &[]),
    ];
    for (name, reply, late) in cases {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let held = std::sync::Arc::clone(&gate);
        let bridge = Router::new().route(
            ROUTE_UNBLOCK,
            post(move || async move {
                held.notified().await;
                reply()
            }),
        );

        let told = told_of_a_late_answer(name, bridge, || gate.notify_one()).await;

        assert_eq!(told.0, [unblock_text(NO_ANSWER_YET)], "{name}: at the bound");
        assert_eq!(told.1, late, "{name}: with the answer");
    }
}

#[skuld::test]
async fn an_unblock_answered_in_time_tells_only_of_a_failure() {
    use crate::state::state_tests::{noop_hook, serve_router, test_link, test_socket_path};
    use axum::{routing::post, Json, Router};
    let answers = Router::new().route(
        hole_common::protocol::ROUTE_UNBLOCK,
        post(|| async { Json(hole_common::protocol::EmptyResponse {}) }),
    );
    let answered = test_socket_path("unblock-in-time");
    let _bridge = serve_router(&answered, answers).await;
    let cases = [
        (answered, vec![]),
        (test_socket_path("unblock-nobody"), vec![unblock_text(UNREACHABLE)]),
    ];
    for (path, expected) in cases {
        let link = test_link(path.clone(), noop_hook());
        let told = Mutex::new(Vec::new());
        unblock_unelevated(&link, std::future::pending::<()>, |text, _told| {
            told.lock().unwrap().push(text)
        })
        .await;
        assert_eq!(told.into_inner().unwrap(), expected, "{path:?}");
    }
}

/// An Exit that begins while the bridge holds an Unblock or a change of Lockdown, which the bridge then answers with
/// `reply`. Returns how the Exit ended and what the person was told.
async fn exit_during(request: &str, reply: fn() -> axum::response::Response) -> (&'static str, Vec<String>) {
    use crate::state::state_tests::{noop_hook, serve_router, status_response, test_link, test_socket_path};
    use axum::routing::{get, post};
    use axum::Json;
    use hole_common::protocol::{EmptyResponse, ROUTE_LOCKDOWN, ROUTE_STATUS, ROUTE_STOP, ROUTE_UNBLOCK};
    let path = test_socket_path("exit-told");
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let answer = std::sync::Arc::new(tokio::sync::Notify::new());
    let answered = std::sync::Arc::clone(&answer);
    let held = post(move || async move {
        arrived_tx.send(()).unwrap();
        answered.notified().await;
        reply()
    });
    let bridge = axum::Router::new()
        .route(ROUTE_UNBLOCK, held.clone())
        .route(ROUTE_LOCKDOWN, held)
        .route(ROUTE_STOP, post(|| async { Json(EmptyResponse {}) }))
        .route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Stopped)) }),
        );
    let _bridge = serve_router(&path, bridge).await;
    let link = test_link(path, noop_hook());
    let told = Mutex::new(Vec::new());
    // The person never closes the message.
    let tell = |text, message| told.lock().unwrap().push((text, message));
    let click = async {
        match request {
            "unblock" => unblock_unelevated(&link, std::future::pending::<()>, tell).await,
            "late unblock" => unblock_unelevated(&link, || std::future::ready(()), tell).await,
            _ => change_lockdown(&link, link.asks().ask(Ask::LockdownOff), || {}, tell).await,
        }
    };
    let exit = async {
        arrived.recv().await.unwrap();
        let let_out = link.asks().begin_exit(|| {}).unwrap();
        crate::exit::stop_connection(&link, &let_out).await.unwrap();
        answer.notify_one();
        link.asks().exit_ended(async || true, || "given up", || "goes").await.0
    };
    let ((), ended) = tokio::join!(click, exit);
    let told = told.into_inner().unwrap().into_iter().map(|(text, _message)| text);
    (ended, told.collect())
}

/// The message would end with the app.
#[skuld::test]
async fn what_fails_during_an_exit_is_told_and_keeps_the_app() {
    use axum::{http::StatusCode, response::IntoResponse, Json};
    use hole_common::protocol::{EmptyResponse, ErrorResponse};
    type Reply = fn() -> axum::response::Response;
    let done: Reply = || Json(EmptyResponse {}).into_response();
    let failed: Reply = || {
        let message = "it could not be done".to_owned();
        (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { message })).into_response()
    };
    let garble: Reply = || StatusCode::IM_A_TEAPOT.into_response();
    let no_answer = unblock_text(NO_ANSWER_YET);
    let table: [(&str, Reply, &str, usize); 7] = [
        ("unblock", done, "goes", 0),
        ("unblock", failed, "given up", 1),
        ("lockdown", done, "goes", 0),
        ("lockdown", failed, "given up", 1),
        ("late unblock", done, "goes", 1),
        ("late unblock", failed, "given up", 2),
        // The person had the advice, and is told why Hole is still there.
        ("late unblock", garble, "given up", 2),
    ];
    for (row, (request, reply, ended, messages)) in table.into_iter().enumerate() {
        let (exit, told) = exit_during(request, reply).await;
        assert_eq!(exit, ended, "row {row}, {request}: told {told:?}");
        assert_eq!(told.len(), messages, "row {row}, {request}: told {told:?}");
        assert_eq!(told.first() == Some(&no_answer), request == "late unblock", "row {row}");
    }
}

/// A bridge that counts the updates it is asked to install and holds each until it is told to answer with `reply`.
struct UpdateBridge {
    link: BridgeLink,
    asked: tokio::sync::mpsc::UnboundedReceiver<()>,
    answer: std::sync::Arc<tokio::sync::Notify>,
    _serving: tokio::task::JoinHandle<()>,
}

async fn update_bridge(name: &str, reply: fn() -> axum::response::Response) -> UpdateBridge {
    use crate::state::state_tests::{noop_hook, serve_router, test_link, test_socket_path};
    let path = test_socket_path(name);
    let (asked_tx, asked) = tokio::sync::mpsc::unbounded_channel();
    let answer = std::sync::Arc::new(tokio::sync::Notify::new());
    let answered = std::sync::Arc::clone(&answer);
    let bridge = axum::Router::new().route(
        hole_common::protocol::ROUTE_UPDATE_APPLY,
        axum::routing::post(move || async move {
            asked_tx.send(()).unwrap();
            answered.notified().await;
            reply()
        }),
    );
    let _serving = serve_router(&path, bridge).await;
    UpdateBridge {
        link: test_link(path, noop_hook()),
        asked,
        answer,
        _serving,
    }
}

fn ready_update() -> ReadyUpdate {
    ReadyUpdate {
        request: hole::update::build_apply_update(
            "payload".into(),
            "1.2.3".into(),
            "sums".into(),
            "signature".into(),
            "asset".into(),
            hole::update::app_dest_hint(),
            true,
        ),
        download: tempfile::tempdir().unwrap(),
    }
}

fn update_refused() -> axum::response::Response {
    use axum::response::IntoResponse;
    let message = "no room".to_owned();
    let body = axum::Json(hole_common::protocol::ErrorResponse { message });
    (axum::http::StatusCode::INTERNAL_SERVER_ERROR, body).into_response()
}

#[skuld::test]
async fn a_failed_update_is_told() {
    let bridge = update_bridge("update-told", update_refused).await;
    bridge.answer.notify_one();

    let update = hand_over_update(&bridge.link, bridge.link.asks().ask_update(), async {
        Ok(ready_update())
    });

    let Err(UpdateStop::Told { text, .. }) = update.await else {
        panic!("nobody is told");
    };
    assert_eq!(text, "Update failed: no room");
}

/// The app downloads the update, or asks the person about it.
#[skuld::test]
async fn an_exit_cancels_an_update_the_bridge_was_not_asked_to_install() {
    use crate::state::state_tests::poll_once;
    let mut bridge = update_bridge("update-unsent", update_refused).await;
    let asks = bridge.link.asks();
    let (ready_tx, ready) = tokio::sync::oneshot::channel::<()>();
    let mut before = Box::pin(hand_over_update(&bridge.link, asks.ask_update(), async {
        let _ = ready.await;
        Ok(ready_update())
    }));
    assert!(poll_once(before.as_mut()).is_pending());

    asks.begin_exit(|| {}).unwrap();
    // An update that the Exit took back must not reach the bridge from here.
    let _ = ready_tx.send(());
    bridge.answer.notify_one();
    let during = hand_over_update(&bridge.link, asks.ask_update(), async {
        panic!("a click during the exit is not acted on")
    });

    assert!(matches!(before.await, Err(UpdateStop::Declined)));
    assert!(matches!(during.await, Err(UpdateStop::Declined)));
    assert!(bridge.asked.try_recv().is_err(), "the bridge was asked to install it");
    assert_eq!(asks.exit_ended(async || true, || "given up", || "goes").await.0, "goes");
}

/// The bridge has the update. Its answer is waited for, and nobody is told of it: the message would end with the app.
#[skuld::test]
async fn an_exit_waits_for_the_bridges_answer_to_an_update() {
    use crate::state::state_tests::poll_once;
    let mut bridge = update_bridge("update-sent", update_refused).await;
    let asks = bridge.link.asks();
    let mut update = Box::pin(hand_over_update(&bridge.link, asks.ask_update(), async {
        Ok(ready_update())
    }));
    tokio::select! {
        _ = &mut update => panic!("it ended before the bridge answered"),
        asked = bridge.asked.recv() => asked.unwrap(),
    }

    assert!(
        asks.begin_exit(|| {}).unwrap().is_empty(),
        "an update is not cancelled as a Connect is"
    );
    let mut exit = Box::pin(asks.exit_ended(async || true, || "given up", || "goes"));
    assert!(poll_once(exit.as_mut()).is_pending());
    bridge.answer.notify_one();

    assert!(matches!(update.await, Err(UpdateStop::Declined)));
    assert_eq!(exit.await.0, "goes");
}

/// What the bridge made of an update reached nobody while the Exit was under way, and the app stays.
#[skuld::test]
async fn an_update_that_failed_during_an_exit_is_told_once_that_is_given_up() {
    let mut bridge = update_bridge("update-told-late", update_refused).await;
    let asks = bridge.link.asks();
    let mut update = Box::pin(hand_over_update(&bridge.link, asks.ask_update(), async {
        Ok(ready_update())
    }));
    tokio::select! {
        _ = &mut update => panic!("it ended before the bridge answered"),
        asked = bridge.asked.recv() => asked.unwrap(),
    }
    asks.begin_exit(|| {}).unwrap();
    bridge.answer.notify_one();
    assert!(matches!(update.await, Err(UpdateStop::Declined)));
    drop(asks.ask(Ask::LockdownOff).failed());

    let ((), untold) = asks.exit_ended(async || true, || (), || panic!("it goes")).await;

    let (text, _told) = untold.expect("nobody is told").into_message();
    assert!(text.ends_with("\n\u{2022} Update failed: no room"), "{text}");
}

/// The bridge is asked behind a Connect that is under way, and no question is on the screen then.
#[skuld::test]
async fn an_update_is_offered_once_lockdown_is_known_and_other_questions_open_until_then() {
    use crate::state::state_tests::poll_once;
    // What the bridge answers, what the person does, and the consent the bridge is then given.
    for (lockdown, confirms, consent) in [
        (StandingCover::Expected, true, Some(false)),
        (StandingCover::NotExpected, true, Some(true)),
        (StandingCover::Unknown, true, Some(true)),
        (StandingCover::NotExpected, false, None),
    ] {
        let questions = Questions::default();
        let (answer, answered) = tokio::sync::oneshot::channel();
        let (asked_tx, asked) = std::sync::mpsc::channel();
        let ask = move |lockdown_enabled| {
            asked_tx.send(lockdown_enabled).unwrap();
            confirms
        };
        let mut offer = Box::pin(offer_update(&questions, async { answered.await.unwrap() }, ask));
        assert!(poll_once(offer.as_mut()).is_pending());

        let other = poll_once(Box::pin(questions.turn()).as_mut());
        assert!(other.is_ready(), "a question waits for the bridge");
        answer.send(lockdown).unwrap();
        assert!(
            poll_once(offer.as_mut()).is_pending(),
            "it opens beside another question"
        );
        drop(other);

        assert_eq!(offer.await, consent);
        assert_eq!(asked.iter().collect::<Vec<_>>(), [lockdown]);
    }
}

/// The client asks by `standing_cover_expected`, as the bridge's gate does, not by `lockdown_enabled`.
#[skuld::test]
async fn an_update_asks_for_consent_unless_the_bridge_expects_a_standing_cover() {
    use crate::state::state_tests::{noop_hook, serve_router, status_response, test_link, test_socket_path};
    use axum::{routing::get, Json, Router};
    for (lockdown_enabled, standing_cover_expected, asks) in
        [(true, false, true), (false, false, true), (true, true, false)]
    {
        let status = hole_common::protocol::StatusResponse {
            lockdown_enabled,
            standing_cover_expected,
            ..status_response(ConnectionState::Connected)
        };
        let path = test_socket_path(&format!("consent-{lockdown_enabled}-{standing_cover_expected}"));
        let bridge = Router::new().route(
            hole_common::protocol::ROUTE_STATUS,
            get(move || std::future::ready(Json(status.clone()))),
        );
        let _bridge = serve_router(&path, bridge).await;
        let link = test_link(path, noop_hook());

        // The dialog of an update started from the menu.
        let (asked_tx, asked) = std::sync::mpsc::channel();
        let ask = move |expected| {
            asked_tx.send(expected).unwrap();
            true
        };
        let consent = offer_update(&Questions::default(), read_standing_cover(&link), ask).await;
        assert_eq!(consent, Some(asks), "{lockdown_enabled} {standing_cover_expected}");
        let cover = match standing_cover_expected {
            true => StandingCover::Expected,
            false => StandingCover::NotExpected,
        };
        assert_eq!(asked.iter().collect::<Vec<_>>(), [cover]);

        // An install with no consent from an earlier dialog.
        let decision = hole::update::tray_consent_decision(read_standing_cover(&link).await);
        let expected = match asks {
            true => hole::update::TrayConsent::AskUser,
            false => hole::update::TrayConsent::Proceed { consent: false },
        };
        assert_eq!(decision, expected, "{lockdown_enabled} {standing_cover_expected}");
    }
}

/// Nothing listens, or the bridge answers with an error.
#[skuld::test]
async fn an_update_asks_for_consent_when_the_bridge_does_not_say_what_it_expects() {
    use crate::state::state_tests::{noop_hook, serve_router, test_link, test_socket_path};
    use axum::{http::StatusCode, routing::get, Router};
    let failing = test_socket_path("consent-status-fails");
    let bridge = Router::new().route(
        hole_common::protocol::ROUTE_STATUS,
        get(|| std::future::ready(StatusCode::INTERNAL_SERVER_ERROR)),
    );
    let _bridge = serve_router(&failing, bridge).await;
    for path in [test_socket_path("consent-nobody"), failing] {
        let link = test_link(path, noop_hook());

        let (asked_tx, asked) = std::sync::mpsc::channel();
        let ask = move |expected| {
            asked_tx.send(expected).unwrap();
            true
        };
        let consent = offer_update(&Questions::default(), read_standing_cover(&link), ask).await;
        assert_eq!(consent, Some(true));
        assert_eq!(asked.iter().collect::<Vec<_>>(), [StandingCover::Unknown]);

        let decision = hole::update::tray_consent_decision(read_standing_cover(&link).await);
        assert_eq!(decision, hole::update::TrayConsent::AskUser);
    }
}

/// Somebody is waiting for the dialog, and the update starts the service in any case.
#[skuld::test]
async fn an_update_dialog_starts_a_stopped_service_to_learn_of_the_cover() {
    use crate::bridge_connection::bridge_connection_tests::{at, seen, Table};
    use crate::bridge_connection::Starter;
    use crate::state::state_tests::{serve_router, status_response, test_link_to, test_socket_path};
    use axum::{routing::get, Json, Router};
    let path = test_socket_path("consent-stopped");
    let status = hole_common::protocol::StatusResponse {
        standing_cover_expected: true,
        ..status_response(ConnectionState::Stopped)
    };
    let bridge = Router::new().route(
        hole_common::protocol::ROUTE_STATUS,
        get(move || std::future::ready(Json(status.clone()))),
    );
    let (runtime, socket) = (tokio::runtime::Handle::current(), path.clone());
    let stopped = crate::bridge_state::ServiceState::Managed(crate::setup::BridgeInstallStatus::Installed);
    let service = Table::of(Starter::ServiceManager).look(seen(stopped)).start(move || {
        runtime.block_on(serve_router(&socket, bridge));
        Ok(())
    });
    let link = test_link_to(at(path, service.source()));

    assert_eq!(read_standing_cover(&link).await, StandingCover::Expected);

    service.assert_used();
}

/// An Unblock clicked after Connect ends the Connect that has not gone out, as Cancel does.
#[skuld::test]
fn a_withdrawn_start_ends_as_a_cancelled_one() {
    assert!(matches!(
        outcome_for_start_response(&Err(ClientError::WithdrawnUnsent)),
        StartDecision::Outcome(ToggleOutcome::Cancelled)
    ));
}

/// The Unblock is the later wish, so there is nothing to tell. A failure is told.
#[skuld::test]
fn a_change_of_lockdown_that_an_unblock_withdrew_shows_no_message() {
    for quiet in [
        Ok(BridgeResponse::Ack),
        Err(ClientError::WithdrawnUnsent),
        Err(ClientError::Withdrawn),
    ] {
        assert_eq!(lockdown_dialog_message(&quiet), None, "{quiet:?}");
    }
    for told in [
        Ok(err_resp("boom")),
        Ok(status_resp(ConnectionState::Stopped)),
        Err(transport_err()),
    ] {
        assert!(lockdown_dialog_message(&told).is_some(), "{told:?}");
    }
}

#[skuld::test]
fn unblock_outcome_tells_the_bridges_own_failure_from_no_usable_answer() {
    assert_eq!(unblock_outcome(&Ok(BridgeResponse::Ack)), Ok(()));
    assert_eq!(
        unblock_outcome(&Ok(err_resp("boom"))),
        Err(UnblockProblem::Failed("boom".into()))
    );
    assert_eq!(unblock_outcome(&Err(transport_err())), Err(UnblockProblem::Unreachable));
    // A same-build contract breach.
    assert_eq!(
        unblock_outcome(&Ok(status_resp(ConnectionState::Stopped))),
        Err(UnblockProblem::Unreachable)
    );
}

fn status_resp(state: ConnectionState) -> BridgeResponse {
    BridgeResponse::Status {
        state,
        uptime_secs: 0,
        error: None,
        invalid_filters: vec![],
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    }
}

/// The next question waits for the answer, and not for the page that the answer opens.
#[skuld::test]
async fn the_question_about_a_withdrawn_version_takes_its_turn() {
    use crate::asked::asked_tests::Task;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    fn is_taken(questions: &Questions) -> bool {
        Task::spawn(questions.turn()).poll().is_pending()
    }
    for wants_details in [true, false] {
        let questions = Arc::new(Questions::default());
        let on_screen = questions.turn().await;
        let before_is_closed = Arc::new(AtomicBool::new(false));
        let shown = Arc::new(Mutex::new(None));
        let ask = {
            let (questions, before_is_closed, shown) = (
                Arc::clone(&questions),
                Arc::clone(&before_is_closed),
                Arc::clone(&shown),
            );
            move || {
                // In this order: a question without a turn is seen whenever it opens.
                let after_the_one_before = before_is_closed.load(Ordering::SeqCst);
                *shown.lock().unwrap() = Some((after_the_one_before, is_taken(&questions)));
                wants_details
            }
        };
        let mut next_waits = None;
        let mut question = Task::spawn(ask_about_withdrawal(&questions, ask, || {
            next_waits = Some(is_taken(&questions))
        }));
        assert!(question.poll().is_pending());

        drop(on_screen);
        before_is_closed.store(true, Ordering::SeqCst);
        question.into_future().await;

        assert_eq!(*shown.lock().unwrap(), Some((true, true)));
        assert_eq!(next_waits, wants_details.then_some(false));
    }
}

// Toast producers =====================================================================================================

#[skuld::test]
fn bridge_error_toast_formats_message() {
    assert_eq!(
        bridge_error_toast("invalid cipher method: aes-999"),
        "Bridge error: invalid cipher method: aes-999"
    );
}

// install_gate_for ====================================================================================================

#[skuld::test]
fn install_gate_skips_externally_supervised_bridge() {
    use crate::setup::BridgeInstallStatus::*;
    // Externally supervised (HOLE_BRIDGE_SOCKET / dev): never prompt, and the
    // production status probe is never even consulted (it may spawn launchctl).
    let mut probed = false;
    assert_eq!(
        install_gate_for(true, || {
            probed = true;
            Ok(NotInstalled)
        }),
        InstallGate::Proceed
    );
    assert!(!probed, "external bridge must short-circuit before the status probe");
}

#[skuld::test]
fn install_gate_offers_what_the_production_service_needs() {
    use crate::setup::BridgeInstallStatus::*;
    use crate::setup::InstallPrompt;
    use hole_bridge::disable_record::DisabledBy;
    // GUI owns the bridge: an install for a missing service, a repair or an
    // enable for a disabled one, nothing for one that is there, and a wait for
    // one whose start type is being changed.
    assert_eq!(
        install_gate_for(false, || Ok(NotInstalled)),
        InstallGate::Prompt(InstallPrompt::Install)
    );
    assert_eq!(
        install_gate_for(false, || Ok(Disabled(DisabledBy::InterruptedChange))),
        InstallGate::Prompt(InstallPrompt::Repair)
    );
    assert_eq!(
        install_gate_for(false, || Ok(Disabled(DisabledBy::Elsewhere))),
        InstallGate::Prompt(InstallPrompt::Enable)
    );
    assert_eq!(install_gate_for(false, || Ok(Installed)), InstallGate::Proceed);
    assert_eq!(install_gate_for(false, || Ok(Running)), InstallGate::Proceed);
    assert_eq!(
        install_gate_for(false, || Ok(ChangeInProgress)),
        InstallGate::ChangeInProgress
    );
}

/// A service manager that cannot be read says nothing about the service, so the connect goes on: the bridge's own
/// answer then says what is wrong, not an Install dialog for a service that may be there.
#[skuld::test]
fn install_gate_proceeds_when_the_service_manager_cannot_be_read() {
    let gate = install_gate_for(false, || Err(std::io::Error::other("injected")));
    assert_eq!(gate, InstallGate::Proceed);
}

// decide_elevation ====================================================================================================

#[skuld::test]
fn elevation_declined_for_externally_supervised_bridge() {
    use ElevationDecision::*;
    // Externally supervised: never elevate — neither connect nor disconnect,
    // regardless of prompts (the elevated helper would mis-target the default socket).
    for is_disconnect in [false, true] {
        for prompts in [Prompts::Allowed, Prompts::Forbidden] {
            assert!(
                matches!(decide_elevation(true, prompts, is_disconnect), Decline(_)),
                "external must decline elevation (disconnect={is_disconnect})"
            );
        }
    }
}

#[skuld::test]
fn elevation_matrix_when_gui_owns_bridge() {
    use ElevationDecision::*;
    // Connect, prompts allowed -> elevate.
    assert!(matches!(decide_elevation(false, Prompts::Allowed, false), Elevate));
    // Connect, unattended -> decline (no UAC).
    assert!(matches!(decide_elevation(false, Prompts::Forbidden, false), Decline(_)));
    // Disconnect is always interactive -> elevate regardless of prompts.
    assert!(matches!(decide_elevation(false, Prompts::Allowed, true), Elevate));
    assert!(matches!(decide_elevation(false, Prompts::Forbidden, true), Elevate));
}

#[skuld::test]
fn external_bridge_denied_toast_is_actionable() {
    let toast = external_bridge_denied_toast();
    assert!(toast.to_lowercase().contains("permission denied"), "{toast}");
    assert!(toast.contains("gui.log"), "{toast}");
}

// Structural guard ====================================================================================================

/// The startup-connect decision lives in the bridge
/// (`hole_bridge::target::resolve_startup_target`); the GUI only stores the setting.
/// Same idiom as `the_standing_cover_field_has_exactly_one_reader`: a variant
/// named in non-test GUI source would mean a second decider.
#[skuld::test]
fn the_gui_no_longer_decides() {
    let needle = "StartupBehavior::";
    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    let mut matches: Vec<(String, usize, String)> = Vec::new();
    for entry in walkdir::WalkDir::new(&src_root) {
        let entry = entry.expect("failed to walk crates/hole/src");
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("failed to read a walked source file");
        for (line_no, line) in text.lines().enumerate() {
            if line.contains(needle) {
                matches.push((path.display().to_string(), line_no + 1, line.trim().to_string()));
            }
        }
    }

    assert!(
        matches.is_empty(),
        "the_gui_no_longer_decides: `{needle}` must not appear in non-test GUI sources \
         (skipping *_tests.rs) — it belongs to the bridge alone now (#979).\n\
         Matches found ({}):\n{}",
        matches.len(),
        matches
            .iter()
            .map(|(file, line_no, line)| format!("  {file}:{line_no}: {line}\n"))
            .collect::<String>()
    );
}

#[skuld::test]
fn tray_names_a_bridge_that_did_not_answer() {
    use crate::bridge_state::{NoAnswer, ServiceState};
    use crate::setup::BridgeInstallStatus;
    let table = [
        (NoAnswer::NoAccess(None), "No access to the bridge"),
        (
            NoAnswer::Unreachable(ServiceState::Managed(BridgeInstallStatus::NotInstalled)),
            "Bridge not installed",
        ),
        (
            NoAnswer::Unreachable(ServiceState::Managed(BridgeInstallStatus::Installed)),
            "Bridge stopped",
        ),
    ];
    for (why, status) in table {
        let a = tray_actions(BridgeState::Unanswered(why), None, HostBlock::Open, false);
        assert_eq!(a.status, status, "{why:?}");
        // Connect is the existing route to the install, repair and access prompts.
        assert_eq!(a.action_id, ID_CONNECT, "{why:?}");
        assert_eq!(tray_tooltip(&a), format!("Hole: {status}"), "{why:?}");
    }
}

#[skuld::test]
fn tray_tooltip_names_the_connection_state() {
    let a = tray_actions(
        BridgeState::Answered(ConnectionState::Connected),
        None,
        HostBlock::Open,
        false,
    );
    assert_eq!(tray_tooltip(&a), "Hole: Connected");
    let a = tray_actions(
        BridgeState::Answered(ConnectionState::Stopped),
        Some(OwnChange::Connecting),
        HostBlock::Open,
        false,
    );
    assert_eq!(tray_tooltip(&a), "Hole: Connecting...");
}

/// Every state of a bridge that did not answer, and told of no connection.
fn every_no_answer() -> Vec<crate::bridge_state::NoAnswer> {
    use crate::bridge_state::{NoAnswer, ServiceState};
    use crate::setup::BridgeInstallStatus::*;
    use hole_bridge::disable_record::DisabledBy;
    let mut all = vec![
        NoAnswer::NotYet(ConnectionState::Stopped),
        NoAnswer::NoAccess(None),
        NoAnswer::Silent(ConnectionState::Stopped),
        NoAnswer::Unreachable(ServiceState::Unmanaged),
        NoAnswer::Unreachable(ServiceState::Unreadable),
    ];
    all.extend(
        [
            Running,
            Installed,
            Disabled(DisabledBy::InterruptedChange),
            Disabled(DisabledBy::Elsewhere),
            ChangeInProgress,
            NotInstalled,
        ]
        .map(|status| NoAnswer::Unreachable(ServiceState::Managed(status))),
    );
    all
}

#[skuld::test]
fn a_failed_connect_hides_no_reason_why_the_bridge_does_not_answer() {
    use crate::bridge_state::NoAnswer;
    // The host is fail-closed whatever this account can learn of the bridge: Retry and Disconnect stay offered.
    for why in every_no_answer() {
        let a = tray_actions(BridgeState::Unanswered(why), None, HostBlock::ConnectFailed, false);
        let status = match why {
            NoAnswer::NotYet(_) => "Blocked — connect failed",
            NoAnswer::NoAccess(_) | NoAnswer::Silent(_) | NoAnswer::Unreachable(_) => why.status_text(),
        };
        assert_eq!(a.status, status, "{why:?}");
        assert_eq!(a.action_id, ID_BLOCKED_RETRY, "{why:?}");
        assert!(a.show_disconnect, "{why:?}");
        assert_eq!(tray_tooltip(&a), format!("Hole: {status}"), "{why:?}");
    }
}

#[skuld::test]
fn a_transition_is_named_over_a_bridge_that_did_not_answer() {
    for why in every_no_answer() {
        for block in EVERY_BLOCK {
            for (own, status, action_id) in [
                (OwnChange::Connecting, "Connecting...", ID_DISCONNECT),
                (OwnChange::Disconnecting, "Disconnecting...", ID_CONNECT),
            ] {
                let a = tray_actions(BridgeState::Unanswered(why), Some(own), block, false);
                let case = format!("{why:?} block={block:?} {own:?}");
                assert_eq!(a.status, status, "{case}");
                assert_eq!(a.action_id, action_id, "{case}");
                assert!(!a.show_disconnect, "{case}");
            }
        }
    }
}

#[path = "tray_tests/click_tests.rs"]
mod click_tests;
#[path = "tray_tests/not_admitted_tests.rs"]
mod not_admitted_tests;
#[path = "tray_tests/public_status_tests.rs"]
mod public_status_tests;
#[path = "tray_tests/report_order_tests.rs"]
mod report_order_tests;
#[path = "tray_tests/silent_bridge_tests.rs"]
mod silent_bridge_tests;
#[path = "tray_tests/start_after_exit_tests.rs"]
mod start_after_exit_tests;
#[path = "tray_tests/stopped_service_tests.rs"]
mod stopped_service_tests;
#[path = "tray_tests/told_first_tests.rs"]
mod told_first_tests;
#[path = "tray_tests/unblock_advice_tests.rs"]
mod unblock_advice_tests;
