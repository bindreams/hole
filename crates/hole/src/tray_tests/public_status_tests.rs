//! What an account that the bridge does not admit sees of Hole, by what the service publishes for every account, and
//! what it can do through the administrator prompt.

use super::not_admitted_tests::{click, prompt_of, App, Click, Prompt};
use super::*;
use crate::bridge_client::SendFailureKind;
use crate::bridge_state::{NoAnswer, PublicReading, ServiceState, PERMISSION_REQUIRED};
use crate::elevation::elevation_tests::with_reply;
use crate::elevation::report::SendFailure;
use crate::elevation::ElevationRequest;
use crate::setup::BridgeInstallStatus;
use crate::state::state_tests::{
    noop_hook, poll_once, serve_router, standing, status_response, test_link, test_link_reading, test_socket_path,
    PublicPlace,
};
use crate::state::{OwnRequest, ProxyStateCell, ReqKind};
use hole_bridge::public_status::{PublicBlock, PublicConnection, PublicStatus, Publication};
use hole_common::edition::Edition;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use tokio::sync::{mpsc, Notify};
use tokio::task::LocalSet;

const CONNECT: &str = "Connect";
const DISCONNECT: &str = "Disconnect";
const LIFTS: &str = "Disconnect (lifts the block)";

const EVERY_PUBLIC_BLOCK: [PublicBlock; 3] = [PublicBlock::On, PublicBlock::Unknown, PublicBlock::Off];

const fn status(connection: PublicConnection, block: PublicBlock) -> PublicStatus {
    PublicStatus { connection, block }
}

/// The status line, and the items that act on the connection or the block.
fn shown(link: &BridgeLink) -> (&'static str, Vec<&'static str>) {
    let view = TrayView::of(&link.cell().snapshot());
    (view.acts.status, view.connection.iter().map(|item| item.text).collect())
}

fn offers_unblock(link: &BridgeLink) -> bool {
    shown(link).1.contains(&UNBLOCK_ITEM_LABEL)
}

// What is shown =======================================================================================================

#[skuld::test]
fn no_access_table() {
    use PublicConnection::{Connected, Connecting, Disconnected, Disconnecting};
    // (the connection, the status line, the icon, the menu without a block and over one, the dashboard's state). What is
    // under way may bring a block: this account does not know that Lockdown is off.
    type Row<'a> = (PublicConnection, &'a str, bool, &'a [&'a str], &'a [&'a str], &'a str);
    #[rustfmt::skip]
    let table: [Row; 4] = [
        (Connected, "Connected", true, &[DISCONNECT], &[DISCONNECT, UNBLOCK_ITEM_LABEL], "connected"),
        (Connecting, "Connecting...", false, &[DISCONNECT, UNBLOCK_ITEM_LABEL], &[DISCONNECT, UNBLOCK_ITEM_LABEL], "connecting"),
        (Disconnecting, "Disconnecting...", false, &[CONNECT, UNBLOCK_ITEM_LABEL], &[CONNECT, UNBLOCK_ITEM_LABEL], "disconnecting"),
        (Disconnected, "Disconnected", false, &[CONNECT], &[CONNECT, LIFTS, UNBLOCK_ITEM_LABEL], "stopped"),
    ];
    let mut rows = Vec::new();
    for (reading, items) in [
        (PublicReading::NothingCurrent, vec![CONNECT]),
        (PublicReading::OnlyOld, vec![CONNECT, UNBLOCK_ITEM_LABEL]),
    ] {
        let status = "No access to the bridge";
        rows.push((reading, status, false, items, "stopped", Some(status), false));
    }
    for (connection, line, icon, open, blocked, state) in table {
        for block in EVERY_PUBLIC_BLOCK {
            let is_blocked = block != PublicBlock::Off;
            let items = if is_blocked { blocked } else { open };
            let published = status(connection, block);
            rows.push((
                PublicReading::Current(published),
                line,
                icon,
                items.to_vec(),
                state,
                None,
                is_blocked,
            ));
        }
    }
    for (reading, line, icon, items, state, notice, lifts) in rows {
        let cell = ProxyStateCell::new();
        cell.commit_refused(reading);
        let snap = cell.snapshot();

        let view = TrayView::of(&snap);
        assert_eq!(view.acts.status, line, "{reading:?}");
        assert_eq!(tray_tooltip(&view.acts), format!("Hole: {line}"), "{reading:?}");
        assert_eq!(snap.running(), icon, "{reading:?}");
        let actual: Vec<_> = view.connection.iter().map(|item| item.text).collect();
        assert_eq!(actual, items, "{reading:?}");
        assert_eq!(view.lockdown.text, "Lockdown: Unknown", "{reading:?}");

        let dashboard = serde_json::to_value(&snap).unwrap();
        assert_eq!(dashboard["state"], state, "{reading:?}");
        assert_eq!(dashboard["bridge_notice"], serde_json::json!(notice), "{reading:?}");
        assert_eq!(dashboard["bridge_answers"], false, "{reading:?}");
        assert_eq!(dashboard["disconnect_lifts_block"], lifts, "{reading:?}");
        assert_eq!(dashboard["may_still_run"], false, "{reading:?}");
        assert_eq!(
            snap.bridge.missing_settings_notice(),
            PERMISSION_REQUIRED,
            "{reading:?}"
        );
    }
}

/// Each publication is shown at the next refused Status, and none of them is a breakdown. A connection that is tried
/// again is published as `connecting`.
#[skuld::test]
async fn a_refused_account_sees_what_another_account_does() {
    use PublicConnection::{Connected, Connecting, Disconnected, Disconnecting};
    let (app, _prompts, _bridge) = App::refused().await;
    app.poll().await;
    assert_eq!(shown(&app.link).0, "No access to the bridge");
    let does = [
        (Connecting, "Connecting..."),
        (Connected, "Connected"),
        (Connecting, "Connecting..."),
        (Connected, "Connected"),
        (Disconnecting, "Disconnecting..."),
        (Disconnected, "Disconnected"),
        (Connected, "Connected"),
        (Disconnected, "Disconnected"),
    ];
    for (i, (connection, line)) in does.into_iter().enumerate() {
        app.place
            .publish(&format!("e{i}"), status(connection, PublicBlock::Off));
        app.poll().await;
        assert_eq!(shown(&app.link).0, line, "{i}");
        assert_eq!(app.link.cell().snapshot().breakdown, None, "{i}");
    }
    app.place.clear();
    app.poll().await;
    assert_eq!(shown(&app.link), ("No access to the bridge", vec![CONNECT]));
    assert_eq!(app.link.cell().snapshot().breakdown, None);
}

#[skuld::test]
async fn an_account_with_access_never_reads_the_public_status() {
    let path = test_socket_path("never-reads");
    let answer = || async { axum::Json(status_response(ConnectionState::Connected)) };
    let router = axum::Router::new().route(hole_common::protocol::ROUTE_STATUS, axum::routing::get(answer));
    let _bridge = serve_router(&path, router).await;
    let nobody = test_socket_path("never-reads-nobody");
    for (path, line) in [(path, "Connected"), (nobody, "Bridge stopped")] {
        let link = test_link_reading(path, Arc::new(|| panic!("nobody was refused")));
        let _ = link.send(PlainRequest::Status).await;
        assert_eq!(shown(&link).0, line);
    }
}

#[skuld::test]
fn a_published_block_goes_before_a_remembered_one_and_is_remembered() {
    // (what the bridge told this account before it refused it: a standing block, that of a failed connect)
    let remembered = [
        None,
        Some((CoverPresence::Absent, false)),
        Some((CoverPresence::Live, false)),
        Some((CoverPresence::Absent, true)),
    ];
    for told in remembered {
        let cell = ProxyStateCell::new();
        if let Some((cover, connect_failed)) = told {
            cell.commit_status(ConnectionState::Stopped, None, true, standing(cover), connect_failed);
        }
        for (block, expected) in [
            (PublicBlock::On, HostBlock::KillSwitch),
            (PublicBlock::Unknown, HostBlock::KillSwitch),
            (PublicBlock::Off, HostBlock::Open),
        ] {
            cell.commit_refused(PublicReading::Current(status(PublicConnection::Disconnected, block)));
            assert_eq!(cell.snapshot().block(), expected, "{told:?}, {block:?}");
            cell.commit_refused(PublicReading::NothingCurrent);
            let is_remembered = cell.snapshot().block().escapes().unblock;
            assert_eq!(is_remembered, block != PublicBlock::Off, "{told:?}, {block:?}");
        }
    }
}

// What comes after an action of its own ===============================================================================

/// What the service had published before the action, what the person does, and what its answer shows.
struct Action {
    click: Click,
    before: PublicStatus,
    answered: &'static str,
}

const ACTIONS: [Action; 3] = [
    Action {
        click: Click::Connect,
        before: status(PublicConnection::Disconnected, PublicBlock::On),
        answered: "Connected",
    },
    Action {
        click: Click::Disconnect,
        before: status(PublicConnection::Connected, PublicBlock::On),
        answered: "Disconnected",
    },
    // It says nothing of the connection.
    Action {
        click: Click::Unblock,
        before: status(PublicConnection::Connected, PublicBlock::On),
        answered: "Connected",
    },
];

impl Action {
    /// Clicks, and lets the administrator do it. Its answer supersedes the edition "old", which is published.
    async fn carry_out(&self, app: &Rc<App>, prompts: &mut mpsc::UnboundedReceiver<Prompt>) {
        app.place.publish("old", self.before);
        app.poll().await;
        *app.superseded.borrow_mut() = vec!["older".parse().unwrap(), "old".parse().unwrap()];
        let mut clicked = click(app, self.click);
        drop(prompt_of(&mut clicked, prompts).await.allow().await);
        clicked.await.unwrap();
    }

    #[track_caller]
    fn assert_answer_is_shown(&self, link: &BridgeLink, when: &str) {
        let (line, _) = shown(link);
        assert_eq!(line, self.answered, "{:?}, {when}", self.click);
        if self.click == Click::Unblock {
            assert!(!offers_unblock(link), "{when}: the block is lifted");
        }
    }
}

/// The Status after an elevated action is refused. The action's result stays, whether the next publication comes at
/// once, late or never.
#[skuld::test]
async fn an_own_action_is_not_covered_by_what_came_before_it() {
    let run = async {
        for action in ACTIONS {
            let (app, mut prompts, _bridge) = App::refused().await;
            action.carry_out(&app, &mut prompts).await;
            action.assert_answer_is_shown(&app.link, "with the answer");
            for poll in ["at the Status after it", "at the next", "at the one after that"] {
                app.poll().await;
                action.assert_answer_is_shown(&app.link, poll);
            }

            // It says what the old one said, and is newer than the answer.
            app.place.publish("next", action.before);
            app.poll().await;
            let (line, items) = shown(&app.link);
            let before = match action.before.connection {
                PublicConnection::Disconnected => "Disconnected",
                _ => "Connected",
            };
            assert_eq!(line, before, "{:?}", action.click);
            assert!(items.contains(&UNBLOCK_ITEM_LABEL), "{:?}", action.click);

            let (app, mut prompts, _bridge) = App::refused().await;
            action.carry_out(&app, &mut prompts).await;
            app.place.clear();
            app.poll().await;
            assert_eq!(shown(&app.link).0, "No access to the bridge", "{:?}", action.click);
            // The service was still making it when it answered.
            app.place.publish("old", action.before);
            app.poll().await;
            assert_eq!(shown(&app.link).0, "No access to the bridge", "{:?}", action.click);
            app.place.publish("next", action.before);
            app.poll().await;
            assert_eq!(shown(&app.link).0, before, "{:?}", action.click);
        }
    };
    LocalSet::new().run_until(run).await;
}

/// The person lifts the block while the bridge is not known to answer. What was published before that is no reason to offer
/// it again, and neither is nothing.
#[skuld::test]
async fn a_block_that_the_person_has_lifted_is_not_offered_again_because_of_an_old_line() {
    let run = async {
        let [.., unblock] = ACTIONS;
        for is_silent in [false, true] {
            let (app, mut prompts, _bridge) = App::refused().await;
            app.place.publish("old", unblock.before);
            app.poll().await;
            app.place.clear();
            app.poll().await;
            if is_silent {
                app.link.cell().commit_silent();
            }
            assert!(offers_unblock(&app.link), "silent: {is_silent}");

            *app.superseded.borrow_mut() = vec!["old".parse().unwrap()];
            let mut clicked = click(&app, Click::Unblock);
            drop(prompt_of(&mut clicked, &mut prompts).await.allow().await);
            clicked.await.unwrap();
            for line in ["old", "none", "old"] {
                app.place.clear();
                if line == "old" {
                    app.place.publish("old", unblock.before);
                }
                app.poll().await;
                let expected = ("No access to the bridge", vec![CONNECT]);
                assert_eq!(shown(&app.link), expected, "{line}, silent: {is_silent}");
            }

            app.place.publish("next", unblock.before);
            app.poll().await;
            assert!(
                offers_unblock(&app.link),
                "silent: {is_silent}: another account has turned it on"
            );
        }
    };
    LocalSet::new().run_until(run).await;
}

/// How a bridge stops answering an account that it refused.
#[derive(Debug, Clone, Copy)]
enum Fate {
    Silent,
    Unreachable,
    Stopped,
}

/// Another account can turn Lockdown on after an Unblock of this one, which is not told.
#[skuld::test]
async fn an_elevated_unblock_hides_no_later_block() {
    let run = async {
        for fate in [Fate::Silent, Fate::Unreachable, Fate::Stopped] {
            // Whether the app reads the later block before the bridge stops answering.
            for is_read in [true, false] {
                let (app, mut prompts, bridge) = App::refused().await;
                let [.., unblock] = ACTIONS;
                unblock.carry_out(&app, &mut prompts).await;
                app.place
                    .publish("next", status(PublicConnection::Connected, PublicBlock::On));
                if is_read {
                    app.poll().await;
                    assert!(offers_unblock(&app.link), "{fate:?}");
                }

                match fate {
                    Fate::Silent => app.link.cell().commit_silent(),
                    Fate::Unreachable | Fate::Stopped => {
                        bridge.abort();
                        assert!(bridge.await.unwrap_err().is_cancelled());
                        let gone = Err(crate::state::state_tests::transport_err());
                        crate::state::state_tests::record_all(&app.link, None, vec![(ReqKind::Status, gone)]).await;
                    }
                }
                if let Fate::Unreachable = fate {
                    let running = ServiceState::Managed(BridgeInstallStatus::Running);
                    app.link.cell().commit_unanswered(running);
                }

                let case = format!("{fate:?}, read: {is_read}, {:?}", shown(&app.link));
                assert!(offers_unblock(&app.link), "{case}");
                let lockdown = TrayView::of(&app.link.cell().snapshot()).lockdown;
                assert_eq!(lockdown.text, "Lockdown: Unknown", "{case}");
            }
        }
    };
    LocalSet::new().run_until(run).await;
}

/// What the bridge told an account of Lockdown while it admitted it is not known to hold once it does not.
#[skuld::test]
async fn an_account_that_lost_its_access_is_shown_no_setting_of_lockdown() {
    for enabled in [false, true] {
        let (app, _prompts, _bridge) = App::refused().await;
        let cell = app.link.cell();
        let cover = standing(CoverPresence::Absent);
        cell.commit_status(ConnectionState::Connected, None, enabled, cover, false);
        app.poll().await;
        let lockdown = TrayView::of(&cell.snapshot()).lockdown;
        assert_eq!(
            (lockdown.text, lockdown.clickable),
            ("Lockdown: Unknown", false),
            "{enabled}"
        );
    }
}

/// The connect installs the block of Lockdown before it ends, and what is published can say "no block" until then.
#[skuld::test]
async fn a_connect_under_way_of_a_refused_account_offers_unblock_over_a_published_block_of_none() {
    let run = async {
        // What the bridge told of Lockdown before it refused this account.
        for told in [None, Some(false), Some(true)] {
            let (app, mut prompts, _bridge) = App::refused().await;
            if let Some(enabled) = told {
                let cover = standing(CoverPresence::Absent);
                app.link
                    .cell()
                    .commit_status(ConnectionState::Stopped, None, enabled, cover, false);
            }
            app.place
                .publish("e", status(PublicConnection::Disconnected, PublicBlock::Off));
            app.poll().await;
            assert_eq!(shown(&app.link), ("Disconnected", vec![CONNECT]), "{told:?}");

            let mut clicked = click(&app, Click::Connect);
            let helper = prompt_of(&mut clicked, &mut prompts).await.allow().await;
            let under_way = shown(&app.link);
            drop(helper);
            clicked.await.unwrap();

            let expected = ("Connecting...", vec![DISCONNECT, UNBLOCK_ITEM_LABEL]);
            assert_eq!(under_way, expected, "{told:?}");
        }
    };
    LocalSet::new().run_until(run).await;
}

#[skuld::test]
fn a_connect_under_way_offers_no_unblock_while_lockdown_is_known_to_be_off() {
    let cell = ProxyStateCell::new();
    let cover = standing(CoverPresence::Absent);
    cell.commit_status(ConnectionState::Stopped, None, false, cover, false);
    cell.commit_refused(PublicReading::Current(status(
        PublicConnection::Disconnected,
        PublicBlock::Off,
    )));
    cell.show_own_request(Some(OwnRequest::Connect), None);
    let view = TrayView::of(&cell.snapshot());
    let items: Vec<_> = view.connection.iter().map(|item| item.text).collect();
    assert_eq!((view.acts.status, items), ("Connecting...", vec![DISCONNECT]));
}

/// The bridge refuses this account right after it has answered it.
#[skuld::test]
async fn an_answer_to_the_account_itself_is_not_covered_by_what_came_before_it() {
    use axum::routing::post;
    use hole_common::protocol::{
        EmptyResponse, ROUTE_LOCKDOWN, ROUTE_START, ROUTE_STOP, ROUTE_UNBLOCK, SUPERSEDED_HEADER,
    };
    #[derive(Debug, Clone, Copy)]
    enum Own {
        Connect,
        Disconnect,
        Unblock,
        LockdownOff,
    }
    // (the request, the connection before it, what is shown after it)
    let table = [
        (Own::Connect, PublicConnection::Disconnected, "Connected"),
        (Own::Disconnect, PublicConnection::Connected, "Disconnected"),
        // These say nothing of the connection, so they leave nothing to keep.
        (Own::Unblock, PublicConnection::Connected, "Checking status..."),
        (Own::LockdownOff, PublicConnection::Connected, "Checking status..."),
    ];
    for (own, before, answered) in table {
        let path = test_socket_path(&format!("own-{own:?}"));
        let named = || async { ([(SUPERSEDED_HEADER, "older,old")], axum::Json(EmptyResponse {})) };
        let router = axum::Router::new()
            .route(ROUTE_START, post(named))
            .route(ROUTE_STOP, post(named))
            .route(ROUTE_UNBLOCK, post(named))
            .route(ROUTE_LOCKDOWN, post(named));
        let _bridge = serve_router(&path, router).await;
        let place = Arc::new(PublicPlace::default());
        let link = test_link_reading(path.clone(), place.reader());
        let before = status(before, PublicBlock::On);
        place.publish("old", before);

        let answer = match own {
            Own::Connect => {
                let mut asked = link.asks().ask(Ask::Connect);
                let answer = link.send_asked(&mut asked).await;
                asked.settle();
                answer
            }
            Own::Disconnect => link.stop(&[]).await,
            Own::Unblock => link.unblock(&link.asks().ask_unblock().request().unwrap()).await,
            Own::LockdownOff => link.send_asked(&mut link.asks().ask(Ask::LockdownOff)).await,
        };
        assert!(matches!(answer, Ok(BridgeResponse::Ack)), "{own:?}: {answer:?}");
        assert_eq!(shown(&link).0, answered, "{own:?}");
        crate::state::state_tests::admit(&path, false);
        for poll in 0..2 {
            let refused = link.send(PlainRequest::Status).await;
            assert!(
                matches!(refused, Err(ClientError::PermissionDenied)),
                "{own:?}: {refused:?}"
            );
            let kept = match answered {
                "Checking status..." => "No access to the bridge",
                told => told,
            };
            assert_eq!(shown(&link).0, kept, "{own:?}, poll {poll}");
        }

        place.publish("next", before);
        let _refused = link.send(PlainRequest::Status).await;
        let newest = BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::Current(before)));
        assert_eq!(link.cell().snapshot().bridge, newest, "{own:?}");
    }
}

/// The figures, the dots and the settings of a dashboard are the bridge's answers to this account, which an
/// administrator's are not.
#[skuld::test]
async fn the_answer_to_a_helper_is_no_answer_to_this_account() {
    let run = async {
        for action in ACTIONS {
            let (app, mut prompts, _bridge) = App::refused().await;
            action.carry_out(&app, &mut prompts).await;
            action.assert_answer_is_shown(&app.link, "with the answer");
            for when in ["with the answer", "at the Status after it"] {
                let snap = app.link.cell().snapshot();
                let settings = snap.bridge.missing_settings_notice();
                assert_eq!(settings, PERMISSION_REQUIRED, "{:?}, {when}", action.click);
                let dashboard = serde_json::to_value(snap).unwrap();
                assert_eq!(dashboard["bridge_answers"], false, "{:?}, {when}", action.click);
                app.poll().await;
            }
        }
    };
    LocalSet::new().run_until(run).await;
}

/// Any request shows whether the bridge answers this account.
#[skuld::test]
async fn the_bridge_answers_an_account_from_its_answer_to_the_next_refusal() {
    let path = test_socket_path("answered");
    let answer = || async { axum::Json(status_response(ConnectionState::Connected)) };
    let router = axum::Router::new().route(hole_common::protocol::ROUTE_STATUS, axum::routing::get(answer));
    let _bridge = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    for kind in [ReqKind::Status, ReqKind::Other] {
        link.send(PlainRequest::Status).await.unwrap();
        assert!(link.cell().snapshot().bridge.answers_this_account(), "before {kind:?}");
        let refused = Err(ClientError::PermissionDenied);
        crate::state::state_tests::record_all(&link, None, vec![(kind, refused)]).await;
        assert!(!link.cell().snapshot().bridge.answers_this_account(), "after {kind:?}");
    }
}

#[skuld::test]
async fn a_newer_state_is_shown_as_soon_as_the_helper_ends() {
    let run = async {
        for action in ACTIONS {
            let (app, mut prompts, _bridge) = App::refused().await;
            app.place.publish("old", action.before);
            app.poll().await;
            *app.superseded.borrow_mut() = vec!["old".parse().unwrap()];
            let mut clicked = click(&app, action.click);
            let helper = prompt_of(&mut clicked, &mut prompts).await.allow().await;
            let newest = status(PublicConnection::Disconnecting, PublicBlock::Off);
            app.place.publish("new", newest);
            drop(helper);
            clicked.await.unwrap();

            app.poll().await;

            assert_eq!(
                shown(&app.link),
                ("Disconnecting...", vec![CONNECT, UNBLOCK_ITEM_LABEL]),
                "{:?}",
                action.click
            );
        }
    };
    LocalSet::new().run_until(run).await;
}

/// The reading found what was published before the one that the answer names.
#[skuld::test]
async fn a_reading_begun_before_an_elevated_answer_is_dropped() {
    for is_settled in [false, true] {
        let (begun_tx, mut begun) = mpsc::unbounded_channel();
        let (release, held) = std::sync::mpsc::channel::<Publication>();
        let held = Mutex::new(held);
        let reader = move || {
            begun_tx.send(()).unwrap();
            Some(held.lock().unwrap().recv().unwrap())
        };
        let path = test_socket_path(&format!("reading-{is_settled}"));
        let _bridge = serve_router(&path, axum::Router::new()).await;
        crate::state::state_tests::admit(&path, false);
        let link = test_link_reading(path, Arc::new(reader));
        let mut status_sent = Box::pin(link.send(PlainRequest::Status));
        tokio::select! {
            biased;
            begun = begun.recv() => begun.unwrap(),
            refused = status_sent.as_mut() => panic!("nothing was read: {refused:?}"),
        }
        let began = link.begin_elevated_run();
        let superseded: Vec<Edition> = vec!["named".parse().unwrap()];
        match is_settled {
            false => link.supersede(began, superseded),
            true => {
                let run = ElevationResult::Answered {
                    reply: StopReply::Stopped,
                    superseded,
                };
                let settle = |reply| settle_elevated_stop(&link, reply, &|| {});
                let settled = settle_elevated_run(&link, began, run, settle);
                assert_eq!(settled, Ok(ToggleOutcome::Stopped));
            }
        }
        let found = Publication {
            status: status(PublicConnection::Connected, PublicBlock::On),
            edition: "before-that".parse().unwrap(),
        };
        release.send(found).unwrap();

        let refused = status_sent.await;

        assert!(matches!(refused, Err(ClientError::PermissionDenied)), "{refused:?}");
        let expected = if is_settled {
            "Disconnected"
        } else {
            "Checking status..."
        };
        assert_eq!(shown(&link).0, expected);
    }
}

/// The bridge's reply says that nothing has become of it, so what is published stays.
#[skuld::test]
fn an_elevated_request_that_fails_leaves_what_is_published() {
    let published = status(PublicConnection::Connected, PublicBlock::On);
    type Settle = fn(&BridgeLink);
    let fail: [(&str, Settle); 3] = [
        ("connect", |link| {
            let asked = link.asks().ask(Ask::Connect);
            let began = link.begin_elevated_run();
            let run = with_reply(StartReply::Concurrent);
            let settle = |reply| settle_elevated_start(link, began, &asked, reply, &|| {});
            assert!(settle_elevated_run(link, began, run, settle).is_err());
        }),
        ("disconnect", |link| {
            let message = "m".to_owned();
            let run = with_reply(StopReply::Error(StopError::Failed { message }));
            let settle = |reply| settle_elevated_stop(link, reply, &|| {});
            assert!(settle_elevated_run(link, link.begin_elevated_run(), run, settle).is_err());
        }),
        ("unblock", |link| {
            link.unblock_answered_to_elevated_run(BridgeResponse::Error { message: "m".into() });
        }),
    ];
    for (name, settle) in fail {
        let link = test_link(test_socket_path("failed-elevated"), noop_hook());
        link.cell().commit_refused(PublicReading::Current(published));
        settle(&link);
        let bridge = link.cell().snapshot().bridge;
        assert_eq!(
            bridge,
            BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::Current(published))),
            "{name}"
        );
    }
}

// The administrator prompt ============================================================================================

/// What is published is no permission: each action asks, and a declined one changes nothing.
#[skuld::test]
async fn each_action_of_a_refused_account_asks_again() {
    let run = async {
        let (app, mut prompts, _bridge) = App::refused().await;
        app.place
            .publish("first", status(PublicConnection::Connected, PublicBlock::On));
        app.poll().await;
        let published = shown(&app.link);
        let mut prompted = Vec::new();
        for next in [Click::Disconnect, Click::Connect, Click::Unblock] {
            let mut clicked = click(&app, next);
            let prompt = prompt_of(&mut clicked, &mut prompts).await;
            prompted.push(prompt.what.clone());
            drop(prompt);
            clicked.await.unwrap();
            app.poll().await;
            assert_eq!(shown(&app.link), published, "{next:?}");
        }
        assert_eq!(prompted, ["disconnect", "connect", "unblock"]);
        assert!(prompts.try_recv().is_err());
    };
    LocalSet::new().run_until(run).await;
}

/// How the elevated run of an Unblock ends.
type Ends = fn() -> ElevationResult<UnblockReply>;

/// An Unblock that the bridge refuses. What the person is told of it, and whether the block is still shown.
/// `is_advised`: the bound is over while the helper runs.
async fn refused_unblock(externally_supervised: bool, is_advised: bool, ends: Ends) -> (Vec<String>, bool) {
    let (app, _prompts, _bridge) = App::refused().await;
    app.place
        .publish("first", status(PublicConnection::Disconnected, PublicBlock::On));
    app.poll().await;
    assert!(offers_unblock(&app.link));
    let told = Mutex::new(Vec::new());
    let helper_runs = Cell::new(false);
    let elevate = async |unblock: ElevatedUnblock<'_>| {
        assert!(!externally_supervised, "{unblock:?}");
        if is_advised {
            helper_runs.set(true);
            unblock.waits_for_the_person(false);
            tokio::task::yield_now().await;
        }
        ends()
    };
    let bound = || {
        let is_over = helper_runs.get();
        async move {
            if !is_over {
                std::future::pending::<()>().await;
            }
        }
    };
    let tell = |text, _told| told.lock().unwrap().push(text);
    let asked = app.link.asks().ask_unblock();
    unblock_telling(&app.link, asked, externally_supervised, bound, elevate, tell).await;
    (told.into_inner().unwrap(), offers_unblock(&app.link))
}

/// What the person is told when `why` is the reason that the block was not lifted.
fn still_blocked(why: &str) -> String {
    unblock_text(&format!("{why}\n\nThe network may still be blocked."))
}

fn not_reached() -> ElevationResult<UnblockReply> {
    ElevationResult::Failed(SendFailure {
        kind: SendFailureKind::NotReached,
        detail: "m".into(),
    })
}

/// How the run ends, what the person is told then, and whether they are told it too if they have been told before that no
/// answer had come.
fn every_end() -> [(Ends, Option<String>, bool); 7] {
    use crate::elevation::{GRANT_FAILED_MESSAGE, LAUNCH_FAILURE_MESSAGE, SILENT_MESSAGE};
    let blocked = |why| Some(still_blocked(why));
    [
        (|| with_reply(UnblockReply::Unblocked), None, false),
        (
            || with_reply(UnblockReply::Failed("its words".into())),
            Some("its words".into()),
            true,
        ),
        (|| ElevationResult::Cancelled, blocked("Elevation was cancelled."), true),
        (|| ElevationResult::LaunchFailure, blocked(LAUNCH_FAILURE_MESSAGE), true),
        (|| ElevationResult::GrantFailed, blocked(GRANT_FAILED_MESSAGE), true),
        (|| ElevationResult::Silent, blocked(SILENT_MESSAGE), false),
        (not_reached, blocked("Failed to connect to bridge: m"), false),
    ]
}

#[skuld::test]
async fn a_refused_unblock_goes_through_the_prompt() {
    let mut wrong = Vec::new();
    for is_advised in [false, true] {
        for (ends, text, is_news) in every_end() {
            let is_lifted = text.is_none();
            let text = text.filter(|_| is_news || !is_advised);
            let advice = is_advised.then(|| unblock_text(NO_ANSWER_YET));
            let expected: Vec<_> = advice.into_iter().chain(text).collect();
            let (told, is_blocked) = refused_unblock(false, is_advised, ends).await;
            if told != expected || is_blocked == is_lifted {
                wrong.push(format!(
                    "{:?}, advised: {is_advised}, blocked: {is_blocked}: {told:#?}",
                    ends()
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    let (told, is_blocked) = refused_unblock(true, false, || unreachable!()).await;
    let expected = vec![still_blocked(&external_bridge_denied_toast())];
    assert_eq!((told, is_blocked), (expected, true));
}

/// The bound of the app's own Unblock can end before the bridge refuses it. The advice is not given again once the helper
/// runs. Windows only: on a Mac a connect is refused at once.
#[cfg(windows)]
#[skuld::test]
fn the_advice_given_before_the_refusal_is_not_given_again() {
    // A connect runs on a blocking thread, and the only one is taken.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        for (ends, text, is_news) in every_end() {
            let (app, _prompts, _bridge) = App::refused().await;
            let (release, held) = std::sync::mpsc::channel::<()>();
            let taken = tokio::task::spawn_blocking(move || held.recv());
            let elevate = async |unblock: ElevatedUnblock<'_>| {
                unblock.waits_for_the_person(false);
                tokio::task::yield_now().await;
                ends()
            };
            let tell = |text, _told| app.told.borrow_mut().push(text);
            let asked = app.link.asks().ask_unblock();
            let bound = || std::future::ready(());
            let mut unblock = Box::pin(unblock_telling(&app.link, asked, false, bound, elevate, tell));
            assert!(poll_once(unblock.as_mut()).is_pending());
            let before = app.told.take();
            release.send(()).unwrap();
            taken.await.unwrap().unwrap();

            unblock.await;

            assert_eq!(before, [unblock_text(NO_ANSWER_YET)]);
            let expected: Vec<_> = text.filter(|_| is_news).into_iter().collect();
            assert_eq!(app.told.take(), expected, "{:?}", ends());
        }
    });
}

/// The person may leave the prompt open for long. That is no silence of the bridge.
#[skuld::test]
async fn the_advice_waits_for_the_helper() {
    let (app, mut prompts, _bridge) = App::refused().await;
    let (bounds, over) = (Cell::new(0), Notify::new());
    let bound = || {
        bounds.set(bounds.get() + 1);
        over.notified()
    };
    let asked = app.link.asks().ask_unblock();
    let mut unblock = Box::pin(app.unblock(asked, UnblockReply::Unblocked, bound));
    let prompt = tokio::select! {
        biased;
        () = unblock.as_mut() => panic!("{:?}", app.told),
        prompt = prompts.recv() => prompt.unwrap(),
    };
    let asked_before = bounds.get();
    assert!(poll_once(unblock.as_mut()).is_pending());
    // That of the app's own Unblock, which the bridge refused.
    assert!(asked_before <= 1 && bounds.get() == asked_before, "{bounds:?}");

    let helper = tokio::select! {
        biased;
        () = unblock.as_mut() => panic!("{:?}", app.told),
        helper = prompt.allow() => helper,
    };
    over.notify_one();
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(unblock.as_mut(), cx).is_pending());
        match app.told.borrow().is_empty() {
            true => std::task::Poll::Pending,
            false => std::task::Poll::Ready(()),
        }
    })
    .await;
    assert_eq!(app.told.take(), [unblock_text(NO_ANSWER_YET)]);

    drop(helper);
    unblock.await;
    assert!(app.told.borrow().is_empty(), "a late answer that it is done is no news");
}

#[skuld::test]
fn the_answer_to_an_elevated_unblock_lifts_the_published_block() {
    let place = Arc::new(PublicPlace::default());
    let link = test_link_reading(test_socket_path("lifted"), place.reader());
    for connection in [PublicConnection::Connected, PublicConnection::Disconnected] {
        for block in EVERY_PUBLIC_BLOCK {
            link.cell()
                .commit_refused(PublicReading::Current(status(connection, block)));
            link.unblock_answered_to_elevated_run(BridgeResponse::Ack);
            let lifted = status(connection, PublicBlock::Off);
            assert_eq!(
                link.cell().snapshot().bridge,
                BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::Current(lifted)))
            );
        }
    }
}
