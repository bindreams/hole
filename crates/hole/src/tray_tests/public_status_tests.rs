//! What an account that the bridge does not admit sees of Hole, by what the service publishes for every account, and
//! what it can do through the administrator prompt.

use super::not_admitted_tests::{click, prompt_of, App, Click, Prompt};
use super::*;
use crate::bridge_state::{NoAnswer, PERMISSION_REQUIRED};
use crate::elevation::elevation_tests::with_reply;
use crate::elevation::report::SendFailure;
use crate::state::state_tests::{
    noop_hook, poll_once, serve_router, standing, status_response, test_link, test_link_reading, test_socket_path,
    PublicPlace,
};
use crate::state::ProxyStateCell;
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
    // (the connection, the status line, the icon, the menu without a block and over one, the dashboard's state)
    type Row<'a> = (PublicConnection, &'a str, bool, &'a [&'a str], &'a [&'a str], &'a str);
    #[rustfmt::skip]
    let table: [Row; 4] = [
        (Connected, "Connected", true, &[DISCONNECT], &[DISCONNECT, UNBLOCK_ITEM_LABEL], "connected"),
        (Connecting, "Connecting...", false, &[DISCONNECT], &[DISCONNECT, UNBLOCK_ITEM_LABEL], "connecting"),
        (Disconnecting, "Disconnecting...", false, &[CONNECT], &[CONNECT, UNBLOCK_ITEM_LABEL], "disconnecting"),
        (Disconnected, "Disconnected", false, &[CONNECT], &[CONNECT, LIFTS, UNBLOCK_ITEM_LABEL], "stopped"),
    ];
    let mut rows = vec![(
        None,
        "No access to the bridge",
        false,
        vec![CONNECT],
        "stopped",
        Some("No access to the bridge"),
        false,
    )];
    for (connection, line, icon, open, blocked, state) in table {
        for block in EVERY_PUBLIC_BLOCK {
            let is_blocked = block != PublicBlock::Off;
            let items = if is_blocked { blocked } else { open };
            let published = Some(status(connection, block));
            rows.push((published, line, icon, items.to_vec(), state, None, is_blocked));
        }
    }
    for (published, line, icon, items, state, notice, lifts) in rows {
        let cell = ProxyStateCell::new();
        cell.commit_refused(published);
        let snap = cell.snapshot();

        let view = TrayView::of(&snap);
        assert_eq!(view.acts.status, line, "{published:?}");
        assert_eq!(tray_tooltip(&view.acts), format!("Hole: {line}"), "{published:?}");
        assert_eq!(snap.running(), icon, "{published:?}");
        let actual: Vec<_> = view.connection.iter().map(|item| item.text).collect();
        assert_eq!(actual, items, "{published:?}");
        assert_eq!(view.lockdown.text, "Lockdown: Unknown", "{published:?}");

        let dashboard = serde_json::to_value(&snap).unwrap();
        assert_eq!(dashboard["state"], state, "{published:?}");
        assert_eq!(dashboard["bridge_notice"], serde_json::json!(notice), "{published:?}");
        assert_eq!(dashboard["disconnect_lifts_block"], lifts, "{published:?}");
        assert_eq!(dashboard["may_still_run"], false, "{published:?}");
        assert_eq!(
            snap.bridge.missing_settings_notice(),
            PERMISSION_REQUIRED,
            "{published:?}"
        );
    }
}

/// A connection that is tried again is published as one that is being made.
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
fn a_published_block_goes_before_a_remembered_one() {
    // (what the bridge told this account before it refused it: a standing block, that of a failed connect)
    let remembered = [
        (None, None),
        (Some((CoverPresence::Absent, false)), Some(HostBlock::Open)),
        (Some((CoverPresence::Live, false)), Some(HostBlock::KillSwitch)),
        (Some((CoverPresence::Absent, true)), Some(HostBlock::ConnectFailed)),
    ];
    for (told, before) in remembered {
        let cell = ProxyStateCell::new();
        if let Some((cover, connect_failed)) = told {
            cell.commit_status(ConnectionState::Stopped, None, false, standing(cover), connect_failed);
        }
        for (block, expected) in [
            (PublicBlock::On, HostBlock::KillSwitch),
            (PublicBlock::Unknown, HostBlock::KillSwitch),
            (PublicBlock::Off, HostBlock::Open),
        ] {
            cell.commit_refused(Some(status(PublicConnection::Disconnected, block)));
            assert_eq!(cell.snapshot().block(), expected, "{told:?}, {block:?}");
        }
        cell.commit_refused(None);
        assert_eq!(cell.snapshot().block(), before.unwrap_or(HostBlock::Open), "{told:?}");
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

/// The Status after an elevated Connect or Disconnect is refused. The result stays, whether the next publication comes
/// at once, late or never.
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
            // What had been superseded is forgotten with it.
            app.place.publish("old", action.before);
            app.poll().await;
            assert_eq!(shown(&app.link).0, before, "{:?}", action.click);
        }
    };
    LocalSet::new().run_until(run).await;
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
                ("Disconnecting...", vec![CONNECT]),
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
        let superseded: Vec<Edition> = vec!["named".parse().unwrap()];
        match is_settled {
            false => link.supersede(superseded),
            true => {
                let run = ElevationResult::Answered {
                    reply: StopReply::Stopped,
                    superseded,
                };
                let settled = settle_elevated_run(&link, run, |reply| settle_elevated_stop(&link, reply, &|| {}));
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
            assert!(settle_elevated_run(link, run, settle).is_err());
        }),
        ("disconnect", |link| {
            let message = "m".to_owned();
            let run = with_reply(StopReply::Error(StopError::Failed { message }));
            assert!(settle_elevated_run(link, run, |reply| settle_elevated_stop(link, reply, &|| {})).is_err());
        }),
        ("unblock", |link| {
            link.unblock_answered_to_elevated_run(BridgeResponse::Error { message: "m".into() });
        }),
    ];
    for (name, settle) in fail {
        let link = test_link(test_socket_path("failed-elevated"), noop_hook());
        link.cell().commit_refused(Some(published));
        settle(&link);
        let bridge = link.cell().snapshot().bridge;
        assert_eq!(
            bridge,
            BridgeState::Unanswered(NoAnswer::NoAccess(Some(published))),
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
async fn refused_unblock(externally_supervised: bool, ends: Ends) -> (Vec<String>, bool) {
    let (app, _prompts, _bridge) = App::refused().await;
    app.place
        .publish("first", status(PublicConnection::Disconnected, PublicBlock::On));
    app.poll().await;
    assert!(offers_unblock(&app.link));
    let told = Mutex::new(Vec::new());
    let elevate = async |unblock: ElevatedUnblock<'_>| {
        assert!(!externally_supervised, "{unblock:?}");
        ends()
    };
    let tell = |text, _told| told.lock().unwrap().push(text);
    let asked = app.link.asks().ask_unblock();
    unblock_telling(
        &app.link,
        asked,
        externally_supervised,
        std::future::pending::<()>,
        elevate,
        tell,
    )
    .await;
    (told.into_inner().unwrap(), offers_unblock(&app.link))
}

#[skuld::test]
async fn a_refused_unblock_goes_through_the_prompt() {
    const NO_REPORT: &str =
        "Hole's elevated helper did not report that it was done, so the network may still be blocked.";
    let failed = || {
        ElevationResult::Failed(SendFailure {
            kind: crate::bridge_client::SendFailureKind::NotReached,
            detail: "m".into(),
        })
    };
    let declined = || vec!["Elevation was cancelled.".to_owned()];
    let table: [(&str, Ends, Vec<String>); 7] = [
        ("unblocked", || with_reply(UnblockReply::Unblocked), vec![]),
        (
            "the bridge failed",
            || with_reply(UnblockReply::Failed("its words".into())),
            vec!["its words".into()],
        ),
        ("declined", || ElevationResult::Cancelled, declined()),
        ("not reached", failed, vec![unblock_text(UNREACHABLE)]),
        ("silent", || ElevationResult::Silent, vec![unblock_text(NO_REPORT)]),
        (
            "no grant",
            || ElevationResult::GrantFailed,
            vec![unblock_text(NO_REPORT)],
        ),
        (
            "not started",
            || ElevationResult::LaunchFailure,
            vec![unblock_text(NO_REPORT)],
        ),
    ];
    for (name, ends, expected) in table {
        let (told, is_blocked) = refused_unblock(false, ends).await;
        assert_eq!(told, expected, "{name}");
        assert_eq!(is_blocked, name != "unblocked", "{name}");
    }

    let (told, is_blocked) = refused_unblock(true, || unreachable!()).await;
    assert_eq!((told, is_blocked), (vec![external_bridge_denied_toast()], true));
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

/// As [`PublicPlace`], for a link whose bridge tells it what becomes of the block.
#[skuld::test]
fn the_answer_to_an_elevated_unblock_lifts_the_published_block() {
    let place = Arc::new(PublicPlace::default());
    let link = test_link_reading(test_socket_path("lifted"), place.reader());
    for connection in [PublicConnection::Connected, PublicConnection::Disconnected] {
        for block in EVERY_PUBLIC_BLOCK {
            link.cell().commit_refused(Some(status(connection, block)));
            link.unblock_answered_to_elevated_run(BridgeResponse::Ack);
            let lifted = status(connection, PublicBlock::Off);
            assert_eq!(
                link.cell().snapshot().bridge,
                BridgeState::Unanswered(NoAnswer::NoAccess(Some(lifted)))
            );
        }
    }
}
