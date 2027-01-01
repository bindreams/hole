use super::*;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use hole_common::protocol::{ErrorResponse, StartError, StopError, ROUTE_SETTINGS};
use hole_common::settings::{Revision, SystemSettings};

use crate::asked::asked_tests::Task;
use crate::asked::Asks;
use crate::setup::BridgeInstallStatus;
use crate::state::state_tests::{admit, noop_hook, serve_router, test_link, test_socket_path, Outcome, EVERY_OUTCOME};

fn a_change() -> SettingsChange {
    SettingsChange::SetProxyHttp(true)
}

fn a_view() -> SettingsView {
    let settings = SystemSettings {
        proxy_http: true,
        ..SystemSettings::default()
    };
    SettingsView::of(&Revision::fresh(), &settings, &[])
}

fn asked_change() -> Arc<AskedChange> {
    Arc::new(Asks::default().ask_change())
}

fn cell() -> SettingsCell {
    SettingsCell::new(Box::new(|| {}))
}

fn service_runs() -> InstallGate {
    install_gate_for(false, || Ok(BridgeInstallStatus::Running))
}

async fn no_install(prompt: InstallPrompt) -> bool {
    panic!("the person is asked to {prompt:?}")
}

async fn no_elevation(request: ElevationRequest<'static>) -> ElevationResult {
    panic!("administrator permission is asked for {request:?}")
}

/// A bridge that answers every change with `status` and `body`, and shows `view`.
fn bridge(status: StatusCode, body: impl serde::Serialize, view: &SettingsView) -> Router {
    let body = serde_json::to_value(body).unwrap();
    let view = view.clone();
    Router::new().route(
        ROUTE_SETTINGS,
        get(move || async move { Json(view) }).post(move || async move { (status, Json(body)) }),
    )
}

/// What is made of each way an exchange fails, and what the person is told. `None`: no settings change ends so.
fn failure_after(outcome: Outcome) -> Option<(ChangeFailure, &'static str)> {
    use ChangeFailure::*;
    let not_reached = "Hole's service did not answer; the change was not saved.";
    let not_sent = "Hole could not send the change.";
    let unconfirmed = "Hole could not confirm the change.";
    match outcome {
        Outcome::PermissionDenied => Some((
            NotAdmitted,
            "Your account does not have permission to change Hole's settings. The change was not saved.",
        )),
        Outcome::Connection => Some((NotReached, not_reached)),
        Outcome::Closed => Some((NotReached, not_reached)),
        Outcome::Transport => Some((Unconfirmed, unconfirmed)),
        Outcome::NotEncoded => Some((NotSent, not_sent)),
        Outcome::NotBuilt => Some((NotSent, not_sent)),
        Outcome::UnexpectedStatus => Some((Unconfirmed, unconfirmed)),
        Outcome::Undecodable => Some((Unconfirmed, unconfirmed)),
        Outcome::OverLimit => Some((Unconfirmed, unconfirmed)),
        Outcome::VersionMismatch => Some((Unconfirmed, unconfirmed)),
        Outcome::ChangeRejected => Some((Rejected("no".into()), "Hole refused the change: no.")),
        _ => None,
    }
}

#[skuld::test]
async fn change_failure_table() {
    let mut wrong = Vec::new();
    for outcome in EVERY_OUTCOME {
        let Err(error) = outcome.make().await else { continue };
        let made = catch_unwind(AssertUnwindSafe(|| ChangeFailure::of(&error))).ok();
        let made = made.map(|failure| (failure.clone(), failure.text()));
        let expected = failure_after(outcome).map(|(failure, text)| (failure, text.to_owned()));
        if made != expected {
            wrong.push(format!("{outcome:?}: {made:?}, expected {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[skuld::test]
fn elevated_run_table() {
    use ChangeFailure::*;
    let message = || "m".to_owned();
    let rows = [
        (ElevationResult::Success, Some(Ok(()))),
        (
            ElevationResult::ChangeRejected(message()),
            Some(Err(Rejected(message()))),
        ),
        (ElevationResult::BridgeError(message()), Some(Err(NotStored(message())))),
        (ElevationResult::Transport(message()), Some(Err(Unconfirmed))),
        (ElevationResult::Cancelled, Some(Err(NotAdmitted))),
        (ElevationResult::LaunchFailure, Some(Err(NotSent))),
        (ElevationResult::StartFailed(StartError::Exiting), None),
        (
            ElevationResult::StopFailed(StopError::Failed { message: message() }),
            None,
        ),
        (ElevationResult::ConcurrentStart, None),
        (ElevationResult::Withdrawn, None),
        (ElevationResult::GrantFailed, None),
    ];
    for (run, expected) in rows {
        let name = format!("{run:?}");
        let made = catch_unwind(AssertUnwindSafe(|| ChangeFailure::of_elevated_run(run))).ok();
        assert_eq!(made, expected, "{name}");
    }
}

/// On a new Mac nobody has installed the service yet, and a change is the first thing that needs it.
#[skuld::test]
async fn a_change_before_the_service_is_installed_asks_to_install() {
    let path = test_socket_path("change-uninstalled");
    let reached = Arc::new(Mutex::new(0));
    let router = bridge(StatusCode::OK, a_view(), &a_view()).layer(axum::middleware::map_request({
        let reached = Arc::clone(&reached);
        move |request: axum::extract::Request| {
            *reached.lock().unwrap() += 1;
            async move { request }
        }
    }));
    let _bridge = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    let gate = || install_gate_for(false, || Ok(BridgeInstallStatus::NotInstalled));
    let asked = Mutex::new(Vec::new());
    let answer = |installed: bool| {
        let asked = &asked;
        move |prompt| {
            asked.lock().unwrap().push(prompt);
            std::future::ready(installed)
        }
    };

    let declined = change_through(
        &link,
        &cell(),
        &asked_change(),
        a_change(),
        gate,
        answer(false),
        no_elevation,
    )
    .await;
    let sent_when_declined = *reached.lock().unwrap();
    let installed = change_through(
        &link,
        &cell(),
        &asked_change(),
        a_change(),
        gate,
        answer(true),
        no_elevation,
    )
    .await;

    let text = "The Hole bridge must be installed to save the change.";
    assert_eq!(declined, Err(ChangeFailure::NotInstalled(text.into())));
    assert_eq!(sent_when_declined, 0);
    assert!(matches!(installed, Ok(Some(_))), "{installed:?}");
    assert_eq!(*asked.lock().unwrap(), [InstallPrompt::Install, InstallPrompt::Install]);
}

/// What the bridge says of a change it did not store reaches the person as it is.
#[skuld::test]
async fn a_change_the_bridge_does_not_keep_says_why() {
    let error = |message: &str| ErrorResponse {
        message: message.into(),
    };
    let cases = [
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            error("Hole could not save the change."),
            "Hole could not save the change.",
        ),
        (
            StatusCode::BAD_REQUEST,
            error("the plugin is not bundled"),
            "Hole refused the change: the plugin is not bundled.",
        ),
    ];
    for (status, body, text) in cases {
        let path = test_socket_path(&format!("change-{}", status.as_u16()));
        let _bridge = serve_router(&path, bridge(status, body, &a_view())).await;
        let link = test_link(path, noop_hook());
        let settings = cell();

        let failed = change_through(
            &link,
            &settings,
            &asked_change(),
            a_change(),
            service_runs,
            no_install,
            no_elevation,
        )
        .await;

        assert_eq!(failed.map_err(|failure| failure.text()), Err(text.to_owned()));
        assert_eq!(settings.view(), None, "nothing was in doubt, so nothing was fetched");
    }
}

/// The change may be stored, so the app shows what the bridge has now.
#[skuld::test]
async fn an_unconfirmed_change_fetches_the_settings() {
    let path = test_socket_path("change-unconfirmed");
    let view = a_view();
    let _bridge = serve_router(&path, bridge(StatusCode::OK, "not the settings", &view)).await;
    let link = test_link(path, noop_hook());
    let settings = cell();

    let failed = change_through(
        &link,
        &settings,
        &asked_change(),
        a_change(),
        service_runs,
        no_install,
        no_elevation,
    )
    .await;

    assert_eq!(failed, Err(ChangeFailure::Unconfirmed));
    assert_eq!(settings.view(), Some(view));
}

/// The bridge admits this account from the elevated run on, or it does not.
#[skuld::test]
async fn a_refused_account_changes_the_settings_with_administrator_permission() {
    for admitted_after in [true, false] {
        let path = test_socket_path(&format!("change-refused-{admitted_after}"));
        let view = a_view();
        let _bridge = serve_router(&path, bridge(StatusCode::OK, &view, &view)).await;
        admit(&path, false);
        let link = test_link(path.clone(), noop_hook());
        let settings = cell();
        let asked = Mutex::new(Vec::new());
        let elevate = |request| {
            let ElevationRequest::Change(_, change) = request else {
                panic!("{request:?}")
            };
            asked.lock().unwrap().push(change);
            if admitted_after {
                admit(&path, true);
            }
            std::future::ready(ElevationResult::Success)
        };

        let changed = change_through(
            &link,
            &settings,
            &asked_change(),
            a_change(),
            service_runs,
            no_install,
            elevate,
        )
        .await;

        let shown = admitted_after.then_some(view);
        assert_eq!((changed, settings.view()), (Ok(shown.clone()), shown));
        assert_eq!(*asked.lock().unwrap(), [a_change()]);
    }
}

/// Two administrator prompts at once are answered in either order, and the older change would be stored last.
#[skuld::test]
async fn a_change_waits_for_the_question_about_the_one_before_it() {
    let path = test_socket_path("change-in-turn");
    let view = a_view();
    let _bridge = serve_router(&path, bridge(StatusCode::OK, &view, &view)).await;
    admit(&path, false);
    let link = test_link(path.clone(), noop_hook());
    let settings = cell();
    let events = Mutex::new(Vec::new());
    let (asked_tx, asked) = tokio::sync::oneshot::channel();
    let (answer, answered) = tokio::sync::oneshot::channel::<()>();
    let gate = |event: &'static str| {
        let events = &events;
        move || {
            events.lock().unwrap().push(event);
            service_runs()
        }
    };
    let asked_first = asked_change();
    let first = change_through(
        &link,
        &settings,
        &asked_first,
        a_change(),
        gate("first begins"),
        no_install,
        async |_| {
            asked_tx.send(()).unwrap();
            answered.await.unwrap();
            events.lock().unwrap().push("first is answered");
            ElevationResult::Success
        },
    );
    let asked_second = asked_change();
    let second = change_through(
        &link,
        &settings,
        &asked_second,
        a_change(),
        gate("second begins"),
        no_install,
        |_| std::future::ready(ElevationResult::Success),
    );
    let (mut first, mut second) = (Box::pin(first), Box::pin(second));
    tokio::select! {
        biased;
        asked = asked => asked.unwrap(),
        ended = &mut first => panic!("ended unasked: {ended:?}"),
    }

    // The gate is asked before anything is waited for.
    let polled = std::future::poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx))).await;
    assert!(polled.is_pending());
    assert_eq!(*events.lock().unwrap(), ["first begins"]);
    assert_eq!(settings.fetch(&link).await, None, "a fetch does not wait");
    answer.send(()).unwrap();
    let (first, second) = tokio::join!(first, second);

    assert_eq!((first, second), (Ok(None), Ok(None)));
    let expected = ["first begins", "first is answered", "second begins"];
    assert_eq!(*events.lock().unwrap(), expected);
}

/// A question to the person that is never answered.
async fn unanswered<T>() -> T {
    std::future::pending().await
}

/// The Exit does not wait for an open prompt, nor does the change that is next in turn: it is the same Exit's to wait
/// for.
#[skuld::test]
async fn an_exit_ends_the_question_and_lets_the_next_change_go() {
    for in_install in [true, false] {
        let path = test_socket_path(&format!("change-exit-{in_install}"));
        let view = a_view();
        let _bridge = serve_router(&path, bridge(StatusCode::OK, &view, &view)).await;
        admit(&path, in_install);
        let link = test_link(path.clone(), noop_hook());
        let (asks, settings) = (Asks::default(), cell());
        let (first, second) = (Arc::new(asks.ask_change()), Arc::new(asks.ask_change()));
        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let reached_tx = Mutex::new(Some(reached_tx));
        let reach = || reached_tx.lock().unwrap().take().unwrap().send(()).unwrap();
        let gate = || match in_install {
            true => install_gate_for(false, || Ok(BridgeInstallStatus::NotInstalled)),
            false => service_runs(),
        };
        let mut asking = Box::pin(change_through(
            &link,
            &settings,
            &first,
            a_change(),
            gate,
            |_| {
                reach();
                unanswered()
            },
            |_| {
                reach();
                unanswered()
            },
        ));
        tokio::select! {
            biased;
            reached = reached => reached.unwrap(),
            ended = &mut asking => panic!("ended unasked: {ended:?}"),
        }

        asks.begin_exit(|| {}).unwrap();
        let ended = std::future::poll_fn(|cx| Poll::Ready(asking.as_mut().poll(cx))).await;
        assert_eq!(ended, Poll::Ready(Err(ChangeFailure::TakenBack)), "{in_install}");
        drop(asking);
        admit(&path, true);
        let next = change_through(
            &link,
            &settings,
            &second,
            a_change(),
            service_runs,
            no_install,
            no_elevation,
        )
        .await;

        assert_eq!(next, Ok(Some(view)), "{in_install}");
        drop((first, second));
        let mut exit = Task::spawn(asks.exit_ended(|| "given up", || "goes"));
        assert_eq!(exit.poll(), Poll::Ready("goes"), "{in_install}");
    }
}

/// A change made once the app is going reaches no bridge, and no question is asked about it.
#[skuld::test]
async fn a_change_after_the_exit_is_not_sent() {
    let asks = Asks::default();
    asks.begin_exit(|| {}).unwrap();
    asks.exit_ended(|| (), || ()).await;
    let late = Arc::new(asks.ask_change());
    let link = test_link(test_socket_path("change-late"), noop_hook());
    let gate = || panic!("nothing is looked at");

    let changed = change_through(&link, &cell(), &late, a_change(), gate, no_install, no_elevation).await;

    assert_eq!(changed, Err(ChangeFailure::TakenBack));
}

/// What failed is told, so an Exit that waited for the change is given up. What an Exit took back did not fail.
#[skuld::test]
fn which_failures_end_an_exit() {
    use ChangeFailure::*;
    let text = || "m".to_owned();
    let rows = [
        (NotAdmitted, true),
        (NotInstalled(text()), true),
        (Rejected(text()), true),
        (NotStored(text()), true),
        (NotReached, true),
        (NotSent, true),
        (Unconfirmed, true),
        (TakenBack, false),
    ];
    for (failure, ends) in rows {
        let asks = Asks::default();
        let asked = asks.ask_change();
        asks.begin_exit(|| {}).unwrap();
        let told = failure.of_asked(&asked);
        assert_eq!(told.is_some_and(|told| told.ends_exit()), ends, "{failure:?}");
    }
}
