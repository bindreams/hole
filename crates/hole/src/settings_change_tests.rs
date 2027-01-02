use super::*;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use hole_common::protocol::{ErrorResponse, ROUTE_SETTINGS};
use hole_common::settings::{Revision, SystemSettings};

use crate::asked::asked_tests::{is_asking, Task};
use crate::asked::{Ask, Asks, Change};
use crate::elevation::elevation_tests::with_reply;
use crate::elevation::report::Report;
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

fn a_change_of(asks: &Asks) -> AskedChange {
    asks.ask_change(Change::Settings, None)
}

fn asked_change() -> Arc<AskedChange> {
    Arc::new(a_change_of(&Asks::default()))
}

fn cell() -> SettingsCell {
    SettingsCell::new(Box::new(|| {}))
}

fn service_runs() -> InstallGate {
    install_gate_for(false, || Ok(BridgeInstallStatus::Running))
}

async fn no_install(_: InstallOffer, prompt: InstallPrompt) -> bool {
    panic!("the person is asked to {prompt:?}")
}

async fn no_elevation(request: ElevatedChange) -> ElevationResult<ChangeReply> {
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
        Outcome::Unavailable => Some((
            NotRunning("Hole's service is not running".into()),
            "Hole's service is not running. The change was not saved.",
        )),
        Outcome::StartRefused => Some((
            NotRunning("Hole's service is not running, and your account may not start it".into()),
            "Hole's service is not running, and your account may not start it. The change was not saved.",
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

/// A change that no helper confirmed is told as the same failure of this app's own request is.
#[skuld::test]
async fn an_elevated_change_fails_as_one_sent_by_the_app_does() {
    let mut wrong = Vec::new();
    for outcome in EVERY_OUTCOME {
        let Err(error) = outcome.make().await else { continue };
        // An administrator who is refused is not asked for administrator permission.
        let expected = match outcome {
            Outcome::PermissionDenied => Some(ChangeFailure::NotReached),
            // The report says how far the request came, and no more.
            Outcome::Unavailable => Some(ChangeFailure::NotReached),
            Outcome::StartRefused => Some(ChangeFailure::NotReached),
            outcome => failure_after(outcome).map(|(failure, _)| failure),
        };
        let Some(expected) = expected else { continue };
        let run = match Report::<ChangeReply>::of(&Err(error), Vec::new()) {
            Report::Answered { reply, .. } => with_reply(reply),
            Report::Failed(failure) => ElevationResult::Failed(failure),
            Report::Withdrawn => panic!("{outcome:?}"),
        };
        let made = ChangeFailure::of_elevated_run(run);
        if made != Err(expected.clone()) {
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
        (with_reply(ChangeReply::Kept), Ok(())),
        (with_reply(ChangeReply::Rejected(message())), Err(Rejected(message()))),
        (with_reply(ChangeReply::NotStored(message())), Err(NotStored(message()))),
        (ElevationResult::Silent, Err(Unconfirmed)),
        (ElevationResult::Cancelled, Err(NotAdmitted)),
        (ElevationResult::Withdrawn, Err(TakenBack)),
        (ElevationResult::GrantFailed, Err(NotSent)),
        (ElevationResult::LaunchFailure, Err(NotSent)),
    ];
    for (run, expected) in rows {
        let name = format!("{run:?}");
        assert_eq!(ChangeFailure::of_elevated_run(run), expected, "{name}");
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
        move |_, prompt| {
            asked.lock().unwrap().push(prompt);
            std::future::ready(installed)
        }
    };

    let declined = change_through(
        &link,
        &cell(),
        &Questions::default(),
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
        &Questions::default(),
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
            &Questions::default(),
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
        &Questions::default(),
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
        let elevate = |ElevatedChange(_, change)| {
            asked.lock().unwrap().push(change);
            if admitted_after {
                admit(&path, true);
            }
            std::future::ready(with_reply(ChangeReply::Kept))
        };

        let changed = change_through(
            &link,
            &settings,
            &Questions::default(),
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
    let (settings, questions) = (cell(), Questions::default());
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
    let asks = Asks::default();
    let asked_first = Arc::new(a_change_of(&asks));
    let first = change_through(
        &link,
        &settings,
        &questions,
        &asked_first,
        a_change(),
        gate("first begins"),
        no_install,
        async |_| {
            asked_tx.send(()).unwrap();
            answered.await.unwrap();
            events.lock().unwrap().push("first is answered");
            with_reply(ChangeReply::Kept)
        },
    );
    let asked_second = Arc::new(a_change_of(&asks));
    let second = change_through(
        &link,
        &settings,
        &questions,
        &asked_second,
        a_change(),
        gate("second begins"),
        no_install,
        |_| std::future::ready(with_reply(ChangeReply::Kept)),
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
    let first = first.await;
    drop(asked_first);
    let second = second.await;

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
        let (asks, settings, questions) = (Asks::default(), cell(), Questions::default());
        let (first, second) = (Arc::new(a_change_of(&asks)), Arc::new(a_change_of(&asks)));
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
            &questions,
            &first,
            a_change(),
            gate,
            |_, _| {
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
            &questions,
            &second,
            a_change(),
            service_runs,
            no_install,
            no_elevation,
        )
        .await;

        assert_eq!(next, Ok(Some(view)), "{in_install}");
        drop((first, second));
        let mut exit = Task::spawn(async { asks.exit_ended(async || true, || "given up", || "goes").await.0 });
        assert_eq!(exit.poll(), Poll::Ready("goes"), "{in_install}");
    }
}

/// The Exit waits for the change while the bridge has it, and not for what the change would have to ask afterwards.
#[skuld::test]
async fn an_exit_under_way_lets_a_change_ask_nothing() {
    for in_install in [true, false] {
        let path = test_socket_path(&format!("change-exit-first-{in_install}"));
        let view = a_view();
        let _bridge = serve_router(&path, bridge(StatusCode::OK, &view, &view)).await;
        admit(&path, in_install);
        let link = test_link(path, noop_hook());
        let asks = Asks::default();
        let asked = Arc::new(a_change_of(&asks));
        let opened = std::cell::Cell::new(false);
        let gate = || match in_install {
            true => install_gate_for(false, || Ok(BridgeInstallStatus::NotInstalled)),
            false => service_runs(),
        };
        asks.begin_exit(|| {}).unwrap();

        let changed = change_through(
            &link,
            &cell(),
            &Questions::default(),
            &asked,
            a_change(),
            gate,
            |_, _| {
                opened.set(true);
                std::future::ready(false)
            },
            |_| {
                opened.set(true);
                std::future::ready(ElevationResult::Cancelled)
            },
        )
        .await;

        assert!(!opened.get(), "installs: {in_install}");
        assert_eq!(changed, Err(ChangeFailure::TakenBack), "installs: {in_install}");
    }
}

/// The elevated helper runs before the app goes on with anything. An Exit still takes the request from it, and without
/// an Exit the change is kept.
#[skuld::test]
async fn a_helper_that_runs_at_once_has_a_change_that_an_exit_can_take_back() {
    use crate::elevation::ElevatedRun;
    use crate::handover::{take, TakeOutcome};
    for exits in [true, false] {
        let path = test_socket_path(&format!("change-quick-helper-{exits}"));
        let view = a_view();
        let _bridge = serve_router(&path, bridge(StatusCode::OK, &view, &view)).await;
        admit(&path, false);
        let link = test_link(path, noop_hook());
        let asks = Asks::default();
        let asked = Arc::new(a_change_of(&asks));
        let (taken_tx, taken) = tokio::sync::oneshot::channel();
        let elevate = |request| {
            let (runs, running) = std::sync::mpsc::channel();
            let (go_on, goes_on) = std::sync::mpsc::channel();
            let start = move |run: ElevatedRun| {
                let ElevatedRun::Send(request) = run else {
                    panic!("{run:?}")
                };
                runs.send(()).unwrap();
                goes_on.recv().unwrap();
                let taken = take(request.path()).unwrap();
                let ended = match &taken {
                    TakeOutcome::Request(_) => with_reply(ChangeReply::Kept),
                    TakeOutcome::Claimed | TakeOutcome::NotThere => ElevationResult::Withdrawn,
                };
                taken_tx.send(taken).unwrap();
                std::future::ready(ended)
            };
            let (ended_tx, ended) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
                let questions = Questions::default();
                let elevated = crate::elevation::elevate(&questions, request, || false, start);
                let _ = ended_tx.send(runtime.block_on(elevated));
            });
            running.recv().unwrap();
            let asks = &asks;
            async move {
                if exits {
                    asks.begin_exit(|| {}).unwrap();
                }
                go_on.send(()).unwrap();
                let ended = ended.await;
                assert!(ended.is_ok(), "the elevation panicked");
                ended.unwrap()
            }
        };

        let changed = change_through(
            &link,
            &cell(),
            &Questions::default(),
            &asked,
            a_change(),
            service_runs,
            no_install,
            elevate,
        )
        .await;

        let is_sent = matches!(taken.await.unwrap(), TakeOutcome::Request(_));
        assert_eq!(is_sent, !exits, "exits: {exits}");
        let expected = match exits {
            true => Err(ChangeFailure::TakenBack),
            false => Ok(None),
        };
        assert_eq!(changed, expected, "exits: {exits}");
    }
}

/// A change made once the app is going reaches no bridge, and no question is asked about it.
#[skuld::test]
async fn a_change_after_the_exit_is_not_sent() {
    let asks = Asks::default();
    asks.begin_exit(|| {}).unwrap();
    let _ = asks.exit_ended(async || true, || (), || ()).await;
    let late = Arc::new(a_change_of(&asks));
    let link = test_link(test_socket_path("change-late"), noop_hook());
    let gate = || panic!("nothing is looked at");

    let changed = change_through(
        &link,
        &cell(),
        &Questions::default(),
        &late,
        a_change(),
        gate,
        no_install,
        no_elevation,
    )
    .await;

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
        let asked = a_change_of(&asks);
        asks.begin_exit(|| {}).unwrap();
        let told = failure.of_asked(&asked);
        assert_eq!(told.is_some_and(|told| told.ends_exit()), ends, "{failure:?}");
    }
}

/// The Exit took the first change back and was given up. Its question is still there, and the next change needs one too.
#[skuld::test]
async fn a_question_that_outlives_its_change_keeps_the_next_one_from_opening() {
    for next_installs in [true, false] {
        let path = test_socket_path(&format!("question-stays-{next_installs}"));
        let view = a_view();
        let _bridge = serve_router(&path, bridge(StatusCode::OK, &view, &view)).await;
        admit(&path, next_installs);
        let link = test_link(path.clone(), noop_hook());
        let (asks, settings, questions) = (Asks::default(), cell(), Questions::default());
        let not_installed = || install_gate_for(false, || Ok(BridgeInstallStatus::NotInstalled));
        let (close, closed) = std::sync::mpsc::channel::<()>();
        let first = Arc::new(a_change_of(&asks));
        let mut asking = Box::pin(change_through(
            &link,
            &settings,
            &questions,
            &first,
            a_change(),
            not_installed,
            |offer, _| {
                let question = move || closed.recv().is_ok();
                let installed = async { offer.show(question, std::future::ready).await.unwrap() };
                in_the_background(installed, || false)
            },
            no_elevation,
        ));
        assert!(poll(asking.as_mut()).await.is_pending());
        asks.begin_exit(|| {}).unwrap();
        assert_eq!(poll(asking.as_mut()).await, Poll::Ready(Err(ChangeFailure::TakenBack)));
        drop(asking);
        drop(first);
        let second = Arc::new(a_change_of(&asks));
        drop(asks.ask(Ask::LockdownOff).failed());
        let _ = asks.exit_ended(async || true, || (), || panic!("it goes")).await;

        let opened = Arc::new(Mutex::new(0));
        let open = || {
            let opened = Arc::clone(&opened);
            move || *opened.lock().unwrap() += 1
        };
        let gate = || match next_installs {
            true => not_installed(),
            false => service_runs(),
        };
        let mut next = Box::pin(change_through(
            &link,
            &settings,
            &questions,
            &second,
            a_change(),
            gate,
            |offer, _| {
                let question = open();
                async { offer.show(question, std::future::ready).await.is_ok() }
            },
            |request| {
                let prompt = open();
                let start = move |_| {
                    prompt();
                    std::future::ready(with_reply(ChangeReply::Kept))
                };
                crate::elevation::elevate(&questions, request, || false, start)
            },
        ));
        // Until it waits for its turn.
        let waits = std::future::poll_fn(|cx| {
            if let Poll::Ready(ended) = next.as_mut().poll(cx) {
                panic!("ended unasked: {ended:?}");
            }
            match is_asking(&asks) {
                true => Poll::Ready(()),
                false => Poll::Pending,
            }
        });
        waits.await;
        assert_eq!(*opened.lock().unwrap(), 0, "installs: {next_installs}");

        close.send(()).unwrap();

        assert!(next.await.is_ok(), "installs: {next_installs}");
        assert_eq!(*opened.lock().unwrap(), 1, "installs: {next_installs}");
    }
}

async fn poll<F: Future + ?Sized>(mut future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
}

/// Who is told of a change that has ended: its page, and the person where the page cannot tell them.
#[skuld::test]
fn who_is_told_how_a_change_ended() {
    /// When the page goes.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Goes {
        Before,
        /// Before it has confirmed what it was told.
        After,
        Never,
    }
    use Goes::*;
    let text = || "no room".to_owned();
    let failed = || Err(ChangeFailure::NotStored(text()));
    // The result, whether an Exit waits and when the page goes. Then whether a message is shown at once, and after that.
    let rows = [
        (Ok(()), true, Before, false, false),
        (Ok(()), false, After, false, false),
        (failed(), false, Never, false, false),
        (failed(), false, Before, true, false),
        (failed(), false, After, false, true),
        (failed(), true, Never, true, false),
        (failed(), true, Before, true, false),
        (failed(), true, After, true, false),
        (Err(ChangeFailure::TakenBack), true, Before, false, false),
        (Err(ChangeFailure::TakenBack), true, After, false, false),
    ];
    for (result, exits, goes, at_once, later) in rows {
        let row = format!("{result:?}, exits {exits}, page goes {goes:?}");
        let asks = Asks::default();
        let asked = asks.ask_change(Change::Theme, Some("dashboard-1"));
        if exits {
            asks.begin_exit(|| {}).unwrap();
        }
        if goes == Before {
            assert!(asks.page_gone("dashboard-1").is_empty(), "{row}");
        }

        let (answer, message) = end(&asked, result.clone());
        drop(asked);
        let told = match goes {
            After => asks.page_gone("dashboard-1"),
            Before | Never => Vec::new(),
        };

        match (result, answer) {
            (Ok(()), ChangeAnswer::Kept) => {}
            (Err(ChangeFailure::TakenBack), ChangeAnswer::TakenBack) => {}
            (Err(_), ChangeAnswer::Failed(failure)) => {
                assert_eq!((failure.text, failure.id.is_some()), (text(), !at_once), "{row}")
            }
            (_, answer) => panic!("{row}: {answer:?}"),
        }
        assert_eq!(message.map(|(text, _)| text), at_once.then(text), "{row}");
        let told: Vec<_> = told.into_iter().map(|(text, _)| text).collect();
        assert_eq!(told, Vec::from_iter(later.then(text)), "{row}");
    }
}

/// The page reads these.
#[skuld::test]
fn an_answer_has_the_shape_the_dashboard_reads() {
    let text = "no".to_owned();
    let answers = [
        ChangeAnswer::Kept,
        ChangeAnswer::TakenBack,
        ChangeAnswer::Failed(PageFailure { text, id: Some(7) }),
    ];
    let expected = serde_json::json!([
        {"kind": "kept"},
        {"kind": "taken_back"},
        {"kind": "failed", "text": "no", "id": 7},
    ]);
    assert_eq!(serde_json::to_value(answers).unwrap(), expected);
}

/// The theme picked last stays, whichever save would be done first.
#[skuld::test]
async fn themes_are_stored_in_the_order_they_were_picked() {
    let asks = Asks::default();
    let pick = || asks.ask_change(Change::Theme, None);
    let (first, second) = (pick(), pick());
    let stored = Arc::new(Mutex::new(Vec::new()));
    let store = |theme: &'static str| {
        let stored = Arc::clone(&stored);
        move || {
            stored.lock().unwrap().push(theme);
            Ok(())
        }
    };
    let mut later = Box::pin(change_theme(&second, store("light"), || {}));
    assert!(poll(later.as_mut()).await.is_pending());

    assert_eq!(change_theme(&first, store("dark"), || {}).await, Ok(()));
    drop(first);
    assert_eq!(later.await, Ok(()));

    assert_eq!(*stored.lock().unwrap(), ["dark", "light"]);
}

/// The dashboard it was picked in may be closed, and another one open.
#[skuld::test]
async fn a_theme_is_announced_once_it_is_stored() {
    use ChangeFailure::*;
    for stored in [Ok(()), Err(NotStored("no room".into()))] {
        let asks = Asks::default();
        let asked = asks.ask_change(Change::Theme, Some("dashboard-1"));
        assert!(asks.page_gone("dashboard-1").is_empty());
        let events = Arc::new(Mutex::new(Vec::new()));
        let (storing, result) = (Arc::clone(&events), stored.clone());
        let store = move || {
            storing.lock().unwrap().push("stored");
            result
        };

        let changed = change_theme(&asked, store, || events.lock().unwrap().push("announced")).await;

        let expected = match stored {
            Ok(()) => vec!["stored", "announced"],
            Err(_) => vec!["stored"],
        };
        assert_eq!((changed, events.lock().unwrap().clone()), (stored, expected));
    }
}
