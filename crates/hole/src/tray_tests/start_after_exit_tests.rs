//! An Exit ends what the app starts: once its last Stop is answered, or there is nothing for it to stop, nobody asks for a
//! start of the service.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use hole_bridge::service_scm::Observed;
use hole_common::protocol::TestTarget;
use hole_common::settings::SettingsChange;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

use super::stopped_service_tests::{carried_out, stoppable_bridge, NOT_RUNNING, STOPPED};
use super::*;
use crate::asked::asked_tests::Task;
use crate::asked::{Change, Untold};
use crate::bridge_connection::bridge_connection_tests::{at, pending, seen, Table};
use crate::bridge_connection::{Seen, Starter};
use crate::bridge_state::ServiceState;
use crate::setup::BridgeInstallStatus;
use crate::state::state_tests::{serve_router, test_link_to, test_socket_path};

type Answer = Result<BridgeResponse, ClientError>;
type Sending<'a> = Pin<Box<dyn Future<Output = Answer> + 'a>>;

/// A request that starts a stopped service. `send` clicks and sends it.
#[derive(Debug, Clone, Copy)]
struct Request {
    name: &'static str,
    send: fn(&BridgeLink) -> Sending<'_>,
    at_exit: AtExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtExit {
    TakenBack,
    /// It runs to its end, and the Exit waits for it.
    WaitedFor,
    /// It goes on, and starts nothing.
    LosesItsStart,
}

const REQUESTS: [Request; 9] = [
    Request {
        name: "Connect",
        send: |link| ask(link, Ask::Connect),
        at_exit: AtExit::TakenBack,
    },
    Request {
        name: "Lockdown on",
        send: |link| ask(link, Ask::LockdownOn),
        at_exit: AtExit::WaitedFor,
    },
    Request {
        name: "Lockdown off",
        send: |link| ask(link, Ask::LockdownOff),
        at_exit: AtExit::WaitedFor,
    },
    Request {
        name: "Unblock",
        send: |link| {
            let asked = link.asks().ask_unblock();
            Box::pin(async move { link.unblock(&asked).await })
        },
        at_exit: AtExit::WaitedFor,
    },
    Request {
        name: "a change of the settings",
        send: |link| {
            let asked = link.asks().ask_change(Change::Settings, None);
            let change = SettingsChange::DeleteServer { id: "a".into() };
            Box::pin(async move {
                let answer = link.send(PlainRequest::ChangeSettings(change)).await;
                drop(asked);
                answer
            })
        },
        at_exit: AtExit::WaitedFor,
    },
    Request {
        name: "an update",
        send: |link| {
            let mut asked = link.asks().ask_update();
            asked.let_out().unwrap();
            let update = PlainRequest::ApplyUpdate {
                payload_path: "/tmp/x.msi".into(),
                target_version: "9.9.9".into(),
                consent: true,
                sha256sums: "sums".into(),
                sha256sums_minisig: "sig".into(),
                asset_name: "x.msi".into(),
                app_dest: None,
            };
            Box::pin(async move {
                let answer = link.send(update).await;
                asked.came_back(None);
                answer
            })
        },
        at_exit: AtExit::WaitedFor,
    },
    Request {
        name: "Disconnect",
        send: disconnect,
        at_exit: AtExit::LosesItsStart,
    },
    Request {
        name: "a server test",
        send: |link| {
            let target = TestTarget::Stored { id: "a".into() };
            Box::pin(link.send(PlainRequest::TestServer { target }))
        },
        at_exit: AtExit::LosesItsStart,
    },
    Request {
        name: "the Status of a question",
        send: |link| Box::pin(link.status_for_a_question()),
        at_exit: AtExit::LosesItsStart,
    },
];

fn ask(link: &BridgeLink, ask: Ask) -> Sending<'_> {
    let mut asked = link.asks().ask(ask);
    Box::pin(async move { link.send_asked(&mut asked).await })
}

fn disconnect(link: &BridgeLink) -> Sending<'_> {
    let AskedDisconnect::Sent(open) = link.asks().ask_disconnect() else {
        panic!("none is under way");
    };
    Box::pin(async move { link.stop(open.let_out()).await })
}

/// An Exit chosen now, to its end, and the answer to each of its Stops as it comes.
fn exit(
    link: &BridgeLink,
) -> (
    impl Future<Output = (&'static str, Option<Untold>)> + '_,
    UnboundedReceiver<Answer>,
) {
    let let_out = link.asks().begin_exit(|| {}).expect("no exit is under way");
    let (answers, answered) = unbounded_channel();
    let ended = async move {
        let stop = async || {
            let answer = crate::exit::stop_connection(link, &let_out).await;
            let is_carried_out = matches!(answer, Ok(BridgeResponse::Ack));
            answers.send(answer).unwrap();
            is_carried_out
        };
        link.asks().exit_ended(stop, || "given up", || "goes").await
    };
    (ended, answered)
}

/// What a request does until the service runs.
#[derive(Debug, Clone, Copy)]
enum Step {
    Look(Seen),
    Wait,
    Start,
}

/// Every way to a start that this app asks for.
fn ways_to_a_start() -> [Vec<Step>; 3] {
    let stopped = Step::Look(seen(STOPPED));
    let after = |state| vec![Step::Look(pending(state)), Step::Wait, stopped, Step::Start];
    [
        vec![stopped, Step::Start],
        after(Observed::StopPending),
        // That start fails.
        after(Observed::StartPending),
    ]
}

/// The answers to these `steps`. Each start fails, and the service is looked at again then.
fn answering(table: Table, steps: &[Step]) -> Table {
    steps.iter().fold(table, |table, step| match step {
        Step::Look(seen) => table.look(*seen),
        Step::Wait => table.wait(|| Ok(())),
        Step::Start => table
            .start(|| Err(std::io::Error::other("it stopped again")))
            .look(seen(STOPPED)),
    })
}

/// On a runtime where one thing may block beside the one that the test holds.
fn with_two_blocking_threads(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()
        .unwrap();
    runtime.block_on(test);
}

/// Polls `task` until only the test can wake it. The test holds one of the [two](with_two_blocking_threads) threads, so the
/// other has done what `task` gave it once it has done what it gets after that.
async fn until_stalled<F: Future>(task: &mut Task<F>) -> Poll<F::Output> {
    loop {
        if let Poll::Ready(ended) = task.poll() {
            return Poll::Ready(ended);
        }
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        if !task.is_woken() {
            return Poll::Pending;
        }
    }
}

/// A call that tells the test when it begins, and ends when the test drops the sender.
fn held() -> (
    impl FnOnce() + Send + 'static,
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (begins, begun) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let hold = move || {
        begins.send(()).unwrap();
        let _ = released.recv();
    };
    (hold, begun, release)
}

/// The Exit is chosen before the request has done anything, and during each step that it takes before the start. The
/// service does not come to run. A start that the test does not state, as one after the last Stop, fails it.
#[skuld::test]
async fn after_the_last_stop_of_an_exit_nobody_asks_for_a_start() {
    for request in REQUESTS {
        for way in ways_to_a_start() {
            for begun in 0..way.len() {
                exit_before_the_start(request, &way, begun).await;
            }
        }
    }
}

/// The Exit comes once so many steps have `begun`, during the last of them.
async fn exit_before_the_start(request: Request, way: &[Step], steps_begun: usize) {
    let case = format!("{}, {way:?}, {steps_begun}", request.name);
    let (before, after) = way.split_at(steps_begun);
    let from_the_last_look = before.iter().rposition(|step| matches!(step, Step::Look(_)));
    let way_of_the_stop = &way[from_the_last_look.unwrap_or(0)..];
    let (hold, begun, release) = held();
    let table = Table::of(Starter::ServiceManager);
    let table = match before.split_last() {
        None => table,
        Some((Step::Look(seen), earlier)) => answering(table, earlier).look_after(*seen, hold),
        Some((Step::Wait, earlier)) => answering(table, earlier).wait(move || {
            hold();
            Ok(())
        }),
        Some((Step::Start, _)) => unreachable!("the Exit comes before it"),
    };
    let table = answering(table, way_of_the_stop);
    let table = match request.at_exit {
        AtExit::TakenBack => table,
        // The Stop comes again after the start.
        AtExit::WaitedFor => answering(answering(table, after), &[Step::Look(seen(STOPPED)), Step::Start]),
        AtExit::LosesItsStart => answering(table, &after[..after.len() - 1]),
    };
    let app = test_link_to(at(test_socket_path("exit-before-start"), table.source()));
    let mut sent = (request.send)(&app);
    if steps_begun > 0 {
        tokio::select! {
            ended = &mut sent => panic!("{case}: {ended:?}"),
            begun = begun => begun.unwrap(),
        }
    }

    let (ended, mut stops) = exit(&app);
    let mut ended = Box::pin(ended);
    let ended_early = tokio::select! {
        biased;
        ended = &mut ended => Some(ended),
        first = stops.recv() => {
            stops_found_nothing(&case, first);
            None
        }
    };
    drop(release);
    let sent = sent.await;
    let (ended, _untold) = match ended_early {
        Some(ended) => ended,
        None => ended.await,
    };

    match (sent, request.at_exit) {
        (Err(ClientError::WithdrawnUnsent), AtExit::TakenBack) => {}
        (Err(ClientError::Unavailable(STOPPED)), AtExit::WaitedFor) => {}
        (Err(ClientError::Unavailable(STOPPED)), AtExit::LosesItsStart) => {}
        (sent, _) => panic!("{case}: {sent:?}"),
    }
    assert_eq!(
        ended, "goes",
        "{case}: the Exit is not kept by a service that does not start"
    );
    table.assert_used();
}

fn stops_found_nothing(case: &str, answer: Option<Answer>) {
    assert!(
        matches!(answer, Some(Err(ClientError::Unavailable(STOPPED)))),
        "{case}: {answer:?}"
    );
}

/// The bridge that comes up may connect by itself. The account may not start it at the first Stop.
#[skuld::test]
async fn an_exit_stops_the_bridge_that_a_request_starts_meanwhile() {
    for request in REQUESTS {
        if request.at_exit != AtExit::WaitedFor {
            continue;
        }
        let path = test_socket_path("exit-meanwhile");
        let (router, stops) = stoppable_bridge();
        let (runtime, socket) = (tokio::runtime::Handle::current(), path.clone());
        let stopped = [Step::Look(seen(STOPPED)), Step::Start];
        let table = answering(Table::of(Starter::ServiceManager), &stopped)
            .look(seen(STOPPED))
            .start(move || {
                runtime.block_on(serve_router(&socket, router));
                Ok(())
            });
        let app = test_link_to(at(path.clone(), table.source()));
        let sent = (request.send)(&app);

        let (ended, mut answers) = exit(&app);
        let mut ended = Box::pin(ended);
        tokio::select! {
            biased;
            (ended, _) = &mut ended => panic!("{}: {ended} before the request has ended", request.name),
            first = answers.recv() => stops_found_nothing(request.name, first),
        }
        let (_sent, (ended, _untold)) = tokio::join!(sent, ended);

        assert_eq!(ended, "goes", "{}", request.name);
        assert_eq!(stops.lock().unwrap().len(), 1, "{}", request.name);
        table.assert_used();
        // The next case begins without a bridge.
        std::fs::remove_file(&path).unwrap();
    }
}

/// Between the last look and the call that starts the service.
#[skuld::test]
fn an_exit_stops_the_bridge_of_a_start_that_is_about_to_be_asked_for() {
    with_two_blocking_threads(async {
        for request in REQUESTS {
            stop_before_the_service_is_asked(request.name, request.send, |app| {
                let let_out = app.asks().begin_exit(|| {}).unwrap();
                Box::pin(async move { crate::exit::stop_connection(app, &let_out).await })
            })
            .await;
        }
    });
}

#[skuld::test]
fn a_disconnect_stops_the_bridge_of_a_start_that_is_about_to_be_asked_for() {
    with_two_blocking_threads(stop_before_the_service_is_asked(
        "Connect",
        |link| ask(link, Ask::Connect),
        disconnect,
    ));
}

/// The request has found the service stopped when `stop` is clicked. One start is stated, and no look after it.
async fn stop_before_the_service_is_asked(
    case: &str,
    send: fn(&BridgeLink) -> Sending<'_>,
    stop: fn(&BridgeLink) -> Sending<'_>,
) {
    let path = test_socket_path("exit-at-start");
    let (router, stops) = stoppable_bridge();
    let (runtime, socket) = (tokio::runtime::Handle::current(), path.clone());
    let (hold, begun, release) = held();
    let service = Table::of(Starter::ServiceManager).look(seen(STOPPED)).start(move || {
        hold();
        runtime.block_on(serve_router(&socket, router));
        Ok(())
    });
    let app = test_link_to(at(path.clone(), service.source()));
    let mut sent = send(&app);
    tokio::select! {
        ended = &mut sent => panic!("{case}: {ended:?}"),
        begun = begun => begun.unwrap(),
    }

    let mut stop = Task::spawn(stop(&app));
    if let Poll::Ready(ended) = until_stalled(&mut stop).await {
        panic!("{case}: the service is yet to start, and the Stop has ended: {ended:?}");
    }
    drop(release);

    let (stopped, _ended) = tokio::join!(stop.into_future(), sent);
    assert!(matches!(stopped, Ok(BridgeResponse::Ack)), "{case}: {stopped:?}");
    assert!(!stops.lock().unwrap().is_empty(), "{case}");
    service.assert_used();
    // The next case begins without a bridge.
    std::fs::remove_file(&path).unwrap();
}

/// An app that stays owes the person the Disconnect that it left to the Exit.
#[skuld::test]
async fn a_disconnect_left_to_an_exit_that_is_given_up_is_told_if_it_was_not_done() {
    for the_service_starts in [true, false] {
        for the_disconnect_ends_first in [true, false] {
            let case = format!("starts: {the_service_starts}, ends first: {the_disconnect_ends_first}");
            let path = test_socket_path("disconnect-untold");
            let (router, stops) = stoppable_bridge();
            let (runtime, socket) = (tokio::runtime::Handle::current(), path.clone());
            let (hold, begun, release) = held();
            let table = Table::of(Starter::ServiceManager).look_after(seen(STOPPED), hold);
            let table = match the_service_starts {
                true => table.look(seen(STOPPED)).start(move || {
                    runtime.block_on(serve_router(&socket, router));
                    Ok(())
                }),
                false => answering(table, &[Step::Look(seen(STOPPED)), Step::Start]),
            };
            // No Exit is under way any more, so the Disconnect asks for a start: it saw the service stopped.
            let table = match (the_service_starts, the_disconnect_ends_first) {
                (true, false) => table.start(|| Ok(())),
                (false, false) => answering(table, &[Step::Start]),
                _ => table,
            };
            let app = test_link_to(at(path.clone(), table.source()));
            let AskedDisconnect::Sent(open) = app.asks().ask_disconnect() else {
                panic!("none is under way");
            };
            let mut disconnect = Box::pin(carried_out(&app, Errand::Disconnect(open)));
            tokio::select! {
                ended = &mut disconnect => panic!("{case}: {ended:?}"),
                begun = begun => begun.unwrap(),
            }
            let lockdown = app.asks().ask(Ask::LockdownOff);
            let (ended, mut answers) = exit(&app);
            let mut ended = Box::pin(ended);
            tokio::select! {
                biased;
                _ = &mut ended => panic!("{case}: it waits for the change of Lockdown"),
                _stopped = answers.recv() => {}
            }

            let (disconnected, (ended, untold)) = match the_disconnect_ends_first {
                true => {
                    drop(release);
                    let disconnected = disconnect.await;
                    let _told = lockdown.failed();
                    (disconnected, ended.await)
                }
                false => {
                    let _told = lockdown.failed();
                    let ended = ended.await;
                    drop(release);
                    (disconnect.await, ended)
                }
            };

            assert_eq!(ended, "given up", "{case}");
            let told = untold.map(|untold| untold.into_message().0);
            let is_told_later = told.is_some_and(|text| text.contains("The disconnect was not completed."));
            let expected = match (the_service_starts, the_disconnect_ends_first) {
                (true, true) => (Ok(ToggleOutcome::Cancelled), false),
                // It goes to the bridge by itself, since the Exit is over.
                (true, false) => (Ok(ToggleOutcome::Stopped), false),
                (false, true) => (Ok(ToggleOutcome::Cancelled), true),
                (false, false) => (Err(format!("Failed to connect to bridge: {NOT_RUNNING}")), false),
            };
            assert_eq!((disconnected, is_told_later), expected, "{case}");
            assert_eq!(!stops.lock().unwrap().is_empty(), the_service_starts, "{case}");
            table.assert_used();
            if the_service_starts {
                // The next case begins without a bridge.
                std::fs::remove_file(&path).unwrap();
            }
        }
    }
}

// Where a connect starts the service ==================================================================================

fn by_connect() -> Table {
    Table::of(Starter::Connect)
}

/// Each request that comes to its connect after the Exit has begun. The service manager listens for a stopped service. Only
/// a request that the Exit waits for connects without a look, and the Exit sends its Stop after it.
#[skuld::test]
async fn during_an_exit_only_what_it_waits_for_makes_a_connect_that_starts_the_service() {
    for request in REQUESTS {
        for state in [STOPPED, ServiceState::Unreadable] {
            let case = format!("{}, {state:?}", request.name);
            let path = test_socket_path("exit-by-connect");
            let (router, stops) = stoppable_bridge();
            let _service_manager = serve_router(&path, router).await;
            let table = match request.at_exit {
                AtExit::TakenBack => by_connect(),
                AtExit::WaitedFor => by_connect(),
                AtExit::LosesItsStart => by_connect().look(seen(state)),
            };
            let app = test_link_to(at(path, table.source()));
            let sent = (request.send)(&app);

            let (ended, mut answers) = exit(&app);
            let mut ended = Box::pin(ended);
            let ended_early = tokio::select! {
                biased;
                ended = &mut ended => Some(ended),
                _stopped = answers.recv() => None,
            };
            assert_eq!(ended_early.is_none(), request.at_exit == AtExit::WaitedFor, "{case}");
            let sent = sent.await;
            let (ended, _untold) = match ended_early {
                Some(ended) => ended,
                None => ended.await,
            };

            match (sent, request.at_exit) {
                (Err(ClientError::WithdrawnUnsent), AtExit::TakenBack) => {}
                (Err(ClientError::Unavailable(named)), AtExit::LosesItsStart) => assert_eq!(named, state, "{case}"),
                // This bridge knows no such request.
                (Err(e), AtExit::WaitedFor) if !matches!(e, ClientError::Unavailable(_)) => {}
                (Ok(_), AtExit::WaitedFor) => {}
                (sent, _) => panic!("{case}: {sent:?}"),
            }
            assert_eq!(ended, "goes", "{case}");
            let expected = if request.at_exit == AtExit::WaitedFor { 2 } else { 1 };
            assert_eq!(stops.lock().unwrap().len(), expected, "{case}");
            table.assert_used();
        }
    }
}

/// A bridge that runs carries a request out that starts nothing.
#[skuld::test]
async fn a_request_during_an_exit_reaches_a_bridge_that_runs() {
    let path = test_socket_path("exit-by-connect-runs");
    let (router, stops) = stoppable_bridge();
    let _bridge = serve_router(&path, router).await;
    let table = by_connect().look(seen(ServiceState::Managed(BridgeInstallStatus::Running)));
    let app = test_link_to(at(path, table.source()));
    let sent = disconnect(&app);
    let _let_out = app.asks().begin_exit(|| {}).unwrap();

    let ended = sent.await;

    assert!(matches!(ended, Ok(BridgeResponse::Ack)), "{ended:?}");
    assert_eq!(stops.lock().unwrap().len(), 1);
    table.assert_used();
}
