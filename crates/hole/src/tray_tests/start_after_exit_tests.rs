//! An Exit ends what the app starts: once its Stop is answered, or there is nothing for it to stop, nobody asks for a start
//! of the service.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use axum::Router;
use hole_bridge::service_scm::Observed;
use hole_common::settings::SettingsChange;

use super::stopped_service_tests::{stoppable_bridge, STOPPED};
use super::*;
use crate::asked::asked_tests::Task;
use crate::bridge_connection::bridge_connection_tests::{at, pending, seen, Table};
use crate::bridge_connection::{Seen, Start, Starter};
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
    /// By an Exit, which waits for the others or knows nothing of them.
    is_taken_back: bool,
}

const REQUESTS: [Request; 6] = [
    Request {
        name: "Connect",
        send: |link| ask(link, Ask::Connect),
        is_taken_back: true,
    },
    Request {
        name: "Lockdown on",
        send: |link| ask(link, Ask::LockdownOn),
        is_taken_back: false,
    },
    Request {
        name: "Disconnect",
        send: disconnect,
        is_taken_back: false,
    },
    Request {
        name: "Unblock",
        send: |link| {
            let asked = link.asks().ask_unblock();
            Box::pin(async move { link.unblock(&asked).await })
        },
        is_taken_back: false,
    },
    Request {
        name: "a change of the settings",
        send: |link| {
            let change = SettingsChange::DeleteServer { id: "a".into() };
            Box::pin(link.send(PlainRequest::ChangeSettings(change)))
        },
        is_taken_back: false,
    },
    Request {
        name: "the Status of a question",
        send: |link| Box::pin(link.status_for_a_question()),
        is_taken_back: false,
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
    Box::pin(async move { link.stop(open.let_out(), Start::IfStopped).await })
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

/// The answers to these `steps`, without the start.
fn answering(table: Table, steps: &[Step]) -> Table {
    steps.iter().fold(table, |table, step| match step {
        Step::Look(seen) => table.look(*seen),
        Step::Wait => table.wait(|| Ok(())),
        Step::Start => table,
    })
}

/// The answers to the Exit's Stop, which finds the service like this. A start under way fails.
fn answering_a_stop(table: Table, service: Seen) -> Table {
    let table = table.look(service);
    match service.observed {
        Some(Observed::StartPending) => table.wait(|| Ok(())).look(seen(STOPPED)),
        _ => table,
    }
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

/// The Exit is chosen before the request has done anything, and during each step that it takes before the start.
#[skuld::test]
fn after_an_exit_with_nothing_to_stop_nobody_asks_for_a_start() {
    with_two_blocking_threads(async {
        for request in REQUESTS {
            for way in ways_to_a_start() {
                for begun in 0..way.len() {
                    exit_before_the_start(request, &way, begun).await;
                }
            }
        }
    });
}

/// The Exit comes once so many steps have `begun`, during the last of them.
async fn exit_before_the_start(request: Request, way: &[Step], steps_begun: usize) {
    let case = format!("{}, {way:?}, {steps_begun}", request.name);
    let (before, after) = way.split_at(steps_begun);
    let mut looks = before.iter().rev().chain(way).filter_map(|step| match step {
        Step::Look(seen) => Some(*seen),
        Step::Wait => None,
        Step::Start => None,
    });
    let service = looks.next().expect("each way begins with a look");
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
    let table = answering_a_stop(table, service);
    let table = match request.is_taken_back {
        true => table,
        false => answering(table, after),
    };
    let app = test_link_to(at(test_socket_path("exit-before-start"), table.source()));
    let mut sent = (request.send)(&app);
    if steps_begun > 0 {
        tokio::select! {
            ended = &mut sent => panic!("{case}: {ended:?}"),
            begun = begun => begun.unwrap(),
        }
    }

    let let_out = app.asks().begin_exit(|| {}).unwrap();
    let stopped = crate::exit::stop_connection(&app, &let_out).await;
    assert!(
        matches!(stopped, Err(ClientError::Unavailable(STOPPED))),
        "{case}: {stopped:?}"
    );
    drop(release);

    match (sent.await, request.is_taken_back) {
        (Err(ClientError::WithdrawnUnsent), true) => {}
        (Err(ClientError::Unavailable(STOPPED)), false) => {}
        (ended, _) => panic!("{case}: {ended:?}"),
    }
    table.assert_used();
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

// Where a connect starts the service ==================================================================================

fn by_connect() -> Table {
    Table::of(Starter::Connect)
}

/// Each request that comes to its connect after the Exit has begun. The service manager listens for a stopped service.
#[skuld::test]
async fn after_an_exit_nobody_makes_a_connect_that_starts_the_service() {
    for request in REQUESTS {
        for state in [STOPPED, ServiceState::Unreadable] {
            let case = format!("{}, {state:?}", request.name);
            let path = test_socket_path("exit-by-connect");
            let _service_manager = serve_router(&path, Router::new()).await;
            let table = match request.is_taken_back {
                true => by_connect(),
                false => by_connect().look(seen(state)),
            };
            let app = test_link_to(at(path, table.source()));
            let sent = (request.send)(&app);

            let _let_out = app.asks().begin_exit(|| {}).unwrap();

            match (sent.await, request.is_taken_back) {
                (Err(ClientError::WithdrawnUnsent), true) => {}
                (Err(ClientError::Unavailable(named)), false) => assert_eq!(named, state, "{case}"),
                (ended, _) => panic!("{case}: {ended:?}"),
            }
            table.assert_used();
        }
    }
}

/// An Exit waits for some requests, and a bridge that runs carries them out.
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

/// A look may not find the bridge yet that a connect of this app starts. So the Exit's Stop goes there without one, until a
/// bridge has answered.
#[skuld::test]
async fn an_exit_stops_the_bridge_that_a_connect_has_started() {
    let path = test_socket_path("exit-after-connect");
    let (router, stops) = stoppable_bridge();
    let (arrives, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let router = router.fallback(move || {
        arrives.send(()).unwrap();
        std::future::pending::<()>()
    });
    let _bridge = serve_router(&path, router).await;
    let table = by_connect();
    let app = test_link_to(at(path, table.source()));
    let mut sent = ask(&app, Ask::Connect);
    tokio::select! {
        ended = &mut sent => panic!("{ended:?}"),
        arrived = arrived.recv() => arrived.unwrap(),
    }

    let let_out = app.asks().begin_exit(|| {}).unwrap();
    let stopped = crate::exit::stop_connection(&app, &let_out).await;
    assert!(matches!(stopped, Ok(BridgeResponse::Ack)), "{stopped:?}");
    assert_eq!(stops.lock().unwrap().len(), 1);

    let table = table.look(seen(STOPPED));
    let stopped = crate::exit::stop_connection(&app, &let_out).await;
    assert!(
        matches!(stopped, Err(ClientError::Unavailable(STOPPED))),
        "that bridge has ended since: {stopped:?}"
    );
    table.assert_used();
}
