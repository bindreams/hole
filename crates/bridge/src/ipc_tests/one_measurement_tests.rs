//! The block is measured once at a time, whoever asks, and who asks gets a measurement that began after that.

use super::disconnect_tests::{Bridge, Serving};
use super::ownership_tests::{request, send, until};
use super::public_status_tests::hold_the_next_answer;
use super::*;

/// A `Status` that is under way and waits for what it reads of the block.
async fn ask(bridge: &Serving) -> tokio::task::JoinHandle<StatusCode> {
    let answer = send(&bridge.router, request("GET", ROUTE_STATUS, None));
    let asked = tokio::spawn(async move { answer.await.unwrap().status() });
    // On one thread, it runs until it waits.
    tokio::task::yield_now().await;
    asked
}

#[skuld::test]
async fn requests_that_come_during_a_measurement_share_the_next() {
    let bridge = Bridge::new().serve();
    let probes = || bridge.routing.presence_probes.load(Ordering::SeqCst);
    let (first_held, first_began) = hold_the_next_answer(&bridge.routing);
    let first = ask(&bridge).await;
    first_began.await.unwrap();
    let (next_held, next_began) = hold_the_next_answer(&bridge.routing);
    let later = [ask(&bridge).await, ask(&bridge).await, ask(&bridge).await];
    assert_eq!(probes(), 1, "a second measurement began beside the first");

    drop(first_held);

    assert_eq!(first.await.unwrap(), 200);
    next_began.await.unwrap();
    for asked in &later {
        assert!(!asked.is_finished(), "answered by a measurement from before it");
    }
    drop(next_held);
    for asked in later {
        assert_eq!(asked.await.unwrap(), 200);
    }
    assert_eq!(probes(), 2);
}

/// It asks while connected, and the session and its block end before the measurement that it waits for begins.
#[skuld::test]
async fn a_status_that_waited_tells_the_connection_of_its_measurement() {
    let bridge = Bridge::connected().await.serve();
    let (held, began) = hold_the_next_answer(&bridge.routing);
    let first = ask(&bridge).await;
    began.await.unwrap();
    let mut waits = Box::pin(bridge.status());
    assert!(futures::poll!(&mut waits).is_pending());

    assert_eq!(bridge.disconnect().await, []);
    drop(held);

    let told = waits.await;
    let absent = hole_common::protocol::CoverPresence::Absent;
    assert_eq!((told.state, told.cover_presence), (ConnectionState::Stopped, absent));
    assert_eq!(first.await.unwrap(), 200);
}

#[skuld::test]
async fn a_request_that_is_given_up_leaves_no_measurement_behind() {
    let bridge = Bridge::new().serve();
    let probes = || bridge.routing.presence_probes.load(Ordering::SeqCst);
    let (held, began) = hold_the_next_answer(&bridge.routing);
    let mut first = send(&bridge.router, request("GET", ROUTE_STATUS, None));
    until(&mut first, began).await;
    drop(first);
    for _ in 0..3 {
        let asked = ask(&bridge).await;
        asked.abort();
        assert!(asked.await.unwrap_err().is_cancelled(), "it waits for the measurement");
    }
    assert_eq!(probes(), 1, "a measurement began beside the one that hangs");

    drop(held);

    assert_eq!(bridge.send("GET", ROUTE_STATUS).await.0, 200);
    assert_eq!(probes(), 2, "one was made for nobody");
}

/// The end of the runtime waits for the threads that it knows of.
#[skuld::test]
fn a_measurement_that_hangs_does_not_hold_up_the_end_of_the_runtime() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    runtime.block_on(async {
        let bridge = Bridge::new().serve();
        let (began, has_begun) = oneshot::channel();
        *bridge.routing.on_presence_probe.lock().unwrap() = Some(Box::new(move || {
            let _ = began.send(tokio::runtime::Handle::try_current().is_ok());
            let _ = wait.recv();
        }));
        let _asked = ask(&bridge).await;
        // Asserted first: with a thread of the runtime's, the end below would never come.
        assert!(
            !has_begun.await.unwrap(),
            "the measurement is on a thread of the runtime's"
        );
    });

    drop(runtime);

    drop(go);
}
