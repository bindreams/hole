#![allow(clippy::disallowed_methods)] // fixtures build their own root CancellationToken; see clippy.toml

use std::future::Future;
use std::time::Duration;

use tokio::sync::oneshot;
use tun_engine::device::interface::AlwaysThere;

use super::*;

/// How the stand-in drivers end that return.
const ENDS: EngineEnd = EngineEnd::DeviceClosed;

/// Builds a `Dispatcher` without a TUN device, backed by a stand-in
/// "driver" task whose body the caller controls.
fn build_dispatcher(driver_body: impl Future<Output = ()> + Send + 'static) -> Dispatcher {
    build_dispatcher_over_cancel(|_| driver_body)
}

/// [`build_dispatcher`] whose driver body receives the dispatcher's own cancel token, so a body can end exactly when
/// the dispatcher is told to stop.
pub(crate) fn build_dispatcher_over_cancel<F: Future<Output = ()> + Send + 'static>(
    driver_body: impl FnOnce(CancellationToken) -> F,
) -> Dispatcher {
    let stop = CancellationToken::new();
    // The driver holds it, as the engine holds a real device's.
    let device = Arc::new(TunIdentity::synthetic(0xFEED, "mock-tun"));
    let identity_while_open = Arc::downgrade(&device);
    let body = driver_body(stop.clone());
    let driver = async move {
        let _device = device;
        body.await;
        ENDS
    };
    Dispatcher::spawn(stop, identity_while_open, Arc::new(AlwaysThere), None, driver)
}

impl Dispatcher {
    /// Turns the drop bomb off, for a fake in a manager that a test may drop while its session runs.
    pub(crate) fn allow_drop_without_shutdown(&mut self) {
        self.bomb.defuse();
    }
}

// drain ===============================================================================================================

#[skuld::test]
async fn drain_reports_a_finished_driver_as_drained() {
    let mut handle = tokio::spawn(async { ENDS });
    assert_eq!(drain(&mut handle).await, DriverExit::Drained(ENDS));
}

#[skuld::test]
async fn drain_reports_an_aborted_driver_as_aborted() {
    let (_tx, rx) = oneshot::channel::<()>();
    let mut handle = tokio::spawn(async move {
        let _ = rx.await;
        ENDS
    });
    handle.abort();

    assert_eq!(drain(&mut handle).await, DriverExit::Aborted);
}

#[skuld::test]
async fn drain_reports_a_panicking_driver_as_panicked() {
    let mut handle = tokio::spawn(async {
        panic!("boom");
    });

    assert_eq!(drain(&mut handle).await, DriverExit::Panicked);
}

#[skuld::test]
async fn drain_does_not_give_up_on_a_driver_that_is_still_running() {
    tokio::time::pause();
    let (tx, rx) = oneshot::channel::<()>();
    let mut handle = tokio::spawn(async move {
        let _ = rx.await;
        ENDS
    });

    let fut = drain(&mut handle);
    tokio::pin!(fut);

    // The absence of a timing bound is the behaviour under test; the
    // clock is virtual, so no wall-clock time passes.
    tokio::select! {
        biased;
        _ = &mut fut => panic!("drain resolved despite the driver still running"),
        () = tokio::time::advance(Duration::from_secs(3600)) => {}
    }

    tx.send(()).unwrap();
    assert_eq!(fut.await, DriverExit::Drained(ENDS));
}

// Dispatcher ==========================================================================================================

#[skuld::test]
async fn a_cancelled_shutdown_leaves_the_driver_handle_for_drop() {
    let (tx, rx) = oneshot::channel::<()>();
    let mut dispatcher = build_dispatcher(async move {
        let _ = rx.await;
    });

    {
        let fut = dispatcher.shutdown();
        tokio::pin!(fut);

        tokio::select! {
            biased;
            _ = &mut fut => panic!("shutdown resolved despite the driver still running"),
            () = std::future::ready(()) => {}
        }
        // fut (and its &mut borrow of dispatcher) drops here, mid-drain.
    }

    assert!(dispatcher.driver_handle.is_some());

    tx.send(()).unwrap();
    assert_eq!(dispatcher.shutdown().await, DriverExit::Drained(ENDS));
}

#[skuld::test]
async fn shutdown_of_an_already_drained_dispatcher_reports_already_drained() {
    let mut dispatcher = build_dispatcher(async {});

    assert_eq!(dispatcher.shutdown().await, DriverExit::Drained(ENDS));
    assert_eq!(dispatcher.shutdown().await, DriverExit::AlreadyDrained);
}

#[skuld::test]
async fn shutdown_reports_a_panicking_driver_as_panicked() {
    let mut dispatcher = build_dispatcher(async {
        panic!("boom");
    });

    assert_eq!(dispatcher.shutdown().await, DriverExit::Panicked);
}

#[skuld::test]
async fn an_engine_that_ends_by_itself_has_ended_and_its_device_is_closed() {
    let (end, ends) = oneshot::channel::<()>();
    let mut dispatcher = build_dispatcher(async move {
        let _ = ends.await;
    });
    assert!(!dispatcher.ended().has_ended());
    assert!(dispatcher.identity_while_open().upgrade().is_some());

    end.send(()).unwrap();
    dispatcher.ended().clone().wait().await;

    assert!(dispatcher.identity_while_open().upgrade().is_none());
    dispatcher.shutdown().await;
}

#[skuld::test]
async fn an_engine_that_ends_by_itself_tells_how() {
    let (end, ends) = oneshot::channel::<()>();
    let mut running = build_dispatcher(async move {
        let _ = ends.await;
    });
    assert_eq!(running.engine_exit().await, None);
    end.send(()).unwrap();
    running.shutdown().await;

    let mut returned = build_dispatcher(async {});
    returned.ended().clone().wait().await;
    assert_eq!(returned.engine_exit().await, Some(DriverExit::Drained(ENDS)));
    returned.shutdown().await;

    let mut panicked = build_dispatcher(async { panic!("boom") });
    panicked.ended().clone().wait().await;
    assert_eq!(panicked.engine_exit().await, Some(DriverExit::Panicked));
    panicked.shutdown().await;
}

// build_or_cancel =====================================================================================================

/// Phase 5 can wait on an OS interface-appearance notification, so a Cancel
/// arriving while the device build is parked must be observed without waiting
/// for the build: on a covered (auto-connect) start the user's whole host is
/// fail-closed for exactly that window. The build runs on a blocking thread, so
/// the wait also occupies no tokio worker.
#[skuld::test]
async fn cancel_during_phase_5_preempts_the_device_build() {
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let cancel = CancellationToken::new();

    let racing = tokio::spawn({
        let cancel = cancel.clone();
        async move {
            build_or_cancel(&cancel, move || {
                entered_tx.send(()).expect("the racing task still awaits the signal");
                release_rx.recv().expect("the test releases the parked build");
                "device"
            })
            .await
        }
    });

    // The build is provably parked before the cancel fires.
    entered_rx.await.expect("the device build never started");
    cancel.cancel();

    assert_eq!(
        racing.await.expect("the racing task panicked"),
        None,
        "a cancel arriving mid-build must return without awaiting the build"
    );

    // Let the detached blocking thread finish so the runtime can shut down.
    release_tx.send(()).expect("the parked build is still receiving");
}
