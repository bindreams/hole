#![allow(clippy::disallowed_methods)] // fixtures build their own root CancellationToken; see clippy.toml

use std::time::Duration;

use tokio::sync::oneshot;

use super::*;
use crate::test_support::mock_tunnel::dispatcher_over;

/// Builds a `Dispatcher` without a TUN device, backed by a stand-in
/// "driver" task whose body the caller controls.
fn build_dispatcher(driver_body: impl Future<Output = ()> + Send + 'static) -> Dispatcher {
    dispatcher_over(|_| driver_body)
}

// drain ===============================================================================================================

#[skuld::test]
async fn drain_reports_a_finished_driver_as_drained() {
    let mut handle = tokio::spawn(async {});
    assert_eq!(drain(&mut handle).await, DriverExit::Drained);
}

#[skuld::test]
async fn drain_reports_an_aborted_driver_as_aborted() {
    let (_tx, rx) = oneshot::channel::<()>();
    let mut handle = tokio::spawn(async move {
        let _ = rx.await;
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
    assert_eq!(fut.await, DriverExit::Drained);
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
    assert_eq!(dispatcher.shutdown().await, DriverExit::Drained);
}

#[skuld::test]
async fn shutdown_of_an_already_drained_dispatcher_reports_already_drained() {
    let mut dispatcher = build_dispatcher(async {});

    assert_eq!(dispatcher.shutdown().await, DriverExit::Drained);
    assert_eq!(dispatcher.shutdown().await, DriverExit::AlreadyDrained);
}

#[skuld::test]
async fn shutdown_reports_a_panicking_driver_as_panicked() {
    let mut dispatcher = build_dispatcher(async {
        panic!("boom");
    });

    assert_eq!(dispatcher.shutdown().await, DriverExit::Panicked);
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

// metric_step =========================================================================================================

/// What one family's metric call means for the start, for each answer the OS can give and whether the TUN's interface
/// still resolves then. Windows stops resolving a deleted adapter's alias at once, while the start still holds it.
#[cfg(target_os = "windows")]
#[skuld::test]
fn metric_step_decides_the_start_from_the_outcome_and_the_interface() {
    use tun_engine::net::metric::{Family, MetricOutcome};

    #[derive(Debug, PartialEq)]
    enum Expect {
        Continues,
        Fails,
        DeviceLost,
    }
    let failed = || Err(std::io::Error::from_raw_os_error(1168));
    let rows: [(Family, std::io::Result<MetricOutcome>, bool, Expect); 10] = [
        (Family::V4, Ok(MetricOutcome::Applied), false, Expect::Continues),
        (Family::V4, Ok(MetricOutcome::NoInterfaceRow), true, Expect::Fails),
        (Family::V4, Ok(MetricOutcome::NoInterfaceRow), false, Expect::DeviceLost),
        (Family::V4, failed(), true, Expect::Fails),
        (Family::V4, failed(), false, Expect::DeviceLost),
        (Family::V6, Ok(MetricOutcome::Applied), false, Expect::Continues),
        // A host without an IPv6 stack: logged, and the start goes on.
        (Family::V6, Ok(MetricOutcome::NoInterfaceRow), true, Expect::Continues),
        // A deleted adapter: the start must not go on over it.
        (Family::V6, Ok(MetricOutcome::NoInterfaceRow), false, Expect::DeviceLost),
        (Family::V6, failed(), true, Expect::Fails),
        (Family::V6, failed(), false, Expect::DeviceLost),
    ];
    for (family, outcome, resolves, expect) in rows {
        let row = format!("{family:?} {outcome:?} resolves={resolves}");
        let got = match metric_step(family, outcome, Some(Assigned::Address), || resolves) {
            Ok(()) => Expect::Continues,
            Err(DispatcherStartError::DeviceLost(_)) => Expect::DeviceLost,
            Err(DispatcherStartError::Io(_)) => Expect::Fails,
            Err(other) => panic!("{row}: a metric step returns no {other:?}"),
        };
        assert_eq!(got, expect, "{row}");
    }
}
