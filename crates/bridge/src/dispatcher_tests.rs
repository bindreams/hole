#![allow(clippy::disallowed_methods)] // fixtures build their own root CancellationToken; see clippy.toml

use std::future::Future;
use std::sync::mpsc;
use std::thread::ThreadId;
use std::time::Duration;

use futures::FutureExt;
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

/// The device closes before the engine's task ends. Until then the device has to count as one that lacks something.
#[skuld::test]
async fn a_closed_device_lacks_its_interfaces_while_its_engine_ends() {
    let stop = CancellationToken::new();
    let device = Arc::new(TunIdentity::synthetic(0xFEED, "mock-tun"));
    let identity_while_open = Arc::downgrade(&device);
    let (end, ends) = oneshot::channel::<()>();
    let driver = async move {
        drop(device);
        let _ = ends.await;
        ENDS
    };
    let mut dispatcher = Dispatcher::spawn(stop, identity_while_open, Arc::new(AlwaysThere), None, driver);
    assert!(dispatcher.missing_interfaces().is_none(), "the device is open");

    while dispatcher.identity_while_open().strong_count() > 0 {
        tokio::task::yield_now().await;
    }
    assert!(dispatcher.missing_interfaces().is_some_and(|missing| missing.ipv4));
    let exit = dispatcher.engine_exit().now_or_never();
    assert_eq!(exit, Some(None), "the engine has not ended");

    end.send(()).unwrap();
    dispatcher.ended().clone().wait().await;
    assert_eq!(dispatcher.engine_exit().await, Some(DriverExit::Drained(ENDS)));
    dispatcher.shutdown().await;
}

/// A phase can still hold the identity of a device that has closed.
#[skuld::test]
async fn an_engine_has_ended_also_while_the_identity_of_its_device_is_held() {
    let mut dispatcher = build_dispatcher(async {});
    let _held = dispatcher
        .identity_while_open()
        .upgrade()
        .expect("the driver has not run");
    dispatcher.ended().clone().wait().await;

    assert_eq!(dispatcher.engine_exit().await, Some(DriverExit::Drained(ENDS)));
    dispatcher.shutdown().await;
}

#[skuld::test]
fn only_a_lost_adapter_ends_the_session_as_one() {
    let adapter_lost = DriverExit::Drained(EngineEnd::AdapterLost);
    assert_eq!(adapter_lost.session_end(), SessionEnd::AdapterLost(adapter_lost));
    for exit in [
        DriverExit::Drained(EngineEnd::Stopped),
        DriverExit::Drained(EngineEnd::ReadFailed),
        DriverExit::Drained(EngineEnd::DeviceClosed),
        DriverExit::Aborted,
        DriverExit::Panicked,
        DriverExit::AlreadyDrained,
    ] {
        assert_eq!(exit.session_end(), SessionEnd::Other(exit));
    }
}

// open_or_cancel ======================================================================================================

/// A device that tells the thread it closes on.
#[derive(Debug)]
struct StandIn(mpsc::Sender<ThreadId>);

impl Drop for StandIn {
    fn drop(&mut self) {
        let _ = self.0.send(std::thread::current().id());
    }
}

/// The device is open at the cancel, in a system call that cannot be interrupted. The next start must not meet it.
#[skuld::test]
async fn a_cancelled_open_answers_only_once_its_device_is_closed() {
    let (closed, closes) = mpsc::channel();
    let (entered, enters) = oneshot::channel();
    let (release, released) = mpsc::channel::<()>();
    let cancel = CancellationToken::new();
    let open = move |_: &CancellationToken| {
        let device = StandIn(closed);
        entered.send(()).expect("the test awaits it");
        released.recv().expect("the test releases it");
        Ok(device)
    };
    let mut opening = std::pin::pin!(open_or_cancel(&cancel, open, |_| Box::pin(async { Ok(()) })));
    tokio::select! {
        biased;
        _ = &mut opening => panic!("the device is still opening"),
        entered = enters => entered.expect("the open runs"),
    }

    cancel.cancel();
    let early = futures::poll!(&mut opening);
    assert!(early.is_pending(), "a device is open: {early:?}");
    release.send(()).expect("the open waits for it");

    assert!(matches!(opening.await, Ok(None)));
    let closed_on = closes.try_recv().expect("the device is closed by now");
    assert_ne!(closed_on, std::thread::current().id(), "a close blocks");
}

/// The close joins a thread and waits for the system, so it may not hold up the runtime.
#[skuld::test]
async fn a_device_whose_set_up_ends_early_is_closed_on_a_blocking_thread() {
    for is_cancelled in [false, true] {
        let (closed, closes) = mpsc::channel();
        let cancel = CancellationToken::new();
        let cancels = cancel.clone();

        let opened = open_or_cancel(
            &cancel,
            |_| Ok(StandIn(closed)),
            |_| {
                Box::pin(async move {
                    if is_cancelled {
                        cancels.cancel();
                        std::future::pending::<()>().await;
                    }
                    Err(std::io::Error::other("the set-up fails").into())
                })
            },
        )
        .await;

        match is_cancelled {
            true => assert!(matches!(opened, Ok(None)), "{opened:?}"),
            false => assert!(matches!(opened, Err(DispatcherStartError::Io(_))), "{opened:?}"),
        }
        let closed_on = closes.try_recv().expect("the device is closed by now");
        assert_ne!(closed_on, std::thread::current().id(), "cancelled: {is_cancelled}");
    }
}

#[skuld::test]
async fn an_open_that_fails_is_a_cancelled_one_only_after_the_cancel() {
    for is_cancelled in [false, true] {
        let cancel = CancellationToken::new();
        let open = move |cancel: &CancellationToken| -> Result<(), DeviceError> {
            if is_cancelled {
                cancel.cancel();
            }
            Err(DeviceError::NoIpv4)
        };

        let opened = open_or_cancel(&cancel, open, |_| Box::pin(async { Ok(()) })).await;

        match is_cancelled {
            true => assert!(matches!(opened, Ok(None)), "{opened:?}"),
            false => assert!(
                matches!(opened, Err(DispatcherStartError::Device(DeviceError::NoIpv4))),
                "{opened:?}"
            ),
        }
    }
}

#[skuld::test]
async fn a_panic_of_the_open_is_one_of_the_start() {
    let cancel = CancellationToken::new();
    let open = |cancel: &CancellationToken| -> Result<(), DeviceError> {
        cancel.cancel();
        panic!("the open panics")
    };
    let opening = open_or_cancel(&cancel, open, |_| Box::pin(async { Ok(()) }));

    let opened = std::panic::AssertUnwindSafe(opening).catch_unwind().await;

    assert!(opened.is_err());
}
