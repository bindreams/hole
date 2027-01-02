use super::*;

use std::cell::RefCell;
use std::pin::{pin, Pin};
use std::task::{Context, Poll, Waker};

use tokio::sync::oneshot;

use crate::service_stop::StopProgress;

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// The service's stop, reported through [`StopProgress`]: the checkpoint names the step the Disconnect is in when the
/// stop arrives, and moves with each later one.
#[skuld::test]
async fn a_stop_that_waits_reports_each_step_of_the_disconnect() {
    let reported = RefCell::new(Vec::new());
    let progress = StopProgress::new(|phase| {
        reported.borrow_mut().push(phase);
        Ok(())
    });
    progress.enter(StopPhase::StopRequested);

    let work = DetachedWork::default();
    let (end, ended) = oneshot::channel::<()>();
    let task = work.spawn_proxy_work(ended);
    let steps = work.disconnect();
    steps.enter(StopPhase::RestoreDns);

    let mut finish = pin!(work.finish(|phase| progress.enter(phase)));
    assert!(poll_once(finish.as_mut()).is_pending());
    assert_eq!(*reported.borrow(), [StopPhase::StopRequested, StopPhase::RestoreDns]);

    steps.enter(StopPhase::StopEngine);
    assert!(poll_once(finish.as_mut()).is_pending());
    assert_eq!(
        *reported.borrow(),
        [StopPhase::StopRequested, StopPhase::RestoreDns, StopPhase::StopEngine]
    );

    drop(steps);
    end.send(()).unwrap();
    task.await.unwrap().unwrap();
    finish.await;
}

/// Its own work is no work with the proxy, and the stop does not say so.
#[skuld::test]
async fn a_stop_waits_for_what_the_work_under_way_leads_to() {
    let work = DetachedWork::default();
    let (end_first, first) = oneshot::channel::<()>();
    let (end_second, second) = oneshot::channel::<()>();
    let (begun, has_begun) = oneshot::channel::<()>();
    let later = work.clone();
    work.spawn_access_refresh(async move {
        first.await.unwrap();
        drop(later.spawn_proxy_work(second));
        begun.send(()).unwrap();
    });
    let reported = RefCell::new(Vec::new());
    let mut finish = pin!(work.finish(|phase| reported.borrow_mut().push(phase)));
    assert!(poll_once(finish.as_mut()).is_pending());
    assert_eq!(*reported.borrow(), []);

    end_first.send(()).unwrap();
    has_begun.await.unwrap();
    assert!(poll_once(finish.as_mut()).is_pending(), "it left the second behind");
    assert_eq!(*reported.borrow(), [StopPhase::AcquireProxy]);

    end_second.send(()).unwrap();
    finish.await;
}

/// The next work with the proxy is not that Disconnect.
#[skuld::test]
async fn a_stop_after_a_disconnect_does_not_name_its_last_step() {
    let work = DetachedWork::default();
    let steps = work.disconnect();
    steps.enter(StopPhase::StopEngine);
    drop(steps);
    let (end, ended) = oneshot::channel::<()>();
    work.spawn_proxy_work(ended);
    let reported = RefCell::new(Vec::new());

    let mut finish = pin!(work.finish(|phase| reported.borrow_mut().push(phase)));
    assert!(poll_once(finish.as_mut()).is_pending());
    assert_eq!(*reported.borrow(), [StopPhase::AcquireProxy]);
    end.send(()).unwrap();
    finish.await;
}

/// The stop looks before either task is first polled. It waits for the Disconnect alone, and then for the update.
#[skuld::test]
async fn a_stop_names_work_whose_task_has_not_run() {
    let reported = RefCell::new(Vec::new());
    let work = DetachedWork::default();
    let (end_disconnect, disconnect) = oneshot::channel::<()>();
    let (end_update, update) = oneshot::channel::<()>();
    work.spawn_proxy_work(disconnect);
    work.spawn_update(update);

    let mut finish = pin!(work.finish(|phase| reported.borrow_mut().push(phase)));
    assert!(poll_once(finish.as_mut()).is_pending());
    assert_eq!(*reported.borrow(), [StopPhase::AcquireProxy]);
    end_disconnect.send(()).unwrap();
    finish.await;

    let mut end = pin!(work.end_update(|phase| reported.borrow_mut().push(phase)));
    assert!(poll_once(end.as_mut()).is_pending());
    assert_eq!(*reported.borrow(), [StopPhase::AcquireProxy, StopPhase::EndUpdate]);
    end_update.send(()).unwrap();
    end.await;
}

#[skuld::test]
async fn a_stop_with_nothing_to_wait_for_names_nothing() {
    let work = DetachedWork::default();
    work.finish(|phase| panic!("{phase:?}")).await;
    work.end_update(|phase| panic!("{phase:?}")).await;
}
