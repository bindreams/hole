use super::*;

use std::cell::RefCell;
use std::pin::{pin, Pin};
use std::task::{Context, Poll, Waker};

use tokio::sync::oneshot;

use crate::service_stop::StopProgress;

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[skuld::test]
fn the_step_that_is_waited_for() {
    let steps = |update, disconnect| Steps { update, disconnect };
    for (under_way, awaited) in [
        (steps(false, None), None),
        (steps(true, None), Some(StopPhase::FinishUpdate)),
        (steps(false, Some(StopPhase::RestoreDns)), Some(StopPhase::RestoreDns)),
        (steps(true, Some(StopPhase::RestoreDns)), Some(StopPhase::FinishUpdate)),
    ] {
        assert_eq!(under_way.awaited(), awaited, "{under_way:?}");
    }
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
    let task = work.spawn(ended);
    work.disconnect_waits();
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

#[skuld::test]
async fn a_stop_that_waits_names_the_update_and_then_the_disconnect() {
    let reported = RefCell::new(Vec::new());
    let work = DetachedWork::default();
    let (end, ended) = oneshot::channel::<()>();
    let task = work.spawn(ended);
    let update = work.update();
    work.disconnect_waits();

    let mut finish = pin!(work.finish(|phase| reported.borrow_mut().push(phase)));
    assert!(poll_once(finish.as_mut()).is_pending());
    assert_eq!(*reported.borrow(), [StopPhase::FinishUpdate]);

    drop(update);
    assert!(poll_once(finish.as_mut()).is_pending());
    assert_eq!(*reported.borrow(), [StopPhase::FinishUpdate, StopPhase::AcquireProxy]);

    end.send(()).unwrap();
    task.await.unwrap().unwrap();
    finish.await;
}

/// A second Disconnect waits while the first hangs: the step to name is the first one's.
#[skuld::test]
fn a_waiting_disconnect_does_not_hide_the_step_of_the_one_under_way() {
    let work = DetachedWork::default();
    let first = work.disconnect();
    first.enter(StopPhase::ReapPlugins);

    work.disconnect_waits();

    assert_eq!(work.steps.borrow().awaited(), Some(StopPhase::ReapPlugins));
    drop(first);
    assert_eq!(work.steps.borrow().awaited(), None);
}
