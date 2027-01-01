use super::*;
use crate::test_support::rt;

/// The end of a task that is gone already.
pub(crate) fn already_ended() -> Ended {
    watched(std::future::ready(())).1
}

#[skuld::test]
fn a_task_that_returned_has_ended() {
    rt().block_on(async {
        let (future, ended) = watched(async {});
        assert!(!ended.has_ended(), "not before the future runs");
        tokio::spawn(future).await.unwrap();
        assert!(ended.has_ended());
        ended.wait().await;
    });
}

#[skuld::test]
fn an_aborted_task_has_ended() {
    rt().block_on(async {
        let (future, ended) = watched(std::future::pending::<()>());
        let task = tokio::spawn(future);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(ended.has_ended());
    });
}

#[skuld::test]
fn a_panicked_task_has_ended() {
    rt().block_on(async {
        let (future, ended) = watched(async { panic!("boom") });
        assert!(tokio::spawn(future).await.unwrap_err().is_panic());
        assert!(ended.has_ended());
    });
}

#[skuld::test]
fn a_running_task_ends_for_every_clone_when_it_returns() {
    rt().block_on(async {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (future, ended) = watched(async move { stopped.await.unwrap() });
        let other = ended.clone();
        let task = tokio::spawn(future);
        assert!(!ended.has_ended());

        stop.send(()).unwrap();
        ended.wait().await;
        assert!(other.has_ended());
        task.await.unwrap();
    });
}
