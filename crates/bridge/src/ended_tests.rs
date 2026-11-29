use super::*;

fn current_thread_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().build().unwrap()
}

#[skuld::test]
fn a_finished_future_has_ended() {
    current_thread_rt().block_on(async {
        let (future, ended) = watched(async {});
        assert!(!ended.has_ended(), "not before the future runs");
        tokio::spawn(future).await.unwrap();
        assert!(ended.has_ended());
        ended.wait().await;
    });
}

#[skuld::test]
fn an_aborted_future_has_ended() {
    current_thread_rt().block_on(async {
        let (future, ended) = watched(std::future::pending::<()>());
        let task = tokio::spawn(future);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(ended.has_ended());
    });
}

#[skuld::test]
fn a_running_future_has_not_ended() {
    current_thread_rt().block_on(async {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (future, ended) = watched(async move {
            let _ = stop_rx.await;
        });
        let task = tokio::spawn(future);
        assert!(!ended.has_ended());
        stop_tx.send(()).unwrap();
        ended.clone().wait().await;
        task.await.unwrap();
    });
}
