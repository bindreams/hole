//! A task's end as a value. [`watched`] wraps a task's future, and every [`Ended`] of it reads or awaits the moment
//! that future is gone: it returned, panicked or was aborted. Each part of a session that runs by itself (the proxy,
//! the plugin chain, the packet engine) reports its end through one.

use std::future::Future;

use tokio::sync::watch;

/// The end of one task. Every clone sees the same end.
#[derive(Clone, Debug)]
pub struct Ended(watch::Receiver<()>);

impl Ended {
    /// Whether the task's future is gone.
    pub fn has_ended(&self) -> bool {
        self.0.has_changed().is_err()
    }

    /// Resolves once the task's future is gone.
    pub async fn wait(mut self) {
        // Nothing is ever sent: the channel only closes.
        while self.0.changed().await.is_ok() {}
    }
}

/// `future`, which ends the returned [`Ended`] once it is dropped, finished or not.
pub(crate) fn watched<F: Future>(future: F) -> (impl Future<Output = F::Output>, Ended) {
    let (notice, ended) = watch::channel(());
    let future = async move {
        let _notice = notice;
        future.await
    };
    (future, Ended(ended))
}

#[cfg(test)]
#[path = "ended_tests.rs"]
pub(crate) mod ended_tests;
