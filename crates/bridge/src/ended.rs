//! A task's end as a value. [`watched`] wraps a task's future, and every [`Ended`] of it reads or awaits the moment
//! that future is gone: it returned, panicked or was aborted. The session's parts (the proxy, the plugin chain, the
//! engine) each report their end through one, so the supervisor awaits a death instead of polling for it.

use std::future::Future;

use tokio::sync::watch;

/// The end of one [`EndNotice`]. Cheap to clone; every clone sees the same end.
#[derive(Clone, Debug)]
pub struct Ended(watch::Receiver<()>);

impl Ended {
    /// Whether the notice is gone.
    pub fn has_ended(&self) -> bool {
        self.0.has_changed().is_err()
    }

    /// Resolves once the notice is gone.
    pub async fn wait(mut self) {
        // Nothing is ever sent: the channel only closes.
        while self.0.changed().await.is_ok() {}
    }
}

/// Ends its [`Ended`] when dropped.
#[derive(Debug)]
pub(crate) struct EndNotice(#[allow(dead_code)] watch::Sender<()>);

/// A notice and the end it gives.
pub(crate) fn notice() -> (EndNotice, Ended) {
    let (notice, ended) = watch::channel(());
    (EndNotice(notice), Ended(ended))
}

/// `future`, which ends the returned [`Ended`] once it is dropped, finished or not.
pub(crate) fn watched<F: Future>(future: F) -> (impl Future<Output = F::Output>, Ended) {
    let (notice, ended) = notice();
    let future = async move {
        let _notice = notice;
        future.await
    };
    (future, ended)
}

#[cfg(test)]
#[path = "ended_tests.rs"]
mod ended_tests;
