//! `ManualTask`: a future the test polls by hand, recording whether anything woke it since the last poll. A test of a
//! wake asserts on that record instead of waiting for the woken task to act, so a missing wake fails by assertion,
//! not by a hang.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

struct WokenFlag(AtomicBool);

impl Wake for WokenFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

pub(crate) struct ManualTask<F: Future> {
    future: Pin<Box<F>>,
    flag: Arc<WokenFlag>,
}

impl<F: Future> ManualTask<F> {
    pub(crate) fn new(future: F) -> Self {
        Self {
            future: Box::pin(future),
            flag: Arc::new(WokenFlag(AtomicBool::new(false))),
        }
    }

    /// Poll once, with a waker that records its wake.
    pub(crate) fn poll(&mut self) -> Poll<F::Output> {
        self.flag.0.store(false, Ordering::SeqCst);
        let waker = Waker::from(Arc::clone(&self.flag));
        self.future.as_mut().poll(&mut Context::from_waker(&waker))
    }

    /// Whether something woke the future since the last [`Self::poll`].
    pub(crate) fn woken(&self) -> bool {
        self.flag.0.load(Ordering::SeqCst)
    }

    /// Drive the future, polled first, beside `until` until `until` is ready. The future must not finish meanwhile.
    /// Call [`Self::poll`] afterwards before reading [`Self::woken`]: until then the future's waker is this call's.
    pub(crate) async fn run_until<T>(&mut self, until: impl Future<Output = T>) -> T {
        let mut until = std::pin::pin!(until);
        std::future::poll_fn(|cx| {
            assert!(
                self.future.as_mut().poll(cx).is_pending(),
                "the task finished while it was driven"
            );
            until.as_mut().poll(cx)
        })
        .await
    }

    /// Drive the future, polled first, beside `until` until one of them is ready: `Ok` with the future's output, or
    /// `Err` with `until`'s while the future still waits. A test whose future must end makes `until` the event after
    /// which it should have, so a future that never ends fails by assertion. Not to be polled again after `Ok`.
    pub(crate) async fn finish_or<T>(&mut self, until: impl Future<Output = T>) -> Result<F::Output, T> {
        let mut until = std::pin::pin!(until);
        std::future::poll_fn(|cx| {
            if let Poll::Ready(out) = self.future.as_mut().poll(cx) {
                return Poll::Ready(Ok(out));
            }
            until.as_mut().poll(cx).map(Err)
        })
        .await
    }

    /// The future, for the test to await from here on.
    pub(crate) fn into_future(self) -> Pin<Box<F>> {
        self.future
    }
}
