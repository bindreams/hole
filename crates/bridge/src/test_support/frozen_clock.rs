//! Tokio's clock, standing still.

use std::convert::Infallible;
use std::sync::mpsc;
use std::time::Duration;

/// The clock of a one-thread runtime. It moves only by [`Self::advance`], also when every task waits: a paused clock
/// alone would then jump to the next timer.
pub(crate) struct FrozenClock {
    /// Ends the blocking task, whose run keeps the clock from that jump.
    _held: mpsc::Sender<Infallible>,
}

impl FrozenClock {
    pub(crate) fn new() -> Self {
        let clock = Self::of_a_paused_one();
        tokio::time::pause();
        clock
    }

    /// For a clock that is paused already, and goes on as it was once this is dropped.
    pub(crate) fn of_a_paused_one() -> Self {
        let (held, until_dropped) = mpsc::channel::<Infallible>();
        tokio::task::spawn_blocking(move || until_dropped.recv().is_err());
        Self { _held: held }
    }

    /// Every timer due within `by` fires. A timer counts whole milliseconds, and can be one late.
    pub(crate) async fn advance(&self, by: Duration) {
        tokio::time::advance(by + Duration::from_millis(1)).await;
    }
}
