use super::*;

impl<F> Answer<F> {
    pub(crate) fn of(measured: F) -> Self {
        let measured = Some(measured);
        Self { number: 1, measured }
    }
}

impl<B, F> Measurements<B, F> {
    /// Whether somebody waits for a measurement, or for news of one.
    pub(crate) fn is_waited_for(&self) -> bool {
        self.turns.receiver_count() != 0
    }

    pub(crate) fn is_under_way(&self) -> bool {
        self.turns.borrow().under_way.is_some()
    }

    /// Waits until no measurement is under way.
    pub(crate) async fn ended(&self) {
        let mut turns = self.turns.subscribe();
        drop(turns.wait_for(|turns| turns.under_way.is_none()).await);
    }

    /// Keeps a paused clock from its jump to the next timer while a measurement is under way or waited for, for as long
    /// as this runs: nothing on the runtime does the measuring, so it would count as idle. Not for a measurement that
    /// hangs.
    pub(crate) async fn keep_a_paused_clock(&self) {
        let mut turns = self.turns.subscribe();
        loop {
            turns.changed().await.expect("`self` is a sender");
            // Who waits may come after it began. This one is a receiver too, and waits for none.
            while self.is_under_way() || self.turns.receiver_count() > 1 {
                tokio::task::yield_now().await;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Found {
    Nothing,
    Something,
}

impl Finding for Found {
    const SUBJECT: &'static str = "a mock";
    const THREAD: &'static str = "mock";

    fn nothing() -> Self {
        Self::Nothing
    }
}

#[skuld::test]
async fn a_measurement_that_panics_knows_nothing_and_the_next_one_runs() {
    let measurements = Measurements::<(), Found>::default();

    let broken = measurements
        .take(|_| false, || (), || panic!("a measurement that breaks"))
        .await;
    let next = measurements.take(|_| false, || (), || Found::Something).await;

    assert_eq!((broken.measured, next.measured), (Found::Nothing, Found::Something));
}
