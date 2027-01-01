use super::*;

impl Answer {
    pub(crate) fn of(measured: Measured) -> Self {
        let measured = Some(measured);
        Self { number: 1, measured }
    }
}

impl Measurements {
    pub(crate) async fn none_under_way(&self) {
        let mut turns = self.turns.subscribe();
        drop(turns.wait_for(|turns| turns.under_way.is_none()).await);
    }

    /// Whether somebody waits for a measurement, or for news of one.
    pub(crate) fn is_waited_for(&self) -> bool {
        self.turns.receiver_count() != 0
    }
}

#[skuld::test]
async fn a_measurement_that_panics_knows_nothing_and_the_next_one_runs() {
    let measurements = Measurements::default();
    let known = Measured {
        presence: CoverPresence::Absent,
        ..Measured::nothing()
    };

    let broken = measurements.take(|| panic!("a measurement that breaks")).await;
    let next = measurements.take(move || known).await;

    let expected = (Some(Measured::nothing()), Some(known));
    assert_eq!((broken.measured, next.measured), expected);
}
