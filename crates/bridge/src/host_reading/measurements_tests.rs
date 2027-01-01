use super::*;
use crate::connection::Connection;

impl Answer {
    pub(crate) fn of(measured: Measured) -> Self {
        let measured = Some(measured);
        Self { number: 1, measured }
    }
}

impl Beginning {
    fn idle() -> Self {
        let connection = Connection::default();
        Self {
            changes: Changes {
                connection: connection.changes(),
                block: watch::Sender::new(0).subscribe(),
            },
            connection: ConnectionSample {
                report: connection.report(),
                blocked_until_connected: false,
            },
        }
    }
}

impl Measurements {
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

    let broken = measurements
        .take(|_| false, Beginning::idle, || panic!("a measurement that breaks"))
        .await;
    let next = measurements.take(|_| false, Beginning::idle, move || known).await;

    let expected = (Measured::nothing(), known);
    assert_eq!((broken.measured, next.measured), expected);
}
