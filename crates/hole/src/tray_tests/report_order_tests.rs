//! [`report_orders`](crate::state::state_tests::report_orders), as the tray and the dashboards show and offer them.

use super::*;
use crate::state::state_tests::report_orders::{self, Tray};

const TRAY: Tray = Tray {
    offers_disconnect,
    offers_unblock,
    connect_failed: |answer| has_failed(outcome_for_start_response(answer)),
    disconnect_failed: |answer| has_failed(outcome_for_stop_response(answer)),
};

fn has_failed(decision: StartDecision) -> bool {
    match decision {
        StartDecision::Outcome(_) => false,
        // The person declines it.
        StartDecision::NeedsElevation => true,
        StartDecision::Fail(_) => true,
    }
}

#[skuld::test]
async fn no_order_of_a_status_and_a_request_shows_an_old_report_as_current() {
    report_orders::a_status_and_a_request(&TRAY).await.assert_none();
}

#[skuld::test]
async fn no_silence_and_no_other_answer_makes_an_old_report_current() {
    report_orders::a_silence_or_another_answer(&TRAY).await.assert_none();
}

#[skuld::test]
async fn no_order_of_a_status_and_two_commands_shows_an_old_report_as_current() {
    report_orders::a_status_and_two_commands(&TRAY).await.assert_none();
}
