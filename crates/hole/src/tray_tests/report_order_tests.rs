//! [`report_orders`](crate::state::state_tests::report_orders), as the tray and the dashboards show and offer them.

use super::*;
use crate::state::state_tests::public_orders;
use crate::state::state_tests::report_orders::{self, Menu, Tray};
use crate::state::ReqKind;

const TRAY: Tray = Tray {
    menu,
    connect_failed: |answer| has_failed(outcome_for_start_response(answer)),
    disconnect_failed: |answer| has_failed(outcome_for_stop_response(answer)),
};

fn menu(snap: &ProxySnapshot) -> Menu {
    let TrayView {
        acts,
        connection,
        lockdown,
    } = TrayView::of(snap);
    Menu {
        status: acts.status,
        items: connection.iter().map(|item| item.text).collect(),
        lockdown: (lockdown.text, lockdown.ticked, lockdown.clickable),
    }
}

fn has_failed(decision: StartDecision) -> bool {
    match decision {
        StartDecision::Outcome(_) => false,
        // The person declines it.
        StartDecision::NeedsElevation => true,
        StartDecision::Fail(_) => true,
    }
}

/// A test for each kind of request, as they run beside each other.
macro_rules! tests_of_the_orders {
    ($table:ident: $($name:ident($kind:ident)),+ $(,)?) => {$(
        #[skuld::test]
        async fn $name() {
            report_orders::$table(&TRAY, ReqKind::$kind).await.assert_none();
        }
    )+};
}

tests_of_the_orders! { a_status_and_this_command:
    no_order_of_any_two_reports_and_a_connect_shows_an_old_one_as_current(Start),
    no_order_of_any_two_reports_and_a_disconnect_shows_an_old_one_as_current(Stop),
    no_order_of_any_two_reports_and_an_unblock_shows_an_old_one_as_current(Unblock),
    no_order_of_any_two_reports_and_lockdown_on_shows_an_old_one_as_current(LockdownOn),
    no_order_of_any_two_reports_and_lockdown_off_shows_an_old_one_as_current(LockdownOff),
}

#[skuld::test]
fn no_order_of_a_refusal_a_publication_and_an_elevated_answer_shows_what_was_before_the_answer() {
    public_orders::a_refused_account(&TRAY);
}

#[skuld::test]
fn what_a_refused_account_read_before_does_not_hide_unblock_network() {
    public_orders::what_was_read_before_says_nothing(&TRAY);
}

#[skuld::test]
async fn no_order_of_a_status_and_a_request_shows_an_old_report_as_current() {
    report_orders::a_status_and_a_request(&TRAY).await.assert_none();
}

tests_of_the_orders! { a_silence_or_another_answer:
    no_silence_around_a_connect_makes_an_old_report_current(Start),
    no_silence_around_a_disconnect_makes_an_old_report_current(Stop),
    no_silence_around_an_unblock_makes_an_old_report_current(Unblock),
    no_silence_around_lockdown_on_makes_an_old_report_current(LockdownOn),
    no_silence_around_lockdown_off_makes_an_old_report_current(LockdownOff),
    no_silence_around_a_status_makes_an_old_report_current(Status),
}

tests_of_the_orders! { a_status_and_two_commands:
    no_order_of_a_connect_and_another_command_shows_an_old_report_as_current(Start),
    no_order_of_a_disconnect_and_another_command_shows_an_old_report_as_current(Stop),
    no_order_of_an_unblock_and_another_command_shows_an_old_report_as_current(Unblock),
    no_order_of_lockdown_on_and_another_command_shows_an_old_report_as_current(LockdownOn),
    no_order_of_lockdown_off_and_another_command_shows_an_old_report_as_current(LockdownOff),
}

tests_of_the_orders! { a_late_status_and_an_elevated_command:
    no_late_status_around_an_elevated_connect_brings_back_what_a_refusal_ended(Start),
    no_late_status_around_an_elevated_disconnect_brings_back_what_a_refusal_ended(Stop),
    no_late_status_around_an_elevated_unblock_brings_back_what_a_refusal_ended(Unblock),
}
