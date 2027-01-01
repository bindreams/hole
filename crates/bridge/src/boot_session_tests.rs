use super::*;
use crate::test_support::stated_boot::settle;

/// A bridge run by hand keeps no record, so only its own commands stand.
#[skuld::test]
fn a_bridge_run_by_hand_applies_the_choice_at_each_start_unless_commanded() {
    for _start in 0..2 {
        assert_eq!(settle(&EveryStart, false, true), StartupChoice::Due);
    }
    EveryStart.note_command().unwrap();
    assert_eq!(settle(&EveryStart, true, true), StartupChoice::NotDue);
}
