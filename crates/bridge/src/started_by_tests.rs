use hole_common::protocol::SessionSource;

use super::*;

#[skuld::test]
fn only_a_connection_that_a_person_asked_for_is_to_be_saved_by_a_later_try() {
    let [before, now] = [1, 2].map(|unblocks| Unsaved { unblocks });
    for (started_by, tried, expected) in [
        (StartedBy::Person, None, Some(now)),
        (StartedBy::Boot, None, None),
        // As the first try left it: an Unblock since then counts.
        (StartedBy::Retry, Some(before), Some(before)),
        (StartedBy::Retry, None, None),
    ] {
        let unsaved = started_by.unsaved(now.unblocks, tried);
        assert_eq!(unsaved, expected, "{started_by:?} after {tried:?}");
    }
}

#[skuld::test]
fn only_a_persons_start_runs_again_after_a_lost_device() {
    assert_eq!(StartedBy::Person.after_lost_device(), LostDevicePlan::StartAgain);
    assert_eq!(StartedBy::Boot.after_lost_device(), LostDevicePlan::HandBack);
    assert_eq!(StartedBy::Retry.after_lost_device(), LostDevicePlan::HandBack);
}

#[skuld::test]
fn a_persons_failed_start_is_tried_again_only_for_a_connection_that_is_on_record() {
    let connected = Target::Connected {
        source: SessionSource::Settings,
    };
    for (started_by, target, expected) in [
        (StartedBy::Person, &connected, true),
        (StartedBy::Person, &Target::Off, false),
        (StartedBy::Person, &Target::Unreadable, false),
        (StartedBy::Boot, &connected, true),
        // An Unblock came meanwhile.
        (StartedBy::Boot, &Target::Off, true),
        (StartedBy::Boot, &Target::Unreadable, true),
        (StartedBy::Retry, &connected, true),
        (StartedBy::Retry, &Target::Off, true),
        (StartedBy::Retry, &Target::Unreadable, true),
    ] {
        let tried_again = |had_config| started_by.is_tried_again(target, had_config);
        assert_eq!(tried_again(true), expected, "{started_by:?} over {target:?}");
        let without_config = expected && started_by != StartedBy::Person;
        assert_eq!(
            tried_again(false),
            without_config,
            "{started_by:?} over {target:?}, without a config"
        );
    }
}
