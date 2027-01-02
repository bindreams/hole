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
    use StartFailure::{Cancelled, Failed, NoConfig, Refused};
    let connected = Target::Connected {
        source: SessionSource::Settings,
    };
    for (started_by, target, tried_again) in [
        (StartedBy::Person, &connected, vec![Failed]),
        (StartedBy::Person, &Target::Off, vec![]),
        (StartedBy::Person, &Target::Unreadable, vec![]),
        (StartedBy::Boot, &connected, vec![NoConfig, Failed]),
        // An Unblock came meanwhile.
        (StartedBy::Boot, &Target::Off, vec![NoConfig, Failed]),
        (StartedBy::Boot, &Target::Unreadable, vec![NoConfig, Failed]),
        (StartedBy::Retry, &connected, vec![NoConfig, Failed]),
        (StartedBy::Retry, &Target::Off, vec![NoConfig, Failed]),
        (StartedBy::Retry, &Target::Unreadable, vec![NoConfig, Failed]),
    ] {
        for failure in [Cancelled, NoConfig, Refused, Failed] {
            assert_eq!(
                started_by.is_tried_again(target, failure),
                tried_again.contains(&failure),
                "{started_by:?} over {target:?}: {failure:?}"
            );
        }
    }
}

/// A try of the bridge's own is for a connection that is wanted, also over a record that does not name it.
#[skuld::test]
fn only_a_try_of_the_bridges_own_settles_the_block_as_for_a_connection() {
    let source = SessionSource::Settings;
    let connected = Target::Connected { source: source.clone() };
    for recorded in [Target::Off, Target::Unreadable, connected.clone()] {
        let settled_by = |started_by: StartedBy| started_by.cover_target(&source, recorded.clone());
        assert_eq!(settled_by(StartedBy::Person), recorded);
        assert_eq!(settled_by(StartedBy::Boot), recorded);
        assert_eq!(settled_by(StartedBy::Retry), connected);
    }
}
