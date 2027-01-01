use super::*;

#[skuld::test]
fn only_a_persons_start_runs_again_after_a_lost_device() {
    assert_eq!(StartedBy::Person.after_lost_device(), LostDevicePlan::StartAgain);
    assert_eq!(StartedBy::Boot.after_lost_device(), LostDevicePlan::HandBack);
}
