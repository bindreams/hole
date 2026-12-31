use super::*;
use futures::FutureExt;

/// A quiet time that nothing ends.
pub(crate) fn lasting_quiet() -> Quiet {
    let changes = SessionChanges::default();
    let quiet = changes.quiet().now_or_never();
    quiet.expect("nothing is under way")
}

#[skuld::test]
fn quiet_ends_when_a_change_begins_and_comes_back_when_it_has_ended() {
    let changes = SessionChanges::default();
    let before = changes.quiet().now_or_never().expect("nothing is under way");
    assert!(before.lasts());

    let change = changes.clone().begin();
    assert!(!before.lasts());
    assert!(changes.quiet().now_or_never().is_none());

    drop(change);
    assert!(!before.lasts(), "a change has begun since");
    let after = changes.quiet().now_or_never().expect("the change has ended");
    assert!(after.lasts());
}
