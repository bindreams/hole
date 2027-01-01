use super::*;

/// The computer does not sleep while a test runs.
#[skuld::test]
fn now_comes_after_the_last_wake_which_stands_while_the_computer_runs() {
    let (woke, from) = (last_wake().unwrap(), now());
    assert!(woke < from, "{woke:?}, {from:?}");

    let to = now();

    assert!(from <= to, "{from:?}, {to:?}");
    assert_eq!(last_wake().unwrap(), woke);
}
