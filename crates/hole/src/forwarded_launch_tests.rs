use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

#[skuld::test]
fn a_launch_is_taken_once_its_dashboard_is_queued() {
    let opened = Arc::new(AtomicBool::new(false));
    let opens = opened.clone();
    let mut queued = None;

    let answer = answer(
        &LaunchIntake::default(),
        &argv(&["hole"]),
        |job| {
            queued = Some(job);
            Ok(())
        },
        move || opens.store(true, Ordering::SeqCst),
    );

    assert_eq!(answer, Forward::Taken);
    assert!(!opened.load(Ordering::SeqCst), "window work is the main thread's");
    queued.expect("the dashboard was queued")();
    assert!(opened.load(Ordering::SeqCst));
}

#[skuld::test]
fn a_launch_that_asked_for_no_dashboard_is_taken_and_opens_nothing() {
    let answer = answer(
        &LaunchIntake::default(),
        &argv(&["hole", "--no-show-dashboard"]),
        |_| panic!("a quiet launch queues no window work"),
        || panic!("a quiet launch opens no dashboard"),
    );
    assert_eq!(answer, Forward::Taken);
}

#[skuld::test]
fn a_launch_whose_dashboard_cannot_be_queued_is_declined() {
    let answer = answer(
        &LaunchIntake::default(),
        &argv(&["hole"]),
        |_| Err(std::io::Error::other("no event loop")),
        || panic!("the job was never queued"),
    );
    assert_eq!(answer, Forward::Declined);
}

// Remembered as anything else, a quiet launch would open a window that nobody asked for once the exit has ended.
#[skuld::test]
fn a_launch_during_exit_is_remembered_as_what_its_argv_asks_for() {
    for (args, asked) in [
        (&["hole"][..], LaunchKind::Dashboard),
        (&["hole", "--no-show-dashboard"], LaunchKind::Quiet),
    ] {
        let intake = LaunchIntake::default();
        intake.begin_exit();
        let answer = answer(
            &intake,
            &argv(args),
            |_| panic!("a launch during an exit queues no window work"),
            || panic!("a launch during an exit opens no dashboard"),
        );
        assert_eq!(answer, Forward::Taken, "{args:?}");
        assert_eq!(intake.finish_exit(), Some(asked), "{args:?}");
    }
}
