use std::sync::{mpsc, Arc};

use super::*;
use cosca::identity::Liveness;

/// What a launch on another thread reports, in the order it happens.
#[derive(Debug, PartialEq, Eq)]
enum LaunchEvent {
    /// It waits, holding the intake's lock until the wait has begun: whoever gets the lock next finds it waiting.
    Waits,
    Answered(Forward),
}

/// Offers a launch on another thread, as the single-instance thread does.
fn launch(intake: &Arc<LaunchIntake>) -> mpsc::Receiver<LaunchEvent> {
    let (tx, rx) = mpsc::channel();
    let intake = intake.clone();
    std::thread::spawn(move || {
        let answer = intake.admit_with(
            || Forward::Taken,
            |phase| {
                tx.send(LaunchEvent::Waits).unwrap();
                intake.changed.wait(phase).unwrap()
            },
        );
        tx.send(LaunchEvent::Answered(answer)).unwrap();
    });
    rx
}

/// Starts a real successor in `handoff` and waits for its READY: until then it needs the pipe it writes to.
fn start_successor(handoff: &Handoff) -> crate::test_child::SuccessorProbe {
    handoff
        .start(|| {
            let (process, successor, wait_until_ready) = crate::test_child::spawn_successor(false)?;
            wait_until_ready()?;
            Ok((successor, process))
        })
        .unwrap()
}

/// The launch's answer, after any number of waits.
fn answer(events: &mpsc::Receiver<LaunchEvent>) -> Forward {
    events
        .iter()
        .find_map(|event| match event {
            LaunchEvent::Waits => None,
            LaunchEvent::Answered(answer) => Some(answer),
        })
        .expect("the launch was answered")
}

#[skuld::test]
fn a_running_app_gives_the_answer_of_its_window_work() {
    let intake = LaunchIntake::default();
    assert_eq!(intake.admit(|| Forward::Taken), Forward::Taken);
    assert_eq!(intake.admit(|| Forward::Declined), Forward::Declined);
}

#[skuld::test]
fn a_launch_during_a_handoff_waits_and_is_declined_when_it_succeeds() {
    let intake = Arc::new(LaunchIntake::default());
    let handoff = intake.begin_handoff().expect("the app is running");
    let events = launch(&intake);
    assert_eq!(events.recv().unwrap(), LaunchEvent::Waits);

    let successor = start_successor(&handoff);
    handoff.complete().unwrap();

    assert_eq!(answer(&events), Forward::Declined);
    assert_eq!(successor.is_alive(), Liveness::Alive, "the successor takes over");
    intake.leave();
}

#[skuld::test]
fn a_launch_during_a_handoff_waits_and_is_taken_when_it_fails() {
    let intake = Arc::new(LaunchIntake::default());
    let handoff = intake.begin_handoff().expect("the app is running");
    let events = launch(&intake);
    assert_eq!(events.recv().unwrap(), LaunchEvent::Waits);

    let successor = start_successor(&handoff);
    drop(handoff);

    assert_eq!(answer(&events), Forward::Taken);
    assert_eq!(successor.is_alive(), Liveness::Dead, "the app stays");
}

#[skuld::test]
fn a_launch_is_declined_once_the_app_is_leaving() {
    let intake = LaunchIntake::default();
    intake.leave();
    assert_eq!(
        intake.admit(|| panic!("a leaving app starts no window work")),
        Forward::Declined
    );
}

// The person chose Exit while self-heal was spawning, and the spawn then failed: the app still goes.
#[skuld::test]
fn a_failed_handoff_does_not_bring_back_an_app_that_is_leaving() {
    let intake = LaunchIntake::default();
    let handoff = intake.begin_handoff().expect("the app is running");
    intake.leave();
    drop(handoff);
    assert_eq!(intake.admit(|| Forward::Taken), Forward::Declined);
}

// An exit that came between the check and the successor's registration would miss the successor.
#[skuld::test]
fn no_exit_comes_between_the_decision_to_start_a_successor_and_the_start() {
    let intake = LaunchIntake::default();
    let handoff = intake.begin_handoff().expect("the app is running");
    let failed = handoff.start(|| -> io::Result<(Successor, ())> {
        assert!(intake.phase.try_lock().is_err(), "`leave` has to wait for the spawn");
        Err(io::Error::other("spawn failed"))
    });
    assert_eq!(failed.unwrap_err().to_string(), "spawn failed");
}

#[skuld::test]
fn a_panic_in_a_launchs_window_work_changes_nothing_for_later_ones() {
    let intake = LaunchIntake::default();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        intake.admit(|| panic!("the window work panicked"))
    }))
    .unwrap_err();

    assert_eq!(intake.admit(|| Forward::Taken), Forward::Taken);
    drop(intake.begin_handoff().expect("the app is running"));
    intake.leave();
    assert_eq!(intake.admit(|| Forward::Taken), Forward::Declined);
}
