use std::sync::{mpsc, Arc};

use super::*;

/// What a launch on another thread reports, in the order it happens.
#[derive(Debug, PartialEq, Eq)]
enum LaunchEvent {
    /// It is about to wait, still holding the intake's lock: whoever gets the lock next finds it waiting.
    Waits,
    Answered(Forward),
}

/// Reports the event the intake logs before it waits.
struct WaitReporter(mpsc::Sender<LaunchEvent>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WaitReporter {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target().ends_with("::intake") {
            let _ = self.0.send(LaunchEvent::Waits);
        }
    }
}

/// Offers a launch on another thread, as the single-instance thread does.
fn launch(intake: &Arc<LaunchIntake>) -> mpsc::Receiver<LaunchEvent> {
    use tracing_subscriber::layer::SubscriberExt as _;
    let (tx, rx) = mpsc::channel();
    let intake = intake.clone();
    std::thread::spawn(move || {
        let subscriber = tracing_subscriber::registry().with(WaitReporter(tx.clone()));
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        let answer = intake.admit(|| Forward::Taken);
        tx.send(LaunchEvent::Answered(answer)).unwrap();
    });
    rx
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

    handoff.complete();

    assert_eq!(answer(&events), Forward::Declined);
}

#[skuld::test]
fn a_launch_during_a_handoff_waits_and_is_taken_when_it_fails() {
    let intake = Arc::new(LaunchIntake::default());
    let handoff = intake.begin_handoff().expect("the app is running");
    let events = launch(&intake);
    assert_eq!(events.recv().unwrap(), LaunchEvent::Waits);

    drop(handoff);

    assert_eq!(answer(&events), Forward::Taken);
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
