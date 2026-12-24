use std::sync::{mpsc, Arc};

use super::super::single_instance_tests::{argv, claim, claim_on_thread, expect_owner};
use super::super::{receive, ClaimOutcome, Instance};
use super::*;
use crate::relaunch::Successor;
use cosca::identity::Liveness;

/// What a launch on another thread reports, in the order it happens.
#[derive(Debug, PartialEq, Eq)]
enum LaunchEvent {
    /// It waits, holding the intake's lock until the wait has begun: whoever gets the lock next finds it waiting.
    Waits,
    Answered(Forward),
}

/// Admits a launch of `kind`, reporting to `events`. No launch may wait for an exit: the exit waits for its process.
fn admit_reporting(
    intake: &LaunchIntake,
    kind: LaunchKind,
    take: impl FnOnce() -> Forward,
    events: &mpsc::Sender<LaunchEvent>,
) -> Forward {
    let answer = intake.admit_with(kind, take, |phase| {
        assert!(!matches!(*phase, Phase::Exiting { .. }), "a launch waits for an exit");
        events.send(LaunchEvent::Waits).unwrap();
        intake.changed.wait(phase).unwrap()
    });
    events.send(LaunchEvent::Answered(answer)).unwrap();
    answer
}

/// Offers a launch of `kind` on another thread, as the single-instance thread does. `take` is its window work.
fn launch_with(intake: &Arc<LaunchIntake>, kind: LaunchKind, take: fn() -> Forward) -> mpsc::Receiver<LaunchEvent> {
    let (tx, rx) = mpsc::channel();
    let intake = intake.clone();
    std::thread::spawn(move || admit_reporting(&intake, kind, take, &tx));
    rx
}

/// Offers a launch the app would take.
fn launch(intake: &Arc<LaunchIntake>) -> mpsc::Receiver<LaunchEvent> {
    launch_with(intake, LaunchKind::Dashboard, || Forward::Taken)
}

/// The window work of a launch made during an exit, which has none.
fn no_window_work() -> Forward {
    panic!("a launch during an exit starts no window work")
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
    assert_eq!(intake.admit(LaunchKind::Dashboard, || Forward::Taken), Forward::Taken);
    assert_eq!(
        intake.admit(LaunchKind::Dashboard, || Forward::Declined),
        Forward::Declined
    );
}

/// An intake that has handed off to a real successor, and two launches of `kind` that wait: one made during the handoff
/// and one after it.
fn handed_off_with_launches(
    kind: LaunchKind,
) -> (
    Arc<LaunchIntake>,
    crate::test_child::SuccessorProbe,
    [mpsc::Receiver<LaunchEvent>; 2],
) {
    let intake = Arc::new(LaunchIntake::default());
    let handoff = intake.begin_handoff().expect("the app is running");
    let during = launch_with(&intake, kind, no_window_work);
    assert_eq!(during.recv().unwrap(), LaunchEvent::Waits);
    let successor = start_successor(&handoff);
    handoff.complete().unwrap();
    let after = launch_with(&intake, kind, no_window_work);
    assert_eq!(after.recv().unwrap(), LaunchEvent::Waits, "handed off");
    (intake, successor, [during, after])
}

#[skuld::test]
fn a_launch_waits_through_a_handoff_and_is_declined_when_the_app_leaves() {
    let (intake, successor, launches) = handed_off_with_launches(LaunchKind::Dashboard);
    assert_eq!(successor.is_alive(), Liveness::Alive, "the successor takes over");
    intake.leave();
    for events in launches {
        assert_eq!(answer(&events), Forward::Declined);
    }
}

// Declined, the launch would hold the gate and wait for this app's lock, and the exit would wait for the launch.
#[skuld::test]
fn a_launch_waiting_through_a_handoff_is_remembered_by_an_exit() {
    let (intake, _successor, launches) = handed_off_with_launches(LaunchKind::Quiet);
    intake.begin_exit().unwrap();
    for events in launches {
        assert_eq!(answer(&events), Forward::Taken);
    }
    assert_eq!(intake.finish_exit(), Some(LaunchKind::Quiet));
}

// The owner's end closes the connection of the launch it never answered.
#[skuld::test(serial)]
fn a_launch_waiting_through_a_handoff_is_the_next_owner_when_the_app_ends() {
    let dir = tempfile::tempdir().unwrap();
    let mut owner = crate::test_child::HoldChild::spawn_handed_off(dir.path());
    let launch = claim_on_thread(dir.path(), argv(&["hole"]));
    owner.wait_for_launch();

    owner.release();

    let launch = launch.join().unwrap();
    assert!(
        launch.forward_failed.is_none(),
        "the owner's end is a decline: {:?}",
        launch.forward_failed
    );
    expect_owner(launch.outcome);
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
        intake.admit(LaunchKind::Dashboard, || panic!("a leaving app starts no window work")),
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
    assert_eq!(
        intake.admit(LaunchKind::Dashboard, || Forward::Taken),
        Forward::Declined
    );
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
        intake.admit(LaunchKind::Dashboard, || panic!("the window work panicked"))
    }))
    .unwrap_err();

    assert_eq!(intake.admit(LaunchKind::Dashboard, || Forward::Taken), Forward::Taken);
    drop(intake.begin_handoff().expect("the app is running"));
    intake.leave();
    assert_eq!(
        intake.admit(LaunchKind::Dashboard, || Forward::Taken),
        Forward::Declined
    );
}

// Exit ================================================================================================================

#[skuld::test]
fn a_launch_during_exit_is_taken_and_either_end_answers_what_was_asked() {
    #[derive(Debug, Clone, Copy)]
    enum Ask {
        Launch(LaunchKind),
        Reopen,
    }
    use Ask::{Launch, Reopen};
    use LaunchKind::{Dashboard, Quiet};
    let rows: [(&[Ask], Option<LaunchKind>); 7] = [
        (&[], None),
        (&[Launch(Quiet)], Some(Quiet)),
        (&[Launch(Dashboard)], Some(Dashboard)),
        (&[Launch(Quiet), Launch(Dashboard)], Some(Dashboard)),
        (&[Launch(Dashboard), Launch(Quiet)], Some(Dashboard)),
        (&[Launch(Quiet), Reopen], Some(Dashboard)),
        (&[Reopen, Launch(Quiet)], Some(Dashboard)),
    ];
    type End = fn(&LaunchIntake) -> Option<LaunchKind>;
    let ends: [(&str, End); 2] = [
        ("aborted", LaunchIntake::abort_exit),
        ("finished", LaunchIntake::finish_exit),
    ];
    for (asks, answered) in rows {
        for (ended, end) in ends {
            let case = format!("{asks:?}, {ended}");
            let intake = Arc::new(LaunchIntake::default());
            intake.begin_exit().unwrap();
            for ask in asks {
                match *ask {
                    Launch(kind) => assert_eq!(
                        launch_with(&intake, kind, no_window_work).recv().unwrap(),
                        LaunchEvent::Answered(Forward::Taken),
                        "{case}"
                    ),
                    Reopen => assert_eq!(intake.reopen(), ReopenStep::Remembered, "{case}"),
                }
            }
            // A second choice of Exit while the first runs forgets nothing.
            intake.begin_exit().unwrap();
            assert_eq!(end(&intake), answered, "{case}");
        }
    }
}

// The whole path of a second launch: it has its ack, and ends, while the app still exits.
#[skuld::test(serial)]
fn a_launch_forwarded_during_exit_ends_before_the_exit_does() {
    let dir = tempfile::tempdir().unwrap();
    let Instance { lock, listener } = expect_owner(claim(dir.path(), &argv(&["hole"])));
    let intake = Arc::new(LaunchIntake::default());
    intake.begin_exit().unwrap();

    let second = claim_on_thread(dir.path(), argv(&["hole", "--no-show-dashboard"]));
    let conn = listener.accept().unwrap();
    let (tx, events) = mpsc::channel();
    let serving = intake.clone();
    let answering = std::thread::spawn(move || {
        receive(conn, &|_| {
            admit_reporting(&serving, LaunchKind::Quiet, no_window_work, &tx)
        })
    });

    assert_eq!(events.recv().unwrap(), LaunchEvent::Answered(Forward::Taken));
    answering.join().unwrap();
    assert!(matches!(second.join().unwrap().outcome, ClaimOutcome::Forwarded));
    assert_eq!(intake.finish_exit(), Some(LaunchKind::Quiet));
    drop(listener);
    drop(lock);
}

// A launch that waited for a handoff when Exit was chosen must not wait for the exit too.
#[skuld::test]
fn a_launch_waiting_for_a_handoff_is_taken_when_an_exit_overtakes_it() {
    let intake = Arc::new(LaunchIntake::default());
    let handoff = intake.begin_handoff().expect("the app is running");
    let events = launch_with(&intake, LaunchKind::Quiet, no_window_work);
    assert_eq!(events.recv().unwrap(), LaunchEvent::Waits);

    intake.begin_exit().unwrap();
    // Overtaken, the handoff ends as it does once its successor is gone.
    drop(handoff);

    assert_eq!(answer(&events), Forward::Taken);
    assert_eq!(intake.finish_exit(), Some(LaunchKind::Quiet));
}

#[skuld::test]
fn a_reopen_during_exit_is_remembered() {
    let intake = Arc::new(LaunchIntake::default());
    assert_eq!(intake.reopen(), ReopenStep::Open);

    // An exit that failed took what was asked during it.
    intake.begin_exit().unwrap();
    assert_eq!(intake.reopen(), ReopenStep::Remembered);
    assert_eq!(intake.abort_exit(), Some(LaunchKind::Dashboard));
    assert_eq!(intake.reopen(), ReopenStep::Open);
    intake.begin_exit().unwrap();
    assert_eq!(intake.finish_exit(), None);

    // The exit is over: nothing brings the app back.
    assert_eq!(intake.reopen(), ReopenStep::Ignored);
    assert_eq!(intake.abort_exit(), None);
    assert_eq!(
        launch(&intake).recv().unwrap(),
        LaunchEvent::Answered(Forward::Declined)
    );

    // Handing off.
    let intake = LaunchIntake::default();
    let handoff = intake.begin_handoff().expect("the app is running");
    assert_eq!(intake.reopen(), ReopenStep::Open, "no successor yet");
    let _successor = start_successor(&handoff);
    assert_eq!(intake.reopen(), ReopenStep::Open, "the successor is starting");
    handoff.complete().unwrap();
    assert_eq!(intake.reopen(), ReopenStep::Ignored, "handed off");
    intake.leave();
    assert_eq!(intake.reopen(), ReopenStep::Ignored, "leaving");
}

// A successor is a `hole` process: the exit would wait for it, and it waits for this app.
#[skuld::test]
fn an_exit_ends_a_handoffs_successor() {
    // Still starting.
    let intake = LaunchIntake::default();
    let handoff = intake.begin_handoff().expect("the app is running");
    let successor = start_successor(&handoff);
    intake.begin_exit().unwrap();
    assert_eq!(successor.is_alive(), Liveness::Dead, "still starting");

    // Handed over to.
    let intake = Arc::new(LaunchIntake::default());
    let handoff = intake.begin_handoff().expect("the app is running");
    let successor = start_successor(&handoff);
    handoff.complete().unwrap();
    intake.begin_exit().unwrap();
    assert_eq!(successor.is_alive(), Liveness::Dead, "handed over to");
    // The exit failed: with no successor to take over, the app takes launches again.
    assert_eq!(intake.abort_exit(), None);
    assert_eq!(launch(&intake).recv().unwrap(), LaunchEvent::Answered(Forward::Taken));
}

/// The results of a successor's ends, in order. The test keeps a clone, to see that each was asked for.
#[derive(Clone)]
struct StatedEnds(Arc<Mutex<Vec<io::Result<()>>>>);

impl StartedProcess for StatedEnds {
    fn end(&mut self) -> io::Result<()> {
        self.0.lock().unwrap().remove(0)
    }
}

/// Starts a successor in `handoff` that cannot be ended the first time, and can the second time.
fn start_unendable_once(handoff: &Handoff) -> StatedEnds {
    let ends = StatedEnds(Arc::new(Mutex::new(vec![
        Err(io::Error::other("access denied")),
        Ok(()),
    ])));
    handoff.start(|| Ok((ends.clone(), ()))).unwrap();
    ends
}

// The exit would wait for the successor's process, so it has failed, and the person can choose it again.
#[skuld::test]
fn an_exit_that_cannot_end_the_successor_fails_and_can_be_tried_again() {
    // Still starting: the handoff goes on.
    let intake = LaunchIntake::default();
    let handoff = intake.begin_handoff().expect("the app is running");
    let ends = start_unendable_once(&handoff);
    assert_eq!(intake.begin_exit().unwrap_err().to_string(), "access denied");
    assert_eq!(intake.reopen(), ReopenStep::Open, "the successor is still starting");
    handoff.complete().expect("no exit has overtaken the handoff");
    intake.begin_exit().unwrap();
    assert_eq!(intake.reopen(), ReopenStep::Remembered, "exiting");
    assert!(ends.0.lock().unwrap().is_empty(), "the second exit ended the successor");

    // Handed over to: the successor still takes over.
    let intake = LaunchIntake::default();
    let handoff = intake.begin_handoff().expect("the app is running");
    let ends = start_unendable_once(&handoff);
    handoff.complete().unwrap();
    assert_eq!(intake.begin_exit().unwrap_err().to_string(), "access denied");
    assert_eq!(intake.reopen(), ReopenStep::Ignored, "still handed off");
    intake.begin_exit().unwrap();
    assert_eq!(intake.reopen(), ReopenStep::Remembered, "exiting");
    assert!(ends.0.lock().unwrap().is_empty(), "the second exit ended the successor");
}

#[skuld::test]
fn the_process_may_end_only_once_the_app_has_handed_off_or_is_leaving() {
    let intake = LaunchIntake::default();
    assert!(!intake.may_end(), "running");
    let handoff = intake.begin_handoff().expect("the app is running");
    assert!(!intake.may_end(), "handing off");
    let _successor = start_successor(&handoff);
    assert!(!intake.may_end(), "the successor is starting");
    handoff.complete().unwrap();
    assert!(intake.may_end(), "handed off");

    // The handoff's own `app.exit` may come this late.
    intake.begin_exit().unwrap();
    assert!(!intake.may_end(), "exiting");
    intake.abort_exit();
    assert!(!intake.may_end(), "the exit failed");
    intake.leave();
    assert!(intake.may_end(), "leaving");
}

#[skuld::test]
fn a_handoff_does_not_start_during_exit() {
    let intake = LaunchIntake::default();
    let begun_before = intake.begin_handoff().expect("the app is running");
    intake.begin_exit().unwrap();

    let error = begun_before
        .start(|| -> io::Result<(Successor, ())> { panic!("the person chose Exit") })
        .unwrap_err();
    assert_eq!(error.to_string(), "the app was told to exit");
    drop(begun_before);
    assert!(intake.begin_handoff().is_none());
}

#[skuld::test]
fn a_handoff_overtaken_by_an_aborted_exit_fails() {
    /// How far the overtaken handoff had come, and how it ends.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Row {
        BeforeStart,
        BetweenStartAndComplete,
        DroppedWithoutEither,
    }
    /// How far a second handoff, begun after the exit failed, has come when the overtaken one goes on.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Later {
        None,
        Begun,
        Started,
    }

    for row in [
        Row::BeforeStart,
        Row::BetweenStartAndComplete,
        Row::DroppedWithoutEither,
    ] {
        for later in [Later::None, Later::Begun, Later::Started] {
            let case = format!("{row:?}, later handoff: {later:?}");
            let intake = Arc::new(LaunchIntake::default());
            let overtaken = intake.begin_handoff().expect("the app is running");
            let own = (row == Row::BetweenStartAndComplete).then(|| start_successor(&overtaken));
            intake.begin_exit().unwrap();
            intake.abort_exit();
            if let Some(own) = own {
                assert_eq!(own.is_alive(), Liveness::Dead, "{case}");
            }
            let second = (later != Later::None).then(|| {
                let handoff = intake.begin_handoff().expect("the app is running");
                let successor = (later == Later::Started).then(|| start_successor(&handoff));
                (handoff, successor)
            });

            let error = match row {
                Row::BeforeStart => {
                    let error = overtaken
                        .start(|| -> io::Result<(Successor, ())> { panic!("an overtaken handoff spawns nothing") })
                        .unwrap_err();
                    drop(overtaken);
                    Some(error)
                }
                Row::BetweenStartAndComplete => Some(overtaken.complete().unwrap_err()),
                Row::DroppedWithoutEither => {
                    drop(overtaken);
                    None
                }
            };
            if let Some(error) = error {
                assert_eq!(error.to_string(), "the app was told to exit", "{case}");
            }

            match second {
                None => assert_eq!(
                    launch(&intake).recv().unwrap(),
                    LaunchEvent::Answered(Forward::Taken),
                    "{case}: the app is running"
                ),
                Some((handoff, successor)) => {
                    let successor = successor.unwrap_or_else(|| start_successor(&handoff));
                    assert_eq!(successor.is_alive(), Liveness::Alive, "{case}");
                    handoff.complete().unwrap();
                    assert_eq!(successor.is_alive(), Liveness::Alive, "{case}");
                    intake.leave();
                }
            }
        }
    }
}
