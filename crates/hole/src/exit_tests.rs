use super::*;
use crate::asked::asked_tests::Task;
use crate::asked::Ask;
use hole::single_instance::{Forward, ReopenStep};

fn begun(asks: &Asks, intake: &LaunchIntake) {
    asks.begin_exit(|| intake.begin_exit()).expect("no exit is under way");
}

/// A launch made during the Exit has its answer already, so the Exit's end acts on it: either the app that stays, or
/// a new one.
#[skuld::test]
async fn the_end_of_an_exit_answers_the_launches_made_during_it() {
    for fails in [false, true] {
        let (asks, intake) = (Asks::default(), LaunchIntake::default());
        begun(&asks, &intake);
        let launch = intake.admit(LaunchKind::Dashboard, || panic!("the app is exiting"));
        assert_eq!(launch, Forward::Taken);
        let asked = asks.ask(Ask::LockdownOff);
        let _told = fails.then(|| asked.failed());
        drop(asked);

        let (outcome, _untold) = run(&asks, &intake, async || true).await;

        let launched = Some(LaunchKind::Dashboard);
        if fails {
            assert_eq!(outcome, ExitOutcome::GivenUp(launched));
            assert!(!intake.may_end(), "the app stays");
            assert_eq!(intake.admit(LaunchKind::Quiet, || Forward::Taken), Forward::Taken);
            assert_eq!(intake.reopen(), ReopenStep::Open);
        } else {
            assert_eq!(outcome, ExitOutcome::Goes(launched));
            assert!(intake.may_end());
            assert_eq!(
                intake.admit(LaunchKind::Quiet, || panic!("the app is going")),
                Forward::Declined
            );
        }
    }
}

/// An app that stays is disconnected.
#[skuld::test]
async fn an_exit_that_is_given_up_has_sent_its_stop() {
    let (asks, intake) = (Asks::default(), LaunchIntake::default());
    begun(&asks, &intake);
    let asked = asks.ask(Ask::LockdownOff);
    let _told = asked.failed();
    let (stopped, stop) = tokio::sync::oneshot::channel();
    let mut stop = Some(stop);
    let stop = || {
        let stop = stop.take().expect("it is sent once");
        async { stop.await.unwrap() }
    };
    let mut exit = Task::spawn(async { run(&asks, &intake, stop).await.0 });
    assert!(exit.poll().is_pending());

    stopped.send(true).unwrap();

    assert!(exit.is_woken());
    assert_eq!(exit.poll(), std::task::Poll::Ready(ExitOutcome::GivenUp(None)));
}

/// The app that the person launched during the Exit, as they launched it. This process may go only once it is ready.
#[skuld::test]
async fn a_launch_made_during_an_exit_starts_the_app_it_asked_for() {
    for (kind, shows_dashboard) in [(LaunchKind::Dashboard, true), (LaunchKind::Quiet, false)] {
        let (tx, steps) = std::sync::mpsc::channel();

        start_again(kind, move |show_dashboard| {
            tx.send(("spawned", show_dashboard)).unwrap();
            let wait_until_ready = move || {
                tx.send(("ready", show_dashboard)).unwrap();
                Ok(())
            };
            Ok(((), wait_until_ready))
        })
        .await;

        let steps: Vec<_> = steps.try_iter().collect();
        assert_eq!(
            steps,
            [("spawned", shows_dashboard), ("ready", shows_dashboard)],
            "{kind:?}"
        );
    }
}
