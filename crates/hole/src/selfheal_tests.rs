use super::*;

// `decide` is pure and `#[cfg]`-free; identities are any `PartialEq` token
// (`u8` here, `same_file::Handle` in production).

#[skuld::test]
fn matched_operates() {
    assert_eq!(decide("7", Some("7"), 1u8, Some(1u8)), SelfHealAction::Operate);
}

#[skuld::test]
fn stale_image_relaunches() {
    // running != canonical, version differs ⇒ an update swapped us underneath.
    assert_eq!(decide("6", Some("7"), 1u8, Some(2u8)), SelfHealAction::Relaunch);
}

#[skuld::test]
fn absent_header_with_stale_image_relaunches() {
    // old bridge (no version header) + stale image ⇒ still relaunch.
    assert_eq!(decide("6", None, 1u8, Some(2u8)), SelfHealAction::Relaunch);
}

#[skuld::test]
fn same_image_mismatch_is_reinstall() {
    // I am the installed image but the bridge differs ⇒ genuine misconfig.
    assert_eq!(decide("7", Some("6"), 1u8, Some(1u8)), SelfHealAction::Reinstall);
}

#[skuld::test]
fn canonical_absent_is_transient() {
    // installed file momentarily missing mid-swap ⇒ retry, never fatal.
    assert_eq!(decide("6", Some("7"), 1u8, None::<u8>), SelfHealAction::Transient);
}

// dispatch, with the production handoff around a real successor, and no dialog or exit.

use crate::asked::{Ask, Asks};
use crate::relaunch::Successor;
use crate::single_instance::{Forward, LaunchKind};
use crate::test_child::{spawn_successor, SuccessorProbe};
use cosca::identity::Liveness;
use std::sync::{mpsc, Arc};

/// The requests of an app in which none is open, or an exit has begun.
#[derive(Default)]
struct Requests {
    exit_has_begun: bool,
    log: Log,
}

/// What a relaunch has done, in order.
type Log = Arc<std::sync::Mutex<Vec<&'static str>>>;

impl OpenRequests for Requests {
    fn wait_until_ended(&self) {
        self.log.lock().unwrap().push("ended");
    }
    fn close(&self, is_to_go: impl Fn() -> bool, goes: impl FnOnce()) -> bool {
        self.log.lock().unwrap().push("close");
        if self.exit_has_begun || !is_to_go() {
            return false;
        }
        goes();
        true
    }
}

struct Spy<'a> {
    intake: &'a LaunchIntake,
    spawn_ok: bool,
    successor: Option<SuccessorProbe>,
    dialoged: bool,
    exited: bool,
    log: Log,
}

impl<'a> Spy<'a> {
    fn new(intake: &'a LaunchIntake) -> Self {
        Self {
            intake,
            spawn_ok: true,
            successor: None,
            dialoged: false,
            exited: false,
            log: Log::default(),
        }
    }
}

impl SelfHealOs for Spy<'_> {
    fn spawn_successor(&mut self) -> std::io::Result<()> {
        self.log.lock().unwrap().push("spawn");
        let spawn_ok = self.spawn_ok;
        let seen = &mut self.successor;
        hand_off(
            self.intake,
            run_at_once,
            || false,
            |show_dashboard| {
                if !spawn_ok {
                    return Err(std::io::Error::other("spawn failed"));
                }
                let (process, successor, wait_until_ready) = spawn_successor(show_dashboard)?;
                *seen = Some(process);
                Ok((successor, wait_until_ready))
            },
        )
    }
    fn show_reinstall_dialog(&mut self) {
        self.dialoged = true;
    }
    fn request_exit(&mut self) {
        assert!(self.intake.may_end(), "the app is going before the exit is asked for");
        self.log.lock().unwrap().push("exit");
        self.exited = true;
    }
}

#[skuld::test]
fn dispatch_relaunch_exits_and_leaves_the_successor() {
    let intake = LaunchIntake::default();
    let mut spy = Spy::new(&intake);
    dispatch(SelfHealAction::Relaunch, &intake, &Requests::default(), &mut spy);
    assert!(spy.exited && !spy.dialoged);
    let successor = spy.successor.expect("a successor was spawned");
    assert_eq!(successor.is_alive(), Liveness::Alive);
    intake.leave();
}

#[skuld::test]
fn dispatch_reinstall_dialogs_then_exits() {
    let intake = LaunchIntake::default();
    let mut spy = Spy::new(&intake);
    dispatch(SelfHealAction::Reinstall, &intake, &Requests::default(), &mut spy);
    assert!(spy.dialoged && spy.exited && spy.successor.is_none());
}

#[skuld::test]
fn dispatch_operate_and_transient_do_nothing() {
    for action in [SelfHealAction::Operate, SelfHealAction::Transient] {
        let intake = LaunchIntake::default();
        let mut spy = Spy::new(&intake);
        dispatch(action, &intake, &Requests::default(), &mut spy);
        assert!(spy.successor.is_none() && !spy.dialoged && !spy.exited, "{action:?}");
        assert_eq!(
            intake.admit(LaunchKind::Dashboard, || Forward::Taken),
            Forward::Taken,
            "{action:?}"
        );
    }
}

#[skuld::test]
fn dispatch_relaunch_spawn_failure_does_not_exit() {
    let intake = LaunchIntake::default();
    let mut spy = Spy::new(&intake);
    spy.spawn_ok = false;
    dispatch(SelfHealAction::Relaunch, &intake, &Requests::default(), &mut spy);
    assert!(!spy.exited);
}

/// What the person asked for has not ended when the version mismatch is seen.
#[skuld::test]
fn a_relaunch_waits_for_the_requests_and_closes_before_it_exits() {
    let intake = LaunchIntake::default();
    let mut spy = Spy::new(&intake);
    let requests = Requests {
        log: spy.log.clone(),
        ..Requests::default()
    };

    dispatch(SelfHealAction::Relaunch, &intake, &requests, &mut spy);

    assert_eq!(*spy.log.lock().unwrap(), ["ended", "spawn", "close", "exit"]);
    intake.leave();
}

/// The Exit decides whether the app goes, so the relaunch and the reinstallation do not end it.
#[skuld::test]
fn an_exit_that_overtakes_the_requests_keeps_the_app_from_going() {
    for action in [SelfHealAction::Relaunch, SelfHealAction::Reinstall] {
        let intake = LaunchIntake::default();
        let mut spy = Spy::new(&intake);
        let requests = Requests {
            exit_has_begun: true,
            ..Requests::default()
        };

        dispatch(action, &intake, &requests, &mut spy);

        assert!(!spy.exited, "{action:?}");
        intake.leave();
    }
}

/// An Exit is chosen and given up after the handoff has completed and before its thread goes on.
struct GivenUpExit<'a> {
    spy: Spy<'a>,
    asks: &'a Asks,
    exit_asked_for: bool,
}

impl SelfHealOs for GivenUpExit<'_> {
    fn spawn_successor(&mut self) -> std::io::Result<()> {
        self.spy.spawn_successor()?;
        self.asks.begin_exit(|| self.spy.intake.begin_exit()).unwrap();
        drop(self.asks.ask(Ask::LockdownOff).failed());
        let given_up = || assert_eq!(self.spy.intake.abort_exit(), None);
        tauri::async_runtime::block_on(
            self.asks
                .exit_ended(async || true, given_up, || panic!("it is given up")),
        );
        Ok(())
    }
    fn show_reinstall_dialog(&mut self) {
        self.spy.show_reinstall_dialog();
    }
    fn request_exit(&mut self) {
        self.exit_asked_for = true;
    }
}

/// The app stays, so what the person asks for next is carried out.
#[skuld::test]
fn a_handoff_that_a_given_up_exit_overtook_does_not_close_the_requests() {
    let (asks, intake) = (Asks::default(), LaunchIntake::default());
    let mut os = GivenUpExit {
        spy: Spy::new(&intake),
        asks: &asks,
        exit_asked_for: false,
    };

    dispatch(SelfHealAction::Relaunch, &intake, &asks, &mut os);

    assert!(!intake.may_end(), "the app stays");
    assert_eq!(asks.ask(Ask::Connect).let_out(), Ok(()), "a request after it is taken");
    assert!(!os.exit_asked_for);
}

// hand_off: the relaunch's order, against launches forwarded around it.

type Job = Box<dyn FnOnce() + Send>;

/// What reaches the test, which plays the main thread.
enum Step {
    Job(Job),
    Spawned { show_dashboard: bool },
}

type Ready = fn() -> std::io::Result<()>;

fn no_successor(_: bool) -> std::io::Result<(Successor, Ready)> {
    Err(std::io::Error::other("spawn failed"))
}

fn spawn_after_exit(_: bool) -> std::io::Result<(Successor, Ready)> {
    panic!("the person asked the app to exit")
}

fn run_at_once(job: Job) -> std::io::Result<()> {
    job();
    Ok(())
}

#[skuld::test]
fn a_launch_taken_before_the_handoff_is_seen_by_the_dashboard_read() {
    let intake = Arc::new(LaunchIntake::default());
    let open = Arc::new(AtomicBool::new(false));
    let (tx, main_thread) = mpsc::channel();

    let (window, queue) = (open.clone(), tx.clone());
    let taken = intake.admit(LaunchKind::Dashboard, || {
        let job: Job = Box::new(move || window.store(true, Ordering::SeqCst));
        queue.send(Step::Job(job)).unwrap();
        Forward::Taken
    });
    assert_eq!(taken, Forward::Taken);

    let healer = {
        let intake = intake.clone();
        std::thread::spawn(move || {
            let mut probe = None;
            let outcome = hand_off(
                &intake,
                |job| {
                    tx.send(Step::Job(job)).unwrap();
                    Ok(())
                },
                move || open.load(Ordering::SeqCst),
                |show_dashboard| {
                    tx.send(Step::Spawned { show_dashboard }).unwrap();
                    let (process, successor, wait_until_ready) = spawn_successor(show_dashboard)?;
                    probe = Some(process);
                    Ok((successor, wait_until_ready))
                },
            );
            (outcome, probe)
        })
    };

    // The main thread is busy until the handoff has done something: the launch's window job has not run yet.
    let Step::Job(open_window) = main_thread.recv().unwrap() else {
        panic!("the launch's window job is queued first")
    };
    let Step::Job(read) = main_thread.recv().unwrap() else {
        panic!("the successor was spawned without asking the main thread about the dashboard")
    };
    open_window();
    read();
    let Step::Spawned { show_dashboard } = main_thread.recv().unwrap() else {
        panic!("the read is the handoff's only main-thread job")
    };
    assert!(show_dashboard, "the successor reopens the dashboard the launch opened");
    let (outcome, _successor) = healer.join().unwrap();
    outcome.unwrap();
    assert!(intake.may_end(), "handed off: the app is going");
    intake.leave();
}

// A launch taken after the read would open its window in an app that goes.
#[skuld::test]
fn the_handoff_has_begun_when_the_dashboard_is_read() {
    let intake = Arc::new(LaunchIntake::default());
    let reading = intake.clone();
    let dashboard_open = move || {
        assert!(reading.begin_handoff().is_none(), "a handoff is under way");
        false
    };
    hand_off(&intake, run_at_once, dashboard_open, no_successor).unwrap_err();
}

#[skuld::test]
fn a_failed_spawn_leaves_the_app_taking_launches() {
    let intake = LaunchIntake::default();
    hand_off(&intake, run_at_once, || false, no_successor).unwrap_err();
    assert_eq!(intake.admit(LaunchKind::Dashboard, || Forward::Taken), Forward::Taken);
}

#[skuld::test]
fn a_failed_main_thread_hop_spawns_nothing_and_leaves_the_app_taking_launches() {
    let no_event_loop = |_: Job| Err(std::io::Error::other("no event loop"));
    let drop_the_job = |job: Job| {
        drop(job);
        Ok(())
    };
    let spawn = |_| -> std::io::Result<(Successor, Ready)> { panic!("no successor without the dashboard's state") };
    let intake = LaunchIntake::default();

    hand_off(&intake, no_event_loop, || false, spawn).unwrap_err();
    assert_eq!(
        intake.admit(LaunchKind::Dashboard, || Forward::Taken),
        Forward::Taken,
        "the dispatch failed"
    );

    hand_off(&intake, drop_the_job, || false, spawn).unwrap_err();
    assert_eq!(
        intake.admit(LaunchKind::Dashboard, || Forward::Taken),
        Forward::Taken,
        "the job never ran"
    );
}

#[skuld::test]
fn a_panic_in_the_spawn_leaves_the_app_taking_launches() {
    let intake = LaunchIntake::default();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let spawn = |_| -> std::io::Result<(Successor, Ready)> { panic!("the spawn panicked") };
        let _ = hand_off(&intake, run_at_once, || false, spawn);
    }))
    .unwrap_err();
    assert_eq!(intake.admit(LaunchKind::Dashboard, || Forward::Taken), Forward::Taken);
}

#[skuld::test]
fn an_app_that_is_leaving_spawns_no_successor() {
    let intake = LaunchIntake::default();
    intake.leave();
    hand_off(&intake, run_at_once, || false, spawn_after_exit).unwrap_err();
}

#[skuld::test]
fn an_exit_during_the_dashboard_read_spawns_no_successor() {
    let intake = Arc::new(LaunchIntake::default());
    let exiting = intake.clone();
    let dashboard_open = move || {
        exiting.leave();
        false
    };
    hand_off(&intake, run_at_once, dashboard_open, spawn_after_exit).unwrap_err();
    assert_eq!(
        intake.admit(LaunchKind::Dashboard, || Forward::Taken),
        Forward::Declined
    );
}

/// Runs the handoff with a real successor. `until_ready` gets the wait for its answer, and runs in that wait's place.
fn hand_off_with(
    intake: &LaunchIntake,
    until_ready: impl FnOnce(&mut dyn FnMut()) -> std::io::Result<()>,
) -> (std::io::Result<()>, SuccessorProbe) {
    let mut seen = None;
    let outcome = hand_off(
        intake,
        run_at_once,
        || false,
        |show_dashboard| {
            let (process, successor, wait_until_ready) = spawn_successor(show_dashboard)?;
            seen = Some(process);
            Ok((successor, move || {
                let mut wait_until_ready = Some(wait_until_ready);
                until_ready(&mut || wait_until_ready.take().expect("one wait")().expect("READY"))
            }))
        },
    );
    (outcome, seen.expect("a successor was spawned"))
}

fn assert_an_exit_ended_it(intake: &LaunchIntake, (outcome, successor): (std::io::Result<()>, SuccessorProbe)) {
    outcome.expect_err("the app was told to exit");
    assert_eq!(successor.is_alive(), Liveness::Dead);
    assert_eq!(
        intake.admit(LaunchKind::Dashboard, || Forward::Taken),
        Forward::Declined
    );
}

#[skuld::test]
fn an_exit_while_the_successor_starts_ends_it() {
    let intake = LaunchIntake::default();
    let handoff = hand_off_with(&intake, |_| {
        intake.leave();
        Err(std::io::Error::other("the successor ended without READY"))
    });
    assert_an_exit_ended_it(&intake, handoff);
}

#[skuld::test]
fn an_exit_between_the_successors_answer_and_the_end_of_the_handoff_ends_it() {
    let intake = LaunchIntake::default();
    let handoff = hand_off_with(&intake, |wait_until_ready| {
        wait_until_ready();
        intake.leave();
        Ok(())
    });
    assert_an_exit_ended_it(&intake, handoff);
}

#[skuld::test]
fn a_successor_outlives_the_handoff_unless_an_exit_is_chosen() {
    let intake = LaunchIntake::default();
    let (outcome, successor) = hand_off_with(&intake, |wait_until_ready| {
        wait_until_ready();
        Ok(())
    });
    outcome.unwrap();
    assert_eq!(successor.is_alive(), Liveness::Alive, "the handoff's own exit keeps it");

    intake.leave();
    assert_eq!(successor.is_alive(), Liveness::Dead, "a chosen exit ends it");
}

#[skuld::test]
fn a_successor_that_does_not_come_up_is_ended_and_the_app_takes_launches() {
    let intake = LaunchIntake::default();
    let (outcome, successor) = hand_off_with(&intake, |_| Err(std::io::Error::other("no READY")));
    outcome.unwrap_err();
    assert_eq!(successor.is_alive(), Liveness::Dead);
    assert_eq!(intake.admit(LaunchKind::Dashboard, || Forward::Taken), Forward::Taken);
}
