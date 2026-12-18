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

// run_with: action dispatch via the injected seam (no real relaunch/dialog/exit).

#[derive(Default)]
struct Spy {
    spawned: bool,
    dialoged: bool,
    exited: bool,
    spawn_ok: bool,
}

impl Spy {
    fn ok() -> Self {
        Self {
            spawn_ok: true,
            ..Self::default()
        }
    }
}

impl SelfHealOs for Spy {
    fn spawn_successor(&mut self) -> std::io::Result<()> {
        self.spawned = true;
        if self.spawn_ok {
            Ok(())
        } else {
            Err(std::io::Error::other("spawn failed"))
        }
    }
    fn show_reinstall_dialog(&mut self) {
        self.dialoged = true;
    }
    fn request_exit(&mut self) {
        self.exited = true;
    }
}

#[skuld::test]
fn dispatch_relaunch_spawns_then_exits() {
    let mut spy = Spy::ok();
    dispatch(SelfHealAction::Relaunch, &mut spy);
    assert!(spy.spawned && spy.exited && !spy.dialoged);
}

#[skuld::test]
fn dispatch_reinstall_dialogs_then_exits() {
    let mut spy = Spy::ok();
    dispatch(SelfHealAction::Reinstall, &mut spy);
    assert!(spy.dialoged && spy.exited && !spy.spawned);
}

#[skuld::test]
fn dispatch_operate_does_nothing() {
    let mut spy = Spy::ok();
    dispatch(SelfHealAction::Operate, &mut spy);
    assert!(!spy.spawned && !spy.dialoged && !spy.exited);
}

#[skuld::test]
fn dispatch_transient_does_nothing() {
    let mut spy = Spy::ok();
    dispatch(SelfHealAction::Transient, &mut spy);
    assert!(!spy.spawned && !spy.dialoged && !spy.exited);
}

#[skuld::test]
fn dispatch_relaunch_spawn_failure_does_not_exit() {
    let mut spy = Spy::default(); // spawn_ok = false
    dispatch(SelfHealAction::Relaunch, &mut spy);
    assert!(spy.spawned && !spy.exited);
}

// hand_off: the relaunch's order, against launches forwarded around it.

use crate::single_instance::Forward;
use std::sync::{mpsc, Arc};

type Job = Box<dyn FnOnce() + Send>;

/// What reaches the test, which plays the main thread.
enum Step {
    Job(Job),
    Spawned { show_dashboard: bool },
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
    let taken = intake.admit(|| {
        let job: Job = Box::new(move || window.store(true, Ordering::SeqCst));
        queue.send(Step::Job(job)).unwrap();
        Forward::Taken
    });
    assert_eq!(taken, Forward::Taken);

    let healer = {
        let intake = intake.clone();
        std::thread::spawn(move || {
            hand_off(
                &intake,
                |job| {
                    tx.send(Step::Job(job)).unwrap();
                    Ok(())
                },
                move || open.load(Ordering::SeqCst),
                |show_dashboard| {
                    tx.send(Step::Spawned { show_dashboard }).unwrap();
                    Ok(())
                },
            )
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
    healer.join().unwrap().unwrap();
    assert_eq!(
        intake.admit(|| Forward::Taken),
        Forward::Declined,
        "handed off: the app is leaving"
    );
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
    hand_off(&intake, run_at_once, dashboard_open, |_| Ok(())).unwrap();
}

#[skuld::test]
fn a_failed_spawn_leaves_the_app_taking_launches() {
    let intake = LaunchIntake::default();
    let spawn = |_| Err(std::io::Error::other("spawn failed"));
    hand_off(&intake, run_at_once, || false, spawn).unwrap_err();
    assert_eq!(intake.admit(|| Forward::Taken), Forward::Taken);
}

#[skuld::test]
fn a_failed_main_thread_hop_spawns_nothing_and_leaves_the_app_taking_launches() {
    let no_event_loop = |_: Job| Err(std::io::Error::other("no event loop"));
    let drop_the_job = |job: Job| {
        drop(job);
        Ok(())
    };
    let spawn = |_| panic!("no successor without the dashboard's state");
    let intake = LaunchIntake::default();

    hand_off(&intake, no_event_loop, || false, spawn).unwrap_err();
    assert_eq!(intake.admit(|| Forward::Taken), Forward::Taken, "the dispatch failed");

    hand_off(&intake, drop_the_job, || false, spawn).unwrap_err();
    assert_eq!(intake.admit(|| Forward::Taken), Forward::Taken, "the job never ran");
}

#[skuld::test]
fn a_panic_in_the_spawn_leaves_the_app_taking_launches() {
    let intake = LaunchIntake::default();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = hand_off(&intake, run_at_once, || false, |_| panic!("the spawn panicked"));
    }))
    .unwrap_err();
    assert_eq!(intake.admit(|| Forward::Taken), Forward::Taken);
}

#[skuld::test]
fn an_app_that_is_leaving_spawns_no_successor() {
    let intake = LaunchIntake::default();
    intake.leave();
    let spawn = |_| panic!("the person asked the app to exit");
    hand_off(&intake, run_at_once, || false, spawn).unwrap_err();
}
