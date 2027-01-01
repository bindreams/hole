#![allow(clippy::disallowed_methods)] // each test is its own process root; see clippy.toml

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use cosca::identity::ProcessId;
use hole_common::update_marker::MarkerInfo;

use super::*;
use crate::boot_session::{BootSession, StartupChoice, SystemStartup};
use crate::test_support::reap_child::EchoChild;
use crate::test_support::rt;

fn lifecycle() -> Lifecycle {
    Lifecycle::new(CancellationToken::new())
}

/// Whether the lifecycle's lock is free now: asked from inside a closure that must run under it.
fn lock_is_free(lifecycle: &Lifecycle) -> bool {
    lifecycle.inner.state.try_lock().is_ok()
}

fn end(starts: StartsToEnd) {
    rt().block_on(starts.end());
}

#[skuld::test]
fn bridge_phase_table() {
    for (phase, admits) in [(BridgePhase::Serving, true), (BridgePhase::Exiting, false)] {
        assert_eq!(phase.admits_work(), admits, "{phase:?}");

        let lifecycle = lifecycle();
        lifecycle.inner.lock().phase = phase;
        assert_eq!(lifecycle.admit_start().is_ok(), admits, "start in {phase:?}");
        assert_eq!(lifecycle.attach().is_ok(), admits, "attach in {phase:?}");
        assert_eq!(lifecycle.claim_update(created).is_ok(), admits, "update in {phase:?}");
        assert_eq!(lifecycle.begin_exit(|| false).is_ok(), admits, "exit in {phase:?}");
    }
}

#[skuld::test]
fn a_start_admitted_before_an_exit_is_cancelled_and_one_after_it_is_refused() {
    let lifecycle = lifecycle();
    let before = lifecycle.admit_start().unwrap().token;
    let (exiting_tx, exiting_rx) = mpsc::channel();
    let (asking_tx, asking_rx) = mpsc::channel();

    let during = std::thread::scope(|scope| {
        let during = scope.spawn(|| {
            let exiting_rx = exiting_rx;
            exiting_rx.recv().unwrap();
            asking_tx.send(()).unwrap();
            lifecycle.admit_start().map(|start| start.token.is_cancelled())
        });
        let exit = lifecycle
            .begin_exit(|| {
                exiting_tx.send(()).unwrap();
                asking_rx.recv().unwrap();
                assert!(!lock_is_free(&lifecycle), "no start is admitted while an Exit begins");
                false
            })
            .unwrap();
        end(exit);
        during.join().unwrap()
    });

    assert!(before.is_cancelled());
    assert_eq!(during, Err(AdmissionError));
    assert_eq!(lifecycle.admit_start().err(), Some(AdmissionError));
}

#[skuld::test]
fn stopping_the_starts_leaves_later_ones_alone() {
    let lifecycle = lifecycle();
    let before = lifecycle.admit_start().unwrap().token;
    end(lifecycle.stop_starts());
    let after = lifecycle.admit_start().unwrap().token;
    assert!(before.is_cancelled());
    assert!(!after.is_cancelled());
}

#[skuld::test]
fn cancelling_one_start_leaves_the_others_alone() {
    let lifecycle = lifecycle();
    let one = lifecycle.admit_start().unwrap().token;
    let other = lifecycle.admit_start().unwrap().token;
    one.cancel();
    assert!(!other.is_cancelled());
    assert!(!lifecycle.admit_start().unwrap().token.is_cancelled());
}

#[skuld::test]
fn the_process_root_cancels_every_start() {
    let root = CancellationToken::new();
    let lifecycle = Lifecycle::new(root.clone());
    let first = lifecycle.admit_start().unwrap().token;
    end(lifecycle.stop_starts());
    let after_a_disconnect = lifecycle.admit_start().unwrap().token;
    assert!(!after_a_disconnect.is_cancelled());
    root.cancel();
    assert!(first.is_cancelled());
    assert!(after_a_disconnect.is_cancelled());
}

#[skuld::test]
fn an_aborted_exit_admits_work_again() {
    let lifecycle = lifecycle();
    end(lifecycle.begin_exit(|| false).unwrap());
    assert_eq!(lifecycle.attach().err(), Some(AdmissionError));

    lifecycle.abort_exit();

    let _attachment = lifecycle.attach().unwrap();
    assert!(!lifecycle.admit_start().unwrap().token.is_cancelled());
    assert_eq!(lifecycle.claim_update(created), Ok(Ok(CreateOutcome::Created)));
    end(lifecycle.begin_exit(|| false).unwrap());
}

#[skuld::test]
fn a_refused_exit_cancels_no_start() {
    let lifecycle = lifecycle();
    let start = lifecycle.admit_start().unwrap().token;
    assert_eq!(lifecycle.begin_exit(|| true).err(), Some(Refusal::Updating));
    assert!(!start.is_cancelled());
    drop(lifecycle.admit_start().unwrap());
}

/// The update wins: an Exit asked for while the claim is being written waits for it, then sees it.
#[skuld::test]
fn an_update_and_an_exit_cannot_both_begin() {
    let lifecycle = lifecycle();
    let marker = AtomicBool::new(false);
    let (claiming_tx, claiming_rx) = mpsc::channel();
    let (asking_tx, asking_rx) = mpsc::channel();

    let exit = std::thread::scope(|scope| {
        let exit = scope.spawn(|| {
            let claiming_rx = claiming_rx;
            claiming_rx.recv().unwrap();
            asking_tx.send(()).unwrap();
            lifecycle.begin_exit(|| marker.load(Ordering::SeqCst)).err()
        });
        lifecycle
            .claim_update(|| {
                claiming_tx.send(()).unwrap();
                asking_rx.recv().unwrap();
                assert!(!lock_is_free(&lifecycle), "no Exit begins while the marker is written");
                marker.store(true, Ordering::SeqCst);
                created()
            })
            .unwrap()
            .unwrap();
        exit.join().unwrap()
    });

    assert_eq!(exit, Some(Refusal::Updating));
    drop(lifecycle.admit_start().unwrap());
}

/// The Exit wins: an update asked for while the Exit reads the marker is refused, and writes nothing.
#[skuld::test]
fn an_exit_that_begins_first_refuses_the_update() {
    let lifecycle = lifecycle();
    let claimed = AtomicBool::new(false);
    let (reading_tx, reading_rx) = mpsc::channel();
    let (asking_tx, asking_rx) = mpsc::channel();

    let update = std::thread::scope(|scope| {
        let update = scope.spawn(|| {
            let reading_rx = reading_rx;
            reading_rx.recv().unwrap();
            asking_tx.send(()).unwrap();
            lifecycle.claim_update(|| {
                claimed.store(true, Ordering::SeqCst);
                created()
            })
        });
        let exit = lifecycle
            .begin_exit(|| {
                reading_tx.send(()).unwrap();
                asking_rx.recv().unwrap();
                assert!(!lock_is_free(&lifecycle), "no marker is written while an Exit reads it");
                claimed.load(Ordering::SeqCst)
            })
            .unwrap();
        end(exit);
        update.join().unwrap()
    });

    assert_eq!(update, Err(AdmissionError));
    assert!(!claimed.load(Ordering::SeqCst));
}

/// A claim of the marker that wins.
fn created() -> Result<CreateOutcome, std::convert::Infallible> {
    Ok(CreateOutcome::Created)
}

/// From the process's stop on, nothing new is taken on.
#[skuld::test]
fn a_shutdown_refuses_a_start_an_attachment_and_an_exit() {
    let root = CancellationToken::new();
    let lifecycle = Lifecycle::new(root.clone());
    root.cancel();

    assert_eq!(lifecycle.admit_start().err(), Some(AdmissionError));
    assert_eq!(lifecycle.attach().err(), Some(AdmissionError));
    assert_eq!(lifecycle.begin_exit(|| false).err(), Some(Refusal::Exiting));
}

/// From the shutdown on, no update is claimed and no cutover is launched.
#[skuld::test]
fn a_shutdown_refuses_an_update_at_its_claim_and_at_its_launch() {
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let root = CancellationToken::new();
    let lifecycle = Lifecycle::new(root.clone());
    root.cancel();

    let claim = lifecycle.claim_update::<std::io::Error>(|| panic!("claimed"));
    assert_eq!(claim.unwrap_err(), AdmissionError);
    let launch = lifecycle.launch_cutover(|| panic!("launched"));
    assert_eq!(launch.unwrap_err(), AdmissionError);
}

fn claim_marker(log_dir: &Path, driver: cosca::identity::ProcessIdRecord) {
    update_marker::claim(log_dir, &MarkerInfo { driver }, None).unwrap();
}

#[skuld::test]
fn an_abandoned_update_does_not_refuse_an_exit() {
    let log_dir = tempfile::tempdir().unwrap();
    let mut driver = EchoChild::spawn();
    claim_marker(log_dir.path(), driver.record());
    let lifecycle = lifecycle();
    assert_eq!(
        lifecycle.begin_exit(|| update_is_live(log_dir.path())).err(),
        Some(Refusal::Updating),
        "its driver is running"
    );

    driver.release_and_wait();

    assert!(lifecycle.begin_exit(|| update_is_live(log_dir.path())).is_ok());
}

#[skuld::test]
fn no_marker_is_no_update_and_an_unreadable_one_is_an_update() {
    let log_dir = tempfile::tempdir().unwrap();
    assert!(!update_is_live(log_dir.path()));

    claim_marker(log_dir.path(), ProcessId::current().to_record().unwrap());
    assert!(update_is_live(log_dir.path()));

    std::fs::write(log_dir.path().join(update_marker::MARKER_FILE), b"not a marker").unwrap();
    assert!(update_is_live(log_dir.path()));
}

#[skuld::test]
fn an_attachment_counts_until_it_is_dropped() {
    let lifecycle = lifecycle();
    let first = lifecycle.attach().unwrap();
    let second = lifecycle.attach().unwrap();
    assert_eq!(lifecycle.attachments(), 2);
    drop(first);
    assert_eq!(lifecycle.attachments(), 1);

    // An Exit closes no attachment by itself.
    end(lifecycle.begin_exit(|| false).unwrap());
    assert_eq!(lifecycle.attachments(), 1);
    drop(second);
    assert_eq!(lifecycle.attachments(), 0);
}

/// What a command had done when it was recorded.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    noted: bool,
    start_cancelled: bool,
    /// Whether the lifecycle takes anything else meanwhile.
    lock_is_free: bool,
    /// Whether the thread that gave the command does something else meanwhile.
    thread_is_free: bool,
}

/// A record of commands that looks at a start that was admitted earlier, and at who else can go on.
struct Recorder {
    start: CancellationToken,
    lifecycle: Lifecycle,
    commanding: std::thread::ThreadId,
    noted: AtomicBool,
    seen: mpsc::Sender<Seen>,
}

impl BootSession for Recorder {
    fn watch(
        &self,
        _startups: tokio::sync::mpsc::UnboundedSender<SystemStartup>,
        _ready: tokio::sync::oneshot::Sender<()>,
    ) {
        unreachable!("the lifecycle only records");
    }

    fn note_command(&self) {
        assert!(
            !lock_is_free(&self.lifecycle),
            "a start can be admitted before the note"
        );
        self.noted.store(true, Ordering::SeqCst);
    }

    fn record_command(&self) -> std::io::Result<()> {
        let seen = Seen {
            noted: self.noted.load(Ordering::SeqCst),
            start_cancelled: self.start.is_cancelled(),
            lock_is_free: lock_is_free(&self.lifecycle),
            thread_is_free: std::thread::current().id() != self.commanding,
        };
        self.seen.send(seen).unwrap();
        Ok(())
    }

    fn settle(&self, _carry_out: &mut dyn FnMut(StartupChoice) -> bool) {
        unreachable!("the lifecycle only records");
    }
}

/// A start of the bridge's own is no command, and neither is what the bridge refuses. The record is made before the
/// command has an effect, since the bridge can end in the middle of it, and it holds up nothing but that command.
#[skuld::test]
fn a_persons_commands_are_recorded_before_they_have_an_effect() {
    type Command = fn(&Lifecycle);
    fn written(command: CommandRecord) {
        rt().block_on(command.written());
    }
    #[rustfmt::skip]
    let table: [(&str, Command, bool, bool); 6] = [
        // the command; whether it is recorded, whether it ends the starts before it
        ("start",        |lifecycle| written(lifecycle.admit_start().unwrap().command),      true,  false),
        ("disconnect",   |lifecycle| end(lifecycle.stop_starts()),                           true,  true),
        ("unblock",      |lifecycle| written(lifecycle.note_unblock()),                      true,  false),
        ("exit",         |lifecycle| end(lifecycle.begin_exit(|| false).unwrap()),           true,  true),
        ("refused exit", |lifecycle| assert!(lifecycle.begin_exit(|| true).is_err()),        false, false),
        ("boot start",   |lifecycle| drop(lifecycle.admit_boot_start()),                     false, false),
    ];
    for (command, give, recorded, ends_starts) in table {
        let lifecycle = lifecycle();
        let start = lifecycle.admit_boot_start().unwrap();
        let (seen_tx, seen) = mpsc::channel();
        lifecycle.commands_are_given_in(Arc::new(Recorder {
            start: start.clone(),
            lifecycle: lifecycle.clone(),
            commanding: std::thread::current().id(),
            noted: AtomicBool::new(false),
            seen: seen_tx,
        }));

        give(&lifecycle);

        let expected = Seen {
            noted: true,
            start_cancelled: false,
            lock_is_free: true,
            thread_is_free: true,
        };
        let expected = Vec::from_iter(recorded.then_some(expected));
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), expected, "{command}");
        assert_eq!(start.is_cancelled(), ends_starts, "{command}");
    }
}

/// It comes after the command, whose record is still being written.
#[skuld::test]
fn a_start_admitted_while_a_disconnect_is_recorded_is_left_alone() {
    let lifecycle = lifecycle();
    let before = lifecycle.admit_start().unwrap().token;
    let disconnect = lifecycle.stop_starts();
    let after = lifecycle.admit_start().unwrap().token;
    assert!(!before.is_cancelled(), "ended before the record");

    end(disconnect);

    assert!(before.is_cancelled());
    assert!(!after.is_cancelled());
}
