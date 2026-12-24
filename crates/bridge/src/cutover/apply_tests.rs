use super::*;

fn sample_marker() -> hole_common::update_marker::MarkerInfo {
    hole_common::update_marker::MarkerInfo {
        driver: cosca::identity::ProcessId::current()
            .to_record()
            .expect("persist this process's identity"),
    }
}

#[skuld::test]
fn lockdown_off_without_consent_is_refused() {
    // Under lockdown-off, consent=false must be refused; under lockdown-on,
    // consent is irrelevant (the standing cover holds the gap).
    assert_eq!(consent_gate(false, false), Err(ConsentError::Required));
    assert_eq!(consent_gate(false, true), Ok(()));
    assert_eq!(consent_gate(true, false), Ok(()));
    assert_eq!(consent_gate(true, true), Ok(()));
}

#[skuld::test]
fn concurrent_cutover_detected_via_existing_marker() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!cutover_in_progress(dir.path()), "no marker -> not in progress");
    hole_common::update_marker::claim(dir.path(), &sample_marker(), None).unwrap();
    assert!(cutover_in_progress(dir.path()), "marker present -> in progress (409)");
}

#[cfg(target_os = "macos")]
fn make_bundle_in(dir: &std::path::Path, name: &str, id: &str) -> std::path::PathBuf {
    let app = dir.join(name);
    std::fs::create_dir_all(app.join("Contents").join("MacOS")).unwrap();
    std::fs::write(
        app.join("Contents").join("Info.plist"),
        format!("<plist><dict>\n<key>CFBundleIdentifier</key>\n<string>{id}</string>\n</dict></plist>"),
    )
    .unwrap();
    app
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn preflight_app_dest_anchors_to_the_hole_identity() {
    // An absent hint is rejected; a foreign bundle identity is rejected; a genuine
    // `com.hole.app` passes — all before any marker. The path is a hint, the
    // identity is the trust anchor.
    let dir = tempfile::tempdir().unwrap();
    assert!(preflight_app_dest(None).is_err(), "an absent app_dest must be rejected");

    let evil = make_bundle_in(dir.path(), "Evil.app", "com.evil.app");
    assert!(
        preflight_app_dest(Some(&evil)).is_err(),
        "a foreign bundle identity must be rejected"
    );

    let genuine = make_bundle_in(dir.path(), "Hole.app", "com.hole.app");
    preflight_app_dest(Some(&genuine)).expect("a genuine com.hole.app bundle must pass");
}

/// The images are being swapped when the process is asked to stop.
#[cfg(target_os = "macos")]
#[skuld::test]
async fn a_shutdown_waits_for_the_cutover_that_runs_in_the_bridge() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};

    struct HeldSwap {
        release: mpsc::Receiver<()>,
        swapped: Arc<AtomicBool>,
    }
    impl crate::cutover::os::CutoverOs for HeldSwap {
        fn swap_images(&mut self) -> std::io::Result<()> {
            self.release.recv().map_err(std::io::Error::other)?;
            self.swapped.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn stop_service_wait_stopped(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log_dir = tempfile::tempdir().unwrap();
    let work = DetachedWork::default();
    let (release_tx, release) = mpsc::channel();
    let swapped = Arc::new(AtomicBool::new(false));
    let os = HeldSwap {
        release,
        swapped: Arc::clone(&swapped),
    };

    macos::spawn_inline_task(os, log_dir.path().to_owned(), &work);
    let mut end = std::pin::pin!(work.end_update(|_| {}));
    tokio::select! {
        biased;
        () = &mut end => panic!("the shutdown left the swap behind"),
        () = std::future::ready(()) => {}
    }
    release_tx.send(()).unwrap();
    end.await;

    assert!(swapped.load(Ordering::SeqCst));
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_actor_failure_clears_the_injected_log_dir() {
    // The macOS inline actor SIGTERMs its own process on success, so the only
    // way past `run_cutover` is a swap failure before the SIGTERM. That failure
    // path must clear the marker in the handler-supplied `log_dir` (next to
    // bridge.log), NOT re-resolve `service_log_dir()` — a marker stranded in the
    // wrong dir would make the GUI mask Disconnected forever.
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &sample_marker(), None).unwrap();
    macos::clear_marker_on_actor_failure(Err(std::io::Error::other("swap failed")), dir.path());
    assert!(
        !hole_common::update_marker::is_present(dir.path()),
        "the injected log_dir's marker must be cleared on actor failure"
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn breakaway_only_when_in_job_and_job_permits() {
    // Unconditional CREATE_BREAKAWAY_FROM_JOB fails the spawn when the job
    // forbids it, so request it ONLY when both hold.
    assert!(breakaway_decision(true, true));
    assert!(!breakaway_decision(true, false), "job forbids breakaway");
    assert!(
        !breakaway_decision(false, true),
        "not in a job -> nothing to break out of"
    );
    assert!(!breakaway_decision(false, false));
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn record_spawned_driver_stamps_a_resolved_child() {
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &sample_marker(), None).unwrap();
    let me = cosca::identity::ProcessId::current();

    windows::record_spawned_driver(dir.path(), cosca::identity::Resolved::Found(me)).unwrap();

    let hole_common::update_marker::Marker::Present(got) = hole_common::update_marker::read(dir.path()) else {
        panic!("the stamped marker must be readable");
    };
    assert_eq!(got, me);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn record_spawned_driver_refuses_an_unresolvable_child() {
    // A child that cannot be named at all must not be stamped; the caller then
    // kills the still-suspended child rather than claiming an unverifiable
    // identity.
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &sample_marker(), None).unwrap();
    assert!(windows::record_spawned_driver(dir.path(), cosca::identity::Resolved::Gone).is_err());
    assert!(windows::record_spawned_driver(dir.path(), cosca::identity::Resolved::Unknown).is_err());
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn record_spawned_driver_refuses_when_the_marker_is_unreadable() {
    // Under warn-and-succeed the child is resumed and the marker keeps naming
    // the INITIATOR — the state that reports a failed update on a successful one.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(hole_common::update_marker::MARKER_FILE), b"not json").unwrap();
    let me = cosca::identity::ProcessId::current();

    assert!(windows::record_spawned_driver(dir.path(), cosca::identity::Resolved::Found(me)).is_err());
}

// The post-spawn composition (record->resume, kill-on-any-failure): an injected
// record failure must terminate the still-suspended child AND return Err.
#[cfg(target_os = "windows")]
#[skuld::test]
fn record_resume_or_kill_kills_on_record_failure() {
    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("ran.txt");
    let mut child = windows::spawn_suspended_command(&format!("cmd /c echo x > \"{}\"", sentinel.display())).unwrap();
    let out = windows::record_resume_or_kill(&mut child, Err(std::io::Error::other("record failed")), || {
        panic!("resume must not run after a record failure")
    });
    assert!(out.is_err(), "a record failure returns Err");
    // The child was killed while suspended: it never ran, and wait() returns.
    child.wait().unwrap();
    assert!(!sentinel.exists(), "the killed suspended child never ran");
}

// The failure that killed the child is logged with its cause chain.
#[cfg(target_os = "windows")]
#[skuld::test]
fn record_resume_or_kill_logs_the_cause_of_the_failure() {
    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
    let mut child = windows::spawn_suspended_command("cmd /c exit 0").unwrap();

    let out = windows::record_resume_or_kill(
        &mut child,
        Err(crate::test_support::io_error_hiding(
            crate::test_support::MOCK_ROOT_CAUSE,
        )),
        || panic!("resume must not run after a record failure"),
    );

    assert!(out.is_err(), "a record failure returns Err");
    child.wait().unwrap();
    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_ROOT_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

// The suspend->resume ordering primitive, asserted POSITIVELY: a suspended child
// does not run (its sentinel is absent) until resumed, then it runs (sentinel
// appears). Driven through the `spawn_suspended_command` inner seam so the
// ordering is testable with an arbitrary observable command.
#[cfg(target_os = "windows")]
#[skuld::test]
fn spawn_suspended_child_is_frozen_until_resumed() {
    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("ran.txt");
    let mut child = windows::spawn_suspended_command(&format!("cmd /c echo x > \"{}\"", sentinel.display())).unwrap();
    let pid = child.id();
    assert!(!sentinel.exists(), "a suspended child must not run before resume");
    windows::resume_main_thread(pid).unwrap();
    // Sanctioned external-event wait: a broken resume leaves the child suspended
    // forever, which the test harness surfaces as a timeout, not a hang here.
    child.wait().unwrap();
    assert!(sentinel.exists(), "the child ran only after resume");
}
