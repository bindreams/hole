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

/// A cutover whose swap is the closure, and whose restart does nothing.
#[cfg(target_os = "macos")]
struct Swap<F>(Option<F>);

#[cfg(target_os = "macos")]
impl<F: FnOnce() -> std::io::Result<()>> crate::cutover::os::CutoverOs for Swap<F> {
    fn swap_images(&mut self) -> std::io::Result<()> {
        self.0.take().expect("a cutover swaps once")()
    }
    fn stop_service_wait_stopped(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The images are being swapped when the process is asked to stop.
#[cfg(target_os = "macos")]
#[skuld::test]
async fn a_shutdown_waits_for_the_cutover_that_runs_in_the_bridge() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};

    let dir = tempfile::tempdir().unwrap();
    let work = DetachedWork::default();
    let (release_tx, release) = mpsc::channel::<()>();
    let swapped = Arc::new(AtomicBool::new(false));
    let held_swap = {
        let swapped = Arc::clone(&swapped);
        move || {
            release.recv().map_err(std::io::Error::other)?;
            swapped.store(true, Ordering::SeqCst);
            Ok(())
        }
    };

    let staged = staged_images(dir.path()).helper;
    macos::spawn_inline_task(Swap(Some(held_swap)), staged, dir.path().to_owned(), &work);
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

/// Runs the actor's task over `cutover` to its end, with the marker claimed. Returns whether the marker and the staged
/// helper are left.
#[cfg(target_os = "macos")]
fn left_after_the_actor(cutover: impl FnOnce() -> std::io::Result<()> + Send + 'static) -> (bool, bool) {
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &sample_marker(), None).unwrap();
    let staged = staged_images(dir.path()).helper;
    let helper = staged.path().to_path_buf();
    let work = DetachedWork::default();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime
        .block_on(async {
            macos::spawn_inline_task(Swap(Some(cutover)), staged, dir.path().to_path_buf(), &work).await
        })
        .unwrap();
    (hole_common::update_marker::is_present(dir.path()), helper.exists())
}

/// The marker cleared is the one in the handler-supplied `log_dir`, not in a re-resolved `service_log_dir()`: one
/// stranded there would make the GUI mask Disconnected forever. No swap will take the helper either.
#[cfg(target_os = "macos")]
#[skuld::test]
fn an_actor_that_fails_leaves_neither_the_marker_nor_the_staged_helper() {
    assert_eq!(
        left_after_the_actor(|| Err(std::io::Error::other("swap failed"))),
        (false, false)
    );
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn an_actor_that_panics_leaves_neither_the_marker_nor_the_staged_helper() {
    assert_eq!(left_after_the_actor(|| panic!("injected")), (false, false));
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn an_actor_that_succeeds_leaves_the_marker_and_the_helper_alone() {
    assert_eq!(left_after_the_actor(|| Ok(())), (true, true));
}

/// A runtime that is dropped drops the actor's task while its blocking thread runs on: the swap still needs the helper.
#[cfg(target_os = "macos")]
#[skuld::test]
fn the_staged_helper_outlives_a_dropped_task_while_the_swap_runs() {
    use std::sync::mpsc::channel;
    let dir = tempfile::tempdir().unwrap();
    let staged = staged_images(dir.path()).helper;
    let helper = staged.path().to_path_buf();
    let (swapping, swap_started) = channel();
    let (let_the_swap_go_on, go_on) = channel::<()>();
    let (saw, seen) = channel();
    let in_swap = helper.clone();
    let cutover = move || {
        swapping.send(()).unwrap();
        go_on.recv().unwrap();
        saw.send(in_swap.exists()).unwrap();
        Err(std::io::Error::other("swap failed"))
    };
    let work = DetachedWork::default();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let task = {
        let _context = runtime.enter();
        macos::spawn_inline_task(Swap(Some(cutover)), staged, dir.path().to_path_buf(), &work)
    };
    swap_started.recv().unwrap();

    task.abort();
    assert!(
        runtime.block_on(task).unwrap_err().is_cancelled(),
        "the task was dropped"
    );
    let_the_swap_go_on.send(()).unwrap();

    assert!(seen.recv().unwrap(), "the helper went while the swap ran");
    // Waits for the blocking thread.
    drop(runtime);
    assert!(!helper.exists(), "the staged helper outlived the failed cutover");
}

/// `ExtractedImages` whose helper is a file in `dir`.
#[cfg(target_os = "macos")]
fn staged_images(dir: &std::path::Path) -> ExtractedImages {
    let helper = dir.join("com.hole.bridge.staged");
    std::fs::write(&helper, b"the next helper").unwrap();
    ExtractedImages {
        staging_dir: dir.join(".update-staging"),
        app: dir.join("Hole.app"),
        helper: crate::cutover::extract::StagedHelper::new(crate::cutover::extract::HelperStage {
            path: helper,
            owner: crate::test_support::macos_files::me(),
        }),
    }
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_cutover_that_cannot_start_removes_the_helper_the_update_staged() {
    // Without a validated app bundle the actor is never built, and the handler returns the error.
    let dir = tempfile::tempdir().unwrap();
    let staged = staged_images(dir.path());
    let helper = staged.helper.path().to_path_buf();
    let err = spawn_actor(
        staged,
        &accepted_update("9.9.9", "hole-9.9.9-darwin-arm64.tar.gz"),
        None,
        dir.path(),
        &DetachedWork::default(),
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        std::fs::symlink_metadata(&helper).is_err(),
        "the staged helper outlived the cutover that never started"
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_cutover_child_is_given_the_version_in_the_archives_name() {
    for target_version in ["0.8.0", "0.0.1", "9.9.9", "", "test", r"x\..\y", "x/../y"] {
        let update = accepted_update(target_version, "hole-0.8.0-windows-amd64.zip");

        let command = windows::cutover_command(Path::new(r"C:\hole\hole.exe"), Path::new(r"C:\hole\staged"), &update);

        assert_eq!(command.get_program(), r"C:\hole\hole.exe");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "bridge",
                "cutover",
                "--payload",
                r"C:\hole\staged",
                "--target-version",
                "0.8.0"
            ],
            "{target_version:?}"
        );
    }
}

/// What the bridge takes from a request that names `target_version`, for the archive `name`.
fn accepted_update(target_version: &str, name: &str) -> AcceptedUpdate {
    let request = UpdateApplyRequest {
        payload_path: "payload".into(),
        target_version: target_version.into(),
        consent: true,
        sha256sums: String::new(),
        sha256sums_minisig: String::new(),
        asset_name: name.into(),
        app_dest: None,
    };
    AcceptedUpdate::new(request, name.parse().unwrap())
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
