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
    macos::clean_up_after_actor_failure(
        Err(std::io::Error::other("swap failed")),
        dir.path(),
        staged_images(dir.path()).helper,
    );
    assert!(
        !hole_common::update_marker::is_present(dir.path()),
        "the injected log_dir's marker must be cleared on actor failure"
    );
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
fn macos_actor_failure_removes_the_helper_the_update_staged() {
    // The actor failed before the swap took the helper: nothing will, so it must not stay in
    // /Library/PrivilegedHelperTools until the next update or the uninstall.
    let dir = tempfile::tempdir().unwrap();
    let staged = staged_images(dir.path());
    let helper = staged.helper.path().to_path_buf();
    macos::clean_up_after_actor_failure(Err(std::io::Error::other("swap failed")), dir.path(), staged.helper);
    assert!(
        std::fs::symlink_metadata(&helper).is_err(),
        "the staged helper outlived the failed cutover"
    );
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_actor_success_leaves_the_helper_alone() {
    let dir = tempfile::tempdir().unwrap();
    let staged = staged_images(dir.path());
    let helper = staged.helper.path().to_path_buf();
    macos::clean_up_after_actor_failure(Ok(()), dir.path(), staged.helper);
    assert!(helper.exists());
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn macos_cutover_that_cannot_start_removes_the_helper_the_update_staged() {
    // Without a validated app bundle the actor is never built, and the handler returns the error.
    let dir = tempfile::tempdir().unwrap();
    let staged = staged_images(dir.path());
    let helper = staged.helper.path().to_path_buf();
    let err = spawn_actor(staged, "9.9.9", None, dir.path()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        std::fs::symlink_metadata(&helper).is_err(),
        "the staged helper outlived the cutover that never started"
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
