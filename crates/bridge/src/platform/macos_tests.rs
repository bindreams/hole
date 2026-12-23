#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools
use super::*;
use crate::liveness::BridgeLiveness;
use crate::test_support::log_capture::VecWriter;
use std::sync::{Arc, Mutex};

#[skuld::test]
fn plist_contains_label() {
    let plist = generate_plist("/usr/local/bin/hole");
    assert!(plist.contains("com.hole.bridge"), "missing label in plist");
}

#[skuld::test]
fn plist_contains_binary_path() {
    let plist = generate_plist("/opt/hole/hole");
    assert!(plist.contains("/opt/hole/hole"), "missing binary path in plist");
}

#[skuld::test]
fn plist_has_bridge_run_args() {
    let plist = generate_plist("/usr/local/bin/hole");
    // ProgramArguments should include "bridge" and "run" as separate entries
    assert!(plist.contains("<string>bridge</string>"), "missing 'bridge' arg");
    assert!(plist.contains("<string>run</string>"), "missing 'run' arg");
}

#[skuld::test]
fn plist_has_run_at_load() {
    let plist = generate_plist("/usr/local/bin/hole");
    assert!(plist.contains("<key>RunAtLoad</key>"), "missing RunAtLoad");
    assert!(plist.contains("<true/>"), "RunAtLoad should be true");
}

#[skuld::test]
fn plist_has_keep_alive() {
    let plist = generate_plist("/usr/local/bin/hole");
    assert!(plist.contains("<key>KeepAlive</key>"), "missing KeepAlive");
}

#[skuld::test]
fn helper_path_is_stable() {
    assert_eq!(HELPER_PATH, "/Library/PrivilegedHelperTools/com.hole.bridge");
}

#[skuld::test]
fn service_log_dir_const_matches_shared_resolver() {
    // The const is referenced widely here, but the marker lives at the same
    // cross-privilege dir the GUI reads. Pin them equal so they cannot drift.
    assert_eq!(
        std::path::Path::new(SERVICE_LOG_DIR),
        hole_common::update_marker::service_log_dir()
    );
}

#[skuld::test]
async fn serve_until_signal_returns_when_signal_fires() {
    // A server future that never completes, and a shutdown future we control.
    // Firing the shutdown must return control so the daemon's pm.stop()
    // teardown runs — the SIGTERM-graceful behavior under test.
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = std::future::pending::<std::io::Result<()>>();
    let shutdown = async move {
        let _ = rx.await;
    };
    let join = tokio::spawn(serve_until_signal(server, shutdown));
    tx.send(()).unwrap();
    join.await.unwrap();
}

// `ensure_stopped`'s absent-job classification ========================================================================
//
// The macOS half of the "stop, then deregister" rule, and the mirror of
// the Windows `ServiceGone` classification (`service_scm/call_error.rs`). Both
// platforms answer the same question — does the service manager still have a
// job for this label? — and both must answer it BY CAUSE, about the world the
// stop left.

#[skuld::test]
fn launchd_answers_no_such_service_for_a_label_it_does_not_know() {
    // Measures the constant against the running OS rather than asserting it
    // from memory: `LAUNCHD_NO_SUCH_SERVICE` is what the classification of
    // "there is no job to stop" hangs on, and a wrong value turns every clean
    // uninstall into a failure (or, if it collided with success, a silent one).
    let status = std::process::Command::new("launchctl")
        .args(["print", "system/com.hole.bridge.absent-by-construction"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("launchctl is present on every macOS host");
    assert_eq!(
        status.code(),
        Some(LAUNCHD_NO_SUCH_SERVICE),
        "launchctl print must report `no such service` for a label launchd cannot know"
    );
}

#[skuld::test]
fn a_registration_probe_classifies_by_cause() {
    assert_eq!(classify_registration(Ok(Some(0))), Registration::Loaded);
    assert_eq!(
        classify_registration(Ok(Some(LAUNCHD_NO_SUCH_SERVICE))),
        Registration::Absent
    );
    // Anything else is an answer about launchctl, not about the job. Neither
    // an unexpected exit code, a signal, nor a failure to spawn says the
    // bridge is stopped.
    for unusable in [Some(1), Some(37), None] {
        assert!(
            matches!(classify_registration(Ok(unusable)), Registration::Unknown(_)),
            "{unusable:?}"
        );
    }
    assert!(matches!(
        classify_registration(Err(std::io::Error::other("launchctl not found"))),
        Registration::Unknown(_)
    ));
}

#[skuld::test]
fn an_unanswerable_probe_is_never_a_stopped_bridge() {
    // `uninstall_bridge_with` gates deregistration on this returning Ok, and
    // deleting the plist over a still-loaded job leaves a running bridge nothing
    // names.
    let err = ensure_stopped_verdict(Registration::Unknown("launchctl not found".into()))
        .expect_err("an unanswerable probe must fail loud");
    assert!(format!("{err}").contains("launchctl not found"), "{err}");

    assert!(
        ensure_stopped_verdict(Registration::Absent).is_ok(),
        "a label launchd does not know is a label that is not running"
    );

    // Total over `Registration`, not merely over what its one caller passes:
    // a still-loaded job is never a stopped bridge either, whoever asks.
    assert!(ensure_stopped_verdict(Registration::Loaded).is_err());
}

#[skuld::test]
fn a_running_probe_answers_only_from_launchds_own_words() {
    assert!(running_verdict(Registration::Loaded).unwrap());
    assert!(!running_verdict(Registration::Absent).unwrap());
    let err = running_verdict(Registration::Unknown("launchctl not found".into()))
        .expect_err("a probe launchd did not answer says nothing about the job");
    assert!(format!("{err}").contains("launchctl not found"), "{err}");
}

/// launchd's answer to `bootout` for a service target it does not have, read
/// off the running OS. The system domain needs root, so the measurement uses
/// the per-user domain, which is the same launchctl code path with a domain
/// this test can reach: the point is that a bootout against a label launchd
/// does not have exits NON-ZERO with something that is not a stopped bridge —
/// which is why the verdict below comes from a fresh probe and not from the
/// exit code.
#[skuld::test]
fn a_bootout_of_a_label_launchd_does_not_have_fails() {
    let code = std::process::Command::new("launchctl")
        .args([
            "bootout",
            &format!("user/{}/com.hole.bridge.absent-by-construction", unsafe {
                libc::getuid()
            }),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("launchctl is present on every macOS host")
        .code();
    assert!(
        !matches!(code, Some(0)),
        "a bootout of an absent label must not exit 0; classifying this as a stop would report a \
         bridge stopped on the strength of launchd refusing the request"
    );
    assert_ne!(
        code,
        Some(LAUNCHD_NO_SUCH_SERVICE),
        "measured: `bootout` does NOT reuse `print`'s no-such-service code, so an exit-code \
         classifier built on it would be a fix that fixes nothing"
    );
}

#[skuld::test]
fn the_bootout_is_issued_before_launchd_is_asked_anything() {
    // The act first, its consequence classified after: `ensure_stopped`'s only
    // question is whether launchd still has the job, and only an answer taken
    // AFTER the bootout is an answer about the world the bootout left.
    let booted = std::cell::Cell::new(false);
    let result = ensure_stopped_with(
        || {
            booted.set(true);
            Ok(Some(1))
        },
        || {
            assert!(
                booted.get(),
                "launchd must not be asked about a stop that has not happened"
            );
            Registration::Absent
        },
        || Ok(()),
    );
    assert!(result.is_ok(), "{result:?}");
}

#[skuld::test]
fn a_failed_bootout_over_a_job_launchd_no_longer_has_is_a_stopped_bridge() {
    // The job can leave launchd before the bootout (a concurrent `hole bridge
    // uninstall`, an operator's own `launchctl bootout`, the daemon exiting), and
    // the bootout then fails over a bridge that is in fact stopped. That must
    // read as stopped: `uninstall_bridge_with` refuses to deregister on an
    // unconfirmed stop, so the uninstall would otherwise fail.
    for code in [Some(3), Some(LAUNCHD_NO_SUCH_SERVICE), Some(1), None] {
        let result = ensure_stopped_with(|| Ok(code), || Registration::Absent, || Ok(()));
        assert!(
            result.is_ok(),
            "a bootout that exits {code:?} over a label launchd no longer has must read as \
             stopped: {result:?}"
        );
    }
    // Including one that could not be run at all — the verdict is launchd's
    // answer, never launchctl's exit.
    let result = ensure_stopped_with(
        || Err(std::io::Error::other("launchctl not found")),
        || Registration::Absent,
        || Ok(()),
    );
    assert!(result.is_ok(), "{result:?}");
}

#[skuld::test]
fn a_job_still_loaded_is_reported_and_not_waited_for() {
    // A job launchd kept may never end.
    let not_waited_for = || panic!("a job not stopped must not be waited for");

    let err = ensure_stopped_with(|| Ok(Some(1)), || Registration::Loaded, not_waited_for)
        .expect_err("a job launchd still has is never a stopped bridge");
    assert!(format!("{err}").contains(LAUNCHD_LABEL), "{err}");

    let err = ensure_stopped_with(
        || Ok(Some(1)),
        || Registration::Unknown("launchctl not found".into()),
        not_waited_for,
    )
    .expect_err("an unanswerable probe must fail loud");
    assert!(format!("{err}").contains("launchctl not found"), "{err}");
}

#[skuld::test]
fn a_bootout_that_succeeded_asks_launchd_nothing() {
    // One round trip on the path that matters, and nothing re-derived: the
    // act reported success, so there is no second answer that could disagree
    // with it.
    let result = ensure_stopped_with(
        || Ok(Some(0)),
        || panic!("a bootout launchd accepted needs no second opinion"),
        || Ok(()),
    );
    assert!(result.is_ok(), "{result:?}");
}

#[skuld::test]
fn the_stop_waits_for_the_bridge_after_a_bootout() {
    let booted = std::cell::Cell::new(false);
    let waited = std::cell::Cell::new(false);
    ensure_stopped_with(
        || {
            booted.set(true);
            Ok(Some(0))
        },
        || panic!("a bootout launchd accepted needs no second opinion"),
        || {
            // A wait ahead of the bootout would wait on a bridge nobody has told to end.
            assert!(booted.get(), "the wait must follow the bootout");
            waited.set(true);
            Ok(())
        },
    )
    .expect("a bootout launchd accepted stops the bridge");
    assert!(waited.get(), "a bootout returns before the bridge has ended");
}

#[skuld::test]
fn the_stop_waits_when_launchd_has_no_job() {
    // A second attempt after one cut off between the bootout and the bridge's end finds no job.
    let waited = std::cell::Cell::new(false);
    ensure_stopped_with(
        || Ok(Some(3)),
        || Registration::Absent,
        || {
            waited.set(true);
            Ok(())
        },
    )
    .expect("a label launchd does not have is a stopped job");
    assert!(waited.get(), "no job does not say the process has ended");
}

#[skuld::test]
fn a_missing_state_folder_is_a_stopped_bridge() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");

    wait_for_bridge_end(&state_dir).unwrap();

    assert!(!state_dir.try_exists().unwrap(), "the wait must not make the folder");
}

/// Runs `act` with what it logs on this thread written to `writer`.
fn logged<T>(writer: impl std::io::Write + Clone + Send + Sync + 'static, act: impl FnOnce() -> T) -> T {
    use tracing_subscriber::layer::SubscriberExt;

    let layer = tracing_subscriber::fmt::layer()
        .with_writer(move || writer.clone())
        .with_ansi(false);
    let _guard = garter::tracing_test::set_default_in_current_thread(tracing_subscriber::registry().with(layer));
    act()
}

/// A bridge that ends once the stop says it waits for it: lets go of the lock then, and takes the lock file away.
#[derive(Clone)]
struct EndsWhenWaitedFor {
    log: VecWriter,
    held: Arc<Mutex<Option<BridgeLiveness>>>,
    lock: PathBuf,
}

impl std::io::Write for EndsWhenWaitedFor {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        if String::from_utf8_lossy(line).contains("waiting for the bridge") {
            if let Some(held) = self.held.lock().unwrap().take() {
                drop(held);
                std::fs::remove_file(&self.lock).unwrap();
            }
        }
        self.log.write(line)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[skuld::test]
fn the_stop_waits_for_a_bridge_holding_the_lock_and_says_who_must_end() {
    let tmp = tempfile::tempdir().unwrap();
    let bridge = EndsWhenWaitedFor {
        log: VecWriter::new(),
        held: Arc::new(Mutex::new(Some(BridgeLiveness::acquire(tmp.path(), None).unwrap()))),
        lock: tmp.path().join("bridge-liveness.lock"),
    };

    logged(bridge.clone(), || wait_for_bridge_end(tmp.path())).unwrap();

    let log = bridge.log.snapshot_string();
    let line = format!(
        "waiting for the bridge using {} to end; one started by hand must be ended by hand",
        tmp.path().display()
    );
    assert!(log.contains(&line), "{log}");
    // Taking the lock makes its file, so only a stop that then takes it brings the file back.
    assert!(
        bridge.lock.try_exists().unwrap(),
        "the stop must take the lock after saying it waits"
    );
}

#[skuld::test]
fn the_stop_speaks_of_no_wait_when_the_lock_is_free() {
    let tmp = tempfile::tempdir().unwrap();
    let log = VecWriter::new();

    logged(log.clone(), || wait_for_bridge_end(tmp.path())).unwrap();

    let log = log.snapshot_string();
    assert!(!log.contains("waiting"), "{log}");
}

#[skuld::test]
fn a_stop_that_cannot_tell_whether_a_bridge_ended_fails() {
    let refused = ensure_stopped_with(
        || Ok(Some(0)),
        || panic!("a bootout launchd accepted needs no second opinion"),
        || Err(std::io::Error::from_raw_os_error(libc::EMFILE)),
    );
    assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EMFILE));

    for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::EINTR] {
        assert!(may_pass(&std::io::Error::from_raw_os_error(errno)), "{errno}");
    }
    for errno in [libc::EPERM, libc::EACCES, libc::EROFS, libc::ENOSPC, libc::EIO] {
        assert!(!may_pass(&std::io::Error::from_raw_os_error(errno)), "{errno}");
    }
}

#[skuld::test]
fn a_lock_that_cannot_be_opened_does_not_stop_the_uninstall() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let directory = tmp.path().join("directory");
    std::fs::create_dir_all(directory.join("bridge-liveness.lock")).unwrap();
    let link = tmp.path().join("link");
    std::fs::create_dir(&link).unwrap();
    std::fs::write(tmp.path().join("elsewhere"), "").unwrap();
    symlink(tmp.path().join("elsewhere"), link.join("bridge-liveness.lock")).unwrap();
    // A folder that cannot even be looked up.
    let looped = tmp.path().join("looped");
    symlink(&looped, &looped).unwrap();

    for (state_dir, why) in [
        (directory, "the lock file is not a regular file"),
        (link, "the lock file is a symbolic link"),
        (looped, "a directory in the path is a symbolic link"),
        (tmp.path().join("x".repeat(300)), "os error"),
    ] {
        let log = VecWriter::new();

        let stopped = logged(log.clone(), || {
            ensure_stopped_with(
                || Ok(Some(0)),
                || panic!("a bootout launchd accepted needs no second opinion"),
                || wait_for_bridge_end(&state_dir),
            )
        });

        stopped.expect("the uninstall could never finish");
        let log = log.snapshot_string();
        let lock = state_dir.join("bridge-liveness.lock");
        assert!(
            log.contains("WARN") && log.contains(lock.to_str().unwrap()) && log.contains(why),
            "the warning names the file and the error: {log}"
        );
    }
}

#[skuld::test]
fn the_stop_leaves_the_liveness_lock_free() {
    // `release_covers` takes it next, in this process, and the lock contends per handle.
    let tmp = tempfile::tempdir().unwrap();

    wait_for_bridge_end(tmp.path()).unwrap();

    assert!(crate::liveness::BridgeLiveness::try_acquire(tmp.path(), None)
        .unwrap()
        .is_some());
}

#[skuld::test]
fn post_bind_sweep_clears_marker() {
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &super::test_marker(), None).unwrap();
    sweep_marker(dir.path());
    assert!(!hole_common::update_marker::is_present(dir.path()));
    sweep_marker(dir.path()); // idempotent: absent marker is a no-op
}

/// A bridge stopped between an update's extract and its swap: the next one's start leaves neither the marker nor the
/// helper the update staged.
#[skuld::test]
fn the_start_clears_what_a_cutover_cut_short_left() {
    let tmp = tempfile::tempdir().unwrap();
    let log_dir = tmp.path().join("log");
    std::fs::create_dir(&log_dir).unwrap();
    hole_common::update_marker::claim(&log_dir, &super::test_marker(), None).unwrap();
    let folder = tmp.path().join("PrivilegedHelperTools");
    std::fs::create_dir(&folder).unwrap();
    for left in [
        "com.hole.bridge.staged",
        ".com.hole.bridge.staged.4242.0.tmp",
        "com.hole.bridge",
    ] {
        std::fs::write(folder.join(left), b"x").unwrap();
    }
    let stage = crate::cutover::extract::HelperStage {
        path: folder.join("com.hole.bridge.staged"),
        owner: crate::test_support::macos_files::me(),
    };

    sweep_cutover_leftovers(&log_dir, &stage);

    assert!(!hole_common::update_marker::is_present(&log_dir));
    let left: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["com.hole.bridge"]);
}

#[skuld::test]
fn plist_does_not_set_standard_paths() {
    // The FD-level stdio redirect in hole_common::logging::init captures
    // stdout/stderr into bridge.log; a launchd-side capture would only
    // produce duplicate files. If StandardOutPath or StandardErrorPath is
    // reintroduced, this test fails and catches the regression.
    let plist = generate_plist("/usr/local/bin/hole");
    assert!(
        !plist.contains("StandardErrorPath"),
        "plist must not set StandardErrorPath — the FD redirect already captures stderr",
    );
    assert!(
        !plist.contains("StandardOutPath"),
        "plist must not set StandardOutPath — the FD redirect already captures stdout",
    );
}

/// The bootout's own output is the only account of WHY a stop was refused, and
/// `ensure_stopped_verdict(Loaded)` reports that refusal with no cause of its
/// own. The bridge's default filter is a global `info`, so a record below it
/// never reaches `bridge.log` and the operator gets a failed uninstall with
/// nothing to act on.
#[skuld::test]
fn a_bootout_records_what_launchd_said_above_the_default_filter() {
    use tracing_subscriber::fmt;
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    let writer = VecWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::INFO),
    );
    let label = format!("user/{}/com.hole.bridge.absent-by-construction", unsafe {
        libc::getuid()
    });

    let code = {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        launchctl_status("bootout", &["bootout", &label]).expect("launchctl is present on every macOS host")
    };

    assert!(!matches!(code, Some(0)), "the label is absent by construction");
    let captured = writer.snapshot_string();
    assert!(
        captured.contains("launchctl bootout finished"),
        "the bootout's record must clear the default `info` filter, or a refused uninstall \
         explains itself to nobody; captured: {captured:?}"
    );
    // The field, not launchd's wording: `bootout` answers different text for
    // different domain forms, and pinning today's sentence buys nothing the
    // line above does not already prove.
    assert!(
        captured.contains("stderr=") && !captured.contains("stderr=\"\""),
        "launchd's own words are what the record is for, so its stderr must be in it; \
         captured: {captured:?}"
    );
}

#[skuld::test]
fn the_plugin_folder_and_the_runtime_folder_are_the_documented_system_paths() {
    // Spelled out: the DMG test and the docs name these literally.
    assert_eq!(PLUGIN_DIR, "/Library/Application Support/Hole");
    assert_eq!(SERVICE_RUNTIME_DIR, "/var/run/hole");
}

#[skuld::test]
fn the_service_source_is_managed_at_the_plugin_folder_and_never_beside_the_executable() {
    match service_plugin_source(RepairVerdict::default()) {
        PluginSource::Managed {
            layout, runtime_dir, ..
        } => {
            assert_eq!(layout.dir, Path::new(PLUGIN_DIR));
            assert_eq!(layout.owner, (0, 0));
            assert_eq!(runtime_dir, Path::new(SERVICE_RUNTIME_DIR));
        }
        other => panic!("{other:?}"),
    }
}

#[skuld::test]
fn an_explicit_folder_is_refused_unless_it_is_a_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();

    assert!(explicit_plugin_source(file).is_err());
    assert!(explicit_plugin_source(tmp.path().join("absent")).is_err());
    assert!(explicit_plugin_source(tmp.path().to_path_buf()).is_ok());
}

#[skuld::test]
fn anything_left_at_a_path_counts_as_installed_for_the_uninstall_and_nothing_does_not() {
    let tmp = tempfile::tempdir().unwrap();
    let absent = tmp.path().join("absent");
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let folder = tmp.path().join("folder");
    std::fs::create_dir(&folder).unwrap();
    let dangling = tmp.path().join("dangling");
    std::os::unix::fs::symlink(tmp.path().join("nowhere"), &dangling).unwrap();

    assert!(!any_present(&[]));
    assert!(!any_present(&[&absent]));
    // Each kind of leftover alone, with an absent path beside it.
    for left in [&file, &folder, &dangling] {
        assert!(any_present(&[&absent, left]), "{left:?}");
    }
}

/// [`InstalledFiles`] under `root`, as `system()` lays them out under `/`.
fn installed_files_in(root: &Path) -> InstalledFiles {
    InstalledFiles {
        folders: vec![
            (
                "remove the plugin folder",
                root.join("Library/Application Support/Hole"),
            ),
            ("remove the plugin runtime folder", root.join("var/run/hole")),
        ],
        files: vec![
            (
                "remove the launchd plist",
                root.join("Library/LaunchDaemons/com.hole.bridge.plist"),
            ),
            (
                "remove the helper",
                root.join("Library/PrivilegedHelperTools/com.hole.bridge"),
            ),
            (
                "remove an update's staged helper",
                root.join("Library/PrivilegedHelperTools/com.hole.bridge.staged"),
            ),
        ],
        owner: crate::test_support::macos_files::me(),
    }
}

/// What a write of `path` cut short leaves beside it.
fn left_temp_of(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap().to_str().unwrap();
    path.with_file_name(format!(".{name}.4242.0.tmp"))
}

/// Puts each of `installed`'s files and folders in place, the folders with something in them.
fn lay_out(installed: &InstalledFiles) {
    for (_, dir) in &installed.folders {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("ex-ray"), b"x").unwrap();
    }
    for (_, path) in &installed.files {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"x").unwrap();
        std::fs::write(left_temp_of(path), b"half").unwrap();
    }
}

/// An uninstall retry is gated on the presence check: whatever the removal takes, the check looks for.
#[skuld::test]
fn after_the_removal_nothing_is_left_for_a_retry_to_find() {
    let tmp = tempfile::tempdir().unwrap();
    let installed = installed_files_in(tmp.path());
    lay_out(&installed);
    assert!(installed.any_present());

    installed.remove().unwrap();

    assert!(!installed.any_present());
    for (_, dir) in &installed.folders {
        assert!(std::fs::symlink_metadata(dir).is_err(), "{dir:?}");
    }
    for (_, path) in &installed.files {
        for left in [path.clone(), left_temp_of(path)] {
            assert!(std::fs::symlink_metadata(&left).is_err(), "{left:?}");
        }
    }
}

/// Each leftover alone is enough for a retry to run the removal.
#[skuld::test]
fn any_one_leftover_is_found() {
    let tmp = tempfile::tempdir().unwrap();
    let installed = installed_files_in(tmp.path());
    assert!(!installed.any_present());
    let leftovers: Vec<PathBuf> = installed
        .folders
        .iter()
        .map(|(_, dir)| dir.clone())
        .chain(
            installed
                .files
                .iter()
                .flat_map(|(_, path)| [path.clone(), left_temp_of(path)]),
        )
        .collect();
    for left in leftovers {
        std::fs::create_dir_all(left.parent().unwrap()).unwrap();
        std::fs::write(&left, b"x").unwrap();
        assert!(installed.any_present(), "{left:?}");
        std::fs::remove_file(&left).unwrap();
    }
}

/// The update stages the helper where the swap's plain rename can take it, in the installed helper's folder, as the
/// owner the install gives it; and the uninstall removes it.
#[skuld::test]
fn the_service_stages_its_helper_beside_the_one_it_runs() {
    let stage = crate::cutover::extract::HelperStage::system();
    let service = ServiceFiles::system();

    assert_eq!(stage.path.parent(), service.helper.parent());
    assert_ne!(stage.path, service.helper);
    assert_eq!(stage.owner, service.owner);
    assert!(InstalledFiles::system()
        .files
        .iter()
        .any(|(_, path)| *path == stage.path));
}

#[skuld::test]
fn every_removal_that_failed_is_named_in_the_error_and_none_is_an_ok() {
    assert!(remove_all([("one", Ok(())), ("two", Ok(()))]).is_ok());

    let err = remove_all([
        ("remove the folder", Err(std::io::Error::other("busy"))),
        ("remove the plist", Ok(())),
        ("remove the runtime folder", Err(std::io::Error::other("immutable"))),
    ])
    .unwrap_err()
    .to_string();

    assert!(err.contains("remove the folder: busy"), "{err}");
    assert!(err.contains("remove the runtime folder: immutable"), "{err}");
    assert!(!err.contains("plist"), "{err}");
}

#[skuld::test]
fn a_plugin_runtime_folder_that_cannot_be_made_leaves_a_verdict_that_refuses_plugins() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = PluginDirLayout {
        dir: tmp.path().join("Hole"),
        owner: {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(tmp.path()).unwrap();
            (meta.uid(), meta.gid())
        },
    };
    // A file where the runtime folder's parent should be: making the folder fails.
    let blocker = tmp.path().join("file");
    std::fs::write(&blocker, b"x").unwrap();
    let verdict = RepairVerdict::default();

    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(prepare_plugins(layout.clone(), blocker.join("run"), &[], &verdict));

    assert_eq!(verdict.standing(), crate::plugin_repair::Standing::RuntimeDirNotMade);
}

// The files `install` writes ==========================================================================================

mod service_files {
    use super::*;
    use crate::test_support::macos_files::{me, quarantine, xattr_list_len};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const SOURCE_BYTES: &[u8] = b"the hole binary, as the person's app carries it";

    /// The person's app under `root`, holding the binary, writable by all as a careless copy leaves it.
    fn app_with_binary(root: &Path) -> PathBuf {
        let macos = root.join("Hole.app").join("Contents").join("MacOS");
        fs::create_dir_all(&macos).unwrap();
        let source = macos.join("hole");
        fs::write(&source, SOURCE_BYTES).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o777)).unwrap();
        source
    }

    fn files_in(root: &Path, owner: (u32, u32)) -> ServiceFiles {
        ServiceFiles {
            helper: root.join("PrivilegedHelperTools").join("com.hole.bridge"),
            plist: root.join("LaunchDaemons").join("com.hole.bridge.plist"),
            dirs: vec![root.join("log"), root.join("db").join("state")],
            owner,
        }
    }

    /// What `install_as` does before it registers the job.
    fn install_files(files: &ServiceFiles, source: &Path) -> std::io::Result<()> {
        write_service_files(files, &files.open_target(source)?)
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    #[skuld::test]
    fn the_helper_carries_the_sources_bytes_and_none_of_its_attributes() {
        let tmp = tempfile::tempdir().unwrap();
        let source = app_with_binary(&tmp.path().join("Applications"));
        quarantine(&source);
        assert_ne!(xattr_list_len(&source), 0, "the source carries the mark");
        let files = files_in(&tmp.path().join("system"), me());

        install_files(&files, &source).unwrap();

        assert_eq!(fs::read(&files.helper).unwrap(), SOURCE_BYTES);
        assert_eq!(xattr_list_len(&files.helper), 0, "the helper has extended attributes");
        assert_eq!(mode(&files.helper), 0o755);
        assert_eq!(
            fs::read_to_string(&files.plist).unwrap(),
            generate_plist(files.helper.to_str().unwrap())
        );
        assert_eq!(mode(&files.plist), 0o644);
        for dir in &files.dirs {
            assert!(dir.is_dir(), "{dir:?}");
        }
    }

    #[skuld::test]
    fn a_second_install_rewrites_what_the_first_wrote() {
        let tmp = tempfile::tempdir().unwrap();
        let source = app_with_binary(&tmp.path().join("Applications"));
        let files = files_in(&tmp.path().join("system"), me());
        install_files(&files, &source).unwrap();
        let newer = b"the next version of hole";
        fs::write(&source, newer).unwrap();

        install_files(&files, &source).unwrap();

        assert_eq!(fs::read(&files.helper).unwrap(), newer);
        assert_eq!(mode(&files.helper), 0o755);
    }

    /// The bridge being replaced is stopped between the two, so nothing may be left to read after the first.
    #[skuld::test]
    fn the_helper_is_written_from_the_bytes_read_when_the_target_was_opened() {
        let tmp = tempfile::tempdir().unwrap();
        let source = app_with_binary(&tmp.path().join("Applications"));
        let files = files_in(&tmp.path().join("system"), me());
        let target = files.open_target(&source).unwrap();
        fs::remove_file(&source).unwrap();

        write_service_files(&files, &target).unwrap();

        assert_eq!(fs::read(&files.helper).unwrap(), SOURCE_BYTES);
    }

    /// A link at the source's name, in `root`'s apps folder, to a file that is not the app's.
    fn linked_source(root: &Path) -> PathBuf {
        let apps = root.join("Applications");
        fs::create_dir_all(&apps).unwrap();
        let secret = root.join("secret");
        fs::write(&secret, b"not the person's to read").unwrap();
        let source = apps.join("hole");
        std::os::unix::fs::symlink(&secret, &source).unwrap();
        source
    }

    #[skuld::test]
    fn a_source_that_is_a_link_is_refused_when_the_target_is_opened() {
        let tmp = tempfile::tempdir().unwrap();
        let source = linked_source(tmp.path());
        let files = files_in(&tmp.path().join("system"), me());

        let err = files.open_target(&source).err().expect("the source is refused");

        assert!(util::dir::Refusal::from_error(&err).is_some(), "{err:?}");
        assert!(!files.helper.exists(), "a helper was written");
        assert!(!files.plist.exists(), "a plist was written");
        for dir in &files.dirs {
            assert!(!dir.exists(), "{dir:?} was made");
        }
    }

    #[skuld::test]
    fn a_folder_others_can_change_is_refused_for_the_helper_and_the_plist_together() {
        let tmp = tempfile::tempdir().unwrap();
        let files = files_in(tmp.path(), me());
        let folders = [files.helper.parent().unwrap(), files.plist.parent().unwrap()];
        for folder in folders {
            fs::create_dir(folder).unwrap();
            fs::set_permissions(folder, fs::Permissions::from_mode(0o777)).unwrap();
        }

        // A source that would be refused too: the folders are reported first.
        let source = linked_source(&tmp.path().join("source"));

        let err = files.open_target(&source).err().expect("the folders are refused");

        let refusal = util::error::find::<crate::unsafe_folders::UnsafeFolders>(&err).unwrap();
        let refused: Vec<&Path> = refusal.0.iter().map(|folder| folder.path.as_path()).collect();
        assert_eq!(refused, folders);
        for folder in folders {
            assert_eq!(mode(folder), 0o777, "the folder was changed");
        }
    }

    /// As root, on the elevated lane (the `TUN` label): only root can make the app someone else's and see whether the
    /// helper keeps that owner.
    mod as_root {
        use super::*;
        use crate::test_support::macos_files::{access_list_of, add_to_access_list, USER};
        use crate::test_support::skuld_fixtures::TUN;

        #[skuld::test(labels = [TUN], serial = TUN)]
        fn the_removal_finishes_in_folders_someone_else_owns() {
            assert_eq!(me().0, 0, "the elevated lane runs as root");
            let tmp = tempfile::tempdir().unwrap();
            let mut installed = installed_files_in(tmp.path());
            lay_out(&installed);
            installed.folders.clear();
            for (_, path) in &installed.files {
                std::os::unix::fs::chown(path.parent().unwrap(), Some(USER), Some(USER)).unwrap();
            }

            installed.remove().unwrap();

            assert!(!installed.any_present());
        }

        #[skuld::test(labels = [TUN], serial = TUN)]
        fn an_install_leaves_holes_folders_a_person_owns_as_they_are_and_makes_the_missing_one() {
            assert_eq!(me().0, 0, "the elevated lane runs as root");
            let tmp = tempfile::tempdir().unwrap();
            let source = app_with_binary(&tmp.path().join("Applications"));
            let files = files_in(&tmp.path().join("system"), (0, 0));
            let [log, state] = [0, 1].map(|i| files.dirs[i].clone());
            let theirs = [log.as_path(), state.parent().unwrap()];
            for dir in theirs {
                fs::create_dir_all(dir).unwrap();
                fs::set_permissions(dir, fs::Permissions::from_mode(0o777)).unwrap();
                add_to_access_list(dir, "everyone allow add_file,delete_child");
                std::os::unix::fs::chown(dir, Some(USER), Some(USER)).unwrap();
            }
            let as_found = || {
                theirs.map(|dir| {
                    let meta = fs::metadata(dir).unwrap();
                    (meta.uid(), meta.gid(), meta.mode(), access_list_of(dir))
                })
            };
            let before = as_found();

            install_files(&files, &source).unwrap();

            assert_eq!(as_found(), before);
            assert!(state.is_dir(), "{state:?}");
            assert_eq!(fs::read(&files.helper).unwrap(), SOURCE_BYTES);
        }

        #[skuld::test(labels = [TUN], serial = TUN)]
        fn root_owns_everything_install_writes_whoever_owned_the_app_and_what_was_there() {
            assert_eq!(me().0, 0, "the elevated lane runs as root");
            let tmp = tempfile::tempdir().unwrap();
            let apps = tmp.path().join("Applications");
            let source = app_with_binary(&apps);
            quarantine(&source);
            for path in [
                apps.join("Hole.app"),
                apps.join("Hole.app/Contents"),
                apps.join("Hole.app/Contents/MacOS"),
                source.clone(),
            ] {
                std::os::unix::fs::chown(path, Some(USER), Some(USER)).unwrap();
            }
            let files = files_in(&tmp.path().join("system"), (0, 0));
            // What an earlier install left: a helper and a plist the user owns, writable by all.
            for path in [&files.helper, &files.plist] {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, b"left by an earlier install").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap();
                std::os::unix::fs::chown(path, Some(USER), Some(USER)).unwrap();
            }

            install_files(&files, &source).unwrap();

            for (path, path_mode) in [(&files.helper, 0o755), (&files.plist, 0o644)] {
                let meta = fs::symlink_metadata(path).unwrap();
                assert_eq!((meta.uid(), meta.gid()), (0, 0), "{path:?}");
                assert_eq!(meta.mode() & 0o7777, path_mode, "{path:?}");
                assert_eq!(meta.nlink(), 1, "{path:?}");
            }
            assert_eq!(xattr_list_len(&files.helper), 0, "the helper has extended attributes");
            assert_eq!(fs::read(&files.helper).unwrap(), SOURCE_BYTES);
        }
    }
}
