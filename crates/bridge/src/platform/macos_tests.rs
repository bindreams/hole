#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools
use super::*;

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
        let result = ensure_stopped_with(|| Ok(code), || Registration::Absent);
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
    );
    assert!(result.is_ok(), "{result:?}");
}

#[skuld::test]
fn a_failed_bootout_over_a_still_loaded_job_fails_loud() {
    let err = ensure_stopped_with(|| Ok(Some(1)), || Registration::Loaded)
        .expect_err("a job launchd still has is never a stopped bridge");
    assert!(format!("{err}").contains(LAUNCHD_LABEL), "{err}");

    let err = ensure_stopped_with(|| Ok(Some(1)), || Registration::Unknown("launchctl not found".into()))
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
    );
    assert!(result.is_ok(), "{result:?}");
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
    use crate::test_support::log_capture::VecWriter;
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
            dirs: vec![
                (root.join("log"), 0o755),
                (root.join("db"), 0o755),
                (root.join("db").join("state"), 0o700),
            ],
            owner,
        }
    }

    /// What `install_as` does before it registers the job.
    fn install_files(files: &ServiceFiles, source: &Path) -> std::io::Result<()> {
        write_service_files(files, &files.open_target()?, source)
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
        for (dir, dir_mode) in &files.dirs {
            assert_eq!(mode(dir), *dir_mode, "{dir:?}");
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

    #[skuld::test]
    fn a_source_that_is_a_link_is_not_read() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("secret");
        fs::write(&secret, b"not the person's to read").unwrap();
        let apps = tmp.path().join("Applications");
        fs::create_dir_all(&apps).unwrap();
        let source = apps.join("hole");
        std::os::unix::fs::symlink(&secret, &source).unwrap();
        let files = files_in(&tmp.path().join("system"), me());

        let err = install_files(&files, &source).unwrap_err();

        assert!(util::dir::Refusal::from_error(&err).is_some(), "{err:?}");
        assert!(!files.helper.exists(), "a helper was written");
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

        let err = files.open_target().err().expect("the folders are refused");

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
        use crate::test_support::macos_files::{access_list_of, add_to_access_list, run, USER};
        use crate::test_support::skuld_fixtures::TUN;
        use crate::unsafe_folders::{Cause, FolderKind, UnsafeFolder, UnsafeFolders};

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
        fn a_folder_the_service_writes_in_is_refused_until_the_commands_given_are_run() {
            assert_eq!(me().0, 0, "the elevated lane runs as root");
            let tmp = tempfile::tempdir().unwrap();
            let source = app_with_binary(&tmp.path().join("Applications"));
            let files = files_in(&tmp.path().join("system"), (0, 0));
            let [log, db, state] = [0, 1, 2].map(|i| files.dirs[i].0.clone());
            // The log folder is reached by a link root made.
            let moved_log = tmp.path().join("moved log");
            fs::create_dir(&moved_log).unwrap();
            fs::create_dir_all(&state).unwrap();
            std::os::unix::fs::symlink(&moved_log, &log).unwrap();
            // A file of someone else's, and in the state folder their link to a file that is not Hole's.
            let record = state.join("bridge-dns.json");
            fs::write(&record, b"record").unwrap();
            let outside = tmp.path().join("outside");
            fs::write(&outside, b"not Hole's").unwrap();
            add_to_access_list(&outside, "everyone allow read");
            let link = state.join("link");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            std::os::unix::fs::lchown(&link, Some(USER), Some(USER)).unwrap();
            for path in [&record, &outside] {
                std::os::unix::fs::chown(path, Some(USER), Some(USER)).unwrap();
            }
            for dir in [&moved_log, &db, &state] {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o777)).unwrap();
                add_to_access_list(dir, "everyone allow add_file,delete_child,writesecurity");
                std::os::unix::fs::chown(dir, Some(USER), Some(USER)).unwrap();
            }

            let err = files.open_target().err().expect("the folders are refused");

            let refused = |path: &Path| UnsafeFolder {
                path: path.to_path_buf(),
                kind: FolderKind::Own,
                causes: vec![
                    Cause::Owner { uid: USER },
                    Cause::Mode { mode: 0o777 },
                    Cause::AccessList,
                ],
            };
            let refusal = util::error::find::<UnsafeFolders>(&err).unwrap();
            // `state` is not looked at while the folder it is in is refused.
            assert_eq!(refusal.0, [refused(&log), refused(&db)]);
            for dir in [&moved_log, &db, &state] {
                assert_eq!((fs::metadata(dir).unwrap().uid(), mode(dir)), (USER, 0o777), "{dir:?}");
                assert!(!access_list_of(dir).is_empty(), "{dir:?}");
            }
            let outside_list = access_list_of(&outside);

            for line in refusal.instructions().lines() {
                if let Some(command) = line.strip_prefix("sudo ") {
                    run("/bin/sh", &["-c".as_ref(), command.as_ref()]);
                }
            }
            install_files(&files, &source).unwrap();

            assert_eq!(crate::dir_ops::read_vouched_file(&record).unwrap(), b"record");
            assert_eq!(fs::symlink_metadata(&link).unwrap().uid(), USER, "the link");
            assert_eq!(fs::metadata(&outside).unwrap().uid(), USER, "the link's target");
            assert_eq!(access_list_of(&outside), outside_list, "the link's target");
        }

        /// The commands given for `db` leave the link and where it leads alone; with `db` sound, the link is what is
        /// refused.
        #[skuld::test(labels = [TUN], serial = TUN)]
        fn a_link_someone_else_left_where_the_state_folder_goes_is_never_followed_and_is_refused_by_name() {
            assert_eq!(me().0, 0, "the elevated lane runs as root");
            // To a folder of root's, and to one of the link maker's own.
            for target_owner in [0, USER] {
                let tmp = tempfile::tempdir().unwrap();
                let source = app_with_binary(&tmp.path().join("Applications"));
                let files = files_in(&tmp.path().join("system"), (0, 0));
                let [db, state] = [1, 2].map(|i| files.dirs[i].0.clone());
                let target = tmp.path().join("target");
                let kept = target.join("kept");
                fs::create_dir(&target).unwrap();
                fs::write(&kept, b"kept").unwrap();
                fs::create_dir_all(&db).unwrap();
                std::os::unix::fs::symlink(&target, &state).unwrap();
                std::os::unix::fs::lchown(&state, Some(USER), Some(USER)).unwrap();
                for path in [&target, &kept] {
                    std::os::unix::fs::chown(path, Some(target_owner), Some(target_owner)).unwrap();
                }
                std::os::unix::fs::chown(&db, Some(USER), Some(USER)).unwrap();
                fs::set_permissions(&db, fs::Permissions::from_mode(0o777)).unwrap();
                let as_found = || [&target, &kept].map(|path| (fs::metadata(path).unwrap().uid(), mode(path)));
                let before = as_found();
                let refusal = || {
                    let err = files.open_target().err().expect("the folders are refused");
                    util::error::find::<UnsafeFolders>(&err).unwrap().clone()
                };

                let first = refusal();

                let paths: Vec<&Path> = first.0.iter().map(|folder| folder.path.as_path()).collect();
                assert_eq!(paths, [db.as_path()]);
                for line in first.instructions().lines() {
                    if let Some(command) = line.strip_prefix("sudo ") {
                        run("/bin/sh", &["-c".as_ref(), command.as_ref()]);
                    }
                }
                assert_eq!(as_found(), before, "{target_owner}");
                assert_eq!(fs::symlink_metadata(&state).unwrap().uid(), USER, "the link");

                let second = refusal();

                let expected = UnsafeFolder {
                    path: state.clone(),
                    kind: FolderKind::Own,
                    causes: vec![Cause::Link { uid: USER }],
                };
                assert_eq!(second.0, [expected]);
                let named = format!("{} is a link made by someone other than root", state.display());
                assert!(second.instructions().contains(&named), "{}", second.instructions());
                assert_eq!(as_found(), before, "{target_owner}");

                fs::remove_file(&state).unwrap();
                install_files(&files, &source).unwrap();
            }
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
            for (dir, dir_mode) in &files.dirs {
                let meta = fs::symlink_metadata(dir).unwrap();
                assert_eq!(
                    (meta.uid(), meta.gid(), meta.mode() & 0o7777),
                    (0, 0, *dir_mode),
                    "{dir:?}"
                );
            }
        }
    }
}
