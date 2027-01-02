#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools
use super::*;
use crate::test_support::skuld_fixtures::TUN;

/// The plist for a helper at `/opt/hole`, with the lines `socket` in the place of the socket's permissions.
///
/// It names no `StandardOutPath` and no `StandardErrorPath`: the bridge logs what it prints itself.
fn expected_plist(socket: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.hole.bridge</string>
    <key>ProgramArguments</key>
    <array>
        <string>/opt/hole</string>
        <string>bridge</string>
        <string>run</string>
        <string>--service</string>
        <string>--log-dir</string>
        <string>/var/log/hole</string>
        <string>--state-dir</string>
        <string>/var/db/hole/state</string>
        <string>--chown-dirs</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ExitTimeOut</key>
    <integer>60</integer>
    <key>Sockets</key>
    <dict>
        <key>Listeners</key>
        <dict>
            <key>SockPathName</key>
            <string>/var/run/hole-bridge.sock</string>
{socket}
        </dict>
    </dict>
</dict>
</plist>
"#
    )
}

/// The members of `hole` may connect before the bridge has run once.
#[skuld::test]
fn the_plist_opens_the_socket_to_the_hole_group() {
    let socket = r#"            <key>SockPathMode</key>
            <integer>432</integer>
            <key>SockPathOwner</key>
            <integer>0</integer>
            <key>SockPathGroup</key>
            <integer>701</integer>"#;
    assert_eq!(generate_plist("/opt/hole", Some(701)), expected_plist(socket));
}

#[skuld::test]
fn the_plist_keeps_the_socket_root_s_where_there_is_no_hole_group() {
    let socket = r#"            <key>SockPathMode</key>
            <integer>384</integer>
            <key>SockPathOwner</key>
            <integer>0</integer>"#;
    assert_eq!(generate_plist("/opt/hole", None), expected_plist(socket));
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
fn a_probe_of_the_job_answers_only_from_launchds_own_words() {
    assert!(loaded_verdict(Registration::Loaded).unwrap());
    assert!(!loaded_verdict(Registration::Absent).unwrap());
    let err = loaded_verdict(Registration::Unknown("launchctl not found".into()))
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

/// The pace of a stop that has nothing to wait for.
fn no_pace() {
    panic!("a bootout launchd refused is judged on one read, not waited on");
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
        no_pace,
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
    for code in [
        Some(LAUNCHD_NOTHING_TO_STOP),
        Some(LAUNCHD_NO_SUCH_SERVICE),
        Some(1),
        None,
    ] {
        let result = ensure_stopped_with(|| Ok(code), || Registration::Absent, no_pace);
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
        no_pace,
    );
    assert!(result.is_ok(), "{result:?}");
}

#[skuld::test]
fn a_failed_bootout_over_a_still_loaded_job_fails_loud() {
    let err = ensure_stopped_with(|| Ok(Some(1)), || Registration::Loaded, no_pace)
        .expect_err("a job launchd still has is never a stopped bridge");
    assert!(format!("{err}").contains(LAUNCHD_LABEL), "{err}");

    let err = ensure_stopped_with(
        || Ok(Some(1)),
        || Registration::Unknown("launchctl not found".into()),
        no_pace,
    )
    .expect_err("an unanswerable probe must fail loud");
    assert!(format!("{err}").contains("launchctl not found"), "{err}");
}

#[skuld::test]
fn after_a_bootout_the_stop_waits_until_launchd_has_no_job() {
    // `bootout` returns while the bridge is still tearing down.
    let mut answers = [
        Registration::Loaded,
        Registration::Loaded,
        Registration::Loaded, // Somebody loaded the job after the bootout found none.
        Registration::Absent,
    ]
    .into_iter();
    let mut paced = 0;
    let mut bootouts = [
        Some(0),
        Some(LAUNCHD_STOP_IN_PROGRESS),
        Some(LAUNCHD_NOTHING_TO_STOP),
        Some(0),
    ]
    .into_iter();
    let result = ensure_stopped_with(
        || Ok(bootouts.next().expect("a bootout after launchd answered Absent")),
        || {
            answers
                .next()
                .expect("launchd was asked again after it answered Absent")
        },
        || paced += 1,
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(answers.len(), 0, "the stop returned while launchd still had the job");
    assert_eq!(
        bootouts.len(),
        0,
        "a job loaded meanwhile is stopped only by another bootout"
    );
    assert_eq!(paced, 3, "each read that found the job is paced before the next");
}

#[skuld::test]
fn a_bootout_refused_during_the_wait_fails_the_stop() {
    let mut bootouts = [Some(0), Some(1)].into_iter();
    let err = ensure_stopped_with(
        || Ok(bootouts.next().expect("a bootout after launchd refused one")),
        || Registration::Loaded,
        || (),
    )
    .expect_err("a job launchd still has is never a stopped bridge");
    assert!(format!("{err}").contains(LAUNCHD_LABEL), "{err}");
}

#[skuld::test]
fn after_a_bootout_an_unanswerable_read_fails_the_stop() {
    let mut answers = [
        Registration::Loaded,
        Registration::Unknown("launchctl print exited 5".into()),
    ]
    .into_iter();
    let err = ensure_stopped_with(
        || Ok(Some(0)),
        || answers.next().expect("launchd was asked again after it gave no answer"),
        || (),
    )
    .expect_err("an unanswerable probe must fail loud");
    assert!(format!("{err}").contains("launchctl print exited 5"), "{err}");
    assert_eq!(answers.len(), 0, "the stop failed before the unanswerable read");
}

#[skuld::test]
fn post_bind_sweep_clears_marker() {
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &super::test_marker(), None).unwrap();
    sweep_marker(dir.path());
    assert!(!hole_common::update_marker::is_present(dir.path()));
    sweep_marker(dir.path()); // idempotent: absent marker is a no-op
}

/// A bridge killed between an update's extract and its swap: the next one's start leaves neither the marker nor the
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
        let mut logged = None;
        let first = bootout(&label, &mut logged).expect("launchctl is present on every macOS host");
        bootout(&label, &mut logged).expect("launchctl is present on every macOS host");
        first
    };

    assert!(!matches!(code, Some(0)), "the label is absent by construction");
    let captured = writer.snapshot_string();
    assert!(
        captured.contains("launchctl bootout finished"),
        "the bootout's record must clear the default `info` filter, or a refused uninstall \
         explains itself to nobody; captured: {captured:?}"
    );
    assert_eq!(
        captured.matches("launchctl bootout finished").count(),
        1,
        "the same answer again is no news; captured: {captured:?}"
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
            assert_eq!(layout.dir(), Path::new(PLUGIN_DIR));
            assert_eq!(layout.checked_from(), Path::new("/Library"));
            assert_eq!(layout.owner(), (0, 0));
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
pub(super) fn installed_files_in(root: &Path) -> InstalledFiles {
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
            ("remove the public status", root.join("var/db/hole/status.json")),
        ],
        owner: crate::test_support::macos_files::me(),
    }
}

/// A killed service leaves its status file behind.
#[skuld::test]
fn an_uninstall_after_a_kill_leaves_nothing() {
    let status = Path::new("/var/db/hole/status.json");
    let removed = InstalledFiles::system().files;
    assert!(removed.iter().any(|(_, path)| path == status));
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
    let layout = PluginDirLayout::owned_by_this_process(tmp.path(), "Hole");
    // A file where the runtime folder's parent should be: making the folder fails.
    let blocker = tmp.path().join("file");
    std::fs::write(&blocker, b"x").unwrap();
    let verdict = RepairVerdict::default();

    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let left_plugins = crate::boot::end_left_plugins(tmp.path()).await;
            prepare_plugins(&left_plugins, layout.clone(), blocker.join("run"), &[], &verdict).await
        });

    assert_eq!(verdict.standing(), crate::plugin_repair::Standing::RuntimeDirNotMade);
}

// The order of an install =============================================================================================

/// [`order_of_install_over`] a job that launchd had.
fn order_of_install(reinstall: bool, fail: &[&str]) -> (std::io::Result<()>, Vec<String>) {
    order_of_install_over(true, reinstall, fail)
}

/// Runs [`install_with`], whose steps in `fail` fail. Returns what it did and told.
fn order_of_install_over(was_loaded: bool, reinstall: bool, fail: &[&str]) -> (std::io::Result<()>, Vec<String>) {
    let log = std::cell::RefCell::new(Vec::new());
    let step = |name: &'static str| {
        log.borrow_mut().push(name.to_owned());
        match fail.contains(&name) {
            true => Err(std::io::Error::other(format!("no {name}"))),
            false => Ok(()),
        }
    };
    let result = install_with(
        reinstall,
        was_loaded,
        &|notice| log.borrow_mut().push(format!("told: {notice:?}")),
        || step("record"),
        || step("put_back"),
        || step("deregister"),
        || step("register"),
    );
    (result, log.into_inner())
}

/// launchd starts the bridge as it is registered.
#[skuld::test]
fn an_install_is_recorded_before_it_registers_or_replaces_anything() {
    let (first, steps) = order_of_install(false, &[]);
    first.unwrap();
    assert_eq!(steps, ["record", "register"]);

    let (again, steps) = order_of_install(true, &[]);
    again.unwrap();
    assert_eq!(steps, ["record", "deregister", "register"]);
}

/// The record is refused beside another bridge, and can fail.
#[skuld::test]
fn a_reinstall_that_cannot_record_leaves_the_service_that_was_there() {
    for (fail, told) in [(&["record"] as &[_], 0), (&["record", "put_back"], 1)] {
        let (result, steps) = order_of_install(true, fail);

        assert_eq!(result.unwrap_err().to_string(), "no record", "{fail:?}");
        assert_eq!(steps[..2], ["record", "put_back"], "{fail:?}");
        assert_eq!(steps.len(), 2 + told, "{steps:?}");
    }
}

/// Somebody took the job away and runs a bridge by hand: launchd would take the socket from it.
#[skuld::test]
fn a_refused_reinstall_loads_no_job_that_was_not_loaded() {
    let (result, steps) = order_of_install_over(false, true, &["record"]);

    assert_eq!(result.unwrap_err().to_string(), "no record");
    assert_eq!(steps, ["record"]);
}

#[skuld::test]
fn a_first_install_that_cannot_record_changes_nothing() {
    let (result, steps) = order_of_install(false, &["record"]);

    assert_eq!(result.unwrap_err().to_string(), "no record");
    assert_eq!(steps, ["record"]);
}

/// Whether the old one is in the way is for launchd to say.
#[skuld::test]
fn a_reinstall_that_cannot_deregister_tells_why_and_goes_on() {
    let (result, steps) = order_of_install(true, &["deregister"]);

    result.unwrap();
    assert_eq!((steps.len(), steps[3].as_str()), (4, "register"), "{steps:?}");
    assert!(steps[2].contains("no deregister"), "{steps:?}");
}

/// The service's files under `root`.
pub(super) fn files_in(root: &Path, owner: (u32, u32)) -> ServiceFiles {
    ServiceFiles {
        helper: root.join("PrivilegedHelperTools").join("com.hole.bridge"),
        plist: root.join("LaunchDaemons").join("com.hole.bridge.plist"),
        owner,
    }
}

/// Takes the bridge's job from launchd again, and the socket launchd leaves.
pub(super) struct LoadedJob;

impl Drop for LoadedJob {
    fn drop(&mut self) {
        let stopped = ensure_stopped();
        let removed = crate::socket::remove(&hole_common::protocol::default_bridge_socket_path());
        if !std::thread::panicking() {
            stopped.expect("take the job from launchd");
            removed.expect("remove the socket");
        }
    }
}

#[skuld::test]
fn two_installs_take_turns() {
    let folder = tempfile::tempdir().unwrap();
    let lock = &folder.path().join("lock");
    let owner = crate::test_support::macos_files::me();
    let first = hold_registration(lock, owner, &|| panic!("nothing holds it yet")).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let second = s.spawn(move || hold_registration(lock, owner, &|| tx.send(()).unwrap()).map(drop));
        rx.recv()
            .expect("the second install ended its wait while the first held the lock");
        drop(first);
        second.join().unwrap().unwrap();
    });
}

/// An uninstall that stopped there would leave the service, and the kill switch that it engages.
#[skuld::test]
fn an_uninstall_goes_on_without_a_lock_that_cannot_be_had() {
    let folder = tempfile::tempdir().unwrap();
    let no_folder = folder.path().join("file");
    std::fs::write(&no_folder, "").unwrap();
    let owner = crate::test_support::macos_files::me();
    let hold = |lock: &Path| hold_registration(lock, owner, &|| panic!("nothing holds it"));

    assert!(or_go_on(hold(&no_folder.join("lock"))).is_none());
    assert!(or_go_on(hold(&folder.path().join("lock"))).is_some());
}

/// The folder is the system's: it is there before Hole is, and nobody signed in can take the lock.
#[skuld::test(labels = [TUN], serial = TUN)]
fn root_has_the_lock_of_the_registration_without_a_folder_of_holes() {
    use std::os::unix::fs::MetadataExt as _;
    let held = hold_start_type().unwrap();

    let lock = std::fs::symlink_metadata(REGISTRATION_LOCK).unwrap();
    assert_eq!((lock.uid(), lock.mode() & 0o7777), (0, 0o600));
    assert!(lock.is_file());
    let second = file_lock::Exclusive::try_acquire(Path::new(REGISTRATION_LOCK), Some((0, 0)));
    assert!(second.unwrap().is_none(), "two hold it");
    drop(held);
}

/// A plist without a job is what a cut-short install leaves, and nothing but a repair or a restart starts that bridge.
#[skuld::test]
fn a_bridge_whose_job_launchd_does_not_have_needs_a_repair() {
    assert_eq!(startable(true), DisabledState::NotDisabled);
    assert_eq!(startable(false), DisabledState::By(DisabledBy::InterruptedChange));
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
            generate_plist(files.helper.to_str().unwrap(), group_gid(GROUP_NAME).unwrap())
        );
        assert_eq!(mode(&files.plist), 0o644);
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

    fn inode(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().ino()
    }

    /// Installs, for the group `hole_gid`, and returns where.
    fn installed_for(root: &Path, hole_gid: Option<u32>) -> ServiceFiles {
        let source = app_with_binary(&root.join("Applications"));
        let files = files_in(&root.join("system"), me());
        let mut target = files.open_target(&source).unwrap();
        target.hole_gid = hole_gid;
        write_service_files(&files, &target).unwrap();
        files
    }

    /// Every start compares them, and a start is no reason to write.
    #[skuld::test]
    fn an_equal_plist_is_not_written() {
        let tmp = tempfile::tempdir().unwrap();
        let files = installed_for(tmp.path(), Some(701));
        let before = inode(&files.plist);

        assert_eq!(refresh_plist(&files, Some(701)).unwrap(), RefreshPlistOutcome::Kept);

        assert_eq!(inode(&files.plist), before);
    }

    /// The group was made again under another id: launchd would give the socket to the old one.
    #[skuld::test]
    fn a_changed_group_id_is_a_difference() {
        let tmp = tempfile::tempdir().unwrap();
        let files = installed_for(tmp.path(), Some(701));

        assert_eq!(refresh_plist(&files, Some(702)).unwrap(), RefreshPlistOutcome::Written);

        let helper = files.helper.to_str().unwrap();
        assert_eq!(
            fs::read_to_string(&files.plist).unwrap(),
            generate_plist(helper, Some(702))
        );
        assert_eq!(mode(&files.plist), 0o644);
    }

    #[skuld::test]
    fn a_plist_that_was_taken_away_is_not_brought_back() {
        let tmp = tempfile::tempdir().unwrap();
        let files = installed_for(tmp.path(), Some(701));
        fs::remove_file(&files.plist).unwrap();

        assert_eq!(refresh_plist(&files, Some(701)).unwrap(), RefreshPlistOutcome::Absent);

        assert!(!files.plist.exists());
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
        let refused: Vec<&Path> = refusal.folders.iter().map(|folder| folder.path.as_path()).collect();
        assert_eq!(refused, folders);
        for folder in folders {
            assert_eq!(mode(folder), 0o777, "the folder was changed");
        }
    }

    /// As root, on the elevated lane (the `TUN` label): only root can make the app someone else's and see whether the
    /// helper keeps that owner.
    mod as_root {
        use super::*;
        use crate::boot_session::macos::ServiceBootSession;
        use crate::boot_session::StartupChoice;
        use crate::own_folders::service::service_tests::Service;
        use crate::test_support::macos_files::USER;
        use crate::test_support::skuld_fixtures::GLOBAL_NET_STATE;
        use crate::test_support::stated_boot::settle;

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

        /// The program launchd starts copies out the record it finds.
        #[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
        fn cutover_global_net_state_an_install_records_the_boot_before_the_bridge_can_start() {
            assert_eq!(me().0, 0, "the elevated lane runs as root");
            assert!(!is_installed().unwrap(), "a bridge is installed on this computer");
            let service = Service::installed();
            let record = service.own.state.join(crate::boot_session::macos::STATE_FILE_NAME);
            let found = service.tmp.path().join("found");
            let fifo = std::ffi::CString::new(found.to_str().unwrap()).unwrap();
            // SAFETY: `fifo` is NUL-terminated and outlives the call.
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let source = service.tmp.path().join("bridge");
            let program = format!(
                "#!/bin/sh\nexec /bin/cat '{}' > '{}'\n",
                record.display(),
                found.display()
            );
            fs::write(&source, program).unwrap();
            let system = service.tmp.path().join("system");
            let files = files_in(&system, me());
            let installed = installed_files_in(&system);
            let target = files.open_target(&source).unwrap();

            let _loaded = LoadedJob;
            let tell = |notice| panic!("{notice:?}");
            let install_to =
                |target: &_, reinstall| install_in(&files, &installed, &service.own, target, reinstall, &tell);
            let install = |reinstall| install_to(&target, reinstall);

            let folder = util::dir::Dir::open_to_take(&service.own.state).unwrap();
            let running = crate::liveness::BridgeLiveness::try_acquire_in(&folder)
                .unwrap()
                .unwrap();
            install(false).unwrap_err();
            assert!(!is_loaded().unwrap(), "registered beside a bridge");
            assert!(
                !files.helper.exists() && !files.plist.exists(),
                "written beside a bridge"
            );
            assert!(!record.exists(), "recorded beside a bridge");
            drop(running);

            install(false).unwrap();

            // Read once the program has started and opened it too.
            let found = fs::read_to_string(&found).unwrap();
            assert!(!found.is_empty(), "the bridge started before the boot was recorded");
            assert_eq!(found, fs::read_to_string(&record).unwrap());
            let session = ServiceBootSession::in_folder(&service.own.state);
            assert_eq!(settle(&session, false), StartupChoice::NotDue);

            // A reinstall beside another bridge: the service that was there is loaded again, as it was.
            let over_a_loaded_job = files.open_target(&source).unwrap();
            ensure_stopped().unwrap();
            let running = crate::liveness::BridgeLiveness::try_acquire_in(&folder)
                .unwrap()
                .unwrap();
            fs::write(&files.helper, "the installed helper").unwrap();
            fs::write(&record, "the record").unwrap();
            install(true).unwrap_err();
            assert!(!is_loaded().unwrap(), "a job that was not loaded is loaded");
            install_to(&over_a_loaded_job, true).unwrap_err();
            drop(running);
            assert!(is_loaded().unwrap(), "the service was not put back");
            assert_eq!(fs::read_to_string(&files.helper).unwrap(), "the installed helper");
            assert_eq!(fs::read_to_string(&record).unwrap(), "the record");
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

// A start that fails ==================================================================================================

/// The ways out of [`run_for`] before the bridge serves that a test can bring about. The others are `boot::runtime`,
/// `listener_at` and `open_state_folder`, which fail where the system has no memory or descriptors left or a task panics.
#[skuld::test]
fn a_start_that_fails_closes_the_clients_that_wait() {
    use super::launchd_socket::launchd_socket_tests::{held_by_launchd, is_closed};
    use crate::own_folders::service::service_tests::Service;

    type Folder = fn(&Service) -> &PathBuf;
    let exits: [(&str, Folder); 2] = [
        ("`root_usable`, before the bridge listens", |service| &service.own.root),
        ("`enter_state`, after that", |service| &service.own.state),
    ];
    for (what, folder) in exits {
        let service = Service::installed();
        let unusable = folder(&service);
        std::fs::remove_dir_all(unusable).unwrap();
        std::fs::write(unusable, "no folder").unwrap();
        let path = service.tmp.path().join("b.sock");
        let held = held_by_launchd(&path);
        let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();

        let started = run_for(
            WaitingClients::of(Some(held.try_clone().unwrap())),
            &path,
            &service.own.state,
            &service.own.logs,
            "0.0.0",
            crate::own_group::OwnGroup::unneeded(),
            &[],
            service.outer(true),
        );

        assert!(started.is_err(), "{what}");
        assert!(is_closed(&mut client), "{what}");
    }
}
