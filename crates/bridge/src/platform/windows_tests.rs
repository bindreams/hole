use super::*;
use crate::test_support::dacl::set_object_dacl;

#[skuld::test]
fn service_name_is_hole_bridge() {
    assert_eq!(SERVICE_NAME, "HoleBridge");
}

#[skuld::test]
fn service_display_name_is_set() {
    assert!(!SERVICE_DISPLAY_NAME.is_empty());
}

#[skuld::test]
fn service_description_is_set() {
    assert!(!SERVICE_DESCRIPTION.is_empty());
}

/// galoshes unpacks into the folder this names, and the kill switch lets out what is there.
#[skuld::test]
fn the_service_source_is_beside_the_bridge_with_the_accounts_own_local_app_data() {
    use crate::proxy::{BridgeExe, PluginSource};
    match service_plugin_source() {
        PluginSource::InstallDir {
            exe: BridgeExe::Running,
            runtime_dir: Some(dir),
        } => assert_eq!(dir, PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())),
        other => panic!("{other:?}"),
    }
}

#[skuld::test]
fn stop_pending_status_carries_the_phase_checkpoint_and_hint() {
    use crate::service_stop::StopPhase;
    for phase in StopPhase::ALL {
        let st = super::stop_pending_status(phase);
        assert_eq!(st.current_state, ServiceState::StopPending, "{phase:?}");
        assert_eq!(st.checkpoint, phase.checkpoint(), "{phase:?}");
        assert_eq!(st.wait_hint, phase.wait_hint(), "{phase:?}");
        // No controls while stopping: a second Stop must not re-enter teardown.
        assert_eq!(st.controls_accepted, ServiceControlAccept::empty(), "{phase:?}");
        assert_eq!(st.exit_code, ServiceExitCode::Win32(0), "{phase:?}");
    }
}

#[skuld::test]
fn stopped_status_is_terminal_and_carries_the_exit_code() {
    for code in [0, 1] {
        let st = super::stopped_status(code);
        assert_eq!(st.current_state, ServiceState::Stopped);
        assert_eq!(st.exit_code, ServiceExitCode::Win32(code));
        // Checkpoint 0 and a zero hint: no operation is pending any more.
        assert_eq!(st.checkpoint, 0);
        assert_eq!(st.wait_hint, std::time::Duration::ZERO);
        assert_eq!(st.controls_accepted, ServiceControlAccept::empty());
    }
}

#[skuld::test]
fn post_bind_sweep_clears_marker() {
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &super::test_marker(), None).unwrap();
    sweep_marker(dir.path());
    assert!(!hole_common::update_marker::is_present(dir.path()));
    sweep_marker(dir.path()); // idempotent: absent marker is a no-op
}

#[skuld::test]
fn sweep_marker_then_ready_sweeps_before_reporting() {
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &super::test_marker(), None).unwrap();
    let marker_gone_when_reported = std::cell::Cell::new(false);
    super::sweep_marker_then_ready(dir.path(), || {
        marker_gone_when_reported.set(!hole_common::update_marker::is_present(dir.path()));
        Ok(())
    })
    .unwrap();
    assert!(
        marker_gone_when_reported.get(),
        "the marker must be swept before Running is reported"
    );
}

#[skuld::test]
fn sweep_marker_then_ready_errs_when_marker_survives_sweep() {
    // An external holder can leave the marker present after the sweep attempt.
    // Inject a no-op sweep so the marker survives: the helper must return Err and
    // NEVER report Running (which would false-fail a healthy update).
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &super::test_marker(), None).unwrap();
    let reported = std::cell::Cell::new(false);
    let out = super::sweep_marker_then_ready_with(
        || {}, // no-op sweep: the marker is NOT removed
        dir.path(),
        || {
            reported.set(true);
            Ok(())
        },
    );
    assert!(out.is_err(), "a surviving marker must fail the start");
    assert!(!reported.get(), "Running must never be reported with a stale marker");
}

#[skuld::test]
fn restart_failure_actions_configures_restart_on_failure() {
    use windows_service::service::{ServiceActionType, ServiceFailureResetPeriod};
    let fa = super::restart_failure_actions();
    assert!(fa
        .actions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|a| a.action_type == ServiceActionType::Restart));
    assert!(matches!(fa.reset_period, ServiceFailureResetPeriod::After(d) if !d.is_zero()));
}

/// The sweep opened and listed its folder.
fn assert_no_sweep_failure(swept: std::io::Result<Vec<LeftoverFailure>>) {
    let failures = swept.expect("the install folder opens");
    assert!(failures.is_empty(), "{failures:?}");
}

#[skuld::test]
fn sweep_old_binaries_removes_old_suffixed_and_spares_live() {
    let dir = tempfile::tempdir().unwrap();
    let old1 = dir.path().join("hole.exe.old-0.0.0");
    let old2 = dir.path().join("hole.exe.old-0.2.1");
    let live = dir.path().join("hole.exe");
    let other = dir.path().join("config.json");
    for p in [&old1, &old2, &live, &other] {
        std::fs::write(p, b"x").unwrap();
    }
    assert_no_sweep_failure(sweep_old_binaries(dir.path()));
    assert!(!old1.exists(), "rename-away leftover must be swept");
    assert!(!old2.exists(), "rename-away leftover must be swept");
    assert!(live.exists(), "the live binary must be spared");
    assert!(other.exists(), "unrelated files must be spared");
    assert_no_sweep_failure(sweep_old_binaries(dir.path())); // idempotent on a clean dir
}

/// The leftovers are swept by their names alone: the live binary need not be there.
#[skuld::test]
fn sweep_old_binaries_removes_old_suffixed_without_a_live_binary() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("hole.exe.old-0.2.1");
    std::fs::write(&old, b"x").unwrap();
    assert_no_sweep_failure(sweep_old_binaries(dir.path()));
    assert!(!old.exists(), "rename-away leftover must be swept");
}

/// A leftover is removed by the name the listing gave, which a path does not keep: Win32 strips a trailing dot.
#[skuld::test]
fn sweep_old_binaries_removes_a_leftover_by_the_name_the_folder_lists() {
    let dir = tempfile::tempdir().unwrap();
    let old = std::path::PathBuf::from(format!(r"\\?\{}\hole.exe.old-0.0.1.", dir.path().display()));
    std::fs::write(&old, b"x").unwrap();
    assert_no_sweep_failure(sweep_old_binaries(dir.path()));
    assert!(!old.exists(), "rename-away leftover must be swept");
}

/// A leftover a process still runs stays for a later start to sweep, which is no failure.
#[skuld::test]
fn the_sweep_leaves_a_leftover_that_is_still_running_and_does_not_report_it() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("hole.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    let mut running = crate::test_support::reap_child::EchoChild::spawn_from(&image);
    let old = dir.path().join("hole.exe.old-0.0.1");
    std::fs::rename(&image, &old).unwrap();

    let swept = sweep_old_binaries(dir.path());

    assert!(old.exists(), "a leftover that is still running was removed");
    assert!(running.release_and_wait().success());
    assert_no_sweep_failure(swept);
}

/// Any other leftover the sweep cannot remove is reported, and the leftovers after it are removed. A denied delete has
/// the Win32 code of a still running file.
#[skuld::test]
fn the_sweep_reports_a_leftover_it_may_not_remove_and_one_another_program_holds() {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, WRITE_DAC};

    let dir = tempfile::tempdir().unwrap();
    let [denied, held, free] = ["denied", "held", "zzz"].map(|version| {
        let old = dir.path().join(format!("hole.exe.old-{version}"));
        std::fs::write(&old, b"x").unwrap();
        old
    });
    let [denied_file, folder] = [&denied, &dir.path().to_path_buf()].map(|path| {
        std::fs::OpenOptions::new()
            .access_mode(WRITE_DAC.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)
            .unwrap()
    });
    // Everything but `DELETE` on the file, and everything but `FILE_DELETE_CHILD` on its folder.
    set_object_dacl(&denied_file, "D:(D;;0x10000;;;WD)(A;;FA;;;WD)");
    set_object_dacl(&folder, "D:(D;;0x40;;;WD)(A;;FA;;;WD)");
    let _held = util::dir::testing::held_without_sharing(&held);

    let swept = util::dir::testing::as_unprivileged_thread(|| sweep_old_binaries(dir.path()));

    set_object_dacl(&folder, "D:(A;;FA;;;WD)");
    set_object_dacl(&denied_file, "D:(A;;FA;;;WD)");
    let mut failures: Vec<_> = swept
        .expect("the install folder opens")
        .into_iter()
        .map(|failure| match failure {
            LeftoverFailure::Remove { file, error } => (file, util::error::raw_os_error(&error)),
            other => panic!("{other}"),
        })
        .collect();
    failures.sort();
    assert_eq!(
        failures,
        [
            ("hole.exe.old-denied".into(), Some(5)),
            ("hole.exe.old-held".into(), Some(32))
        ]
    );
    assert!(!free.exists(), "the leftover that could be removed must be swept");
}

/// A leftover that is marked for deletion goes when its last handle closes, and one that is gone is gone: nothing is left
/// for the sweep to report.
#[skuld::test]
fn a_leftover_that_is_gone_or_going_is_no_failure_to_remove_one() {
    let dir = tempfile::tempdir().unwrap();
    let pending = dir.path().join("hole.exe.old-0.0.1");
    std::fs::write(&pending, b"x").unwrap();
    let _marked = util::dir::testing::delete_pending(&pending);
    let folder = util::dir::Dir::open(dir.path(), false, None).unwrap();
    for name in ["hole.exe.old-0.0.1", "hole.exe.old-absent"] {
        let error = folder.unlink(name.as_ref()).expect_err("the precondition");
        let code = error.kind();

        let failure = removal_failure(name.into(), error);

        assert!(failure.is_none(), "{name}, {code}: {failure:?}");
    }
}

/// So is one that is marked for deletion when the folder is listed.
#[skuld::test]
fn the_sweep_does_not_report_a_leftover_that_is_marked_for_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let pending = dir.path().join("hole.exe.old-0.0.1");
    std::fs::write(&pending, b"x").unwrap();
    let marked = util::dir::testing::delete_pending(&pending);

    let swept = sweep_old_binaries(dir.path());

    drop(marked);
    assert!(!pending.exists());
    assert_no_sweep_failure(swept);
}

/// The sweep removes in the folder it opened, and leaves a folder put at its path since.
#[skuld::test]
fn the_sweep_removes_in_the_folder_it_opened_and_not_in_one_put_at_its_path() {
    let tmp = tempfile::tempdir().unwrap();
    let install = tmp.path().join("install");
    std::fs::create_dir(&install).unwrap();
    std::fs::write(install.join("hole.exe.old-0.0.1"), b"ours").unwrap();
    let folder = util::dir::Dir::open(&install, false, None).unwrap();
    let moved = tmp.path().join("moved");
    std::fs::rename(&install, &moved).unwrap();
    std::fs::create_dir(&install).unwrap();
    std::fs::write(install.join("hole.exe.old-0.0.1"), b"theirs").unwrap();

    let failures = sweep_old_binaries_in(&folder);

    assert!(failures.is_empty(), "{failures:?}");
    assert!(
        !moved.join("hole.exe.old-0.0.1").exists(),
        "the leftover in the opened folder must be swept"
    );
    assert!(
        install.join("hole.exe.old-0.0.1").exists(),
        "the file in the folder now at the path must be left"
    );
}

/// A log dir whose marker path can be neither opened nor probed: `*` is not a
/// legal Windows path character, so both calls fail ERROR_INVALID_NAME rather
/// than ERROR_FILE_NOT_FOUND. No ACL surgery, so it is deterministic and not
/// defeated by running as SYSTEM.
fn unprobeable_log_dir(base: &Path) -> std::path::PathBuf {
    base.join("in*valid")
}

#[skuld::test]
fn sweep_recheck_admits_an_indeterminate_marker_path() {
    // The re-check must fail CLOSED only on a marker it established EXISTS.
    // An undetermined presence refuses every start forever: the sweep's own
    // `clear` fails on the same path for the same reason, so nothing ends it.
    let base = tempfile::tempdir().unwrap();
    let dir = unprobeable_log_dir(base.path());
    let reported = std::cell::Cell::new(false);
    super::sweep_marker_then_ready_with(
        || {}, // the real sweep cannot clear this path either
        &dir,
        || {
            reported.set(true);
            Ok(())
        },
    )
    .expect("an undetermined marker presence must not fail the start");
    assert!(
        reported.get(),
        "Running must be reported: no marker was ever established"
    );
}

#[skuld::test]
fn shutdown_reason_treats_an_indeterminate_marker_as_a_process_exit_not_a_user_stop() {
    // Reporting CutoverRestart here would misattribute the shutdown to an
    // update cutover that never happened: an indeterminate marker
    // reads the same as an absent one: a clean exit.
    use crate::target::SessionEvent;
    let base = tempfile::tempdir().unwrap();
    let dir = unprobeable_log_dir(base.path());
    assert_eq!(
        crate::foreground::shutdown_reason(hole_common::update_marker::is_present(&dir)),
        SessionEvent::ProcessExiting
    );
}

#[skuld::test]
fn sweep_recheck_uses_presence_not_schema() {
    // The re-check exists to catch an external holder keeping the marker open.
    // Deriving presence from a successful parse fails OPEN on exactly that case.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(hole_common::update_marker::MARKER_FILE), b"not json").unwrap();
    let reported = std::cell::Cell::new(false);
    let out = super::sweep_marker_then_ready_with(
        || {}, // no-op sweep: the marker is NOT removed
        dir.path(),
        || {
            reported.set(true);
            Ok(())
        },
    );
    assert!(out.is_err(), "the marker survived the sweep; Running must be refused");
    assert!(
        !reported.get(),
        "Running must not be reported while a marker is present"
    );
}

// `RetireSession::open`'s absent-service classification ===============================================================
//
// Only an entry that does not exist is absent at the open: a lingering
// process of it is waited out through the SID scan. A service marked for
// deletion still opens, so `OpenService` answering 1072 is not an absence but
// a plain failure, as is every other error. The classification of a failure
// after the open is none: the open handle keeps the entry.

fn winapi_error(code: u32) -> windows_service::Error {
    windows_service::Error::Winapi(std::io::Error::from_raw_os_error(code as i32))
}

#[skuld::test]
fn open_error_is_absent_for_a_missing_entry_only() {
    use windows::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE};
    assert!(open_error_is_absent(&winapi_error(ERROR_SERVICE_DOES_NOT_EXIST.0)));
    assert!(!open_error_is_absent(&winapi_error(ERROR_SERVICE_MARKED_FOR_DELETE.0)));
    // Access denied: the caller is unprivileged, the service is very much there.
    assert!(!open_error_is_absent(&winapi_error(5)));
    assert!(!open_error_is_absent(
        &windows_service::Error::LaunchArgumentsNotSupported
    ));
}

// What `install` registers ============================================================================================

#[skuld::test]
fn the_registered_start_type_is_the_one_the_install_is_given() {
    let info = |start| {
        service_info(
            Path::new("hole.exe"),
            start,
            PathBuf::from("logs"),
            PathBuf::from("state"),
        )
    };
    assert_eq!(info(InstallStart::Automatic).start_type, ServiceStartType::AutoStart);
    assert_eq!(info(InstallStart::LeaveDisabled).start_type, ServiceStartType::Disabled);
}

#[skuld::test]
fn the_registered_service_runs_the_bridge_as_local_system_whatever_its_start_type() {
    for start in [InstallStart::Automatic, InstallStart::LeaveDisabled] {
        let info = service_info(
            Path::new("hole.exe"),
            start,
            PathBuf::from("logs"),
            PathBuf::from("state"),
        );
        assert_eq!(info.account_name, None, "{start:?}");
        assert_eq!(info.executable_path, PathBuf::from("hole.exe"), "{start:?}");
        let arguments: Vec<_> = info
            .launch_arguments
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            arguments,
            [
                "bridge",
                "run",
                "--service",
                "--log-dir",
                "logs",
                "--state-dir",
                "state",
                "--chown-dirs"
            ],
            "{start:?}"
        );
    }
}

#[skuld::test]
fn a_service_that_could_not_repair_its_folder_exits_with_the_systems_error() {
    use crate::own_folders::service::ServiceFolder;
    use crate::own_folders::Reason;
    let not_repaired = |error| ServiceFolderError {
        folder: ServiceFolder::Root,
        reason: Reason::NotTaken {
            path: "hole".into(),
            error,
        },
    };
    let denied = ::windows::core::Error::from(::windows::Win32::Foundation::ERROR_ACCESS_DENIED.to_hresult());
    let table: [(Box<dyn std::error::Error>, u32); 4] = [
        (not_repaired(denied.into()).into(), 5),
        (not_repaired(std::io::Error::from_raw_os_error(32)).into(), 32),
        (not_repaired(std::io::Error::other("no code")).into(), 1),
        (std::io::Error::from_raw_os_error(5).into(), 1),
    ];
    for (error, code) in table {
        assert_eq!(exit_code_of(&*error), code, "{error}");
    }
}

#[skuld::test]
fn a_change_that_spans_several_steps_waits_for_another_holder_before_its_first() {
    let lock = StartTypeLock::scratch("hold-waits");
    let held = lock.while_another_waits(|on_busy| hold_start_type_noting(&lock, on_busy).is_ok());
    assert!(held);
    assert!(!lock.is_held_for_another_thread(), "released with the hold");
}

#[skuld::test]
fn every_step_of_a_change_opens_under_the_hold_of_its_own_thread_without_waiting() {
    use repair_session::{ENABLE_ACCESS, READ_ACCESS, REPAIR_ACCESS};

    let lock = StartTypeLock::scratch("hold-steps");
    let hold = hold_start_type_noting(&lock, || panic!("nothing held it")).expect("hold");
    for access in [READ_ACCESS, REPAIR_ACCESS, ENABLE_ACCESS] {
        let step = RepairSession::open_noting(&lock, access, || panic!("this thread holds it: {access:?}"))
            .expect("open a repair or an enable");
        drop(step);
        assert!(
            lock.is_held_for_another_thread(),
            "still held after the step: {access:?}"
        );
    }
    let step = RetireSession::open_noting(&lock, || panic!("this thread holds it")).expect("open a retirement");
    drop(step);
    assert!(lock.is_held_for_another_thread(), "still held after the retirement");
    drop(hold);
    assert!(!lock.is_held_for_another_thread(), "released with the hold");
}

/// A failed grant is an error in the log and nothing else.
#[skuld::test]
fn a_failed_grant_is_an_error_in_the_log() {
    let log = garter::tracing_test::captured(|| {
        report_administrators_grant(Err(std::io::Error::other("SetSecurityInfo failed: refused")));
    });
    assert!(log.contains("ERROR"), "{log}");
    assert!(log.contains("SetSecurityInfo failed: refused"), "{log}");
}

/// A grant that worked says nothing.
#[skuld::test]
fn a_grant_that_worked_logs_nothing() {
    assert_eq!(
        garter::tracing_test::captured(|| report_administrators_grant(Ok(()))),
        ""
    );
}
