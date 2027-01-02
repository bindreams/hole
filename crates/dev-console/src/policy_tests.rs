use crate::policy::*;

// Elevation matrix ====================================================================================================

#[skuld::test]
fn windows_requires_admin_regardless_of_euid() {
    assert_eq!(
        elevation_action(Os::Windows, None),
        ElevationAction::WindowsRequireAdmin
    );
}

#[skuld::test]
fn posix_root_is_refused() {
    assert_eq!(elevation_action(Os::Posix, Some(0)), ElevationAction::PosixErrorRoot);
}

#[skuld::test]
fn posix_user_proceeds() {
    assert_eq!(elevation_action(Os::Posix, Some(501)), ElevationAction::PosixOk);
}

// argv builders (incl. the exact preserve-env literal) ================================================================

#[skuld::test]
fn grant_access_argv_posix() {
    let argv = grant_access_argv(Os::Posix, "/stage/hole");
    assert_eq!(
        argv,
        [
            "sudo",
            "--preserve-env=RUST_LOG,RUST_BACKTRACE,HOLE_BRIDGE_LOG,HOLE_LOG,HOLE_LOG_STDERR,HOLE_LOG_DIR",
            "/stage/hole",
            "bridge",
            "grant-access"
        ]
    );
}

#[skuld::test]
fn grant_access_argv_windows_has_no_sudo() {
    assert_eq!(
        grant_access_argv(Os::Windows, "C:\\stage\\hole.exe"),
        ["C:\\stage\\hole.exe", "bridge", "grant-access"]
    );
}

#[skuld::test]
fn bridge_argv_posix_includes_ready_notify() {
    let argv = bridge_argv(
        Os::Posix,
        "/stage/hole",
        "/tmp/hole-dev.sock",
        "/tmp/hole-dev/state",
        "/repo/.tmp/dev-run/now",
        "127.0.0.1:5000/tok",
    );
    assert_eq!(
        argv,
        [
            "sudo",
            "--preserve-env=RUST_LOG,RUST_BACKTRACE,HOLE_BRIDGE_LOG,HOLE_LOG,HOLE_LOG_STDERR,HOLE_LOG_DIR",
            "/stage/hole",
            "bridge",
            "run",
            "--socket-path",
            "/tmp/hole-dev.sock",
            "--state-dir",
            "/tmp/hole-dev/state",
            "--log-dir",
            "/repo/.tmp/dev-run/now",
            "--ready-notify",
            "127.0.0.1:5000/tok",
            "--chown-dirs"
        ]
    );
}

// Teardown policy =====================================================================================================

#[skuld::test]
fn posix_bridge_is_never_force_killed() {
    assert_eq!(
        grace_timeout_action(ChildRole::Bridge, Os::Posix),
        GraceTimeoutAction::WarnRecovery
    );
}

#[skuld::test]
fn windows_bridge_and_all_others_are_force_killed() {
    assert_eq!(
        grace_timeout_action(ChildRole::Bridge, Os::Windows),
        GraceTimeoutAction::HardKill
    );
    assert_eq!(
        grace_timeout_action(ChildRole::Vite, Os::Posix),
        GraceTimeoutAction::HardKill
    );
    assert_eq!(
        grace_timeout_action(ChildRole::Gui, Os::Windows),
        GraceTimeoutAction::HardKill
    );
}

// Exit codes ==========================================================================================================

#[skuld::test]
fn child_failure_exits_one_clean_paths_exit_zero() {
    assert_eq!(supervision_exit_code(ExitCause::ChildFailed), 1);
    assert_eq!(supervision_exit_code(ExitCause::StartupFailed), 1);
    assert_eq!(supervision_exit_code(ExitCause::ChildExitedClean), 0);
    assert_eq!(supervision_exit_code(ExitCause::Interrupted), 0);
}

// Platform and label pins =============================================================================================

/// euid is IGNORED on Windows (even euid 0).
#[skuld::test]
fn windows_ignores_posix_euid_values() {
    assert_eq!(
        elevation_action(Os::Windows, Some(0)),
        ElevationAction::WindowsRequireAdmin
    );
}

/// The Windows bridge argv has no sudo prefix.
#[skuld::test]
fn bridge_argv_windows_has_no_sudo() {
    let argv = bridge_argv(
        Os::Windows,
        "C:\\stage\\hole.exe",
        "C:\\t\\hole-dev.sock",
        "C:\\t\\state",
        "C:\\repo\\.tmp\\dev-run\\now",
        "127.0.0.1:5000/tok",
    );
    assert_eq!(
        argv,
        [
            "C:\\stage\\hole.exe",
            "bridge",
            "run",
            "--socket-path",
            "C:\\t\\hole-dev.sock",
            "--state-dir",
            "C:\\t\\state",
            "--log-dir",
            "C:\\repo\\.tmp\\dev-run\\now",
            "--ready-notify",
            "127.0.0.1:5000/tok",
            "--chown-dirs"
        ]
    );
}

/// Label/color/width pins; the width-aligned `[  vite]` is deliberate.
#[skuld::test]
fn prefixes_are_colored_and_width_aligned() {
    assert_eq!(ChildRole::Bridge.prefix(), "\x1b[36m\x1b[1m[bridge]\x1b[0m ");
    assert_eq!(ChildRole::Gui.prefix(), "\x1b[35m\x1b[1m[client]\x1b[0m ");
    assert_eq!(ChildRole::Vite.prefix(), "\x1b[33m\x1b[1m[  vite]\x1b[0m ");
}

/// The recovery warning text is pinned verbatim.
#[skuld::test]
fn network_reset_warning_is_verbatim() {
    assert!(NETWORK_RESET_WARNING.contains(
        "The bridge did not exit within 10s and may still be running as root with routing changes in place."
    ));
    assert!(NETWORK_RESET_WARNING.contains("Run `sudo scripts/network-reset.py` to restore connectivity."));
}

// Dev-run log filtering ===============================================================================================

#[skuld::test]
fn sudo_preserve_env_carries_log_vars() {
    for v in [
        "RUST_LOG",
        "RUST_BACKTRACE",
        "HOLE_BRIDGE_LOG",
        "HOLE_LOG",
        "HOLE_LOG_STDERR",
        "HOLE_LOG_DIR",
    ] {
        assert!(super::SUDO_PRESERVE_ENV.contains(&v), "missing {v}");
    }
}

#[skuld::test]
fn dev_run_file_directives_traces_first_party_debug_deps() {
    let d = super::dev_run_file_directives();
    assert!(d.starts_with("debug"), "deps default must be debug: {d}");
    assert!(d.contains("hole_bridge=trace"), "{d}");
    assert!(d.contains("hole=trace"), "{d}");
    assert!(d.contains("galoshes=trace"), "{d}");
}

#[skuld::test]
fn dev_run_child_env_is_the_three_per_sink_vars() {
    use std::ffi::OsString;
    let env = super::dev_run_child_env(std::path::Path::new("/run/dir"), super::DEV_RUN_STDERR_BRIDGE);
    assert_eq!(
        env,
        vec![
            ("HOLE_LOG_DIR", OsString::from("/run/dir")),
            ("HOLE_LOG", OsString::from(super::dev_run_file_directives())),
            ("HOLE_LOG_STDERR", OsString::from(super::DEV_RUN_STDERR_BRIDGE)),
        ]
    );
}

#[skuld::test]
fn dev_run_subdir_name_is_filesystem_safe() {
    use chrono::{NaiveDate, NaiveDateTime};
    let dt: NaiveDateTime = NaiveDate::from_ymd_opt(2026, 6, 20)
        .unwrap()
        .and_hms_opt(15, 30, 45)
        .unwrap();
    assert_eq!(super::dev_run_subdir_name(dt), "2026-06-20_15-30-45");
}

/// The POSIX bridge must never be force-killed, and the refusal has to survive
/// a release build — a `debug_assert` alone compiles out and lets the caller
/// fall through to a SIGKILL that kills `sudo` and orphans the root bridge.
#[skuld::test]
fn bridge_hard_kill_is_refused_on_posix() {
    assert!(!bridge_hard_kill_permitted(Os::Posix));
    assert!(bridge_hard_kill_permitted(Os::Windows));
}

/// The two layers agree today: the policy declines the hard kill on exactly the
/// platform the refusal below it also declines. A regression in either alone is
/// caught here.
#[skuld::test]
fn grace_policy_and_hard_kill_refusal_agree_for_the_bridge() {
    for os in [Os::Posix, Os::Windows] {
        let policy_kills = grace_timeout_action(ChildRole::Bridge, os) == GraceTimeoutAction::HardKill;
        assert_eq!(
            policy_kills,
            bridge_hard_kill_permitted(os),
            "the bridge grace policy and the hard-kill refusal disagree on {os:?}"
        );
    }
}
