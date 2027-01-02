#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools
use super::*;

// CommandLineToArgvW roundtrip ========================================================================================

// The `build_cmdline` function has a `#[debug_ensures]` contract that roundtrips through the
// real `CommandLineToArgvW` API on every call. These tests exercise it with various edge cases.

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_simple_args() {
    build_cmdline(&["bridge", "install"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_space() {
    build_cmdline(&["hello world"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_tab() {
    build_cmdline(&["foo\tbar"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_embedded_quotes() {
    build_cmdline(&[r#"say "hi""#]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_trailing_backslash_with_spaces() {
    build_cmdline(&[r"C:\path to\dir\"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_backslash_before_quote() {
    build_cmdline(&[r#"a\"b"#]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_empty_string() {
    build_cmdline(&[""]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_realistic_msi_path() {
    build_cmdline(&[r"C:\Users\John Doe\AppData\Local\Temp\hole-update\hole.msi"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_path_no_spaces() {
    build_cmdline(&[r"C:\tmp\hole.msi"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_trailing_backslash_no_spaces() {
    build_cmdline(&[r"C:\tmp\"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_mixed_realistic() {
    build_cmdline(&["/i", r"C:\Users\John Doe\tmp\hole.msi", "/quiet", "/norestart"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_whitespace_only() {
    build_cmdline(&[" "]);
    build_cmdline(&["\t"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_newline() {
    build_cmdline(&["foo\nbar"]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_multiple_backslashes_before_quote() {
    build_cmdline(&[r#"a\\\\"b"#]);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn build_cmdline_multiple_empty_args() {
    build_cmdline(&["", ""]);
}

// Status detection ====================================================================================================

#[skuld::test]
fn bridge_install_status_reads_this_machines_service_manager() {
    // Whatever this machine has installed, an unprivileged account can read it.
    bridge_install_status().expect("read the service manager");
}

#[skuld::test]
fn bridge_binary_path_resolves() {
    let path = bridge_binary_path().expect("should resolve current exe");
    assert!(path.exists(), "resolved path should exist: {path:?}");
}

// truncate_for_dialog =================================================================================================

#[skuld::test]
fn truncate_for_dialog_empty_input() {
    assert_eq!(truncate_for_dialog(""), "");
}

#[skuld::test]
fn truncate_for_dialog_under_limit_passthrough() {
    let s = "one\ntwo\nthree\n";
    assert_eq!(truncate_for_dialog(s), s);
}

#[skuld::test]
fn truncate_for_dialog_under_limit_no_trailing_newline() {
    let s = "single line no newline";
    assert_eq!(truncate_for_dialog(s), s);
}

#[skuld::test]
fn truncate_for_dialog_over_limit_cuts_at_line_boundary() {
    // Build a big repeating line, well over DIALOG_OUTPUT_BUDGET.
    let line = "AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA";
    let big = std::iter::repeat_n(line, 100).collect::<Vec<_>>().join("\n");
    let truncated = truncate_for_dialog(&big);
    assert!(truncated.starts_with("...\n"), "ellipsis prefix expected");
    assert!(truncated.len() < big.len(), "should be shorter");
    // The body after the ellipsis prefix should start at a line boundary
    // (no leading partial line).
    let body = truncated.strip_prefix("...\n").unwrap();
    assert!(body.starts_with("AAAA"), "body should start at a clean line boundary");
}

#[skuld::test]
fn truncate_for_dialog_over_limit_no_newline_falls_back_to_byte_cut() {
    // Single line that exceeds the budget — there's no newline within the
    // budget, so the function must fall back to a byte-aligned cut.
    let big = "x".repeat(DIALOG_OUTPUT_BUDGET + 500);
    let truncated = truncate_for_dialog(&big);
    assert!(truncated.starts_with("...\n"));
    let body = truncated.strip_prefix("...\n").unwrap();
    assert!(body.chars().all(|c| c == 'x'));
}

#[skuld::test]
fn truncate_for_dialog_never_splits_utf8() {
    // Build a string with a multi-byte char placed exactly at the
    // tentative byte-cut. Function must advance the cut to the next char
    // boundary — checked indirectly by asserting the output is valid UTF-8
    // and contains the cyrillic byte sequence intact.
    let lead = "x".repeat(DIALOG_OUTPUT_BUDGET);
    let trail = "Привет\n".repeat(10);
    let big = format!("{lead}{trail}");
    let truncated = truncate_for_dialog(&big);
    // No assertion required beyond "doesn't panic" — slicing on a non-char
    // boundary in `is_char_boundary`-loop code path is the bug we're
    // guarding against. Additionally check the trailing chars are intact.
    assert!(truncated.contains("Привет"));
}

// SetupError::ExitCode Display ========================================================================================

#[skuld::test]
fn exit_code_display_with_empty_output_no_log() {
    let e = SetupError::ExitCode {
        code: 1,
        output: String::new(),
        log_path: None,
    };
    let rendered = e.to_string();
    assert_eq!(rendered, "elevated process exited with code 1");
}

#[skuld::test]
fn exit_code_display_with_output_no_log() {
    let e = SetupError::ExitCode {
        code: 2,
        output: "first line\nsecond line".into(),
        log_path: None,
    };
    let rendered = e.to_string();
    assert_eq!(
        rendered,
        "elevated process exited with code 2\n\nfirst line\nsecond line"
    );
}

#[skuld::test]
fn exit_code_display_with_log_no_output() {
    let e = SetupError::ExitCode {
        code: 3,
        output: String::new(),
        log_path: Some(PathBuf::from("/tmp/hole-install-XXXX/gui-cli.log")),
    };
    let rendered = e.to_string();
    assert!(
        rendered.contains("elevated process exited with code 3"),
        "got: {rendered}"
    );
    assert!(
        rendered.contains("Full log: /tmp/hole-install-XXXX/gui-cli.log"),
        "got: {rendered}"
    );
}

#[skuld::test]
fn exit_code_display_with_output_and_log() {
    let e = SetupError::ExitCode {
        code: 4,
        output: "some error".into(),
        log_path: Some(PathBuf::from("/tmp/hole-install-XXXX/gui-cli.log")),
    };
    let rendered = e.to_string();
    assert!(rendered.contains("some error"));
    assert!(rendered.contains("Full log: /tmp/hole-install-XXXX/gui-cli.log"));
    // Sanity: no stray double-blank-then-blank artifacts.
    assert!(!rendered.contains("\n\n\n"));
}

#[skuld::test]
fn exit_code_display_with_unicode_output() {
    let e = SetupError::ExitCode {
        code: 5,
        output: "Привет\n世界".into(),
        log_path: None,
    };
    let rendered = e.to_string();
    assert!(rendered.contains("Привет"));
    assert!(rendered.contains("世界"));
}

// macOS AppleScript elevation quoting =================================================================================

#[cfg(target_os = "macos")]
#[skuld::test]
fn applescript_quote_wraps_and_escapes() {
    assert_eq!(applescript_quote("plain"), "\"plain\"");
    assert_eq!(applescript_quote(r#"a"b"#), r#""a\"b""#);
    assert_eq!(applescript_quote(r"a\b"), r#""a\\b""#);
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn build_elevation_script_uses_double_quoted_applescript_literal() {
    let script = build_elevation_script(
        Path::new("/Applications/Hole.app/Contents/MacOS/hole"),
        &["bridge", "install"],
    );
    // A single quote after `do shell script ` is the -2741 "unknown token".
    assert!(
        script.starts_with("do shell script \""),
        "outer literal must be double-quoted, got: {script}"
    );
    assert!(script.ends_with(" with administrator privileges"), "got: {script}");
    assert!(script.contains("'bridge' 'install'"), "got: {script}");
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn build_elevation_script_output_compiles_and_roundtrips_via_osascript() {
    // Feed the shipped function's own output to the real AppleScript compiler,
    // minus the admin suffix so no password prompt appears. /bin/echo + argv
    // with quotes, backslash, and spaces proves both compile and round-trip.
    // The single quote in `a'b` makes `util::shell::quote` emit its own `'\''`
    // backslash, so applescript_quote's backslash-doubling is exercised too.
    let args = ["a\"b", "c\\d", "e f", "a'b"];
    let full = build_elevation_script(Path::new("/bin/echo"), &args);
    let script = full
        .strip_suffix(" with administrator privileges")
        .expect("script ends with the admin suffix");
    let out = std::process::Command::new("osascript")
        .args(["-e", script])
        .output()
        .expect("osascript is present on macOS");
    assert!(
        out.status.success(),
        "osascript rejected build_elevation_script output: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end_matches('\n'),
        "a\"b c\\d e f a'b"
    );
}

/// Everything `body` logs, as text.
pub(crate) fn logs_of(body: impl FnOnce()) -> String {
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(captured.clone())
        .with_ansi(false)
        .finish();
    let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
    body();
    let logged = captured.0.lock().unwrap().clone();
    String::from_utf8(logged).unwrap()
}

// The socket `bridge uninstall` removes ===============================================================================

/// The socket is in a folder a standard user can add names to (on Windows `%ProgramData%\hole`), and uninstall
/// removes it elevated: a link the user planted on the way to it must not take the unlink to another folder.
#[skuld::test]
fn uninstall_does_not_remove_a_file_through_a_users_link_to_a_system_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = util::dir::testing::SystemScratch::new();
    let victim = scratch.root().join(scratch.name());
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&victim)
        .unwrap();
    let link = util::dir::testing::state_dir_linked_to_a_system_folder(tmp.path());

    let log = logs_of(|| remove_bridge_socket(&link.join(scratch.name())));

    let survived = victim.exists();
    let _ = std::fs::remove_file(&victim);
    let refusal = util::dir::Refusal::Symlink.to_string();
    assert!(log.contains(&refusal), "{log}");
    assert!(survived, "a file in the system's folder was removed");
}

#[skuld::test]
fn uninstall_removes_the_socket_and_logs_nothing_for_a_missing_one() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("hole-bridge.sock");
    std::fs::write(&path, "stale").unwrap();

    let log = logs_of(|| {
        remove_bridge_socket(&path);
        remove_bridge_socket(&path);
    });

    assert!(!path.exists());
    assert_eq!(log, "");
}

#[skuld::test]
fn uninstall_logs_a_group_it_could_not_delete_and_nothing_for_one_it_could() {
    let log = logs_of(|| {
        delete_hole_group(|| Ok(()));
        delete_hole_group(|| Err(std::io::Error::other("the group is held")));
    });

    assert!(
        log.contains("could not delete the hole group: the group is held"),
        "{log}"
    );
    assert_eq!(log.lines().count(), 1, "{log}");
}

// `bridge uninstall` orchestration ====================================================================================

// Uninstalling with a fail-closed cover engaged must not leave the host
// blocked with no binary left to release it. The release therefore runs after
// the bridge is dead, runs regardless of the teardown's outcome or the service
// registration, and is the failure that aborts.

struct UninstallOutcome {
    result: Result<(), Box<dyn std::error::Error>>,
    steps: Vec<String>,
}

/// The scripted outcome of each injected effect. `installed` is what
/// `has_anything_to_uninstall` reports; every other field is the `Result` its step returns.
struct UninstallScript {
    keep_covers: bool,
    hold: std::io::Result<()>,
    stopped: Result<(), Box<dyn std::error::Error>>,
    installed: bool,
    deregister: Result<(), Box<dyn std::error::Error>>,
    release: Result<(), Box<dyn std::error::Error>>,
}

impl Default for UninstallScript {
    /// The nominal uninstall: a registered service that stops, deregisters and
    /// releases cleanly. Tests override the one field they are about.
    fn default() -> Self {
        Self {
            keep_covers: false,
            hold: Ok(()),
            stopped: Ok(()),
            installed: true,
            deregister: Ok(()),
            release: Ok(()),
        }
    }
}

/// `uninstall_bridge_with` over `script`, and every step it ran, "hold" and
/// "unhold" included.
fn uninstall_probe_raw(script: UninstallScript) -> UninstallOutcome {
    let steps: StepLog = std::cell::RefCell::new(Vec::new());
    let note = |step: &str| steps.borrow_mut().push(step.to_string());
    let result = uninstall_bridge_with(
        script.keep_covers,
        || {
            note("hold");
            script.hold.map(|()| Unhold(&steps))
        },
        || {
            note("stop");
            script.stopped
        },
        || script.installed,
        || {
            note("deregister");
            script.deregister
        },
        || {
            note("release");
            script.release
        },
    );
    UninstallOutcome {
        result,
        steps: steps.into_inner(),
    }
}

/// [`uninstall_probe_raw`] with the hold and the unhold taken off the ends of
/// the steps, after checking they are on them: the lock is taken before the
/// first step and let go after the last, whichever way the uninstall ends.
fn uninstall_probe(script: UninstallScript) -> UninstallOutcome {
    let mut out = uninstall_probe_raw(script);
    assert_eq!(out.steps.first().map(String::as_str), Some("hold"), "{:?}", out.steps);
    assert_eq!(out.steps.last().map(String::as_str), Some("unhold"), "{:?}", out.steps);
    out.steps.pop();
    out.steps.remove(0);
    out
}

#[skuld::test]
fn uninstall_stops_then_deregisters_then_releases_covers() {
    let out = uninstall_probe(UninstallScript::default());

    assert!(out.result.is_ok());
    assert_eq!(
        out.steps,
        vec!["stop", "deregister", "release"],
        "an out-of-process release under a live bridge desyncs its cover posture"
    );
}

#[skuld::test]
fn uninstall_stops_the_bridge_even_when_the_service_is_not_registered() {
    let out = uninstall_probe(UninstallScript {
        installed: false,
        deregister: Err("must never be called".into()),
        ..Default::default()
    });

    assert!(out.result.is_ok(), "an absent service is not an uninstall failure");
    assert_eq!(
        out.steps,
        vec!["stop", "release"],
        "a running bridge and a registration record are independent: a lost record must not \
         skip the stop, or nothing ever stops the bridge again (#1003)"
    );
}

/// `DeleteService` against a live service succeeds by marking the row for
/// deletion, and the bridge keeps the liveness lock the release needs. Keeping
/// the registration over an unconfirmed stop is what leaves a retry something
/// to work with.
#[skuld::test]
fn uninstall_never_deregisters_over_an_unconfirmed_stop() {
    let out = uninstall_probe(UninstallScript {
        stopped: Err("service is still STOP_PENDING".into()),
        deregister: Err("must never be called: deleting the registration strands the bridge".into()),
        ..Default::default()
    });

    assert!(out.result.is_err(), "the stop failure still surfaces");
    assert_eq!(
        out.steps,
        vec!["stop", "release"],
        "the registration is the only handle a retry has"
    );
}

#[skuld::test]
fn uninstall_releases_covers_even_when_the_deregister_fails() {
    let out = uninstall_probe(UninstallScript {
        deregister: Err("service delete failed".into()),
        ..Default::default()
    });

    assert!(out.result.is_err(), "the deregister failure still surfaces");
    assert_eq!(
        out.steps,
        vec!["stop", "deregister", "release"],
        "an undeletable service must not strand the firewall behind it"
    );
}

#[skuld::test]
fn uninstall_fails_loud_when_the_release_fails() {
    let out = uninstall_probe(UninstallScript {
        release: Err("cannot release".into()),
        ..Default::default()
    });

    assert!(
        out.result.is_err(),
        "a failed release must abort before RemoveFiles deletes the only binary that could retry it"
    );
}

/// An early `?` on the release would swallow whatever went wrong before it,
/// which is exactly the context needed to explain why the release refused.
#[skuld::test]
fn uninstall_reports_every_failed_step_not_just_the_last() {
    let out = uninstall_probe(UninstallScript {
        stopped: Err("bootout refused".into()),
        release: Err("a bridge instance is running".into()),
        ..Default::default()
    });

    let report = out.result.expect_err("both steps failed").to_string();
    assert!(report.contains("bootout refused"), "{report}");
    assert!(report.contains("a bridge instance is running"), "{report}");
}

#[skuld::test]
fn uninstall_keep_covers_tears_down_without_releasing() {
    let out = uninstall_probe(UninstallScript {
        keep_covers: true,
        release: Err("must never be called".into()),
        ..Default::default()
    });

    assert!(out.result.is_ok());
    assert_eq!(
        out.steps,
        vec!["stop", "deregister"],
        "the MSI's major-upgrade path replaces the service image but must not disarm the kill switch"
    );
}

/// The stop and the deregistration are two retirements of the service; a repair
/// or an enable that ran between them would act on a start type the second one
/// then discards.
#[skuld::test]
fn the_uninstall_holds_the_start_type_from_before_its_first_step_to_after_its_last() {
    let out = uninstall_probe_raw(UninstallScript::default());

    assert!(out.result.is_ok());
    assert_eq!(out.steps, ["hold", "stop", "deregister", "release", "unhold"]);
}

#[skuld::test]
fn the_uninstall_lets_go_of_the_start_type_after_a_failed_step_too() {
    let out = uninstall_probe_raw(UninstallScript {
        stopped: Err("service is still STOP_PENDING".into()),
        release: Err("a bridge instance is running".into()),
        ..Default::default()
    });

    assert!(out.result.is_err());
    assert_eq!(out.steps, ["hold", "stop", "release", "unhold"]);
}

/// Without the lock a repair could run between the stop and the delete, so the
/// service is left alone. The release does not touch the start type and is the
/// way out of a fail-closed host, so it still runs.
#[skuld::test]
fn an_uninstall_that_cannot_take_the_start_type_leaves_the_service_and_still_releases_the_covers() {
    let out = uninstall_probe_raw(UninstallScript {
        hold: Err(std::io::Error::other("injected hold failure")),
        stopped: Err("must never be called".into()),
        deregister: Err("must never be called".into()),
        ..Default::default()
    });

    let report = out.result.expect_err("the service was not uninstalled").to_string();
    assert!(report.contains("injected hold failure"), "{report}");
    assert!(report.contains("the service was not changed"), "{report}");
    assert_eq!(out.steps, ["hold", "release"]);
}

// Bridge status and what the GUI offers ===============================================================================

const DISABLED_STATES: [DisabledState; 4] = [
    DisabledState::NotDisabled,
    DisabledState::By(DisabledBy::InterruptedChange),
    DisabledState::By(DisabledBy::Elsewhere),
    DisabledState::InChange,
];

#[skuld::test]
fn status_precedence_is_not_installed_then_running_then_disabled_then_installed() {
    for installed in [false, true] {
        for running in [false, true] {
            for disabled in DISABLED_STATES {
                let status = bridge_install_status_with(|| Ok(installed), || Ok(running), || Ok(disabled)).unwrap();
                // Written out from the rule, not from the code: a service that is not
                // registered is not running or disabled; a running one works, whatever its
                // start type says; a stopped one is disabled only if it says so.
                let expected = if !installed {
                    BridgeInstallStatus::NotInstalled
                } else if running {
                    BridgeInstallStatus::Running
                } else {
                    match disabled {
                        DisabledState::By(by) => BridgeInstallStatus::Disabled(by),
                        DisabledState::InChange => BridgeInstallStatus::ChangeInProgress,
                        DisabledState::NotDisabled => BridgeInstallStatus::Installed,
                    }
                };
                assert_eq!(
                    status, expected,
                    "installed={installed} running={running} disabled={disabled:?}"
                );
            }
        }
    }
}

#[skuld::test]
fn status_probes_only_what_the_answer_before_leaves_open() {
    use std::cell::Cell;
    let (ran, disabled_read) = (Cell::new(false), Cell::new(false));
    bridge_install_status_with(
        || Ok(false),
        || {
            ran.set(true);
            Ok(false)
        },
        || {
            disabled_read.set(true);
            Ok(DisabledState::NotDisabled)
        },
    )
    .unwrap();
    assert!(
        !ran.get() && !disabled_read.get(),
        "nothing is asked about a service that is not there"
    );

    bridge_install_status_with(
        || Ok(true),
        || Ok(true),
        || {
            disabled_read.set(true);
            Ok(DisabledState::NotDisabled)
        },
    )
    .unwrap();
    assert!(!disabled_read.get(), "a running service's start type is never read");
}

/// A probe that cannot read the service manager says nothing about the service, so the status fails with its error
/// rather than answer "not installed", "stopped" or "not disabled".
#[skuld::test]
fn status_fails_when_a_probe_it_asks_cannot_read_the_service_manager() {
    fn failed<T>() -> std::io::Result<T> {
        Err(std::io::Error::other("injected"))
    }
    let cases: [(&str, std::io::Result<BridgeInstallStatus>); 3] = [
        (
            "installed",
            bridge_install_status_with(failed, || Ok(false), || Ok(DisabledState::NotDisabled)),
        ),
        (
            "running",
            bridge_install_status_with(|| Ok(true), failed, || Ok(DisabledState::NotDisabled)),
        ),
        (
            "disabled",
            bridge_install_status_with(|| Ok(true), || Ok(false), failed),
        ),
    ];
    for (probe, status) in cases {
        let error = status.expect_err(probe);
        assert_eq!(error.to_string(), "injected", "{probe}");
    }
}

#[skuld::test]
fn install_gate_per_variant() {
    use BridgeInstallStatus::*;
    assert_eq!(NotInstalled.install_gate(), InstallGate::Prompt(InstallPrompt::Install));
    assert_eq!(
        Disabled(DisabledBy::InterruptedChange).install_gate(),
        InstallGate::Prompt(InstallPrompt::Repair)
    );
    assert_eq!(
        Disabled(DisabledBy::Elsewhere).install_gate(),
        InstallGate::Prompt(InstallPrompt::Enable)
    );
    assert_eq!(Installed.install_gate(), InstallGate::Proceed);
    assert_eq!(Running.install_gate(), InstallGate::Proceed);
    // A change under way offers neither Repair nor Enable, and does not let a
    // connect run into a service whose start type is mid-change.
    assert_eq!(ChangeInProgress.install_gate(), InstallGate::ChangeInProgress);
}

#[skuld::test]
fn the_error_for_a_change_in_progress_says_so_and_asks_nothing() {
    let text = CHANGE_IN_PROGRESS_ERROR.to_lowercase();
    assert!(text.contains("in progress"), "{text}");
    assert!(!text.contains('?'), "no prompt: {text}");
}

#[skuld::test]
fn each_prompt_text_carries_its_own_words() {
    let repair = "an interrupted uninstall or update left hole's service disabled";
    let enable = "the hole service is disabled on this computer";
    for (prompt, own, other) in [
        (InstallPrompt::Repair, repair, enable),
        (InstallPrompt::Enable, enable, repair),
    ] {
        for text in [prompt.body(), prompt.unattended_error(), prompt.declined_error()] {
            assert!(text.to_lowercase().contains(own), "{prompt:?}: {text}");
            assert!(!text.to_lowercase().contains(other), "{prompt:?}: {text}");
        }
    }
    // The install's words are the ones the gate always had.
    assert!(InstallPrompt::Install.body().contains("not installed"));
    assert!(InstallPrompt::Install.unattended_error().contains("not installed"));
    // Three prompts, three buttons, three titles: none shows another's.
    let all = [InstallPrompt::Install, InstallPrompt::Repair, InstallPrompt::Enable];
    let confirms: std::collections::BTreeSet<_> = all.map(InstallPrompt::confirm_label).into();
    assert_eq!(confirms, ["Enable", "Install", "Repair"].into());
    let titles: std::collections::BTreeSet<_> = all.map(InstallPrompt::title).into();
    assert_eq!(titles.len(), 3);
}

#[skuld::test]
fn every_prompt_has_a_failure_headline_naming_what_failed() {
    assert!(InstallPrompt::Install
        .failure_headline()
        .to_lowercase()
        .contains("install"));
    assert!(InstallPrompt::Repair
        .failure_headline()
        .to_lowercase()
        .contains("repair"));
    assert!(InstallPrompt::Enable
        .failure_headline()
        .to_lowercase()
        .contains("enable"));
}

#[skuld::test]
fn the_elevated_run_per_prompt_is_install_install_enable() {
    let args = |prompt| elevated_bridge_args(prompt, "LOG");
    let install = ["bridge", "install", "--log-dir", "LOG"];
    assert_eq!(args(InstallPrompt::Install), install);
    // A repair re-registers the service: the same run as the install.
    assert_eq!(args(InstallPrompt::Repair), install);
    assert_eq!(args(InstallPrompt::Enable), ["bridge", "enable", "--log-dir", "LOG"]);
}

// `bridge install` orchestration ======================================================================================

// An administrator's Disabled start type survives a reinstall (the service is
// deleted and recreated, so it is read first), an interrupted uninstall's does
// not, and an install over the first still succeeds so the MSI's custom action
// does not fail on it.

type StepLog = std::cell::RefCell<Vec<String>>;

/// The scripted outcome of each injected effect of `install_bridge_with`.
struct InstallScript {
    hold: std::io::Result<()>,
    disabled_by: std::io::Result<Option<DisabledBy>>,
    target: std::io::Result<()>,
    installed: std::io::Result<bool>,
    stop: Result<(), &'static str>,
    /// What the install tells while it goes on.
    told: Option<InstallNotice>,
    /// Another bridge runs, and the wait for its end ends so.
    another_bridge: Option<std::io::Result<()>>,
    install: std::io::Result<()>,
    repair: std::io::Result<RepairStep>,
    start: Result<(), &'static str>,
}

impl Default for InstallScript {
    /// A first install: nothing registered, nothing to repair.
    fn default() -> Self {
        Self {
            hold: Ok(()),
            disabled_by: Ok(None),
            target: Ok(()),
            installed: Ok(false),
            stop: Ok(()),
            told: None,
            another_bridge: None,
            install: Ok(()),
            repair: Ok(RepairStep::Nothing),
            start: Ok(()),
        }
    }
}

/// Notes "unhold" when an install or uninstall lets go of what `hold` returned.
struct Unhold<'a>(&'a StepLog);

impl Drop for Unhold<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push("unhold".to_string());
    }
}

/// Takes a stated answer, which is for one read.
fn answer<T>(stated: &mut std::io::Result<T>) -> std::io::Result<T> {
    std::mem::replace(stated, Err(std::io::Error::other("read twice under one hold")))
}

/// `install_bridge_with` over `rounds`, a script for each time it takes the lock, and every step it ran, "hold" and
/// "unhold" included.
fn install_probe_raw<const N: usize>(
    rounds: [InstallScript; N],
) -> (Result<(), Box<dyn std::error::Error>>, Vec<String>) {
    let steps: &'static StepLog = Box::leak(Box::default());
    let note = |step: &str| steps.borrow_mut().push(step.to_string());
    let rounds = std::cell::RefCell::new(rounds.into_iter());
    let round = std::cell::RefCell::new(InstallScript::default());
    let result = install_bridge_with(
        || {
            note("hold");
            *round.borrow_mut() = rounds.borrow_mut().next().expect("no further round is stated");
            answer(&mut round.borrow_mut().hold).map(|()| Unhold(steps))
        },
        || {
            note("disabled_by");
            answer(&mut round.borrow_mut().disabled_by)
        },
        || {
            note("open_target");
            answer(&mut round.borrow_mut().target).map(|()| "the opened target")
        },
        || {
            note("is_installed");
            answer(&mut round.borrow_mut().installed)
        },
        || {
            note("stop");
            round.borrow().stop.map_err(Into::into)
        },
        |start, target, reinstall, tell| {
            assert_eq!(target, "the opened target");
            let step = if reinstall { "reinstall" } else { "install" };
            note(&format!("{step}({start:?})"));
            let mut round = round.borrow_mut();
            round.told.take().into_iter().for_each(tell);
            if let Some(ended) = round.another_bridge.take() {
                return Ok(InstallOutcome::ABridgeRuns(Box::new(move || {
                    steps.borrow_mut().push("wait".to_string());
                    ended
                })));
            }
            answer(&mut round.install).map(|()| InstallOutcome::Installed)
        },
        || {
            note("repair");
            answer(&mut round.borrow_mut().repair)
        },
        || {
            note("start");
            round.borrow().start.map_err(Into::into)
        },
    );
    (result, steps.take())
}

/// [`install_probe_raw`] with the hold and the release taken off the ends of
/// the steps, after checking they are on them: the lock is taken before the
/// first step and let go after the last, whichever way the install ends.
fn install_probe(script: InstallScript) -> (Result<(), Box<dyn std::error::Error>>, Vec<String>) {
    let (result, mut steps) = install_probe_raw([script]);
    assert_eq!(steps.first().map(String::as_str), Some("hold"), "{steps:?}");
    assert_eq!(steps.last().map(String::as_str), Some("unhold"), "{steps:?}");
    steps.pop();
    steps.remove(0);
    (result, steps)
}

#[skuld::test]
fn a_first_install_is_automatic_repairs_and_starts() {
    let (result, steps) = install_probe(InstallScript::default());
    assert!(result.is_ok());
    assert_eq!(
        steps,
        [
            "disabled_by",
            "open_target",
            "is_installed",
            "install(Automatic)",
            "repair",
            "start"
        ]
    );
}

#[skuld::test]
fn a_reinstall_stops_first_and_repairs_between_the_registration_and_the_start() {
    let (result, steps) = install_probe(InstallScript {
        installed: Ok(true),
        ..InstallScript::default()
    });
    assert!(result.is_ok());
    assert_eq!(
        steps,
        [
            "disabled_by",
            "open_target",
            "is_installed",
            "stop",
            "reinstall(Automatic)",
            "repair",
            "start"
        ]
    );
}

/// An uninstall beside the wait takes the lock, and removes what the first look found.
#[skuld::test]
fn an_install_waits_for_another_bridge_without_the_lock_and_then_begins_again() {
    let (result, steps) = install_probe_raw([
        InstallScript {
            installed: Ok(true),
            another_bridge: Some(Ok(())),
            ..InstallScript::default()
        },
        InstallScript::default(),
    ]);

    result.unwrap();
    assert_eq!(
        steps,
        [
            "hold",
            "disabled_by",
            "open_target",
            "is_installed",
            "stop",
            "reinstall(Automatic)",
            "unhold",
            "wait",
            "hold",
            "disabled_by",
            "open_target",
            "is_installed",
            "install(Automatic)",
            "repair",
            "start",
            "unhold",
        ]
    );
}

#[skuld::test]
fn an_install_that_cannot_wait_for_another_bridge_fails_with_why() {
    let (result, steps) = install_probe_raw([InstallScript {
        another_bridge: Some(Err(std::io::Error::other("injected"))),
        ..InstallScript::default()
    }]);

    assert!(result.unwrap_err().to_string().contains("injected"));
    assert_eq!(steps[5..], ["unhold", "wait"], "{steps:?}");
}

#[skuld::test]
fn a_service_an_administrator_disabled_is_registered_disabled_not_started_and_the_install_succeeds() {
    let (result, steps) = install_probe(InstallScript {
        disabled_by: Ok(Some(DisabledBy::Elsewhere)),
        installed: Ok(true),
        repair: Ok(RepairStep::LeaveDisabled),
        ..InstallScript::default()
    });
    // Ok: the MSI's custom action fails the install on a nonzero exit.
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        steps,
        [
            "disabled_by",
            "open_target",
            "is_installed",
            "stop",
            "reinstall(LeaveDisabled)",
            "repair",
        ],
        "the Disabled start type is read before the delete, and the service is never started"
    );
}

#[skuld::test]
fn a_service_an_interrupted_uninstall_disabled_is_registered_automatic_and_started() {
    let (result, steps) = install_probe(InstallScript {
        disabled_by: Ok(Some(DisabledBy::InterruptedChange)),
        installed: Ok(true),
        ..InstallScript::default()
    });
    assert!(result.is_ok());
    assert!(steps.contains(&"reinstall(Automatic)".to_string()), "{steps:?}");
    assert_eq!(steps.last().map(String::as_str), Some("start"));
}

#[skuld::test]
fn a_start_type_that_cannot_be_read_fails_the_install_before_the_service_changes() {
    let (result, steps) = install_probe(InstallScript {
        disabled_by: Err(std::io::Error::other("injected")),
        installed: Ok(true),
        ..InstallScript::default()
    });
    let message = result
        .expect_err("guessing not-disabled would re-enable an administrator's choice")
        .to_string();
    assert!(message.contains("injected"), "{message}");
    // The service is what the install leaves alone; `prepare_ipc_access` has
    // already run, so the message must not claim the install changed nothing.
    assert!(message.contains("the service was not changed"), "{message}");
    assert_eq!(steps, ["disabled_by"]);
}

/// The installed bridge keeps running: nothing after the refusal is called.
#[skuld::test]
fn a_target_that_is_refused_fails_a_reinstall_before_the_stop_and_the_deregistration() {
    use hole_bridge::unsafe_folders::{Cause, Purpose, UnsafeFolder, UnsafeFolders};
    let refusal = UnsafeFolders {
        purpose: Purpose::Service,
        folders: vec![UnsafeFolder {
            path: "/Library/LaunchDaemons".into(),
            causes: vec![Cause::Mode { mode: 0o777 }],
        }],
    };
    let instructions = refusal.instructions();

    let (result, steps) = install_probe(InstallScript {
        target: Err(std::io::Error::other(refusal)),
        installed: Ok(true),
        ..InstallScript::default()
    });

    assert_eq!(steps, ["disabled_by", "open_target"]);
    let e = result.expect_err("a refused target fails the install");
    assert_eq!(install_failure_text(e.as_ref()), instructions);
}

#[skuld::test]
fn an_install_failure_with_no_instructions_is_its_own_text() {
    let e = std::io::Error::other("disk full");
    assert_eq!(install_failure_text(&e), "disk full");
}

#[skuld::test]
fn a_registration_that_cannot_be_read_fails_the_install_before_the_service_changes() {
    let (result, steps) = install_probe(InstallScript {
        installed: Err(std::io::Error::other("injected")),
        ..InstallScript::default()
    });
    let message = result
        .expect_err("registering over a service it cannot see may fail half-way")
        .to_string();
    assert!(message.contains("injected"), "{message}");
    assert!(message.contains("the service was not changed"), "{message}");
    assert_eq!(steps, ["disabled_by", "open_target", "is_installed"]);
}

#[skuld::test]
fn the_install_holds_the_start_type_from_before_its_first_read_to_after_its_last_step() {
    let (result, steps) = install_probe_raw([InstallScript {
        installed: Ok(true),
        ..InstallScript::default()
    }]);
    assert!(result.is_ok());
    assert_eq!(
        steps,
        [
            "hold",
            "disabled_by",
            "open_target",
            "is_installed",
            "stop",
            "reinstall(Automatic)",
            "repair",
            "start",
            "unhold"
        ]
    );
}

#[skuld::test]
fn an_install_that_cannot_take_the_start_type_changes_nothing_and_says_why() {
    let (result, steps) = install_probe_raw([InstallScript {
        hold: Err(std::io::Error::other("injected hold failure")),
        installed: Ok(true),
        ..InstallScript::default()
    }]);
    let message = result
        .expect_err("a change without the lock could race a retirement")
        .to_string();
    assert!(message.contains("injected hold failure"), "{message}");
    assert!(message.contains("the service was not changed"), "{message}");
    assert_eq!(steps, ["hold"]);
}

/// A reinstall whose stop or deregistration fails goes on to register, which
/// then fails generically; the typed causes are in the log.
#[skuld::test]
fn a_failed_stop_or_deregistration_in_a_reinstall_is_logged_with_its_cause() {
    let mut probed = None;
    let logged = logs_of(|| {
        probed = Some(install_probe(InstallScript {
            installed: Ok(true),
            stop: Err("stop refused: process 1234 is alive"),
            told: Some(InstallNotice::NotDeregistered("deregister refused: marked".into())),
            install: Err(std::io::Error::other("registration failed")),
            ..InstallScript::default()
        }));
    });
    let (result, steps) = probed.unwrap();
    assert!(result.is_err());
    assert_eq!(steps.last().map(String::as_str), Some("reinstall(Automatic)"));
    assert!(logged.contains("WARN"), "{logged:?}");
    assert!(logged.contains("stop refused: process 1234 is alive"), "{logged:?}");
    assert!(logged.contains("deregister refused: marked"), "{logged:?}");
}

#[skuld::test]
fn a_failed_registration_or_repair_or_start_is_the_installs_failure() {
    let (result, steps) = install_probe(InstallScript {
        install: Err(std::io::Error::other("registration failed")),
        ..InstallScript::default()
    });
    assert!(result.is_err());
    assert_eq!(steps.last().map(String::as_str), Some("install(Automatic)"));

    let (result, steps) = install_probe(InstallScript {
        repair: Err(std::io::Error::other("repair failed")),
        ..InstallScript::default()
    });
    assert!(result.is_err());
    assert_eq!(steps.last().map(String::as_str), Some("repair"));

    let (result, _) = install_probe(InstallScript {
        start: Err("start failed"),
        ..InstallScript::default()
    });
    assert!(result.is_err());
}

#[skuld::test]
fn the_service_is_started_exactly_when_the_repair_says_it_may_be() {
    for step in [
        RepairStep::Nothing,
        RepairStep::ClearRecordOnly,
        RepairStep::ResetThenClear,
        RepairStep::LeaveDisabled,
    ] {
        let (result, steps) = install_probe(InstallScript {
            repair: Ok(step),
            ..InstallScript::default()
        });
        assert!(result.is_ok(), "{step:?}");
        assert_eq!(steps.contains(&"start".to_string()), step.starts_service(), "{step:?}");
    }
}

// Uninstall wiring ====================================================================================================
//
// Everything above drives `uninstall_bridge_with` through injected closures, so
// all of it stays green if the production wiring is severed — the release
// replaced by `Ok(())`, the CLI arm returning `0` without dispatching. That is
// the failure these guards exist for: severing it leaves a machine fail-closed
// with its only escape binary deleted.
//
// So walk the sources and pin WHO calls the real effects, the same instrument
// `crates/bridge/src/reconciler_tests.rs` uses for the cover-release callers.
// Set equality, keyed on the enclosing `fn`: a call that disappears fails the
// guard just as loudly as one that appears.

/// A walked call site as (path relative to `src/`, enclosing function name).
type CallSite = (String, String);

/// Every `pattern` match under `crates/hole/src`, attributed to the function
/// that lexically encloses it. Skips `*_tests.rs` — the injected-closure tests
/// are exactly what this guard exists to look past.
fn production_call_sites(pattern: &regex::Regex) -> std::collections::BTreeSet<CallSite> {
    let decl = regex::Regex::new(
        r#"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"#,
    )
    .expect("fn-declaration regex must compile");
    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    let mut found = std::collections::BTreeSet::new();
    for entry in walkdir::WalkDir::new(&src_root) {
        let entry = entry.expect("failed to walk crates/hole/src");
        let path = entry.path();
        if !entry.file_type().is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("failed to read a walked source file");
        let lines: Vec<&str> = text.lines().collect();
        let rel = path
            .strip_prefix(&src_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        for (idx, line) in lines.iter().enumerate() {
            if !pattern.is_match(line) {
                continue;
            }
            let func = (0..=idx)
                .rev()
                .find_map(|i| decl.captures(lines[i]).map(|c| c[1].to_string()))
                .unwrap_or_else(|| "<no enclosing fn>".to_string());
            found.insert((rel.clone(), func));
        }
    }
    found
}

fn expected_sites(sites: &[(&str, &str)]) -> std::collections::BTreeSet<CallSite> {
    sites
        .iter()
        .map(|(f, n)| ((*f).to_string(), (*n).to_string()))
        .collect()
}

/// The seam the injected-closure tests cannot see: `uninstall_bridge` must hand
/// `uninstall_bridge_with` the REAL cover release, and `bridge release-covers`
/// must actually dispatch to it. `cli_tests.rs` asserts the flag parses; only
/// this asserts the parsed command reaches the release.
#[skuld::test]
fn the_cover_release_is_wired_to_both_of_its_entry_points() {
    let pattern = regex::Regex::new(r"\brelease_covers\s*\(").expect("regex must compile");

    assert_eq!(
        production_call_sites(&pattern),
        expected_sites(&[
            ("setup.rs", "uninstall_bridge"), // `hole bridge uninstall`, and the tray's Uninstall Helper.
            ("cli.rs", "handle_bridge"),      // `hole bridge release-covers`, the MSI's BridgeRelease CA.
        ]),
        "`cutover::release_covers` is the only thing that can clear a persistent WFP filter before \
         the binary is deleted (#1003). A call site that vanished here is a silent no-op on a \
         fail-closed host; a new one is an unreviewed release path."
    );
}

/// `install_bridge_with` and `uninstall_bridge_with` take their hold from the
/// closure they are given, so every test of them stays green if the real lock
/// is replaced by `|| Ok(())`. Pin who passes it.
#[skuld::test]
fn the_start_type_hold_is_wired_to_both_elevated_changes() {
    let pattern = regex::Regex::new(r"\bhold_start_type(_to_uninstall)?\b").expect("regex must compile");

    assert_eq!(
        production_call_sites(&pattern),
        expected_sites(&[("setup.rs", "install_bridge"), ("setup.rs", "uninstall_bridge"),]),
        "a change that spans several start-type steps must hold the lock across them"
    );
}

/// The stop must not be conditional on a registration record. A severed
/// `ensure_stopped` leaves nothing stopping the bridge, and the release then
/// refuses forever.
#[skuld::test]
fn the_bridge_stop_is_wired_ahead_of_every_deregistration() {
    let pattern = regex::Regex::new(r"\bensure_stopped\s*\(").expect("regex must compile");

    assert_eq!(
        production_call_sites(&pattern),
        expected_sites(&[
            ("setup.rs", "install_bridge"),      // reinstall: stop before replacing the image.
            ("setup.rs", "install_bridge_with"), // the injected effect's own invocation, as below.
            ("setup.rs", "uninstall_bridge"),    // uninstall: stop before deregistering.
            // The injected effect's own invocation, which shares the name. Worth
            // pinning rather than pattern-matching away: a body that stopped
            // calling it would leave `uninstall_bridge`'s wiring intact and dead.
            ("setup.rs", "uninstall_bridge_with"),
        ]),
        "`platform::os::ensure_stopped` is what makes the stop independent of `is_installed`"
    );
}

/// `release-covers` and `uninstall` end with exit code 0 then, so these lines are all that tells of it.
#[skuld::test]
fn a_release_of_the_covers_says_what_was_not_saved_and_that_a_bridge_started() {
    use hole_bridge::own_folders::{service, Reason};
    let wrong = hole_bridge::cutover::NotSaved::Folder(service::ServiceFolderError {
        folder: service::ServiceFolder::State,
        reason: Reason::Refused {
            wrong: vec![],
            unusable: vec![],
        },
    });
    assert_eq!(unsaved_cli(None, false), [""; 0]);
    let told = unsaved_cli(Some(&wrong), true);
    assert_eq!(told.len(), 2, "{told:?}");
    assert!(
        told[0].contains("nothing was saved: the service's state folder has the wrong permissions"),
        "{told:?}"
    );
    assert!(told[1].contains("disconnect and connect again"), "{told:?}");
}

// The offer to install ================================================================================================

/// What the person who was offered an installation does, and what comes of it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Installation {
    Declined,
    /// At the administrator prompt.
    Cancelled,
    Failed,
    /// It ran, and the service does not answer.
    Silent,
    Done,
}

/// Another request that needs the service would find it installed and not answering yet, or offer it beside the message
/// that it failed.
#[skuld::test]
async fn an_offer_lasts_until_the_service_answers_or_the_person_knows_that_it_does_not() {
    use crate::asked::{Ask, Asks};
    use crate::questions::{InstallStop, Questions};
    use crate::state::state_tests::poll_once;
    use Installation::*;
    // Whether the service is looked for, and what the person is told.
    let rows = [
        (Declined, false, None),
        (Cancelled, false, None),
        (Failed, false, Some("Failed to install the Hole bridge.\n\nno room")),
        (
            Silent,
            true,
            Some("The bridge installed, but is not yet reachable. Try again in a moment."),
        ),
        (Done, true, None),
    ];
    for (installation, looked_for, told) in rows {
        let (asks, questions) = (Asks::default(), Questions::default());
        let (first, second) = (asks.ask(Ask::Connect), asks.ask(Ask::Connect));
        let gate = || InstallGate::Prompt(InstallPrompt::Install);
        // Whether the next offer waits, at each step.
        let waits = std::cell::RefCell::new(Vec::new());
        let look = |step: String| {
            let mut next = Box::pin(questions.offer_install(second.ticket(), gate, async |_, _| true));
            let is_pending = poll_once(next.as_mut()).is_pending();
            waits.borrow_mut().push((step, is_pending));
        };
        let question = move || match installation {
            Declined => None,
            Cancelled => Some(Err(SetupError::Cancelled)),
            Failed | Silent | Done => Some(Ok(())),
        };
        let wait = move |()| match installation {
            Failed => Err(SetupError::Io(std::io::Error::other("no room"))),
            Declined | Cancelled | Silent | Done => Ok(()),
        };
        let answers = async {
            look("looks for the service".into());
            installation == Done
        };
        let tell = async |text| look(text);
        let install = |offer, prompt| install_offered(offer, prompt, question, wait, answers, tell);

        let ended = questions.offer_install(first.ticket(), gate, install).await;

        let expected = match installation {
            Done => Ok(()),
            Declined | Cancelled | Failed | Silent => Err(InstallStop::NotInstalled(InstallPrompt::Install)),
        };
        assert_eq!(ended, expected, "{installation:?}");
        let looks = looked_for.then(|| "looks for the service".to_owned());
        let steps: Vec<_> = looks
            .into_iter()
            .chain(told.map(str::to_owned))
            .map(|step| (step, true))
            .collect();
        assert_eq!(*waits.borrow(), steps, "{installation:?}");
        waits.borrow_mut().clear();
        look("afterwards".into());
        assert_eq!(*waits.borrow(), [("afterwards".to_owned(), false)], "{installation:?}");
    }
}
