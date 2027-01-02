use super::*;
use crate::bridge_connection::bridge_connection_tests::{at, stopped_service};
use crate::bridge_state::ServiceState;
use crate::elevation::report::{read_report, Report, StopReply};
use crate::state::state_tests::test_socket_path;
use clap::Parser;
use skuld::temp_dir;
use std::path::Path;

// Elevated-run owner resolution =======================================================================================

#[skuld::test]
fn user_dirs_derive_from_home_not_env() {
    use std::path::Path;
    assert_eq!(
        super::user_log_dir(Path::new("/Users/alice")),
        Path::new("/Users/alice/Library/Application Support/hole/logs")
    );
    assert_eq!(
        super::user_state_dir(Path::new("/Users/alice")),
        Path::new("/Users/alice/Library/Application Support/hole/state")
    );
}

#[skuld::test]
fn service_never_gets_an_owner() {
    assert!(
        super::resolved_owner(true).is_none(),
        "--service must never resolve an owner"
    );
}

#[skuld::test]
fn no_args_shows_the_dashboard() {
    // The point of the feature: a bare launch is an explicit user launch.
    let cli = Cli::try_parse_from(["hole"]).unwrap();
    assert!(cli.command.is_none());
    assert!(cli.show_dashboard());
}

#[skuld::test]
fn show_dashboard_flag_is_explicit_default() {
    let cli = Cli::try_parse_from(["hole", "--show-dashboard"]).unwrap();
    assert!(cli.command.is_none());
    assert!(cli.show_dashboard());
}

#[skuld::test]
fn no_show_dashboard_suppresses_it() {
    let cli = Cli::try_parse_from(["hole", "--no-show-dashboard"]).unwrap();
    assert!(!cli.show_dashboard());
}

#[skuld::test]
fn last_dashboard_flag_wins() {
    let suppressed = Cli::try_parse_from(["hole", "--show-dashboard", "--no-show-dashboard"]).unwrap();
    assert!(!suppressed.show_dashboard(), "--no-show-dashboard came last");
    let shown = Cli::try_parse_from(["hole", "--no-show-dashboard", "--show-dashboard"]).unwrap();
    assert!(shown.show_dashboard(), "--show-dashboard came last");
}

#[skuld::test]
fn version_subcommand_still_works() {
    let cli = Cli::try_parse_from(["hole", "version"]).unwrap();
    assert!(matches!(cli.command, Some(Command::Version)));
    assert!(!cli.show_dashboard_flag_present());
}

#[skuld::test]
fn dashboard_flags_rejected_in_subcommand_position() {
    // The flags are top-level only; mixing either after a subcommand should fail.
    assert!(Cli::try_parse_from(["hole", "bridge", "run", "--show-dashboard"]).is_err());
    assert!(Cli::try_parse_from(["hole", "bridge", "run", "--no-show-dashboard"]).is_err());
}

#[skuld::test]
fn show_dashboard_before_subcommand_parses() {
    // clap accepts the top-level flag before a subcommand. Both fields are
    // populated; main.rs is responsible for rejecting this combination at
    // runtime so the user sees an error rather than the flag being silently
    // ignored.
    let cli = Cli::try_parse_from(["hole", "--show-dashboard", "version"]).unwrap();
    assert!(cli.show_dashboard_flag_present());
    assert!(matches!(cli.command, Some(Command::Version)));
}

#[skuld::test]
fn launch_constants_are_the_flags_clap_accepts() {
    // Guards drift between the lib constants and clap's derived long names.
    let shown = Cli::try_parse_from(["hole", hole::launch::SHOW_DASHBOARD]).expect("SHOW_DASHBOARD must parse");
    assert!(shown.show_dashboard());
    let hidden = Cli::try_parse_from(["hole", hole::launch::NO_SHOW_DASHBOARD]).expect("NO_SHOW_DASHBOARD must parse");
    assert!(!hidden.show_dashboard());
}

#[skuld::test]
fn flag_presence_distinguishes_default_from_explicit() {
    assert!(!Cli::try_parse_from(["hole"]).unwrap().show_dashboard_flag_present());
    for flag in [hole::launch::SHOW_DASHBOARD, hole::launch::NO_SHOW_DASHBOARD] {
        assert!(
            Cli::try_parse_from(["hole", flag])
                .unwrap()
                .show_dashboard_flag_present(),
            "{flag} must register as explicitly present"
        );
    }
}

#[skuld::test]
fn resolve_show_dashboard_lets_an_explicit_flag_beat_the_env_var() {
    // A relaunch sets the env var and passes no flag; a flag on the command line
    // is the user speaking and wins.
    assert!(
        !resolve_show_dashboard(false, true, true),
        "env suppresses a default launch"
    );
    assert!(
        resolve_show_dashboard(false, true, false),
        "no env, no flag: the default shows"
    );
    assert!(
        resolve_show_dashboard(true, true, true),
        "--show-dashboard beats the env var"
    );
    assert!(
        !resolve_show_dashboard(true, false, false),
        "--no-show-dashboard needs no env var"
    );
}

// Duplicate-launch argv resolution (the single-instance callback).

#[skuld::test]
fn forwarded_argv_defaults_to_revealing() {
    let argv = vec![r"C:\Program Files\hole\bin\hole.exe".to_string()];
    assert!(show_dashboard_from_argv(&argv));
}

#[skuld::test]
fn forwarded_argv_honors_suppression() {
    // The autostart entry landing on a running instance must stay quiet.
    let argv = vec![
        "/Applications/Hole.app/Contents/MacOS/hole".to_string(),
        hole::launch::NO_SHOW_DASHBOARD.to_string(),
    ];
    assert!(!show_dashboard_from_argv(&argv));
}

#[skuld::test]
fn forwarded_argv_honors_explicit_show() {
    let argv = vec!["hole".to_string(), hole::launch::SHOW_DASHBOARD.to_string()];
    assert!(show_dashboard_from_argv(&argv));
}

#[skuld::test]
fn unparseable_forwarded_argv_reveals() {
    // Should be unreachable, but the fallback must be the useful response to a
    // user double-clicking the icon, not silence.
    let argv = vec!["hole".to_string(), "--not-a-flag".to_string()];
    assert!(show_dashboard_from_argv(&argv));
}

#[skuld::test]
fn only_subcommands_want_a_console() {
    // A GUI launch must never attach: the console sends CTRL_CLOSE_EVENT to
    // every attached process when its window closes.
    assert!(!wants_console(&None));
    assert!(wants_console(&Some(Command::Version)));
    assert!(wants_console(&Some(Command::Upgrade { yes: false })));
}

// Dispatch guard exemption: must NOT install a gui-cli.log subscriber for
// commands that either have their own subscriber (`bridge run`) or don't
// need an audit trail (`version`, `bridge log [...]`). Installing one would
// either clobber the bridge's own subscriber via a failed try_init or
// create spurious `gui-cli.log` files for read-only inspection commands.

#[skuld::test]
fn dispatch_exempts_version_from_cli_log_guard() {
    assert!(!should_install_cli_log_guard(&Command::Version));
}

#[skuld::test]
fn dispatch_exempts_bridge_run_from_cli_log_guard() {
    let cmd = Command::Bridge {
        action: BridgeAction::Run {
            socket_path: None,
            service: false,
            log_dir: None,
            state_dir: None,
            ready_notify: None,
            plugin_dir: None,
            chown_dirs: false,
            no_chown_dirs: false,
        },
        started_file: None,
    };
    assert!(!should_install_cli_log_guard(&cmd));
}

#[skuld::test]
fn dispatch_exempts_bridge_log_from_cli_log_guard() {
    let cmd = Command::Bridge {
        action: BridgeAction::Log {
            log_dir: None,
            action: None,
        },
        started_file: None,
    };
    assert!(!should_install_cli_log_guard(&cmd));
    let cmd = Command::Bridge {
        action: BridgeAction::Log {
            log_dir: None,
            action: Some(LogAction::Path),
        },
        started_file: None,
    };
    assert!(!should_install_cli_log_guard(&cmd));
    let cmd = Command::Bridge {
        action: BridgeAction::Log {
            log_dir: None,
            action: Some(LogAction::Watch { tail: 0 }),
        },
        started_file: None,
    };
    assert!(!should_install_cli_log_guard(&cmd));
}

#[skuld::test]
fn dispatch_installs_cli_log_guard_for_write_actions() {
    assert!(should_install_cli_log_guard(&Command::Upgrade { yes: false }));
    assert!(should_install_cli_log_guard(&Command::Bridge {
        action: BridgeAction::Install { log_dir: None },
        started_file: None,
    }));
    assert!(should_install_cli_log_guard(&Command::Bridge {
        action: BridgeAction::Uninstall {
            keep_covers: false,
            log_dir: None,
        },
        started_file: None,
    }));
    assert!(should_install_cli_log_guard(&Command::Bridge {
        action: BridgeAction::Status,
        started_file: None,
    }));
    assert!(should_install_cli_log_guard(&Command::Path {
        action: PathAction::Add,
    }));
    // Proxy subcommand variants must also install the guard so
    // failures land in `gui-cli.log`.
    assert!(should_install_cli_log_guard(&Command::Proxy {
        action: ProxyAction::Stop,
    }));
    assert!(should_install_cli_log_guard(&Command::Proxy {
        action: ProxyAction::Start {
            config_file: std::path::PathBuf::from("/tmp/x.json"),
            local_port: 4073,
            local_port_http: 4074,
            no_socks5: false,
            http: false,
            tunnel_mode: CliTunnelMode::Full,
        },
    }));
    assert!(should_install_cli_log_guard(&Command::Proxy {
        action: ProxyAction::TestServer {
            config_file: std::path::PathBuf::from("/tmp/x.json"),
        },
    }));
}

#[skuld::test]
fn upgrade_parses_yes_flag() {
    let long = Cli::try_parse_from(["hole", "upgrade", "--yes"]).unwrap();
    assert!(matches!(long.command, Some(Command::Upgrade { yes: true })));
    let short = Cli::try_parse_from(["hole", "upgrade", "-y"]).unwrap();
    assert!(matches!(short.command, Some(Command::Upgrade { yes: true })));
    let default = Cli::try_parse_from(["hole", "upgrade"]).unwrap();
    assert!(matches!(default.command, Some(Command::Upgrade { yes: false })));
}

// Tests: bridge_log_watch rotation detection ==========================================================================
//
// These exercise the `open_watch_reader` + `file_was_rotated` helpers in
// isolation. They simulate the rename+recreate sequence that `DirRotate`
// performs on size-based rollover.

#[skuld::test]
fn file_was_rotated_detects_rename_and_recreate(#[fixture(temp_dir)] dir: &Path) {
    let path = dir.join("watched.log");
    std::fs::write(&path, b"original content\n").expect("seed watched.log");

    let (_reader, handle) = super::open_watch_reader(&path).expect("open_watch_reader");

    // Simulate `DirRotate`: rename current → .1, create a fresh active file.
    std::fs::rename(&path, dir.join("watched.log.1")).expect("rename watched.log");
    std::fs::write(&path, b"").expect("recreate watched.log");

    assert!(
        super::file_was_rotated(&path, &handle).expect("stat new file"),
        "file_was_rotated should detect the rename+recreate"
    );
}

#[skuld::test]
fn file_was_rotated_reports_false_for_unchanged_file_even_after_appends(#[fixture(temp_dir)] dir: &Path) {
    use std::io::Write;

    let path = dir.join("watched.log");
    std::fs::write(&path, b"initial\n").expect("seed watched.log");

    let (_reader, handle) = super::open_watch_reader(&path).expect("open_watch_reader");

    // Append to the same file — the inode/file-id is unchanged, so
    // file_was_rotated must return false.
    let mut appender = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open for append");
    appender.write_all(b"more\n").expect("append bytes");
    drop(appender);

    assert!(
        !super::file_was_rotated(&path, &handle).expect("stat unchanged file"),
        "appending to the same file must not look like rotation"
    );
}

#[skuld::test]
fn file_was_rotated_reports_false_when_path_missing(#[fixture(temp_dir)] dir: &Path) {
    let path = dir.join("watched.log");
    std::fs::write(&path, b"initial").expect("seed watched.log");

    let (_reader, handle) = super::open_watch_reader(&path).expect("open_watch_reader");

    // Simulate the sub-millisecond window in `DirRotate` between rename and
    // recreate: the path is transiently missing. `file_was_rotated` must
    // return Ok(false), not Err, so the watch loop will just retry on the
    // next poll tick.
    std::fs::remove_file(&path).expect("remove watched.log");

    assert!(
        !super::file_was_rotated(&path, &handle).expect("stat missing path"),
        "missing path must map to Ok(false), not an error"
    );
}

// start_error_cli disposition =========================================================================================

#[skuld::test]
fn start_error_cli_disposition() {
    use hole_common::protocol::StartError;
    assert_eq!(start_error_cli(&StartError::Cancelled), (0, None));
    assert_eq!(start_error_cli(&StartError::AlreadyRunning), (0, None));
    assert_eq!(
        start_error_cli(&StartError::Reconnecting),
        (1, Some("Hole is reconnecting. Disconnect first.".to_string()))
    );
    let (code, log) = start_error_cli(&StartError::NetworkBlocked);
    assert_eq!(
        (code, log.as_deref()),
        (1, Some(hole_common::protocol::NETWORK_BLOCKED_MESSAGE))
    );
    assert_eq!(
        start_error_cli(&StartError::Exiting),
        (1, Some("Hole is exiting.".to_string()))
    );
    for (error, text) in [
        (StartError::NoServerSelected, "no server is selected in Hole's settings"),
        (StartError::SettingsUnreadable, "Hole's settings file could not be read"),
    ] {
        assert_eq!(start_error_cli(&error), (1, Some(text.to_string())));
    }
    let unfinished = hole_common::protocol::UnfinishedUpdate {
        file: "bridge-target.json".into(),
        problem: hole_common::protocol::FileProblem::NotRead,
    };
    let text = unfinished.message();
    assert_eq!(
        start_error_cli(&StartError::UpdateUnfinished(unfinished)),
        (1, Some(text))
    );
    assert_eq!(
        start_error_cli(&StartError::TargetNotRecorded),
        (
            0,
            Some("Hole could not record this connection. After a restart it may do what it did before.".to_string())
        ),
        "the connect worked"
    );
    assert_eq!(
        start_error_cli(&StartError::Failed { message: "x".into() }),
        (1, Some("bridge rejected start: x".to_string()))
    );
}

/// Someone at a terminal is told commands, not items of the app's menu.
#[skuld::test]
fn stop_error_cli_names_what_a_terminal_can_do() {
    use hole_common::protocol::{Leftover, StopError};
    let left = vec![
        Leftover::Target,
        Leftover::Routes,
        Leftover::RoutesUnknown,
        Leftover::Cover,
        Leftover::CoverUnknown,
    ];
    let lines = stop_error_cli(&StopError::Incomplete { left });
    assert_eq!(
        lines,
        [
            "Hole could not save that you disconnected. It may connect again when it next starts.",
            "Some network settings could not be put back. Restart the computer to reset them.",
            "Hole could not read its record of the network routes it added. Some of them may still be in place.",
            "The network is still blocked. Stop Hole's bridge service, then run \"hole bridge unlock\" as an \
             administrator (use sudo on macOS).",
            "Hole could not check whether the network is still blocked. If you have no internet, stop Hole's bridge \
             service, then run \"hole bridge unlock\" as an administrator (use sudo on macOS).",
        ]
    );
    let failed = StopError::Failed { message: "x".into() };
    assert_eq!(stop_error_cli(&failed), ["bridge rejected stop: x"]);
}

#[skuld::test]
fn unlock_error_cli_says_what_may_still_block_and_what_to_do() {
    use hole_bridge::cutover::{Clearance, CoverKind, NotSaved, ReleaseError, UnlockError};
    let not_released = |failed: &[CoverKind], unsaved| UnlockError::Release {
        error: ReleaseError {
            failed: failed.to_vec(),
            cause: hole_bridge::cutover::RoutingError::RouteSetup("access denied".into()),
        },
        unsaved,
    };
    let unsaved = |why, a_bridge_started| UnlockError::Unsaved {
        why,
        a_bridge_started,
        clearance: Clearance::proven(),
    };
    let cases = [
        (
            UnlockError::BridgeRuns,
            "a bridge instance is running; use the in-app \"Unblock Network\" action instead of `hole bridge unlock`",
        ),
        (
            not_released(&[CoverKind::Lockdown], Some(NotSaved::Folder(wrong_state_folder()))),
            "the kill switch may still block the network: route setup failed: access denied. Nothing was saved: the \
             service's state folder has the wrong permissions. The service repairs the folder at its next start",
        ),
        (
            not_released(&[CoverKind::Lockdown], None),
            "the kill switch may still block the network: route setup failed: access denied",
        ),
        (
            not_released(&[CoverKind::Transient], None),
            "the block of a failed connection may still be in force: route setup failed: access denied",
        ),
        (
            not_released(&[CoverKind::Lockdown, CoverKind::Transient], None),
            "the kill switch may still block the network; the block of a failed connection may still be in force: \
             route setup failed: access denied",
        ),
        (
            unsaved(NotSaved::Record(std::io::Error::other("disk full").into()), false),
            "the network is no longer blocked, but Hole could not save that: disk full. It may connect or block again when \
             it next starts. If it blocks again, choose Unblock Network in its menu, or stop the service and then run \
             `hole bridge unlock`",
        ),
        (
            unsaved(NotSaved::Folder(wrong_state_folder()), false),
            "the network is no longer blocked, but Hole could not save that: the service's state folder has the wrong \
             permissions. The service repairs the folder at its next start. It may connect or block again when it next \
             starts. If it blocks again, choose Unblock Network in its menu, or stop the service and then run `hole bridge \
             unlock`",
        ),
    ];
    for (e, expected) in cases {
        assert_eq!(unlock_error_cli(&e), expected);
    }
    let started = unlock_error_cli(&unsaved(NotSaved::NoLock(std::io::Error::other("a folder")), true));
    assert!(
        started.contains("a folder. It may") && started.contains("disconnect and connect again"),
        "{started}"
    );
    let not_elevated = unlock_error_cli(&UnlockError::NotElevated);
    assert!(not_elevated.ends_with(elevation_hint()), "{not_elevated}");
}

fn wrong_state_folder() -> service::ServiceFolderError {
    service::ServiceFolderError {
        folder: service::ServiceFolder::State,
        reason: hole_bridge::own_folders::Reason::Refused {
            wrong: vec![],
            unusable: vec![],
        },
    }
}

// Proxy subcommand parsing ============================================================================================

#[skuld::test]
fn proxy_start_parses_with_required_args() {
    let cli =
        Cli::try_parse_from(["hole", "proxy", "start", "--config-file", "/tmp/cfg.json"]).expect("parse proxy start");
    let Some(Command::Proxy {
        action:
            ProxyAction::Start {
                config_file,
                local_port,
                tunnel_mode,
                ..
            },
    }) = cli.command
    else {
        panic!("expected Command::Proxy::Start");
    };
    assert_eq!(config_file, std::path::PathBuf::from("/tmp/cfg.json"));
    assert_eq!(local_port, 4073, "default local_port should be 4073");
    assert!(
        matches!(tunnel_mode, CliTunnelMode::Full),
        "default tunnel mode should be Full"
    );
}

#[skuld::test]
fn proxy_start_accepts_socks_only_tunnel_mode() {
    let cli = Cli::try_parse_from([
        "hole",
        "proxy",
        "start",
        "--config-file",
        "/tmp/cfg.json",
        "--tunnel-mode",
        "socks-only",
    ])
    .expect("parse proxy start with --tunnel-mode socks-only");
    let Some(Command::Proxy {
        action: ProxyAction::Start { tunnel_mode, .. },
    }) = cli.command
    else {
        panic!("expected Command::Proxy::Start");
    };
    assert!(
        matches!(tunnel_mode, CliTunnelMode::SocksOnly),
        "tunnel_mode should be SocksOnly"
    );
}

#[skuld::test]
fn proxy_start_accepts_custom_local_port() {
    let cli = Cli::try_parse_from([
        "hole",
        "proxy",
        "start",
        "--config-file",
        "/tmp/cfg.json",
        "--local-port",
        "40730",
    ])
    .expect("parse proxy start with custom port");
    let Some(Command::Proxy {
        action: ProxyAction::Start { local_port, .. },
    }) = cli.command
    else {
        panic!("expected Command::Proxy::Start");
    };
    assert_eq!(local_port, 40730);
}

#[skuld::test]
fn proxy_stop_takes_no_args() {
    let cli = Cli::try_parse_from(["hole", "proxy", "stop"]).expect("parse proxy stop");
    assert!(matches!(
        cli.command,
        Some(Command::Proxy {
            action: ProxyAction::Stop
        })
    ));
}

#[skuld::test]
fn proxy_test_server_parses() {
    let cli = Cli::try_parse_from(["hole", "proxy", "test-server", "--config-file", "/tmp/cfg.json"])
        .expect("parse proxy test-server");
    let Some(Command::Proxy {
        action: ProxyAction::TestServer { config_file },
    }) = cli.command
    else {
        panic!("expected Command::Proxy::TestServer");
    };
    assert_eq!(config_file, std::path::PathBuf::from("/tmp/cfg.json"));
}

#[skuld::test]
fn proxy_start_requires_config_file_arg() {
    // Missing --config-file is a clap-level parse error.
    assert!(Cli::try_parse_from(["hole", "proxy", "start"]).is_err());
}

#[skuld::test]
fn read_server_entry_file_parses_valid_json(#[fixture(temp_dir)] dir: &Path) {
    let path = dir.join("entry.json");
    std::fs::write(
        &path,
        r#"{"id":"x","name":"x","server":"127.0.0.1","server_port":8388,"method":"aes-256-gcm","password":"secret"}"#,
    )
    .unwrap();
    let entry = super::read_server_entry_file(&path).expect("parse entry");
    assert_eq!(entry.server.expose(), "127.0.0.1");
    assert_eq!(entry.server_port, 8388);
}

#[skuld::test]
fn read_server_entry_file_rejects_malformed_json(#[fixture(temp_dir)] dir: &Path) {
    let path = dir.join("malformed.json");
    std::fs::write(&path, b"{not valid json}").unwrap();
    let err = super::read_server_entry_file(&path).expect_err("malformed json should error");
    assert!(
        err.contains("failed to parse"),
        "error should mention parse failure: {err}"
    );
}

/// `serde_json::Error`'s `Display` echoes the bytes around the failure, and
/// the file parsed here is a `ServerEntry`. That window is also the one with
/// no sink backstop: `arm_server` runs only on the success path.
#[skuld::test]
fn read_server_entry_file_never_echoes_the_file_contents(#[fixture(temp_dir)] dir: &Path) {
    // A password mistyped as a JSON number. serde_json reports "invalid type:
    // integer `N`", and the value it names IS the secret.
    const SECRET_PW: &str = "9876543210";
    let body = format!(
        r#"{{"id":"x","name":"x","server":"203.0.113.7","server_port":8388,"method":"aes-256-gcm","password":{SECRET_PW}}}"#
    );
    let path = dir.join("mistyped.json");
    std::fs::write(&path, body.as_bytes()).unwrap();

    // Guard: without it this test would also pass against a `serde_json` that
    // had stopped echoing, and would prove nothing.
    let raw = serde_json::from_slice::<hole_common::config::ServerEntry>(body.as_bytes())
        .expect_err("must not parse")
        .to_string();
    assert!(raw.contains(SECRET_PW), "guard: serde_json echoes the value: {raw}");

    let err = super::read_server_entry_file(&path).expect_err("mistyped json should error");
    assert!(!err.contains(SECRET_PW), "the secret reached the CLI message: {err}");
    assert!(err.contains("failed to parse"), "{err}");
    assert!(
        err.contains("line 1"),
        "position must survive so the message stays actionable: {err}"
    );
}

/// The elevation payload's own decode path, and the sharper of the two: it
/// carries a whole `BridgeRequest`, and `arm_request_redaction` runs only
/// after it succeeds, so nothing is armed on either failure arm.
#[skuld::test]
fn decode_b64_request_never_echoes_the_payload() {
    use base64::Engine as _;
    const SECRET_PW: &str = "9876543210";

    let json = format!(
        r#"{{"Start":{{"source":{{"explicit":{{"server":{{"id":"x","name":"x","server":"203.0.113.7","server_port":8388,"method":"aes-256-gcm","password":{SECRET_PW}}},"local_port":4073}}}},"attempt_id":"a"}}}}"#
    );
    let encoded = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());

    // Guard: serde_json really does name the offending value.
    let raw = serde_json::from_str::<hole_common::protocol::BridgeRequest>(&json)
        .expect_err("must not parse")
        .to_string();
    assert!(raw.contains(SECRET_PW), "guard: serde_json echoes the value: {raw}");

    let err = super::decode_b64_request(&encoded).expect_err("mistyped payload must be rejected");
    assert!(!err.contains(SECRET_PW), "the secret reached the CLI message: {err}");
    assert!(err.contains("line 1"), "position must survive: {err}");
}

/// The base64 arm carries no input at all — the payload is Hole's own
/// encoding, so a decode failure means corruption and the offending byte
/// would say nothing a retry doesn't.
#[skuld::test]
fn decode_b64_request_never_echoes_a_malformed_encoding() {
    // `@` is not in the base64 alphabet; `DecodeError` would name it and its
    // offset into the encoded secret-bearing payload.
    let err = super::decode_b64_request("not@base64").expect_err("malformed base64 must be rejected");
    assert!(!err.contains('@'), "the offending byte reached the message: {err}");
    assert!(!err.contains("offset"), "{err}");
    assert!(err.contains("base64"), "the message must still name the fault: {err}");
}

/// Paired positive: a well-formed payload still decodes, so the two guards
/// above are not passing because everything is rejected.
#[skuld::test]
fn decode_b64_request_round_trips_a_well_formed_payload() {
    use base64::Engine as _;
    use hole_common::protocol::BridgeRequest;

    let request = BridgeRequest::LockdownOn {
        attempt_id: "attempt-7".parse().unwrap(),
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&request).expect("serialize"));
    assert_eq!(super::decode_b64_request(&encoded).expect("must decode"), request);
}

// `bridge install` flag parsing =======================================================================================
//
// The GUI's elevated-install path passes `--log-dir` to redirect the CLI's
// gui-cli.log into a per-invocation temp directory.

#[skuld::test]
fn bridge_install_parses_with_no_flags() {
    let cli = Cli::try_parse_from(["hole", "bridge", "install"]).expect("parse bridge install");
    let Some(Command::Bridge {
        action: BridgeAction::Install { log_dir },
        ..
    }) = cli.command
    else {
        panic!("expected Command::Bridge::Install");
    };
    assert!(log_dir.is_none(), "default log_dir is None");
}

#[skuld::test]
fn bridge_install_parses_log_dir_flag() {
    let cli = Cli::try_parse_from(["hole", "bridge", "install", "--log-dir", "/tmp/hole-install-XXXX"])
        .expect("parse bridge install --log-dir");
    let Some(Command::Bridge {
        action: BridgeAction::Install { log_dir },
        ..
    }) = cli.command
    else {
        panic!("expected Command::Bridge::Install");
    };
    assert_eq!(log_dir, Some(std::path::PathBuf::from("/tmp/hole-install-XXXX")));
}

// `bridge run --[no-]chown-dirs` ======================================================================================

#[skuld::test]
fn the_last_of_the_two_chown_flags_wins() {
    // What is passed, whether folders are taken without `--service`, and with it.
    let table: [(&[&str], bool, bool); 6] = [
        (&[], false, true),
        (&["--chown-dirs"], true, true),
        (&["--no-chown-dirs"], false, false),
        (&["--chown-dirs", "--no-chown-dirs"], false, false),
        (&["--no-chown-dirs", "--chown-dirs"], true, true),
        (&["--service", "--chown-dirs"], true, true),
    ];
    for (flags, by_hand, by_the_service) in table {
        let args = ["hole", "bridge", "run"].iter().chain(flags);
        let cli = Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{flags:?}: {e}"));
        let Some(Command::Bridge {
            action:
                BridgeAction::Run {
                    chown_dirs,
                    no_chown_dirs,
                    ..
                },
            ..
        }) = cli.command
        else {
            panic!("expected Command::Bridge::Run");
        };
        let takes = |service| takes_folders(service, chown_dirs, no_chown_dirs);
        assert_eq!((takes(false), takes(true)), (by_hand, by_the_service), "{flags:?}");
    }
}

// `bridge log --log-dir` position-independence ========================================================================
//
// --log-dir applies to `bridge log` regardless of position relative to the
// nested watch/path subcommand.

#[skuld::test]
fn bridge_log_dir_flag_accepted_after_watch_subcommand() {
    let cli = Cli::try_parse_from([
        "hole",
        "bridge",
        "log",
        "watch",
        "--tail",
        "50",
        "--log-dir",
        "/tmp/svc",
    ])
    .expect("--log-dir should be accepted after the watch subcommand");
    let Some(Command::Bridge {
        action: BridgeAction::Log { log_dir, action },
        ..
    }) = cli.command
    else {
        panic!("expected Bridge::Log");
    };
    assert_eq!(log_dir, Some(std::path::PathBuf::from("/tmp/svc")));
    assert!(matches!(action, Some(LogAction::Watch { tail: 50 })));
}

#[skuld::test]
fn bridge_log_dir_flag_accepted_after_path_subcommand() {
    let cli = Cli::try_parse_from(["hole", "bridge", "log", "path", "--log-dir", "/tmp/svc"])
        .expect("--log-dir should be accepted after the path subcommand");
    let Some(Command::Bridge {
        action: BridgeAction::Log { log_dir, action },
        ..
    }) = cli.command
    else {
        panic!("expected Bridge::Log");
    };
    assert_eq!(log_dir, Some(std::path::PathBuf::from("/tmp/svc")));
    assert!(matches!(action, Some(LogAction::Path)));
}

#[skuld::test]
fn bridge_log_dir_flag_still_accepted_before_subcommand() {
    let cli = Cli::try_parse_from([
        "hole",
        "bridge",
        "log",
        "--log-dir",
        "/tmp/svc",
        "watch",
        "--tail",
        "50",
    ])
    .expect("--log-dir before the subcommand must still parse");
    let Some(Command::Bridge {
        action: BridgeAction::Log { log_dir, action },
        ..
    }) = cli.command
    else {
        panic!("expected Bridge::Log");
    };
    assert_eq!(log_dir, Some(std::path::PathBuf::from("/tmp/svc")));
    assert!(matches!(action, Some(LogAction::Watch { tail: 50 })));
}

// `hole bridge log` reader default ====================================================================================
//
// Falls back to the installed service's log dir, not the per-user default.

#[skuld::test]
fn resolve_bridge_log_dir_falls_back_to_service_dir() {
    // Pins the load-bearing wiring: the baked fallback is the service dir, not
    // the per-user default. A revert to default_log_dir would fail this.
    assert_eq!(
        super::resolve_bridge_log_dir_from(None, None),
        hole_common::update_marker::service_log_dir()
    );
    assert_ne!(
        super::resolve_bridge_log_dir_from(None, None),
        hole_common::logging::default_log_dir()
    );
}

#[skuld::test]
fn resolve_bridge_log_dir_prefers_explicit_override() {
    let custom = std::path::PathBuf::from("/tmp/custom-logs");
    assert_eq!(super::resolve_bridge_log_dir_from(Some(custom.clone()), None), custom);
}

#[skuld::test]
fn resolve_bridge_log_dir_uses_env_when_no_override() {
    let env = std::path::PathBuf::from("/tmp/env-logs");
    assert_eq!(super::resolve_bridge_log_dir_from(None, Some(env.clone())), env);
}

#[skuld::test]
fn resolve_cli_log_dir_honors_install_log_dir_override() {
    let custom = std::path::PathBuf::from("/tmp/hole-install-XYZ");
    let cmd = Command::Bridge {
        action: BridgeAction::Install {
            log_dir: Some(custom.clone()),
        },
        started_file: None,
    };
    let resolved = resolve_cli_log_dir(&cmd);
    assert_eq!(resolved, Some(custom));
}

#[skuld::test]
fn resolve_cli_log_dir_falls_back_to_default_without_override() {
    let cmd = Command::Bridge {
        action: BridgeAction::Install { log_dir: None },
        started_file: None,
    };
    let resolved = resolve_cli_log_dir(&cmd);
    assert_eq!(resolved, Some(hole_common::logging::default_log_dir()));
}

/// The MSI's custom actions pass `--log-dir`, so the installer's own
/// `gui-cli.log` lands in a directory every principal can find rather than in
/// whichever profile the elevated process resolved.
#[skuld::test]
fn resolve_cli_log_dir_honors_the_uninstall_and_release_covers_log_dir() {
    let custom = std::path::PathBuf::from("/tmp/hole msi logs");
    let uninstall = Command::Bridge {
        action: BridgeAction::Uninstall {
            keep_covers: true,
            log_dir: Some(custom.clone()),
        },
        started_file: None,
    };
    assert_eq!(resolve_cli_log_dir(&uninstall), Some(custom.clone()));
    let release = Command::Bridge {
        action: BridgeAction::ReleaseCovers {
            log_dir: Some(custom.clone()),
        },
        started_file: None,
    };
    assert_eq!(resolve_cli_log_dir(&release), Some(custom));
}

#[skuld::test]
fn resolve_cli_log_dir_falls_back_to_default_for_uninstall_and_release_covers_without_override() {
    let default = Some(hole_common::logging::default_log_dir());
    let uninstall = Command::Bridge {
        action: BridgeAction::Uninstall {
            keep_covers: false,
            log_dir: None,
        },
        started_file: None,
    };
    assert_eq!(resolve_cli_log_dir(&uninstall), default);
    let release = Command::Bridge {
        action: BridgeAction::ReleaseCovers { log_dir: None },
        started_file: None,
    };
    assert_eq!(resolve_cli_log_dir(&release), default);
}

/// The MSI's `EndProcesses` runs `hole end-processes --log-dir <dir>` as LocalSystem: its log lands in `<dir>`, not in
/// the system account's own folder.
#[cfg(target_os = "windows")]
#[skuld::test]
fn end_processes_logs_to_the_log_dir_it_is_given() {
    let custom = "/tmp/hole msi logs";
    let cli = Cli::try_parse_from(["hole", "end-processes", "--log-dir", custom]).expect("parse end-processes");
    let command = cli.command.expect("a command");

    assert_eq!(resolve_cli_log_dir(&command), Some(std::path::PathBuf::from(custom)));
}

// `bridge cutover` / `bridge unlock` parsing ==========================================================================

#[skuld::test]
fn bridge_cutover_parses_payload_and_target_version() {
    let cli = Cli::try_parse_from([
        "hole",
        "bridge",
        "cutover",
        "--payload",
        "/tmp/x.msi",
        "--target-version",
        "0.3.0",
    ])
    .expect("parse bridge cutover");
    let Some(Command::Bridge {
        action: BridgeAction::Cutover {
            payload,
            target_version,
        },
        ..
    }) = cli.command
    else {
        panic!("expected Command::Bridge::Cutover");
    };
    assert_eq!(payload, std::path::PathBuf::from("/tmp/x.msi"));
    assert_eq!(target_version, semver::Version::new(0, 3, 0));
}

#[skuld::test]
fn bridge_cutover_refuses_a_target_version_that_is_not_a_version() {
    for text in [
        "",
        "test",
        "0.3",
        "v0.3.0",
        "0.3.0 ",
        r"x\..\y",
        r"0.3.0-x\..\y",
        "0.3.0/../y",
        "0.3.0:y",
    ] {
        let option = format!("--target-version={text}");
        let error = Cli::try_parse_from(["hole", "bridge", "cutover", "--payload", "p", &option])
            .err()
            .unwrap_or_else(|| panic!("{text:?} was taken for a version"));
        assert!(error.to_string().contains("--target-version"), "{text:?}: {error}");
    }
}

#[skuld::test]
fn bridge_cutover_requires_both_flags() {
    assert!(
        Cli::try_parse_from(["hole", "bridge", "cutover", "--payload", "/tmp/x.msi"]).is_err(),
        "--target-version is required"
    );
    assert!(
        Cli::try_parse_from(["hole", "bridge", "cutover", "--target-version", "0.3.0"]).is_err(),
        "--payload is required"
    );
}

#[skuld::test]
fn bridge_unlock_takes_no_args() {
    let cli = Cli::try_parse_from(["hole", "bridge", "unlock"]).expect("parse bridge unlock");
    assert!(matches!(
        cli.command,
        Some(Command::Bridge {
            action: BridgeAction::Unlock,
            ..
        })
    ));
}

// The MSI invokes these two by name; a rename here silently breaks the
// installer's uninstall custom actions.

#[skuld::test]
fn bridge_release_covers_takes_only_a_log_dir() {
    let cli = Cli::try_parse_from(["hole", "bridge", "release-covers"]).expect("parse bridge release-covers");
    assert!(matches!(
        cli.command,
        Some(Command::Bridge {
            action: BridgeAction::ReleaseCovers { log_dir: None },
            ..
        })
    ));

    let dir = r"C:\ProgramData\hole\logs";
    let cli = Cli::try_parse_from(["hole", "bridge", "release-covers", "--log-dir", dir])
        .expect("parse bridge release-covers --log-dir");
    let Some(Command::Bridge {
        action: BridgeAction::ReleaseCovers { log_dir },
        ..
    }) = cli.command
    else {
        panic!("not release-covers");
    };
    assert_eq!(log_dir, Some(std::path::PathBuf::from(dir)));
}

#[skuld::test]
fn bridge_uninstall_keeps_covers_only_when_asked() {
    let bare = Cli::try_parse_from(["hole", "bridge", "uninstall"]).expect("parse bridge uninstall");
    assert!(matches!(
        bare.command,
        Some(Command::Bridge {
            action: BridgeAction::Uninstall {
                keep_covers: false,
                log_dir: None
            },
            ..
        })
    ));

    let kept = Cli::try_parse_from(["hole", "bridge", "uninstall", "--keep-covers"])
        .expect("parse bridge uninstall --keep-covers");
    assert!(matches!(
        kept.command,
        Some(Command::Bridge {
            action: BridgeAction::Uninstall {
                keep_covers: true,
                log_dir: None
            },
            ..
        })
    ));
}

#[skuld::test]
fn bridge_uninstall_takes_a_log_dir_next_to_keep_covers() {
    let dir = r"C:\ProgramData\hole\logs";
    let cli = Cli::try_parse_from(["hole", "bridge", "uninstall", "--keep-covers", "--log-dir", dir])
        .expect("parse bridge uninstall --keep-covers --log-dir");
    let Some(Command::Bridge {
        action: BridgeAction::Uninstall { keep_covers, log_dir },
        ..
    }) = cli.command
    else {
        panic!("not uninstall");
    };
    assert!(keep_covers);
    assert_eq!(log_dir, Some(std::path::PathBuf::from(dir)));
}

#[skuld::test]
fn resolve_cli_log_dir_returns_none_for_exempt_commands() {
    assert!(resolve_cli_log_dir(&Command::Version).is_none());
    assert!(resolve_cli_log_dir(&Command::Bridge {
        action: BridgeAction::Run {
            socket_path: None,
            service: false,
            log_dir: None,
            state_dir: None,
            ready_notify: None,
            plugin_dir: None,
            chown_dirs: false,
            no_chown_dirs: false,
        },
        started_file: None,
    })
    .is_none());
}

// --result-file flag (elevated outcome sink) ==========================================================================

#[skuld::test]
fn ipc_send_parses_result_file_flag() {
    let cli = Cli::try_parse_from([
        "hole",
        "bridge",
        "ipc-send",
        "--request-file",
        "/tmp/req.json",
        "--result-file",
        "/tmp/res.json",
    ])
    .expect("parse ipc-send --result-file");
    let Some(Command::Bridge {
        action: BridgeAction::IpcSend {
            request_file,
            result_file,
            ..
        },
        ..
    }) = cli.command
    else {
        panic!("expected IpcSend");
    };
    assert_eq!(request_file, Some(std::path::PathBuf::from("/tmp/req.json")));
    assert_eq!(result_file, Some(std::path::PathBuf::from("/tmp/res.json")));
}

#[skuld::test]
fn grant_access_parses_result_file_flag() {
    let cli = Cli::try_parse_from([
        "hole",
        "bridge",
        "grant-access",
        "--then-send-file",
        "/tmp/req.json",
        "--result-file",
        "/tmp/res.json",
    ])
    .expect("parse grant-access --result-file");
    let Some(Command::Bridge {
        action:
            BridgeAction::GrantAccess {
                then_send_file,
                result_file,
                ..
            },
        ..
    }) = cli.command
    else {
        panic!("expected GrantAccess");
    };
    assert_eq!(then_send_file, Some(std::path::PathBuf::from("/tmp/req.json")));
    assert_eq!(result_file, Some(std::path::PathBuf::from("/tmp/res.json")));
}

#[skuld::test]
fn ipc_send_rejects_result_file_with_base64() {
    // --result-file is the file-path channel only; the b64 path drops it, so the
    // combination is rejected at parse time rather than silently ignored.
    assert!(Cli::try_parse_from([
        "hole",
        "bridge",
        "ipc-send",
        "--base64",
        "e30=",
        "--result-file",
        "/tmp/res.json",
    ])
    .is_err());
}

#[skuld::test]
fn grant_access_rejects_result_file_with_then_send() {
    assert!(Cli::try_parse_from([
        "hole",
        "bridge",
        "grant-access",
        "--then-send",
        "e30=",
        "--result-file",
        "/tmp/res.json",
    ])
    .is_err());
}

// Redaction arming ====================================================================================================
//
// The CLI writes a fourth log file (`gui-cli.log`) and executes no GUI arming
// site, so without these the wrapped writers are inert for its whole life.
//
// Every test below drives arming as a side effect of the real production
// call graph, never by calling `arm_request_redaction` directly — that's the
// only way a test can catch a path the funnel doesn't actually cover. Each
// test ends at
// [`super::send_bridge_request_inner_at`], the same funnel every real CLI
// invocation reaches, pointed at a socket path with no listener so the
// connect fails fast and safely instead of ever touching a live bridge.

#[skuld::test]
fn cli_proxy_start_arms_the_config_file_entry(#[fixture(temp_dir)] dir: &Path) {
    use hole_common::logging::redact_arm::token_for;
    use hole_common::protocol::{BridgeRequest, ProxyConfig};

    const ENTRY_ID: &str = "55555555-0000-4000-8000-000000000000";
    let mut entry = hole_common::config::ServerEntry::default_placeholder();
    entry.id = ENTRY_ID.to_string();
    entry.server = "203.0.113.7".into();

    // Exactly what `ProxyAction::Start`'s handler does with `--config-file`
    // before it builds the request.
    let config_path = dir.join("entry.json");
    std::fs::write(&config_path, serde_json::to_string(&entry).unwrap()).unwrap();
    let entry = super::read_server_entry_file(&config_path).expect("read the entry file");

    let request = BridgeRequest::Start {
        source: hole_common::protocol::SessionSource::Explicit(Box::new(ProxyConfig {
            server: entry,
            ..ProxyConfig::default()
        })),
        attempt_id: "attempt".parse().unwrap(),
    };
    let _ = super::send_bridge_request_inner_at(
        request,
        &at(test_socket_path("proxy-start"), stopped_service()),
        Start::IfStopped,
    );

    assert_eq!(util::redact::redact_str("203.0.113.7"), token_for(ENTRY_ID));
}

#[skuld::test]
fn a_settings_change_arms_the_addresses_it_brings() {
    use hole_common::logging::redact_arm::token_for;
    use hole_common::protocol::BridgeRequest;
    use hole_common::settings::SettingsChange;

    const ENTRY_ID: &str = "77777777-0000-4000-8000-000000000000";
    let mut entry = hole_common::config::ServerEntry::default_placeholder();
    entry.id = ENTRY_ID.to_string();
    entry.server = "203.0.113.11".into();

    let request = BridgeRequest::ChangeSettings(SettingsChange::AddServers(vec![entry]));
    let _ = super::send_bridge_request_inner_at(
        request,
        &at(test_socket_path("change-settings"), stopped_service()),
        Start::IfStopped,
    );

    assert_eq!(util::redact::redact_str("203.0.113.11"), token_for(ENTRY_ID));
}

#[skuld::test]
fn cli_test_server_arms_the_config_file_entry(#[fixture(temp_dir)] dir: &Path) {
    use hole_common::logging::redact_arm::token_for;
    use hole_common::protocol::BridgeRequest;

    const ENTRY_ID: &str = "66666666-0000-4000-8000-000000000000";
    let mut entry = hole_common::config::ServerEntry::default_placeholder();
    entry.id = ENTRY_ID.to_string();
    entry.server = "203.0.113.9".into();

    // Exactly what `ProxyAction::TestServer`'s handler does with
    // `--config-file` before it builds the request.
    let config_path = dir.join("entry.json");
    std::fs::write(&config_path, serde_json::to_string(&entry).unwrap()).unwrap();
    let entry = super::read_server_entry_file(&config_path).expect("read the entry file");

    let request = BridgeRequest::TestServer {
        target: hole_common::protocol::TestTarget::Explicit {
            entry: Box::new(entry),
            dns: Default::default(),
        },
    };
    let _ = super::send_bridge_request_inner_at(
        request,
        &at(test_socket_path("test-server"), stopped_service()),
        Start::IfStopped,
    );

    assert_eq!(util::redact::redact_str("203.0.113.9"), token_for(ENTRY_ID));
}

/// The `--base64` elevation path: `decode_b64_request` (the real decoder)
/// feeds straight into the funnel, exactly as `handle_ipc_send_b64` does.
#[skuld::test]
fn cli_ipc_send_base64_arms_a_start_request() {
    use hole_common::logging::redact_arm::token_for;
    use hole_common::protocol::{BridgeRequest, ProxyConfig};

    const ENTRY_ID: &str = "77777777-0000-4000-8000-000000000000";
    let mut entry = hole_common::config::ServerEntry::default_placeholder();
    entry.id = ENTRY_ID.to_string();
    entry.server = "203.0.113.11".into();
    let request = BridgeRequest::Start {
        source: hole_common::protocol::SessionSource::Explicit(Box::new(ProxyConfig {
            server: entry,
            ..ProxyConfig::default()
        })),
        attempt_id: "attempt".parse().unwrap(),
    };

    let b64 = crate::elevation::encode_request(&request);
    let decoded = super::decode_b64_request(&b64).expect("decode the base64 payload");
    let _ = super::send_bridge_request_inner_at(
        decoded,
        &at(test_socket_path("ipc-send-b64"), stopped_service()),
        Start::IfStopped,
    );

    assert_eq!(util::redact::redact_str("203.0.113.11"), token_for(ENTRY_ID));
}

/// The `--request-file` / `--then-send-file` elevation path: both send through `send_request_file_at`.
#[skuld::test]
fn cli_request_file_arms_a_start_request(#[fixture(temp_dir)] dir: &Path) {
    use hole_common::logging::redact_arm::token_for;
    use hole_common::protocol::{BridgeRequest, ProxyConfig};

    const ENTRY_ID: &str = "88888888-0000-4000-8000-000000000000";
    let mut entry = hole_common::config::ServerEntry::default_placeholder();
    entry.id = ENTRY_ID.to_string();
    entry.server = "203.0.113.13".into();
    let request = BridgeRequest::Start {
        source: hole_common::protocol::SessionSource::Explicit(Box::new(ProxyConfig {
            server: entry,
            ..ProxyConfig::default()
        })),
        attempt_id: "attempt".parse().unwrap(),
    };

    let path = dir.join("request.json");
    std::fs::write(&path, serde_json::to_string(&request).unwrap()).unwrap();
    let _ = super::send_request_file_at(
        &path,
        None,
        &at(test_socket_path("request-file-start"), stopped_service()),
        Start::IfStopped,
    );

    assert_eq!(util::redact::redact_str("203.0.113.13"), token_for(ENTRY_ID));
}

/// By hand, a request that is not sent is a failure, and a name mistyped once can still be used. The app knows of the
/// request it took back.
#[skuld::test]
fn a_request_file_that_is_not_sent_fails_unless_the_app_runs_the_helper(#[fixture(temp_dir)] dir: &Path) {
    let no_bridge = at(test_socket_path("request-file-not-sent"), stopped_service());
    let (missing, claimed) = (dir.join("missing.json"), dir.join("claimed.json"));
    std::fs::write(&claimed, r#""Status""#).unwrap();
    std::fs::write(dir.join("claimed.json.claim"), "").unwrap();
    let mut wrong = Vec::new();
    for path in [&missing, &claimed] {
        let name = path.file_name().unwrap().display();
        if super::send_request_file_at(path, None, &no_bridge, Start::IfStopped) == 0 {
            wrong.push(format!("{name}, by hand: success"));
        }
        let result = dir.join("result.json");
        std::fs::write(&result, "").unwrap();
        let code = super::send_request_file_at(path, Some(&result), &no_bridge, Start::Never);
        let told = read_report::<StopReply>(&result).unwrap();
        if (code, &told) != (0, &Report::Withdrawn) {
            wrong.push(format!("{name}, for the app: {code}, {told:?}"));
        }
    }
    if dir.join("missing.json.claim").exists() {
        wrong.push("a missing file left a claim".to_owned());
    }
    assert!(claimed.exists(), "it is not this command's to delete");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The app's file is gone, so the app is not told what became of the request.
#[skuld::test]
fn a_helper_whose_report_cannot_be_written_fails(#[fixture(temp_dir)] dir: &Path) {
    use axum::http::StatusCode;
    let request = dir.join("request.json");
    let result = dir.join("result.json");
    let socket = test_socket_path("report-not-written");
    let bridge = MockBridge::bind(&socket, None, StatusCode::OK);
    let bridge_at = at(socket, stopped_service());
    let send = || super::send_request_file_at(&request, Some(&result), &bridge_at, Start::Never);

    assert_eq!(send(), 1, "the request was taken back");
    std::fs::write(&request, r#"{"Stop":{}}"#).unwrap();
    assert_eq!((send(), bridge.sends()), (1, 1), "the request was sent");
}

/// The reason names the file for the log only.
#[skuld::test]
fn a_request_that_cannot_be_read_is_told_as_not_sent(#[fixture(temp_dir)] dir: &Path) {
    use crate::bridge_client::SendFailureKind;
    let request = dir.join("request.json");
    let result = dir.join("result.json");
    std::fs::write(&request, "not a request").unwrap();
    std::fs::write(&result, "").unwrap();

    let code = super::send_request_file_at(
        &request,
        Some(&result),
        &at(test_socket_path("request-unreadable"), stopped_service()),
        Start::Never,
    );

    assert_eq!(code, 1);
    let told = read_report::<StopReply>(&result);
    let Ok(Report::Failed(failure)) = told else {
        panic!("{told:?}")
    };
    assert_eq!(failure.kind, SendFailureKind::NotSent);
    assert!(!failure.detail.contains("request.json"), "{}", failure.detail);
}

/// The app would read no report of it.
#[skuld::test]
fn a_request_without_a_report_is_not_sent(#[fixture(temp_dir)] dir: &Path) {
    use axum::http::StatusCode;
    let request = dir.join("request.json");
    let result = dir.join("result.json");
    std::fs::write(&request, r#""RefreshAccess""#).unwrap();
    std::fs::write(&result, "").unwrap();
    let socket = test_socket_path("request-without-report");
    let refreshed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let on_refresh = {
        let refreshed = std::sync::Arc::clone(&refreshed);
        move || refreshed.store(true, std::sync::atomic::Ordering::SeqCst)
    };
    let _bridge = MockBridge::bind_watched(&socket, Some(StatusCode::OK), StatusCode::OK, on_refresh);

    assert_eq!(
        super::send_request_file_at(&request, Some(&result), &at(socket, stopped_service()), Start::Never),
        1
    );

    assert!(!refreshed.load(std::sync::atomic::Ordering::SeqCst));
}

/// Arming is a *funnel* property, not a call-site obligation.
///
/// The rule is structural: one mechanism, invoked once, at the single point a
/// request reaches the wire — and the behavioral tests above exercise it
/// through that real call graph, not by calling it directly.
#[skuld::test]
fn redaction_is_armed_only_by_the_wire_funnel() {
    // Belt-and-braces alongside the behavioral tests above: this is a
    // call-graph shape (arming is invoked from exactly one place, crate-wide,
    // and no second mechanism exists beside it), which those tests can prove
    // for the paths they each drive but not rule out for the rest of the
    // crate. Scoped to every non-test source file under `src/` — not just
    // `cli.rs` — because the property this guards ("no ad-hoc `arm_server`
    // call exists anywhere") is falsified just as much by one appearing in
    // another file as by one appearing here. `*_tests.rs` files are skipped:
    // they legitimately reference these names in doc comments, `use`
    // imports, and (as here) the needle strings themselves.
    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    let mut sources: Vec<(String, String)> = Vec::new();
    for entry in walkdir::WalkDir::new(&src_root) {
        let entry = entry.expect("failed to walk crates/hole/src");
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("failed to read a walked source file");
        sources.push((path.display().to_string(), text));
    }

    let calls = |needle: &str| -> Vec<String> {
        sources
            .iter()
            .flat_map(|(file, source)| {
                source
                    .lines()
                    .filter(|l| l.contains(needle))
                    // Strip *any* comment line (`//...`, which also matches doc
                    // comments `///...`), not just doc comments: a plain `//` comment
                    // mentioning the function name must not miscount as a call site.
                    .filter(|l| !l.trim_start().starts_with("//") && !l.contains(&format!("fn {needle}")))
                    .map(move |l| format!("{file}: {}", l.trim()))
            })
            .collect()
    };

    let arm_calls = calls("arm_request_redaction(");
    assert_eq!(
        arm_calls.len(),
        1,
        "arming must have exactly one call site, got: {arm_calls:?}"
    );

    // No second mechanism: a hand-rolled `arm_server` beside a send would be a
    // second arming path.
    let ad_hoc = calls("arm_server(");
    assert!(
        ad_hoc.iter().all(|l| l.contains("=> arm_server(")),
        "the only `arm_server` calls may be inside arm_request_redaction's match: {ad_hoc:?}"
    );

    // The one call site is inside the driver, ahead of the connect. Matched
    // by path component, not the rendered path string: `Display` renders
    // `\` on Windows, so a `/`-suffix check silently finds nothing there.
    let (_, cli_source) = sources
        .iter()
        .find(|(file, _)| std::path::Path::new(file).file_name() == Some(std::ffi::OsStr::new("cli.rs")))
        .expect("cli.rs must be among the walked sources");
    let driver = cli_source
        .split_once("fn send_bridge_request_inner_at(")
        .expect("the driver must exist")
        .1;
    let body = driver.split("\nfn ").next().expect("driver body");
    let arm_at = body.find("arm_request_redaction(").expect("the driver must arm");
    let connect_at = body.find("bridge.open(").expect("the driver must connect");
    assert!(arm_at < connect_at, "arming must precede the connect");
}

// `bridge enable` and `bridge status` =================================================================================

#[skuld::test]
fn bridge_enable_parses_with_and_without_a_log_dir() {
    let cli = Cli::try_parse_from(["hole", "bridge", "enable"]).expect("parse bridge enable");
    let Some(Command::Bridge {
        action: BridgeAction::Enable { log_dir },
        ..
    }) = cli.command
    else {
        panic!("expected Command::Bridge::Enable");
    };
    assert!(log_dir.is_none());

    let cli = Cli::try_parse_from(["hole", "bridge", "enable", "--log-dir", "/tmp/L"]).expect("parse with --log-dir");
    let Some(Command::Bridge {
        action: BridgeAction::Enable { log_dir },
        ..
    }) = cli.command
    else {
        panic!("expected Command::Bridge::Enable");
    };
    assert_eq!(log_dir, Some(std::path::PathBuf::from("/tmp/L")));
}

#[skuld::test]
fn bridge_enable_writes_its_gui_cli_log_where_the_gui_reads_it_back() {
    let cli = Cli::try_parse_from(["hole", "bridge", "enable", "--log-dir", "/tmp/L"]).unwrap();
    let command = cli.command.expect("a command");
    assert!(
        should_install_cli_log_guard(&command),
        "enable is a write action with an audit trail"
    );
    assert_eq!(resolve_cli_log_dir(&command), Some(std::path::PathBuf::from("/tmp/L")));
}

#[skuld::test]
fn bridge_status_prints_disabled_with_its_own_exit_code() {
    use crate::setup::BridgeInstallStatus::*;
    use hole_bridge::disable_record::DisabledBy;
    assert_eq!(status_report(Running), ("installed (running)", 0));
    assert_eq!(status_report(Installed), ("installed (stopped)", 1));
    assert_eq!(status_report(NotInstalled), ("not installed", 2));
    for by in [DisabledBy::InterruptedChange, DisabledBy::Elsewhere] {
        assert_eq!(status_report(Disabled(by)), ("installed (disabled)", 3), "{by:?}");
    }
    assert_eq!(status_report(ChangeInProgress), ("installed (being changed)", 4));
}

/// A service manager that cannot be read is no status: the command says why on stderr and exits with a code no
/// status has, so a script cannot read it as "not installed".
#[skuld::test]
fn bridge_status_that_cannot_read_the_service_manager_prints_why_with_its_own_exit_code() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = bridge_status(Err(std::io::Error::other("injected")), &mut out, &mut err);
    assert_eq!(code, 5);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    let err = String::from_utf8(err).unwrap();
    assert!(err.contains("injected"), "{err}");
}

#[skuld::test]
fn bridge_status_prints_the_status_on_stdout() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = bridge_status(Ok(crate::setup::BridgeInstallStatus::Installed), &mut out, &mut err);
    assert_eq!(
        (String::from_utf8(out).unwrap().trim_end(), code),
        ("installed (stopped)", 1)
    );
    assert!(err.is_empty());
}

// The state directory the privileged walk judges ======================================================================

/// The walk of `util::dir` refuses a link in the path because the user can plant one. A path resolved before the walk
/// has no link left to refuse: the user's link to a folder of root's would be accepted, and handed to the user.
#[skuld::test]
fn the_state_dir_keeps_the_link_the_walk_must_judge(#[fixture(temp_dir)] temp_dir: &Path) {
    let root = temp_dir.join("elsewhere");
    std::fs::create_dir(&root).unwrap();
    let link = temp_dir.join("state");
    util::dir::testing::plant_link(&root, &link);

    assert_eq!(super::absolute_dir(link.clone()).unwrap(), link);
}

#[skuld::test]
fn a_relative_state_dir_is_joined_to_the_cwd_even_when_it_does_not_exist() {
    let relative = std::path::PathBuf::from("no-such-folder").join("state");
    let absolute = super::absolute_dir(relative.clone()).unwrap();

    assert_eq!(absolute, std::env::current_dir().unwrap().join(relative));
}

/// An empty path has no absolute form. Falling back to it would hand the privileged walk a path relative to the
/// service's working directory, which is the thing the function exists to prevent.
#[skuld::test]
fn a_state_dir_with_no_absolute_form_is_an_error() {
    let err = super::absolute_dir(std::path::PathBuf::new()).unwrap_err();

    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

// --plugin-dir ========================================================================================================

#[skuld::test]
fn bridge_run_parses_plugin_dir() {
    let cli = Cli::try_parse_from(["hole", "bridge", "run", "--plugin-dir", "/some/folder"]).unwrap();

    match cli.command {
        Some(Command::Bridge {
            action: BridgeAction::Run { plugin_dir, .. },
            ..
        }) => assert_eq!(plugin_dir, Some(std::path::PathBuf::from("/some/folder"))),
        _ => panic!("expected `bridge run`"),
    }
}

#[skuld::test]
fn bridge_run_without_the_flag_has_no_plugin_dir() {
    let cli = Cli::try_parse_from(["hole", "bridge", "run"]).unwrap();

    assert!(matches!(
        cli.command,
        Some(Command::Bridge {
            action: BridgeAction::Run { plugin_dir: None, .. },
            ..
        })
    ));
}

#[skuld::test]
fn the_service_takes_no_plugin_dir() {
    // launchd's plist never passes it, and the service's folder is the one fixed root-owned path.
    assert!(Cli::try_parse_from(["hole", "bridge", "run", "--service", "--plugin-dir", "/x"]).is_err());
}

#[skuld::test]
fn foreground_source_without_the_flag_is_beside_the_executable() {
    // An executable in a folder of its own: nothing beside it, whatever sits beside the test binary on this machine.
    let empty = tempfile::tempdir().unwrap();
    let exe = hole_bridge::proxy::BridgeExe::At(empty.path().join("hole"));
    let source = super::foreground_source(None, exe).unwrap();

    // No plugin is beside it, and the remedy is the staged build's.
    let err = source.resolve("galoshes").unwrap_err().to_string();
    assert!(err.contains("cargo xtask stage"), "{err}");
}

#[skuld::test]
fn foreground_source_with_a_folder_refuses_what_is_not_a_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();

    assert!(super::foreground_source(Some(file), hole_bridge::proxy::BridgeExe::Running).is_err());
    assert!(super::foreground_source(Some(tmp.path().join("absent")), hole_bridge::proxy::BridgeExe::Running).is_err());
}

#[skuld::test]
fn foreground_source_makes_a_relative_folder_absolute() {
    // The cwd always exists, so a relative path to it needs no folder made inside the repository.
    let relative = std::path::PathBuf::from(".");

    let source = super::foreground_source(Some(relative), hole_bridge::proxy::BridgeExe::Running).unwrap();

    let (hole_bridge::proxy::PluginSource::Explicit { dir }
    | hole_bridge::proxy::PluginSource::ExplicitStamped { dir }) = &source
    else {
        panic!("a `--plugin-dir` folder gives an explicit source: {source:?}");
    };
    assert!(dir.is_absolute(), "{dir:?}");
}

// Asking a running bridge to refresh its access list ==================================================================

#[skuld::test]
fn grant_access_with_no_bridge_asks_nothing() {
    let outcome = super::refresh_bridge_access(&at(test_socket_path("absent"), stopped_service()));

    assert_eq!(outcome, super::RefreshBridgeAccessOutcome::NoBridge);
}

/// A bridge that died leaves its socket's name behind: connecting to it is refused, as when nothing was ever there.
#[skuld::test]
fn grant_access_with_a_stale_socket_name_asks_nothing() {
    let path = test_socket_path("stale");
    // Unix's listener needs a reactor; the runtime is gone before `refresh_bridge_access` builds its own.
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(async { drop(hole_bridge::socket::bind(&path).unwrap()) });
    assert!(
        path.exists(),
        "the name a closed listener leaves is what this test stands on"
    );

    let outcome = super::refresh_bridge_access(&at(path.to_path_buf(), stopped_service()));

    assert_eq!(outcome, super::RefreshBridgeAccessOutcome::NoBridge);
    let _ = std::fs::remove_file(&path);
}

/// The answers a bridge can give, stated here: what the command makes of each is what is asserted.
#[skuld::test]
fn grant_access_takes_the_bridges_answer_to_a_refresh_as_its_own() {
    use crate::bridge_client::ClientError;
    use hole_common::protocol::BridgeResponse;

    let outcome = |answer| super::refresh_bridge_access_outcome(answer);

    assert_eq!(
        outcome(Ok(BridgeResponse::Ack)),
        super::RefreshBridgeAccessOutcome::Refreshed
    );
    assert_eq!(
        outcome(Ok(BridgeResponse::Error {
            message: "set failed".into()
        })),
        super::RefreshBridgeAccessOutcome::Failed("bridge error: set failed".into())
    );
    let stopped = ServiceState::Managed(crate::setup::BridgeInstallStatus::Installed);
    assert_eq!(
        outcome(Err(ClientError::Unavailable(stopped))),
        super::RefreshBridgeAccessOutcome::NoBridge,
        "it reads the group when it starts"
    );
    let unknown = || ClientError::Unavailable(ServiceState::Unreadable);
    assert_eq!(
        outcome(Err(unknown())),
        super::RefreshBridgeAccessOutcome::Failed(unknown().to_string()),
        "a bridge may run that has not read the group again"
    );
    assert_eq!(
        outcome(Err(ClientError::PermissionDenied)),
        super::RefreshBridgeAccessOutcome::Failed(ClientError::PermissionDenied.to_string())
    );
    assert_eq!(
        outcome(Err(ClientError::VersionMismatch { bridge: None })),
        super::RefreshBridgeAccessOutcome::Failed(ClientError::VersionMismatch { bridge: None }.to_string())
    );
}

// What `grant-access` returns =========================================================================================

/// A bridge on a real socket. The refresh route answers with `refresh` (no route at all when `None`, which is a 404),
/// the stop route, which these tests send, answers with `send`. It counts the stop requests it served.
struct MockBridge {
    sends: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    // Dropping the runtime stops the accept loop and the connections it serves.
    _rt: tokio::runtime::Runtime,
}

impl MockBridge {
    fn bind(socket_path: &Path, refresh: Option<axum::http::StatusCode>, send: axum::http::StatusCode) -> Self {
        Self::bind_watched(socket_path, refresh, send, || {})
    }

    /// As [`bind`](Self::bind). `on_refresh` runs when the refresh is asked for.
    fn bind_watched(
        socket_path: &Path,
        refresh: Option<axum::http::StatusCode>,
        send: axum::http::StatusCode,
        on_refresh: impl Fn() + Clone + Send + Sync + 'static,
    ) -> Self {
        use hole_common::protocol::{ErrorResponse, ROUTE_REFRESH_ACCESS, ROUTE_STOP};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let answer = |status: axum::http::StatusCode| {
            (
                status,
                axum::Json(ErrorResponse {
                    message: "mock bridge".into(),
                }),
            )
        };
        let sends = Arc::new(AtomicUsize::new(0));
        let counted = sends.clone();
        let mut router = axum::Router::new().route(
            ROUTE_STOP,
            axum::routing::post(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                async move { ([(hole_common::protocol::SUPERSEDED_HEADER, "a,b")], answer(send)) }
            }),
        );
        if let Some(status) = refresh {
            router = router.route(
                ROUTE_REFRESH_ACCESS,
                axum::routing::post(move || {
                    on_refresh();
                    async move { answer(status) }
                }),
            );
        }
        let router = router.layer(axum::middleware::map_response(
            |mut resp: axum::response::Response| async move {
                resp.headers_mut().insert(
                    "x-hole-bridge-version",
                    axum::http::HeaderValue::from_static(hole::version::VERSION),
                );
                resp
            },
        ));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener = rt.block_on(async { hole_bridge::socket::LocalListener::bind(socket_path).unwrap() });
        rt.spawn(async move {
            loop {
                let stream = listener.accept().await.unwrap();
                let router = router.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        use tower::ServiceExt;
                        let router = router.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                router.oneshot(req.map(axum::body::Body::new)).await.unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self { sends, _rt: rt }
    }

    fn sends(&self) -> usize {
        self.sends.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// What `grant-access --then-send-file` (a stop) made of one run against the bridge at `socket_path`: its
/// exit code and the result file it left.
fn grant_access_then_send(socket_path: &Path) -> (i32, std::io::Result<Report<StopReply>>) {
    grant_access_then_send_after(socket_path, |_| {})
}

/// As [`grant_access_then_send`], after `before` was done to the request file.
fn grant_access_then_send_after(
    socket_path: &Path,
    before: impl FnOnce(&Path),
) -> (i32, std::io::Result<Report<StopReply>>) {
    let dir = tempfile::tempdir().unwrap();
    let request_file = dir.path().join("request.json");
    let result_file = dir.path().join("result.json");
    std::fs::write(
        &request_file,
        serde_json::to_vec(&hole_common::protocol::BridgeRequest::Stop { supersedes: Vec::new() }).unwrap(),
    )
    .unwrap();
    std::fs::write(&result_file, "").unwrap();
    before(&request_file);

    let code = super::grant_access_at(
        &at(socket_path.to_path_buf(), stopped_service()),
        None,
        Some(request_file),
        Some(result_file.clone()),
    );

    (code, read_report::<StopReply>(&result_file))
}

/// The commands that the app starts elevated, each with the file that tells of the start added at the end.
#[skuld::test]
fn every_elevated_command_takes_the_started_file_at_its_end() {
    use crate::setup::{elevated_bridge_args, InstallPrompt};
    let commands: [&[&str]; 6] = [
        &elevated_bridge_args(InstallPrompt::Install, "logs"),
        &elevated_bridge_args(InstallPrompt::Enable, "logs"),
        &["bridge", "uninstall"],
        &["bridge", "grant-access"],
        &[
            "bridge",
            "grant-access",
            "--then-send-file",
            "request",
            "--result-file",
            "result",
        ],
        &[
            "bridge",
            "ipc-send",
            "--request-file",
            "request",
            "--result-file",
            "result",
        ],
    ];
    for command in commands {
        let argv = [&["hole"], command, &[crate::started::FLAG, "the file"]].concat();
        let parsed = Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("{command:?}: {e}"));
        let Some(Command::Bridge { started_file, .. }) = parsed.command else {
            panic!("{command:?}")
        };
        assert_eq!(started_file.as_deref(), Some(Path::new("the file")), "{command:?}");
    }
}

/// The command finds the file there: it is given the same name as its request, and a request that is not there would be no
/// failure.
#[skuld::test]
fn the_started_file_is_made_before_the_command_runs() {
    let folder = tempfile::tempdir().unwrap();
    let (file, result) = (folder.path().join("file"), folder.path().join("result"));
    let send = |started_file| {
        std::fs::write(&result, "").unwrap();
        let action = BridgeAction::IpcSend {
            base64: None,
            request_file: Some(file.clone()),
            result_file: Some(result.clone()),
        };
        super::handle_bridge(started_file, action, super::FileOwner(Ok(())))
    };

    assert_eq!(send(None), 0, "there is no request");
    assert_eq!(send(Some(&file)), 1, "the file is there, and is no request");
}

/// It is not the command's business, and the app then waits for the end of the command.
#[skuld::test]
fn a_command_runs_though_the_started_file_cannot_be_made() {
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("result"), "").unwrap();
    let action = BridgeAction::IpcSend {
        base64: None,
        request_file: Some(folder.path().join("request")),
        result_file: Some(folder.path().join("result")),
    };

    let code = super::handle_bridge(
        Some(&folder.path().join("no-folder").join("file")),
        action,
        super::FileOwner(Ok(())),
    );

    assert_eq!(code, 0);
}

/// The refresh waits for a bridge that connects or hangs, and the person takes the request back meanwhile.
#[skuld::test]
fn a_request_taken_back_while_access_is_refreshed_is_not_sent() {
    use axum::http::StatusCode;
    use std::sync::{Arc, Mutex};
    let path = test_socket_path("taken-back-in-refresh");
    let request = hole_common::protocol::BridgeRequest::Stop { supersedes: Vec::new() };
    let handover = Arc::new(crate::handover::Handover::write(&request).unwrap());
    let taken_back = Arc::new(Mutex::new(Vec::new()));
    let on_refresh = {
        let (handover, taken_back) = (Arc::clone(&handover), Arc::clone(&taken_back));
        move || taken_back.lock().unwrap().push(handover.take_back())
    };
    let bridge = MockBridge::bind_watched(&path, Some(StatusCode::OK), StatusCode::OK, on_refresh);
    let result = tempfile::NamedTempFile::new().unwrap().into_temp_path();

    let request_file = Some(handover.path().to_owned());
    let code = super::grant_access_at(
        &at(path.to_path_buf(), stopped_service()),
        None,
        request_file,
        Some(result.to_path_buf()),
    );

    assert_eq!(*taken_back.lock().unwrap(), [true]);
    assert_eq!((code, bridge.sends()), (0, 0));
    let result = read_report::<StopReply>(&result);
    assert!(matches!(result, Ok(Report::Withdrawn)), "{result:?}");
}

/// Access is granted all the same, and a grant that failed is told: the exit code is the grant's own.
#[skuld::test]
fn a_request_that_was_taken_back_is_not_sent() {
    use axum::http::StatusCode;
    type TakeBack = fn(&Path);
    let ways: [(&str, TakeBack); 2] = [
        ("claimed", |request| {
            let mut claim = request.as_os_str().to_owned();
            claim.push(".claim");
            std::fs::write(claim, "").unwrap();
        }),
        ("deleted", |request| std::fs::remove_file(request).unwrap()),
    ];
    for (way, take_back) in ways {
        for (refresh, expected) in [(StatusCode::OK, 0), (StatusCode::INTERNAL_SERVER_ERROR, 1)] {
            let path = test_socket_path("request-taken-back");
            let bridge = MockBridge::bind(&path, Some(refresh), StatusCode::OK);

            let (code, result) = grant_access_then_send_after(&path, take_back);

            assert_eq!((code, bridge.sends()), (expected, 0), "{way}, {refresh}");
            assert!(matches!(result, Ok(Report::Withdrawn)), "{way}, {refresh}: {result:?}");
        }
    }
}

#[skuld::test]
fn grant_access_exit_code_follows_the_refresh_and_the_send() {
    use super::RefreshBridgeAccessOutcome::{Failed, NoBridge, Refreshed};

    // The send's own code, or 0 when none was asked for.
    for outcome in [Refreshed, NoBridge] {
        assert_eq!(outcome.exit_code(None), 0, "{outcome:?}");
        assert_eq!(outcome.exit_code(Some(0)), 0, "{outcome:?}");
        assert_eq!(outcome.exit_code(Some(1)), 1, "{outcome:?}");
        assert_eq!(outcome.exit_code(Some(2)), 2, "{outcome:?}");
    }

    // A refresh that failed never exits 0; a send that failed says its own code.
    let failed = Failed("set failed".into());
    assert_eq!(failed.exit_code(None), 1);
    assert_eq!(failed.exit_code(Some(0)), 1);
    assert_eq!(failed.exit_code(Some(1)), 1);
    assert_eq!(failed.exit_code(Some(2)), 2);
}

#[skuld::test]
fn grant_access_exits_0_when_no_bridge_listens() {
    let code = super::grant_access_at(
        &at(test_socket_path("exit-nobridge"), stopped_service()),
        None,
        None,
        None,
    );

    assert_eq!(code, 0);
}

#[skuld::test]
fn grant_access_exits_0_when_the_bridge_refreshed() {
    use axum::http::StatusCode;
    let path = test_socket_path("exit-refreshed");
    let bridge = MockBridge::bind(&path, Some(StatusCode::OK), StatusCode::OK);

    let code = super::grant_access_at(&at(path.to_path_buf(), stopped_service()), None, None, None);

    assert_eq!(code, 0);
    assert_eq!(bridge.sends(), 0);
}

#[skuld::test]
fn grant_access_exits_1_when_the_bridge_answers_the_refresh_with_an_error() {
    use axum::http::StatusCode;
    let path = test_socket_path("exit-refresh-500");
    let bridge = MockBridge::bind(&path, Some(StatusCode::INTERNAL_SERVER_ERROR), StatusCode::OK);

    let code = super::grant_access_at(&at(path.to_path_buf(), stopped_service()), None, None, None);

    assert_eq!(code, 1);
    assert_eq!(bridge.sends(), 0);
}

#[skuld::test]
fn grant_access_exits_1_when_the_bridge_has_no_refresh_route() {
    use axum::http::StatusCode;
    let path = test_socket_path("exit-refresh-404");
    let _bridge = MockBridge::bind(&path, None, StatusCode::OK);

    let code = super::grant_access_at(&at(path.to_path_buf(), stopped_service()), None, None, None);

    assert_eq!(code, 1);
}

#[skuld::test]
fn grant_access_exits_the_sends_code_when_the_refresh_succeeded() {
    use axum::http::StatusCode;
    let path = test_socket_path("exit-send-after-refresh");
    let bridge = MockBridge::bind(&path, Some(StatusCode::OK), StatusCode::OK);

    let (code, result) = grant_access_then_send(&path);

    assert_eq!(code, 0);
    assert_eq!(bridge.sends(), 1);
    let expected = Report::Answered {
        reply: StopReply::Stopped,
        superseded: vec!["a".parse().unwrap(), "b".parse().unwrap()],
    };
    assert_eq!(result.unwrap(), expected);
}

#[skuld::test]
fn grant_access_still_sends_and_exits_1_when_the_refresh_failed_and_the_send_succeeds() {
    use axum::http::StatusCode;
    let path = test_socket_path("exit-refresh-500-send-ok");
    let bridge = MockBridge::bind(&path, Some(StatusCode::INTERNAL_SERVER_ERROR), StatusCode::OK);

    let (code, result) = grant_access_then_send(&path);

    assert_eq!(code, 1);
    assert_eq!(bridge.sends(), 1, "the send runs even when the refresh failed");
    assert!(
        matches!(
            result,
            Ok(Report::Answered {
                reply: StopReply::Stopped,
                ..
            })
        ),
        "{result:?}"
    );
}

#[skuld::test]
fn grant_access_exits_1_when_the_refresh_failed_and_the_send_failed() {
    use axum::http::StatusCode;
    let path = test_socket_path("exit-refresh-500-send-500");
    let bridge = MockBridge::bind(
        &path,
        Some(StatusCode::INTERNAL_SERVER_ERROR),
        StatusCode::INTERNAL_SERVER_ERROR,
    );

    let (code, result) = grant_access_then_send(&path);

    assert_eq!(code, 1);
    assert_eq!(bridge.sends(), 1);
    assert!(
        matches!(
            result,
            Ok(Report::Answered {
                reply: StopReply::Error(_),
                ..
            })
        ),
        "{result:?}"
    );
}

/// What `hole end-processes` logs and exits with when its pass ends as `ended`.
#[cfg(target_os = "windows")]
fn logged_end_processes(
    ended: Result<hole_bridge::platform::os::EndReport, hole_bridge::platform::os::EndProcessesError>,
) -> (String, i32) {
    let mut code = None;
    let log = garter::tracing_test::captured(|| code = Some(log_end_processes(ended)));
    (log, code.expect("it ran"))
}

/// The failure line says how far the pass got, and one that got to the processes names those of the service it left.
#[cfg(target_os = "windows")]
#[skuld::test]
fn end_processes_says_how_far_a_failed_pass_got_and_which_service_processes_it_left() {
    use hole_bridge::platform::os::{EndFailure, EndProcessesError, EndReport, ProcessFailure};
    let refused = || std::io::Error::other("refused");
    let unfinished = EndProcessesError::Unfinished {
        report: EndReport {
            exited: 1,
            services_left: vec![77, 78],
        },
        failures: vec![
            EndFailure::List(refused()),
            EndFailure::Process {
                pid: 1234,
                failure: ProcessFailure::StillRunning,
            },
        ],
    };
    for (failed, line) in [
        (
            unfinished,
            "ended what it could of the processes running this executable; the processes could not be listed: \
             refused; process 1234 had not exited when the time limit passed; process ids of the service, not ended: \
             77, 78",
        ),
        (
            EndProcessesError::Image(refused()),
            "could not end the processes running this executable: the image could not be opened: refused",
        ),
    ] {
        let (log, code) = logged_end_processes(Err(failed));
        assert!(log.contains("ERROR") && log.contains(line), "no {line:?} in: {log}");
        assert_eq!(code, 1, "{log}");
    }
}

/// A process of the service, which the uninstall should have stopped, is a warning.
#[cfg(target_os = "windows")]
#[skuld::test]
fn end_processes_warns_of_the_service_processes_it_left() {
    use hole_bridge::platform::os::EndReport;
    for (exited, services_left, level, line) in [
        (
            2,
            vec![],
            "INFO",
            "2 other processes running this executable have exited; process ids of the service, not ended: none",
        ),
        (
            1,
            vec![77, 78],
            "WARN",
            "1 other process running this executable has exited; process ids of the service, not ended: 77, 78",
        ),
    ] {
        let (log, code) = logged_end_processes(Ok(EndReport { exited, services_left }));
        assert!(
            log.contains(level) && log.contains(line),
            "no {level} {line:?} in: {log}"
        );
        assert_eq!(code, 0, "{log}");
    }
}

// Uninstall-only commands =============================================================================================

#[cfg(target_os = "windows")]
#[skuld::test]
fn remove_autostart_logs_where_the_msi_says() {
    // The MSI passes the one directory every principal can read; the installed-lane test reads that log.
    let cli = Cli::try_parse_from(["hole", "remove-autostart", "--log-dir", r"C:\ProgramData\hole\logs"])
        .expect("parse remove-autostart --log-dir");
    let command = cli.command.expect("a subcommand");

    assert_eq!(
        resolve_cli_log_dir(&command),
        Some(std::path::PathBuf::from(r"C:\ProgramData\hole\logs"))
    );
}

// The running app knows only the argv: it must read there what the launch resolved for its own window.
#[skuld::test]
fn a_forwarded_argv_says_what_the_launch_resolved() {
    const SHOW: &str = hole::launch::SHOW_DASHBOARD;
    const HIDE: &str = hole::launch::NO_SHOW_DASHBOARD;
    // (argv, suppressed by the env var, forwarded argv, the running app reveals the dashboard)
    let table: [(&[&str], bool, &[&str], bool); 6] = [
        (&["hole"], false, &["hole"], true),
        (&["hole"], true, &["hole", HIDE], false),
        (&["hole", SHOW], false, &["hole", SHOW], true),
        (&["hole", SHOW], true, &["hole", SHOW], true),
        (&["hole", HIDE], false, &["hole", HIDE], false),
        (&["hole", HIDE], true, &["hole", HIDE], false),
    ];
    for (argv, suppressed, forwarded, reveals) in table {
        let cli = Cli::try_parse_from(argv).unwrap();
        let show = resolve_show_dashboard(cli.show_dashboard_flag_present(), cli.show_dashboard(), suppressed);
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let sent = forwarded_argv(argv.clone(), show);
        assert_eq!(sent, forwarded, "{argv:?}, suppressed: {suppressed}");
        assert_eq!(
            show_dashboard_from_argv(&sent),
            reveals,
            "{argv:?}, suppressed: {suppressed}"
        );
    }
}

#[skuld::test]
fn only_the_installed_services_log_names_the_lock_file_of_a_bridge_that_could_not_start() {
    let state = tempfile::tempdir().unwrap();
    let lock_file = state.path().join("bridge-liveness.lock");
    std::fs::create_dir(&lock_file).unwrap();
    let error = hole_bridge::liveness::BridgeLiveness::try_acquire(state.path(), None)
        .err()
        .unwrap();
    let names_it = |service| run_failure_text(service, &error).contains(&lock_file.display().to_string());
    assert!(names_it(true));
    assert!(!names_it(false));
}

#[skuld::test]
fn the_log_has_the_systems_reason_for_the_end_of_a_bridge() {
    let error = hole_bridge::socket::NotBound(std::io::Error::other("the reason"));
    for service in [true, false] {
        let log = crate::setup::setup_tests::logs_of(|| report_run_failure(service, &error));
        assert!(
            log.contains("bridge error") && log.contains("[the reason]"),
            "{service}: {log}"
        );
    }
}

#[skuld::test]
fn a_bridge_that_may_not_make_its_socket_names_elevation_first_and_then_the_flag() {
    let error = hole_bridge::socket::NotBound(std::io::ErrorKind::PermissionDenied.into());
    let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, error);

    let text = run_failure_text(false, &error);

    let rest = text.strip_prefix(&error.to_string()).unwrap();
    assert_eq!(
        rest,
        format!("{}, or choose another place with --socket-path", elevation_hint())
    );
}

/// `hole upgrade` goes by what the bridge's gate goes by. A bridge whose Lockdown record cannot be read
/// shows Lockdown as on and expects no cover, so the command has to ask.
#[skuld::test]
async fn hole_upgrade_asks_for_consent_unless_the_bridge_expects_a_standing_cover() {
    use crate::state::state_tests::{serve_router, status_response};
    use axum::{routing::get, Json, Router};
    use hole::update::CliConsent;
    for (lockdown_enabled, standing_cover_expected, expected) in [
        (true, false, CliConsent::Prompt),
        (false, false, CliConsent::Prompt),
        (true, true, CliConsent::Proceed { consent: false }),
    ] {
        let status = hole_common::protocol::StatusResponse {
            lockdown_enabled,
            standing_cover_expected,
            ..status_response(hole_common::protocol::ConnectionState::Connected)
        };
        let path = test_socket_path(&format!("upgrade-{lockdown_enabled}-{standing_cover_expected}"));
        let bridge = Router::new().route(
            hole_common::protocol::ROUTE_STATUS,
            get(move || std::future::ready(Json(status.clone()))),
        );
        let _bridge = serve_router(&path, bridge).await;

        // `upgrade_consent_decision` makes its own runtime.
        let decided =
            tokio::task::spawn_blocking(move || upgrade_consent_decision(&at(path, stopped_service()), false, true));

        assert_eq!(
            decided.await.unwrap(),
            expected,
            "{lockdown_enabled} {standing_cover_expected}"
        );
    }
}

/// Nothing listens, or the bridge answers with an error.
#[skuld::test]
async fn hole_upgrade_asks_for_consent_when_the_bridge_does_not_say_what_it_expects() {
    use crate::state::state_tests::serve_router;
    use axum::{http::StatusCode, routing::get, Router};
    use hole::update::CliConsent;
    let failing = test_socket_path("upgrade-status-fails");
    let bridge = Router::new().route(
        hole_common::protocol::ROUTE_STATUS,
        get(|| std::future::ready(StatusCode::INTERNAL_SERVER_ERROR)),
    );
    let _bridge = serve_router(&failing, bridge).await;
    for path in [test_socket_path("upgrade-nobody"), failing] {
        for (interactive, expected) in [(true, CliConsent::Prompt), (false, CliConsent::Refuse)] {
            let path = path.to_path_buf();
            // `upgrade_consent_decision` makes its own runtime.
            let decided = tokio::task::spawn_blocking(move || {
                upgrade_consent_decision(&at(path, stopped_service()), false, interactive)
            });

            assert_eq!(decided.await.unwrap(), expected, "interactive: {interactive}");
        }
    }
}
