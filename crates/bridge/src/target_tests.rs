use super::*;
use crate::boot_session::ThisBoot;
use hole_common::config::ServerEntry;
use hole_common::protocol::TunnelMode;
use std::sync::mpsc;
use tracing_subscriber::layer::{Layer, SubscriberExt};
use util::dir::testing::{plant_link, user_dir, SystemScratch};

use crate::test_support::log_capture::VecWriter;
use crate::test_support::target_records::{save, save_startup_preference};

/// Capture this crate's log records at `WARN` and above for the duration of
/// `body`. Both state-file loaders classify their failure into a `warn!` and
/// return a value that says nothing about *why*, so the message is the only
/// place the leak would be visible.
fn captured(body: impl FnOnce()) -> String {
    let writer = VecWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
    );
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        body();
    }
    writer.snapshot_string()
}

/// A JSON encoding of `file` with the password mistyped as a bare number —
/// the shape whose `serde_json::Error` names the offending value, so the
/// secret is *in* the error rather than merely near it. Built by
/// re-encoding a real record so it cannot drift from the on-disk shape.
fn with_mistyped_password(json: String) -> String {
    let quoted = format!("\"{SECRET_PW}\"");
    assert!(json.contains(&quoted), "the fixture must carry the password: {json}");
    json.replace(&quoted, MISTYPED_PW)
}

/// `payload` as a file of the current version: the framing owns `"version"`, the payload never carries it.
fn framed(payload: &impl Serialize) -> String {
    let body = serde_json::to_string(payload).unwrap();
    format!(r#"{{"version":1,{}"#, &body[1..])
}

const SECRET_PW: &str = "super-secret-password";
const MISTYPED_PW: &str = "9876543210";

fn test_config() -> ProxyConfig {
    ProxyConfig {
        server: ServerEntry {
            id: "test-id".into(),
            name: "test-server".into(),
            server: "example.invalid".into(),
            server_port: 8388,
            password: "super-secret-password".into(),
            method: "aes-256-gcm".into(),
            plugin: None,
            plugin_opts: None,
            validation: None,
        },
        local_port: 1080,
        tunnel_mode: TunnelMode::Full,
        filters: Vec::new(),
        dns: hole_common::config::DnsConfig {
            enabled: false,
            ..hole_common::config::DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    }
}

// Persistence =========================================================================================================

#[skuld::test]
fn an_absent_target_file_reads_off() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(load(tmp.path()), Target::Off);
}

#[skuld::test]
fn a_corrupt_target_file_reads_unreadable_and_warns() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path()).unwrap();
    std::fs::write(tmp.path().join(STATE_FILE_NAME), b"not json").unwrap();
    assert_eq!(
        load(tmp.path()),
        Target::Unreadable,
        "a corrupt file must not be silently treated as a decided target"
    );
}

#[skuld::test]
fn a_saved_connected_target_round_trips() {
    let tmp = tempfile::tempdir().unwrap();
    let config = test_config();
    let target = Target::Connected {
        config: Box::new(config.clone()),
    };
    save(tmp.path(), &target, None).unwrap();
    assert_eq!(
        load(tmp.path()),
        Target::Connected {
            config: Box::new(config)
        }
    );
}

#[skuld::test]
fn the_target_file_never_carries_the_server_address() {
    use dump::Dump;
    let config = test_config();
    let target = Target::Connected {
        config: Box::new(config),
    };
    // Render through the actual redacting formatter (default
    // `redact_secrets: true`) rather than inspecting the raw `DumpValue`
    // tree, whose `Tagged("secret", ...)` node still carries the plaintext
    // value — redaction is a rendering-time property, not a `dump()`-time
    // one. This is the artifact that actually reaches a log or bundle.
    let rendered = dump::YamlFormatter::default().to_string(&target.dump());
    assert!(
        !rendered.contains("example.invalid"),
        "rendered dump must not carry the configured host in clear, got: {rendered}"
    );
    assert!(
        !rendered.contains("super-secret-password"),
        "rendered dump must not carry the password in clear, got: {rendered}"
    );
    assert!(
        rendered.contains("REDACTED"),
        "rendered dump must show a redaction marker, got: {rendered}"
    );
}

#[skuld::test]
fn a_saved_target_file_is_owner_only_in_an_owner_only_directory() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let target = Target::Connected {
            config: Box::new(test_config()),
        };
        save(tmp.path(), &target, None).unwrap();

        let dir_mode = std::fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "state dir must be 0700, got {dir_mode:o}");

        let file_mode = std::fs::metadata(tmp.path().join(STATE_FILE_NAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "target file must be 0600, got {file_mode:o}");
    }
}

// target_after ========================================================================================================

#[skuld::test]
fn a_cutover_leaves_the_target_connected() {
    let config = test_config();
    let current = Target::Connected {
        config: Box::new(config.clone()),
    };
    assert_eq!(
        target_after(current, SessionEvent::CutoverRestart),
        Target::Connected {
            config: Box::new(config)
        }
    );
}

#[skuld::test]
fn a_blip_leaves_the_target_connected() {
    let config = test_config();
    let current = Target::Connected {
        config: Box::new(config.clone()),
    };
    assert_eq!(
        target_after(current, SessionEvent::Blipped),
        Target::Connected {
            config: Box::new(config)
        }
    );
}

#[skuld::test]
fn giving_up_moves_the_target_off() {
    let current = Target::Connected {
        config: Box::new(test_config()),
    };
    assert_eq!(target_after(current, SessionEvent::GaveUp), Target::Off);
}

#[skuld::test]
fn a_user_stop_moves_the_target_off() {
    let current = Target::Connected {
        config: Box::new(test_config()),
    };
    assert_eq!(target_after(current, SessionEvent::UserStopped), Target::Off);
}

#[skuld::test]
fn no_event_revives_an_off_target() {
    for ev in [
        SessionEvent::UserStopped,
        SessionEvent::GaveUp,
        SessionEvent::CutoverRestart,
        SessionEvent::Blipped,
        SessionEvent::ProcessExiting,
    ] {
        assert_eq!(
            target_after(Target::Off, ev),
            Target::Off,
            "event {ev:?} must not revive Off"
        );
    }
}

#[skuld::test]
fn a_clean_machine_shutdown_leaves_the_target_connected() {
    let config = test_config();
    let current = Target::Connected {
        config: Box::new(config.clone()),
    };
    assert_eq!(
        target_after(current, SessionEvent::ProcessExiting),
        Target::Connected {
            config: Box::new(config)
        },
        "a clean machine shutdown must not clear reconnect-on-boot"
    );
}

// Startup preference / apply ==========================================================================================

#[skuld::test]
fn the_bridge_owns_the_startup_connect_decision() {
    // The full truth table. `crates/hole`'s `the_gui_no_longer_decides` pins the
    // structural half: the app does not decide this.
    assert!(!startup_should_connect(StartupBehavior::DoNotConnect, true));
    assert!(!startup_should_connect(StartupBehavior::DoNotConnect, false));
    assert!(startup_should_connect(StartupBehavior::RestoreLastState, true));
    assert!(!startup_should_connect(StartupBehavior::RestoreLastState, false));
    assert!(startup_should_connect(StartupBehavior::AlwaysConnect, true));
    assert!(startup_should_connect(StartupBehavior::AlwaysConnect, false));
}

#[skuld::test]
fn always_connect_overrides_a_persisted_off_target() {
    let config = test_config();
    for persisted in [Target::Off, Target::Unreadable] {
        for boot in [ThisBoot::FirstStart, ThisBoot::Unknown] {
            assert_eq!(
                resolve_startup_target(
                    persisted.clone(),
                    StartupBehavior::AlwaysConnect,
                    Some(Box::new(config.clone())),
                    boot
                ),
                Target::Connected {
                    config: Box::new(config.clone())
                },
                "AlwaysConnect must write Connected before the first reconcile: {persisted:?}, {boot:?}"
            );
        }
    }
}

#[skuld::test]
fn an_unknown_boot_keeps_the_persisted_target_unless_always_connect_applies() {
    let persisted_config = test_config();
    let mut candidate_config = test_config();
    candidate_config.local_port = 9999;
    let candidate = Some(Box::new(candidate_config));
    let connected = Target::Connected {
        config: Box::new(persisted_config),
    };
    for (behavior, persisted, candidate) in [
        (StartupBehavior::DoNotConnect, Target::Off, candidate.clone()),
        (StartupBehavior::DoNotConnect, connected.clone(), candidate.clone()),
        (StartupBehavior::DoNotConnect, Target::Unreadable, candidate.clone()),
        (StartupBehavior::RestoreLastState, Target::Off, candidate.clone()),
        (StartupBehavior::RestoreLastState, connected.clone(), candidate.clone()),
        (StartupBehavior::RestoreLastState, Target::Unreadable, candidate.clone()),
        (StartupBehavior::AlwaysConnect, connected.clone(), candidate.clone()),
        (StartupBehavior::AlwaysConnect, Target::Off, None),
        (StartupBehavior::AlwaysConnect, Target::Unreadable, None),
    ] {
        assert_eq!(
            resolve_startup_target(persisted.clone(), behavior, candidate, ThisBoot::Unknown),
            persisted,
            "{behavior:?}"
        );
    }
}

#[skuld::test]
fn restore_last_state_leaves_the_persisted_target_unchanged() {
    let config = test_config();
    for persisted in [
        Target::Off,
        Target::Connected {
            config: Box::new(config.clone()),
        },
        Target::Unreadable,
    ] {
        assert_eq!(
            resolve_startup_target(
                persisted.clone(),
                StartupBehavior::RestoreLastState,
                None,
                ThisBoot::FirstStart
            ),
            persisted,
            "RestoreLastState must leave the persisted target as-is"
        );
    }
}

#[skuld::test]
fn do_not_connect_always_writes_off() {
    let config = test_config();
    for persisted in [
        Target::Off,
        Target::Connected {
            config: Box::new(config.clone()),
        },
        Target::Unreadable,
    ] {
        assert_eq!(
            resolve_startup_target(
                persisted,
                StartupBehavior::DoNotConnect,
                Some(Box::new(config.clone())),
                ThisBoot::FirstStart
            ),
            Target::Off,
            "DoNotConnect must write Off regardless of what was persisted"
        );
    }
}

#[skuld::test]
fn always_connect_keeps_an_already_connected_target_over_the_candidate() {
    let persisted_config = test_config();
    let mut candidate_config = test_config();
    candidate_config.local_port = 9999;
    let persisted = Target::Connected {
        config: Box::new(persisted_config.clone()),
    };
    assert_eq!(
        resolve_startup_target(
            persisted,
            StartupBehavior::AlwaysConnect,
            Some(Box::new(candidate_config)),
            ThisBoot::FirstStart
        ),
        Target::Connected {
            config: Box::new(persisted_config)
        },
        "an already-Connected target is already fully specified; the candidate must not override it"
    );
}

#[skuld::test]
fn always_connect_with_no_candidate_and_no_persisted_target_stays_unchanged() {
    assert_eq!(
        resolve_startup_target(Target::Off, StartupBehavior::AlwaysConnect, None, ThisBoot::FirstStart),
        Target::Off,
        "there is nothing to fabricate a connection from"
    );
    assert_eq!(
        resolve_startup_target(
            Target::Unreadable,
            StartupBehavior::AlwaysConnect,
            None,
            ThisBoot::FirstStart
        ),
        Target::Unreadable,
        "there is nothing to fabricate a connection from"
    );
}

#[skuld::test]
fn a_restart_keeps_the_persisted_target() {
    let mut candidate = test_config();
    candidate.local_port = 9999;
    for behavior in [
        StartupBehavior::DoNotConnect,
        StartupBehavior::RestoreLastState,
        StartupBehavior::AlwaysConnect,
    ] {
        for persisted in [
            Target::Off,
            Target::Unreadable,
            Target::Connected {
                config: Box::new(test_config()),
            },
        ] {
            for candidate in [None, Some(Box::new(candidate.clone()))] {
                let had_candidate = candidate.is_some();
                assert_eq!(
                    resolve_startup_target(persisted.clone(), behavior, candidate, ThisBoot::Restart),
                    persisted,
                    "{behavior:?}, candidate: {had_candidate}"
                );
            }
        }
    }
}

#[skuld::test]
fn setting_the_target_persists_the_startup_preference() {
    let tmp = tempfile::tempdir().unwrap();
    let config = test_config();
    let pref = StartupPreference {
        on_startup: StartupBehavior::AlwaysConnect,
        candidate: Some(Box::new(config.clone())),
    };
    save_startup_preference(tmp.path(), &pref, None).unwrap();

    // A fresh load (no in-memory state carried over) reads the same value
    // back — the property the IPC target-set handler relies on to survive a
    // bridge restart between "user connected" and "machine reboots".
    assert_eq!(load_startup_preference(tmp.path()), pref);
}

#[skuld::test]
fn an_absent_startup_preference_defaults_to_restore_last_state_with_no_candidate() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(load_startup_preference(tmp.path()), StartupPreference::default());
    assert_eq!(
        load_startup_preference(tmp.path()).on_startup,
        StartupBehavior::RestoreLastState
    );
}

#[skuld::test]
fn a_corrupt_startup_preference_file_reads_as_default() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path()).unwrap();
    std::fs::write(tmp.path().join(STARTUP_PREFERENCE_FILE_NAME), b"not json").unwrap();
    assert_eq!(
        load_startup_preference(tmp.path()),
        StartupPreference::default(),
        "a corrupt startup-preference file must not be treated as an always-connect authorization"
    );
}

/// `bridge-target.json` holds a `ProxyConfig` -> `ServerEntry` -> `Password`
/// + `ServerAddress` (see [`save`]'s own doc). A *data* error — a
/// hand-edited, truncated-then-patched, or downgrade-skewed file — makes
/// `serde_json::Error`'s `Display` quote the offending value back, and the
/// classification `warn!` lands in `bridge.log`, which the support bundle
/// collects. The password has no sink-level cure, so the message is the only
/// place this can be stopped.
#[skuld::test]
fn a_corrupt_target_file_never_echoes_its_contents_into_the_log() {
    let json = with_mistyped_password(framed(&TargetFile {
        target: PersistedTarget::Connected {
            config: Box::new(test_config()),
        },
    }));

    // Guard: without it this passes against a serde_json that stopped echoing.
    let raw = serde_json::from_str::<TargetFile>(&json)
        .expect_err("must not parse")
        .to_string();
    assert!(raw.contains(MISTYPED_PW), "guard: serde_json echoes the value: {raw}");

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(STATE_FILE_NAME), &json).unwrap();

    let mut target = Target::Off;
    let logs = captured(|| target = load(tmp.path()));
    assert_eq!(target, Target::Unreadable);
    assert!(!logs.contains(MISTYPED_PW), "the secret reached bridge.log: {logs}");
    assert!(
        logs.contains("line 1"),
        "position must survive so the warning stays actionable: {logs}"
    );
}

/// The same for `bridge-startup.json`, which holds the same `ProxyConfig` in
/// its `candidate`. Probed through the variant tag rather than a field
/// value: an externally- or internally-tagged enum makes `serde_json` quote
/// an arbitrary caller-supplied *string* verbatim, a second echo shape the
/// mistyped-number case above does not cover.
#[skuld::test]
fn a_corrupt_startup_preference_never_echoes_its_contents_into_the_log() {
    const SECRET_TAG: &str = "hunter2-SECRET";
    let json = framed(&StartupPreferenceFile {
        on_startup: hole_common::config::StartupBehavior::AlwaysConnect,
        candidate: Some(Box::new(test_config())),
    })
    .replace("\"always_connect\"", &format!("\"{SECRET_TAG}\""));

    let raw = serde_json::from_str::<StartupPreferenceFile>(&json)
        .expect_err("must not parse")
        .to_string();
    assert!(raw.contains(SECRET_TAG), "guard: serde_json echoes the value: {raw}");

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(STARTUP_PREFERENCE_FILE_NAME), &json).unwrap();

    let mut pref = StartupPreference::default();
    let logs = captured(|| pref = load_startup_preference(tmp.path()));
    assert_eq!(pref, StartupPreference::default());
    assert!(!logs.contains(SECRET_TAG), "the secret reached bridge.log: {logs}");
    assert!(
        logs.contains("line 1"),
        "position must survive so the warning stays actionable: {logs}"
    );
}

#[skuld::test]
fn apply_round_trips_through_load_and_save() {
    let tmp = tempfile::tempdir().unwrap();
    let config = test_config();
    let next = apply(tmp.path(), None, |_current| Target::Connected {
        config: Box::new(config.clone()),
    })
    .unwrap();
    assert_eq!(
        next,
        Target::Connected {
            config: Box::new(config.clone())
        }
    );
    assert_eq!(
        load(tmp.path()),
        Target::Connected {
            config: Box::new(config)
        },
        "apply must have saved before returning"
    );
}

#[skuld::test]
fn a_second_apply_call_sees_the_first_ones_write_not_a_value_captured_before_acquiring() {
    // Genuine two-thread race, real rendezvous (channels, no sleep/poll) —
    // same shape as `file_lock::Exclusive`'s
    // `acquire_blocks_until_the_holder_releases`. Thread A holds `apply`'s
    // lock open (via a closure that blocks on a channel) while thread B's
    // `apply` call is issued; B must block until A's whole load-apply-save
    // section has completed, and then must observe A's write as `current`
    // — proving `apply` loads fresh under the lock rather than composing
    // from a value read before acquiring it, which is exactly what would let
    // a session-event write and the `unlock` escape's write race instead of
    // serializing.
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let config = test_config();
    let connected = Target::Connected {
        config: Box::new(config.clone()),
    };

    let (a_holding_tx, a_holding_rx) = mpsc::channel::<()>();
    let (release_a_tx, release_a_rx) = mpsc::channel::<()>();
    let a_dir = state_dir.clone();
    let a_target = connected.clone();
    let a = std::thread::spawn(move || {
        apply(&a_dir, None, move |_current| {
            a_holding_tx.send(()).unwrap();
            // Real rendezvous: block inside the critical section until the
            // main thread confirms B's `apply` call has been issued.
            release_a_rx.recv().unwrap();
            a_target
        })
        .unwrap();
    });
    // Blocks until A is actually inside the critical section — no poll.
    a_holding_rx.recv().unwrap();

    let (b_saw_tx, b_saw_rx) = mpsc::channel::<Target>();
    let b_dir = state_dir.clone();
    let b = std::thread::spawn(move || {
        let next = apply(&b_dir, None, |current| {
            b_saw_tx.send(current).unwrap();
            Target::Off
        })
        .unwrap();
        assert_eq!(next, Target::Off);
    });

    // Let A finish (save, release the lock), then wait for B to report what
    // it observed as `current`.
    release_a_tx.send(()).unwrap();
    let seen_by_b = b_saw_rx.recv().unwrap();

    a.join().unwrap();
    b.join().unwrap();

    assert_eq!(
        seen_by_b, connected,
        "B's apply must load A's write fresh, not a value captured before B acquired the lock"
    );
    assert_eq!(
        load(&state_dir),
        Target::Off,
        "B's save must be the final state on disk"
    );
}

#[skuld::test]
fn every_session_event_over_an_unreadable_target_is_defined() {
    // Exhaustiveness documentation: an Unreadable current target has no
    // config to preserve, so an event that would otherwise "leave it
    // unchanged" leaves it Unreadable (nothing to lose), and an event that
    // decides a definite outcome (give-up, user-stop) still lands on the
    // same definite Off it would from a known Connected target.
    assert_eq!(target_after(Target::Unreadable, SessionEvent::GaveUp), Target::Off);
    assert_eq!(target_after(Target::Unreadable, SessionEvent::UserStopped), Target::Off);
    assert_eq!(
        target_after(Target::Unreadable, SessionEvent::ProcessExiting),
        Target::Unreadable
    );
    assert_eq!(
        target_after(Target::Unreadable, SessionEvent::CutoverRestart),
        Target::Unreadable
    );
    assert_eq!(
        target_after(Target::Unreadable, SessionEvent::Blipped),
        Target::Unreadable
    );
}

#[skuld::test]
fn apply_leaves_an_unreadable_target_file_untouched_when_f_declines() {
    // `target_after`'s `ProcessExiting`/`CutoverRestart`/`Blipped` arms pass
    // an `Unreadable` current target straight through — a real, reachable
    // case, not a caller error — so `apply` must not hand that value to
    // `save`, which has no on-disk form for it and would otherwise silently
    // downgrade the file to `Off`, destroying the "not authority to disarm"
    // property `Unreadable` exists for.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path()).unwrap();
    let corrupt: &[u8] = b"not json";
    std::fs::write(tmp.path().join(STATE_FILE_NAME), corrupt).unwrap();

    let next = apply(tmp.path(), None, |current| {
        target_after(current, SessionEvent::ProcessExiting)
    })
    .unwrap();

    assert_eq!(next, Target::Unreadable);
    let on_disk = std::fs::read(tmp.path().join(STATE_FILE_NAME)).unwrap();
    assert_eq!(
        on_disk, corrupt,
        "apply must leave an unreadable target file untouched when f declines to decide, not overwrite it with Off"
    );
}

// A file this release cannot read =====================================================================================

fn backup_of(dir: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    std::fs::read(dir.join(format!("{name}.unreadable.bak"))).ok()
}

#[skuld::test]
fn apply_over_a_corrupt_target_backs_it_up() {
    let tmp = tempfile::tempdir().unwrap();
    let corrupt: &[u8] = b"not json";
    std::fs::write(tmp.path().join(STATE_FILE_NAME), corrupt).unwrap();

    let next = apply(tmp.path(), None, |current| {
        assert_eq!(current, Target::Unreadable);
        Target::Off
    })
    .unwrap();

    assert_eq!(next, Target::Off);
    assert_eq!(load(tmp.path()), Target::Off);
    assert_eq!(backup_of(tmp.path(), STATE_FILE_NAME).as_deref(), Some(corrupt));
}

#[skuld::test]
fn apply_over_a_newer_target_backs_it_up() {
    let tmp = tempfile::tempdir().unwrap();
    let newer: &[u8] = br#"{"version":2,"target":{"state":"off"},"later":true}"#;
    std::fs::write(tmp.path().join(STATE_FILE_NAME), newer).unwrap();

    let next = apply(tmp.path(), None, |_| Target::Off).unwrap();

    assert_eq!(next, Target::Off);
    assert_eq!(backup_of(tmp.path(), STATE_FILE_NAME).as_deref(), Some(newer));
    assert_ne!(
        std::fs::read(tmp.path().join(STATE_FILE_NAME)).unwrap(),
        newer,
        "the newer record must have been replaced"
    );
}

#[skuld::test]
fn apply_with_the_current_value_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    // A compact document, which a rewrite would pretty-print.
    let on_disk: &[u8] = br#"{"version":1,"target":{"state":"off"}}"#;
    std::fs::write(tmp.path().join(STATE_FILE_NAME), on_disk).unwrap();

    let before = target_file(tmp.path()).observe().generation;

    let next = apply(tmp.path(), None, |current| current).unwrap();

    assert_eq!(next, Target::Off);
    assert_eq!(
        std::fs::read(tmp.path().join(STATE_FILE_NAME)).unwrap(),
        on_disk,
        "an unchanged target must not be rewritten"
    );
    assert_eq!(
        target_file(tmp.path()).observe().generation,
        before,
        "an unchanged target must not count as a write attempt"
    );
}

#[skuld::test]
fn apply_over_an_absent_target_with_off_creates_the_file() {
    let tmp = tempfile::tempdir().unwrap();

    let next = apply(tmp.path(), None, |current| current).unwrap();

    assert_eq!(next, Target::Off);
    assert!(
        tmp.path().join(STATE_FILE_NAME).is_file(),
        "an absent file is not the same as a recorded Off"
    );
}

/// `json` with `"extra": 5` added at the top level, as a later release might write it.
fn with_an_unknown_field(json: &[u8]) -> Vec<u8> {
    let mut value: serde_json::Value = serde_json::from_slice(json).unwrap();
    value.as_object_mut().unwrap().insert("extra".into(), 5.into());
    serde_json::to_vec(&value).unwrap()
}

#[skuld::test]
fn a_target_file_with_an_unknown_field_still_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let connected = Target::Connected {
        config: Box::new(test_config()),
    };
    save(tmp.path(), &connected, None).unwrap();
    let path = tmp.path().join(STATE_FILE_NAME);
    std::fs::write(&path, with_an_unknown_field(&std::fs::read(&path).unwrap())).unwrap();

    assert_eq!(load(tmp.path()), connected);
}

#[skuld::test]
fn a_startup_preference_file_with_an_unknown_field_still_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let pref = StartupPreference {
        on_startup: StartupBehavior::AlwaysConnect,
        candidate: Some(Box::new(test_config())),
    };
    save_startup_preference(tmp.path(), &pref, None).unwrap();
    let path = tmp.path().join(STARTUP_PREFERENCE_FILE_NAME);
    std::fs::write(&path, with_an_unknown_field(&std::fs::read(&path).unwrap())).unwrap();

    assert_eq!(load_startup_preference(tmp.path()), pref);
}

#[skuld::test]
fn the_startup_preference_over_a_corrupt_file_is_backed_up() {
    let tmp = tempfile::tempdir().unwrap();
    let corrupt: &[u8] = b"not json";
    std::fs::write(tmp.path().join(STARTUP_PREFERENCE_FILE_NAME), corrupt).unwrap();

    apply_startup_preference(tmp.path(), None, |pref| {
        pref.on_startup = StartupBehavior::AlwaysConnect
    })
    .unwrap();

    assert_eq!(
        load_startup_preference(tmp.path()).on_startup,
        StartupBehavior::AlwaysConnect
    );
    assert_eq!(
        backup_of(tmp.path(), STARTUP_PREFERENCE_FILE_NAME).as_deref(),
        Some(corrupt)
    );
}

// Windows DACL ========================================================================================================

#[cfg(target_os = "windows")]
use crate::test_support::dacl::dacl_sddl;

/// The state directory and the target file hold a `ProxyConfig`, i.e. the
/// shadowsocks password. Under `C:\ProgramData` the inherited ACL grants
/// `BUILTIN\Users` read, so both objects must carry a PROTECTED DACL (which
/// is what drops the inherited ACE) naming only SYSTEM, Administrators and
/// the current token's user.
#[cfg(target_os = "windows")]
#[skuld::test]
fn windows_state_dir_and_files_are_not_readable_by_users() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let target = Target::Connected {
        config: Box::new(test_config()),
    };
    save(&state_dir, &target, None).unwrap();

    let dir_sddl = dacl_sddl(&state_dir);
    let file_sddl = dacl_sddl(&state_dir.join(STATE_FILE_NAME));

    for (what, sddl) in [("state dir", &dir_sddl), ("target file", &file_sddl)] {
        assert!(
            sddl.starts_with("D:P"),
            "{what} DACL is not protected, so C:\\ProgramData's inherited \
             BUILTIN\\Users ACE would survive: {sddl}"
        );
        assert!(
            !sddl.contains("S-1-5-32-545") && !sddl.contains(";BU)"),
            "{what} DACL still grants BUILTIN\\Users: {sddl}"
        );
        let me = util::account::current_user_sid().expect("current token user SID");
        // Windows renders well-known SIDs as SDDL ABBREVIATIONS, so the raw
        // string need not appear even when the ACE is there. Observed on CI:
        // the token user `S-1-5-21-...-500` (the built-in Administrator) comes
        // back as `LA`, in
        // `D:PAI(A;;FA;;;SY)(A;OICIIO;GA;;;SY)...(A;;FA;;;LA)(A;OICIIO;GA;;;LA)`.
        //
        // Every abbreviation below names a principal that ALREADY has access
        // through the list itself (SYSTEM, Administrators) or is an administrator
        // account, so accepting them cannot mask the case this guards: a
        // genuinely non-privileged elevation-mode owner has no abbreviation
        // and must appear verbatim.
        let renders_as_abbreviation = me == "S-1-5-18" // SY, SYSTEM
            || me == "S-1-5-32-544" // BA, BUILTIN\Administrators
            || (me.starts_with("S-1-5-21-") && me.ends_with("-500")); // LA, built-in Administrator
        assert!(
            sddl.contains(&me) || renders_as_abbreviation,
            "{what} DACL does not grant the current user ({me}), which would \
             lock the elevation-mode owner out of their own state dir: {sddl}"
        );
    }
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_save_into_a_private_folder_leaves_what_else_is_in_it_as_it_is() {
    use crate::own_folders::{prepare, FolderKind};
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    prepare(&[(FolderKind::State, &state)], None, false).unwrap();
    let theirs = state.join("notes.txt");
    std::fs::write(&theirs, b"x").unwrap();
    crate::own_folders::own_folders_tests::let_others_in(&theirs);
    let before = dacl_sddl(&theirs);

    save(&state, &Target::Off, None).unwrap();

    assert_eq!(dacl_sddl(&theirs), before);
}

/// An entry of a type Hole does not read makes the look at the folder's list fail.
#[cfg(target_os = "windows")]
#[skuld::test]
fn windows_a_target_is_saved_in_a_folder_whose_access_list_cannot_be_judged() {
    use std::os::windows::fs::OpenOptionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let folder = std::fs::OpenOptions::new()
        .access_mode(0x0006_0000) // READ_CONTROL | WRITE_DAC
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS, for a folder
        .open(tmp.path())
        .unwrap();
    crate::test_support::dacl::set_object_dacl(
        &folder,
        "D:P(A;OICI;FA;;;WD)(OA;;FR;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)",
    );
    let looked =
        util::dir::Dir::open_for_acl(tmp.path(), false).and_then(|dir| crate::own_folders::lets_no_one_else_in(&dir));
    looked.expect_err("the list has an entry that is not read");

    save(tmp.path(), &Target::Off, None).unwrap();

    assert_eq!(load(tmp.path()), Target::Off);
    let list = dacl_sddl(tmp.path());
    assert!(list.starts_with("D:P") && !list.contains(";WD)"), "{list}");
}

/// The on-disk shapes are the same ladder as [`Target`]'s, and unlike
/// `Target` they *do* derive `Serialize` — so a `dump!` on one renders the
/// serde tree and never reaches `ProxyConfig::dump`. They are private to the
/// module, but visibility does not make a secret safe.
///
/// Drives this through `dump!`, not a direct `.dump()` call: a direct call
/// only proves the hand-written `Dump` impl itself redacts, not that the
/// ladder these types are actually rendered through (every real call site
/// uses `dump!`) picks that impl over the `Serialize` derive sitting right
/// behind it.
#[skuld::test]
fn the_persisted_file_shapes_never_carry_the_secrets() {
    let config = Box::new(test_config());
    let rendered = [
        dump::dump!(&TargetFile {
            target: PersistedTarget::Connected { config: config.clone() },
        })
        .to_string(),
        dump::dump!(&PersistedTarget::Connected { config: config.clone() }).to_string(),
        dump::dump!(&StartupPreferenceFile {
            on_startup: hole_common::config::StartupBehavior::default(),
            candidate: Some(config),
        })
        .to_string(),
    ];
    for text in rendered {
        assert!(
            !text.contains("example.invalid"),
            "rendered dump must not carry the configured host in clear, got: {text}"
        );
        assert!(
            !text.contains("super-secret-password"),
            "rendered dump must not carry the password in clear, got: {text}"
        );
    }
}

/// The paired positive. Without it, a `Dump` impl that rendered `Null` for
/// every secret-bearing arm would satisfy the negative above and destroy the
/// diagnostic instead of redacting it — so the assertion has to land on the
/// `Connected` / `Some(candidate)` arms specifically, not just on `Off`.
#[skuld::test]
fn the_persisted_file_shapes_still_carry_their_non_secret_payload() {
    use dump::Dump;
    let config = Box::new(test_config()); // local_port 1080, not a secret
    let yaml = |v: dump::DumpValue| dump::YamlFormatter::default().to_string(&v);

    let text = yaml(
        TargetFile {
            target: PersistedTarget::Connected { config: config.clone() },
        }
        .dump(),
    );
    assert!(text.contains("1080"), "and the config's non-secret fields: {text}");

    let text = yaml(
        StartupPreferenceFile {
            on_startup: hole_common::config::StartupBehavior::AlwaysConnect,
            candidate: Some(config.clone()),
        }
        .dump(),
    );
    assert!(text.contains("always_connect"), "the startup preference: {text}");
    assert!(text.contains("1080"), "and the candidate's non-secret fields: {text}");

    // `PersistedTarget` standalone: the negative above dumps it directly, so
    // its positive has to land directly too — a `Null` for `Connected` would
    // hide inside `TargetFile`'s assertion, which reaches it only nested.
    let text = yaml(PersistedTarget::Connected { config }.dump());
    assert!(
        text.contains("1080"),
        "the connected config's non-secret fields: {text}"
    );
    let text = yaml(PersistedTarget::Off.dump());
    assert!(text.contains("off"), "and `Off` still names itself: {text}");
}

// A symlink among the components of the state directory ===============================================================
//
// The elevated bridge writes here as root while the directory sits under the interactive user's profile,
// so every component of its path is theirs to replace.

#[skuld::test]
fn every_state_file_writer_refuses_a_link_to_a_folder_the_system_owns_and_writes_nothing_there() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = SystemScratch::new();
    let link = tmp.path().join("hole");
    plant_link(scratch.root(), &link);
    let pref = StartupPreference::default();
    let written = [STATE_FILE_NAME, STARTUP_PREFERENCE_FILE_NAME].map(|name| scratch.root().join(name));
    let before = written.clone().map(|path| path.exists());

    // The link itself, and a directory that does not exist below it.
    for state_dir in [link.clone(), link.join(scratch.name()).join("state")] {
        assert!(save(&state_dir, &Target::Off, None).is_err(), "save {state_dir:?}");
        assert!(
            save_startup_preference(&state_dir, &pref, None).is_err(),
            "save_startup_preference {state_dir:?}"
        );
        assert!(apply(&state_dir, None, |_| Target::Off).is_err(), "apply {state_dir:?}");
        assert!(
            apply_startup_preference(&state_dir, None, |_| {}).is_err(),
            "apply_startup_preference {state_dir:?}"
        );
    }

    assert_eq!(
        written.map(|path| path.exists()),
        before,
        "a state file was written in the system's folder"
    );
    assert!(!scratch.path().exists(), "a folder was made in the system's folder");
}

#[skuld::test]
fn the_state_file_writers_write_through_a_users_link_to_the_users_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    user_dir(&real);
    let link = tmp.path().join("hole");
    plant_link(&real, &link);

    save(&link, &Target::Off, None).unwrap();
    save_startup_preference(&link, &StartupPreference::default(), None).unwrap();

    assert!(real.join(STATE_FILE_NAME).is_file());
    assert!(real.join(STARTUP_PREFERENCE_FILE_NAME).is_file());
}

#[skuld::test]
fn a_leftover_temp_file_is_not_kept_when_the_write_fails() {
    // A directory at the final name makes the rename fail after the temp file was written.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join(STATE_FILE_NAME)).unwrap();

    let err = save(tmp.path(), &Target::Off, None).expect_err("a directory is in the way");

    assert!(matches!(err, StoreError::Io(_)), "{err:?}");
    let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|name| name != STATE_FILE_NAME)
        .collect();
    assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
}

/// Every state-file writer: temp file written, owned, permissioned and renamed in a user-owned dir. Each goes through
/// `util::dir::Dir`; any by-path step brings the swap attacks back.
#[skuld::test]
fn the_state_file_writers_never_chown_chmod_or_rename_by_path() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let placement = "bridge/src/state_placement.rs";
    let writers = [
        "bridge/src/settings.rs",
        "bridge/src/target.rs",
        "bridge/src/plugin_state.rs",
        "tun-engine/src/routing/failclosed/boottime_witness.rs",
        "tun-engine/src/routing/failclosed/lockdown_state.rs",
        "tun-engine/src/routing/failclosed/pf_record.rs",
    ];
    // Each of these resolves a path again (or follows it) after the directory was chosen.
    let by_path = [
        "chown_if_some",
        "create_dir_all",
        "NamedTempFile",
        ".persist(",
        "std::fs::set_permissions",
        "set_dacl_from_sddl(",
    ];

    let mut offenders = Vec::new();
    for writer in writers.into_iter().chain([placement]) {
        let text = std::fs::read_to_string(crates.join(writer)).unwrap();
        let code: Vec<(usize, &str)> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim_start().starts_with("//"))
            .collect();
        assert!(
            writer == placement || code.iter().any(|(_, line)| line.contains(".update(")),
            "{writer} no longer writes through the directory handle"
        );
        for (idx, line) in code {
            if let Some(call) = by_path.iter().find(|call| line.contains(**call)) {
                offenders.push(format!("{writer}:{}: {call}", idx + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "a state file is written by path:
  {}",
        offenders.join(
            "
  "
        )
    );
}
