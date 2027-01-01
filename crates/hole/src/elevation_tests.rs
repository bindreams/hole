use hole_common::config::ServerEntry;
use hole_common::protocol::{BridgeRequest, ProxyConfig, SessionSource, TunnelMode};

use crate::handover::{take, Handover, TakeOutcome};

#[skuld::test]
fn encode_request_roundtrips() {
    use base64::Engine;

    let request = BridgeRequest::Start {
        source: SessionSource::Explicit(Box::new(ProxyConfig {
            server: ServerEntry {
                id: "test".into(),
                name: "Test".into(),
                server: "1.2.3.4".into(),
                server_port: 8388,
                method: "aes-256-gcm".into(),
                password: "pw".into(),
                plugin: None,
                plugin_opts: None,
                validation: None,
            },
            local_port: 4073,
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
        })),
        attempt_id: "elev-test".parse().unwrap(),
    };

    let b64 = super::encode_request(&request);
    let decoded_bytes = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&decoded_bytes).unwrap();
    assert_eq!(decoded, request);
}

#[skuld::test]
fn encode_stop_request() {
    use base64::Engine;

    let b64 = super::encode_request(&BridgeRequest::Stop);
    let decoded_bytes = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&decoded_bytes).unwrap();
    assert_eq!(decoded, BridgeRequest::Stop);
}

#[skuld::test]
fn encode_status_request() {
    use base64::Engine;

    let b64 = super::encode_request(&BridgeRequest::Status);
    let decoded_bytes = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&decoded_bytes).unwrap();
    assert_eq!(decoded, BridgeRequest::Status);
}

#[skuld::test]
fn write_request_file_roundtrip() {
    let request = BridgeRequest::Start {
        source: SessionSource::Explicit(Box::new(ProxyConfig {
            server: ServerEntry {
                id: "test".into(),
                name: "Test".into(),
                server: "1.2.3.4".into(),
                server_port: 8388,
                method: "aes-256-gcm".into(),
                password: "secret-password".into(),
                plugin: None,
                plugin_opts: None,
                validation: None,
            },
            local_port: 4073,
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
        })),
        attempt_id: "elev-test".parse().unwrap(),
    };

    let handover = Handover::write(&request).unwrap();
    let parsed: BridgeRequest = serde_json::from_str(&std::fs::read_to_string(handover.path()).unwrap()).unwrap();
    assert_eq!(parsed, request);
}

#[skuld::test]
fn read_request_file_roundtrip() {
    let request = BridgeRequest::Start {
        source: SessionSource::Explicit(Box::new(ProxyConfig {
            server: ServerEntry {
                id: "test".into(),
                name: "Test".into(),
                server: "1.2.3.4".into(),
                server_port: 8388,
                method: "aes-256-gcm".into(),
                password: "secret-password".into(),
                plugin: None,
                plugin_opts: None,
                validation: None,
            },
            local_port: 4073,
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
        })),
        attempt_id: "elev-test".parse().unwrap(),
    };

    let handover = Handover::write(&request).unwrap();
    assert_eq!(take(handover.path()).unwrap(), TakeOutcome::Request(request));
}

/// The file arm of the elevation payload, mirroring `decode_b64_request`'s
/// test: no sink-level backstop is armed yet on this path, so the
/// classification here is the only thing standing between a corrupt request
/// file and the log.
#[skuld::test]
fn read_request_file_never_echoes_the_payload() {
    // Two shapes serde_json quotes back verbatim: a value that is the wrong
    // type (it names the value) and an unknown externally-tagged variant (it
    // names an arbitrary caller-supplied *string*).
    const MISTYPED_PW: &str = "9876543210";
    const SECRET_TAG: &str = "hunter2-SECRET";
    let payloads = [
        format!(
            r#"{{"Start":{{"source":{{"explicit":{{"server":{{"id":"x","name":"x","server":"203.0.113.7","server_port":8388,"method":"aes-256-gcm","password":{MISTYPED_PW}}},"local_port":4073}}}},"attempt_id":"a"}}}}"#
        ),
        format!(r#"{{"{SECRET_TAG}":{{}}}}"#),
    ];
    let secrets = [MISTYPED_PW, SECRET_TAG];

    for (json, secret) in payloads.iter().zip(secrets) {
        // Guard: without it this passes against a serde_json that stopped echoing.
        let raw = serde_json::from_str::<BridgeRequest>(json)
            .expect_err("must not parse")
            .to_string();
        assert!(raw.contains(secret), "guard: serde_json echoes the input: {raw}");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("request.json");
        std::fs::write(&path, json).unwrap();

        let err = take(&path).expect_err("mistyped payload must be rejected");
        assert!(
            !format!("{err:?}").contains(secret),
            "the secret is in the error: {err:?}"
        );
        let err = util::error::chain(&err).map(ToString::to_string).collect::<String>();
        assert!(!err.contains(secret), "the secret reached the CLI message: {err}");
        assert!(
            err.contains("line 1"),
            "position must survive so the message stays actionable: {err}"
        );
    }
}

#[skuld::test]
fn start_attempt_id_survives_request_file_roundtrip() {
    // The attempt id is a STRUCT FIELD, so it round-trips through the elevation
    // re-serialization path. A header minted only in
    // bridge_client would be dropped on the elevated replay — then an elevated
    // Start could never match a pre-arm.
    let request = BridgeRequest::Start {
        source: SessionSource::Explicit(Box::default()),
        attempt_id: "elev-attempt-42".parse().unwrap(),
    };
    let handover = Handover::write(&request).unwrap();
    match take(handover.path()).unwrap() {
        TakeOutcome::Request(BridgeRequest::Start { attempt_id, .. }) => {
            assert_eq!(attempt_id.as_str(), "elev-attempt-42")
        }
        other => panic!("expected Start, got {other:?}"),
    }
}

// Result-file channel =================================================================================================

use super::{read_result_file, write_result_file, ElevatedOutcome};
use hole_common::protocol::{Leftover, StopError};

/// An empty result-file target with its handle closed, mirroring the parent's
/// `write_result_file_target`; the child then writes to it.
fn result_target() -> tempfile::TempPath {
    tempfile::NamedTempFile::new().unwrap().into_temp_path()
}

fn incomplete() -> StopError {
    StopError::Incomplete {
        left: vec![Leftover::Cover],
    }
}

/// What the Disconnect left reaches the app as data, not as text.
#[skuld::test]
fn a_stop_that_left_something_crosses_the_result_file() {
    let answer = Ok(BridgeResponse::StopFailed(incomplete()));
    let target = result_target();
    write_result_file(&target, &classify_elevated_send(&answer)).unwrap();

    let file = read_result_file(&target).ok();

    assert_eq!(
        elevation_result_from(Err(&exit_code_err()), file),
        ElevationResult::StopFailed(incomplete())
    );
}

fn outcome_samples() -> Vec<ElevatedOutcome> {
    use hole_common::protocol::StartError;
    vec![
        ElevatedOutcome::Success,
        ElevatedOutcome::StartFailed {
            error: StartError::NetworkBlocked,
        },
        ElevatedOutcome::StartFailed {
            error: StartError::Exiting,
        },
        ElevatedOutcome::StartFailed {
            error: StartError::Failed { message: "boom".into() },
        },
        ElevatedOutcome::StopFailed { error: incomplete() },
        ElevatedOutcome::ConcurrentStart,
        ElevatedOutcome::ChangeRejected { message: "no".into() },
        ElevatedOutcome::BridgeError {
            message: "invalid cipher method: aes-999".into(),
        },
        ElevatedOutcome::Transport {
            detail: "refused".into(),
        },
        ElevatedOutcome::Withdrawn,
    ]
}

#[skuld::test]
fn result_file_roundtrips_each_variant() {
    for outcome in outcome_samples() {
        let target = result_target();
        let path = target.to_path_buf();
        target.keep().unwrap(); // keep so read (which deletes) can find it
        write_result_file(&path, &outcome).unwrap();
        let parsed = read_result_file(&path).unwrap();
        assert_eq!(parsed, outcome);
    }
}

#[skuld::test]
fn read_result_file_deletes_after_read() {
    let target = result_target();
    let path = target.to_path_buf();
    target.keep().unwrap();
    write_result_file(&path, &ElevatedOutcome::Success).unwrap();
    assert!(path.exists());
    let _ = read_result_file(&path).unwrap();
    assert!(!path.exists(), "result file must be deleted after read");
}

#[skuld::test]
fn read_result_file_missing_is_err() {
    assert!(read_result_file(std::path::Path::new("/tmp/claude/nonexistent-result-file")).is_err());
}

#[skuld::test]
fn read_result_file_empty_is_err() {
    // A created-but-unwritten file must not parse as a valid outcome.
    let target = result_target();
    let path = target.to_path_buf();
    target.keep().unwrap();
    assert!(read_result_file(&path).is_err());
}

#[skuld::test]
fn read_result_file_garbage_is_err() {
    // A partial/garbage write (child killed mid fs::write) must not parse — the
    // parent then falls back to the SetupError axis, never to "denied".
    let target = result_target();
    let path = target.to_path_buf();
    target.keep().unwrap();
    std::fs::write(&path, b"{\"kind\":\"bri").unwrap();
    assert!(read_result_file(&path).is_err());
}

// classify_elevated_send ==============================================================================================

use super::classify_elevated_send;
use crate::bridge_client::ClientError;
use hole_common::protocol::{BridgeResponse, CoverPresence, StartError};

#[skuld::test]
fn classify_ack_is_success() {
    assert_eq!(
        classify_elevated_send(&Ok(BridgeResponse::Ack)),
        ElevatedOutcome::Success
    );
}

#[skuld::test]
fn classify_unexpected_ok_is_success() {
    // Any accepted non-error response (e.g. a Status query via ipc-send) means the
    // bridge honored the request — a success, never a user-facing error.
    let r = Ok(BridgeResponse::Status {
        state: hole_common::protocol::ConnectionState::Connected,
        uptime_secs: 0,
        error: None,
        invalid_filters: Vec::new(),
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    });
    assert_eq!(classify_elevated_send(&r), ElevatedOutcome::Success);
}

#[skuld::test]
fn classify_start_failed_network_blocked_is_typed() {
    let r = Ok(BridgeResponse::StartFailed(StartError::NetworkBlocked));
    assert_eq!(
        classify_elevated_send(&r),
        ElevatedOutcome::StartFailed {
            error: StartError::NetworkBlocked
        }
    );
}

#[skuld::test]
fn classify_a_start_refused_by_an_exit_is_typed() {
    let r = Ok(BridgeResponse::StartFailed(StartError::Exiting));
    assert_eq!(
        classify_elevated_send(&r),
        ElevatedOutcome::StartFailed {
            error: StartError::Exiting
        }
    );
}

#[skuld::test]
fn classify_concurrent_start_is_typed() {
    assert_eq!(
        classify_elevated_send(&Err(ClientError::ConcurrentStart)),
        ElevatedOutcome::ConcurrentStart
    );
    assert_eq!(
        classify_elevated_send(&Err(ClientError::ChangeRejected { message: "no".into() })),
        ElevatedOutcome::ChangeRejected { message: "no".into() }
    );
}

#[skuld::test]
fn classify_bridge_error_carries_raw_message() {
    let r = Ok(BridgeResponse::Error {
        message: "invalid cipher method: aes-999".into(),
    });
    assert_eq!(
        classify_elevated_send(&r),
        ElevatedOutcome::BridgeError {
            message: "invalid cipher method: aes-999".into()
        }
    );
}

#[skuld::test]
fn classify_bridge_cancel_is_success_not_error() {
    // The no-relabel guard: a bridge-side cancel must never become a failure
    // (and thus never a "denied" toast).
    let r = Ok(BridgeResponse::StartFailed(StartError::Cancelled));
    assert_eq!(classify_elevated_send(&r), ElevatedOutcome::Success);
}

#[skuld::test]
fn classify_already_running_is_success() {
    let r = Ok(BridgeResponse::StartFailed(StartError::AlreadyRunning));
    assert_eq!(classify_elevated_send(&r), ElevatedOutcome::Success);
}

#[skuld::test]
fn classify_stop_error_is_bridge_error() {
    // elevate_and_confirm is reachable from a Stop too; a generic Stop error is a
    // real bridge error (the Other arm), surfaced to the user.
    let r = Ok(BridgeResponse::Error {
        message: "teardown failed".into(),
    });
    assert_eq!(
        classify_elevated_send(&r),
        ElevatedOutcome::BridgeError {
            message: "teardown failed".into()
        }
    );
}

#[skuld::test]
fn classify_transport_err_is_transport() {
    let r: Result<BridgeResponse, ClientError> = Err(ClientError::Connection(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "refused",
    )));
    match classify_elevated_send(&r) {
        ElevatedOutcome::Transport { detail } => assert!(detail.contains("refused"), "got {detail}"),
        other => panic!("expected Transport, got {other:?}"),
    }
}

// elevation_result_from ===============================================================================================

use super::{elevation_result_from, ElevationResult};
use crate::setup::SetupError;

fn exit_code_err() -> SetupError {
    SetupError::ExitCode {
        code: 1,
        output: String::new(),
        log_path: None,
    }
}

#[skuld::test]
fn elevation_result_cancelled_from_setup_cancelled() {
    assert_eq!(
        elevation_result_from(Err(&SetupError::Cancelled), None),
        ElevationResult::Cancelled
    );
}

#[skuld::test]
fn elevation_result_launch_failure_on_exitcode_without_file() {
    assert_eq!(
        elevation_result_from(Err(&exit_code_err()), None),
        ElevationResult::LaunchFailure
    );
}

#[skuld::test]
fn elevation_result_bridge_error_overrides_exit_code() {
    // THE BUG: child exited 1 but the file says why — the file wins.
    let file = Some(ElevatedOutcome::BridgeError {
        message: "bad config".into(),
    });
    assert_eq!(
        elevation_result_from(Err(&exit_code_err()), file),
        ElevationResult::BridgeError("bad config".into())
    );
}

#[skuld::test]
fn elevation_result_transport_overrides_exit_code() {
    let file = Some(ElevatedOutcome::Transport {
        detail: "refused".into(),
    });
    assert_eq!(
        elevation_result_from(Err(&exit_code_err()), file),
        ElevationResult::Transport("refused".into())
    );
}

#[skuld::test]
fn elevation_result_success_from_ok_and_file() {
    assert_eq!(
        elevation_result_from(Ok(()), Some(ElevatedOutcome::Success)),
        ElevationResult::Success
    );
}

#[skuld::test]
fn elevation_result_success_from_ok_without_file() {
    // Exit 0 means the send succeeded even if the file is unreadable.
    assert_eq!(elevation_result_from(Ok(()), None), ElevationResult::Success);
}

#[skuld::test]
fn elevation_result_launch_failure_on_io_error() {
    let e = SetupError::Io(std::io::Error::other("spawn failed"));
    assert_eq!(elevation_result_from(Err(&e), None), ElevationResult::LaunchFailure);
}

/// A grant that failed before it is still told.
#[skuld::test]
fn a_request_taken_back_from_the_helper_is_withdrawn_and_no_failure() {
    let withdrawn = || Some(ElevatedOutcome::Withdrawn);
    assert_eq!(elevation_result_from(Ok(()), withdrawn()), ElevationResult::Withdrawn);
    assert_eq!(
        elevation_result_from(Err(&exit_code_err()), withdrawn()),
        ElevationResult::GrantFailed
    );
}

/// A helper that ran is not said to have failed to start.
#[skuld::test]
fn a_grant_alone_tells_a_helper_that_failed_from_one_that_did_not_start() {
    let not_started = SetupError::Io(std::io::Error::other("no such file"));
    let cases = [
        (Ok(()), ElevationResult::Success),
        (Err(&exit_code_err()), ElevationResult::GrantFailed),
        (Err(&SetupError::Cancelled), ElevationResult::Cancelled),
        (Err(&not_started), ElevationResult::LaunchFailure),
    ];
    for (run, result) in cases {
        assert_eq!(super::grant_result_from(run), result, "{run:?}");
    }
}

// What an Unblock leaves of an elevated request =======================================================================

use super::{elevate, ElevatedRun, ElevationRequest};
use crate::asked::asked_tests::{ask_as, names, Task};
use crate::asked::{Ask, Asks};
use crate::questions::Questions;
use crate::state::state_tests::test_start;
use std::sync::{Arc, Mutex};

/// An [`ElevatedRun`] with the request that was left for it.
#[derive(Debug, PartialEq)]
enum Ran {
    Send(BridgeRequest),
    GrantAndSend(BridgeRequest),
    Grant,
}

impl Ran {
    fn of(run: &ElevatedRun) -> Self {
        let request = |left: &Handover| serde_json::from_slice(&std::fs::read(left.path()).unwrap()).unwrap();
        match run {
            ElevatedRun::Send(left) => Self::Send(request(left)),
            ElevatedRun::GrantAndSend(left) => Self::GrantAndSend(request(left)),
            ElevatedRun::Grant => Self::Grant,
        }
    }
}

/// The file that the helper of `run` takes its request from.
fn left_for(run: &ElevatedRun) -> &std::path::Path {
    match run {
        ElevatedRun::Send(left) | ElevatedRun::GrantAndSend(left) => left.path(),
        ElevatedRun::Grant => panic!("it sends nothing"),
    }
}

/// What became of an elevated Connect.
#[derive(Debug, PartialEq)]
struct Elevation {
    dialog_shown: bool,
    ran: Vec<Ran>,
    result: ElevationResult,
}

/// Elevates a Connect asked for now. `before` happens before that, and `meanwhile` while the dialog is open. The person
/// answers it with `grant`; `None` is a person who has answered it before. The helper ends with `ended`.
async fn elevated(
    grant: Option<bool>,
    before: impl FnOnce(&Asks),
    meanwhile: impl FnOnce(&Asks) + Send + 'static,
    ended: ElevationResult,
) -> Elevation {
    let asks = Asks::default();
    let mut asked = ask_as(&asks, Ask::Connect, "x");
    before(&asks);
    let dialog_shown = Arc::new(Mutex::new(false));
    let ran = Arc::new(Mutex::new(Vec::new()));
    let explain = {
        let (asks, dialog_shown) = (asks.clone(), Arc::clone(&dialog_shown));
        move || {
            let Some(grant) = grant else { return false };
            *dialog_shown.lock().unwrap() = true;
            meanwhile(&asks);
            grant
        }
    };
    let start = {
        let ran = Arc::clone(&ran);
        move |run: ElevatedRun| {
            ran.lock().unwrap().push(Ran::of(&run));
            std::future::ready(ended)
        }
    };
    let request = ElevationRequest::Asked(&mut asked);
    let result = elevate(&Questions::default(), request, explain, start).await;
    let (dialog_shown, ran) = (*dialog_shown.lock().unwrap(), std::mem::take(&mut *ran.lock().unwrap()));
    Elevation {
        dialog_shown,
        ran,
        result,
    }
}

fn unblock(asks: &Asks) {
    let _unsent = asks.ask_unblock();
}

fn cancel(asks: &Asks) {
    asks.cancel(&"x".parse().unwrap());
}

fn nothing(_: &Asks) {}

#[skuld::test]
async fn an_elevated_connect_grants_access_as_the_person_answered() {
    let cases = [
        (None, Ran::Send(test_start())),
        (Some(false), Ran::Send(test_start())),
        (Some(true), Ran::GrantAndSend(test_start())),
    ];
    for (grant, run) in cases {
        let expected = Elevation {
            dialog_shown: grant.is_some(),
            ran: vec![run],
            result: ElevationResult::Success,
        };
        assert_eq!(
            elevated(grant, nothing, nothing, ElevationResult::Success).await,
            expected,
            "{grant:?}"
        );
    }
}

/// An unasked question is not recorded as answered, so the next Connect asks it.
#[skuld::test]
async fn a_connect_withdrawn_before_the_dialog_asks_nothing_and_runs_nothing() {
    for grant in [None, Some(false), Some(true)] {
        let expected = Elevation {
            dialog_shown: false,
            ran: vec![],
            result: ElevationResult::Withdrawn,
        };
        for withdraw in [unblock, cancel] {
            assert_eq!(
                elevated(grant, withdraw, nothing, ElevationResult::Success).await,
                expected,
                "{grant:?}"
            );
        }
    }
}

/// "Yes" is not asked for again, so it is carried out, and a failure to do so is told.
#[skuld::test]
async fn a_yes_to_permanent_access_is_carried_out_though_the_connect_was_withdrawn() {
    let cases = [
        (ElevationResult::Success, ElevationResult::Withdrawn),
        (ElevationResult::Cancelled, ElevationResult::Cancelled),
        (ElevationResult::GrantFailed, ElevationResult::GrantFailed),
        (ElevationResult::LaunchFailure, ElevationResult::LaunchFailure),
    ];
    for (ended, result) in cases {
        let expected = Elevation {
            dialog_shown: true,
            ran: vec![Ran::Grant],
            result,
        };
        for withdraw in [unblock, cancel] {
            assert_eq!(elevated(Some(true), nothing, withdraw, ended.clone()).await, expected);
        }
    }
}

#[skuld::test]
async fn a_no_to_permanent_access_runs_nothing_for_a_withdrawn_connect() {
    let expected = Elevation {
        dialog_shown: true,
        ran: vec![],
        result: ElevationResult::Withdrawn,
    };
    for withdraw in [unblock, cancel] {
        assert_eq!(
            elevated(Some(false), nothing, withdraw, ElevationResult::Success).await,
            expected
        );
    }
}

/// What the person does while the administrator prompt is open takes the Connect back: the helper finds nothing to send,
/// whatever it is told afterwards, and no message follows.
#[skuld::test]
async fn a_connect_in_an_open_administrator_prompt_is_taken_back() {
    type TakeBack = fn(&Asks);
    let ways: [(&str, TakeBack); 3] = [
        ("an Unblock", unblock),
        ("a Cancel", cancel),
        ("an Exit", |asks| {
            let let_out = asks.begin_exit(|| {}).unwrap();
            assert!(let_out.is_empty(), "the bridge is not told of it: {let_out:?}");
        }),
    ];
    for (way, take_back) in ways {
        for grant in [None, Some(true)] {
            // The person lets the helper run, or declines.
            for allowed in [true, false] {
                let case = format!("{way}, grant: {grant:?}, allowed: {allowed}");
                let asks = Asks::default();
                let mut asked = ask_as(&asks, Ask::Connect, "x");
                let clicks = asks.clone();
                let start = move |run: ElevatedRun| {
                    take_back(&clicks);
                    let ended = if allowed {
                        assert_eq!(take(left_for(&run)).unwrap(), TakeOutcome::NotThere);
                        ElevationResult::Withdrawn
                    } else {
                        ElevationResult::Cancelled
                    };
                    std::future::ready(ended)
                };
                let request = ElevationRequest::Asked(&mut asked);
                let explain = move || grant.unwrap_or(false);
                let result = elevate(&Questions::default(), request, explain, start).await;
                drop(asked);
                assert_eq!(result, ElevationResult::Withdrawn, "{case}");
                assert!(names(&asks).is_empty(), "{case}");
            }
        }
    }
}

/// The helper has the request: the bridge is told its id.
#[skuld::test]
async fn a_connect_that_the_helper_has_is_named_to_the_bridge() {
    use crate::asked::CancelOutcome;
    type TakeBack = fn(&Asks);
    let ways: [(&str, TakeBack); 3] = [
        ("an Unblock", |asks| assert_eq!(names(asks), ["x"])),
        ("a Cancel", |asks| {
            assert_eq!(asks.cancel(&"x".parse().unwrap()), CancelOutcome::TellBridge)
        }),
        ("an Exit", |asks| assert_eq!(asks.begin_exit(|| {}).unwrap().len(), 1)),
    ];
    for (way, take_back) in ways {
        let asks = Asks::default();
        let mut asked = ask_as(&asks, Ask::Connect, "x");
        let clicks = asks.clone();
        let start = move |run: ElevatedRun| {
            assert_eq!(take(left_for(&run)).unwrap(), TakeOutcome::Request(test_start()));
            take_back(&clicks);
            std::future::ready(ElevationResult::Success)
        };
        let request = ElevationRequest::Asked(&mut asked);
        let result = elevate(&Questions::default(), request, || false, start).await;
        assert_eq!(result, ElevationResult::Success, "{way}");
        assert!(asked.is_withdrawn(), "{way}");
    }
}

/// An Exit takes a change of the settings back while the prompt is open, and waits for one that the helper has.
#[skuld::test]
async fn an_exit_takes_a_change_back_unless_the_helper_has_it() {
    use hole_common::protocol::PlainRequest;
    use hole_common::settings::SettingsChange;
    for helper_first in [true, false] {
        let asks = Asks::default();
        let asked = Arc::new(asks.ask_change(crate::asked::Change::Settings, None));
        asked.asks_the_person().unwrap();
        let change = SettingsChange::SetProxyHttp(true);
        let sent = PlainRequest::ChangeSettings(change.clone()).into();
        let request = ElevationRequest::Change(Arc::clone(&asked), change);
        let (clicks, change) = (asks.clone(), Arc::clone(&asked));
        let start = move |run: ElevatedRun| {
            let (asks, asked) = (&clicks, &change);
            let begin_exit = || assert!(asks.begin_exit(|| {}).unwrap().is_empty());
            if !helper_first {
                begin_exit();
            }
            let taken = take(left_for(&run)).unwrap();
            let expected = match helper_first {
                true => TakeOutcome::Request(sent),
                false => TakeOutcome::NotThere,
            };
            assert_eq!(taken, expected);
            if helper_first {
                begin_exit();
            }
            assert_eq!(asked.is_withdrawn(), !helper_first);
            let mut exit = Task::spawn(async { asks.exit_ended(|| "given up", || "goes").await.0 });
            assert_eq!(exit.poll().is_pending(), helper_first, "it waits only for the helper");
            std::future::ready(if helper_first {
                ElevationResult::Success
            } else {
                ElevationResult::Withdrawn
            })
        };
        let result = elevate(&Questions::default(), request, || false, start).await;
        let expected = if helper_first {
            (ElevationResult::Success, Ok(()))
        } else {
            (ElevationResult::Withdrawn, Err(crate::asked::Withdrawn))
        };
        assert_eq!((result, asked.answered()), expected);
    }
}

/// Something else took the file, so nothing was sent and nobody meant that.
#[skuld::test]
async fn a_request_that_vanished_is_a_failure() {
    use hole_common::protocol::PlainRequest;
    let asks = Asks::default();
    let mut asked = ask_as(&asks, Ask::Connect, "x");
    let plain = ElevationRequest::Plain(Box::new(PlainRequest::Stop));
    for request in [ElevationRequest::Asked(&mut asked), plain] {
        let name = format!("{request:?}");
        let ended = |_| std::future::ready(ElevationResult::Withdrawn);
        let result = elevate(&Questions::default(), request, || false, ended).await;
        assert_eq!(result, ElevationResult::LaunchFailure, "{name}");
    }
}

/// Whether an Unblock clicked while the helper has the Connect, and one clicked after it ended, names it.
#[skuld::test]
async fn an_unblock_names_a_connect_the_helper_may_still_deliver() {
    use hole_common::protocol::{StartError, StopError};
    let failed = || "boom".to_owned();
    let cases = [
        (ElevationResult::Success, false),
        (ElevationResult::StartFailed(StartError::NetworkBlocked), false),
        (
            ElevationResult::StopFailed(StopError::Failed { message: failed() }),
            false,
        ),
        (ElevationResult::ConcurrentStart, false),
        (ElevationResult::BridgeError(failed()), false),
        (ElevationResult::Transport(failed()), true),
        (ElevationResult::LaunchFailure, true),
    ];
    for (ended, still_named) in cases {
        let asks = Asks::default();
        let mut asked = ask_as(&asks, Ask::Connect, "x");
        let (clicks, end) = (asks.clone(), ended.clone());
        let start = move |run: ElevatedRun| {
            assert!(matches!(take(left_for(&run)).unwrap(), TakeOutcome::Request(_)));
            assert_eq!(names(&clicks), ["x"], "while it runs");
            std::future::ready(end)
        };
        let request = ElevationRequest::Asked(&mut asked);
        let result = elevate(&Questions::default(), request, || false, start).await;
        drop(asked);
        assert_eq!(result, ended);
        assert_eq!(!names(&asks).is_empty(), still_named, "{ended:?}");
    }
}

#[skuld::test]
async fn an_elevated_disconnect_is_sent_past_an_unblock() {
    use hole_common::protocol::PlainRequest;
    for (grant, run) in [
        (false, Ran::Send(BridgeRequest::Stop)),
        (true, Ran::GrantAndSend(BridgeRequest::Stop)),
    ] {
        let (ran_tx, ran) = std::sync::mpsc::channel();
        let request = ElevationRequest::Plain(Box::new(PlainRequest::Stop));
        let start = move |run: ElevatedRun| {
            ran_tx.send(Ran::of(&run)).unwrap();
            std::future::ready(ElevationResult::Success)
        };
        let result = elevate(&Questions::default(), request, move || grant, start).await;
        assert_eq!((result, ran.iter().collect()), (ElevationResult::Success, vec![run]));
    }
}

// The turn of an administrator prompt =================================================================================

/// The requests that an administrator can be asked to send.
fn each_request(asks: &Asks) -> [(&'static str, ElevationRequest<'static>); 3] {
    use hole_common::protocol::PlainRequest;
    use hole_common::settings::SettingsChange;
    let connect = Box::leak(Box::new(asks.ask(Ask::Connect)));
    let change = Arc::new(asks.ask_change(crate::asked::Change::Settings, None));
    [
        ("a Connect", ElevationRequest::Asked(connect)),
        ("a Disconnect", ElevationRequest::Plain(Box::new(PlainRequest::Stop))),
        (
            "a change",
            ElevationRequest::Change(change, SettingsChange::SetProxyHttp(true)),
        ),
    ]
}

/// The question on the screen may be the last one of a request that an Exit took back. The dialog and the prompt follow
/// each other, and the next question comes after both.
#[skuld::test]
async fn an_administrator_is_asked_once_the_question_before_has_left_the_screen() {
    let asks = Asks::default();
    for (name, request) in each_request(&asks) {
        let questions = Arc::new(Questions::default());
        let on_screen = questions.turn().await;
        let shown = Arc::new(Mutex::new(Vec::new()));
        let next = Arc::new(Mutex::new(None));
        let explain = {
            let (questions, shown, next) = (Arc::clone(&questions), Arc::clone(&shown), Arc::clone(&next));
            move || {
                let mut waits = Task::spawn(async move { drop(questions.turn().await) });
                shown.lock().unwrap().push(("dialog", waits.poll().is_pending()));
                *next.lock().unwrap() = Some(waits);
                false
            }
        };
        let start = {
            let (shown, next) = (Arc::clone(&shown), Arc::clone(&next));
            move |_: ElevatedRun| {
                let waits = next.lock().unwrap().as_mut().unwrap().poll().is_pending();
                shown.lock().unwrap().push(("prompt", waits));
                std::future::ready(ElevationResult::Cancelled)
            }
        };
        let mut elevated = Task::spawn(elevate(&questions, request, explain, start));
        assert!(elevated.poll().is_pending());
        assert!(shown.lock().unwrap().is_empty(), "{name}");

        drop(on_screen);
        assert!(elevated.is_woken(), "{name}");
        assert_eq!(elevated.into_future().await, ElevationResult::Cancelled, "{name}");

        assert_eq!(*shown.lock().unwrap(), [("dialog", true), ("prompt", true)], "{name}");
        assert!(next.lock().unwrap().as_mut().unwrap().poll().is_ready(), "{name}");
    }
}

/// The helper waits for a bridge that is still connecting, or that hangs.
#[skuld::test]
async fn the_next_administrator_prompt_opens_while_the_helper_before_it_runs() {
    let asks = Asks::default();
    for (name, request) in each_request(&asks) {
        let questions = Questions::default();
        let (runs, running) = tokio::sync::oneshot::channel();
        let (answer, answered) = tokio::sync::oneshot::channel();
        let start = |_: ElevatedRun| async {
            runs.send(()).unwrap();
            answered.await.unwrap()
        };
        let mut elevated = Box::pin(elevate(&questions, request, || false, start));
        tokio::select! {
            ended = elevated.as_mut() => panic!("{name}: it ended by itself: {ended:?}"),
            runs = running => runs.unwrap(),
        }

        let next = Task::spawn(questions.turn()).poll();
        assert!(next.is_ready(), "{name}: the next question waits for the bridge");
        drop(next);

        answer.send(ElevationResult::Success).unwrap();
        assert_eq!(elevated.await, ElevationResult::Success, "{name}");
    }
}
