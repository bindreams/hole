use hole_common::config::ServerEntry;
use hole_common::protocol::{BridgeRequest, ProxyConfig, SessionSource, TunnelMode};

use crate::handover::{take, Handover, TakeOutcome};

/// A run whose answer names no edition of the public status.
pub(crate) fn with_reply<R>(reply: R) -> ElevationResult<R> {
    ElevationResult::Answered {
        reply,
        superseded: Vec::new(),
    }
}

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

    let b64 = super::encode_request(&BridgeRequest::Stop { supersedes: Vec::new() });
    let decoded_bytes = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&decoded_bytes).unwrap();
    assert_eq!(decoded, BridgeRequest::Stop { supersedes: Vec::new() });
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

// How a run ended =====================================================================================================

use super::{grant_result_from, send_result_from, HelperEnd};
use std::io;

fn failure(kind: SendFailureKind) -> SendFailure {
    SendFailure {
        kind,
        detail: "why".into(),
    }
}

/// The helper tells what it did, whatever its exit code, or though that is not known. Its silence is no success: it may have sent the request.
#[skuld::test]
fn a_run_ends_as_its_helper_reports() {
    use HelperEnd::{Declined, Failed, NotStarted, Succeeded, Unknown};
    fn named() -> Vec<hole_common::edition::Edition> {
        vec!["a".parse().unwrap(), "b".parse().unwrap()]
    }
    let answered = || {
        Ok(Report::Answered {
            reply: StopReply::Stopped,
            superseded: named(),
        })
    };
    let stopped = || ElevationResult::Answered {
        reply: StopReply::Stopped,
        superseded: named(),
    };
    let failed = || Ok(Report::Failed(failure(SendFailureKind::Unanswered)));
    let withdrawn = || Ok(Report::Withdrawn);
    let unreadable = || Err(io::Error::other("no report"));
    let told = ElevationResult::Failed(failure(SendFailureKind::Unanswered));
    type Left = fn() -> io::Result<Report<StopReply>>;
    let cases: [(_, Left, _); 14] = [
        (Succeeded, answered, stopped()),
        (Failed, answered, stopped()),
        (Succeeded, failed, told.clone()),
        (Failed, failed, told),
        (Succeeded, withdrawn, ElevationResult::Withdrawn),
        (Failed, withdrawn, ElevationResult::GrantFailed),
        (Succeeded, unreadable, ElevationResult::Silent),
        (Failed, unreadable, ElevationResult::Silent),
        (Unknown, answered, stopped()),
        (
            Unknown,
            failed,
            ElevationResult::Failed(failure(SendFailureKind::Unanswered)),
        ),
        (Unknown, withdrawn, ElevationResult::Withdrawn),
        (Unknown, unreadable, ElevationResult::Silent),
        (Declined, unreadable, ElevationResult::Cancelled),
        (NotStarted, unreadable, ElevationResult::LaunchFailure),
    ];
    for (end, report, expected) in cases {
        let mut result = None;
        let log = garter::tracing_test::captured(|| result = Some(send_result_from(end, report)));
        assert_eq!(
            log.contains("no report"),
            expected == ElevationResult::Silent,
            "{end:?}: {log}"
        );
        assert_eq!(result, Some(expected), "{end:?}");
    }
}

/// A helper that ran is not said to have failed to start.
#[skuld::test]
fn a_grant_alone_tells_a_helper_that_failed_from_one_that_did_not_start() {
    let cases = [
        (HelperEnd::Succeeded, ElevationResult::Withdrawn),
        (HelperEnd::Failed, ElevationResult::GrantFailed),
        (HelperEnd::Unknown, ElevationResult::Silent),
        (HelperEnd::Declined, ElevationResult::Cancelled),
        (HelperEnd::NotStarted, ElevationResult::LaunchFailure),
    ];
    for (end, result) in cases {
        assert_eq!(grant_result_from::<StopReply>(end), result, "{end:?}");
    }
}

/// Only one that was not started can have sent nothing.
#[skuld::test]
async fn a_helper_that_was_started_and_cannot_be_waited_for_is_not_said_to_be_unstarted() {
    use setup::SetupError;
    let io = || SetupError::Io(io::Error::other("no handle"));
    let exit_code = || SetupError::ExitCode {
        code: 1,
        output: String::new(),
        log_path: None,
    };
    type Step = Result<(), fn() -> SetupError>;
    let cases: [(Step, Step, HelperEnd); 6] = [
        (Ok(()), Ok(()), HelperEnd::Succeeded),
        (Ok(()), Err(exit_code), HelperEnd::Failed),
        (Ok(()), Err(io), HelperEnd::Unknown),
        (Ok(()), Err(|| SetupError::Cancelled), HelperEnd::Declined),
        (Err(io), Ok(()), HelperEnd::NotStarted),
        (Err(|| SetupError::Cancelled), Ok(()), HelperEnd::Declined),
    ];
    for (row, (started, waited, end)) in cases.into_iter().enumerate() {
        let ended = helper_ended(started.map_err(|e| e()), move |()| waited.map_err(|e| e())).await;
        assert_eq!(ended, end, "row {row}");
    }
}

/// Windows can start the helper and give no handle to it.
#[cfg(target_os = "windows")]
#[skuld::test]
async fn a_helper_without_a_handle_has_an_unknown_end() {
    // SAFETY: no handle.
    let child = unsafe { setup::ElevatedChild::owning(windows::Win32::Foundation::HANDLE::default()) };
    assert_eq!(
        helper_ended(Ok(child), setup::ElevatedChild::wait).await,
        HelperEnd::Unknown
    );
}

// What an Unblock leaves of an elevated request =======================================================================

use super::*;
use crate::asked::asked_tests::{ask_as, names, Task};
use crate::asked::{Ask, AskedDisconnect, Asks};
use crate::state::state_tests::test_start;
use std::sync::Mutex;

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
    result: ElevationResult<StartReply>,
}

/// Elevates a Connect asked for now. `before` happens before that, and `meanwhile` while the dialog is open. The person
/// answers it with `grant`; `None` is a person who has answered it before. The helper ends with `ended`.
async fn elevated(
    grant: Option<bool>,
    before: impl FnOnce(&Asks),
    meanwhile: impl FnOnce(&Asks) + Send + 'static,
    ended: ElevationResult<StartReply>,
) -> Elevation {
    let asks = Asks::default();
    let asked = ask_as(&asks, Ask::Connect, "x");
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
    let request = ElevatedStart(&asked);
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

fn disconnect(asks: &Asks) {
    let _unsent = asks.ask_disconnect();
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
            result: with_reply(StartReply::Started),
        };
        assert_eq!(
            elevated(grant, nothing, nothing, with_reply(StartReply::Started)).await,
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
        for withdraw in [unblock, disconnect] {
            assert_eq!(
                elevated(grant, withdraw, nothing, with_reply(StartReply::Started)).await,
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
        (ElevationResult::Withdrawn, ElevationResult::Withdrawn),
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
        for withdraw in [unblock, disconnect] {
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
    for withdraw in [unblock, disconnect] {
        assert_eq!(
            elevated(Some(false), nothing, withdraw, with_reply(StartReply::Started)).await,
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
        ("a Disconnect", disconnect),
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
                let asked = ask_as(&asks, Ask::Connect, "x");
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
                let request = ElevatedStart(&asked);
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
    use crate::asked::AskedDisconnect;
    type TakeBack = fn(&Asks);
    let ways: [(&str, TakeBack); 3] = [
        ("an Unblock", |asks| assert_eq!(names(asks), ["x"])),
        ("a Disconnect", |asks| match asks.ask_disconnect() {
            AskedDisconnect::Sent(open) => assert_eq!(open.let_out(), ["x".parse().unwrap()]),
            other => panic!("{other:?}"),
        }),
        ("an Exit", |asks| assert_eq!(asks.begin_exit(|| {}).unwrap().len(), 1)),
    ];
    for (way, take_back) in ways {
        let asks = Asks::default();
        let asked = ask_as(&asks, Ask::Connect, "x");
        let clicks = asks.clone();
        let start = move |run: ElevatedRun| {
            assert_eq!(take(left_for(&run)).unwrap(), TakeOutcome::Request(test_start()));
            take_back(&clicks);
            std::future::ready(with_reply(StartReply::Started))
        };
        let request = ElevatedStart(&asked);
        let result = elevate(&Questions::default(), request, || false, start).await;
        assert_eq!(result, with_reply(StartReply::Started), "{way}");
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
        let request = ElevatedChange(Arc::clone(&asked), change);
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
                with_reply(ChangeReply::Kept)
            } else {
                ElevationResult::Withdrawn
            })
        };
        let result = elevate(&Questions::default(), request, || false, start).await;
        let expected = if helper_first {
            (with_reply(ChangeReply::Kept), Ok(()))
        } else {
            (ElevationResult::Withdrawn, Err(crate::asked::Withdrawn))
        };
        assert_eq!((result, asked.answered()), expected);
    }
}

/// Something else took the file, so nothing was sent and nobody meant that.
#[skuld::test]
async fn a_request_that_vanished_is_a_failure() {
    async fn vanished<Q: ElevationRequest>(request: Q) -> Option<SendFailureKind> {
        let ended = |_| std::future::ready(ElevationResult::Withdrawn);
        match elevate(&Questions::default(), request, || false, ended).await {
            ElevationResult::Failed(failure) => Some(failure.kind),
            _ => None,
        }
    }
    let asks = Asks::default();
    let asked = ask_as(&asks, Ask::Connect, "x");
    assert_eq!(vanished(ElevatedStart(&asked)).await, Some(SendFailureKind::NotSent));
    assert_eq!(
        vanished(ElevatedStop(&a_disconnect(&asks))).await,
        Some(SendFailureKind::NotSent)
    );
}

/// Whether an Unblock clicked while the helper has the Connect, and one clicked after it ended, names it.
#[skuld::test]
async fn an_unblock_names_a_connect_the_helper_may_still_deliver() {
    use hole_common::protocol::StartError;
    let cases = [
        (with_reply(StartReply::Started), false),
        (
            with_reply(StartReply::Error(StartError::NetworkBlocked.not_tried_again())),
            false,
        ),
        (with_reply(StartReply::Concurrent), false),
        (ElevationResult::Failed(failure(SendFailureKind::NotReached)), false),
        (ElevationResult::Failed(failure(SendFailureKind::NotSent)), false),
        (ElevationResult::Failed(failure(SendFailureKind::Unanswered)), true),
        (ElevationResult::Failed(failure(SendFailureKind::UnusableAnswer)), false),
        (ElevationResult::Silent, true),
        (ElevationResult::LaunchFailure, false),
    ];
    for (ended, still_named) in cases {
        let asks = Asks::default();
        let asked = ask_as(&asks, Ask::Connect, "x");
        let (clicks, end) = (asks.clone(), ended.clone());
        let start = move |run: ElevatedRun| {
            assert!(matches!(take(left_for(&run)).unwrap(), TakeOutcome::Request(_)));
            assert_eq!(names(&clicks), ["x"], "while it runs");
            std::future::ready(end)
        };
        let request = ElevatedStart(&asked);
        let result = elevate(&Questions::default(), request, || false, start).await;
        drop(asked);
        assert_eq!(result, ended);
        assert_eq!(!names(&asks).is_empty(), still_named, "{ended:?}");
    }
}

/// It takes back the Connect that the bridge may still get.
#[skuld::test]
async fn an_elevated_disconnect_names_the_connect_before_it() {
    let stop = || BridgeRequest::Stop {
        supersedes: vec!["x".parse().unwrap()],
    };
    for (grant, run) in [(false, Ran::Send(stop())), (true, Ran::GrantAndSend(stop()))] {
        let asks = Asks::default();
        let mut connect = ask_as(&asks, Ask::Connect, "x");
        connect.let_out().unwrap();
        let open = a_disconnect(&asks);
        let (ran_tx, ran) = std::sync::mpsc::channel();
        let start = move |run: ElevatedRun| {
            ran_tx.send(Ran::of(&run)).unwrap();
            std::future::ready(with_reply(StopReply::Stopped))
        };
        let result = elevate(&Questions::default(), ElevatedStop(&open), move || grant, start).await;
        assert_eq!(
            (result, ran.iter().collect()),
            (with_reply(StopReply::Stopped), vec![run])
        );
    }
}

// The turn of an administrator prompt =================================================================================

/// The question on the screen may be the last one of a request that an Exit took back. The dialog and the prompt follow
/// each other, and the next question comes after both.
#[skuld::test]
async fn an_administrator_is_asked_once_the_question_before_has_left_the_screen() {
    async fn asked_in_turn<Q: ElevationRequest>(request: Q)
    where
        Q::Reply: std::fmt::Debug + PartialEq,
    {
        let name = format!("{request:?}");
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
    let asks = Asks::default();
    asked_in_turn(ElevatedStart(&asks.ask(Ask::Connect))).await;
    asked_in_turn(ElevatedStop(&a_disconnect(&asks))).await;
    asked_in_turn(a_change(&asks)).await;
}

/// The helper waits for a bridge that is still connecting, or that hangs.
#[skuld::test]
async fn the_next_administrator_prompt_opens_while_the_helper_before_it_runs() {
    async fn lets_the_next_open<Q: ElevationRequest>(request: Q, reply: Q::Reply)
    where
        Q::Reply: std::fmt::Debug + Clone + PartialEq,
    {
        let name = format!("{request:?}");
        let questions = Questions::default();
        let (runs, running) = tokio::sync::oneshot::channel();
        let (answer, answered) = tokio::sync::oneshot::channel();
        let start = |_: ElevatedRun| async {
            runs.send(()).unwrap();
            with_reply(answered.await.unwrap())
        };
        let mut elevated = Box::pin(elevate(&questions, request, || false, start));
        tokio::select! {
            ended = elevated.as_mut() => panic!("{name}: it ended by itself: {ended:?}"),
            runs = running => runs.unwrap(),
        }

        let next = Task::spawn(questions.turn()).poll();
        assert!(next.is_ready(), "{name}: the next question waits for the bridge");
        drop(next);

        answer.send(reply.clone()).unwrap();
        assert_eq!(elevated.await, with_reply(reply), "{name}");
    }
    let asks = Asks::default();
    lets_the_next_open(ElevatedStart(&asks.ask(Ask::Connect)), StartReply::Started).await;
    lets_the_next_open(ElevatedStop(&a_disconnect(&asks)), StopReply::Stopped).await;
    lets_the_next_open(a_change(&asks), ChangeReply::Kept).await;
}

fn a_disconnect(asks: &Asks) -> OpenDisconnect {
    match asks.ask_disconnect() {
        AskedDisconnect::Sent(open) => open,
        other => panic!("{other:?}"),
    }
}

fn a_change(asks: &Asks) -> ElevatedChange {
    let change = asks.ask_change(crate::asked::Change::Settings, None);
    ElevatedChange(Arc::new(change), SettingsChange::SetProxyHttp(true))
}
