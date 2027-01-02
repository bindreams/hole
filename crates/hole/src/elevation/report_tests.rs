use super::*;

use std::fmt::Debug;

use hole_common::protocol::{Leftover, StartError};
use hole_common::settings::{Revision, SettingsChange, SettingsView, SystemSettings};

use crate::state::state_tests::{test_start, Outcome, EVERY_OUTCOME};

/// What the app reads after the helper had `answer` to `request`.
fn told<R: Reply>(request: &BridgeRequest, answer: Answer, superseded: Vec<Edition>) -> Report<R> {
    let file = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    writer_for(request).expect("the app has it sent")(&file, &answer, superseded).unwrap();
    read_report(&file).unwrap()
}

fn a_change() -> BridgeRequest {
    BridgeRequest::ChangeSettings(SettingsChange::SetProxyHttp(true))
}

fn stored() -> Answer {
    let view = SettingsView::of(&Revision::fresh(), &SystemSettings::default(), &[]);
    Ok(BridgeResponse::Settings(view))
}

/// Each answer of the bridge reaches the app as data, with the editions of the public status that it names.
#[skuld::test]
fn a_report_carries_the_answer_and_the_editions() {
    fn check<R: Reply + Debug + PartialEq>(request: &BridgeRequest, answer: Answer, expected: R) {
        let name = format!("{answer:?}");
        let expected = Report::Answered {
            reply: expected,
            superseded: vec!["a".parse().unwrap(), "b".parse().unwrap()],
        };
        let editions = vec!["a".parse().unwrap(), "b".parse().unwrap()];
        assert_eq!(told(request, answer, editions), expected, "{name}");
    }
    let text = || "m".to_owned();
    let start = test_start();
    check(&start, Ok(BridgeResponse::Ack), StartReply::Started);
    for error in [
        StartError::Cancelled,
        StartError::AlreadyRunning,
        StartError::Reconnecting,
        StartError::NetworkBlocked,
        StartError::Failed { message: text() },
    ] {
        for tried_again in [false, true] {
            let failed = FailedStart {
                error: error.clone(),
                tried_again,
            };
            let answer = Ok(BridgeResponse::StartFailed(failed.clone()));
            check(&start, answer, StartReply::Error(failed));
        }
    }
    check(&start, Err(ClientError::ConcurrentStart), StartReply::Concurrent);

    let stop = BridgeRequest::Stop { supersedes: Vec::new() };
    let left = StopError::Incomplete {
        left: vec![Leftover::Cover],
    };
    check(&stop, Ok(BridgeResponse::Ack), StopReply::Stopped);
    check(
        &stop,
        Ok(BridgeResponse::StopFailed(left.clone())),
        StopReply::Error(left),
    );

    let unblock = BridgeRequest::Unblock { supersedes: Vec::new() };
    check(&unblock, Ok(BridgeResponse::Ack), UnblockReply::Unblocked);
    let failed = Ok(BridgeResponse::Error { message: text() });
    check(&unblock, failed, UnblockReply::Failed(text()));

    let change = a_change();
    check(&change, stored(), ChangeReply::Kept);
    let not_stored = Ok(BridgeResponse::Error { message: text() });
    check(&change, not_stored, ChangeReply::NotStored(text()));
    let rejected = Err(ClientError::ChangeRejected { message: text() });
    check(&change, rejected, ChangeReply::Rejected(text()));
}

/// How far a request came without an answer is what the app would have said of its own.
#[skuld::test]
async fn a_failure_crosses_the_result_file() {
    let mut wrong = Vec::new();
    for outcome in EVERY_OUTCOME {
        let expected = match outcome {
            Outcome::PermissionDenied => SendFailureKind::NotReached,
            Outcome::Connection => SendFailureKind::NotReached,
            Outcome::Closed => SendFailureKind::NotReached,
            Outcome::NotEncoded => SendFailureKind::NotSent,
            Outcome::NotBuilt => SendFailureKind::NotSent,
            Outcome::Transport => SendFailureKind::Unanswered,
            Outcome::Unserved => SendFailureKind::Unanswered,
            Outcome::UnexpectedStatus => SendFailureKind::UnusableAnswer,
            Outcome::Undecodable => SendFailureKind::UnusableAnswer,
            Outcome::OverLimit => SendFailureKind::UnusableAnswer,
            Outcome::VersionMismatch => SendFailureKind::UnusableAnswer,
            _ => continue,
        };
        let Err(error) = outcome.make().await else {
            panic!("{outcome:?}")
        };
        let failure = SendFailure {
            kind: expected,
            detail: error.to_string(),
        };
        let told: Report<StopReply> = told(&BridgeRequest::Stop { supersedes: Vec::new() }, Err(error), Vec::new());
        if told != Report::Failed(failure) {
            wrong.push(format!("{outcome:?}: {told:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The helper may have been ended before or while it wrote, and the parser's words would quote the file.
#[skuld::test]
fn a_report_that_is_not_whole_or_not_of_this_request_is_an_error() {
    let file = tempfile::NamedTempFile::new().unwrap().into_temp_path();
    for content in ["", r#"{"answ"#, r#"{"answered":"kept"}"#, r#"{"secret":1}"#] {
        std::fs::write(&file, content).unwrap();
        let error = read_report::<StopReply>(&file).expect_err(content).to_string();
        assert!(!error.contains("secret") && !error.contains("kept"), "{error}");
    }
    std::fs::remove_file(&file).unwrap();
    assert!(read_report::<StopReply>(&file).is_err());
}
