use super::*;
use crate::test_support::log_capture::logs_of;

/// What a round of `work` logs, with its level at each line.
fn round(told: &ToldOnce, work: impl FnOnce()) -> String {
    logs_of(|| {
        let round = told.round();
        dispatcher::with_default(round.log(), work);
    })
}

#[track_caller]
fn assert_lines(log: &str, expected: &[(&str, &str)]) {
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), expected.len(), "{log}");
    for (line, (level, text)) in lines.iter().zip(expected) {
        assert!(
            line.contains(level) && line.contains(text),
            "no {level} {text} in {line}"
        );
    }
}

fn refused(cause: i32) -> std::io::Error {
    std::io::Error::other(Refused(std::io::Error::from_raw_os_error(cause)))
}

/// Two causes of it have one text.
#[derive(Debug, thiserror::Error)]
#[error("the system refused")]
struct Refused(#[source] std::io::Error);

#[skuld::test]
fn what_lasts_is_told_once_and_then_at_debug() {
    let told = ToldOnce::default();
    let warns = || tracing::warn!(code = 5, "no answer");

    assert_lines(&round(&told, warns), &[("WARN", "no answer")]);
    for _ in 0..2 {
        assert_lines(&round(&told, warns), &[("DEBUG", "no answer")]);
    }
    assert_lines(&round(&told, || {}), &[]);
    assert_lines(&round(&told, warns), &[("WARN", "no answer")]);
}

#[skuld::test]
fn what_a_later_round_says_for_the_first_time_is_told() {
    let told = ToldOnce::default();
    round(&told, || tracing::warn!(code = 5, "no answer"));

    let log = round(&told, || {
        tracing::warn!(code = 5, "no answer");
        tracing::warn!(code = 6, "no answer");
        tracing::error!(code = 5, "no answer");
        tracing::info!("something else");
        tracing::debug!("a detail");
    });

    let expected = [
        ("WARN", "code=6"),
        ("ERROR", "code=5"),
        ("INFO", "something else"),
        ("DEBUG", "a detail"),
        ("DEBUG", "code=5"),
    ];
    assert_lines(&log, &expected);
}

/// The errors differ in nothing but the cause beneath, and have one kind.
#[skuld::test]
fn another_cause_of_one_error_is_told() {
    let told = ToldOnce::default();
    let fails = |code| move || tracing::error!(error = &refused(code) as &dyn std::error::Error, "not written");
    assert_eq!(refused(5).to_string(), refused(6).to_string(), "precondition");

    assert_lines(&round(&told, fails(5)), &[("ERROR", "not written")]);
    assert_lines(&round(&told, fails(6)), &[("ERROR", "not written")]);
    assert_lines(&round(&told, fails(6)), &[("DEBUG", "not written")]);
}

#[skuld::test]
fn a_span_of_the_caller_is_kept() {
    let told = ToldOnce::default();

    let log = round(&told, || {
        tracing::info_span!("the work").in_scope(|| tracing::warn!("no answer"))
    });

    assert_lines(&log, &[("WARN", "the work")]);
}
