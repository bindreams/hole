use super::*;
use cosca::error::RecordErrorKind as K;

fn record_error(kind: K) -> Error {
    Error::IdentityRecord {
        kind,
        detail: "injected".into(),
        source: None,
    }
}

fn verdict_name(v: &RecordVerdict) -> &'static str {
    match v {
        RecordVerdict::Valid(_) => "Valid",
        RecordVerdict::Transient(_) => "Transient",
        RecordVerdict::Refused(_) => "Refused",
        RecordVerdict::Unrecognised(_) => "Unrecognised",
    }
}

#[skuld::test]
fn every_record_error_but_an_unreadable_scope_refuses_the_record() {
    // cosca documents `ScopeUnreadable` as the one kind that is not about the record's contents.
    for (kind, verdict) in [
        (K::UnknownVersion, "Refused"),
        (K::ForeignPlatform, "Refused"),
        (K::InvalidPid, "Refused"),
        (K::ForeignBootSession, "Refused"),
        (K::MissingBootSession, "Refused"),
        (K::ForeignPidNamespace, "Refused"),
        (K::MissingPidNamespace, "Refused"),
        (K::ForeignTokenKind, "Refused"),
        (K::MissingTokenKind, "Refused"),
        (K::ScopeUnreadable, "Transient"),
    ] {
        assert_eq!(
            verdict_name(&RecordVerdict::of(Err(record_error(kind)))),
            verdict,
            "{kind:?}"
        );
    }
}

#[skuld::test]
fn an_error_that_is_not_a_record_error_is_unrecognised() {
    let e = Error::Unassessable {
        detail: "injected".into(),
        source: None,
    };
    assert_eq!(verdict_name(&RecordVerdict::of(Err(e))), "Unrecognised");
}

#[skuld::test]
fn a_restored_record_is_valid_and_carries_its_identity() {
    let id = ProcessId::current();
    match RecordVerdict::of(Ok(id)) {
        RecordVerdict::Valid(got) => assert_eq!(got, id),
        other => panic!("expected Valid, got {other:?}"),
    }
}
