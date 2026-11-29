use super::*;
use cosca::error::RecordErrorKind as K;

fn record_error(kind: K) -> cosca::error::Error {
    cosca::error::Error::IdentityRecord {
        kind,
        detail: "injected".into(),
        source: None,
    }
}

#[skuld::test]
fn every_record_error_but_an_unreadable_scope_refuses_the_record() {
    // cosca documents `ScopeUnreadable` as the one kind that is not about the record's contents.
    for (kind, refuses) in [
        (K::UnknownVersion, true),
        (K::ForeignPlatform, true),
        (K::InvalidPid, true),
        (K::ForeignBootSession, true),
        (K::MissingBootSession, true),
        (K::ForeignPidNamespace, true),
        (K::MissingPidNamespace, true),
        (K::ForeignTokenKind, true),
        (K::MissingTokenKind, true),
        (K::ScopeUnreadable, false),
    ] {
        assert_eq!(refuses_the_record(&record_error(kind)), refuses, "{kind:?}");
    }
}

#[skuld::test]
fn an_error_that_is_not_a_record_error_does_not_refuse_the_record() {
    let e = cosca::error::Error::Unassessable {
        detail: "injected".into(),
        source: None,
    };
    assert!(!refuses_the_record(&e));
}
