//! What a refused restore of a persisted cosca identity record says about the record.

/// Whether `e`, from `ProcessId::try_from` of a record, refuses the record for its own contents: no later attempt on
/// this host can restore it, so the record names nothing here.
///
/// `ScopeUnreadable` is the one record error that is not about the contents: this host's boot session could not be
/// read, raised before the record is validated at all, so a perfectly restorable record lands there. It, any error
/// that is not a record error, and a kind cosca adds later (`Error` and `RecordErrorKind` are `#[non_exhaustive]`)
/// answer `false`.
pub fn refuses_the_record(e: &cosca::error::Error) -> bool {
    use cosca::error::RecordErrorKind as K;
    match e {
        cosca::error::Error::IdentityRecord { kind, .. } => matches!(
            kind,
            K::UnknownVersion
                | K::ForeignPlatform
                | K::InvalidPid
                | K::ForeignBootSession
                | K::MissingBootSession
                | K::ForeignPidNamespace
                | K::MissingPidNamespace
                | K::ForeignTokenKind
                | K::MissingTokenKind
        ),
        _ => false,
    }
}

#[cfg(test)]
#[path = "identity_record_tests.rs"]
mod identity_record_tests;
