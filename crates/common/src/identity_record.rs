//! What a restore of a persisted cosca identity record says about the record.

use cosca::error::{Error, RecordErrorKind};
use cosca::identity::ProcessId;

/// The classification of one `ProcessId::try_from` of a record. Each caller decides every variant in its own
/// exhaustive match; none is a default.
#[derive(Debug)]
pub enum RecordVerdict {
    /// The record restored: it names this identity.
    Valid(ProcessId),
    /// This host's own boot session could not be read (`ScopeUnreadable`), raised before the record is validated, so a
    /// restorable record lands here and a later attempt may restore it.
    Transient(Error),
    /// Refused for the record's own contents: no attempt on this host can restore it, so it names nothing here.
    Refused(Error),
    /// An error this build does not classify: one that is not a record error, or a record kind a later cosca adds
    /// (`Error` and `RecordErrorKind` are `#[non_exhaustive]`). Whether the record names anything is unknown.
    Unrecognised(Error),
}

impl RecordVerdict {
    /// Classify `restored`, the result of `ProcessId::try_from` of a record.
    pub fn of(restored: Result<ProcessId, Error>) -> Self {
        let e = match restored {
            Ok(id) => return Self::Valid(id),
            Err(e) => e,
        };
        let kind = match &e {
            Error::IdentityRecord { kind, .. } => *kind,
            _ => return Self::Unrecognised(e),
        };
        match kind {
            RecordErrorKind::UnknownVersion => Self::Refused(e),
            RecordErrorKind::ForeignPlatform => Self::Refused(e),
            RecordErrorKind::InvalidPid => Self::Refused(e),
            RecordErrorKind::ForeignBootSession => Self::Refused(e),
            RecordErrorKind::MissingBootSession => Self::Refused(e),
            RecordErrorKind::ForeignPidNamespace => Self::Refused(e),
            RecordErrorKind::MissingPidNamespace => Self::Refused(e),
            RecordErrorKind::ForeignTokenKind => Self::Refused(e),
            RecordErrorKind::MissingTokenKind => Self::Refused(e),
            RecordErrorKind::ScopeUnreadable => Self::Transient(e),
            _ => Self::Unrecognised(e),
        }
    }
}

#[cfg(test)]
#[path = "identity_record_tests.rs"]
mod identity_record_tests;
