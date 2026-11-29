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
    /// Refused for the record's own contents: a record this build cannot read (an earlier release's format, another
    /// platform or boot, or an invalid pid). No attempt on this host restores it, though it may still name a live
    /// process.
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
        match &e {
            Error::IdentityRecord { kind, .. } => Self::of_record_error(*kind, e),
            Error::Quote(_) => Self::Unrecognised(e),
            Error::Io(_) => Self::Unrecognised(e),
            Error::Unsupported { .. } => Self::Unrecognised(e),
            Error::Containment { .. } => Self::Unrecognised(e),
            Error::NoConsole { .. } => Self::Unrecognised(e),
            Error::Elevation { .. } => Self::Unrecognised(e),
            Error::Unassessable { .. } => Self::Unrecognised(e),
            Error::MemberNotKilled { .. } => Self::Unrecognised(e),
            Error::NotThreadGroupLeader { .. } => Self::Unrecognised(e),
            Error::MayHaveStarted { .. } => Self::Unrecognised(e),
            // A variant a later cosca adds.
            _ => Self::Unrecognised(e),
        }
    }

    /// Classify `e`, a record error of `kind`.
    fn of_record_error(kind: RecordErrorKind, e: Error) -> Self {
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
            // A kind a later cosca adds.
            _ => Self::Unrecognised(e),
        }
    }
}

#[cfg(test)]
#[path = "identity_record_tests.rs"]
mod identity_record_tests;
