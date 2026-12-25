//! The evidence that a standing pf cover is on this host: pf's own answer and Hole's record, held as one value.

use super::lockdown_pf_state::LockdownPfState;
use super::StateFile;
use crate::routing::CoverPresence;

/// A standing cover's presence and the record it was folded from. Only [`fold_presence`] builds one, so a release
/// cannot be handed a presence that contradicts its record, such as `Absent` beside a record that names a cover.
#[derive(Debug)]
pub(crate) struct StandingEvidence {
    presence: CoverPresence,
    record: StateFile<LockdownPfState>,
}

impl StandingEvidence {
    pub(crate) fn presence(&self) -> CoverPresence {
        self.presence
    }

    pub(crate) fn record(&self) -> &StateFile<LockdownPfState> {
        &self.record
    }
}

/// Fold the two independent presence sources into one answer. `pf_label` is
/// what pf said (`Some(true)`: our own rule label is loaded; `Some(false)`: it
/// is not; `None`: pf could not be asked); `record` is Hole's own
/// `bridge-lockdown-pf.json`.
///
/// pf's own confirmation wins outright. Failing that, a state file — readable
/// or not — is Hole's unreconciled record that a cover was engaged and never
/// confirmed released, which is [`CoverPresence::Recorded`]. Only a pf that
/// answered "no" with nothing on disk contradicting it is `Absent`; a pf that
/// could not answer at all, with no file either, is `Unreachable`.
pub(crate) fn fold_presence(pf_label: Option<bool>, record: StateFile<LockdownPfState>) -> StandingEvidence {
    let presence = match (pf_label, &record) {
        (Some(true), _) => CoverPresence::Live,
        (_, StateFile::Present(_)) => CoverPresence::Recorded,
        (_, StateFile::Unusable { .. }) => CoverPresence::Recorded,
        (_, StateFile::Unreadable) => CoverPresence::Recorded,
        (Some(false), StateFile::Absent) => CoverPresence::Absent,
        (None, StateFile::Absent) => CoverPresence::Unreachable,
    };
    StandingEvidence { presence, record }
}
