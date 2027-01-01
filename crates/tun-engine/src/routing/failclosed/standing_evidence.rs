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

/// What `pfctl -s labels` says about our rule label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LabelAnswer {
    Loaded,
    NotLoaded,
    /// pf gave no answer.
    Unanswered,
    /// pf refuses this process: it is not root.
    NotPermitted,
}

impl LabelAnswer {
    fn is_an_answer(self) -> bool {
        match self {
            LabelAnswer::Loaded => true,
            LabelAnswer::NotLoaded => true,
            LabelAnswer::Unanswered => false,
            LabelAnswer::NotPermitted => true,
        }
    }
}

/// Fold the two independent presence sources into one answer. `pf_label` is
/// what pf said; `record` is Hole's own `bridge-lockdown-pf.json`.
///
/// pf's own confirmation wins outright. Failing that, a state file — readable
/// or not — is Hole's unreconciled record that a cover was engaged and never
/// confirmed released, which is [`CoverPresence::Recorded`]. With no file, pf's
/// answer decides: "no" is `Absent`, no answer is `Unreachable`, and a refusal
/// of a process that is not root is `NotPermitted`.
pub(crate) fn fold_presence(pf_label: LabelAnswer, record: StateFile<LockdownPfState>) -> StandingEvidence {
    let os_answered = pf_label.is_an_answer();
    let presence = match (pf_label, &record) {
        (LabelAnswer::Loaded, _) => CoverPresence::Live,
        (_, StateFile::Present(_)) => CoverPresence::Recorded { os_answered },
        (_, StateFile::Unusable { .. }) => CoverPresence::Recorded { os_answered },
        // The next read may tell that there is no record.
        (_, StateFile::Unreadable) => CoverPresence::Recorded { os_answered: false },
        (LabelAnswer::NotLoaded, StateFile::Absent) => CoverPresence::Absent,
        (LabelAnswer::Unanswered, StateFile::Absent) => CoverPresence::Unreachable,
        (LabelAnswer::NotPermitted, StateFile::Absent) => CoverPresence::NotPermitted,
    };
    StandingEvidence { presence, record }
}
