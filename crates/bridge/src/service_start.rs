//! The service start types and the decisions made over them, which the install
//! path and the platform layer exchange on every target. The SCM code that reads
//! and writes a start type is Windows-only (`service_scm`); these types
//! are pure so a build for any target can name them.

use crate::disable_record::{DisabledBy, RecordState};

/// A service's start type as the SCM reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartType {
    Auto,
    Demand,
    Disabled,
    /// A boot or system start, which a service of its own process never has.
    Other,
}

/// What a repair does about a service, from the record and the start type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairStep {
    /// Nothing is out of step.
    Nothing,
    /// A record over a service that is not Disabled: stale, swept.
    ClearRecordOnly,
    /// A Disabled service with a record: an interrupted uninstall's or update's.
    ResetThenClear,
    /// A Disabled service with no record: an administrator's, which stays so.
    LeaveDisabled,
}

impl RepairStep {
    /// The step for what was found.
    pub fn of(record: RecordState, start: StartType) -> RepairStep {
        match (record, start) {
            (RecordState::Present, StartType::Disabled) => RepairStep::ResetThenClear,
            (RecordState::Present, StartType::Auto) => RepairStep::ClearRecordOnly,
            (RecordState::Present, StartType::Demand) => RepairStep::ClearRecordOnly,
            (RecordState::Present, StartType::Other) => RepairStep::ClearRecordOnly,
            (RecordState::Absent, StartType::Disabled) => RepairStep::LeaveDisabled,
            (RecordState::Absent, StartType::Auto) => RepairStep::Nothing,
            (RecordState::Absent, StartType::Demand) => RepairStep::Nothing,
            (RecordState::Absent, StartType::Other) => RepairStep::Nothing,
        }
    }

    /// Whether the elevated path that repaired goes on to start the service.
    /// One left Disabled is not started: starting it would fail, and the
    /// administrator's choice is the reason.
    pub fn starts_service(self) -> bool {
        match self {
            RepairStep::Nothing => true,
            RepairStep::ClearRecordOnly => true,
            RepairStep::ResetThenClear => true,
            RepairStep::LeaveDisabled => false,
        }
    }

    /// Who disabled the service, if it is Disabled as the step found it.
    pub fn disabled_by(self) -> Option<DisabledBy> {
        match self {
            RepairStep::Nothing => None,
            RepairStep::ClearRecordOnly => None,
            RepairStep::ResetThenClear => Some(DisabledBy::InterruptedChange),
            RepairStep::LeaveDisabled => Some(DisabledBy::Elsewhere),
        }
    }
}

/// The start type an install registers the service with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStart {
    /// The service starts at boot.
    Automatic,
    /// The service is registered Disabled: an administrator disabled the one
    /// being replaced, and the replacement keeps that.
    LeaveDisabled,
}

impl InstallStart {
    /// The start type a reinstall registers over a service found `disabled_by`
    /// someone, or not disabled. Only an administrator's disable is kept: an
    /// interrupted uninstall's is the product's own breakage.
    pub fn for_disabled_by(disabled_by: Option<DisabledBy>) -> InstallStart {
        match disabled_by {
            None => InstallStart::Automatic,
            Some(DisabledBy::InterruptedChange) => InstallStart::Automatic,
            Some(DisabledBy::Elsewhere) => InstallStart::LeaveDisabled,
        }
    }
}

/// How far an install came.
pub enum InstallOutcome<'a> {
    Installed,
    /// Another bridge runs in the service's state folder. An installed service was stopped, and nothing else changed. The
    /// function returns once that bridge has ended, to install again then. It may take for ever, so it is called without
    /// the lock that an uninstall needs. If it fails, it has tried to start the installed service again.
    ABridgeRuns(Box<dyn FnOnce() -> std::io::Result<()> + 'a>),
}

/// What an install tells the person while it goes on.
#[derive(Debug)]
pub enum InstallNotice {
    /// The service that is replaced could not be deregistered.
    NotDeregistered(Box<dyn std::error::Error>),
    /// The install failed, and the service it found could not be started again.
    NotStartedAgain(std::io::Error),
}

#[cfg(test)]
#[path = "service_start_tests.rs"]
mod service_start_tests;
