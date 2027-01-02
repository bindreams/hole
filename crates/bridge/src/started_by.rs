//! Who asked for a start, and what follows from it when the start fails.
//!
//! Each decision is one exhaustive match in a method of [`StartedBy`]; no call site matches a variant.

use hole_common::protocol::SessionSource;

use crate::proxy::StartFailure;
use crate::target::Target;

/// A connection that a person asked for and that the saved target does not name yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unsaved {
    /// The Unblock count when a person last asked for this connection. A later Unblock keeps it from being saved.
    pub(crate) unblocks: u64,
}

/// Who asked for a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartedBy {
    /// A person, who waits for the answer.
    Person,
    /// The bridge, which connects to the recorded target as it starts.
    Boot,
    /// The bridge, which tries again after a start that failed.
    Retry,
}

/// What a start does when the operating system removed its TUN device under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LostDevicePlan {
    /// Start again, under the same cancel token, until it holds or is cancelled.
    StartAgain,
    /// Fail with [`ProxyError::DeviceLost`](crate::proxy::ProxyError::DeviceLost).
    HandBack,
}

impl StartedBy {
    pub(crate) fn after_lost_device(self) -> LostDevicePlan {
        match self {
            StartedBy::Person => LostDevicePlan::StartAgain,
            StartedBy::Boot => LostDevicePlan::HandBack,
            StartedBy::Retry => LostDevicePlan::HandBack,
        }
    }

    /// Whether the bridge plans another try after this start has ended by `failure`, over `target` as recorded by then. If
    /// not, the tries stay as they were. A start of the bridge's own was for a connected target, and an Unblock that
    /// records another since does not end it.
    ///
    /// A person's start without a config is not tried again: they are told, and can connect with a config from the command
    /// line.
    pub(crate) fn is_tried_again(self, target: &Target, failure: StartFailure) -> bool {
        match failure {
            StartFailure::Cancelled => false,
            StartFailure::Refused => false,
            StartFailure::NoConfig => match self {
                StartedBy::Person => false,
                StartedBy::Boot => true,
                StartedBy::Retry => true,
            },
            StartFailure::Failed => match self {
                StartedBy::Person => match target {
                    Target::Connected { .. } => true,
                    Target::Off => false,
                    Target::Unreadable => false,
                },
                StartedBy::Boot => true,
                StartedBy::Retry => true,
            },
        }
    }

    /// The target that the standing cover of a failed start from `source` is settled by, over the one on record.
    ///
    /// The bridge tries again until the connection holds ([`Self::is_tried_again`]), also one that could not be saved or
    /// that an Unblock has taken off the record. Until then Lockdown blocks for it as for any other.
    pub(crate) fn cover_target(self, source: &SessionSource, recorded: Target) -> Target {
        match self {
            StartedBy::Person => recorded,
            StartedBy::Boot => recorded,
            StartedBy::Retry => Target::Connected { source: source.clone() },
        }
    }

    /// What a later try that connects has to save, after this start has failed. `unblocks`: how many have been saved.
    /// `tried`: what this start itself had to save.
    pub(crate) fn unsaved(self, unblocks: u64, tried: Option<Unsaved>) -> Option<Unsaved> {
        match self {
            StartedBy::Person => Some(Unsaved { unblocks }),
            // It was made from the saved target.
            StartedBy::Boot => None,
            StartedBy::Retry => tried,
        }
    }
}

#[cfg(test)]
#[path = "started_by_tests.rs"]
mod started_by_tests;
