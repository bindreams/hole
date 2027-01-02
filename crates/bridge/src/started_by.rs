//! Who asked for a start, and what follows from it when the start fails.
//!
//! Each decision is one exhaustive match in a method of [`StartedBy`]; no call site matches a variant.

use crate::target::Target;

/// A connection that a person asked for and that the saved target does not name yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unsaved {
    /// How many Unblocks had been saved when its first try failed. A later one keeps it from being saved.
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

    /// Whether the bridge tries again after this start has failed, over `target` as recorded by then. A start of the
    /// bridge's own was for a connected one, and an Unblock that records another since does not end it. `had_config`:
    /// whether there was a config to connect with. A person is told that there is none, and a config given on the command
    /// line then still connects.
    pub(crate) fn is_tried_again(self, target: &Target, had_config: bool) -> bool {
        match self {
            StartedBy::Person => match target {
                Target::Connected { .. } => had_config,
                Target::Off => false,
                Target::Unreadable => false,
            },
            StartedBy::Boot => true,
            StartedBy::Retry => true,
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
