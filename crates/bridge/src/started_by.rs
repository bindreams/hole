//! Who asked for a start, and what follows from it when the start loses its TUN device.
//!
//! The decision is one exhaustive match in [`StartedBy::after_lost_device`]; no call site matches a variant.

/// Who asked for a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartedBy {
    /// A person, who waits for the answer.
    Person,
    /// The bridge, which connects to the recorded target as it starts.
    Boot,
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
        }
    }
}

#[cfg(test)]
#[path = "started_by_tests.rs"]
mod started_by_tests;
