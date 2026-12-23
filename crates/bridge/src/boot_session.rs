//! Tells a boot's first start of the bridge from a later one: "On system startup" applies to the first only.

/// Which start of the bridge this is, in the computer's current boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThisBoot {
    FirstStart,
    Restart,
}

/// What a start finds recorded about earlier starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootRecord {
    /// A start in this boot is recorded.
    ThisBoot,
    /// The recorded start was in another boot.
    AnotherBoot,
    /// No start is recorded.
    Absent,
    /// The record cannot be read, so this boot may have had a start already.
    Unreadable,
}

pub fn this_boot(record: BootRecord) -> ThisBoot {
    match record {
        BootRecord::ThisBoot => ThisBoot::Restart,
        BootRecord::AnotherBoot => ThisBoot::FirstStart,
        BootRecord::Absent => ThisBoot::FirstStart,
        // Unknown keeps the state the person left: "Always connect" does not undo a disconnect, and "Do not connect"
        // does not drop a tunnel after a crash. At a real boot it can bring that tunnel back once.
        BootRecord::Unreadable => ThisBoot::Restart,
    }
}

#[cfg(test)]
#[path = "boot_session_tests.rs"]
mod boot_session_tests;
