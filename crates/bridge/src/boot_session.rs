//! Tells a boot's first start of the bridge from a later one: "On system startup" applies to the first only.

/// Which start of the bridge this is, in the computer's current boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThisBoot {
    FirstStart,
    Restart,
    /// The record of earlier starts cannot be read. Whoever reads it logs why.
    Unknown,
}
