//! Persist the target as a test's starting state, through the same writer production uses.

use std::path::Path;

use util::versioned_file::StoreError;

use crate::target::{self, Target};

/// Persist `target` without a decision in front of it. `Target::Unreadable` has no on-disk form and is left unwritten.
pub(crate) fn save(state_dir: &Path, target: &Target, owner: Option<(u32, u32)>) -> Result<(), StoreError> {
    target::apply(state_dir, owner, |_| target.clone()).map(|_| ())
}
