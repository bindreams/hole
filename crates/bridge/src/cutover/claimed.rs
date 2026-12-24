//! What an update has to clean up between the claim of its marker and the launch of its cutover.

use std::path::PathBuf;

use crate::cutover::extract::StagingFolders;

/// An update that holds the marker and has launched no cutover. Dropped, whether by a failure, a stop or a panic, it
/// leaves nothing staged and no marker.
pub(crate) struct ClaimedUpdate {
    log_dir: PathBuf,
    folders: StagingFolders,
    launched: bool,
}

impl ClaimedUpdate {
    /// Call it once the marker in `log_dir` is claimed.
    pub(crate) fn new(log_dir: PathBuf, folders: StagingFolders) -> Self {
        Self {
            log_dir,
            folders,
            launched: false,
        }
    }

    pub(crate) fn folders(&self) -> &StagingFolders {
        &self.folders
    }

    /// The cutover has the staged images and the marker now.
    pub(crate) fn launched(mut self) {
        self.launched = true;
    }
}

impl Drop for ClaimedUpdate {
    fn drop(&mut self) {
        if self.launched {
            return;
        }
        self.folders.remove_payload();
        self.folders.remove_images();
        // Last: once the marker is gone, another update may use the folders.
        if let Err(e) = hole_common::update_marker::clear(&self.log_dir) {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "failed to clear the marker of an update that launched no cutover"
            );
        }
    }
}

#[cfg(test)]
#[path = "claimed_tests.rs"]
mod claimed_tests;
