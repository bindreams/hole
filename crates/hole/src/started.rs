//! How the app on a Mac learns that an elevated helper runs, and so that the administrator prompt has left the screen.
//! macOS itself tells only that the helper has ended.
//!
//! The app names a file that is not there, and every elevated `hole bridge` command is given that name with [`FLAG`]. The
//! helper makes the file before it does anything else. The folder is the person's and the helper is elevated, so it goes
//! through [`Dir`](util::dir::Dir).

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use util::dir::OpenFile;

/// The flag of `hole bridge` that takes the name of the file.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const FLAG: &str = "--started-file";

// The app's side ======================================================================================================

/// The file that one helper is to make, in a folder of its own. Dropped, it deletes both.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // Windows tells by itself when the prompt is answered.
pub struct StartedFile {
    folder: tempfile::TempDir,
}

/// What may have brought [`StartedFile::wait`] to its end.
#[derive(Debug)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub enum HelperSign {
    /// Something happened in the folder of the file.
    FolderChanged,
    /// The helper has ended, or was never started.
    Ended,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl StartedFile {
    /// Names a file for the next helper to make.
    pub fn new() -> io::Result<Self> {
        let folder = tempfile::TempDir::with_prefix("hole-started-")?;
        Ok(Self { folder })
    }

    pub fn path(&self) -> PathBuf {
        self.folder.path().join("started")
    }

    /// Blocks until the helper has made the file, or has ended. `sign` is the other end of `signs`, and somebody else
    /// sends [`HelperSign::Ended`] to it. If the folder cannot be watched, that is logged, and only the end is waited for.
    pub fn wait(&self, signs: mpsc::Sender<HelperSign>, sign: &mpsc::Receiver<HelperSign>) {
        // Before the first look, so that the file is not missed.
        let _watcher = self.watch_folder(signs).inspect_err(|e| {
            tracing::error!(
                error = e as &dyn std::error::Error,
                "the start of the elevated helper cannot be watched for: the next question waits until it has ended"
            )
        });
        while !self.path().exists() {
            match sign.recv() {
                Ok(HelperSign::FolderChanged) => {}
                Ok(HelperSign::Ended) => return,
                Err(mpsc::RecvError) => return,
            }
        }
    }

    fn watch_folder(&self, signs: mpsc::Sender<HelperSign>) -> notify::Result<notify::RecommendedWatcher> {
        use notify::Watcher;
        let mut watcher = notify::recommended_watcher(move |event| on_folder_event(event, &signs))?;
        watcher.watch(self.folder.path(), notify::RecursiveMode::NonRecursive)?;
        Ok(watcher)
    }
}

/// An error may stand for changes that were missed, so it is a reason to look too.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn on_folder_event(event: notify::Result<notify::Event>, signs: &mpsc::Sender<HelperSign>) {
    if let Err(e) = event {
        tracing::error!(
            error = &e as &dyn std::error::Error,
            "the watch for the start of the elevated helper failed"
        );
    }
    // Nobody listens once the wait is over.
    let _ = signs.send(HelperSign::FolderChanged);
}

// The helper's side ===================================================================================================

/// Makes the file that the app named. An error if anything of that name is there.
pub fn create(path: &Path) -> io::Result<()> {
    let (folder, name): (_, &OsStr) = crate::handover::open_parent(path)?;
    folder.open_file(name, OpenFile::CreateNew { mode: 0o600 })?;
    Ok(())
}

#[cfg(test)]
#[path = "started_tests.rs"]
mod started_tests;
