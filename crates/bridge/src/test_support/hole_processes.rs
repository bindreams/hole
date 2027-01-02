//! Processes that are Hole's by name or by signature, for the tests of the code that finds them.

#[cfg(target_os = "windows")]
use std::io;
#[cfg(target_os = "windows")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
use crate::disable_record::{ProcessListEntry, Stamp};

/// Serializes the tests that list the whole machine's Hole apps. A test that runs a Hole process which cannot be opened
/// carries it too: such a process fails every listing.
#[skuld::label]
pub(crate) const HOLE_PROCESSES: skuld::Label;

/// A copy of this test binary at `folder/hole.exe`, for echo children to run.
#[cfg(target_os = "windows")]
pub(crate) fn hole_exe(folder: &Path) -> PathBuf {
    std::fs::create_dir_all(folder).unwrap();
    let image = folder.join("hole.exe");
    std::fs::copy(std::env::current_exe().expect("current_exe"), &image).unwrap();
    image
}

/// The system process list, without the processes of other tests and of the machine: only those in `pids`, in that
/// order.
#[cfg(target_os = "windows")]
pub(crate) fn listing_of(pids: &[u32]) -> io::Result<Vec<ProcessListEntry>> {
    let mut listed = Stamp::listed_processes()?;
    listed.retain(|process| pids.contains(&process.pid));
    listed.sort_by_key(|process| pids.iter().position(|pid| *pid == process.pid));
    Ok(listed)
}
