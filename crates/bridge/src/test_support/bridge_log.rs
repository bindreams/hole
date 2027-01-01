//! The bridge's own log, as a test that spawned the bridge reads it.

use std::path::{Path, PathBuf};

/// The files a rotation of `bridge.log` leaves its older lines in, oldest first: `bridge.log.1`, or
/// `bridge.log.1.fallback` when the first name cannot take them (`hole_common::logging::dir_rotate`). Both exist only
/// after `bridge.log.1` refused a rotation, so the fallback holds the newer lines; the next rotation `bridge.log.1`
/// takes removes it.
fn rotated_files(log_file: &Path) -> [PathBuf; 2] {
    [
        log_file.with_extension("log.1"),
        log_file.with_extension("log.1.fallback"),
    ]
}

/// The log as read once: the rotated files, then `bridge.log`, oldest first, and a sentence for each file that could
/// not be read.
pub(crate) struct LogRead {
    pub(crate) text: String,
    pub(crate) failures: Vec<String>,
}

/// Reads the rotated files, then `bridge.log`, once as they are now. The read may be incomplete: the bridge's file
/// writer drops a line whose write fails, a line still queued in its worker is not in the file yet, and a line two
/// rotations old is deleted.
pub(crate) fn read_once(log_file: &Path) -> LogRead {
    let mut read = LogRead {
        text: String::new(),
        failures: Vec::new(),
    };
    for file in rotated_files(log_file).into_iter().chain([log_file.to_path_buf()]) {
        match std::fs::read(&file) {
            Ok(bytes) => read.text.push_str(&String::from_utf8_lossy(&bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => read.failures.push(format!("reading {} failed: {e}", file.display())),
        }
    }
    read
}
