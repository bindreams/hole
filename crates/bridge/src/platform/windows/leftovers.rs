//! The leftovers beside an image: the files an update renamed aside from it ([`old_name`]), which a process started
//! before the update still runs.
//!
//! A leftover is a regular file named the image's file name, [`LEFTOVER_INFIX`] and a version. The name is compared
//! ignoring case, as the file system compares names: the image's path is spelled as its caller was started.
//!
//! [`old_name`]: crate::cutover::os::windows::old_name

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};

use crate::cutover::os::windows::LEFTOVER_INFIX;

/// The leftovers beside an image, and each failure to tell or ask about one.
#[must_use]
#[derive(Debug, Default)]
pub(crate) struct Leftovers {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) failures: Vec<LeftoverFailure>,
}

/// A failure to tell the leftovers of an image, or to ask about one.
#[derive(Debug, thiserror::Error)]
pub enum LeftoverFailure {
    #[error("the folder of the image could not be listed: {0}")]
    List(io::Error),
    #[error("an entry of the folder of the image could not be read: {0}")]
    Entry(io::Error),
    #[error("{} could not be opened: {error}", .file.to_string_lossy())]
    Open { file: OsString, error: io::Error },
    #[error("the Restart Manager could not be asked about {}: {error}", .file.to_string_lossy())]
    Register { file: OsString, error: io::Error },
}

/// A folder entry, as far as telling a leftover goes.
#[derive(Debug)]
struct Entry {
    path: PathBuf,
    is_file: bool,
}

/// The leftovers of `image` beside it. A folder that cannot be listed, or an entry of it that cannot be read, is a
/// failure the value carries; the entries after it are still read.
pub(crate) fn leftovers_beside(image: &Path) -> Leftovers {
    let Some(name) = image.file_name() else {
        return Leftovers {
            paths: Vec::new(),
            failures: vec![LeftoverFailure::List(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the image path names no file",
            ))],
        };
    };
    let listed = image
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the image path names no folder"))
        .and_then(std::fs::read_dir);
    match listed {
        Ok(entries) => leftovers_among(
            name,
            entries.map(|entry| {
                let entry = entry?;
                Ok(Entry {
                    path: entry.path(),
                    is_file: entry.file_type()?.is_file(),
                })
            }),
        ),
        Err(error) => Leftovers {
            paths: Vec::new(),
            failures: vec![LeftoverFailure::List(error)],
        },
    }
}

/// The leftovers of the image named `image` among `entries`, a folder's listing.
fn leftovers_among(image: &OsStr, entries: impl IntoIterator<Item = io::Result<Entry>>) -> Leftovers {
    let prefix: Vec<u16> = image.encode_wide().chain(LEFTOVER_INFIX.encode_utf16()).collect();
    let mut leftovers = Leftovers::default();
    for entry in entries {
        match entry {
            Ok(Entry { path, is_file }) => {
                let named = path.file_name().is_some_and(|name| starts_with(name, &prefix));
                if named && is_file {
                    leftovers.paths.push(path);
                }
            }
            Err(error) => leftovers.failures.push(LeftoverFailure::Entry(error)),
        }
    }
    leftovers
}

/// Whether `name` starts with `prefix`, compared as the file system compares names: ordinal, ignoring case.
fn starts_with(name: &OsStr, prefix: &[u16]) -> bool {
    let name: Vec<u16> = name.encode_wide().collect();
    name.get(..prefix.len())
        // SAFETY: both slices are live for the call.
        .is_some_and(|start| unsafe { CompareStringOrdinal(start, prefix, true) } == CSTR_EQUAL)
}

#[cfg(test)]
#[path = "leftovers_tests.rs"]
mod leftovers_tests;
