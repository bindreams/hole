//! The leftovers beside an image: the files an update renamed aside from it ([`old_name`]), which a process started
//! before the update still runs.
//!
//! A leftover is a regular file named the image's file name, [`LEFTOVER_INFIX`] and a version. The name is compared
//! ignoring case, as the file system compares names.
//!
//! [`old_name`]: crate::cutover::os::windows::old_name

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;

use util::dir::{EntryKind, ReadDir};
use windows::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};

use crate::cutover::os::windows::LEFTOVER_INFIX;

/// The leftovers beside an image, by name in its folder, and each failure to tell one.
#[must_use]
#[derive(Debug, Default)]
pub(crate) struct Leftovers {
    pub(crate) names: Vec<OsString>,
    pub(crate) failures: Vec<LeftoverFailure>,
}

impl Leftovers {
    /// Those of a folder that could not be listed.
    pub(crate) fn unlisted(error: io::Error) -> Self {
        Leftovers {
            names: Vec::new(),
            failures: vec![LeftoverFailure::List(error)],
        }
    }
}

/// A failure to tell the leftovers of an image, or to open or remove one.
#[derive(Debug, thiserror::Error)]
pub enum LeftoverFailure {
    #[error("the folder of the image could not be listed: {0}")]
    List(io::Error),
    #[error("{} could not be looked at: {error}", .file.to_string_lossy())]
    Entry { file: OsString, error: io::Error },
    #[error("{} could not be opened: {error}", .file.to_string_lossy())]
    Open { file: OsString, error: io::Error },
    #[error("{} could not be removed: {error}", .file.to_string_lossy())]
    Remove { file: OsString, error: io::Error },
}

impl LeftoverFailure {
    /// Whether this is the failure `known` is, of the same file, whatever the error of each.
    pub(super) fn repeats(&self, known: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(known) && self.file() == known.file()
    }

    /// The file it is about: none for the folder's listing.
    fn file(&self) -> Option<&OsStr> {
        match self {
            LeftoverFailure::List(_) => None,
            LeftoverFailure::Entry { file, .. } => Some(file),
            LeftoverFailure::Open { file, .. } => Some(file),
            LeftoverFailure::Remove { file, .. } => Some(file),
        }
    }
}

/// The leftovers of the image named `image` in `folder`, the folder it is in, listed through the handle. A folder
/// that cannot be listed, or an entry of it that cannot be read, is a failure the value carries; the entries after it
/// are still read.
pub(crate) fn leftovers_in(folder: &ReadDir, image: &OsStr) -> Leftovers {
    match folder.names() {
        Ok(names) => leftovers_among(image, names, |name| folder.kind_of(name)),
        Err(error) => Leftovers::unlisted(error),
    }
}

/// The leftovers of the image named `image` among `names`, a folder's listing, where `kind_of` says what a name is now.
fn leftovers_among(
    image: &OsStr,
    names: impl IntoIterator<Item = OsString>,
    kind_of: impl Fn(&OsStr) -> io::Result<Option<EntryKind>>,
) -> Leftovers {
    let prefix: Vec<u16> = image.encode_wide().chain(LEFTOVER_INFIX.encode_utf16()).collect();
    let mut leftovers = Leftovers::default();
    for name in names {
        if !starts_with(&name, &prefix) {
            continue;
        }
        match kind_of(&name) {
            Ok(Some(EntryKind::File)) => leftovers.names.push(name),
            // An update renames a regular file aside, never a link to one.
            Ok(Some(EntryKind::Symlink)) => {}
            Ok(Some(EntryKind::Directory)) => {}
            Ok(Some(EntryKind::Other)) => {}
            // Removed since the listing: nothing runs it.
            Ok(None) => {}
            Err(error) => leftovers.failures.push(LeftoverFailure::Entry { file: name, error }),
        }
    }
    leftovers
}

/// Whether `name` starts with `prefix`, compared as the file system compares names: ordinal, ignoring case.
pub(super) fn starts_with(name: &OsStr, prefix: &[u16]) -> bool {
    let name: Vec<u16> = name.encode_wide().collect();
    name.get(..prefix.len())
        // SAFETY: both slices are live for the call.
        .is_some_and(|start| unsafe { CompareStringOrdinal(start, prefix, true) } == CSTR_EQUAL)
}

#[cfg(test)]
#[path = "leftovers_tests.rs"]
mod leftovers_tests;
