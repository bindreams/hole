//! The outcome of reading a versioned file.

use std::sync::Arc;

use super::{frame, Chain, ChainError, VersionedState};
use crate::parse_error::ParseFailure;

/// The bytes of a file that was not interpreted, kept so a caller can still
/// salvage something from them (a token, for one). `Debug` prints the length
/// only: these bytes may hold an address or a password.
pub struct Raw(Vec<u8>);

impl Raw {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Raw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Raw(<{} bytes>)", self.0.len())
    }
}

/// What reading a file found. Never rewrites: a migrated value reaches disk at
/// the next `store`.
#[derive(Debug)]
pub enum Loaded<S> {
    /// No file: `ErrorKind::NotFound`, or a read that failed on a name found gone when it was examined.
    Absent,
    /// The read failed with an I/O error. Says nothing about the bytes, so it
    /// is not [`CannotRead`]: no rule that moves or refuses a file by what it
    /// holds may fire on it. A store and a remove give it a cell of its own
    /// per role (`Role::on_store_io_failure`, `Role::on_remove_io_failure`),
    /// and none of them destroys the file. `kind` says where the read failed. `error` is shared so that `decide` of an
    /// `update`, which only borrows this, can report it.
    Unreadable {
        error: Arc<std::io::Error>,
        kind: UnreadableKind,
    },
    /// Not JSON, a bad `version`, or the wrong shape for that version.
    Corrupt { failure: ParseFailure, raw: Raw },
    /// At or below the chain's floor: dropped on purpose.
    Obsolete { found: u32, raw: Raw },
    /// Above this release's version: never interpreted. `found` is `None` for
    /// a version too large for a `u32`.
    Newer { found: Option<u32>, raw: Raw },
    /// Read into the current schema; `found < S::VERSION` means it was
    /// migrated in memory.
    Current { value: S, found: u32 },
}

/// Where a read that failed with an I/O error failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadableKind {
    /// The directory did not open.
    Directory,
    /// The name holds something that is not a regular file (a link, a directory, a FIFO).
    NotAFile,
    /// A regular file of another account ([`Refusal::ForeignFile`](crate::dir::Refusal::ForeignFile)).
    ForeignFile,
    /// A regular file with a second name it must not have ([`Refusal::SecondName`](crate::dir::Refusal::SecondName)).
    SecondName,
    /// A regular file whose read failed.
    File,
    /// The read failed and the name could not be examined afterwards.
    Unprobed,
}

impl UnreadableKind {
    /// Whether what is at the name was refused (every later read refuses it too), as opposed to a read that failed.
    pub fn is_refusal(self) -> bool {
        match self {
            UnreadableKind::NotAFile => true,
            UnreadableKind::ForeignFile => true,
            // It is read again once its other name is gone.
            UnreadableKind::SecondName => false,
            UnreadableKind::Directory => false,
            UnreadableKind::File => false,
            UnreadableKind::Unprobed => false,
        }
    }
}

/// The two reasons a release cannot read a file that exists: it is newer than
/// this release, or it is corrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotRead {
    Newer,
    Corrupt,
}

impl std::fmt::Display for CannotRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CannotRead::Newer => f.write_str("it is from a newer release"),
            CannotRead::Corrupt => f.write_str("it is corrupt"),
        }
    }
}

/// Why a file that exists is not one to act on: the two causes of
/// [`CannotRead`], or a read that failed with an I/O error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhyUnreadable {
    CannotRead(CannotRead),
    /// Nothing is known about the bytes.
    ReadFailed(std::io::ErrorKind),
}

impl std::fmt::Display for WhyUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WhyUnreadable::CannotRead(why) => write!(f, "{why}"),
            WhyUnreadable::ReadFailed(kind) => write!(f, "the read failed ({kind})"),
        }
    }
}

impl<S> Loaded<S> {
    /// What a caller that acts on the file's value finds: `Ok(Some)` a value
    /// (migrated if it was older), `Ok(None)` nothing to act on (no file, or
    /// one the chain's floor dropped on purpose), `Err` a file that exists and
    /// is not one to act on. The one place a `Loaded` becomes an action.
    pub fn into_actionable(self) -> Result<Option<S>, WhyUnreadable> {
        match self {
            Loaded::Current { value, .. } => Ok(Some(value)),
            Loaded::Absent => Ok(None),
            Loaded::Obsolete { .. } => Ok(None),
            Loaded::Unreadable { error, .. } => Err(WhyUnreadable::ReadFailed(error.kind())),
            Loaded::Newer { .. } => Err(WhyUnreadable::CannotRead(CannotRead::Newer)),
            Loaded::Corrupt { .. } => Err(WhyUnreadable::CannotRead(CannotRead::Corrupt)),
        }
    }

    /// `Some` for exactly `Newer` and `Corrupt`.
    pub fn cannot_read(&self) -> Option<CannotRead> {
        match self {
            Loaded::Newer { .. } => Some(CannotRead::Newer),
            Loaded::Corrupt { .. } => Some(CannotRead::Corrupt),
            // No file: nothing to read.
            Loaded::Absent => None,
            // The read failed; the bytes are unknown, not unreadable.
            Loaded::Unreadable { .. } => None,
            // Read and dropped on purpose by the chain's floor.
            Loaded::Obsolete { .. } => None,
            // Read.
            Loaded::Current { .. } => None,
        }
    }
}

impl<S: VersionedState> Loaded<S> {
    /// Classifies one read of the `S` file named `file`. Logs a `warn!` for each unusual
    /// outcome and a `debug!` for a migrated one or one read as absent: name, versions and cause,
    /// never a value. A failure that is `known` already is a `debug!`. `at` says where a read that failed
    /// (other than by a missing file) failed, or `None` when the name turned out not to be there; it is asked only then,
    /// with the error.
    pub(crate) fn from_read(
        file: &str,
        read: std::io::Result<Vec<u8>>,
        known: bool,
        at: impl FnOnce(&std::io::Error) -> Option<UnreadableKind>,
    ) -> Self {
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // On Windows this can stand for a file that exists; see the module doc of `crate::versioned_file`.
                tracing::debug!(file, error = &e as &dyn std::error::Error, "state file read as absent");
                return Loaded::Absent;
            }
            Err(e) => {
                if known {
                    tracing::debug!(file, kind = ?e.kind(), error = &e as &dyn std::error::Error, "state file still could not be read");
                } else {
                    tracing::warn!(file, kind = ?e.kind(), error = &e as &dyn std::error::Error, "state file could not be read");
                }
                return match at(&e) {
                    Some(kind) => Loaded::Unreadable {
                        error: Arc::new(e),
                        kind,
                    },
                    None => Loaded::Absent,
                };
            }
        };
        let version = match frame::read_version(&bytes, S::UNVERSIONED_AS) {
            Ok(version) => version,
            Err(failure) => {
                tracing::warn!(file, %failure, "state file is corrupt");
                return Loaded::Corrupt {
                    failure,
                    raw: Raw::new(bytes),
                };
            }
        };
        let found = match version.within(S::VERSION) {
            Ok(found) => found,
            Err(found) => {
                tracing::warn!(
                    file,
                    found = found.map_or_else(|| "beyond u32".to_owned(), |v| v.to_string()),
                    supported = S::VERSION,
                    "state file is from a newer release"
                );
                return Loaded::Newer {
                    found,
                    raw: Raw::new(bytes),
                };
            }
        };
        match <S as Chain>::decode(found, &bytes) {
            Ok(value) => {
                if found < S::VERSION {
                    tracing::debug!(file, found, supported = S::VERSION, "state file migrated in memory");
                }
                Loaded::Current { value, found }
            }
            Err(ChainError::Obsolete) => {
                tracing::warn!(
                    file,
                    found,
                    supported = S::VERSION,
                    "state file version is no longer supported"
                );
                Loaded::Obsolete {
                    found,
                    raw: Raw::new(bytes),
                }
            }
            Err(ChainError::Shape(failure)) => {
                tracing::warn!(file, found, %failure, "state file is corrupt");
                Loaded::Corrupt {
                    failure,
                    raw: Raw::new(bytes),
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "loaded_tests.rs"]
mod loaded_tests;
