//! What every account on the computer may know of Hole: whether it is connected, and whether it blocks the network.
//!
//! The installed service publishes it as one line of JSON at one fixed place: a registry value on Windows, a file on a
//! Mac. The line names the service's process, and a reader believes it only while that process runs, so what a crash or
//! a restart leaves behind is not taken for the present state.
//!
//! Limit: a session that ends by itself is noticed only when a client asks for the bridge's `Status` or `Metrics`. Until
//! then the line goes on saying `connected`.
//!
//! Programs outside Hole read the same line. Within a [`VERSION`], fields may be added, and none changes its meaning or
//! goes.

use std::io;

use cosca::identity::{Liveness, Platform, ProcessId, ProcessIdRecord, RECORD_VERSION};
use hole_common::edition::Edition;
use hole_common::protocol::ConnectionState;
use serde::{Deserialize, Serialize};
use util::parse_error::ParseFailure;

use crate::status_publisher::LinePlace;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::{StatusReader, StatusWriter, FILE_NAME};

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub(crate) use windows::{remove_installed, StatusReader, StatusWriter};

/// The line's format. A reader takes any other for a line it does not know.
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicConnection {
    Connected,
    Connecting,
    Disconnecting,
    Disconnected,
}

/// The state that is published so. Two states have one word, `connecting`, which is read as the first connecting.
impl From<PublicConnection> for ConnectionState {
    fn from(connection: PublicConnection) -> Self {
        match connection {
            PublicConnection::Connected => ConnectionState::Connected,
            PublicConnection::Connecting => ConnectionState::Connecting,
            PublicConnection::Disconnecting => ConnectionState::Disconnecting,
            PublicConnection::Disconnected => ConnectionState::Stopped,
        }
    }
}

/// Whether Hole refuses traffic outside the tunnel, as it last measured it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicBlock {
    /// Also while connected with the kill switch.
    On,
    Off,
    /// Hole could not rule a block out. Also a word that only a later version knows.
    #[serde(other)]
    Unknown,
}

impl PublicBlock {
    /// Whether it says if there is a block.
    pub(crate) fn is_measured(self) -> bool {
        match self {
            PublicBlock::On => true,
            PublicBlock::Off => true,
            PublicBlock::Unknown => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicStatus {
    pub connection: PublicConnection,
    pub block: PublicBlock,
}

/// A status as it was published once. Two publications of one status differ in their edition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub status: PublicStatus,
    pub edition: Edition,
}

/// What the installed service last published. `None` if that is not current: the service does not run, has published
/// nothing, or is of a version whose line this one does not know.
pub fn read() -> Option<Publication> {
    StatusReader::installed().read()
}

#[derive(Serialize, Deserialize)]
struct Line {
    version: u32,
    edition: Edition,
    pid: u32,
    /// When the process started, as the system keeps it: on Windows in 100 ns since 1601-01-01 UTC, on a Mac in
    /// microseconds since 1970-01-01 UTC.
    #[serde(with = "decimal")]
    started: u64,
    connection: PublicConnection,
    block: PublicBlock,
}

/// A number as decimal text: a start time is more than many languages hold exactly in a number of JSON.
mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(number: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(number)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl Publication {
    /// The line of this publication by this process.
    fn line(&self) -> io::Result<String> {
        let record = ProcessId::current().to_record().map_err(io::Error::other)?;
        let line = Line {
            version: VERSION,
            edition: self.edition.clone(),
            pid: record.pid,
            started: record.token,
            connection: self.status.connection,
            block: self.status.block,
        };
        Ok(serde_json::to_string(&line)?)
    }

    /// What `line` says.
    fn current(line: &str) -> Result<Publication, NotCurrent> {
        let line: Line = serde_json::from_str(line).map_err(|e| NotCurrent::Text(ParseFailure::from(&e)))?;
        if line.version != VERSION {
            return Err(NotCurrent::Version(line.version));
        }
        let writer = ProcessId::try_from(ProcessIdRecord {
            version: RECORD_VERSION,
            platform: Platform::current(),
            pid: line.pid,
            token: line.started,
            boot_id: None,
            pid_ns: None,
            token_kind: None,
        })?;
        runs(writer.is_alive())?;
        Ok(Publication {
            status: PublicStatus {
                connection: line.connection,
                block: line.block,
            },
            edition: line.edition,
        })
    }
}

/// Why a reader is told nothing.
#[derive(Debug, thiserror::Error)]
enum NotCurrent {
    #[error("there is none, or it could not be read")]
    Place(#[from] io::Error),
    #[error("it cannot be understood: {0}")]
    Text(ParseFailure),
    #[error("it has version {0}")]
    Version(u32),
    #[error("it names no process")]
    Process(#[from] cosca::error::Error),
    #[error("the process that wrote it has ended")]
    Ended,
    #[error("the system did not tell whether the process that wrote it runs")]
    Unknown,
}

fn runs(writer: Liveness) -> Result<(), NotCurrent> {
    match writer {
        Liveness::Alive => Ok(()),
        Liveness::Dead => Err(NotCurrent::Ended),
        Liveness::Unknown => Err(NotCurrent::Unknown),
    }
}

impl LinePlace for StatusWriter {
    fn publish(&self, publication: &Publication) -> io::Result<()> {
        self.put(&publication.line()?)
    }

    fn withdraw(&self) -> io::Result<()> {
        self.take_away()
    }
}

impl StatusReader {
    /// What was last published, if it is current.
    pub(crate) fn read(&self) -> Option<Publication> {
        let current = self.line().map_err(NotCurrent::from);
        let current = current.and_then(|line| Publication::current(&line));
        current
            .inspect_err(|e| {
                tracing::debug!(error = e as &dyn std::error::Error, "the public status is not current");
            })
            .ok()
    }
}

#[cfg(test)]
#[path = "public_status_tests.rs"]
pub(crate) mod public_status_tests;
