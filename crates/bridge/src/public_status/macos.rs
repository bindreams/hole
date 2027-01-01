//! A file in the folder that the service's state folder is in.

use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use util::dir::{Dir, ReadDir};

use crate::own_folders::service::ServiceFolders;

pub(crate) const FILE_NAME: &str = "status.json";

/// Every account reads the file, and its owner alone changes it.
const MODE: u32 = 0o644;

#[allow(dead_code, reason = "the service publishes with it in the next change")]
pub(crate) struct StatusWriter {
    folder: Dir,
    owner: (u32, u32),
}

#[allow(dead_code, reason = "the service publishes with it in the next change")]
impl StatusWriter {
    /// `folder` is the one that the service's state folder is in.
    pub(crate) fn of_the_service(folder: Dir) -> Self {
        Self::owned_by((0, 0), folder)
    }

    /// For a test, whose own account stands in for root.
    pub(crate) fn owned_by(owner: (u32, u32), folder: Dir) -> Self {
        Self { folder, owner }
    }

    pub(super) fn put(&self, line: &str) -> io::Result<()> {
        self.folder
            .write_atomic(OsStr::new(FILE_NAME), line.as_bytes(), Some(self.owner), |temp| {
                temp.set_permissions(std::fs::Permissions::from_mode(MODE))
            })
    }

    /// Takes the line away. That there is none is success.
    pub(crate) fn withdraw(&self) -> io::Result<()> {
        match self.folder.unlink(OsStr::new(FILE_NAME)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

pub(crate) struct StatusReader {
    folder: PathBuf,
    /// The one account whose file is believed.
    owner: u32,
}

impl StatusReader {
    pub(crate) fn installed() -> Self {
        Self::of_the_account(0, ServiceFolders::installed().root)
    }

    /// For a test, whose own account stands in for root.
    pub(crate) fn of_the_account(owner: u32, folder: PathBuf) -> Self {
        Self { folder, owner }
    }

    pub(super) fn line(&self) -> io::Result<String> {
        let bytes = ReadDir::open(&self.folder)?.read_of_owner(OsStr::new(FILE_NAME), self.owner)?;
        String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
#[path = "macos_tests.rs"]
pub(super) mod macos_tests;
