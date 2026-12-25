//! The files Hole keeps in its state folder and its log folder, by name: what each holds and in which folder it lives.

use std::ffi::{OsStr, OsString};

use hole_common::logging::{dir_rotate, ProcessKind};
use tun_engine::routing::failclosed::{boottime_witness, lockdown_state};
use tun_engine::routing::state as route_state;

use super::{platform, FolderKind};
use crate::{dns_state, plugin_state, target};

/// What a file of Hole's holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OwnFile {
    /// What a run did to the computer, for the next one to undo or to report.
    CrashRecord,
    /// What the person chose, and what Hole keeps for its reports. May hold passwords.
    Setting,
    Log,
}

impl FolderKind {
    /// Whether a take of the folder takes the files that live in a folder of the kind `home`. One folder can be both,
    /// and is taken as the state folder.
    fn takes(self, home: FolderKind) -> bool {
        match (self, home) {
            (FolderKind::State, _) => true,
            (FolderKind::Logs, FolderKind::State) => false,
            (FolderKind::Logs, FolderKind::Logs) => true,
        }
    }
}

/// Every file of Hole's with one name, and the folder it lives in, but the lock file, which a take has before it takes
/// any other.
const FIXED: &[(&str, OwnFile, FolderKind)] = &[
    (route_state::STATE_FILE_NAME, OwnFile::CrashRecord, FolderKind::State),
    (dns_state::STATE_FILE_NAME, OwnFile::CrashRecord, FolderKind::State),
    (dns_state::SUPERSEDED_FILE_NAME, OwnFile::CrashRecord, FolderKind::State),
    (plugin_state::STATE_FILE_NAME, OwnFile::CrashRecord, FolderKind::State),
    (
        hole_common::update_marker::MARKER_FILE,
        OwnFile::CrashRecord,
        FolderKind::Logs,
    ),
    (target::STATE_FILE_NAME, OwnFile::Setting, FolderKind::State),
    (
        target::STARTUP_PREFERENCE_FILE_NAME,
        OwnFile::Setting,
        FolderKind::State,
    ),
    (lockdown_state::STATE_FILE_NAME, OwnFile::Setting, FolderKind::State),
    (boottime_witness::STATE_FILE_NAME, OwnFile::Setting, FolderKind::State),
];

/// The files with one name that a take of a folder of the kind `folder` takes. They are looked up by that name, as the
/// bridge does it: which other spellings a volume opens them by is its own.
pub(super) fn fixed(folder: FolderKind) -> impl Iterator<Item = (&'static str, OwnFile)> {
    let of_the_platform = platform::CRASH_RECORDS
        .iter()
        .map(|name| (*name, OwnFile::CrashRecord, FolderKind::State));
    FIXED
        .iter()
        .copied()
        .chain(of_the_platform)
        .filter(move |(.., home)| folder.takes(*home))
        .map(|(name, file, _)| (name, file))
}

/// The file of Hole's that has this name out of many of its kind (a crash marker or a log), or `None`. A folder of either
/// kind can have it. In any letter case, as what reads them finds them in a listing.
pub(super) fn numbered(name: &OsStr) -> Option<OwnFile> {
    if tombstone::is_marker_name(name) {
        return Some(OwnFile::CrashRecord);
    }
    let is_a_log = ProcessKind::ALL
        .iter()
        .flat_map(|kind| dir_rotate::names_of(OsStr::new(kind.log_file())))
        .any(|own| name.eq_ignore_ascii_case(&own));
    is_a_log.then_some(OwnFile::Log)
}

/// The longest name every volume takes: 255 bytes on Linux, and no fewer characters elsewhere.
const LONGEST_NAME: usize = 255;

/// The `n`th name that something not to be used is moved to: its own, cut short if need be, and what says so.
/// No name here is one Hole reads.
pub(super) fn aside_name(name: &OsStr, n: u64) -> OsString {
    let suffix = match n {
        1 => ".set-aside".to_owned(),
        n => format!(".set-aside.{n}"),
    };
    let mut aside = name.to_string_lossy().into_owned();
    aside.truncate(aside.floor_char_boundary(LONGEST_NAME - suffix.len()));
    aside.push_str(&suffix);
    aside.into()
}

#[cfg(test)]
#[path = "files_tests.rs"]
mod files_tests;
