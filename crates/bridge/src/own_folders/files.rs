//! The files Hole keeps in its state folder and its log folder, by name: what each holds and in which folder it lives.

use std::ffi::{OsStr, OsString};
use std::io;

use hole_common::layout::FolderLayout;
use hole_common::logging::{dir_rotate, ProcessKind};
use tun_engine::routing::failclosed::{boottime_witness, lockdown_state};
use tun_engine::routing::state as route_state;
use util::dir::{written_through, Dir};
use util::versioned_file::{self, VersionedState};

use super::{platform, FolderKind, ServiceFolder};
use crate::state_layout::{StartupPreferenceV1, StateLayout};
use crate::{dns_state, plugin_state, settings, target};

/// What a file of Hole's holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnFile {
    /// What a run did to the computer, for the next one to undo or to report.
    CrashRecord,
    /// What the person chose, how far updates have brought the folder, the boot whose startup choice was handled last, what
    /// Hole keeps for its reports, and a lock that a start does not hold. May hold passwords.
    Setting,
    Log,
}

impl FolderKind {
    /// Whether a take of the folder takes the files that live in a folder of the kind `home`. One folder can be both,
    /// and is taken as the state folder.
    fn takes(self, home: FolderKind) -> bool {
        match (self, home) {
            (FolderKind::State, _) => true,
            (FolderKind::Logs, FolderKind::Logs) => true,
            (FolderKind::Logs, FolderKind::State | FolderKind::Service(_)) => false,
            (FolderKind::Service(ServiceFolder::State), _) => true,
            // Its permissions are repaired, and the files in it stay as they are.
            (FolderKind::Service(ServiceFolder::Logs), _) => false,
            // None of the files is right in it, only in the folders below it.
            (FolderKind::Service(ServiceFolder::Root), _) => false,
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
    (settings::STATE_FILE_NAME, OwnFile::Setting, FolderKind::State),
    (StartupPreferenceV1::FILE_NAME, OwnFile::Setting, FolderKind::State),
    (StateLayout::STAMP_FILE, OwnFile::Setting, FolderKind::State),
    (lockdown_state::STATE_FILE_NAME, OwnFile::Setting, FolderKind::State),
    (boottime_witness::STATE_FILE_NAME, OwnFile::Setting, FolderKind::State),
];

/// The files with one name that a take of a folder of the kind `folder` takes. They are looked up by that name, as the
/// bridge does, so the volume decides which other spellings match.
pub(crate) fn fixed(folder: FolderKind) -> impl Iterator<Item = (&'static str, OwnFile)> {
    let of_the_platform = platform::OF_THE_PLATFORM
        .iter()
        .map(|(name, file)| (*name, *file, FolderKind::State));
    FIXED
        .iter()
        .copied()
        .chain(of_the_platform)
        .filter(move |(.., home)| folder.takes(*home))
        .map(|(name, file, _)| (name, file))
}

/// The file of Hole's that has this name out of many of its kind, or `None`, in a folder of the kind `folder`: a crash
/// marker or a log, in either kind of folder; a DNS record that was superseded; a route record that names a start of the
/// computer. Also a backup, or the temp file of a store that was cut short, of such a route record or of a file with one
/// name: it may hold what that file held. In any letter case: the volume may take the name for Hole's.
pub(crate) fn numbered(folder: FolderKind, name: &OsStr) -> Option<OwnFile> {
    let name = name.to_ascii_lowercase();
    if tombstone::is_marker_name(&name) {
        return Some(OwnFile::CrashRecord);
    }
    if folder.takes(FolderKind::State) && dns_state::is_superseded_name(&name) {
        return Some(OwnFile::CrashRecord);
    }
    let is_route_record = |name: &OsStr| folder.takes(FolderKind::State) && route_state::start_named_by(name).is_some();
    if is_route_record(&name) {
        return Some(OwnFile::CrashRecord);
    }
    let made_of = match versioned_file::live_name_of(&name) {
        Some(own) => Some(own),
        None => written_through(&name).and_then(|own| std::str::from_utf8(own).ok()),
    };
    if made_of
        .is_some_and(|made_of| fixed(folder).any(|(own, _)| own == made_of) || is_route_record(OsStr::new(made_of)))
    {
        return Some(OwnFile::Setting);
    }
    let is_a_log = ProcessKind::ALL
        .iter()
        .flat_map(|kind| dir_rotate::names_of(OsStr::new(kind.log_file())))
        .any(|own| name.eq_ignore_ascii_case(&own));
    is_a_log.then_some(OwnFile::Log)
}

/// Calls `f` with every file of Hole's in `folder`, one of the kind `kind`, but the lock file: with each fixed name, there
/// or not, and then with each numbered one that is there. Ends at the first error; `not_listed` makes the one of a folder
/// that cannot be listed.
pub(super) fn each<E>(
    kind: FolderKind,
    folder: &Dir,
    not_listed: impl FnOnce(io::Error) -> E,
    mut f: impl FnMut(&OsStr, OwnFile) -> Result<(), E>,
) -> Result<(), E> {
    for (name, file) in fixed(kind) {
        f(OsStr::new(name), file)?;
    }
    let mut names = folder.reader().and_then(|reader| reader.names()).map_err(not_listed)?;
    names.sort();
    for name in names {
        if let Some(file) = numbered(kind, &name) {
            f(&name, file)?;
        }
    }
    Ok(())
}

/// The longest name every volume takes: 255 bytes on Linux, and no fewer characters elsewhere.
const LONGEST_NAME: usize = 255;

/// Whether something of the name `name` was moved to one of [`aside_name`]'s names and is still in `folder`.
#[cfg(target_os = "macos")]
pub(super) fn has_set_aside(folder: &Dir, name: &OsStr) -> io::Result<bool> {
    let first = aside_name(name, 1).into_encoded_bytes();
    let names = folder.reader()?.names()?;
    Ok(names.iter().any(|found| found.as_encoded_bytes().starts_with(&first)))
}

/// The `n`th name an unused file is moved to: its own name, cut short if need be, plus a `.set-aside` suffix. Hole reads
/// no such name.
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
