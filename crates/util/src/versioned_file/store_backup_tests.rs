//! The backups `store`, `remove` and `move_aside` leave, and what they do when
//! a rename or a delete is refused.

use crate::versioned_file::fixtures::UpdateShortcuts;
use crate::versioned_file::UpdateOutcome;
use std::ffi::OsStr;
use std::io;
use std::sync::Arc;

use garter::test_utils::WaitableWriter;
use garter::tracing_test::set_default_in_current_thread;

use super::{remove_leftover_backups, DefaultPlacement, Fs, VersionedFile};
use crate::dir::Dir;
use crate::versioned_file::fixtures::{dir, names, put, unreadable_bytes, DecisionFile};
use crate::versioned_file::CannotRead;

fn plain() -> DefaultPlacement {
    DefaultPlacement::default()
}

fn decision(value: &str) -> DecisionFile {
    DecisionFile {
        value: value.to_string(),
    }
}

fn read(dir: &tempfile::TempDir, name: &str) -> Vec<u8> {
    std::fs::read(dir.path().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[skuld::test]
fn remove_and_move_aside_in_a_missing_directory_find_nothing_and_create_nothing() {
    let dir = dir();
    let missing = dir.path().join("not-there");
    let file = VersionedFile::<DecisionFile>::new(&missing);

    assert_eq!(file.remove().unwrap(), UpdateOutcome::Absent);
    assert_eq!(file.move_aside().unwrap(), None);
    assert!(!missing.exists(), "a removal must not create the directory");
}

// Backups =============================================================================================================

fn capture() -> (impl tracing::Subscriber + Send + Sync, WaitableWriter) {
    let writer = WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    (subscriber, writer)
}

struct FailsPublish;

impl Fs for FailsPublish {
    fn publish(&self, _staged: crate::dir::Staged<'_>) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}

struct NoRename;

impl Fs for NoRename {
    fn rename_noreplace(
        &self,
        _dir: &crate::dir::Dir,
        _from: &std::ffi::OsStr,
        _to: &std::ffi::OsStr,
    ) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[skuld::test]
fn a_backup_is_logged_only_once_the_publish_after_it_has_succeeded() {
    let (subscriber, log) = capture();
    let _guard = set_default_in_current_thread(subscriber);
    let dir = dir();
    put(&dir, "decision.json", unreadable_bytes(CannotRead::Newer));

    let result =
        VersionedFile::<DecisionFile>::with_fs(dir.path(), Arc::new(FailsPublish)).store(&decision("new"), &plain());

    assert!(result.is_err());
    let after_failure = log.snapshot();
    assert!(
        !after_failure.contains("backed up a state file"),
        "a backup taken back is not logged: {after_failure}"
    );
    assert_eq!(names(&dir), ["decision.json"]);

    VersionedFile::<DecisionFile>::new(dir.path())
        .store(&decision("new"), &plain())
        .unwrap();

    let log = log.snapshot();
    assert_eq!(log.matches("backed up a state file").count(), 1, "{log}");
    assert!(log.contains("decision.json.unreadable.bak"), "{log}");
}

#[skuld::test]
fn move_aside_logs_the_backup_it_makes() {
    let (subscriber, log) = capture();
    let _guard = set_default_in_current_thread(subscriber);
    let dir = dir();
    put(&dir, "decision.json", unreadable_bytes(CannotRead::Newer));

    VersionedFile::<DecisionFile>::new(dir.path()).move_aside().unwrap();

    let log = log.snapshot();
    assert_eq!(log.matches("moved a state file aside").count(), 1, "{log}");
    assert!(log.contains("decision.json.unreadable.bak"), "{log}");
}

/// A filesystem with no no-replace rename is an error that names the file and says why; nothing is moved and no
/// backup is made, since a link and a delete would race the writers the rename exists to exclude.
#[skuld::test]
fn without_a_no_clobber_rename_move_aside_fails_naming_the_file_and_moves_nothing() {
    let dir = dir();
    let original = unreadable_bytes(CannotRead::Newer);
    put(&dir, "decision.json", original);

    let err = VersionedFile::<DecisionFile>::with_fs(dir.path(), Arc::new(NoRename))
        .move_aside()
        .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    let text = err.to_string();
    assert!(text.contains("decision.json"), "{text}");
    assert!(!text.contains(&dir.path().display().to_string()), "{text}");
    assert!(text.contains("no-replace rename"), "{text}");
    assert_eq!(read(&dir, "decision.json"), original, "the original is still there");
    assert_eq!(names(&dir), ["decision.json"], "no backup");
}

/// `create_new` has no `Fs` seam for its claim, so the error it returns where the claim's rename answers `Unsupported`
/// is checked where it is made.
#[skuld::test]
fn the_error_for_a_filesystem_with_no_noreplace_rename_names_the_file_not_the_directory() {
    let dir = dir();

    let err = VersionedFile::<DecisionFile>::new(dir.path()).no_noreplace_rename();

    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    let text = err.to_string();
    assert!(
        text.contains(<DecisionFile as crate::versioned_file::VersionedState>::FILE_NAME),
        "{text}"
    );
    assert!(!text.contains(&dir.path().display().to_string()), "{text}");
    assert!(text.contains("no-replace rename"), "{text}");
}

/// A refusal of the rename itself, as a sticky directory or a security module
/// answers it. Not "unavailable": a link made instead would be allowed where
/// the rename was not, and would leave a backup beside a file that stays.
struct RenameRefused;

impl Fs for RenameRefused {
    fn rename_noreplace(
        &self,
        _dir: &crate::dir::Dir,
        _from: &std::ffi::OsStr,
        _to: &std::ffi::OsStr,
    ) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}

#[skuld::test]
fn a_refused_rename_fails_move_aside_and_leaves_no_backup() {
    let dir = dir();
    let original = unreadable_bytes(CannotRead::Newer);
    put(&dir, "decision.json", original);

    let err = VersionedFile::<DecisionFile>::with_fs(dir.path(), Arc::new(RenameRefused))
        .move_aside()
        .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(read(&dir, "decision.json"), original, "the original is still there");
    assert_eq!(names(&dir), ["decision.json"], "no backup");
}

#[skuld::test]
fn a_refused_rename_fails_remove_and_leaves_no_backup() {
    let dir = dir();
    let original = unreadable_bytes(CannotRead::Newer);
    put(&dir, "decision.json", original);

    let err = VersionedFile::<DecisionFile>::with_fs(dir.path(), Arc::new(RenameRefused))
        .remove()
        .unwrap_err();

    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(read(&dir, "decision.json"), original, "the original is still there");
    assert_eq!(names(&dir), ["decision.json"], "no backup");
}

// Leftover backup names ===============================================================================================

/// What the process of a cut-off store never got to: neither the publish nor taking the backup back.
struct DiesAfterTheBackup;

impl Fs for DiesAfterTheBackup {
    fn publish(&self, _staged: crate::dir::Staged<'_>) -> io::Result<()> {
        Err(io::ErrorKind::Interrupted.into())
    }

    fn remove_file(&self, _dir: &Dir, _name: &OsStr) -> io::Result<()> {
        Err(io::ErrorKind::Interrupted.into())
    }
}

#[skuld::test]
fn the_backup_names_cut_off_stores_left_are_removed_and_real_backups_stay() {
    let dir = dir();
    let corrupt = unreadable_bytes(CannotRead::Corrupt);
    put(&dir, "decision.json", corrupt);
    put(&dir, "decision.json.unreadable.bak", b"an earlier file");
    for _ in 0..2 {
        VersionedFile::<DecisionFile>::with_fs(dir.path(), Arc::new(DiesAfterTheBackup))
            .store(&decision("new"), &plain())
            .unwrap_err();
    }
    assert_eq!(
        names(&dir),
        [
            "decision.json",
            "decision.json.unreadable.2.bak",
            "decision.json.unreadable.3.bak",
            "decision.json.unreadable.bak"
        ],
        "guard: each store left a name"
    );

    remove_leftover_backups(&Dir::open(dir.path(), false, None).unwrap());

    assert_eq!(names(&dir), ["decision.json", "decision.json.unreadable.bak"]);
    assert_eq!(read(&dir, "decision.json"), corrupt);
    assert_eq!(read(&dir, "decision.json.unreadable.bak"), b"an earlier file");
}

#[skuld::test]
fn a_second_name_no_store_makes_is_not_removed() {
    let dir = dir();
    put(&dir, "live.json", b"{}");
    let not_holes = [
        // 0.7.2's backup of a file it could not parse.
        "live.json.2026-12-23T10-00-00Z.bak",
        "live.json.bak",
        "live.json.unreadable",
        "live.json.unreadable..bak",
        "live.json.unreadable.+2.bak",
        "live.json.unreadable.0.bak",
        "live.json.unreadable.02.bak",
        "live.json.unreadable.1.bak",
        "live.json.unreadable.x.bak",
        "other.json.unreadable.bak",
    ];
    for name in not_holes {
        std::fs::hard_link(dir.path().join("live.json"), dir.path().join(name)).unwrap();
    }

    remove_leftover_backups(&Dir::open(dir.path(), false, None).unwrap());

    let mut expected = vec!["live.json"];
    expected.extend(not_holes);
    expected.sort_unstable();
    assert_eq!(names(&dir), expected);
}
