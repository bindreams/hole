//! `migrate` over real folders. Each layout below is a release's chain of steps over up to three small files; all of
//! them share [`STAMP`], so running two in one folder is updating from one release to the other.

use std::cell::Cell;
use std::ffi::OsStr;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use file_lock::Exclusive;
use garter::test_utils::WaitableWriter;
use garter::tracing_test::set_default_in_current_thread;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use super::{migrate, migrate_with, FolderLayout, LayoutStamp, Migrated, Step, StepError, StepFolder};
use util::dir::{Dir, ReadDir, Refusal};
use util::versioned_file::{
    DefaultPlacement, Fs, Loaded, Obsolete, Placement, Role, Schema, VersionedFile, VersionedState,
};

const STAMP: &str = "stamp.json";
const STAMP_BACKUP: &str = "stamp.json.unreadable.bak";
const EDITED: &str = r#"{"version":1,"value":"edited"}"#;
const LOCK: &str = "layout.lock";

// The files the steps make ============================================================================================

macro_rules! file {
    ($name:ident, $file:literal) => {
        #[derive(Debug, Serialize, Deserialize)]
        struct $name {
            value: String,
        }

        impl Schema for $name {
            const VERSION: u32 = 1;
            type Prev = Obsolete<0>;
            fn upgrade(prev: Obsolete<0>) -> Self {
                match prev {}
            }
        }

        impl VersionedState for $name {
            const FILE_NAME: &'static str = $file;
            const ROLE: Role = Role::Decision;
        }
    };
}

file!(First, "first.json");
file!(Second, "second.json");
file!(Third, "third.json");

// The steps and the layouts ===========================================================================================

thread_local! {
    /// The value of the files the steps make on this thread.
    static AUTHOR: Cell<&'static str> = const { Cell::new("") };
}

fn make_first(folder: &StepFolder<'_>) -> Result<(), StepError> {
    folder.create(First {
        value: AUTHOR.get().to_owned(),
    })?;
    Ok(())
}

fn make_second(folder: &StepFolder<'_>) -> Result<(), StepError> {
    folder.create(Second {
        value: AUTHOR.get().to_owned(),
    })?;
    Ok(())
}

/// Copies the value out of step 2's file, or an empty one where there is none to copy.
fn make_third(folder: &StepFolder<'_>) -> Result<(), StepError> {
    let value = match folder.read::<Second>()? {
        Loaded::Current { value: second, .. } => second.value,
        _ => String::new(),
    };
    folder.create(Third { value })?;
    Ok(())
}

fn make_nothing(_folder: &StepFolder<'_>) -> Result<(), StepError> {
    Ok(())
}

fn fail(_folder: &StepFolder<'_>) -> Result<(), StepError> {
    Err(StepError::Write {
        file: "failing.json",
        error: io::Error::other("the step fails").into(),
    })
}

fn make_first_then_fail(folder: &StepFolder<'_>) -> Result<(), StepError> {
    make_first(folder)?;
    fail(folder)
}

fn make_first_and_second(folder: &StepFolder<'_>) -> Result<(), StepError> {
    make_first(folder)?;
    make_second(folder)
}

macro_rules! layout {
    ($name:ident, $steps:expr) => {
        struct $name;

        impl FolderLayout for $name {
            const STAMP_FILE: &'static str = STAMP;
            const STEPS: &'static [Step] = $steps;
        }
    };
}

layout!(OneStep, &[make_first]);
layout!(TwoSteps, &[make_first, make_second]);
layout!(ThreeSteps, &[make_first, make_second, make_third]);
layout!(SecondFails, &[make_first, fail]);
layout!(CutOff, &[make_first_then_fail]);
layout!(Whole, &[make_first_and_second]);
layout!(NothingThenFirst, &[make_nothing, make_first]);

util::assert_contiguous!(LayoutStamp<OneStep>);

// Helpers =============================================================================================================

fn dir() -> TempDir {
    tempfile::tempdir().expect("tempdir")
}

/// The folder's lock, held.
fn lock(dir: &TempDir) -> Exclusive {
    Exclusive::acquire(&dir.path().join(LOCK), None).expect("the folder's lock")
}

fn run<L: FolderLayout>(dir: &TempDir) -> Migrated {
    migrate::<L>(&lock(dir), &DefaultPlacement::default())
}

fn put(dir: &TempDir, name: &str, bytes: &str) {
    std::fs::write(dir.path().join(name), bytes).expect("fixture write");
}

fn put_stamp(dir: &TempDir, layout: u32) {
    put(dir, STAMP, &format!(r#"{{"version":1,"layout":{layout}}}"#));
}

fn text(dir: &TempDir, name: &str) -> String {
    std::fs::read_to_string(dir.path().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn json(dir: &TempDir, name: &str) -> serde_json::Value {
    serde_json::from_str(&text(dir, name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The whole stamp file, as plain JSON: its format is what other releases read.
fn assert_stamp(dir: &TempDir, layout: u32) {
    assert_eq!(json(dir, STAMP), serde_json::json!({ "version": 1, "layout": layout }));
}

fn assert_write_failed(error: &StepError, name: &str, why: &str) {
    match error {
        StepError::Write { file, error } => assert_eq!((*file, error.to_string().as_str()), (name, why)),
        other => panic!("{other:?}"),
    }
}

/// `migrated` stopped at layout `at` because `name` could not be read.
fn assert_stopped_by_a_read(migrated: &Migrated, at: u32, name: &str) {
    match migrated {
        Migrated::Stopped {
            reached,
            error: StepError::Read { file, .. },
        } => assert_eq!((*reached, *file), (at, name)),
        other => panic!("{other:?}"),
    }
    assert!(!migrated.may_write_newest_layout());
}

/// [`run`] while no read of `name` succeeds, but for Unix root's (see [`reads_anyway`]).
fn run_denied_reads<L: FolderLayout>(dir: &TempDir, name: &str) -> Migrated {
    let path = dir.path().join(name);
    #[cfg(windows)]
    {
        let _held = util::dir::testing::held_without_sharing(&path);
        // Backup rights, which an elevated runner has, read through the holder.
        util::dir::testing::as_unprivileged_thread(|| run::<L>(dir))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        run::<L>(dir)
    }
}

/// Whether the file [`run_denied_reads`] denied is readable all the same, as it is to root.
#[cfg(unix)]
fn reads_anyway(dir: &TempDir, name: &str) -> bool {
    std::fs::File::open(dir.path().join(name)).is_ok()
}

/// The names in the folder, but for the lock every run takes.
fn names(dir: &TempDir) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name != LOCK)
        .collect();
    names.sort();
    names
}

// What each stamp runs ================================================================================================

#[skuld::test]
fn a_fresh_folder_runs_every_step_and_records_the_top() {
    let dir = dir();

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 3 }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), ["first.json", "second.json", STAMP, "third.json"]);
    assert_stamp(&dir, 3);
    assert!(migrated.may_write_newest_layout());
}

#[skuld::test]
fn a_folder_at_the_top_runs_nothing() {
    let dir = dir();
    put_stamp(&dir, 3);

    let migrated = run::<ThreeSteps>(&dir);

    assert!(matches!(migrated, Migrated::AtTop { layout: 3 }), "{migrated:?}");
    assert!(migrated.may_write_newest_layout());
    assert_eq!(names(&dir), [STAMP]);
    assert_stamp(&dir, 3);
}

#[skuld::test]
fn a_skipped_folder_runs_only_the_missing_steps() {
    let dir = dir();
    put_stamp(&dir, 1);
    AUTHOR.set("step 2");

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 1, to: 3 }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), ["second.json", STAMP, "third.json"]);
    assert_eq!(json(&dir, "third.json")["value"], "step 2");
    assert_stamp(&dir, 3);
}

#[skuld::test]
fn a_newer_stamp_runs_nothing() {
    let dir = dir();
    put_stamp(&dir, 5);

    let migrated = run::<TwoSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Newer { found: 5, known: 2 }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), [STAMP]);
    assert_stamp(&dir, 5);
    assert!(migrated.may_write_newest_layout());
}

fn assert_reruns_and_backs_up(old_stamp: &str) {
    let dir = dir();
    put(&dir, "first.json", EDITED);
    put(&dir, STAMP, old_stamp);

    let migrated = run::<TwoSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 2 }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), ["first.json", "second.json", STAMP, STAMP_BACKUP]);
    assert_eq!(text(&dir, "first.json"), EDITED);
    assert_stamp(&dir, 2);
    assert_eq!(text(&dir, STAMP_BACKUP), old_stamp);
}

#[skuld::test]
fn a_corrupt_stamp_reruns_and_is_backed_up() {
    assert_reruns_and_backs_up("garbage");
}

#[skuld::test]
fn a_stamp_of_a_newer_schema_reruns_and_is_backed_up() {
    assert_reruns_and_backs_up(r#"{"version":2,"layout":2}"#);
}

/// Every read is refused as one of a file the folder's owner cannot vouch for.
struct NotVouchedFor;

impl Fs for NotVouchedFor {
    fn read(&self, _dir: &ReadDir, _name: &OsStr) -> io::Result<Vec<u8>> {
        Err(io::Error::new(io::ErrorKind::InvalidData, Refusal::ForeignFile))
    }
}

#[skuld::test]
fn a_refused_stamp_reruns_and_is_backed_up() {
    let dir = dir();
    put_stamp(&dir, 1);
    let old_stamp = text(&dir, STAMP);
    let stamp = VersionedFile::with_fs(dir.path(), Arc::new(NotVouchedFor));

    let migrated = migrate_with::<OneStep>(&stamp, &lock(&dir), &DefaultPlacement::default());

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 1 }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), ["first.json", STAMP, STAMP_BACKUP]);
    assert_stamp(&dir, 1);
    assert_eq!(text(&dir, STAMP_BACKUP), old_stamp);
}

/// A folder at the stamp's name has no backup: a folder takes no second name.
#[skuld::test]
fn a_refused_stamp_that_cannot_be_backed_up_stops_the_chain() {
    let dir = dir();
    std::fs::create_dir(dir.path().join(STAMP)).expect("a folder at the stamp's name");

    let migrated = run::<TwoSteps>(&dir);

    match &migrated {
        Migrated::Stopped {
            reached: 0,
            error: StepError::Write { file, .. },
        } => assert_eq!(*file, STAMP),
        other => panic!("{other:?}"),
    }
    assert_eq!(names(&dir), ["first.json", STAMP]);
    assert!(dir.path().join(STAMP).is_dir());
}

#[skuld::test]
fn a_stamp_whose_read_fails_runs_nothing() {
    let dir = dir();
    put_stamp(&dir, 1);

    let migrated = run_denied_reads::<TwoSteps>(&dir, STAMP);

    #[cfg(unix)]
    {
        if reads_anyway(&dir, STAMP) {
            assert!(
                matches!(migrated, Migrated::Advanced { from: 1, to: 2 }),
                "{migrated:?}"
            );
            return;
        }
    }
    assert!(matches!(migrated, Migrated::StampUnreadable), "{migrated:?}");
    assert!(!migrated.may_write_newest_layout());
    assert_eq!(names(&dir), [STAMP]);
}

// A chain that stops, and one that runs again =========================================================================

#[skuld::test]
fn an_interrupted_step_is_finished_by_the_next_run() {
    let dir = dir();
    AUTHOR.set("cut off");

    let cut_off = run::<CutOff>(&dir);

    assert!(matches!(cut_off, Migrated::Stopped { reached: 0, .. }), "{cut_off:?}");
    assert_eq!(names(&dir), ["first.json"]);
    let first = text(&dir, "first.json");

    AUTHOR.set("rerun");
    let finished = run::<Whole>(&dir);

    assert!(
        matches!(finished, Migrated::Advanced { from: 0, to: 1 }),
        "{finished:?}"
    );
    assert_eq!(text(&dir, "first.json"), first);
    assert_eq!(json(&dir, "second.json")["value"], "rerun");
    assert_stamp(&dir, 1);
}

#[skuld::test]
fn a_failed_step_keeps_the_layout_reached() {
    let dir = dir();

    let stopped = run::<SecondFails>(&dir);

    match &stopped {
        Migrated::Stopped { reached: 1, error } => assert_write_failed(error, "failing.json", "the step fails"),
        other => panic!("{other:?}"),
    }
    assert!(!stopped.may_write_newest_layout());
    assert_stamp(&dir, 1);

    let finished = run::<TwoSteps>(&dir);

    assert!(
        matches!(finished, Migrated::Advanced { from: 1, to: 2 }),
        "{finished:?}"
    );
    assert_eq!(names(&dir), ["first.json", "second.json", STAMP]);
    assert_stamp(&dir, 2);
}

#[skuld::test]
fn a_step_reads_a_missing_file_as_absent() {
    let dir = dir();
    put_stamp(&dir, 2);

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 2, to: 3 }),
        "{migrated:?}"
    );
    assert_eq!(json(&dir, "third.json")["value"], "");
}

#[skuld::test]
fn a_step_whose_read_fails_stops_the_chain() {
    let dir = dir();
    put_stamp(&dir, 2);
    put(&dir, "second.json", EDITED);

    let migrated = run_denied_reads::<ThreeSteps>(&dir, "second.json");

    #[cfg(unix)]
    {
        if reads_anyway(&dir, "second.json") {
            assert!(
                matches!(migrated, Migrated::Advanced { from: 2, to: 3 }),
                "{migrated:?}"
            );
            return;
        }
    }
    assert_stopped_by_a_read(&migrated, 2, "second.json");
    assert_eq!(names(&dir), ["second.json", STAMP]);
    assert_stamp(&dir, 2);
}

#[skuld::test]
fn a_refused_file_is_left_in_place_and_does_not_stop_the_chain() {
    let dir = dir();
    put_stamp(&dir, 2);
    std::fs::create_dir(dir.path().join("second.json")).expect("a folder where step 3 reads a file");
    let writer = WaitableWriter::new();
    let _guard = set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish(),
    );

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 2, to: 3 }),
        "{migrated:?}"
    );
    assert!(dir.path().join("second.json").is_dir());
    assert_eq!(names(&dir), ["second.json", STAMP, "third.json"]);
    assert_eq!(json(&dir, "third.json")["value"], "");
    let log = writer.snapshot();
    let errors: Vec<&str> = log.lines().filter(|line| line.contains("ERROR")).collect();
    assert_eq!(errors.len(), 1, "{log}");
    assert!(errors[0].contains("second.json"), "{log}");
}

#[skuld::test]
fn a_refused_thing_at_a_new_files_name_stops_the_chain() {
    let dir = dir();
    std::fs::create_dir(dir.path().join("first.json")).expect("a folder where step 1 makes a file");

    let migrated = run::<OneStep>(&dir);

    assert_stopped_by_a_read(&migrated, 0, "first.json");
    assert_eq!(names(&dir), ["first.json"]);
}

/// Every read but the first fails.
#[derive(Default)]
struct OnlyTheFirstRead {
    reads: AtomicUsize,
}

impl Fs for OnlyTheFirstRead {
    fn read(&self, dir: &ReadDir, name: &OsStr) -> io::Result<Vec<u8>> {
        match self.reads.fetch_add(1, Ordering::SeqCst) {
            0 => dir.read_vouched(name),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }
}

/// The stamp was read at the start and cannot be read when step 2 is to be recorded.
#[skuld::test]
fn a_stamp_that_cannot_be_read_again_is_left_as_it_is() {
    let dir = dir();
    put_stamp(&dir, 1);
    let stamp = VersionedFile::with_fs(dir.path(), Arc::new(OnlyTheFirstRead::default()));

    let migrated = migrate_with::<TwoSteps>(&stamp, &lock(&dir), &DefaultPlacement::default());

    match &migrated {
        Migrated::Stopped {
            reached: 1,
            error: StepError::Read { file, kind },
        } => assert_eq!((*file, *kind), (STAMP, io::ErrorKind::PermissionDenied)),
        other => panic!("{other:?}"),
    }
    assert_eq!(names(&dir), ["second.json", STAMP]);
    assert_stamp(&dir, 1);
}

/// A folder that refuses every write.
struct NoWrites;

impl Placement for NoWrites {
    fn prepare_dir(&self, _dir: &Dir) -> io::Result<()> {
        Err(io::Error::other("no writes here"))
    }
}

/// Step 1 ran but is not recorded, so the next start begins with it again.
#[skuld::test]
fn a_stamp_that_cannot_be_stored_stops_the_chain() {
    let dir = dir();

    match migrate::<NothingThenFirst>(&lock(&dir), &NoWrites) {
        Migrated::Stopped { reached: 0, error } => assert_write_failed(&error, STAMP, "no writes here"),
        other => panic!("{other:?}"),
    }
}

#[skuld::test]
fn a_file_that_cannot_be_stored_stops_the_chain() {
    let dir = dir();

    match migrate::<OneStep>(&lock(&dir), &NoWrites) {
        Migrated::Stopped { reached: 0, error } => assert_write_failed(&error, "first.json", "no writes here"),
        other => panic!("{other:?}"),
    }
    assert!(names(&dir).is_empty());
}

#[skuld::test]
fn a_step_never_replaces_a_file() {
    let dir = dir();
    put(&dir, "first.json", "not a state file");

    let migrated = run::<OneStep>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 1 }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), ["first.json", STAMP]);
    assert_eq!(text(&dir, "first.json"), "not a state file");
    assert_stamp(&dir, 1);
}

#[skuld::test]
fn a_lost_stamp_replaces_nothing() {
    let dir = dir();
    let first_run = run::<ThreeSteps>(&dir);
    assert!(
        matches!(first_run, Migrated::Advanced { from: 0, to: 3 }),
        "{first_run:?}"
    );
    for name in ["first.json", "second.json", "third.json"] {
        put(&dir, name, EDITED);
    }
    std::fs::remove_file(dir.path().join(STAMP)).expect("the first run left a stamp");

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 3 }),
        "{migrated:?}"
    );
    for name in ["first.json", "second.json", "third.json"] {
        assert_eq!(text(&dir, name), EDITED, "{name}");
    }
    assert_stamp(&dir, 3);
}
