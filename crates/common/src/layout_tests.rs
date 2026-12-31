//! `migrate` over real folders. Each layout below is a release's chain of steps over up to three small files; all of
//! them share [`STAMP`], so running two in one folder is updating from one release to the other.

use std::cell::Cell;
use std::error::Error;
use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use garter::test_utils::WaitableWriter;
use garter::tracing_test::set_default_in_current_thread;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use super::{migrate, migrate_with, FolderLayout, FolderLock, LayoutStamp, Migrated, Step, StepError, StepFolder};
use util::dir::testing::{own, runner_is_the_system};
use util::dir::{Dir, ReadDir, Refusal};
use util::versioned_file::{
    remove_leftover_backups, remove_leftover_backups_with, DefaultPlacement, Fs, Loaded, Obsolete, Placement, Role,
    Schema, VersionedFile, VersionedState,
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

fn report_first(folder: &StepFolder<'_>) -> Result<(), StepError> {
    folder.report_unused(First::FILE_NAME);
    Ok(())
}

fn report_second_then_fail(folder: &StepFolder<'_>) -> Result<(), StepError> {
    folder.report_unused(Second::FILE_NAME);
    fail(folder)
}

macro_rules! layout {
    ($name:ident, $steps:expr) => {
        struct $name;

        impl FolderLayout for $name {
            const STAMP_FILE: &'static str = STAMP;
            const LOCK_FILE: &'static str = LOCK;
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
layout!(Reports, &[report_first]);
layout!(ReportsThenFails, &[report_first, report_second_then_fail]);

util::assert_contiguous!(LayoutStamp<OneStep>);

// Helpers =============================================================================================================

fn dir() -> TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn lock<L: FolderLayout>(dir: &TempDir) -> FolderLock<L> {
    FolderLock::acquire(dir.path(), None).expect("the folder's lock")
}

fn run<L: FolderLayout>(dir: &TempDir) -> Migrated {
    migrate(&lock::<L>(dir), &DefaultPlacement::default())
}

/// [`run`] with the file calls of the stamp's file going through `fs`.
fn run_with_stamp_fs<L: FolderLayout>(dir: &TempDir, fs: impl Fs + 'static) -> Migrated {
    let stamp = VersionedFile::with_fs(dir.path(), Arc::new(fs));
    migrate_with(
        &stamp,
        &lock::<L>(dir),
        &DefaultPlacement::default(),
        remove_leftover_backups,
    )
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

/// `migrated` stopped at layout `at` because `name` could not be read. The cause of the failed read.
fn assert_stopped_by_a_read<'a>(migrated: &'a Migrated, at: u32, name: &str) -> &'a io::Error {
    assert!(!migrated.may_write_newest_layout());
    match migrated {
        Migrated::Stopped {
            reached,
            error: error @ StepError::Read { file, .. },
            ..
        } => {
            assert_eq!((*reached, *file), (at, name));
            error
                .source()
                .and_then(|source| source.downcast_ref())
                .expect("the error beneath is the failed read's")
        }
        other => panic!("{other:?}"),
    }
}

/// `migrated` stopped at layout `at` because the file `name` has a second name.
fn assert_stopped_by_a_second_name(migrated: &Migrated, at: u32, name: &str) {
    let cause = assert_stopped_by_a_read(migrated, at, name);
    assert_eq!(Refusal::from_error(cause), Some(&Refusal::SecondName), "{cause:?}");
}

/// What a denied read of [`run_denied_reads`] fails with.
fn assert_denied(cause: &io::Error) {
    #[cfg(windows)]
    assert!(cause.to_string().contains("NTSTATUS 0xC0000043"), "{cause}");
    #[cfg(unix)]
    assert_eq!(cause.raw_os_error(), Some(libc::EACCES), "{cause}");
}

#[skuld::test]
fn a_folder_lock_is_had_by_one_holder_at_a_time() {
    let dir = dir();
    let held = lock::<OneStep>(&dir);
    let again = || FolderLock::<OneStep>::try_acquire(dir.path(), None).expect("the lock answers");
    assert!(again().is_none());

    drop(held);

    assert!(matches!(
        migrate(&again().expect("a free lock"), &DefaultPlacement::default()),
        Migrated::Advanced { from: 0, to: 1, .. }
    ));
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

fn names(dir: &TempDir) -> Vec<String> {
    names_in(dir.path())
}

/// The names in the folder, but for the lock every run takes.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name != LOCK)
        .collect();
    names.sort();
    names
}

/// Gives the file `name` the further name `other`, as a hard link.
fn link(dir: &TempDir, name: &str, other: &str) {
    std::fs::hard_link(dir.path().join(name), dir.path().join(other)).expect("a second name");
}

/// Records what is logged on this thread until the guard drops.
fn capture_log() -> (WaitableWriter, tracing::subscriber::DefaultGuard) {
    let writer = WaitableWriter::new();
    let guard = set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish(),
    );
    (writer, guard)
}

// The folder migrated is the one the lock is in =======================================================================

/// Set for a child of this test binary: the folder it locks. `lib.rs::main` then calls [`migrate_after_a_chdir`].
pub(crate) const CHILD_LOCKS: &str = "HOLE_LAYOUT_TEST_LOCKS";
/// The working directory that child changes to once it has the lock.
const CHILD_THEN_IN: &str = "HOLE_LAYOUT_TEST_THEN_IN";

pub(crate) fn migrate_after_a_chdir(folder: &Path) {
    let lock = FolderLock::<OneStep>::acquire(folder, None).expect("the folder's lock");
    std::env::set_current_dir(std::env::var_os(CHILD_THEN_IN).expect("set with the folder")).expect("chdir");

    let migrated = migrate(&lock, &DefaultPlacement::default());

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 1, .. }),
        "{migrated:?}"
    );
}

/// In a child: the working directory belongs to the whole process.
#[skuld::test]
#[allow(clippy::disallowed_methods)] // starts this test binary
fn a_change_of_the_working_directory_after_the_lock_does_not_change_the_folder() {
    for (locks, starts_in) in [("state", ""), ("", "state")] {
        let dir = dir();
        let [here, there] = ["here", "there"].map(|name| dir.path().join(name));
        for root in [&here, &there] {
            std::fs::create_dir_all(root.join("state")).expect("fixture folder");
        }

        let child = std::process::Command::new(std::env::current_exe().expect("current_exe"))
            .current_dir(here.join(starts_in))
            .env(CHILD_LOCKS, locks)
            .env(CHILD_THEN_IN, there.join(starts_in))
            .output()
            .expect("spawn child");

        assert!(child.status.success(), "locks {locks:?}: {child:?}");
        assert_eq!(names_in(&here.join("state")), ["first.json", STAMP], "locks {locks:?}");
        assert!(names_in(&there.join("state")).is_empty(), "locks {locks:?}");
    }
}

/// Windows renames no folder that holds an open file, and the lock is one.
#[cfg(unix)]
#[skuld::test]
fn a_folder_renamed_after_the_lock_is_the_one_migrated() {
    let dir = dir();
    let [state, moved] = ["state", "moved"].map(|name| dir.path().join(name));
    let lock = FolderLock::<OneStep>::acquire(&state, None).expect("the folder's lock");
    std::fs::rename(&state, &moved).expect("rename the locked folder");
    std::fs::create_dir(&state).expect("a new folder at its name");

    let migrated = migrate(&lock, &DefaultPlacement::default());

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 1, .. }),
        "{migrated:?}"
    );
    assert_eq!(names_in(&moved), ["first.json", STAMP]);
    assert!(names_in(&state).is_empty());
}

// What each stamp runs ================================================================================================

#[skuld::test]
fn a_fresh_folder_runs_every_step_and_records_the_top() {
    let dir = dir();

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 3, .. }),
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
        matches!(migrated, Migrated::Advanced { from: 1, to: 3, .. }),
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
        matches!(migrated, Migrated::Advanced { from: 0, to: 2, .. }),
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

/// Corrupt: a version is a positive integer.
#[skuld::test]
fn a_stamp_of_version_0_reruns_and_is_backed_up() {
    assert_reruns_and_backs_up(r#"{"version":0,"layout":2}"#);
}

/// Every read is refused as one of a file with a second name.
struct TwoNames;

impl Fs for TwoNames {
    fn read(&self, _dir: &ReadDir, _name: &OsStr) -> io::Result<Vec<u8>> {
        Err(io::Error::new(io::ErrorKind::InvalidData, Refusal::SecondName))
    }
}

#[skuld::test]
fn a_stamp_with_a_second_name_runs_nothing() {
    let dir = dir();
    put_stamp(&dir, 1);

    let migrated = run_with_stamp_fs::<TwoSteps>(&dir, TwoNames);

    assert!(matches!(migrated, Migrated::StampUnreadable { .. }), "{migrated:?}");
    assert_eq!(names(&dir), [STAMP]);
    assert_stamp(&dir, 1);
}

#[skuld::test]
fn a_link_at_the_stamps_name_reruns_and_is_backed_up() {
    let (dir, elsewhere) = (dir(), dir());
    put_stamp(&elsewhere, 1);
    let target = elsewhere.path().join(STAMP);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, dir.path().join(STAMP)).expect("symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, dir.path().join(STAMP)).expect("symlink");

    let migrated = run::<TwoSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 2, .. }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), ["first.json", "second.json", STAMP, STAMP_BACKUP]);
    assert_stamp(&dir, 2);
    assert_eq!(
        std::fs::read_link(dir.path().join(STAMP_BACKUP)).expect("the link"),
        target
    );
    assert_stamp(&elsewhere, 1);
}

/// A folder at the stamp's name has no backup: a folder takes no second name.
#[skuld::test]
fn a_folder_at_the_stamps_name_stops_the_chain() {
    let dir = dir();
    std::fs::create_dir(dir.path().join(STAMP)).expect("a folder at the stamp's name");

    let migrated = run::<TwoSteps>(&dir);

    match &migrated {
        Migrated::Stopped {
            reached: 0,
            error: StepError::Write { file, .. },
            ..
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
                matches!(migrated, Migrated::Advanced { from: 1, to: 2, .. }),
                "{migrated:?}"
            );
            return;
        }
    }
    assert!(matches!(migrated, Migrated::StampUnreadable { .. }), "{migrated:?}");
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
        matches!(finished, Migrated::Advanced { from: 0, to: 1, .. }),
        "{finished:?}"
    );
    assert_eq!(text(&dir, "first.json"), first);
    assert_eq!(json(&dir, "second.json")["value"], "rerun");
    assert_stamp(&dir, 1);
}

#[skuld::test]
fn a_run_answers_the_files_a_step_made_nothing_from_once() {
    let dir = dir();

    assert_eq!(run::<Reports>(&dir).report().unused, ["first.json"]);
    assert!(run::<Reports>(&dir).report().unused.is_empty());
}

/// The stopped step runs again at the next start, and says it then.
#[skuld::test]
fn a_stopped_run_answers_only_for_the_steps_that_are_done() {
    let dir = dir();

    let stopped = run::<ReportsThenFails>(&dir);

    assert!(matches!(stopped, Migrated::Stopped { reached: 1, .. }), "{stopped:?}");
    assert_eq!(stopped.report().unused, ["first.json"]);
}

#[skuld::test]
fn a_failed_step_keeps_the_layout_reached() {
    let dir = dir();

    let stopped = run::<SecondFails>(&dir);

    match &stopped {
        Migrated::Stopped { reached: 1, error, .. } => assert_write_failed(error, "failing.json", "the step fails"),
        other => panic!("{other:?}"),
    }
    assert!(!stopped.may_write_newest_layout());
    assert_stamp(&dir, 1);

    let finished = run::<TwoSteps>(&dir);

    assert!(
        matches!(finished, Migrated::Advanced { from: 1, to: 2, .. }),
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
        matches!(migrated, Migrated::Advanced { from: 2, to: 3, .. }),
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
                matches!(migrated, Migrated::Advanced { from: 2, to: 3, .. }),
                "{migrated:?}"
            );
            return;
        }
    }
    assert_denied(assert_stopped_by_a_read(&migrated, 2, "second.json"));
    assert_eq!(names(&dir), ["second.json", STAMP]);
    assert_stamp(&dir, 2);
}

/// Or the step counts as done with a file nobody has read.
#[skuld::test]
fn a_new_file_that_is_there_and_cannot_be_read_stops_the_chain() {
    let dir = dir();
    put(&dir, "first.json", EDITED);

    let migrated = run_denied_reads::<OneStep>(&dir, "first.json");

    #[cfg(unix)]
    {
        if reads_anyway(&dir, "first.json") {
            assert!(
                matches!(migrated, Migrated::Advanced { from: 0, to: 1, .. }),
                "{migrated:?}"
            );
            return;
        }
    }
    assert_denied(assert_stopped_by_a_read(&migrated, 0, "first.json"));
    assert_eq!(names(&dir), ["first.json"]);
}

#[skuld::test]
fn what_is_not_a_file_is_left_in_place_and_does_not_stop_the_chain() {
    let dir = dir();
    put_stamp(&dir, 2);
    std::fs::create_dir(dir.path().join("second.json")).expect("a folder where step 3 reads a file");
    let (writer, _guard) = capture_log();

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 2, to: 3, .. }),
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
fn what_is_not_a_file_at_a_new_files_name_stops_the_chain() {
    let dir = dir();
    std::fs::create_dir(dir.path().join("first.json")).expect("a folder where step 1 makes a file");

    let migrated = run::<OneStep>(&dir);

    match &migrated {
        Migrated::Stopped { reached: 0, error, .. } => {
            assert!(matches!(error, StepError::NotAFile { file: "first.json" }), "{error:?}");
            assert_eq!(
                error.to_string(),
                "what is at `first.json` is not a file and has to be removed"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(!migrated.may_write_newest_layout());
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

    let migrated = run_with_stamp_fs::<TwoSteps>(&dir, OnlyTheFirstRead::default());

    let cause = assert_stopped_by_a_read(&migrated, 1, STAMP);
    assert_eq!(cause.kind(), io::ErrorKind::PermissionDenied);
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

#[skuld::test]
fn a_stamp_that_cannot_be_stored_stops_the_chain() {
    let dir = dir();

    match migrate(&lock::<NothingThenFirst>(&dir), &NoWrites) {
        Migrated::Stopped { reached: 0, error, .. } => assert_write_failed(&error, STAMP, "no writes here"),
        other => panic!("{other:?}"),
    }
}

#[skuld::test]
fn a_file_that_cannot_be_stored_stops_the_chain() {
    let dir = dir();

    match migrate(&lock::<OneStep>(&dir), &NoWrites) {
        Migrated::Stopped { reached: 0, error, .. } => assert_write_failed(&error, "first.json", "no writes here"),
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
        matches!(migrated, Migrated::Advanced { from: 0, to: 1, .. }),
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
        matches!(first_run, Migrated::Advanced { from: 0, to: 3, .. }),
        "{first_run:?}"
    );
    for name in ["first.json", "second.json", "third.json"] {
        put(&dir, name, EDITED);
    }
    std::fs::remove_file(dir.path().join(STAMP)).expect("the first run left a stamp");

    let migrated = run::<ThreeSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 3, .. }),
        "{migrated:?}"
    );
    for name in ["first.json", "second.json", "third.json"] {
        assert_eq!(text(&dir, name), EDITED, "{name}");
    }
    assert_stamp(&dir, 3);
}

// A file of another account ===========================================================================================
//
// Only a privileged runner can give a file to another account. An unprivileged one keeps it, and reads its own file.

/// The lines of `log` that name `file` and say that another account owns it.
fn lines_on_the_owner_of(log: &str, file: &str) -> usize {
    log.lines()
        .filter(|line| line.contains("ERROR") && line.contains(file) && line.contains("belongs to another account"))
        .count()
}

#[skuld::test]
fn an_old_file_of_another_account_is_left_in_place_and_does_not_stop_the_chain() {
    let dir = dir();
    put_old_file(&dir);
    let old = dir.path().join("second.json");
    own(&old);
    let (writer, _guard) = capture_log();

    let migrated = run::<ThreeSteps>(&dir);

    assert_eq!(text(&dir, "second.json"), EDITED);
    assert!(!util::dir::testing::is_the_systems(&old));
    assert_eq!(names(&dir), ["second.json", STAMP, "third.json"]);
    if !runner_is_the_system() {
        assert_the_old_value_arrived(&dir, &migrated);
        return;
    }
    assert!(
        matches!(migrated, Migrated::Advanced { from: 2, to: 3, .. }),
        "{migrated:?}"
    );
    assert_eq!(json(&dir, "third.json")["value"], "");
    assert_stamp(&dir, 3);
    let log = writer.snapshot();
    assert_eq!(lines_on_the_owner_of(&log, "second.json"), 1, "{log}");
}

#[skuld::test]
fn a_stamp_of_another_account_reruns_and_is_backed_up_once() {
    let dir = dir();
    put_stamp(&dir, 2);
    own(&dir.path().join(STAMP));

    let migrated = run::<TwoSteps>(&dir);

    if !runner_is_the_system() {
        assert!(matches!(migrated, Migrated::AtTop { layout: 2 }), "{migrated:?}");
        return;
    }
    let made = ["first.json", "second.json", STAMP, STAMP_BACKUP];
    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 2, .. }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), made);

    let again = run::<TwoSteps>(&dir);

    assert!(matches!(again, Migrated::AtTop { layout: 2 }), "{again:?}");
    assert_eq!(names(&dir), made);
}

#[skuld::test]
fn a_file_of_another_account_at_a_new_files_name_takes_the_name() {
    let dir = dir();
    put(&dir, "first.json", EDITED);
    let taken = dir.path().join("first.json");
    own(&taken);

    let migrated = run::<TwoSteps>(&dir);

    assert!(
        matches!(migrated, Migrated::Advanced { from: 0, to: 2, .. }),
        "{migrated:?}"
    );
    assert_eq!(names(&dir), ["first.json", "second.json", STAMP]);
    assert_eq!(text(&dir, "first.json"), EDITED);
    assert!(!util::dir::testing::is_the_systems(&taken));
    assert_stamp(&dir, 2);
}

/// The app run once "as administrator" makes the folder as Administrators, and the person's own files are in it.
/// Discriminates on an elevated runner; an unelevated one's folder is its own.
#[cfg(windows)]
#[skuld::test]
fn the_persons_own_files_in_a_folder_of_administrators_are_read() {
    use util::dir::testing::{give_to_administrators, give_to_this_account, is_the_systems};
    let root = dir();
    let folder = root.path().join("hole");
    std::fs::create_dir(&folder).expect("the folder");
    if stepstool::is_elevated().expect("this token's elevation") {
        give_to_administrators(&folder);
        assert!(is_the_systems(&folder));
    }
    std::fs::write(folder.join("second.json"), EDITED).expect("the old file");
    give_to_this_account(&folder.join("second.json"));
    let migrate_it = || {
        let lock = FolderLock::<ThreeSteps>::acquire(&folder, None).expect("the folder's lock");
        migrate(&lock, &DefaultPlacement::default())
    };

    let first = migrate_it();

    assert!(matches!(first, Migrated::Advanced { from: 0, to: 3, .. }), "{first:?}");
    let third = std::fs::read(folder.join("third.json")).expect("third.json");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&third).expect("JSON")["value"],
        "edited"
    );

    give_to_this_account(&folder.join(STAMP));
    let again = migrate_it();

    assert!(matches!(again, Migrated::AtTop { layout: 3 }), "{again:?}");
    assert_eq!(names_in(&folder), ["first.json", "second.json", STAMP, "third.json"]);
}

// An old file with a second name ======================================================================================
//
// Only a system-owned file with two names is refused, so a runner who is a user sees the old file read all the same.

/// Step 3's old file, at layout 2.
fn put_old_file(dir: &TempDir) {
    put_stamp(dir, 2);
    put(dir, "second.json", EDITED);
}

/// Step 3 ran and copied the value of [`put_old_file`].
fn assert_the_old_value_arrived(dir: &TempDir, migrated: &Migrated) {
    assert!(
        matches!(migrated, Migrated::Advanced { from: 2, to: 3, .. }),
        "{migrated:?}"
    );
    assert_eq!(json(dir, "third.json")["value"], "edited");
    assert_stamp(dir, 3);
}

#[skuld::test]
fn backup_names_a_cut_off_store_left_are_removed_and_the_old_value_arrives() {
    let dir = dir();
    put_old_file(&dir);
    link(&dir, "second.json", "second.json.unreadable.bak");
    link(&dir, "second.json", "second.json.unreadable.2.bak");

    let migrated = run::<ThreeSteps>(&dir);

    assert_the_old_value_arrived(&dir, &migrated);
    assert_eq!(names(&dir), ["second.json", STAMP, "third.json"]);
}

#[skuld::test]
fn backup_names_a_cut_off_store_left_are_removed_at_the_newest_layout_too() {
    let dir = dir();
    put_stamp(&dir, 3);
    put(&dir, "second.json", EDITED);
    link(&dir, "second.json", "second.json.unreadable.bak");

    let migrated = run::<ThreeSteps>(&dir);

    assert!(matches!(migrated, Migrated::AtTop { layout: 3 }), "{migrated:?}");
    assert_eq!(names(&dir), ["second.json", STAMP]);
    assert_eq!(text(&dir, "second.json"), EDITED);
}

/// Both names are planted. What vouches for a file is its link count, not that a name looks like Hole's.
#[skuld::test]
fn an_outside_file_at_the_live_and_the_backup_name_is_still_refused() {
    let (dir, outside) = (dir(), dir());
    put_stamp(&dir, 2);
    put(&outside, "theirs", EDITED);
    for name in ["second.json", "second.json.unreadable.bak"] {
        std::fs::hard_link(outside.path().join("theirs"), dir.path().join(name)).expect("plant");
    }

    let migrated = run::<ThreeSteps>(&dir);

    assert_eq!(text(&outside, "theirs"), EDITED);
    if !runner_is_the_system() {
        assert_the_old_value_arrived(&dir, &migrated);
        return;
    }
    assert_stopped_by_a_second_name(&migrated, 2, "second.json");
    assert_eq!(names(&dir), ["second.json", STAMP]);
    assert_stamp(&dir, 2);
}

#[skuld::test]
fn a_second_name_that_is_not_holes_stops_the_chain_until_it_is_removed() {
    let dir = dir();
    put_old_file(&dir);
    link(&dir, "second.json", "copy.json");

    let mut migrated = run::<ThreeSteps>(&dir);

    if runner_is_the_system() {
        assert_stopped_by_a_second_name(&migrated, 2, "second.json");
        assert_eq!(names(&dir), ["copy.json", "second.json", STAMP]);
        assert_stamp(&dir, 2);
        std::fs::remove_file(dir.path().join("copy.json")).expect("remove the second name");
        migrated = run::<ThreeSteps>(&dir);
    }
    assert_the_old_value_arrived(&dir, &migrated);
}

#[skuld::test]
fn a_backup_that_is_a_file_of_its_own_stays() {
    let dir = dir();
    put_old_file(&dir);
    put(&dir, "second.json.unreadable.bak", "an earlier file");

    let migrated = run::<ThreeSteps>(&dir);

    assert_the_old_value_arrived(&dir, &migrated);
    assert_eq!(text(&dir, "second.json.unreadable.bak"), "an earlier file");
}

/// No name can be unlinked.
struct NoUnlinks;

impl Fs for NoUnlinks {
    fn remove_file(&self, _dir: &Dir, _name: &OsStr) -> io::Result<()> {
        Err(io::Error::other("no unlinks here"))
    }
}

#[skuld::test]
fn a_backup_name_that_cannot_be_removed_is_logged_and_the_old_file_stays_refused() {
    let dir = dir();
    put_old_file(&dir);
    link(&dir, "second.json", "second.json.unreadable.bak");
    let (writer, _guard) = capture_log();

    let migrated = migrate_with(
        &VersionedFile::new(dir.path()),
        &lock::<ThreeSteps>(&dir),
        &DefaultPlacement::default(),
        |dir| remove_leftover_backups_with(dir, &NoUnlinks),
    );

    let log = writer.snapshot();
    assert!(
        log.lines()
            .any(|line| line.contains("second.json.unreadable.bak") && line.contains("no unlinks here")),
        "{log}"
    );
    if !runner_is_the_system() {
        assert_the_old_value_arrived(&dir, &migrated);
        return;
    }
    assert_stopped_by_a_second_name(&migrated, 2, "second.json");
    assert_eq!(names(&dir), ["second.json", "second.json.unreadable.bak", STAMP]);
    assert_stamp(&dir, 2);
}
