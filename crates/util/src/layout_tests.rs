//! `migrate` over real folders. Each layout below is a release's chain of steps over up to three small files; all of
//! them share [`STAMP`], so running two in one folder is updating from one release to the other.

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};

use garter::test_utils::WaitableWriter;
use garter::tracing_test::set_default_in_current_thread;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use super::{migrate, migrate_with, FolderLayout, LayoutStamp, Migrated, Step, StepFolder};
use crate::dir::{Dir, ReadDir};
use crate::versioned_file::{
    DefaultPlacement, Fs, Loaded, Obsolete, Placement, Role, Schema, StoreError, VersionedFile, VersionedState,
};

const STAMP: &str = "stamp.json";
const STAMP_BACKUP: &str = "stamp.json.unreadable.bak";
const EDITED: &str = r#"{"version":1,"value":"edited"}"#;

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
    /// Set on a thread that stops inside `make_first`, after its create: it says so on the sender and goes on once the
    /// receiver answers.
    static HOLD: RefCell<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = const { RefCell::new(None) };
}

fn make_first(folder: &StepFolder<'_>) -> Result<(), StoreError> {
    folder.create(&First {
        value: AUTHOR.get().to_owned(),
    })?;
    if let Some((created, release)) = HOLD.take() {
        created.send(()).expect("the test waits for the create");
        release.recv().expect("the test releases the step");
    }
    Ok(())
}

fn make_second(folder: &StepFolder<'_>) -> Result<(), StoreError> {
    folder.create(&Second {
        value: AUTHOR.get().to_owned(),
    })?;
    Ok(())
}

/// Copies the value out of step 2's file, or an empty one where there is none to copy.
fn make_third(folder: &StepFolder<'_>) -> Result<(), StoreError> {
    let value = match folder.read::<Second>()? {
        Loaded::Current { value: second, .. } => second.value,
        _ => String::new(),
    };
    folder.create(&Third { value })?;
    Ok(())
}

fn make_nothing(_folder: &StepFolder<'_>) -> Result<(), StoreError> {
    Ok(())
}

fn fail(_folder: &StepFolder<'_>) -> Result<(), StoreError> {
    Err(io::Error::other("the step fails").into())
}

fn need_what_the_volume_lacks(_folder: &StepFolder<'_>) -> Result<(), StoreError> {
    Err(io::Error::from(io::ErrorKind::Unsupported).into())
}

fn make_first_then_fail(folder: &StepFolder<'_>) -> Result<(), StoreError> {
    make_first(folder)?;
    fail(folder)
}

fn make_first_and_second(folder: &StepFolder<'_>) -> Result<(), StoreError> {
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
layout!(Lacking, &[need_what_the_volume_lacks]);

crate::assert_contiguous!(LayoutStamp<OneStep>);

// Helpers =============================================================================================================

fn dir() -> TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn run<L: FolderLayout>(dir: &TempDir) -> Migrated {
    migrate::<L>(dir.path(), &DefaultPlacement::default())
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

fn names(dir: &TempDir) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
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

#[skuld::test]
fn a_stamp_whose_read_fails_runs_nothing() {
    let dir = dir();
    std::fs::create_dir(dir.path().join(STAMP)).expect("a folder at the stamp's name");

    let migrated = run::<TwoSteps>(&dir);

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
        Migrated::Stopped { reached: 1, error } => assert_eq!(error.to_string(), "the step fails"),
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
    std::fs::create_dir(dir.path().join("second.json")).expect("a folder where step 3 reads a file");

    let migrated = run::<ThreeSteps>(&dir);

    match &migrated {
        Migrated::Stopped {
            reached: 2,
            error: StoreError::ReadFailed { file, .. },
        } => assert_eq!(file, "second.json"),
        other => panic!("{other:?}"),
    }
    assert_eq!(names(&dir), ["first.json", "second.json", STAMP]);
    assert_stamp(&dir, 2);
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

    let migrated = migrate_with::<TwoSteps>(&stamp, dir.path(), &DefaultPlacement::default());

    match &migrated {
        Migrated::Stopped {
            reached: 1,
            error: StoreError::ReadFailed { file, kind },
        } => {
            assert_eq!(file, STAMP);
            assert_eq!(*kind, io::ErrorKind::PermissionDenied);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(names(&dir), ["second.json", STAMP]);
    assert_stamp(&dir, 1);
}

/// What the run of `L` over a fresh folder logs when it stops.
fn log_of_a_stop<L: FolderLayout>() -> String {
    let writer = WaitableWriter::new();
    let _guard = set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish(),
    );
    let migrated = run::<L>(&dir());
    assert!(matches!(migrated, Migrated::Stopped { .. }), "{migrated:?}");
    writer.snapshot()
}

#[skuld::test]
fn a_retry_is_promised_only_where_it_can_help() {
    let may_pass = log_of_a_stop::<SecondFails>();
    assert!(may_pass.contains("the next start retries it"), "{may_pass}");

    let cannot_pass = log_of_a_stop::<Lacking>();
    assert!(cannot_pass.contains("migration stopped"), "{cannot_pass}");
    assert!(!cannot_pass.contains("retries"), "{cannot_pass}");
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

    match migrate::<NothingThenFirst>(dir.path(), &NoWrites) {
        Migrated::Stopped { reached: 0, error } => assert_eq!(error.to_string(), "no writes here"),
        other => panic!("{other:?}"),
    }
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

// Two migrators =======================================================================================================

/// Holds `Slow` on another thread inside its step 1, after the create, until `ThreeSteps` has run whole on this one.
/// Returns the slow one's outcome, then the fast one's.
fn overtake<Slow: FolderLayout>(dir: &TempDir) -> (Migrated, Migrated) {
    let (created, on_created) = mpsc::channel();
    let (release, on_release) = mpsc::channel();
    // `move`: a failed assertion below drops `release`, which the held thread then sees.
    std::thread::scope(move |scope| {
        let slow = scope.spawn(move || {
            AUTHOR.set("slow");
            HOLD.set(Some((created, on_release)));
            run::<Slow>(dir)
        });
        on_created.recv().expect("the slow migrator reaches its create");
        AUTHOR.set("fast");
        let fast = run::<ThreeSteps>(dir);
        assert_stamp(dir, 3);
        release.send(()).expect("the slow migrator is held");
        (slow.join().expect("the slow migrator"), fast)
    })
}

#[skuld::test]
fn two_migrators_at_once_end_at_the_top() {
    let dir = dir();

    let (slow, fast) = overtake::<ThreeSteps>(&dir);

    assert!(matches!(slow, Migrated::Advanced { from: 0, to: 3 }), "{slow:?}");
    assert!(matches!(fast, Migrated::Advanced { from: 0, to: 3 }), "{fast:?}");
    assert_eq!(names(&dir), ["first.json", "second.json", STAMP, "third.json"]);
    assert_eq!(json(&dir, "first.json")["value"], "slow");
    assert_eq!(json(&dir, "second.json")["value"], "fast");
    assert_eq!(json(&dir, "third.json")["value"], "fast");
    assert_stamp(&dir, 3);
}

/// The slow one's last layout is 1, recorded after the fast one's 3.
#[skuld::test]
fn an_overtaken_migrator_does_not_lower_the_stamp() {
    let dir = dir();

    let (slow, fast) = overtake::<OneStep>(&dir);

    assert!(matches!(slow, Migrated::Advanced { from: 0, to: 1 }), "{slow:?}");
    assert!(matches!(fast, Migrated::Advanced { from: 0, to: 3 }), "{fast:?}");
    assert_stamp(&dir, 3);
}
