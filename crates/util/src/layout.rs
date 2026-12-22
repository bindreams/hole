//! A folder's layout number, and the chain of steps that brings a folder an older release left forward.
//!
//! A change inside one file is a new version of its [`versioned_file`](crate::versioned_file) schema. A change across
//! files (one renamed, moved, split, merged, or first built from others) is a [`Step`] of the folder's
//! [`FolderLayout`]. The two do not overlap: where a release does both, the step creates the new file and the old
//! file's own chain changes its shape.
//!
//! The process that owns a folder calls [`migrate`] at its start, before it reads any other file there. The number is
//! kept in the folder, in the stamp file, so it is lost only together with the data it describes.
//!
//! # What a stamp makes [`migrate`] do
//!
//! - **No stamp**: the folder is at layout 0, which is every release from before the stamp and a fresh install alike.
//!   Every step runs.
//! - **Below the newest layout this release knows**: the steps after it run, however many releases were skipped.
//! - **At the newest layout**: nothing runs.
//! - **Above it**: a newer release migrated the folder and this older one came back. Nothing runs, and the process
//!   reads each file by that file's own [`Role`].
//! - **Corrupt, or written by a newer stamp schema**: every step runs, and the first store over the stamp backs it up.
//!   That is safe because a step only creates, and no file a step made is ever removed: a step that ran before finds
//!   its names taken.
//! - **A read that failed with an I/O error**: nothing runs.
//!
//! A change an older release makes after a rollback, to a file a step has already copied from, is not carried forward
//! when the newer release returns: the stamp still holds the newer layout, so that step does not run again.
//!
//! The stamp is stored after each step, so a crash at any point is finished by the next start: it runs the cut-off step
//! again, which finds its finished files taken. A step that fails, or whose stamp cannot be read again or stored, stops
//! the chain in the same state. `migrate` reports and logs all of this and never fails the process.
//!
//! Two processes may migrate one folder at once. Each file is created by one of them, and a stamp that ends too low
//! costs only a re-run, which finds those files taken.
//!
//! A step creates a file by a rename that refuses to replace. On a volume that has no such rename, a step with a file
//! to create fails at every start, so the folder stays below that step's layout and nothing of the newer layouts may
//! be written there.
//!
//! # Rules for the process that owns the folder
//!
//! 1. Below the newest layout, it creates or stores no file of a layout above the one reached: the step still to make
//!    that file would find the name taken, and the old data would be left behind. It asks
//!    [`Migrated::may_write_newest_layout`].
//! 2. It never removes, or moves away, a file a step made; "nothing" is stored in the file as a value. A step that runs
//!    again would make a missing file from the old data.
//!
//! # Rules for a step
//!
//! 1. It reads only names of the layout it starts from and creates only names of the layout it produces.
//! 2. A name, once retired, is never used again with another meaning.
//! 3. It decides in a pure function (what the old files [`Loaded`] as in, the new values out), which gets the table
//!    test. The step itself only reads and creates.
//! 4. It works on an empty folder and on every older release's files: it reads them through frozen schemas of its own,
//!    with `#[serde(default)]` on each field an older release did not write.
//! 5. It creates nothing from a file it read as [`Loaded::Absent`] while another process may be replacing that file: on
//!    Windows a read inside a replace answers `Absent` (see [`versioned_file`](crate::versioned_file)).
//! 6. It never replaces, edits or removes a file of the folder. The one thing it may remove is an operating-system
//!    entry (a registry value, a launch agent) that only an older release wrote, by its exact name written out in the
//!    step; an entry already gone is success.
//!
//! A step is never deleted, and a new one goes at the end of [`FolderLayout::STEPS`]. Its doc comment names the release
//! that introduced it.

use std::cmp::Ordering;
use std::io;
use std::marker::PhantomData;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::versioned_file::{
    Change, CreateOutcome, Loaded, Obsolete, Placement, Role, Schema, StoreError, VersionedFile, VersionedState,
};

/// Takes a folder from one layout to the next. See the module doc for its rules.
pub type Step = fn(&StepFolder<'_>) -> Result<(), StoreError>;

/// One folder's chain of layouts.
pub trait FolderLayout: 'static {
    /// The file that holds the folder's layout number.
    const STAMP_FILE: &'static str;

    /// `STEPS[i]` takes layout `i` to `i + 1`, so the newest layout is `STEPS.len()`. Not empty.
    const STEPS: &'static [Step];
}

/// All a [`Step`] can do with the folder's files.
pub struct StepFolder<'a> {
    dir: &'a Path,
    place: &'a dyn Placement,
}

impl StepFolder<'_> {
    /// `S`'s file as it is. A read that failed with an I/O error is the error, so that no step takes the file for one
    /// that is not there.
    pub fn read<S: VersionedState>(&self) -> Result<Loaded<S>, StoreError> {
        let loaded = VersionedFile::<S>::new(self.dir).observe().loaded;
        if let Loaded::Unreadable { error, .. } = &loaded {
            return Err(read_failed(S::FILE_NAME, error));
        }
        Ok(loaded)
    }

    /// Creates the file unless its name is taken, by anything. A taken name is left as it is.
    pub fn create<S: VersionedState>(&self, value: &S) -> Result<CreateOutcome, StoreError> {
        VersionedFile::<S>::new(self.dir).create_new(value, self.place)
    }
}

/// How one [`migrate`] went. `migrate` has logged every outcome but [`AtTop`](Self::AtTop).
///
/// Below the newest layout, the caller creates or stores no file of a layout above the one reached: the step still to
/// make that file would find the name taken, and the old data would be left behind. Ask
/// [`may_write_newest_layout`](Self::may_write_newest_layout).
#[derive(Debug)]
#[must_use = "below the newest layout, files of that layout must not be written"]
pub enum Migrated {
    /// The folder was at the newest layout.
    AtTop { layout: u32 },
    /// Every missing step ran.
    Advanced { from: u32, to: u32 },
    /// A newer release migrated the folder; this one knows layouts up to `known`.
    Newer { found: u32, known: u32 },
    /// The step after `reached` failed, or its stamp could not be read again or stored. The next run starts there.
    Stopped { reached: u32, error: StoreError },
    /// The read of the stamp failed with an I/O error.
    StampUnreadable,
}

impl Migrated {
    /// Whether the caller may create or store files of the newest layout this release knows.
    pub fn may_write_newest_layout(&self) -> bool {
        match self {
            Migrated::AtTop { .. } => true,
            Migrated::Advanced { .. } => true,
            // The folder is past this release's layouts, so none of its steps is left to run.
            Migrated::Newer { .. } => true,
            Migrated::Stopped { .. } => false,
            // The folder may be at any layout.
            Migrated::StampUnreadable => false,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
struct LayoutStamp<L> {
    layout: u32,
    #[serde(skip)]
    _folder: PhantomData<fn() -> L>,
}

impl<L: FolderLayout> Schema for LayoutStamp<L> {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;
    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

impl<L: FolderLayout> VersionedState for LayoutStamp<L> {
    const FILE_NAME: &'static str = L::STAMP_FILE;
    const ROLE: Role = Role::Decision;
}

/// Brings the folder at `dir` to the newest layout of `L`. The files it makes get their owner and ACL from `place`.
pub fn migrate<L: FolderLayout>(dir: &Path, place: &dyn Placement) -> Migrated {
    migrate_with::<L>(&VersionedFile::new(dir), dir, place)
}

/// [`migrate`] with the stamp's file handed in.
fn migrate_with<L: FolderLayout>(stamp: &VersionedFile<LayoutStamp<L>>, dir: &Path, place: &dyn Placement) -> Migrated {
    const { assert!(!L::STEPS.is_empty(), "a layout chain has at least one step") };
    let known = u32::try_from(L::STEPS.len()).expect("a chain of steps written by hand fits in a u32");

    let from = match stamp.observe().loaded {
        Loaded::Current { value: stamp, .. } => match stamp.layout.cmp(&known) {
            Ordering::Less => stamp.layout,
            Ordering::Equal => return Migrated::AtTop { layout: known },
            Ordering::Greater => {
                let found = stamp.layout;
                tracing::info!(
                    stamp = L::STAMP_FILE,
                    found,
                    known,
                    "a newer release migrated this folder; its files are used as they are"
                );
                return Migrated::Newer { found, known };
            }
        },
        // A fresh install, or a release from before the stamp.
        Loaded::Absent => 0,
        // Which layout the folder is at is unknown. Running every step is safe: each file a step made is still there.
        Loaded::Corrupt { .. } => 0,
        // As for a corrupt stamp: `Newer` is the stamp's schema, not the folder's layout.
        Loaded::Newer { .. } => 0,
        // A stamp the schema's floor drops on purpose.
        Loaded::Obsolete { .. } => 0,
        Loaded::Unreadable { error, .. } => {
            tracing::error!(
                stamp = L::STAMP_FILE,
                error = &error as &dyn std::error::Error,
                "the folder's layout could not be read; nothing was migrated"
            );
            return Migrated::StampUnreadable;
        }
    };

    let folder = StepFolder { dir, place };
    let mut reached = from;
    for step in &L::STEPS[from as usize..] {
        if let Err(error) = step(&folder).and_then(|()| record(stamp, place, reached + 1)) {
            // What a volume cannot do at this start, it cannot do at the next.
            let next = if matches!(&error, StoreError::Io(e) if e.kind() == io::ErrorKind::Unsupported) {
                "its volume lacks an operation the migration needs"
            } else {
                "the next start retries it"
            };
            tracing::error!(
                stamp = L::STAMP_FILE,
                reached,
                known,
                error = &error as &dyn std::error::Error,
                "the folder's migration stopped; {next}"
            );
            return Migrated::Stopped { reached, error };
        }
        reached += 1;
    }
    tracing::info!(stamp = L::STAMP_FILE, from, to = reached, "migrated the folder");
    Migrated::Advanced { from, to: reached }
}

/// Stores `reached` in the stamp, or keeps the higher layout another migrator recorded meanwhile. A stamp that cannot
/// be read is left as it is, and the failure returned.
fn record<L: FolderLayout>(
    file: &VersionedFile<LayoutStamp<L>>,
    place: &dyn Placement,
    reached: u32,
) -> Result<(), StoreError> {
    let (stored, _) = file.update(place, |now| {
        let layout = match &now.loaded {
            Loaded::Current { value: stamp, .. } => stamp.layout.max(reached),
            Loaded::Absent => reached,
            Loaded::Corrupt { .. } => reached,
            Loaded::Newer { .. } => reached,
            Loaded::Obsolete { .. } => reached,
            // It may hold a higher layout than `reached`.
            Loaded::Unreadable { error, .. } => return (Change::Keep, Err(read_failed(L::STAMP_FILE, error))),
        };
        let stamp = LayoutStamp {
            layout,
            _folder: PhantomData,
        };
        (Change::Store(stamp), Ok(()))
    })?;
    stored
}

fn read_failed(file: &str, error: &io::Error) -> StoreError {
    StoreError::ReadFailed {
        file: file.into(),
        kind: error.kind(),
    }
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod layout_tests;
