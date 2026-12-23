//! A folder's layout number, and the chain of steps that brings a folder an older release left forward.
//!
//! A change inside one file is a new version of its [`versioned_file`](util::versioned_file) schema. A change across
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
//! - **Corrupt, written by a newer stamp schema, or refused** (`UnreadableKind::is_refusal`): every step runs, and the
//!   first store over the stamp backs it up. That is safe because a step only creates and no file a step made is ever
//!   removed (a step that ran before finds its names taken), and because every store holds the folder's lock.
//! - **Any other failed read**: nothing runs.
//!
//! A change an older release makes after a rollback, to a file a step has already copied from, is not carried forward
//! when the newer release returns: the stamp still holds the newer layout, so that step does not run again.
//!
//! The stamp is stored after each step, so a crash at any point is finished by the next start: it runs the cut-off step
//! again, which finds its finished files taken. A step that fails, or whose stamp cannot be read again or stored, stops
//! the chain in the same state. `migrate` reports and logs all of this and never fails the process.
//!
//! # Rules for the process that owns the folder
//!
//! 1. Below the newest layout, it creates or stores no file of a layout above the one reached: the step still to make
//!    that file would find the name taken, and the old data would be left behind. It asks
//!    [`Migrated::may_write_newest_layout`]. Below the newest layout it stores only to a file this release still reads
//!    at the newest layout. A change to a file that only a step reads is refused and reported as not saved, because the
//!    step may already have copied it.
//! 2. It never removes, or moves away, a file a step made; "nothing" is stored in the file as a value. A step that runs
//!    again would make a missing file from the old data.
//!
//! # Rules for a step
//!
//! 1. It reads only names of the layout it starts from and creates only names of the layout it produces.
//! 2. A name, once retired, is never used again with another meaning.
//! 3. It decides in a pure function (what the old files [`Loaded`] as in, the new values out), which gets the table
//!    test. The step itself only reads and creates. A refused file ([`Loaded::Unreadable`]) decides as a corrupt one.
//! 4. It works on an empty folder and on every older release's files: it reads them through frozen schemas of its own,
//!    with `#[serde(default)]` on each field an older release did not write.
//! 5. It creates nothing from a file it read as [`Loaded::Absent`] while another process may be replacing that file: on
//!    Windows a read inside a replace answers `Absent` (see [`versioned_file`](util::versioned_file)).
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

use file_lock::Exclusive;
use serde::{Deserialize, Serialize};
use util::versioned_file::{
    Change, Loaded, Obsolete, Placement, Role, Schema, StoreError, UpdateOutcome, VersionedFile, VersionedState,
};

/// Takes a folder from one layout to the next. See the module doc for its rules.
pub type Step = fn(&StepFolder<'_>) -> Result<(), StepError>;

/// Why a [`Step`], or the record that it ran, failed. `file` is the file's name in the folder.
#[derive(Debug, thiserror::Error)]
pub enum StepError {
    #[error("{file} could not be read ({kind})")]
    Read { file: &'static str, kind: io::ErrorKind },
    #[error("{file} could not be stored")]
    Write {
        file: &'static str,
        #[source]
        error: StoreError,
    },
}

impl StepError {
    fn read<S: VersionedState>(error: &io::Error) -> Self {
        StepError::Read {
            file: S::FILE_NAME,
            kind: error.kind(),
        }
    }

    fn write<S: VersionedState>(error: StoreError) -> Self {
        StepError::Write {
            file: S::FILE_NAME,
            error,
        }
    }
}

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
    /// `S`'s file as it is. A refused one (`UnreadableKind::is_refusal`) is logged and left in place. Any other
    /// failed read is the error, so that no step takes the file for one that is not there.
    pub fn read<S: VersionedState>(&self) -> Result<Loaded<S>, StepError> {
        let loaded = VersionedFile::<S>::new(self.dir).observe().loaded;
        if let Loaded::Unreadable { error, kind } = &loaded {
            if !kind.is_refusal() {
                return Err(StepError::read::<S>(error));
            }
            tracing::error!(
                file = S::FILE_NAME,
                error = error as &dyn std::error::Error,
                "the folder's migration does not use this file; it is left in place"
            );
        }
        Ok(loaded)
    }

    /// Stores the file if its name is free. A file there, whatever it holds, is left as it is
    /// ([`UpdateOutcome::Unchanged`]); one that cannot be read is the error.
    pub fn create<S: VersionedState>(&self, value: S) -> Result<UpdateOutcome, StepError> {
        let (read, outcome) = VersionedFile::<S>::new(self.dir)
            .update(self.place, |now| match &now.loaded {
                Loaded::Absent => (Change::Store(value), Ok(())),
                Loaded::Unreadable { error, .. } => (Change::Keep, Err(StepError::read::<S>(error))),
                _ => (Change::Keep, Ok(())),
            })
            .map_err(StepError::write::<S>)?;
        read.map(|()| outcome)
    }
}

/// How one [`migrate`] went. `migrate` has logged every outcome but [`AtTop`](Self::AtTop).
///
/// Below the newest layout, rule 1 for the process that owns the folder (see the module doc) limits what the caller
/// writes: ask [`may_write_newest_layout`](Self::may_write_newest_layout).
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
    Stopped { reached: u32, error: StepError },
    /// The read of the stamp failed, other than by a refusal.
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

/// Brings the folder `lock` is in to the newest layout of `L`. The files it makes get their owner and ACL from `place`.
///
/// `lock` is the folder's lock, the same file in every process that migrates the folder. Every process that stores a
/// file of the folder's newest layout holds this same lock from its read to its store. A store outside it can be
/// replaced by a step that read the name as absent.
pub fn migrate<L: FolderLayout>(lock: &Exclusive, place: &dyn Placement) -> Migrated {
    migrate_with::<L>(&VersionedFile::new(lock.dir()), lock, place)
}

/// [`migrate`] with the stamp's file handed in.
fn migrate_with<L: FolderLayout>(
    stamp: &VersionedFile<LayoutStamp<L>>,
    lock: &Exclusive,
    place: &dyn Placement,
) -> Migrated {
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
        // `Newer` is the stamp's schema, not the folder's layout.
        Loaded::Newer { .. } => 0,
        // A stamp the schema's floor drops on purpose.
        Loaded::Obsolete { .. } => 0,
        Loaded::Unreadable { kind, .. } if kind.is_refusal() => 0,
        Loaded::Unreadable { error, .. } => {
            tracing::error!(
                stamp = L::STAMP_FILE,
                error = &error as &dyn std::error::Error,
                "the folder's layout could not be read; nothing was migrated"
            );
            return Migrated::StampUnreadable;
        }
    };

    let folder = StepFolder { dir: lock.dir(), place };
    let mut reached = from;
    for step in &L::STEPS[from as usize..] {
        if let Err(error) = step(&folder).and_then(|()| record(stamp, place, reached + 1)) {
            tracing::error!(
                stamp = L::STAMP_FILE,
                reached,
                known,
                error = &error as &dyn std::error::Error,
                "the folder's migration stopped; the next start retries it"
            );
            return Migrated::Stopped { reached, error };
        }
        reached += 1;
    }
    tracing::info!(stamp = L::STAMP_FILE, from, to = reached, "migrated the folder");
    Migrated::Advanced { from, to: reached }
}

/// Stores `layout` in the stamp. A stamp whose read failed, other than by a refusal, is left as it is: it may hold a
/// higher layout.
fn record<L: FolderLayout>(
    stamp: &VersionedFile<LayoutStamp<L>>,
    place: &dyn Placement,
    layout: u32,
) -> Result<(), StepError> {
    let (read, _) = stamp
        .update(place, |now| match &now.loaded {
            Loaded::Unreadable { error, kind } if !kind.is_refusal() => {
                (Change::Keep, Err(StepError::read::<LayoutStamp<L>>(error)))
            }
            _ => {
                let _folder = PhantomData;
                (Change::Store(LayoutStamp { layout, _folder }), Ok(()))
            }
        })
        .map_err(StepError::write::<LayoutStamp<L>>)?;
    read
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod layout_tests;
