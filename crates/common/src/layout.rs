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
//! - **Corrupt, written by a newer stamp schema, or refused** (`UnreadableKind::is_refusal`: not a file, or a file of
//!   another account that this process can open): every step runs, and the first store over the stamp backs it up. That
//!   is safe because a step only creates and no file a step made is ever removed (a step that ran before finds its names
//!   taken), and because every store holds the folder's lock.
//! - **Any other failed read**, that of a file with a second name (`UnreadableKind::SecondName`) included: nothing runs.
//!
//! A change an older release makes after a rollback, to a file a step has already copied from, is not carried forward
//! when the newer release returns: the stamp still holds the newer layout, so that step does not run again.
//!
//! The stamp is stored after each step, so a crash at any point is finished by the next start: it runs the cut-off step
//! again, which finds its finished files taken. A step that fails, or whose stamp cannot be read again or stored, stops
//! the chain in the same state. `migrate` reports and logs all of this and never fails the process.
//!
//! # A file with a second name
//!
//! A system-owned file with a second name is not read (`ReadDir::read_vouched`), whoever gave it that name. Its content
//! is intact, so the chain stops instead of going on without it, and runs once the second name is gone. One such name
//! is Hole's own: a store that ended between its backup link and its publish leaves the live file under its backup name
//! too. [`migrate`] removes those before it reads anything, whatever the stamp says.
//!
//! # A file this process may not open or replace
//!
//! It stops the chain, whoever owns it. Nothing in the folder is changed, and the next start tries again. In an account's
//! folder this is a stated limit: until the file is moved out or given back to the account, its theme and the note that
//! the permission explanation was shown are not saved.
//!
//! # Rules for the process that owns the folder
//!
//! 1. Below the newest layout ([`Migrated::may_write_newest_layout`]), it creates or stores no file of a layout above
//!    the one reached: the step still to make that file would find the name taken, and the old data would be left
//!    behind. It stores only to a file this release still reads at the newest layout. A change to a file that only a
//!    step reads is refused and reported as not saved, because the step may already have copied it.
//! 2. It never removes, or moves away, a file a step made; "nothing" is stored in the file as a value. A step that runs
//!    again would make a missing file from the old data.
//!
//! # Rules for a step
//!
//! 1. It reads only names of the layout it starts from and creates only names of the layout it produces. One of the
//!    latter it may read to tell its first run from a later one, which finds the file there.
//! 2. A name, once retired, is never used again with another meaning.
//! 3. It decides in a pure function (what the old files [`Loaded`] as in, the new values out), which gets the table
//!    test. The step itself only reads and creates. What is refused ([`Loaded::Unreadable`]) decides as a corrupt
//!    one.
//! 4. It works on an empty folder and on every older release's files: it reads them through frozen schemas of its own,
//!    with `#[serde(default)]` on each field an older release did not write.
//! 5. It creates nothing from a file it read as [`Loaded::Absent`] while another process may be replacing that file: on
//!    Windows a read inside a replace answers `Absent` (see [`versioned_file`](util::versioned_file)).
//! 6. It never replaces, edits or removes a file of the folder. The one thing it may remove is an operating-system
//!    entry (a registry value, a launch agent) that only an older release wrote, by its exact name written out in the
//!    step; an entry already gone is success.
//! 7. Where a person loses something because it made nothing from a file that is there, it says so with
//!    [`StepFolder::report_unused`], and [`Migrated::report`] hands the name to the caller to tell them.
//!
//! A step is never deleted, and a new one goes at the end of [`FolderLayout::STEPS`]. Its doc comment names the release
//! that introduced it.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::ffi::OsStr;
use std::io;
use std::marker::PhantomData;
use std::path::Path;
use std::sync::Arc;

use file_lock::Exclusive;
use serde::{Deserialize, Serialize};
use util::dir::Dir;
use util::versioned_file::{
    remove_leftover_backups, Change, Loaded, Obsolete, Placement, Role, Schema, StoreError, UnreadableKind,
    UpdateOutcome, VersionedFile, VersionedState,
};

use crate::protocol::FileProblem;

/// Takes a folder from one layout to the next. See the module doc for its rules.
pub type Step = fn(&StepFolder<'_>) -> Result<(), StepError>;

/// Why a [`Step`], or the record that it ran, failed. `file` is the file's name in the folder.
#[derive(Debug)]
pub enum StepError {
    Read {
        file: &'static str,
        error: Arc<io::Error>,
    },
    /// The name of a file to create holds a link, a folder or a device. Every later run stops here too.
    NotAFile {
        file: &'static str,
    },
    Write {
        file: &'static str,
        error: StoreError,
    },
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StepError::Read { file, .. } => write!(f, "{file} could not be read"),
            StepError::NotAFile { file } => write!(f, "what is at `{file}` is not a file and has to be removed"),
            StepError::Write { file, .. } => write!(f, "{file} could not be stored"),
        }
    }
}

// Not derived: the source is the `io::Error`, not the `Arc` around it, which `util::error` cannot see into.
impl std::error::Error for StepError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StepError::Read { error, .. } => Some(&**error),
            StepError::NotAFile { .. } => None,
            StepError::Write { error, .. } => Some(error),
        }
    }
}

impl StepError {
    fn file_and_problem(&self) -> (&'static str, FileProblem) {
        match self {
            StepError::Read { file, .. } => (file, FileProblem::NotRead),
            StepError::NotAFile { file } => (file, FileProblem::NotAFile),
            StepError::Write { file, .. } => (file, FileProblem::NotStored),
        }
    }

    fn read<S: VersionedState>(error: Arc<io::Error>) -> Self {
        StepError::Read {
            file: S::FILE_NAME,
            error,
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

    /// The folder's lock file. This is the only definition of its name. Every release that makes a backup name in this
    /// folder holds this file.
    const LOCK_FILE: &'static str;

    /// `STEPS[i]` takes layout `i` to `i + 1`, so the newest layout is `STEPS.len()`. Not empty.
    const STEPS: &'static [Step];
}

/// The lock of one folder of layout `L`, held.
///
/// Every process that stores any file of this folder that goes through [`VersionedFile`] holds it from its read to its
/// store. A store outside it can be replaced by a step that read the name as absent, and can lose its backup to
/// [`migrate`], which removes the backup names that cut-off stores left.
pub struct FolderLock<L> {
    file: Exclusive,
    owner: Option<(u32, u32)>,
    _layout: PhantomData<fn() -> L>,
}

impl<L: FolderLayout> FolderLock<L> {
    /// Waits for the lock of the folder `dir`, which is made if it is missing. `owner`: see [`Exclusive::try_acquire`].
    pub fn acquire(dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Self> {
        Ok(Self::of(Exclusive::acquire(&dir.join(L::LOCK_FILE), owner)?, owner))
    }

    /// [`Self::acquire`] without the wait. `None`: another holder has it.
    pub fn try_acquire(dir: &Path, owner: Option<(u32, u32)>) -> io::Result<Option<Self>> {
        Ok(Exclusive::try_acquire(&dir.join(L::LOCK_FILE), owner)?.map(|file| Self::of(file, owner)))
    }

    /// [`Self::try_acquire`] in the open folder `dir`, whoever owns the folder or an existing lock file
    /// ([`Exclusive::try_acquire_in`]): for taking the folder over.
    pub fn try_acquire_in(dir: &Dir) -> io::Result<Option<Self>> {
        Ok(Exclusive::try_acquire_in(dir, OsStr::new(L::LOCK_FILE))?.map(|file| Self::of(file, None)))
    }

    /// [`Self::acquire`] in the open folder `dir` ([`Exclusive::acquire_in`]).
    pub fn acquire_in(dir: &Dir, owner: Option<(u32, u32)>) -> io::Result<Self> {
        let file = Exclusive::acquire_in(dir, OsStr::new(L::LOCK_FILE), owner)?;
        Ok(Self::of(file, owner))
    }

    /// Whether this acquisition made the lock file, and did not find it there.
    pub fn made_its_file(&self) -> bool {
        self.file.made_its_file()
    }

    /// Whether the lock file's name still is the locked file ([`Exclusive::is_at`]).
    pub fn is_in_place(&self) -> io::Result<bool> {
        self.file.is_at(OsStr::new(L::LOCK_FILE))
    }

    /// The locked folder, open.
    pub fn dir(&self) -> &Dir {
        self.file.dir()
    }

    fn of(file: Exclusive, owner: Option<(u32, u32)>) -> Self {
        Self {
            file,
            owner,
            _layout: PhantomData,
        }
    }
}

/// All a [`Step`] can do with the folder's files.
pub struct StepFolder<'a> {
    dir: &'a Dir,
    place: &'a dyn Placement,
    unused: RefCell<Vec<&'static str>>,
}

impl StepFolder<'_> {
    /// Notes, here and in the log, that the step made nothing from `file`, which is there and is left as it is.
    pub fn report_unused(&self, file: &'static str) {
        tracing::warn!(
            file,
            "the folder's migration could not use this file of an older release; it is left in place"
        );
        self.unused.borrow_mut().push(file);
    }

    fn file<S: VersionedState>(&self) -> Result<VersionedFile<S>, StepError> {
        VersionedFile::in_dir(self.dir).map_err(|error| StepError::read::<S>(Arc::new(error)))
    }

    /// `S`'s file as it is. What is refused (`UnreadableKind::is_refusal`) is logged and left in place. Any other
    /// failed read is the error, so that no step takes the file for one that is not there.
    pub fn read<S: VersionedState>(&self) -> Result<Loaded<S>, StepError> {
        let loaded = self.file::<S>()?.observe().loaded;
        if let Loaded::Unreadable { error, kind } = &loaded {
            if !kind.is_refusal() {
                return Err(StepError::read::<S>(error.clone()));
            }
            tracing::error!(
                file = S::FILE_NAME,
                error = &**error as &dyn std::error::Error,
                "the folder's migration does not use this file; it is left in place"
            );
        }
        Ok(loaded)
    }

    /// Stores the file if its name is free. A file there, whatever it holds and whoever owns it, is left as it is
    /// ([`UpdateOutcome::Unchanged`]); one whose read failed, and anything that is not a file, is the error.
    pub fn create<S: VersionedState>(&self, value: S) -> Result<UpdateOutcome, StepError> {
        let (read, outcome) = self
            .file::<S>()?
            .update(self.place, |now| match &now.loaded {
                Loaded::Absent => (Change::Store(value), Ok(())),
                Loaded::Unreadable { error, kind } => {
                    let not_read = || Err(StepError::read::<S>(error.clone()));
                    let taken = match kind {
                        UnreadableKind::NotAFile => Err(StepError::NotAFile { file: S::FILE_NAME }),
                        UnreadableKind::ForeignFile => Ok(()),
                        UnreadableKind::SecondName => not_read(),
                        UnreadableKind::Directory => not_read(),
                        UnreadableKind::File => not_read(),
                        UnreadableKind::Unprobed => not_read(),
                    };
                    (Change::Keep, taken)
                }
                _ => (Change::Keep, Ok(())),
            })
            .map_err(StepError::write::<S>)?;
        read.map(|()| outcome)
    }
}

/// How one [`migrate`] went. `migrate` has logged every outcome but [`AtTop`](Self::AtTop).
#[derive(Debug)]
#[must_use = "below the newest layout, files of that layout must not be written"]
pub enum Migrated {
    /// The folder was at the newest layout.
    AtTop { layout: u32 },
    /// Every missing step ran.
    Advanced {
        from: u32,
        to: u32,
        unused: Vec<&'static str>,
    },
    /// A newer release migrated the folder; this one knows layouts up to `known`.
    Newer { found: u32, known: u32 },
    /// The step after `reached` failed, or its stamp could not be read again or stored. The next run starts there.
    Stopped {
        reached: u32,
        error: StepError,
        unused: Vec<&'static str>,
    },
    /// What the file `stamp` says could not be read.
    StampUnreadable { stamp: &'static str, error: Arc<io::Error> },
}

/// What the caller of [`migrate`] acts on, and tells a person.
#[derive(Debug)]
pub struct Report<'a> {
    /// Why files of the newest layout must not be created or stored, or `None` when they may be.
    pub unfinished: Option<Unfinished<'a>>,
    /// The files that a step reported ([`StepFolder::report_unused`]), by name. Only of the steps that are done and
    /// stamped, so each is told by one run: a step that stopped runs again and reports then.
    pub unused: &'a [&'static str],
}

/// The file that kept a folder below its newest layout.
#[derive(Debug, Clone, Copy)]
pub struct Unfinished<'a> {
    pub file: &'static str,
    pub problem: FileProblem,
    pub error: &'a (dyn std::error::Error + 'static),
}

impl Migrated {
    pub fn report(&self) -> Report<'_> {
        match self {
            Migrated::AtTop { .. } => Report {
                unfinished: None,
                unused: &[],
            },
            Migrated::Advanced { unused, .. } => Report {
                unfinished: None,
                unused,
            },
            // The folder is past this release's layouts, so none of its steps is left to run.
            Migrated::Newer { .. } => Report {
                unfinished: None,
                unused: &[],
            },
            Migrated::Stopped { error, unused, .. } => {
                let (file, problem) = error.file_and_problem();
                Report {
                    unfinished: Some(Unfinished { file, problem, error }),
                    unused,
                }
            }
            // The folder may be at any layout.
            Migrated::StampUnreadable { stamp, error } => Report {
                unfinished: Some(Unfinished {
                    file: stamp,
                    problem: FileProblem::NotRead,
                    error: &**error,
                }),
                unused: &[],
            },
        }
    }

    /// Whether the caller may create or store files of the newest layout this release knows.
    pub fn may_write_newest_layout(&self) -> bool {
        self.report().unfinished.is_none()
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

/// Brings the folder of `lock` to the newest layout of `L`. The files it makes get their owner and ACL from `place`,
/// whose owner is the one `lock` was acquired for.
pub fn migrate<L: FolderLayout>(lock: &FolderLock<L>, place: &dyn Placement) -> Migrated {
    match VersionedFile::in_dir(lock.file.dir()) {
        Ok(stamp) => migrate_with(&stamp, lock, place, remove_leftover_backups),
        Err(error) => stamp_unreadable::<L>(Arc::new(error)),
    }
}

fn stamp_unreadable<L: FolderLayout>(error: Arc<io::Error>) -> Migrated {
    tracing::error!(
        stamp = L::STAMP_FILE,
        error = &*error as &dyn std::error::Error,
        "the folder's layout could not be read; nothing was migrated"
    );
    Migrated::StampUnreadable {
        stamp: L::STAMP_FILE,
        error,
    }
}

/// [`migrate`] with the stamp's file and the removal of Hole's leftover backup names handed in.
fn migrate_with<L: FolderLayout>(
    stamp: &VersionedFile<LayoutStamp<L>>,
    lock: &FolderLock<L>,
    place: &dyn Placement,
    remove_leftover_backups: impl FnOnce(&Dir),
) -> Migrated {
    const { assert!(!L::STEPS.is_empty(), "a layout chain has at least one step") };
    let known = u32::try_from(L::STEPS.len()).expect("a chain of steps written by hand fits in a u32");

    debug_assert_eq!(
        place.owner(),
        lock.owner,
        "the folder's owner was judged when its lock was taken"
    );

    remove_leftover_backups(lock.file.dir());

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
        Loaded::Absent => 0,
        // Which layout the folder is at is unknown.
        Loaded::Corrupt { .. } => 0,
        // `Newer` is the stamp's schema, not the folder's layout.
        Loaded::Newer { .. } => 0,
        Loaded::Obsolete { .. } => 0,
        Loaded::Unreadable { kind, .. } if kind.is_refusal() => 0,
        Loaded::Unreadable { error, .. } => return stamp_unreadable::<L>(error),
    };

    let folder = StepFolder {
        dir: lock.file.dir(),
        place,
        unused: RefCell::default(),
    };
    let mut reached = from;
    let mut unused = Vec::new();
    for step in &L::STEPS[from as usize..] {
        if let Err(error) = step(&folder).and_then(|()| record(stamp, place, reached + 1)) {
            tracing::error!(
                stamp = L::STAMP_FILE,
                reached,
                known,
                error = &error as &dyn std::error::Error,
                "the folder's migration stopped"
            );
            return Migrated::Stopped { reached, error, unused };
        }
        unused.append(&mut folder.unused.borrow_mut());
        reached += 1;
    }
    tracing::info!(stamp = L::STAMP_FILE, from, to = reached, "migrated the folder");
    Migrated::Advanced {
        from,
        to: reached,
        unused,
    }
}

/// Stores `layout` in the stamp. A stamp whose read failed is left as it is: it may hold a higher layout.
fn record<L: FolderLayout>(
    stamp: &VersionedFile<LayoutStamp<L>>,
    place: &dyn Placement,
    layout: u32,
) -> Result<(), StepError> {
    let (read, _) = stamp
        .update(place, |now| match &now.loaded {
            Loaded::Unreadable { error, kind } if !kind.is_refusal() => {
                (Change::Keep, Err(StepError::read::<LayoutStamp<L>>(error.clone())))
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
pub(crate) mod layout_tests;
