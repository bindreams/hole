//! The account's own settings: what one person's Hole keeps for that person alone. All other settings belong to the
//! whole computer, and the bridge keeps them.

use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use hole_common::config::Theme;
use hole_common::layout::{migrate, FolderLayout, FolderLock, Migrated, StepError};
use hole_common::protocol::FileProblem;
use serde::{Deserialize, Serialize};
use util::dir::Dir;
use util::versioned_file::{
    Change, Loaded, Obsolete, Placement, Role, Schema, UnreadableKind, VersionedFile, VersionedState,
};

use crate::account_layout::AccountLayout;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UserConfig {
    pub theme: Theme,
    /// Whether this person has seen why Hole asks for administrator rights. From then on it asks for them without the
    /// explanation.
    pub elevation_prompt_shown: bool,
}

impl Schema for UserConfig {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

impl VersionedState for UserConfig {
    const FILE_NAME: &'static str = "ui.json";
    const ROLE: Role = Role::Config;
}

/// The account's folder is for the account alone: an older release's file there holds passwords.
struct AccountPlacement;

impl Placement for AccountPlacement {
    fn prepare_dir(&self, dir: &Dir) -> io::Result<()> {
        // The mode of the files is what keeps them private, so a folder this account may not change does not stop a store.
        if let Err(error) = dir.secure(None, Some(0o700)) {
            tracing::warn!(
                error = &error as &dyn Error,
                "the account's settings folder keeps its mode"
            );
        }
        Ok(())
    }
}

/// The settings in one account's folder. Another app of the same account may work in the folder at the same time.
pub struct UserStore {
    dir: PathBuf,
    file: VersionedFile<UserConfig>,
    /// Why the folder is not at this release's layout. Nothing is stored in it then.
    unfinished: Option<FileFailure>,
    unused_old_settings: Option<&'static str>,
}

impl UserStore {
    /// Brings the folder to this release's layout. Waits while another app works in it. Never fails: what went wrong is
    /// logged, and is the answer of every [`Self::update`].
    pub fn open(dir: &Path) -> Self {
        let (unfinished, unused_old_settings) = match FolderLock::<AccountLayout>::acquire(dir, None) {
            Ok(lock) => {
                let migrated = migrate(&lock, &AccountPlacement);
                (unfinished(&migrated), migrated.unused().first().copied())
            }
            Err(error) => (Some(lock_not_taken(&error)), None),
        };
        Self {
            dir: dir.to_owned(),
            file: VersionedFile::new(dir),
            unfinished,
            unused_old_settings,
        }
    }

    /// The name of an older release's settings file that [`Self::open`] found and could not use, so that the account
    /// has the defaults. Answered by the one run that brought the folder past it.
    pub fn unused_old_settings(&self) -> Option<&'static str> {
        self.unused_old_settings
    }

    /// The settings as they are now, or the defaults where they cannot be read. Where the file reads as not there, waits
    /// while another app works in the folder: not for the main thread.
    pub fn load(&self) -> UserConfig {
        let mut loaded = self.file.observe().loaded;
        // On Windows a read inside another app's replace answers `Absent` for a file that exists. Every app stores under
        // the folder's lock, so a read under it is inside no replace.
        if matches!(loaded, Loaded::Absent) {
            match FolderLock::<AccountLayout>::acquire(&self.dir, None) {
                Ok(_lock) => loaded = self.file.observe().loaded,
                Err(error) => {
                    lock_not_taken(&error);
                }
            }
        }
        loaded.into_actionable().ok().flatten().unwrap_or_default()
    }

    /// Makes one change to the settings as they are now, and answers the settings stored. Waits while another app works
    /// in the folder. A failure is logged and leaves the folder as it was.
    pub fn update(&self, change: impl FnOnce(&mut UserConfig)) -> Result<UserConfig, NotSaved> {
        if let Some(why) = &self.unfinished {
            tracing::warn!(
                file = why.file,
                "the account's settings are not saved: the folder's update is unfinished"
            );
            return Err(NotSaved::UpdateUnfinished(why.clone()));
        }
        let _lock = FolderLock::<AccountLayout>::acquire(&self.dir, None)
            .map_err(|error| NotSaved::Failed(lock_not_taken(&error)))?;
        let (decided, _) = self
            .file
            .update(&AccountPlacement, |now| match changeable(&now.loaded) {
                Ok(mut config) => {
                    change(&mut config);
                    (Change::Store(config.clone()), Ok(config))
                }
                Err(why) => (Change::Keep, Err(why)),
            })
            .map_err(|error| {
                tracing::error!(
                    error = &error as &dyn Error,
                    "the account's settings could not be stored"
                );
                NotSaved::Failed(FileFailure::of(UserConfig::FILE_NAME, FileProblem::NotStored, &error))
            })?;
        decided
    }
}

fn lock_not_taken(error: &io::Error) -> FileFailure {
    let file = AccountLayout::LOCK_FILE;
    tracing::error!(
        file,
        error = error as &dyn Error,
        "the account's settings folder could not be locked"
    );
    FileFailure::of(file, FileProblem::NotRead, error)
}

/// The settings that a change starts from. A file that is there and was not read is left alone.
fn changeable(loaded: &Loaded<UserConfig>) -> Result<UserConfig, NotSaved> {
    let (error, kind) = match loaded {
        Loaded::Current { value, .. } => return Ok(value.clone()),
        Loaded::Absent => return Ok(UserConfig::default()),
        Loaded::Corrupt { .. } => return Ok(UserConfig::default()),
        Loaded::Obsolete { .. } => return Ok(UserConfig::default()),
        Loaded::Newer { .. } => return Err(NotSaved::OfANewerRelease),
        Loaded::Unreadable { error, kind } => (error, kind),
    };
    let not_read = FileFailure::of(UserConfig::FILE_NAME, FileProblem::NotRead, &**error);
    Err(NotSaved::Failed(match kind {
        UnreadableKind::NotAFile => FileFailure {
            problem: FileProblem::NotAFile,
            // Windows denies a read of a folder to everyone.
            denied: false,
            ..not_read
        },
        UnreadableKind::ForeignFile => FileFailure {
            denied: true,
            ..not_read
        },
        UnreadableKind::SecondName => not_read,
        UnreadableKind::Directory => not_read,
        UnreadableKind::File => not_read,
        UnreadableKind::Unprobed => not_read,
    }))
}

// What a person is told ===============================================================================================

/// What went wrong with one file of the folder.
#[derive(Debug, Clone, PartialEq)]
pub struct FileFailure {
    /// The file's name in the folder.
    file: &'static str,
    problem: FileProblem,
    /// The system does not let this account do it.
    denied: bool,
}

impl FileFailure {
    fn of(file: &'static str, problem: FileProblem, error: &(dyn Error + 'static)) -> Self {
        let denied = util::error::links(error)
            .filter_map(|link| link.downcast_ref::<io::Error>())
            .any(|error| error.kind() == io::ErrorKind::PermissionDenied);
        Self { file, problem, denied }
    }
}

/// Why [`UserStore::update`] stored nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum NotSaved {
    /// This run could not bring the folder to this release's layout.
    UpdateUnfinished(FileFailure),
    /// A newer release wrote the settings.
    OfANewerRelease,
    Failed(FileFailure),
}

impl NotSaved {
    /// What a person is told. Without a path.
    pub fn message(&self) -> String {
        match self {
            NotSaved::UpdateUnfinished(why) | NotSaved::Failed(why) if why.denied => {
                let file = why.file;
                format!(
                    "Hole could not save this. Your account may not open or replace {file} in Hole's settings folder. \
                     Move the file out of the folder, then quit Hole and open it again."
                )
            }
            NotSaved::UpdateUnfinished(why) => format!(
                "Hole could not finish updating its settings: {}. Quit Hole and open it again. If this stays, see \
                 Troubleshooting.",
                why.problem.with(why.file)
            ),
            NotSaved::Failed(why) => {
                format!(
                    "Hole could not save this: {}. If this stays, see Troubleshooting.",
                    why.problem.with(why.file)
                )
            }
            NotSaved::OfANewerRelease => {
                "Hole could not save this: a newer version of Hole wrote your settings. Update Hole.".to_owned()
            }
        }
    }
}

/// Why files of this release's layout must not be written, or `None` when they may be.
fn unfinished(migrated: &Migrated) -> Option<FileFailure> {
    let unfinished = match migrated {
        Migrated::AtTop { .. } => None,
        Migrated::Advanced { .. } => None,
        Migrated::Newer { .. } => None,
        Migrated::Stopped { error, .. } => {
            let (file, problem) = match error {
                StepError::Read { file, .. } => (file, FileProblem::NotRead),
                StepError::NotAFile { file } => (file, FileProblem::NotAFile),
                StepError::Write { file, .. } => (file, FileProblem::NotStored),
            };
            Some(FileFailure::of(file, problem, error))
        }
        Migrated::StampUnreadable { error } => Some(FileFailure::of(
            AccountLayout::STAMP_FILE,
            FileProblem::NotRead,
            &**error,
        )),
    };
    debug_assert_eq!(unfinished.is_none(), migrated.may_write_newest_layout());
    unfinished
}

// A folder of another account -----------------------------------------------------------------------------------------

pub const FOREIGN_FOLDER_DIALOG_TITLE: &str = "Settings cannot be saved";

/// Native-dialog body for a settings folder that belongs to another account, with the command that gives it back.
/// Hole 0.7.2 and earlier could leave the folder with root.
pub fn foreign_folder_dialog_message(folder: &Path) -> String {
    format!(
        "Hole's settings folder belongs to another account of this computer, so Hole cannot save your settings.\n\n\
         To fix this, quit Hole, run this in Terminal, and open Hole again:\n\n\
         sudo chown -R \"$(id -un)\" {}",
        util::shell::quote(&folder.to_string_lossy())
    )
}

#[cfg(test)]
#[path = "user_store_tests.rs"]
mod user_store_tests;
