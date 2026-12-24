//! The system-wide settings on disk: `bridge-settings.json` in the bridge's state directory.
//!
//! Only the bridge writes the file, one [`SettingsChange`] at a time ([`apply_change`]). It holds the servers'
//! passwords, so it is written through [`TargetPlacement`], and what leaves the bridge is a [`SettingsView`], which has
//! none.

use std::path::Path;

use hole_common::config::ValidationState;
use hole_common::settings::{Rejected, Revision, SettingsChange, SettingsView, SystemSettings};
use serde::{Deserialize, Serialize};
use util::versioned_file::{Change, Loaded, Obsolete, Role, Schema, StoreError, VersionedFile, VersionedState};

use crate::state_placement::TargetPlacement;

// Schema ==============================================================================================================

/// Filename under the bridge's root-owned state directory.
pub const STATE_FILE_NAME: &str = "bridge-settings.json";

/// The on-disk payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsFile {
    /// New with every write.
    pub revision: Revision,
    pub settings: SystemSettings,
}

impl Schema for SettingsFile {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

/// The user's latest decisions: a file this release cannot read is backed up, then replaced.
impl VersionedState for SettingsFile {
    const FILE_NAME: &'static str = STATE_FILE_NAME;
    const ROLE: Role = Role::Decision;
}

util::assert_contiguous!(SettingsFile);

fn settings_file(state_dir: &Path) -> VersionedFile<SettingsFile> {
    VersionedFile::new(state_dir)
}

/// `Serialize` is derived and writes the servers' addresses and passwords in clear.
impl dump::Dump for SettingsFile {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        // Destructured, so that a new field does not compile until someone decides whether it is a secret.
        let SettingsFile { revision, settings } = self;
        DumpValue::Map(vec![
            (DumpValue::String("revision".into()), dump::from_serialize(revision)),
            (DumpValue::String("settings".into()), settings.dump()),
        ])
    }
}

// Reading =============================================================================================================

/// The settings as the file holds them.
#[derive(Debug, Clone, PartialEq)]
pub enum Settings {
    /// Also a missing file: it reads as the defaults.
    Read {
        revision: Revision,
        settings: SystemSettings,
    },
    /// There is a file, and this release cannot read it.
    Unreadable,
}

impl Settings {
    pub fn revision(&self) -> Revision {
        match self {
            Settings::Read { revision, .. } => revision.clone(),
            Settings::Unreadable => Revision::unreadable(),
        }
    }

    /// What a client may see of them.
    pub fn view(&self) -> SettingsView {
        match self {
            Settings::Read { revision, settings } => SettingsView::of(revision, settings),
            Settings::Unreadable => SettingsView::unreadable(),
        }
    }
}

/// The one place that decides what each state of the file means for the settings.
fn settings_of(loaded: &Loaded<SettingsFile>) -> Settings {
    match loaded {
        Loaded::Current { value: file, .. } => Settings::Read {
            revision: file.revision.clone(),
            settings: file.settings.clone(),
        },
        Loaded::Absent => Settings::Read {
            revision: Revision::absent(),
            settings: SystemSettings::default(),
        },
        Loaded::Newer { .. } => Settings::Unreadable,
        Loaded::Corrupt { .. } => Settings::Unreadable,
        Loaded::Obsolete { .. } => Settings::Unreadable,
        Loaded::Unreadable { .. } => Settings::Unreadable,
    }
}

/// Reads the settings. Blocks on file I/O.
pub fn load(state_dir: &Path) -> Settings {
    settings_of(&settings_file(state_dir).observe().loaded)
}

// Changing ============================================================================================================

/// Why a change was not made. Nothing was stored.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    #[error("the settings change was refused")]
    Rejected(#[from] Rejected),
    #[error("the settings could not be stored")]
    Store(#[from] StoreError),
}

/// Makes one change, under the file's lock from the read to the write, and answers what the settings are then. A change
/// that changes nothing keeps the file and its revision. A file this release cannot read, or must not, is backed up
/// beside its name, and the change is made to the defaults. A read that failed changes nothing: the file may be good.
/// Blocks on file I/O.
pub fn apply_change(
    state_dir: &Path,
    owner: Option<(u32, u32)>,
    change: SettingsChange,
) -> Result<SettingsView, ChangeError> {
    let (answer, _) = settings_file(state_dir).update(&TargetPlacement { owner }, |observed| {
        if let Loaded::Unreadable { error, kind } = &observed.loaded {
            if !kind.is_refusal() {
                let failed = StoreError::ReadFailed {
                    file: STATE_FILE_NAME.into(),
                    kind: error.kind(),
                };
                return (Change::Keep, Err(ChangeError::Store(failed)));
            }
        }
        let now = settings_of(&observed.loaded);
        let mut settings = match &now {
            Settings::Read { settings, .. } => settings.clone(),
            Settings::Unreadable => SystemSettings::default(),
        };
        if let Err(rejected) = change.apply(&mut settings) {
            return (Change::Keep, Err(rejected.into()));
        }
        if matches!(&now, Settings::Read { settings: before, .. } if *before == settings) {
            return (Change::Keep, Ok(now.view()));
        }
        let revision = Revision::fresh();
        let view = SettingsView::of(&revision, &settings);
        (Change::Store(SettingsFile { revision, settings }), Ok(view))
    })?;
    answer
}

/// Keeps `validation` with the server `id`. Writes nothing when there is no such server, or the settings cannot be read.
/// Blocks on file I/O.
pub fn record_validation(
    state_dir: &Path,
    owner: Option<(u32, u32)>,
    id: &str,
    validation: ValidationState,
) -> Result<(), StoreError> {
    settings_file(state_dir)
        .update(&TargetPlacement { owner }, |observed| {
            let Settings::Read { mut settings, .. } = settings_of(&observed.loaded) else {
                return (Change::Keep, ());
            };
            let Some(server) = settings.servers.iter_mut().find(|server| server.id == id) else {
                return (Change::Keep, ());
            };
            if server.validation.as_ref() == Some(&validation) {
                return (Change::Keep, ());
            }
            server.validation = Some(validation);
            let revision = Revision::fresh();
            (Change::Store(SettingsFile { revision, settings }), ())
        })
        .map(drop)
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod settings_tests;
