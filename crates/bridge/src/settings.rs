//! The system-wide settings on disk: `bridge-settings.json` in the bridge's state directory.
//!
//! Only the bridge writes the file, through its one [`SettingsStore`]: [`SettingsStore::apply_change`] makes one
//! [`SettingsChange`], [`SettingsStore::record_validation`] keeps a server's test result, and
//! [`SettingsStore::record_connected`] that a connect reached it. The file holds the
//! servers' passwords, so it is written through [`SecretStatePlacement`], and what leaves the bridge is a
//! [`SettingsView`], which has none.

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use hole_common::config::ValidationState;
use hole_common::logging::redact_arm::arm_server;
use hole_common::protocol::UnfinishedUpdate;
use hole_common::settings::{OldRecord, Rejected, Revision, SettingsChange, SettingsView, SystemSettings};
use serde::{Deserialize, Serialize};
use util::versioned_file::{Change, Loaded, Obsolete, Role, Schema, StoreError, VersionedFile, VersionedState};

use crate::connection::Quiet;
use crate::session_config::makes_another_config;
use crate::state_placement::SecretStatePlacement;

// Schema ==============================================================================================================

/// Filename under the bridge's state directory.
pub const STATE_FILE_NAME: &str = "bridge-settings.json";

/// The on-disk payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsFile {
    /// New with every write.
    pub revision: Revision,
    pub settings: SystemSettings,
    /// See [`SettingsView::Read`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unused_records: Vec<OldRecord>,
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

/// `Serialize` is derived and writes the servers' addresses and passwords in clear.
impl dump::Dump for SettingsFile {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        // Destructured, so that a new field does not compile until someone decides whether it is a secret.
        let SettingsFile {
            revision,
            settings,
            unused_records,
        } = self;
        DumpValue::Map(vec![
            (DumpValue::String("revision".into()), dump::from_serialize(revision)),
            (DumpValue::String("settings".into()), settings.dump()),
            (
                DumpValue::String("unused_records".into()),
                dump::from_serialize(unused_records),
            ),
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
        /// See [`SettingsView::Read`].
        unused_records: Vec<OldRecord>,
    },
    /// There is a file, and this release cannot read it, or must not. The next change backs it up and starts from the
    /// defaults.
    Unreadable,
    /// The read failed, so the file may be good. Nothing is written over it.
    ReadFailed { kind: io::ErrorKind },
    /// An update has not brought them over yet ([`crate::state_folder`]). Nothing is written until a later start of the
    /// bridge has.
    UpdateUnfinished(UnfinishedUpdate),
}

impl Settings {
    pub fn revision(&self) -> Revision {
        match self {
            Settings::Read { revision, .. } => revision.clone(),
            Settings::Unreadable => self.view().revision(),
            Settings::ReadFailed { .. } => self.view().revision(),
            Settings::UpdateUnfinished(_) => self.view().revision(),
        }
    }

    /// What a client may see of them.
    pub fn view(&self) -> SettingsView {
        match self {
            Settings::Read {
                revision,
                settings,
                unused_records,
            } => SettingsView::of(revision, settings, unused_records),
            Settings::Unreadable => SettingsView::Unreadable,
            Settings::ReadFailed { .. } => SettingsView::ReadFailed,
            Settings::UpdateUnfinished(unfinished) => SettingsView::UpdateUnfinished {
                unfinished: unfinished.clone(),
            },
        }
    }
}

/// What each state of the file reads as. The one place that takes servers from the file, so it arms their addresses.
fn settings_of(loaded: &Loaded<SettingsFile>) -> Settings {
    match loaded {
        Loaded::Current { value: file, .. } => {
            file.settings.servers.iter().for_each(arm_server);
            Settings::Read {
                revision: file.revision.clone(),
                settings: file.settings.clone(),
                unused_records: file.unused_records.clone(),
            }
        }
        Loaded::Absent => Settings::Read {
            revision: Revision::absent(),
            settings: SystemSettings::default(),
            unused_records: Vec::new(),
        },
        Loaded::Newer { .. } => Settings::Unreadable,
        Loaded::Corrupt { .. } => Settings::Unreadable,
        Loaded::Obsolete { .. } => Settings::Unreadable,
        Loaded::Unreadable { kind, .. } if kind.is_refusal() => Settings::Unreadable,
        Loaded::Unreadable { error, .. } => Settings::ReadFailed { kind: error.kind() },
    }
}

// The store ===========================================================================================================

/// What a change came to.
#[derive(Debug)]
pub struct AppliedChange {
    /// The settings then.
    pub view: SettingsView,
    /// Whether a session from the settings is now made from another config.
    pub another_config: bool,
}

/// Why a change was not made. Nothing was stored.
#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    #[error("the settings change was refused")]
    Rejected(#[from] Rejected),
    #[error("the settings could not be stored")]
    Store(#[from] StoreError),
    #[error("an update of the settings is unfinished")]
    UpdateUnfinished(UnfinishedUpdate),
}

/// Why what is known of a server was not kept with it. Nothing was stored.
#[derive(Debug, thiserror::Error)]
pub enum NotRecorded {
    #[error("the settings hold no such server")]
    NoSuchServer,
    #[error("the settings cannot be read")]
    Unreadable,
    #[error("an update of the settings is unfinished")]
    UpdateUnfinished(UnfinishedUpdate),
    #[error("the settings could not be stored")]
    Store(#[from] StoreError),
}

/// What became of a server's test result that could be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordValidationOutcome {
    Kept,
    /// A start or a stop of the session overlapped the test, so the result says nothing of the server. Nothing was
    /// stored.
    Overlapped,
}

fn read_failed(kind: io::ErrorKind) -> StoreError {
    StoreError::ReadFailed {
        file: STATE_FILE_NAME.into(),
        kind,
    }
}

/// The bridge's one owner of the settings: their file, and in memory what it holds.
///
/// Reads are answered from memory. A change is made to what the file holds then, not to what is in memory.
pub struct SettingsStore {
    /// Locked from a read of the file until `held` is what the file holds.
    file: Mutex<VersionedFile<SettingsFile>>,
    placement: SecretStatePlacement,
    /// `None` until a read succeeds. Locked only to copy or replace it.
    held: Mutex<Option<Arc<Settings>>>,
    /// Set before the first use of the settings, or never.
    unfinished: OnceLock<UnfinishedUpdate>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SettingsStore {
    /// The settings in `state_dir`, whose files belong to `owner`. Reads nothing yet: another bridge may still own the
    /// folder.
    pub fn new(state_dir: &Path, owner: Option<(u32, u32)>) -> Self {
        Self::over(VersionedFile::new(state_dir), owner)
    }

    fn over(file: VersionedFile<SettingsFile>, owner: Option<(u32, u32)>) -> Self {
        Self {
            file: Mutex::new(file),
            placement: SecretStatePlacement::of_this_process(owner),
            held: Mutex::new(None),
            unfinished: OnceLock::new(),
        }
    }

    /// From here on the settings are [`Settings::UpdateUnfinished`]. For the start of the bridge, before anything uses
    /// them.
    pub(crate) fn hold_back(&self, unfinished: UnfinishedUpdate) {
        debug_assert!(
            lock(&self.held).is_none(),
            "the settings were used before their folder was opened"
        );
        let first = self.unfinished.set(unfinished).is_ok();
        debug_assert!(first, "a bridge opens its state folder once");
    }

    /// Why files of this release's layout must not be written, or `None` when they may be.
    pub(crate) fn unfinished_update(&self) -> Option<&UnfinishedUpdate> {
        self.unfinished.get()
    }

    /// The settings. Blocks on file I/O when none were read yet.
    pub fn settings(&self) -> Arc<Settings> {
        if let Some(held) = self.held() {
            return held;
        }
        let file = lock(&self.file);
        // Another caller may have read them while this one waited.
        if let Some(held) = self.held() {
            return held;
        }
        let found = Arc::new(settings_of(&file.observe().loaded));
        self.hold(&found);
        found
    }

    /// [`Self::settings`] for async code: file I/O runs on the blocking pool.
    pub async fn settings_async(self: &Arc<Self>) -> Arc<Settings> {
        if let Some(held) = self.held() {
            return held;
        }
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.settings())
            .await
            .unwrap_or_else(|e| {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "the read of the settings panicked"
                );
                Arc::new(Settings::ReadFailed {
                    kind: io::ErrorKind::Other,
                })
            })
    }

    /// Makes one change. One that changes nothing keeps the file and its revision. Blocks on file I/O.
    pub fn apply_change(&self, change: SettingsChange) -> Result<AppliedChange, ChangeError> {
        let mut another_config = false;
        let settings = self.update(|now| {
            let before = now;
            let (now, records) = match now {
                Settings::Read {
                    settings,
                    unused_records,
                    ..
                } => (Some(settings), unused_records.as_slice()),
                Settings::Unreadable => (None, [].as_slice()),
                Settings::ReadFailed { kind } => return Err(read_failed(*kind).into()),
                Settings::UpdateUnfinished(unfinished) => {
                    return Err(ChangeError::UpdateUnfinished(unfinished.clone()));
                }
            };
            let mut settings = now.cloned().unwrap_or_default();
            change.clone().apply(&mut settings)?;
            another_config = makes_another_config(before, &settings);
            let left = records
                .iter()
                .filter_map(|record| record.after(&settings, Some(&change)));
            let left = Vec::from_iter(left);
            let changed = now != Some(&settings) || left != records;
            Ok::<_, ChangeError>(changed.then_some((settings, left)))
        })?;
        Ok(AppliedChange {
            view: settings.view(),
            another_config,
        })
    }

    /// Keeps `validation`, the result of a test that began in `quiet`, with the server `id`. Blocks on file I/O.
    pub(crate) fn record_validation(
        &self,
        id: &str,
        validation: ValidationState,
        quiet: &Quiet,
    ) -> Result<RecordValidationOutcome, NotRecorded> {
        let mut outcome = RecordValidationOutcome::Kept;
        self.update_validation(id, |_| {
            // Asked with the file locked, so a connect that begins after this also stores its own result after it.
            if quiet.lasts() {
                return Some(validation);
            }
            outcome = RecordValidationOutcome::Overlapped;
            None
        })?;
        Ok(outcome)
    }

    /// Keeps that a connect reached the server `id` just now. A latency that a test measured stays. Otherwise as
    /// [`Self::record_validation`].
    pub fn record_connected(&self, id: &str) -> Result<(), NotRecorded> {
        self.update_validation(id, |before| Some(ValidationState::after_connect(before)))
    }

    /// `validation` is given the one that is there, and answers the one to store instead, or `None` to leave it.
    fn update_validation(
        &self,
        id: &str,
        validation: impl FnOnce(Option<&ValidationState>) -> Option<ValidationState>,
    ) -> Result<(), NotRecorded> {
        self.update(|now| {
            let (now, records) = match now {
                Settings::Read {
                    settings,
                    unused_records,
                    ..
                } => (settings, unused_records),
                Settings::Unreadable => return Err(NotRecorded::Unreadable),
                Settings::ReadFailed { kind } => return Err(read_failed(*kind).into()),
                Settings::UpdateUnfinished(unfinished) => {
                    return Err(NotRecorded::UpdateUnfinished(unfinished.clone()));
                }
            };
            let mut settings = now.clone();
            let server = settings.servers.iter_mut().find(|server| server.id == id);
            let server = server.ok_or(NotRecorded::NoSuchServer)?;
            let Some(validation) = validation(server.validation.as_ref()) else {
                return Ok(None);
            };
            server.validation = Some(validation);
            Ok((*now != settings).then(|| (settings, records.clone())))
        })
        .map(drop)
    }

    /// The one writer of the file. `change` is given the settings as they are, and answers the settings and
    /// the unused records to store instead, or `None` to leave the file as it is. A file that cannot be read is backed up beside its name before it is replaced.
    /// Answers the settings as they are then.
    fn update<E: From<StoreError>>(
        &self,
        change: impl FnOnce(&Settings) -> Result<Option<(SystemSettings, Vec<OldRecord>)>, E>,
    ) -> Result<Arc<Settings>, E> {
        let file = lock(&self.file);
        // What the file holds unless something is stored. A folder that does not open leaves it unread.
        let mut found = Settings::ReadFailed {
            kind: io::ErrorKind::Other,
        };
        let updated = file.update(&self.placement, |observed| {
            found = match self.unfinished_update() {
                Some(unfinished) => Settings::UpdateUnfinished(unfinished.clone()),
                None => settings_of(&observed.loaded),
            };
            match change(&found) {
                Ok(Some((settings, unused_records))) => {
                    let revision = Revision::fresh();
                    let stored = Settings::Read {
                        revision: revision.clone(),
                        settings: settings.clone(),
                        unused_records: unused_records.clone(),
                    };
                    let file = SettingsFile {
                        revision,
                        settings,
                        unused_records,
                    };
                    (Change::Store(file), Ok(Some(stored)))
                }
                Ok(None) => (Change::Keep, Ok(None)),
                Err(e) => (Change::Keep, Err(e)),
            }
        });
        let (now, failure) = match updated {
            Ok((Ok(Some(stored)), _)) => (stored, None),
            Ok((Ok(None), _)) => (found, None),
            Ok((Err(e), _)) => (found, Some(e)),
            Err(e) => (found, Some(e.into())),
        };
        let now = Arc::new(now);
        self.hold(&now);
        failure.map_or(Ok(now), Err)
    }

    fn held(&self) -> Option<Arc<Settings>> {
        match self.unfinished_update() {
            Some(unfinished) => Some(Arc::new(Settings::UpdateUnfinished(unfinished.clone()))),
            None => lock(&self.held).clone(),
        }
    }

    /// Call with `file` locked. A read that failed says nothing about the file, so it replaces nothing: settings read
    /// earlier stay, and with none the next request reads again.
    fn hold(&self, now: &Arc<Settings>) {
        match **now {
            Settings::Read { .. } => *lock(&self.held) = Some(Arc::clone(now)),
            Settings::Unreadable => *lock(&self.held) = Some(Arc::clone(now)),
            Settings::ReadFailed { .. } => {}
            Settings::UpdateUnfinished(_) => {}
        }
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod settings_tests;

#[cfg(test)]
#[path = "settings_e2e_tests.rs"]
mod settings_e2e_tests;
