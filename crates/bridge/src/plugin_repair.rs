//! The macOS plugin folder: what the bridge makes it hold, and how it converges there.
//!
//! `hole` carries the two plugin binaries ([`EmbeddedPlugin`]). At every service start, before the bridge serves,
//! it makes the plugin folder hold exactly those files plus a layout stamp. [`decide_repair`] is pure: it reads a
//! [`Survey`] of the folder and says what to do as data ([`RepairPlan`]); `apply` (unix) does it.
//!
//! Every step converges: each file lands by temp and rename and the stamp is stored last, so a crash mid-repair
//! leaves a folder the next start finishes.

use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

use util::versioned_file::WhyUnreadable;

use layout_stamp::StampState;

use crate::unsafe_folders::UnsafeFolder;

pub mod layout_stamp;

#[cfg(unix)]
pub mod apply;

// Types ===============================================================================================================

/// Where the plugin folder is and who owns it. A parameter so a test runs in a temp dir as the test user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginDirLayout {
    dir: PathBuf,
    checked_from: PathBuf,
    owner: (u32, u32),
}

impl PluginDirLayout {
    /// The plugin folder `dir`, which with its files belongs to `owner`, a `(uid, gid)`: root's in production.
    /// `checked_from` is the highest folder above it that is checked, with every folder between the two; they belong to
    /// the system. `None` unless `checked_from` is above `dir`.
    pub fn new(dir: PathBuf, checked_from: PathBuf, owner: (u32, u32)) -> Option<Self> {
        let mut below = dir.strip_prefix(&checked_from).ok()?.components().peekable();
        below.peek()?;
        if !below.all(|part| matches!(part, Component::Normal(_))) {
            return None;
        }
        Some(Self {
            dir,
            checked_from,
            owner,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn checked_from(&self) -> &Path {
        &self.checked_from
    }

    pub fn owner(&self) -> (u32, u32) {
        self.owner
    }

    /// A layout at `name` in `above`, a folder the test made and the only one checked, owned by whoever owns `above`.
    #[cfg(all(test, unix))]
    pub(crate) fn owned_by_this_process(above: &Path, name: &str) -> Self {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(above).expect("the test's folder exists");
        Self::new(above.join(name), above.to_path_buf(), (meta.uid(), meta.gid())).expect("a name in a folder")
    }
}

/// A plugin binary compiled into `hole`.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedPlugin {
    /// The file name the plugin takes in the folder.
    pub name: &'static str,
    pub bytes: &'static [u8],
    /// SHA-256 of `bytes`, computed when `hole` was built.
    pub sha256: [u8; 32],
}

impl EmbeddedPlugin {
    /// What the pure core needs of this plugin. Empty bytes mean this build carries no payload (a dev or test build
    /// with stub sidecars).
    pub fn carried(&self) -> Carried<'_> {
        Carried {
            name: self.name,
            sha256: (!self.bytes.is_empty()).then_some(self.sha256),
        }
    }
}

/// A plugin as [`decide_repair`] sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carried<'a> {
    pub name: &'a str,
    /// `None`: this build carries no payload for it.
    pub sha256: Option<[u8; 32]>,
}

/// What the folder is, read once. An enum so that a stamp read from a folder that is not sound cannot be expressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Survey {
    /// A folder above can be changed by someone other than root and the owner, is a link or not a folder, or cannot be
    /// checked. It is the system's, so nothing about it is repaired, and nothing below it was looked at.
    UnsafeAbove(UnsafeFolder),
    /// Nothing at the folder's name.
    NoDir,
    /// Something is there that is not a folder of the owner's that no one else can change: a link or file, another
    /// owner or group, a mode that group or others can write, or an access list that lets others change it or cannot be
    /// read. Nothing in it is trusted, so no stamp was read.
    UnsoundDir,
    SoundDir {
        record: StampState,
        /// Whether the folder's mode is the one it must have; a sound folder with another mode is only secured.
        mode_right: bool,
        /// Each carried plugin, once, then every other name in the folder as [`Found::Unexpected`].
        entries: Vec<(String, Found)>,
    },
}

/// One name in the folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// A carried plugin that is not there.
    Missing,
    /// A carried plugin that is there with the carried bytes, the layout's owner and group, mode 0755, one name and no
    /// access list that lets others change it.
    Matches,
    /// A carried plugin that is there as a regular file and is not what it must be (other bytes, owner, mode, a second
    /// name, an access list that lets others change it or cannot be read, or this build has no bytes to compare with).
    Differs,
    /// A carried plugin's name that holds something that is not a regular file.
    Blocked,
    /// A name that is not a carried plugin or the stamp, or a stamp that others could have written.
    Unexpected,
}

/// One thing repair does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Make the folder, root-owned, mode 0755.
    CreateDir,
    /// Hand a sound folder to its owner and set its mode: nothing in it changes.
    SecureDir,
    /// Take over what is at the folder's name: unlink a link or file there, or empty a folder and hand it to its
    /// owner; then make it as [`Step::CreateDir`] does.
    RebuildDir,
    /// Write the carried plugin of this name, atomically.
    Write(String),
    Remove(String),
    StoreRecord,
}

impl Step {
    /// Whether the step says the folder is converged, so it runs only when every step before it succeeded.
    pub fn claims_convergence(&self) -> bool {
        match self {
            Step::StoreRecord => true,
            Step::CreateDir => false,
            Step::SecureDir => false,
            Step::RebuildDir => false,
            Step::Write(_) => false,
            Step::Remove(_) => false,
        }
    }
}

/// What repair says about what it did not do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// A folder above is not one to run anything below: nothing was looked at or changed.
    UnsafeAbove(UnsafeFolder),
    /// This build carries no bytes for the plugin, so nothing was written for it.
    NoPayload(String),
    /// The folder is not sound and was not rebuilt, because that would remove a plugin this build cannot replace.
    DirLeftAlone,
    /// The stamp is one this release cannot read: nothing in the folder was changed.
    RecordRefused(WhyUnreadable),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepairPlan {
    pub steps: Vec<Step>,
    pub notes: Vec<Note>,
}

// Decision ============================================================================================================

/// What to do about a folder, given what it holds and what `hole` carries. One match on [`Survey`]; each cell is its
/// own arm and equal consequences are written out, never grouped.
pub fn decide_repair(survey: &Survey, carried: &[Carried<'_>]) -> RepairPlan {
    match survey {
        Survey::UnsafeAbove(folder) => RepairPlan {
            steps: Vec::new(),
            notes: vec![Note::UnsafeAbove(folder.clone())],
        },
        Survey::NoDir => {
            let mut plan = RepairPlan {
                steps: vec![Step::CreateDir],
                notes: Vec::new(),
            };
            write_all(&mut plan, carried);
            plan.steps.push(Step::StoreRecord);
            plan
        }
        Survey::UnsoundDir => {
            let mut plan = RepairPlan::default();
            let payloadless: Vec<&Carried<'_>> = carried.iter().filter(|c| c.sha256.is_none()).collect();
            if payloadless.is_empty() {
                plan.steps.push(Step::RebuildDir);
                write_all(&mut plan, carried);
                plan.steps.push(Step::StoreRecord);
            } else {
                plan.notes.push(Note::DirLeftAlone);
                plan.notes
                    .extend(payloadless.iter().map(|c| Note::NoPayload(c.name.to_owned())));
            }
            plan
        }
        Survey::SoundDir {
            record,
            mode_right,
            entries,
        } => decide_sound(*record, *mode_right, entries, carried),
    }
}

/// A `Write` for every carried plugin that has a payload, a note for each that has not.
fn write_all(plan: &mut RepairPlan, carried: &[Carried<'_>]) {
    for plugin in carried {
        match plugin.sha256 {
            Some(_) => plan.steps.push(Step::Write(plugin.name.to_owned())),
            None => plan.notes.push(Note::NoPayload(plugin.name.to_owned())),
        }
    }
}

fn decide_sound(
    record: StampState,
    mode_right: bool,
    entries: &[(String, Found)],
    carried: &[Carried<'_>],
) -> RepairPlan {
    // A stamp this release cannot read: whatever else is wrong, nothing is changed.
    if let StampState::Unreadable(why) = record {
        return RepairPlan {
            steps: Vec::new(),
            notes: vec![Note::RecordRefused(why)],
        };
    }
    let mut plan = RepairPlan::default();
    if !mode_right {
        plan.steps.push(Step::SecureDir);
    }
    let mut removals = Vec::new();
    for (name, found) in entries {
        let has_payload = carried.iter().any(|c| c.name == name && c.sha256.is_some());
        match (found, has_payload) {
            (Found::Missing, true) => plan.steps.push(Step::Write(name.clone())),
            (Found::Missing, false) => plan.notes.push(Note::NoPayload(name.clone())),
            (Found::Matches, true) => {}
            (Found::Matches, false) => unreachable!("a plugin with no payload has no hash to match"),
            (Found::Differs, true) => plan.steps.push(Step::Write(name.clone())),
            // The file stays: removing a plugin this build cannot replace would leave none.
            (Found::Differs, false) => plan.notes.push(Note::NoPayload(name.clone())),
            (Found::Blocked, true) => {
                plan.steps.push(Step::Remove(name.clone()));
                plan.steps.push(Step::Write(name.clone()));
            }
            (Found::Blocked, false) => plan.notes.push(Note::NoPayload(name.clone())),
            (Found::Unexpected, _) => removals.push(Step::Remove(name.clone())),
        }
    }
    plan.steps.extend(removals);
    match record {
        StampState::Nothing => plan.steps.push(Step::StoreRecord),
        StampState::Current => {}
        StampState::Unreadable(_) => unreachable!("an unreadable stamp returned above"),
    }
    plan
}

// Outcome =============================================================================================================

/// How a repair went. Owns the log level of each kind in one match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcome {
    /// The folder already held what `hole` carries.
    Converged,
    Repaired {
        steps: usize,
    },
    /// A step failed, or a plugin has no payload in this build: the folder may not hold what `hole` carries.
    Degraded {
        notes: Vec<Note>,
        failures: Vec<String>,
    },
    /// The stamp is one this release cannot read: the folder was left as it was.
    Refused(WhyUnreadable),
    /// Others can change a folder above, or it cannot be checked: only a person can put that right.
    UnsafeAbove(UnsafeFolder),
}

impl RepairOutcome {
    /// The outcome of running `plan`, whose steps failed as `failures` says.
    pub fn of(plan: &RepairPlan, failures: Vec<String>) -> Self {
        let refused = plan.notes.iter().find_map(|note| match note {
            Note::UnsafeAbove(folder) => Some(RepairOutcome::UnsafeAbove(folder.clone())),
            Note::RecordRefused(why) => Some(RepairOutcome::Refused(*why)),
            Note::NoPayload(_) | Note::DirLeftAlone => None,
        });
        if let Some(refused) = refused {
            return refused;
        }
        if !failures.is_empty() || !plan.notes.is_empty() {
            return RepairOutcome::Degraded {
                notes: plan.notes.clone(),
                failures,
            };
        }
        match plan.steps.len() {
            0 => RepairOutcome::Converged,
            steps => RepairOutcome::Repaired { steps },
        }
    }

    pub fn level(&self) -> tracing::Level {
        match self {
            RepairOutcome::Converged => tracing::Level::DEBUG,
            RepairOutcome::Repaired { .. } => tracing::Level::INFO,
            RepairOutcome::Degraded { .. } => tracing::Level::ERROR,
            RepairOutcome::Refused(_) => tracing::Level::ERROR,
            RepairOutcome::UnsafeAbove(_) => tracing::Level::ERROR,
        }
    }

    /// Logs the outcome at its level. The only path named is a folder above, which is a fixed system path.
    pub fn log(&self) {
        match self {
            RepairOutcome::Converged => tracing::debug!("plugin folder already holds the bundled plugins"),
            RepairOutcome::Repaired { steps } => tracing::info!(steps, "plugin folder repaired"),
            RepairOutcome::Degraded { notes, failures } => {
                tracing::error!(?notes, ?failures, "plugin folder may not hold the bundled plugins")
            }
            RepairOutcome::Refused(why) => tracing::error!(
                %why,
                "the plugin folder's layout file cannot be read: the folder was left as it is, and connects are refused"
            ),
            RepairOutcome::UnsafeAbove(folder) => tracing::error!(
                ?folder,
                "others can change a folder above the plugin folder, or it cannot be checked: plugins are not run"
            ),
        }
    }
}

// Verdict =============================================================================================================

/// How this start prepared what plugins run from: the plugin folder's repair and the runtime folder's making, which run
/// beside each other. Plugins run with the runtime folder as their scratch space, so a start that could not make it is
/// as untrusted as one whose repair failed.
#[derive(Debug)]
pub struct Prepared {
    folder: RepairOutcome,
    /// Why the runtime folder could not be made; `None` once it was.
    runtime_failure: Option<std::io::Error>,
}

impl Prepared {
    pub fn new(folder: RepairOutcome, runtime: std::io::Result<()>) -> Self {
        Self {
            folder,
            runtime_failure: runtime.err(),
        }
    }

    /// Logs the folder's outcome and, apart from it, the runtime folder's failure: neither hides the other.
    pub fn log(&self) {
        self.folder.log();
        if let Some(failure) = &self.runtime_failure {
            tracing::error!(
                error = failure as &dyn std::error::Error,
                "the plugin runtime folder could not be made: plugins are not run"
            );
        }
    }

    /// What this preparation lets plugins do. One match over every cell; when both failed, the folder is the cause named
    /// (an unreadable stamp and an unsafe folder above are the ones the user can act on) and the runtime folder's is in
    /// the log.
    pub fn standing(&self) -> Standing {
        match (&self.folder, &self.runtime_failure) {
            (RepairOutcome::Converged, None) => Standing::Vouched,
            (RepairOutcome::Repaired { .. }, None) => Standing::Vouched,
            (RepairOutcome::Converged, Some(_)) => Standing::RuntimeDirNotMade,
            (RepairOutcome::Repaired { .. }, Some(_)) => Standing::RuntimeDirNotMade,
            (RepairOutcome::Degraded { .. }, None) => Standing::FolderNotRepaired,
            (RepairOutcome::Degraded { .. }, Some(_)) => Standing::FolderNotRepaired,
            (RepairOutcome::Refused(why), None) => Standing::StampUnreadable(*why),
            (RepairOutcome::Refused(why), Some(_)) => Standing::StampUnreadable(*why),
            (RepairOutcome::UnsafeAbove(folder), None) => Standing::UnsafeAbove(folder.clone()),
            (RepairOutcome::UnsafeAbove(folder), Some(_)) => Standing::UnsafeAbove(folder.clone()),
        }
    }
}

/// Whether this start's preparation vouches for the folders plugins run from, and the cause when it does not. The
/// plugin source turns each cause into the error its caller shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The folder holds what `hole` carries and the runtime folder exists.
    Vouched,
    /// No preparation has run yet.
    NotPrepared,
    /// The repair could not make the folder hold what `hole` carries.
    FolderNotRepaired,
    /// The runtime folder could not be made.
    RuntimeDirNotMade,
    /// The stamp is one this release cannot read, so the folder was left as it was.
    StampUnreadable(WhyUnreadable),
    /// Others can change a folder above, or it cannot be checked.
    UnsafeAbove(UnsafeFolder),
}

/// The preparation of this start, shared between whoever prepares and whoever resolves plugins from the folders.
/// Cloned handles see the same one.
#[derive(Debug, Clone, Default)]
pub struct RepairVerdict(Arc<OnceLock<Prepared>>);

impl RepairVerdict {
    /// Records how the preparation went. A start prepares once.
    pub fn record(&self, prepared: Prepared) {
        let first = self.0.set(prepared).is_ok();
        debug_assert!(first, "a start prepares the plugin folder once");
    }

    /// The [`Prepared::standing`] of the recorded preparation; before any has run, none may.
    pub fn standing(&self) -> Standing {
        match self.0.get() {
            Some(prepared) => prepared.standing(),
            None => Standing::NotPrepared,
        }
    }
}

#[cfg(test)]
#[path = "plugin_repair_tests.rs"]
mod plugin_repair_tests;
