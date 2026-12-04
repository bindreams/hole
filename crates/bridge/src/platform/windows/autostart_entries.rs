//! Deleting Hole's start-on-login values from every registry root the uninstall can reach.
//!
//! `tauri-plugin-autostart` writes `Run\<name>` and `StartupApproved\Run\<name>`, in HKLM when the app runs elevated
//! and in the person's own hive otherwise, and its disable deletes only the first. The values are found by name: the
//! plugin itself knows its registration by nothing else.
//!
//! The uninstall runs this as SYSTEM, which opens keys inside hives their users own. A user may plant a registry link
//! at either path; following it, the pass deletes a value named `<name>` in the key the link names, and nothing else.

use std::collections::{BTreeMap, BTreeSet};

use windows::core::{Error, Result as WindowsResult};
use windows::Win32::System::Registry::KEY_SET_VALUE;
use windows_registry::{Key, LOCAL_MACHINE, USERS};

use crate::registry_error::{gone, missing};
pub use crate::registry_subkeys::ListCut;
use crate::registry_subkeys::{disclose_last, subkey_names, EnumEnd, List, SubkeyPass};

/// Where the plugin registers a program to start at sign-in, under HKLM or a user's hive.
pub const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Where Windows keeps whether a `RUN_KEY` entry is switched on (Task Manager's Startup tab).
pub const STARTUP_APPROVED_RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// The keys under a root that a value may be in.
const PATHS: [&str; 2] = [RUN_KEY, STARTUP_APPROVED_RUN_KEY];

/// Delete `name` under each of [`PATHS`] of `root`; a path that fails does not stop the other. Whether each value was
/// there.
fn remove_from_root(root: &Key, name: &str) -> [WindowsResult<bool>; PATHS.len()] {
    PATHS.map(|path| remove_value(root, path, name))
}

fn removed_count(removals: &[WindowsResult<bool>]) -> usize {
    removals.iter().filter(|removal| matches!(removal, Ok(true))).count()
}

/// Delete `name` under `root\path`; whether it was there.
fn remove_value(root: &Key, path: &str, name: &str) -> WindowsResult<bool> {
    let key = match root.options().access(KEY_SET_VALUE.0).open(path) {
        Ok(key) => key,
        Err(error) if missing(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    match key.remove_value(name) {
        Ok(()) => Ok(true),
        Err(error) if missing(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// What one pass deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// HKLM plus every hive any list named, however its visits ended.
    pub roots: usize,
    /// Values deleted, of both kinds.
    pub removed: usize,
}

impl std::fmt::Display for Summary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { roots, removed } = self;
        write!(f, "deleted {removed} start-on-login values from {roots} registry roots")
    }
}

/// One place a value may remain.
#[derive(Debug)]
pub enum Missed {
    /// The key could not be opened for writing, or the value not deleted.
    Value { key: String, error: Error },
    /// The hive could not be opened. `key` is the hive, or the one path in it left to clean.
    Hive { key: String, error: Error },
    /// The hive may still be loaded, but a visit that was to clean it found it gone. `key` is as in [`Missed::Hive`].
    GoneHive { key: String },
    /// The list of the hives may lack some: those were not visited.
    UserListCut(ListCut),
}

impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missed::Value { key, error } => write!(f, "{key}: {error}"),
            Missed::Hive { key, error } => write!(f, "{key}: the hive could not be opened: {error}"),
            Missed::GoneHive { key } => write!(
                f,
                "{key}: the hive was listed as loaded, but not loaded when it was visited"
            ),
            Missed::UserListCut(cut) => {
                f.write_str("the list of the hives under HKU may be incomplete")?;
                util::error::chain(cut).try_for_each(|cause| write!(f, ": {cause}"))
            }
        }
    }
}

/// The pass did not reach every value: each [`Missed`] names where one may remain.
#[derive(Debug)]
pub struct RemoveError {
    /// What was deleted all the same.
    pub summary: Summary,
    pub missed: Vec<Missed>,
}

impl std::fmt::Display for RemoveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}; others may remain", self.summary)?;
        for (n, missed) in self.missed.iter().enumerate() {
            let separator = if n == 0 { ": " } else { "; " };
            write!(f, "{separator}{missed}")?;
        }
        Ok(())
    }
}

impl std::error::Error for RemoveError {}

/// What one visit of a hive gave: for each of [`PATHS`] what [`remove_value`] did, or why the hive did not open.
type Visit = WindowsResult<[WindowsResult<bool>; PATHS.len()]>;

/// What the visits of a hive amount to at one of its paths.
#[derive(Debug, Default)]
enum Standing {
    /// No visit cleaned the path, and none failed: each found the hive gone.
    #[default]
    Gone,
    /// A visit found the value not there, or deleted it.
    Cleaned,
    /// The last visit that failed could not open the hive.
    Closed(Error),
    /// The last visit that failed could not clean the path.
    Failed(Error),
}

impl Standing {
    fn is_cleaned(&self) -> bool {
        matches!(self, Standing::Cleaned)
    }

    /// Whether the path was not cleaned before.
    fn clean(&mut self) -> bool {
        !std::mem::replace(self, Standing::Cleaned).is_cleaned()
    }

    fn fail(&mut self, failure: Standing) {
        if !self.is_cleaned() {
            *self = failure;
        }
    }
}

/// What the visits of a hive amount to, path by path.
#[derive(Debug, Default)]
struct Hive([Standing; PATHS.len()]);

impl Hive {
    fn is_cleaned(&self) -> bool {
        self.0.iter().all(Standing::is_cleaned)
    }

    /// Takes in one visit; whether it was the first to clean a path.
    fn take(&mut self, visit: Visit) -> bool {
        let mut progress = false;
        match visit {
            Ok(removals) => {
                for (standing, removal) in self.0.iter_mut().zip(removals) {
                    match removal {
                        Ok(_) => progress |= standing.clean(),
                        Err(error) if gone(&error) => {}
                        Err(error) => standing.fail(Standing::Failed(error)),
                    }
                }
            }
            Err(error) if gone(&error) => {}
            Err(error) => {
                for standing in &mut self.0 {
                    standing.fail(Standing::Closed(error.clone()));
                }
            }
        }
        progress
    }

    /// The places the visits of `hive`, which is this one, failed to clean. `listed`: whether it may still be loaded.
    fn missed(self, hive: &str, listed: bool) -> Vec<Missed> {
        let root = format!(r"HKU\{hive}");
        match self.0 {
            [Standing::Gone, Standing::Gone] if listed => vec![Missed::GoneHive { key: root }],
            // One failed open closes both paths: report the hive once.
            [Standing::Closed(error), Standing::Closed(_)] => vec![Missed::Hive { key: root, error }],
            standings => {
                let missed_at = |(path, standing)| {
                    let key = format!(r"{root}\{path}");
                    match standing {
                        Standing::Gone => listed.then_some(Missed::GoneHive { key }),
                        Standing::Cleaned => None,
                        Standing::Closed(error) => Some(Missed::Hive { key, error }),
                        Standing::Failed(error) => Some(Missed::Value { key, error }),
                    }
                };
                PATHS.into_iter().zip(standings).filter_map(missed_at).collect()
            }
        }
    }
}

/// The passes over the hives so far.
#[derive(Debug, Default)]
struct Passes {
    /// Every hive a list named.
    hives: BTreeMap<String, Hive>,
    /// The hives in the last read of the last list. If that list stopped early, also those in this set before it: the list
    /// may have stopped before them.
    listed: BTreeSet<String>,
    /// Whether the last list stopped early.
    stopped: bool,
    /// Whether the previous pass had a newly loaded hive to clean, or was the first to clean a path.
    progress: bool,
}

impl Passes {
    /// Takes in the next list, and visits every hive listed so far that is not cleaned. `false`, with no visit, when the
    /// list is the last: it names no newly loaded hive to clean, and the previous pass made no progress. A hive is newly
    /// loaded if no list named it before, or if the last read has it and `listed`, as the list before left it, lacked it. So one that stays
    /// listed and keeps failing ends the passes. One that unloads and loads again between the reads of two lists counts as
    /// having stayed listed.
    fn step(&mut self, list: List, mut visit: impl FnMut(&str) -> Visit) -> bool {
        let before = std::mem::take(&mut self.listed);
        let mut loaded = false;
        for name in list.names {
            let listed_now = list.last_read.contains(name) && !before.contains(name);
            let new = !self.hives.contains_key(name);
            let hive = self.hives.entry(name.clone()).or_default();
            loaded |= new || (listed_now && !hive.is_cleaned());
        }
        self.listed.extend(list.last_read.iter().cloned());
        self.stopped = match list.end {
            EnumEnd::Exhausted => false,
            EnumEnd::Stopped { .. } => {
                self.listed.extend(before);
                true
            }
        };
        if !loaded && !self.progress {
            return false;
        }
        self.progress = loaded;
        for (name, hive) in &mut self.hives {
            if !hive.is_cleaned() {
                self.progress |= hive.take(visit(name));
            }
        }
        true
    }

    /// The places the passes failed to clean. If the last list stopped early, every hive that any list named may still be
    /// loaded.
    fn missed(self) -> Vec<Missed> {
        let hives = self.hives.into_iter();
        hives
            .flat_map(|(name, hive)| {
                let listed = self.stopped || self.listed.contains(&name);
                hive.missed(&name, listed)
            })
            .collect()
    }
}

/// Delete `name` from the root `machine` and from each hive under `users` that `list` names.
///
/// `list` is asked again until it names no newly loaded hive to clean after a pass that cleaned nothing new
/// ([`Passes`]), so the last list is read after the last visit. A path that failed is missed unless another visit cleaned
/// it, wherever its hive went, and so is a hive in the last list that is not cleaned. A hive that was only ever gone and
/// is not in the last list is taken for that of an account that signed out, unless that list stopped early.
fn remove_under(
    machine: &Key,
    users: &Key,
    name: &str,
    list: impl FnMut() -> SubkeyPass,
) -> Result<Summary, RemoveError> {
    let removals = remove_from_root(machine, name);
    let mut removed = removed_count(&removals);
    let mut missed = Vec::new();
    for (path, removal) in PATHS.into_iter().zip(removals) {
        if let Err(error) = removal {
            let key = format!(r"HKLM\{path}");
            missed.push(Missed::Value { key, error });
        }
    }

    let mut visit = |hive: &str| {
        let removals = remove_from_root(&users.open(hive)?, name);
        removed += removed_count(&removals);
        Ok(removals)
    };
    let mut passes = Passes::default();
    let last = disclose_last(
        "HKU",
        "start-on-login values in a hive the pass did not read are not deleted",
        list,
        |list| passes.step(list, &mut visit),
    );

    let summary = Summary {
        roots: 1 + passes.hives.len(),
        removed,
    };
    missed.extend(passes.missed());
    missed.extend(last.cut.map(Missed::UserListCut));
    match missed.is_empty() {
        true => Ok(summary),
        false => Err(RemoveError { summary, missed }),
    }
}

/// Delete Hole's start-on-login values, `name` under `Run` and `StartupApproved\Run`, from HKLM and from every hive
/// its lists of `HKEY_USERS` name. An account whose hive is not loaded (signed out) is not reached, and a hive that loads
/// or unloads meanwhile may not be.
///
/// `Err` names each place the pass knows it missed; every other root is still visited.
pub fn remove_autostart_entries(name: &str) -> Result<Summary, RemoveError> {
    remove_under(LOCAL_MACHINE, USERS, name, || subkey_names(USERS))
}

#[cfg(test)]
#[path = "autostart_entries_tests.rs"]
mod autostart_entries_tests;
