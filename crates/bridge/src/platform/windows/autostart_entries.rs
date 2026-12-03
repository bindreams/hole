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
use windows::Win32::Foundation::ERROR_KEY_DELETED;
use windows::Win32::System::Registry::KEY_SET_VALUE;
use windows_registry::{Key, LOCAL_MACHINE, USERS};

use crate::disable_record::missing;
use crate::registry_subkeys::{disclose_last, subkey_names, SubkeyPass};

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

/// The number of values `removals` deleted.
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
    /// Roots visited: HKLM and each hive, however its visits ended.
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
#[derive(Debug, Clone)]
pub enum Missed {
    /// The key could not be opened for writing, or the value not deleted.
    Value { key: String, error: Error },
    /// The list of the hives may lack some (logged with the cause): those were not visited.
    UserListCut,
}

/// Whether `error` says the key is not there, or went away after it was opened (`ERROR_KEY_DELETED`).
fn gone(error: &Error) -> bool {
    missing(error) || error.code() == ERROR_KEY_DELETED.to_hresult()
}

impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missed::Value { key, error } => write!(f, "{key}: {error}"),
            Missed::UserListCut => f.write_str("the list of the hives under HKU may be incomplete"),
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

/// How one visit of one path of a hive ended.
#[derive(Debug, Clone, PartialEq)]
enum Visit {
    /// The value is not there.
    Cleaned,
    /// The hive was not loaded.
    Gone,
    /// The value may remain.
    Failed(Error),
}

impl From<WindowsResult<bool>> for Visit {
    fn from(removal: WindowsResult<bool>) -> Self {
        match removal {
            Ok(_) => Visit::Cleaned,
            Err(error) if gone(&error) => Visit::Gone,
            Err(error) => Visit::Failed(error),
        }
    }
}

/// How one visit of a hive ended at each of [`PATHS`].
type HiveVisit = [Visit; PATHS.len()];

const CLEANED: HiveVisit = [Visit::Cleaned, Visit::Cleaned];

/// One pass over the hives.
#[derive(Debug, PartialEq)]
struct Pass {
    /// Whether the list of the hives was whole.
    whole: bool,
    /// Each listed hive and how its visit ended.
    hives: BTreeMap<String, HiveVisit>,
}

/// The passes over the hives so far.
#[derive(Debug, Default)]
struct Passes {
    /// What the visits of each hive amount to, path by path: the last one that did not find the hive gone, if any.
    standing: BTreeMap<String, HiveVisit>,
    last: Option<Pass>,
}

impl Passes {
    /// Whether `hive` holds no value any more, so it needs no visit.
    fn cleaned(&self, hive: &str) -> bool {
        self.standing.get(hive) == Some(&CLEANED)
    }

    /// Takes in one pass; whether it needs another, because it is not the same as the one before it. A list that stays
    /// cut short, or a hive that stays failed, is the same.
    fn step(&mut self, pass: Pass) -> bool {
        for (hive, visit) in &pass.hives {
            let standing = self.standing.entry(hive.clone()).or_insert([Visit::Gone, Visit::Gone]);
            for (standing, visit) in standing.iter_mut().zip(visit) {
                match visit {
                    Visit::Gone => {}
                    Visit::Cleaned => *standing = Visit::Cleaned,
                    Visit::Failed(_) => *standing = visit.clone(),
                }
            }
        }
        let same = self.last.as_ref() == Some(&pass);
        self.last = Some(pass);
        !same
    }

    /// The places the passes failed to clean.
    fn missed(self) -> Vec<Missed> {
        let mut missed = Vec::new();
        for (hive, standing) in self.standing {
            for (path, visit) in PATHS.into_iter().zip(standing) {
                match visit {
                    Visit::Cleaned => {}
                    Visit::Gone => {}
                    Visit::Failed(error) => missed.push(Missed::Value {
                        key: format!(r"HKU\{hive}\{path}"),
                        error,
                    }),
                }
            }
        }
        missed
    }
}

/// Delete `name` from the root `machine` and from each hive under `users` that `list` names.
///
/// `list` is asked, and each listed hive that is not cleaned yet is visited, until a pass is the same as the one
/// before it ([`Passes`]), so a hive that is loaded while one pass works is visited by the next. A path that failed is
/// missed unless a later visit cleaned it, wherever its hive went; a hive that was only ever gone belongs to an
/// account that signed out.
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

    let mut visit = |hive: &str| match users.open(hive) {
        Ok(root) => {
            let removals = remove_from_root(&root, name);
            removed += removed_count(&removals);
            removals.map(Visit::from)
        }
        Err(error) => PATHS.map(|_| Visit::from(Err(error.clone()))),
    };
    let mut passes = Passes::default();
    let last = disclose_last(
        "HKU",
        "start-on-login values in a hive the pass did not read are not deleted",
        list,
        |listed, whole| {
            // A list of an unwatched key may name a hive twice.
            let listed: BTreeSet<_> = listed.iter().collect();
            let mut hives = BTreeMap::new();
            for hive in listed {
                let end = match passes.cleaned(hive) {
                    true => CLEANED,
                    false => visit(hive),
                };
                hives.insert(hive.clone(), end);
            }
            passes.step(Pass { whole, hives })
        },
    );

    let summary = Summary {
        roots: 1 + passes.standing.len(),
        removed,
    };
    missed.extend(passes.missed());
    if last.cut.is_some() {
        missed.push(Missed::UserListCut);
    }
    match missed.is_empty() {
        true => Ok(summary),
        false => Err(RemoveError { summary, missed }),
    }
}

/// Delete Hole's start-on-login values, `name` under `Run` and `StartupApproved\Run`, from HKLM and from every hive
/// loaded under `HKEY_USERS`. An account whose hive is not loaded (signed out) is not reached.
///
/// `Err` when a root could not be cleaned, or the list of the hives may lack some; every other root is still visited.
pub fn remove_autostart_entries(name: &str) -> Result<Summary, RemoveError> {
    remove_under(LOCAL_MACHINE, USERS, name, || subkey_names(USERS))
}

#[cfg(test)]
#[path = "autostart_entries_tests.rs"]
mod autostart_entries_tests;
