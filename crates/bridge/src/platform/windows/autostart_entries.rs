//! Deleting Hole's start-on-login values from every registry root the uninstall can reach.
//!
//! `tauri-plugin-autostart` writes `Run\<name>` and `StartupApproved\Run\<name>`, in HKLM when the app runs elevated
//! and in the person's own hive otherwise, and its disable deletes only the first. The values are found by name: the
//! plugin itself knows its registration by nothing else.
//!
//! The uninstall runs this as SYSTEM, which opens keys inside hives their users own. A user may plant a registry link
//! at either path; following it, the pass deletes a value named `<name>` in the key the link names, and nothing else.

use std::collections::BTreeMap;
use std::io;

use windows::core::Error;
use windows::Win32::System::Registry::KEY_SET_VALUE;
use windows_registry::{Key, LOCAL_MACHINE, USERS};

use crate::disable_record::missing;
use crate::registry_subkeys::{subkey_names, SubkeyPass};

/// Where the plugin registers a program to start at sign-in, under HKLM or a user's hive.
pub const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Where Windows keeps whether a `RUN_KEY` entry is switched on (Task Manager's Startup tab).
pub const STARTUP_APPROVED_RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// What the pass did to one root.
#[derive(Debug)]
struct Removal {
    /// Values deleted.
    removed: usize,
    /// The paths whose value may remain.
    failed: Vec<(&'static str, Error)>,
}

impl Removal {
    /// The failed paths, as places under the root `label` names.
    fn missed(self, label: &str) -> Vec<Missed> {
        let missed = |(path, error)| Missed::Value {
            key: format!(r"{label}\{path}"),
            error,
        };
        self.failed.into_iter().map(missed).collect()
    }
}

/// Delete `name` under both paths of `root`; a path that fails does not stop the other. A path or value that is not
/// there is not a failure.
fn remove_from_root(root: &Key, name: &str) -> Removal {
    let mut removal = Removal {
        removed: 0,
        failed: Vec::new(),
    };
    for path in [RUN_KEY, STARTUP_APPROVED_RUN_KEY] {
        match remove_value(root, path, name) {
            Ok(removed) => removal.removed += usize::from(removed),
            Err(error) => removal.failed.push((path, error)),
        }
    }
    removal
}

/// Delete `name` under `root\path`; whether it was there.
fn remove_value(root: &Key, path: &str, name: &str) -> windows::core::Result<bool> {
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
    /// Roots visited: HKLM and each hive.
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
    /// The hive could not be opened.
    Hive { hive: String, error: Error },
    /// `HKEY_USERS` could not be read: a hive that only this reading would name was not visited.
    UserList(io::Error),
    /// The reading of `HKEY_USERS` was cut short (logged with its cause): a hive past that point was not visited.
    UserListCut,
}

impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missed::Value { key, error } => write!(f, "{key}: {error}"),
            Missed::Hive { hive, error } => write!(f, "{hive}: {error}"),
            Missed::UserList(error) => write!(f, "the hives under HKU could not be listed: {error}"),
            Missed::UserListCut => f.write_str("the list of the hives under HKU was cut short"),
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

/// Delete `name` from the root `machine` and from each hive under `users` that `list` names. `list` is asked until it
/// names no hive the pass has not visited, so one that is loaded while the pass works is visited too. A hive whose
/// visit failed is visited again when it is listed again.
fn remove_under(
    machine: &Key,
    users: &Key,
    name: &str,
    mut list: impl FnMut() -> io::Result<SubkeyPass>,
) -> Result<Summary, RemoveError> {
    let removal = remove_from_root(machine, name);
    let mut removed = removal.removed;
    let mut missed = removal.missed("HKLM");
    // By hive visited: what its last visit missed.
    let mut hives: BTreeMap<String, Vec<Missed>> = BTreeMap::new();
    let list_missed = loop {
        let subkeys = match list() {
            Ok(pass) => pass.disclose(
                "HKU",
                "start-on-login values in a hive the pass did not read are not deleted",
            ),
            Err(error) => break Some(Missed::UserList(error)),
        };
        let mut found_another = false;
        for hive in subkeys.names {
            if hives.get(&hive).is_some_and(Vec::is_empty) {
                continue;
            }
            let label = format!(r"HKU\{hive}");
            let hive_missed = match users.open(&hive) {
                Ok(root) => {
                    let removal = remove_from_root(&root, name);
                    removed += removal.removed;
                    removal.missed(&label)
                }
                Err(error) => vec![Missed::Hive { hive: label, error }],
            };
            found_another |= hives.insert(hive, hive_missed).is_none();
        }
        if !found_another {
            break (!subkeys.whole).then_some(Missed::UserListCut);
        }
    };
    let summary = Summary {
        roots: 1 + hives.len(),
        removed,
    };
    missed.extend(hives.into_values().flatten());
    missed.extend(list_missed);
    match missed.is_empty() {
        true => Ok(summary),
        false => Err(RemoveError { summary, missed }),
    }
}

/// Delete Hole's start-on-login values, `name` under `Run` and `StartupApproved\Run`, from HKLM and from every hive
/// loaded under `HKEY_USERS`. An account whose hive is not loaded (signed out) is not reached.
///
/// `Err` when any root could not be cleaned or listed; every other root is still visited.
pub fn remove_autostart_entries(name: &str) -> Result<Summary, RemoveError> {
    remove_under(LOCAL_MACHINE, USERS, name, || subkey_names(USERS))
}

#[cfg(test)]
#[path = "autostart_entries_tests.rs"]
mod autostart_entries_tests;
