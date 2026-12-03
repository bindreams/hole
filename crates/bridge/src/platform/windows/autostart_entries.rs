//! Deleting Hole's start-on-login values from every registry root the uninstall can reach.
//!
//! `tauri-plugin-autostart` writes `Run\<name>` and `StartupApproved\Run\<name>`, in HKLM when the app runs elevated
//! and in the person's own hive otherwise, and its disable deletes only the first. The values are found by name: the
//! plugin itself knows its registration by nothing else.
//!
//! The uninstall runs this as SYSTEM, which opens keys inside hives their users own. A user may plant a registry link
//! at either path; following it, the pass deletes a value named `<name>` in the key the link names, and nothing else.

use std::collections::BTreeMap;

use windows::core::Error;
use windows::Win32::Foundation::ERROR_KEY_DELETED;
use windows::Win32::System::Registry::KEY_SET_VALUE;
use windows_registry::{Key, LOCAL_MACHINE, USERS};

use crate::disable_record::missing;
use crate::registry_subkeys::{disclose_last, subkey_names, SubkeyPass};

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
    /// The hive could not be opened.
    Hive { hive: String, error: Error },
    /// The list of the hives may lack some (logged with the cause): those were not visited.
    UserListCut,
}

impl Missed {
    /// Whether the place was no longer there when it was visited.
    fn gone(&self) -> bool {
        match self {
            Missed::Value { error, .. } => gone(error),
            Missed::Hive { error, .. } => gone(error),
            Missed::UserListCut => false,
        }
    }
}

/// Whether `error` says the key is not there, or went away after it was opened (`ERROR_KEY_DELETED`).
fn gone(error: &Error) -> bool {
    missing(error) || error.code() == ERROR_KEY_DELETED.to_hresult()
}

impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missed::Value { key, error } => write!(f, "{key}: {error}"),
            Missed::Hive { hive, error } => write!(f, "{hive}: {error}"),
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

/// How one visit of a hive ended.
#[derive(Debug, Clone)]
enum Visit {
    /// Nothing was missed.
    Cleaned,
    /// The hive was no longer loaded: all that was missed was gone.
    Gone(Vec<Missed>),
    Failed(Vec<Missed>),
}

impl Visit {
    /// The visit that missed `missed`.
    fn of(missed: Vec<Missed>) -> Self {
        if missed.is_empty() {
            Visit::Cleaned
        } else if missed.iter().all(Missed::gone) {
            Visit::Gone(missed)
        } else {
            Visit::Failed(missed)
        }
    }
}

/// The hives of `listed` to visit, by their visits so far: each one not cleaned yet. None once each of those was
/// visited twice, so a hive that stays listed and cannot be cleaned does not keep the pass going.
fn to_visit<'a>(visits: &BTreeMap<String, Vec<Visit>>, listed: &'a [String]) -> Vec<&'a str> {
    let of = |hive: &str| visits.get(hive).map_or(&[][..], Vec::as_slice);
    let not_cleaned = listed.iter().map(String::as_str);
    let not_cleaned: Vec<_> = not_cleaned
        .filter(|hive| !matches!(of(hive).last(), Some(Visit::Cleaned)))
        .collect();
    match not_cleaned.iter().any(|hive| of(hive).len() < 2) {
        true => not_cleaned,
        false => Vec::new(),
    }
}

/// What a hive's `visits`, in order, leave missed. A failure stands until a later visit cleans the hive; a hive that
/// was only ever gone is missed if it `may_be_loaded` now that the visits are over.
fn left_missed(visits: Vec<Visit>, may_be_loaded: bool) -> Vec<Missed> {
    let (mut failed, mut gone) = (Vec::new(), Vec::new());
    for visit in visits {
        match visit {
            Visit::Cleaned => (failed, gone) = (Vec::new(), Vec::new()),
            Visit::Gone(missed) => gone = missed,
            Visit::Failed(missed) => failed = missed,
        }
    }
    match failed.is_empty() && may_be_loaded {
        true => gone,
        false => failed,
    }
}

/// Delete `name` from the root `machine` and from each hive under `users` that `list` names. `list` is asked after
/// every round of visits until it names no hive [`to_visit`], so a hive that is loaded while the pass works is visited
/// too, and the last list is of the hives as the visits left them ([`left_missed`]).
fn remove_under(
    machine: &Key,
    users: &Key,
    name: &str,
    list: impl FnMut() -> SubkeyPass,
) -> Result<Summary, RemoveError> {
    let removal = remove_from_root(machine, name);
    let mut removed = removal.removed;
    let mut missed = removal.missed("HKLM");
    let mut visits: BTreeMap<String, Vec<Visit>> = BTreeMap::new();
    let visit_round = |listed: &[String]| {
        let round = to_visit(&visits, listed);
        for hive in &round {
            let label = format!(r"HKU\{hive}");
            let hive_missed = match users.open(hive) {
                Ok(root) => {
                    let removal = remove_from_root(&root, name);
                    removed += removal.removed;
                    removal.missed(&label)
                }
                Err(error) => vec![Missed::Hive { hive: label, error }],
            };
            visits.entry(hive.to_string()).or_default().push(Visit::of(hive_missed));
        }
        !round.is_empty()
    };
    let last = disclose_last(
        "HKU",
        "start-on-login values in a hive the pass did not read are not deleted",
        list,
        visit_round,
    );
    let summary = Summary {
        roots: 1 + visits.len(),
        removed,
    };
    for (hive, visits) in visits {
        let may_be_loaded = !last.whole || last.names.contains(&hive);
        missed.extend(left_missed(visits, may_be_loaded));
    }
    if !last.whole {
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
