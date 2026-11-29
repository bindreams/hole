//! Deleting Hole's start-on-login values from every registry root the uninstall can reach.
//!
//! `tauri-plugin-autostart` writes `Run\<name>` and `StartupApproved\Run\<name>`, in HKLM when the app runs elevated
//! and in the person's own hive otherwise, and its disable deletes only the first. The values are found by name: the
//! plugin itself knows its registration by nothing else.
//!
//! The uninstall runs this as SYSTEM, which opens keys inside hives their users own. A user may plant a registry link
//! at either path; following it, the pass deletes a value named `<name>` in the key the link names, and nothing else.

use windows::Win32::System::Registry::KEY_SET_VALUE;
use windows_registry::{Key, LOCAL_MACHINE, USERS};

use crate::disable_record::missing;
use crate::registry_subkeys::subkey_names;

/// Where the plugin registers a program to start at sign-in, under HKLM or a user's hive.
pub const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Where Windows keeps whether a `RUN_KEY` entry is switched on (Task Manager's Startup tab).
pub const STARTUP_APPROVED_RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// Which of the two values one root held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Removal {
    pub run: bool,
    pub startup_approved: bool,
}

/// Delete `name` under both paths of `root`. A path or value that is not there is not an error.
fn remove_from_root(root: &Key, name: &str) -> windows::core::Result<Removal> {
    // Both are tried before either error is returned: a key one hive locks must not keep the other value alive.
    let run = remove_value(root, RUN_KEY, name);
    let startup_approved = remove_value(root, STARTUP_APPROVED_RUN_KEY, name);
    Ok(Removal {
        run: run?,
        startup_approved: startup_approved?,
    })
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

/// A registry root the plugin may have written to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Root {
    Machine,
    /// A hive loaded under `HKEY_USERS`, by its subkey name.
    User(String),
}

impl Root {
    fn label(&self) -> String {
        match self {
            Root::Machine => "HKLM".to_owned(),
            Root::User(name) => format!(r"HKU\{name}"),
        }
    }

    fn open(&self) -> windows::core::Result<Key> {
        match self {
            Root::Machine => LOCAL_MACHINE.open(""),
            Root::User(name) => USERS.open(name),
        }
    }
}

/// Every root: HKLM, then each hive loaded under `HKEY_USERS`, with what kept the list from being whole.
fn roots() -> (Vec<Root>, Vec<Missed>) {
    let mut roots = vec![Root::Machine];
    let mut missed = Vec::new();
    match subkey_names(USERS) {
        Ok(pass) => {
            pass.end.disclose(
                "HKU",
                "start-on-login values in a hive the pass did not read are not deleted",
            );
            if pass.end.lost_any() {
                missed.push(Missed::UserListCut);
            }
            roots.extend(pass.names.into_iter().map(Root::User));
        }
        Err(error) => missed.push(Missed::UserList(error)),
    }
    (roots, missed)
}

/// What one pass deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Roots visited.
    pub roots: usize,
    /// Values deleted, of both kinds.
    pub removed: usize,
}

/// One place a value may remain.
#[derive(Debug)]
pub enum Missed {
    /// The root, or a key under it, could not be opened for writing, or the value not deleted.
    Root { label: String, error: windows::core::Error },
    /// `HKEY_USERS` could not be read: no user's hive was visited.
    UserList(std::io::Error),
    /// The pass over `HKEY_USERS` came back short (logged with its detail): a hive it did not read was not visited.
    UserListCut,
}

impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missed::Root { label, error } => write!(f, "{label}: {error}"),
            Missed::UserList(error) => write!(f, r"the hives under HKU could not be listed: {error}"),
            Missed::UserListCut => f.write_str("the list of hives under HKU came back short"),
        }
    }
}

/// The pass did not reach every value: each [`Missed`] names where one may remain.
#[derive(Debug)]
pub struct RemoveError {
    pub missed: Vec<Missed>,
}

impl std::fmt::Display for RemoveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("start-on-login values may remain in ")?;
        for (n, missed) in self.missed.iter().enumerate() {
            if n > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{missed}")?;
        }
        Ok(())
    }
}

impl std::error::Error for RemoveError {}

/// Delete `name` from each of `roots`, labelled for the error. A root that fails is recorded and the pass goes on.
/// `missed` is what an earlier step already failed to reach.
fn remove_over(
    roots: impl IntoIterator<Item = (String, windows::core::Result<Key>)>,
    name: &str,
    mut missed: Vec<Missed>,
) -> Result<Summary, RemoveError> {
    let mut summary = Summary { roots: 0, removed: 0 };
    for (label, root) in roots {
        summary.roots += 1;
        match root.and_then(|root| remove_from_root(&root, name)) {
            Ok(removal) => summary.removed += usize::from(removal.run) + usize::from(removal.startup_approved),
            Err(error) => missed.push(Missed::Root { label, error }),
        }
    }
    if missed.is_empty() {
        Ok(summary)
    } else {
        Err(RemoveError { missed })
    }
}

/// Delete Hole's start-on-login values, `name` under `Run` and `StartupApproved\Run`, from HKLM and from every hive
/// loaded under `HKEY_USERS`. An account whose hive is not loaded (signed out) is not reached.
///
/// `Err` when any root could not be cleaned or listed; every other root is still visited.
pub fn remove_autostart_entries(name: &str) -> Result<Summary, RemoveError> {
    let (roots, missed) = roots();
    remove_over(roots.iter().map(|root| (root.label(), root.open())), name, missed)
}

#[cfg(test)]
#[path = "autostart_entries_tests.rs"]
mod autostart_entries_tests;
