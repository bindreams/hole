//! User-facing messaging for settings that cannot be read or saved.

use std::path::Path;

use hole_common::config_store::ConfigRecovery;

/// Kind-neutral: covers both corruption (parse) and unreadable (IO) branches.
pub const RECOVERY_DIALOG_TITLE: &str = "Settings could not be loaded";

/// Native-dialog body for a config-recovery event. Paths are allowed here:
/// this is a local native dialog, not a toast (`docs/contributing/architecture/logging.md#what-reaches-a-toast`);
/// the user needs to know where the backup is. `gui.log` gets a parse error's
/// kind, line and column, and an I/O error's text.
pub fn recovery_dialog_message(recovery: &ConfigRecovery) -> String {
    match &recovery.backup {
        Ok(bak) => format!(
            "Hole could not read its settings file, so it is starting with default settings.\n\n\
             The old file was backed up to:\n{}",
            bak.display()
        ),
        Err(_) => format!(
            "Hole could not read its settings file, so it is starting with default settings.\n\n\
             Backing up the old file also failed, so saving settings is disabled until Hole \
             restarts — otherwise the old file would be overwritten. Move or delete it to fix \
             this:\n{}",
            recovery.path.display()
        ),
    }
}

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
#[path = "config_recovery_tests.rs"]
mod config_recovery_tests;
