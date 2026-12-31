//! The layouts of the account's own settings folder, and the step that takes it to each (see [`hole_common::layout`]).

use hole_common::config::Theme;
use hole_common::layout::{FolderLayout, Step, StepError, StepFolder};
use serde::{Deserialize, Serialize};
use util::versioned_file::{Loaded, Obsolete, Role, Schema, VersionedState};

use crate::user_store::UserConfig;

/// The layouts of the account's folder.
pub struct AccountLayout;

impl FolderLayout for AccountLayout {
    const STAMP_FILE: &'static str = "layout.json";
    const LOCK_FILE: &'static str = "settings.lock";
    const STEPS: &'static [Step] = &[user_config];
}

// Layout 1: only what is the account's own ============================================================================

/// What the settings file of Hole 0.7.2 and earlier holds of the account's own. The rest of it (servers with their
/// passwords, filters, ports) is not read.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct LegacyConfig {
    theme: Theme,
    elevation_prompt_shown: bool,
}

impl Schema for LegacyConfig {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

impl VersionedState for LegacyConfig {
    const FILE_NAME: &'static str = "config.json";
    const ROLE: Role = Role::Config;
    const UNVERSIONED_AS: Option<u32> = Some(1);
}

/// Introduced in the release after 0.7.2. Makes the account's file from what the old settings file held.
fn user_config(folder: &StepFolder<'_>) -> Result<(), StepError> {
    match user_config_of(&folder.read::<LegacyConfig>()?) {
        OldSettings::Read(config) => {
            folder.create(config)?;
        }
        OldSettings::Absent => {}
        // A run after a lost stamp finds the settings made before: nothing is at the defaults then.
        OldSettings::Unusable => {
            if matches!(folder.read::<UserConfig>()?, Loaded::Absent) {
                folder.report_unused(LegacyConfig::FILE_NAME);
            }
        }
    }
    Ok(())
}

/// What the old settings file gives.
#[derive(Debug, PartialEq)]
enum OldSettings {
    Read(UserConfig),
    /// There is no file, and the account has the defaults.
    Absent,
    /// There is a file that cannot be used, and the account has the defaults.
    Unusable,
}

fn user_config_of(old: &Loaded<LegacyConfig>) -> OldSettings {
    match old {
        Loaded::Current { value, .. } => {
            let LegacyConfig {
                theme,
                elevation_prompt_shown,
            } = *value;
            OldSettings::Read(UserConfig {
                theme,
                elevation_prompt_shown,
            })
        }
        Loaded::Absent => OldSettings::Absent,
        // A refusal, such as a link: any other failed read has stopped the step.
        Loaded::Unreadable { .. } => OldSettings::Unusable,
        Loaded::Corrupt { .. } => OldSettings::Unusable,
        Loaded::Obsolete { .. } => OldSettings::Unusable,
        Loaded::Newer { .. } => OldSettings::Unusable,
    }
}

#[cfg(test)]
#[path = "account_layout_tests.rs"]
mod account_layout_tests;
