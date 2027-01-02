//! The layouts of the bridge's state folder, and the step that takes it to each (see [`hole_common::layout`]).

use std::num::NonZeroU16;

use hole_common::config::{FilterAction, FilterRule, MatchType, StartupBehavior};
use hole_common::layout::{FolderLayout, Step, StepError, StepFolder};
use hole_common::protocol::{ProxyConfig, TunnelMode};
use hole_common::settings::{Loss, OldRecord, Revision, RuleId, StoredRule, SystemSettings};
use serde::{Deserialize, Serialize};
use util::versioned_file::{Loaded, Obsolete, Role, Schema, UpdateOutcome, VersionedState};

use crate::settings::SettingsFile;
use crate::target::{PersistedTargetV1, TargetFileV1};

/// The state folder's layouts.
pub struct StateLayout;

impl FolderLayout for StateLayout {
    const STAMP_FILE: &'static str = "bridge-layout.json";
    /// [`crate::liveness::BridgeLiveness`] holds it. Never itself holds any state.
    const LOCK_FILE: &'static str = "bridge-liveness.lock";
    const STEPS: &'static [Step] = &[system_settings];
}

// Layout 1: the system-wide settings ==================================================================================

/// The startup file when nothing could be taken from it.
const UNUSABLE_STARTUP: OldRecord = OldRecord::Startup(Loss::ServerAndStartupChoice);

/// The startup file of Hole 0.7.0 to 0.7.2: the startup choice, and the config of the last connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct StartupPreferenceV1 {
    pub(crate) on_startup: StartupBehavior,
    pub(crate) candidate: Option<Box<ProxyConfig>>,
}

impl Schema for StartupPreferenceV1 {
    const VERSION: u32 = 1;
    type Prev = Obsolete<0>;

    fn upgrade(prev: Obsolete<0>) -> Self {
        match prev {}
    }
}

impl VersionedState for StartupPreferenceV1 {
    const FILE_NAME: &'static str = UNUSABLE_STARTUP.file_name();
    const ROLE: Role = Role::Decision;
}

/// `Serialize` is derived and writes the server's address and password in clear.
impl dump::Dump for StartupPreferenceV1 {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        // Destructured, so that a new field does not compile until someone decides whether it is a secret.
        let StartupPreferenceV1 { on_startup, candidate } = self;
        let candidate = candidate
            .as_ref()
            .map_or(DumpValue::Null, |config| dump::Dump::dump(&**config));
        DumpValue::Map(vec![
            (DumpValue::String("on_startup".into()), dump::from_serialize(on_startup)),
            (DumpValue::String("candidate".into()), candidate),
        ])
    }
}

/// Introduced in the release after 0.7.2. Makes the settings file from what 0.7.x kept of the last connection.
fn system_settings(folder: &StepFolder<'_>) -> Result<(), StepError> {
    let target = folder.read::<TargetFileV1>()?;
    let startup = folder.read::<StartupPreferenceV1>()?;
    let settings = seed(&target, &startup);
    let unusable = unusable(&target, &startup);
    let unused_records = unusable.iter().filter_map(|record| record.after(&settings, None));
    let unused_records = unused_records.collect();
    let created = folder.create(SettingsFile {
        revision: Revision::fresh(),
        settings,
        unused_records,
    })?;
    // Settings that were there already are not made from the records.
    if created == UpdateOutcome::Stored {
        unusable
            .iter()
            .for_each(|record| folder.report_unused(record.file_name()));
    }
    Ok(())
}

/// The records that are there and give nothing.
fn unusable(target: &Loaded<TargetFileV1>, startup: &Loaded<StartupPreferenceV1>) -> Vec<OldRecord> {
    let target_is_unusable = match target {
        Loaded::Current { .. } => false,
        Loaded::Absent => false,
        Loaded::Unreadable { .. } => true,
        Loaded::Corrupt { .. } => true,
        Loaded::Obsolete { .. } => true,
        // See `connected_config`.
        Loaded::Newer { .. } => false,
    };
    let startup_is_unusable = match startup {
        Loaded::Current { .. } => false,
        Loaded::Absent => false,
        Loaded::Unreadable { .. } => true,
        Loaded::Corrupt { .. } => true,
        Loaded::Obsolete { .. } => true,
        Loaded::Newer { .. } => true,
    };
    let records = [
        (OldRecord::Target, target_is_unusable),
        (UNUSABLE_STARTUP, startup_is_unusable),
    ];
    let unusable = records.into_iter().filter(|(_, unusable)| *unusable);
    unusable.map(|(record, _)| record).collect()
}

/// The settings the old records give: those of the connection the user was on, else those of the last one, else the
/// defaults.
fn seed(target: &Loaded<TargetFileV1>, startup: &Loaded<StartupPreferenceV1>) -> SystemSettings {
    let startup = match startup {
        Loaded::Current { value, .. } => Some(value),
        Loaded::Absent => None,
        Loaded::Unreadable { .. } => None,
        Loaded::Corrupt { .. } => None,
        Loaded::Obsolete { .. } => None,
        Loaded::Newer { .. } => None,
    };
    let connected = connected_config(target).and_then(from_the_app);
    let last = || startup.and_then(|startup| startup.candidate.as_deref());
    let source = connected.or_else(|| last().and_then(from_the_app));
    SystemSettings {
        on_startup: startup.map(|startup| startup.on_startup).unwrap_or_default(),
        ..source.map(settings_of).unwrap_or_default()
    }
}

/// The config the target asks for.
fn connected_config(target: &Loaded<TargetFileV1>) -> Option<&ProxyConfig> {
    let target = match target {
        Loaded::Current { value, .. } => &value.target,
        Loaded::Absent => return None,
        Loaded::Unreadable { .. } => return None,
        Loaded::Corrupt { .. } => return None,
        Loaded::Obsolete { .. } => return None,
        // Of this release, stored while an earlier run of this step was held up.
        Loaded::Newer { .. } => return None,
    };
    match target {
        PersistedTargetV1::Off => None,
        PersistedTargetV1::Connected { config } => Some(config),
    }
}

/// `config`, unless it came from the command line: that one was never the user's settings. Only the command line asks
/// for another tunnel mode, and 0.7.x wrote the config of every connection to both files.
fn from_the_app(config: &ProxyConfig) -> Option<&ProxyConfig> {
    match config.tunnel_mode {
        TunnelMode::Full => Some(config),
        TunnelMode::SocksOnly => None,
    }
}

fn settings_of(config: &ProxyConfig) -> SystemSettings {
    // Destructured, so that a new field does not compile until someone decides whether it is a setting.
    let ProxyConfig {
        server,
        local_port,
        tunnel_mode: _,
        filters,
        dns,
        proxy_socks5,
        proxy_http,
        local_port_http,
        diagnostic_plugin_tap,
    } = config;
    let defaults: SystemSettings = SystemSettings::default();
    // With the master switch off, the app sent both listeners as off, whatever they were set to.
    let proxy_server_enabled = *proxy_socks5 || *proxy_http;
    let (proxy_socks5, proxy_http) = match proxy_server_enabled {
        true => (*proxy_socks5, *proxy_http),
        false => (defaults.proxy_socks5, defaults.proxy_http),
    };
    SystemSettings {
        selected_server: Some(server.id.clone()),
        servers: vec![server.clone()],
        local_port: NonZeroU16::new(*local_port).unwrap_or(defaults.local_port),
        local_port_http: NonZeroU16::new(*local_port_http).unwrap_or(defaults.local_port_http),
        proxy_server_enabled,
        proxy_socks5,
        proxy_http,
        filters: stored_rules(filters),
        dns: dns.clone(),
        on_startup: defaults.on_startup,
        diagnostic_plugin_tap: *diagnostic_plugin_tap,
    }
}

/// `rules` with ids. The app put "everything goes through the proxy" first in its list. That is what happens when no
/// rule matches, so it is not stored.
fn stored_rules(rules: &[FilterRule]) -> Vec<StoredRule> {
    let rules = match rules {
        [first, rest @ ..] if is_the_default(first) => rest,
        rules => rules,
    };
    (1..)
        .zip(rules)
        .map(|(n, rule)| StoredRule {
            id: RuleId(n.to_string()),
            rule: rule.clone(),
        })
        .collect()
}

fn is_the_default(rule: &FilterRule) -> bool {
    rule.address == "*" && rule.matching == MatchType::Wildcard && rule.action == FilterAction::Proxy
}

#[cfg(test)]
#[path = "state_layout_tests.rs"]
mod state_layout_tests;
