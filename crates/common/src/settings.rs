//! The system-wide settings, and the changes a client asks the bridge to make to them.

use crate::config::{
    check_plugin_name, DnsConfig, DnsProtocol, FilterAction, FilterRule, MatchType, PluginNameError, ServerAddress,
    ServerEntry, StartupBehavior, ValidationState,
};
use crate::protocol::UnfinishedUpdate;
use dump::{Dump, DumpValue};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::num::NonZeroU16;
use thiserror::Error;
use uuid::Uuid;

// Settings ============================================================================================================

/// The settings that decide what the tunnel does, shared by every account on the machine.
///
/// `S` is the form a server takes: [`ServerEntry`] in the bridge, [`ServerView`] outside it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemSettings<S = ServerEntry> {
    pub servers: Vec<S>,
    /// The `id` of the server the tunnel connects to.
    pub selected_server: Option<String>,
    /// The SOCKS5 listener's port.
    pub local_port: NonZeroU16,
    /// The HTTP CONNECT listener's port. Must differ from `local_port` when both listeners are on, which the start
    /// checks.
    pub local_port_http: NonZeroU16,
    /// Master switch for both local listeners. Off, `proxy_socks5` and `proxy_http` keep their values and nothing
    /// listens.
    pub proxy_server_enabled: bool,
    pub proxy_socks5: bool,
    pub proxy_http: bool,
    pub filters: Vec<StoredRule>,
    pub dns: DnsConfig,
    pub on_startup: StartupBehavior,
    /// Logs each plugin TCP connection's byte counts and close kind to `bridge.log`, at the cost of a loopback hop.
    pub diagnostic_plugin_tap: bool,
}

impl<S> Default for SystemSettings<S> {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            selected_server: None,
            local_port: const { NonZeroU16::new(4073).unwrap() },
            local_port_http: const { NonZeroU16::new(4074).unwrap() },
            proxy_server_enabled: true,
            proxy_socks5: true,
            proxy_http: false,
            filters: Vec::new(),
            dns: DnsConfig::default(),
            on_startup: StartupBehavior::default(),
            diagnostic_plugin_tap: false,
        }
    }
}

impl SystemSettings {
    fn has_server(&self, id: &str) -> bool {
        self.servers.iter().any(|s| s.id == id)
    }

    /// Selects the first server unless the selection names a listed one.
    fn heal_selection(&mut self) {
        let valid = self.selected_server.as_deref().is_some_and(|id| self.has_server(id));
        if !valid {
            self.selected_server = self.servers.first().map(|s| s.id.clone());
        }
    }

    fn rule_position(&self, id: &RuleId) -> Option<usize> {
        self.filters.iter().position(|r| r.id == *id)
    }

    fn rule_mut(&mut self, id: &RuleId) -> Option<&mut FilterRule> {
        self.filters.iter_mut().find(|r| r.id == *id).map(|r| &mut r.rule)
    }
}

impl<S: Dump> Dump for SystemSettings<S> {
    fn dump(&self) -> DumpValue {
        // Destructured, so that a new field does not compile until someone decides whether it is a secret.
        let SystemSettings {
            servers,
            selected_server,
            local_port,
            local_port_http,
            proxy_server_enabled,
            proxy_socks5,
            proxy_http,
            filters,
            dns,
            on_startup,
            diagnostic_plugin_tap,
        } = self;
        DumpValue::Map(vec![
            field("servers", DumpValue::Seq(servers.iter().map(S::dump).collect())),
            field("selected_server", dump::from_serialize(selected_server)),
            field("local_port", dump::from_serialize(local_port)),
            field("local_port_http", dump::from_serialize(local_port_http)),
            field("proxy_server_enabled", dump::from_serialize(proxy_server_enabled)),
            field("proxy_socks5", dump::from_serialize(proxy_socks5)),
            field("proxy_http", dump::from_serialize(proxy_http)),
            field("filters", dump::from_serialize(filters)),
            field("dns", dump::from_serialize(dns)),
            field("on_startup", dump::from_serialize(on_startup)),
            field("diagnostic_plugin_tap", dump::from_serialize(diagnostic_plugin_tap)),
        ])
    }
}

fn field(name: &str, value: DumpValue) -> (DumpValue, DumpValue) {
    (DumpValue::String(name.to_string()), value)
}

/// Names a filter rule for as long as it exists, wherever it moves. Picked by the sender of
/// [`SettingsChange::AddRule`], so that a change sent again names the same rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(pub String);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredRule {
    pub id: RuleId,
    pub rule: FilterRule,
}

/// Names a state of the settings file. There is no order. Equal revisions from `fresh` or `absent` mean the same
/// settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Revision(String);

impl Revision {
    /// A revision no earlier write had, also when the file it goes into was lost or replaced.
    pub fn fresh() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    /// Nothing was ever written: the settings are the defaults.
    pub fn absent() -> Self {
        Self("absent".to_string())
    }

    /// See [`SettingsView::Unreadable`].
    fn unreadable() -> Self {
        Self("unreadable".to_string())
    }

    /// See [`SettingsView::ReadFailed`].
    fn read_failed() -> Self {
        Self("read-failed".to_string())
    }

    /// Another file or problem is another state: a person is told both.
    fn update_unfinished(unfinished: &UnfinishedUpdate) -> Self {
        let UnfinishedUpdate { file, problem } = unfinished;
        Self(format!("update-unfinished: {}", problem.with(file)))
    }
}

// Changes =============================================================================================================

/// One change to the system-wide settings, as one control makes it.
///
/// A change can be sent again after a lost answer: applied twice in a row, it does what it does once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsChange {
    /// Skips an entry whose id is taken, or whose address, port, method and password are those of a listed server.
    /// An entry's `validation` is dropped: only the bridge records one.
    AddServers(Vec<ServerEntry>),
    DeleteServer {
        id: String,
    },
    SelectServer {
        id: String,
    },
    /// Adds the rule after all others.
    AddRule {
        id: RuleId,
        rule: FilterRule,
    },
    SetRuleAddress {
        id: RuleId,
        value: String,
    },
    SetRuleMatching {
        id: RuleId,
        value: MatchType,
    },
    SetRuleAction {
        id: RuleId,
        value: FilterAction,
    },
    /// Puts the rule right before `before`, or last when that is `None`.
    MoveRule {
        id: RuleId,
        before: Option<RuleId>,
    },
    DeleteRule {
        id: RuleId,
    },
    SetLocalPort(NonZeroU16),
    SetLocalPortHttp(NonZeroU16),
    SetProxyServerEnabled(bool),
    SetProxySocks5(bool),
    SetProxyHttp(bool),
    SetDnsEnabled(bool),
    SetDnsServers(Vec<IpAddr>),
    SetDnsProtocol(DnsProtocol),
    SetDnsAllowInsecureBootstrap(bool),
    SetOnStartup(StartupBehavior),
    SetDiagnosticPluginTap(bool),
}

/// Why the bridge refused a change. No variant holds the refused value: a password can be mistyped into the plugin
/// field, and the bridge logs this error and sends it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Rejected {
    #[error("plugin name must be a simple identifier (letters, digits, underscores, hyphens, periods)")]
    MalformedPluginName,
    #[error(
        "the plugin is not bundled with Hole. Bundled plugins: {}",
        crate::plugin::known_plugin_names_joined()
    )]
    PluginNotBundled,
}

impl From<PluginNameError> for Rejected {
    fn from(error: PluginNameError) -> Self {
        match error {
            PluginNameError::Malformed => Self::MalformedPluginName,
            PluginNameError::NotBundled { name: _ } => Self::PluginNotBundled,
        }
    }
}

/// When a running session sees a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveEffect {
    /// At once: the session's filter rules are replaced.
    SwapFilters,
    /// At its next connect.
    NextConnect,
}

impl SettingsChange {
    /// Applies this change. A change that names a missing or taken id does nothing and succeeds; a rejected one leaves
    /// `s` as it was. One that adds or removes a server then selects the first listed, unless the selection already
    /// names a listed one.
    pub fn apply(self, s: &mut SystemSettings) -> Result<(), Rejected> {
        match self {
            Self::AddServers(entries) => {
                for name in entries.iter().filter_map(|e| e.plugin.as_deref()) {
                    check_plugin_name(name)?;
                }
                let offered = entries.len();
                let listed_before = s.servers.len();
                for entry in entries {
                    let listed = s.servers.iter().any(|l| l.id == entry.id || is_same_server(l, &entry));
                    if !listed {
                        s.servers.push(ServerEntry {
                            validation: None,
                            ..entry
                        });
                    }
                }
                let added = s.servers.len() - listed_before;
                if added > 0 {
                    s.heal_selection();
                }
                tracing::debug!(added, skipped = offered - added, "servers imported");
            }
            Self::DeleteServer { id } => {
                let listed_before = s.servers.len();
                s.servers.retain(|l| l.id != id);
                if s.servers.len() < listed_before {
                    s.heal_selection();
                } else {
                    log_discarded();
                }
            }
            Self::SelectServer { id } => {
                if s.has_server(&id) {
                    s.selected_server = Some(id);
                } else {
                    log_discarded();
                }
            }
            Self::AddRule { id, rule } => {
                if s.rule_position(&id).is_none() {
                    s.filters.push(StoredRule { id, rule });
                } else {
                    log_discarded();
                }
            }
            Self::SetRuleAddress { id, value } => match s.rule_mut(&id) {
                Some(rule) => rule.address = value,
                None => log_discarded(),
            },
            Self::SetRuleMatching { id, value } => match s.rule_mut(&id) {
                Some(rule) => rule.matching = value,
                None => log_discarded(),
            },
            Self::SetRuleAction { id, value } => match s.rule_mut(&id) {
                Some(rule) => rule.action = value,
                None => log_discarded(),
            },
            Self::MoveRule { id, before } => {
                if move_rule(s, &id, before.as_ref()).is_none() {
                    log_discarded();
                }
            }
            Self::DeleteRule { id } => {
                let listed_before = s.filters.len();
                s.filters.retain(|r| r.id != id);
                if s.filters.len() == listed_before {
                    log_discarded();
                }
            }
            Self::SetLocalPort(port) => s.local_port = port,
            Self::SetLocalPortHttp(port) => s.local_port_http = port,
            Self::SetProxyServerEnabled(on) => s.proxy_server_enabled = on,
            Self::SetProxySocks5(on) => s.proxy_socks5 = on,
            Self::SetProxyHttp(on) => s.proxy_http = on,
            Self::SetDnsEnabled(on) => s.dns.enabled = on,
            Self::SetDnsServers(servers) => s.dns.servers = servers,
            Self::SetDnsProtocol(protocol) => s.dns.protocol = protocol,
            Self::SetDnsAllowInsecureBootstrap(on) => s.dns.allow_insecure_bootstrap = on,
            Self::SetOnStartup(behavior) => s.on_startup = behavior,
            Self::SetDiagnosticPluginTap(on) => s.diagnostic_plugin_tap = on,
        }
        Ok(())
    }

    pub fn live_effect(&self) -> LiveEffect {
        match self {
            Self::AddServers(_) => LiveEffect::NextConnect,
            Self::DeleteServer { .. } => LiveEffect::NextConnect,
            Self::SelectServer { .. } => LiveEffect::NextConnect,
            Self::AddRule { .. } => LiveEffect::SwapFilters,
            Self::SetRuleAddress { .. } => LiveEffect::SwapFilters,
            Self::SetRuleMatching { .. } => LiveEffect::SwapFilters,
            Self::SetRuleAction { .. } => LiveEffect::SwapFilters,
            Self::MoveRule { .. } => LiveEffect::SwapFilters,
            Self::DeleteRule { .. } => LiveEffect::SwapFilters,
            Self::SetLocalPort(_) => LiveEffect::NextConnect,
            Self::SetLocalPortHttp(_) => LiveEffect::NextConnect,
            Self::SetProxyServerEnabled(_) => LiveEffect::NextConnect,
            Self::SetProxySocks5(_) => LiveEffect::NextConnect,
            Self::SetProxyHttp(_) => LiveEffect::NextConnect,
            Self::SetDnsEnabled(_) => LiveEffect::NextConnect,
            Self::SetDnsServers(_) => LiveEffect::NextConnect,
            Self::SetDnsProtocol(_) => LiveEffect::NextConnect,
            Self::SetDnsAllowInsecureBootstrap(_) => LiveEffect::NextConnect,
            Self::SetOnStartup(_) => LiveEffect::NextConnect,
            Self::SetDiagnosticPluginTap(_) => LiveEffect::NextConnect,
        }
    }
}

fn is_same_server(a: &ServerEntry, b: &ServerEntry) -> bool {
    a.server == b.server && a.server_port == b.server_port && a.method == b.method && a.password == b.password
}

/// Without the change's values: a password can be mistyped into any field.
fn log_discarded() {
    tracing::debug!("settings change discarded: an id it names is missing or taken");
}

/// `None`, with nothing moved, when an id it names is missing.
fn move_rule(s: &mut SystemSettings, id: &RuleId, before: Option<&RuleId>) -> Option<()> {
    let from = s.rule_position(id)?;
    let to = match before {
        Some(before) => s.rule_position(before)?,
        None => s.filters.len(),
    };
    let rule = s.filters.remove(from);
    // Removing the rule moved everything after it up by one.
    s.filters.insert(if from < to { to - 1 } else { to }, rule);
    Some(())
}

impl Dump for SettingsChange {
    fn dump(&self) -> DumpValue {
        match self {
            Self::AddServers(entries) => DumpValue::Map(vec![field(
                "add_servers",
                DumpValue::Seq(entries.iter().map(ServerEntry::dump).collect()),
            )]),
            // No `ServerEntry` in any of these: the serde tree holds no secret.
            Self::DeleteServer { .. }
            | Self::SelectServer { .. }
            | Self::AddRule { .. }
            | Self::SetRuleAddress { .. }
            | Self::SetRuleMatching { .. }
            | Self::SetRuleAction { .. }
            | Self::MoveRule { .. }
            | Self::DeleteRule { .. }
            | Self::SetLocalPort(_)
            | Self::SetLocalPortHttp(_)
            | Self::SetProxyServerEnabled(_)
            | Self::SetProxySocks5(_)
            | Self::SetProxyHttp(_)
            | Self::SetDnsEnabled(_)
            | Self::SetDnsServers(_)
            | Self::SetDnsProtocol(_)
            | Self::SetDnsAllowInsecureBootstrap(_)
            | Self::SetOnStartup(_)
            | Self::SetDiagnosticPluginTap(_) => dump::from_serialize(self),
        }
    }
}

// Records of an earlier version =======================================================================================

/// A file in which Hole 0.7 kept what the system-wide settings hold now, and which gave them nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OldRecord {
    /// The connection to restore, with its server.
    Target,
    /// The startup choice, and the last connection. It carries what is still not set again.
    Startup(Loss),
}

/// What is missing from the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Loss {
    Server,
    StartupChoice,
    ServerAndStartupChoice,
}

impl OldRecord {
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Target => "bridge-target.json",
            Self::Startup(_) => "bridge-startup.json",
        }
    }

    /// What is still not set again of what this record held.
    pub fn loss(self) -> Loss {
        match self {
            Self::Target => Loss::Server,
            Self::Startup(loss) => loss,
        }
    }

    /// The record with what is not set again after `change` led to `settings`, or `None` once all it held is.
    pub fn after(self, settings: &SystemSettings, change: Option<&SettingsChange>) -> Option<Self> {
        let left = self.loss().after(settings, change)?;
        Some(match self {
            Self::Target => Self::Target,
            Self::Startup(_) => Self::Startup(left),
        })
    }
}

impl Loss {
    /// What either misses.
    pub fn and(self, other: Self) -> Self {
        match self == other {
            true => self,
            false => Self::ServerAndStartupChoice,
        }
    }

    /// A startup choice counts also when it is the one that was there, since the default stood in for the lost one.
    fn after(self, settings: &SystemSettings, change: Option<&SettingsChange>) -> Option<Self> {
        let has_server = !settings.servers.is_empty();
        let has_choice = matches!(change, Some(SettingsChange::SetOnStartup(_)));
        match self {
            Self::Server => (!has_server).then_some(Self::Server),
            Self::StartupChoice => (!has_choice).then_some(Self::StartupChoice),
            Self::ServerAndStartupChoice => match (has_server, has_choice) {
                (false, false) => Some(Self::ServerAndStartupChoice),
                (false, true) => Some(Self::Server),
                (true, false) => Some(Self::StartupChoice),
                (true, true) => None,
            },
        }
    }
}

// The view ============================================================================================================

/// What the bridge tells a client about the settings. It never holds a password.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SettingsView {
    Read {
        revision: Revision,
        settings: SystemSettings<ServerView>,
        /// The records of an earlier version that nothing could be taken from. Each is where it was, and is named here
        /// until what it held is set again ([`OldRecord::after`]).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        unused_records: Vec<OldRecord>,
    },
    /// The bridge has a settings file that it cannot use. A change starts from the defaults.
    Unreadable,
    /// The bridge could not read its settings file, which may be good. No change is made.
    ReadFailed,
    /// An update has not brought the settings over yet. No change is made.
    UpdateUnfinished { unfinished: UnfinishedUpdate },
}

impl SettingsView {
    pub fn of(revision: &Revision, s: &SystemSettings, unused_records: &[OldRecord]) -> Self {
        // Destructured, so that a new field does not compile until someone decides whether a client may see it.
        let SystemSettings {
            servers,
            selected_server,
            local_port,
            local_port_http,
            proxy_server_enabled,
            proxy_socks5,
            proxy_http,
            filters,
            dns,
            on_startup,
            diagnostic_plugin_tap,
        } = s;
        Self::Read {
            revision: revision.clone(),
            settings: SystemSettings {
                servers: servers.iter().map(ServerView::of).collect(),
                selected_server: selected_server.clone(),
                local_port: *local_port,
                local_port_http: *local_port_http,
                proxy_server_enabled: *proxy_server_enabled,
                proxy_socks5: *proxy_socks5,
                proxy_http: *proxy_http,
                filters: filters.clone(),
                dns: dns.clone(),
                on_startup: *on_startup,
                diagnostic_plugin_tap: *diagnostic_plugin_tap,
            },
            unused_records: unused_records.to_vec(),
        }
    }

    /// Names the settings this shows. A status answer names the bridge's in the same way.
    pub fn revision(&self) -> Revision {
        match self {
            Self::Read { revision, .. } => revision.clone(),
            Self::Unreadable => Revision::unreadable(),
            Self::ReadFailed => Revision::read_failed(),
            Self::UpdateUnfinished { unfinished } => Revision::update_unfinished(unfinished),
        }
    }
}

impl Dump for SettingsView {
    fn dump(&self) -> DumpValue {
        match self {
            Self::Read {
                revision,
                settings,
                unused_records,
            } => DumpValue::Map(vec![
                field("revision", dump::from_serialize(revision)),
                field("settings", settings.dump()),
                field("unused_records", dump::from_serialize(unused_records)),
            ]),
            Self::Unreadable => dump::from_serialize(self),
            Self::ReadFailed => dump::from_serialize(self),
            Self::UpdateUnfinished { .. } => dump::from_serialize(self),
        }
    }
}

/// A [`ServerEntry`] as a client sees it: whether there is a password, not which.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerView {
    pub id: String,
    pub name: String,
    pub server: ServerAddress,
    pub server_port: u16,
    pub method: String,
    pub has_password: bool,
    pub plugin: Option<String>,
    pub plugin_opts: Option<String>,
    pub validation: Option<ValidationState>,
}

impl ServerView {
    fn of(entry: &ServerEntry) -> Self {
        let ServerEntry {
            id,
            name,
            server,
            server_port,
            method,
            password,
            plugin,
            plugin_opts,
            validation,
        } = entry;
        Self {
            id: id.clone(),
            name: name.clone(),
            server: server.clone(),
            server_port: *server_port,
            method: method.clone(),
            has_password: !password.expose().is_empty(),
            plugin: plugin.clone(),
            plugin_opts: plugin_opts.clone(),
            validation: validation.clone(),
        }
    }
}

impl Dump for ServerView {
    fn dump(&self) -> DumpValue {
        let ServerView {
            id,
            name,
            server,
            server_port,
            method,
            has_password,
            plugin,
            plugin_opts,
            validation,
        } = self;
        DumpValue::Map(vec![
            field("id", dump::from_serialize(id)),
            field("name", dump::from_serialize(name)),
            field("server", server.dump()),
            field("server_port", dump::from_serialize(server_port)),
            field("method", dump::from_serialize(method)),
            field("has_password", dump::from_serialize(has_password)),
            field("plugin", dump::from_serialize(plugin)),
            field("plugin_opts", dump::from_serialize(plugin_opts)),
            field("validation", dump::from_serialize(validation)),
        ])
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod settings_tests;
