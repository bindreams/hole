use crate::protocol::{ServerTestOutcome, LATENCY_VALIDATED_ON_CONNECT};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;
use time::OffsetDateTime;

// Errors ==============================================================================================================

/// Content-safe description of a `serde_json` parse failure: the category and
/// the position, never a fragment of the input.
///
/// Hole's door onto [`util::parse_error::describe_parse_error`]. The
/// implementation lives in `util` because `tun-engine` parses secret-bearing
/// state files too and does not depend on this crate; re-exported here so
/// the callers that reach for it via `hole_common::config` keep one name.
/// `serde_json::Error`'s own `Display` echoes the bytes around the error —
/// for a `ServerEntry` or a `BridgeRequest` that can be the password itself.
/// Sites that hold a `serde_json::Error` and need to say something about it
/// use this instead of `{e}`.
pub use util::parse_error::{describe_parse_error, parse_kind, ParseFailure};

/// Why a server's plugin name is refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PluginNameError {
    /// Does not repeat the input: a password can be mistyped into the plugin field, and one that fails the shape check
    /// must not reach a dialog or a log.
    #[error("plugin name must be a simple identifier (letters, digits, underscores, hyphens, periods)")]
    Malformed,
    /// The "bundled list" comes from [`crate::plugin::known_plugin_names_joined`], which lists only the user-visible
    /// plugins of `crate::plugin::KNOWN_PLUGINS`, so it cannot drift from that table.
    #[error(
        "plugin \"{name}\" is not bundled with Hole. Bundled plugins: {}",
        crate::plugin::known_plugin_names_joined()
    )]
    NotBundled { name: String },
}

// Types ===============================================================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchType {
    Exactly,
    WithSubdomains,
    Wildcard,
    Subnet,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FilterAction {
    Proxy,
    Bypass,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FilterRule {
    pub address: String,
    pub matching: MatchType,
    pub action: FilterAction,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartupBehavior {
    DoNotConnect,
    #[default]
    RestoreLastState,
    AlwaysConnect,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    Light,
    #[default]
    Dark,
    System,
}

// DNS forwarder =======================================================================================================

/// Transport used by the built-in DNS forwarder when talking upstream to
/// [`DnsConfig::servers`].
///
/// The forwarder dials through the local SOCKS5 listener, not through the TUN,
/// so no filter rule applies to its queries. `PlainTcp`, `Tls` and `Https` go
/// over TCP and ride through any plugin. `PlainUdp` sends datagrams through a
/// SOCKS5 UDP ASSOCIATE. The listener always answers the ASSOCIATE, without
/// involving the plugin. The datagrams reach the server when there is no plugin
/// or the plugin carries UDP (galoshes); with a TCP-only plugin they are lost, so
/// `PlainUdp` upstreams go unanswered. Whether the start-time self-test then
/// fails depends on the other upstreams and the reachability probe: see
/// `docs/contributing/architecture/dns-forwarder.md`.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsProtocol {
    PlainUdp,
    PlainTcp,
    Tls,
    #[default]
    Https,
}

/// Built-in DNS forwarder configuration.
///
/// When `enabled`, the bridge points the OS adapters' DNS at the configured
/// `servers` resolver IPs. Those queries route into `hole-tun`, where the
/// in-TUN DNS endpoint intercepts them and forwards upstream via
/// [`DnsProtocol`] through the shadowsocks SOCKS5 listener — carried over the
/// TCP tunnel even when the plugin is TCP-only. There is no loopback server.
///
/// `servers` is ordered: the first entry is primary, subsequent entries are
/// tried on failure. The model accepts any number.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsConfig {
    pub enabled: bool,
    pub servers: Vec<IpAddr>,
    pub protocol: DnsProtocol,
    /// Fail-open opt-out for the always-on DoH bootstrap resolve of the proxy
    /// server's hostname. When `false` (default), a bootstrap DoH failure is a
    /// typed, fail-closed error (clear toast); when `true`, the bridge falls
    /// back to the OS resolver. Independent of `enabled` — bootstrap resolves
    /// the server even when the in-TUN forwarder is off.
    #[serde(default)]
    pub allow_insecure_bootstrap: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            servers: vec![
                IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
            ],
            protocol: DnsProtocol::Https,
            allow_insecure_bootstrap: false,
        }
    }
}

crate::secret_newtype! {
    /// A configured server address — hostname or IP literal, exactly as the user
    /// entered it.
    ///
    /// Implements **neither `Display` nor `Deref`**, on purpose: without
    /// `Display`, `server_host = %config.server.server` is a compile error, and
    /// without `Deref<Target = str>`, `format!("{}", *addr)` cannot reopen it.
    /// [`expose`](Self::expose) is the single named exit, so `rg '\.expose\(\)'`
    /// enumerates every site that reads the real value.
    pub struct ServerAddress;
    noun = "address";
}

crate::secret_newtype! {
    /// A configured shadowsocks password.
    ///
    /// The same `Display`-less, `Deref`-less shape as [`ServerAddress`], for the
    /// same reason and with the same single named exit,
    /// [`expose`](Self::expose) — so `rg '\.expose\(\)'` enumerates every site
    /// that reads a real secret, and `password = %entry.password` is a compile
    /// error rather than a leak.
    ///
    /// `#[serde(transparent)]`: the on-disk and on-the-wire form is unchanged, a
    /// bare JSON string.
    pub struct Password;
    noun = "secret";
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct ServerEntry {
    pub id: String,
    pub name: String,
    pub server: ServerAddress,
    pub server_port: u16,
    pub method: String,
    pub password: Password,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_opts: Option<String>,
    /// Persisted result of the most recent server test (or `None` if untested).
    /// Recorded by the bridge after a server test and after a connect. Drives the per-card status indicator and the
    /// `vpn_server`/`internet` diagnostics dots.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub validation: Option<ValidationState>,
}

impl ServerEntry {
    /// A minimal placeholder entry used as the stand-in for `impl Default`
    /// on `ProxyConfig` (tests and in-memory defaults). Never meant to be
    /// sent to the bridge as a real config — `server_port` is `0` and
    /// `password` is empty. Use it only when the `server` field is about to
    /// be overwritten with a real entry.
    pub fn default_placeholder() -> Self {
        Self {
            id: "placeholder".into(),
            name: "placeholder".into(),
            server: ServerAddress::new("127.0.0.1"),
            server_port: 0,
            method: "aes-256-gcm".into(),
            password: Password::new(""),
            plugin: None,
            plugin_opts: None,
            validation: None,
        }
    }
}

impl std::fmt::Debug for ServerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("server", &self.server)
            .field("server_port", &self.server_port)
            .field("method", &self.method)
            .field("password", &self.password)
            .field("plugin", &self.plugin)
            .field("plugin_opts", &self.plugin_opts)
            .field("validation", &self.validation)
            .finish()
    }
}

/// The load-bearing half of the newtype.
///
/// `dump!`'s ladder resolves per top-level expression, not per field:
/// `ServerEntry` derives `Serialize`, so without this impl `dump!(&entry)`
/// renders the whole serde tree and the transparent newtype serializes as
/// its inner string — `ServerAddress::dump` is never reached. The same
/// bypass already printed the **password** in clear past the hand-written
/// `Debug` above.
///
/// Any `Serialize` type transitively holding a `ServerAddress` needs its own
/// `Dump` impl. That is convention backed by per-container tests, not a
/// compiler guarantee; the redacting sink is the backstop.
impl dump::Dump for ServerEntry {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        let key = |k: &str| DumpValue::String(k.to_string());
        DumpValue::Map(vec![
            (key("id"), dump::from_serialize(&self.id)),
            (key("name"), dump::from_serialize(&self.name)),
            (key("server"), self.server.dump()),
            (key("server_port"), dump::from_serialize(&self.server_port)),
            (key("method"), dump::from_serialize(&self.method)),
            (key("password"), self.password.dump()),
            (key("plugin"), dump::from_serialize(&self.plugin)),
            (key("plugin_opts"), dump::from_serialize(&self.plugin_opts)),
            (key("validation"), dump::from_serialize(&self.validation)),
        ])
    }
}

/// Persisted state of the most recent test for a `ServerEntry`. The
/// `tested_at` timestamp is serialized as RFC3339 so the JS frontend can
/// parse it directly with `new Date(...)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationState {
    #[serde(with = "time::serde::rfc3339")]
    pub tested_at: OffsetDateTime,
    pub outcome: ServerTestOutcome,
}

impl ValidationState {
    /// What a test that ended just now found.
    pub fn tested_now(outcome: ServerTestOutcome) -> Self {
        Self {
            tested_at: OffsetDateTime::now_utc(),
            outcome,
        }
    }

    /// What a connect that reached the server just now makes of the `last` state. A latency that a test measured stays.
    pub fn after_connect(last: Option<&Self>) -> Self {
        let outcome = match last.map(|last| &last.outcome) {
            Some(reached @ ServerTestOutcome::Reachable { .. }) => reached.clone(),
            Some(_) | None => ServerTestOutcome::Reachable {
                latency_ms: LATENCY_VALIDATED_ON_CONNECT,
            },
        };
        Self::tested_now(outcome)
    }
}

// Validation ==========================================================================================================

/// Accepts the name of a plugin Hole ships.
///
/// The shape is checked first, so that a path such as `/usr/bin/evil` is not reported (and repeated) as an unknown
/// plugin.
pub fn check_plugin_name(name: &str) -> Result<(), PluginNameError> {
    if !is_valid_plugin_name(name) {
        return Err(PluginNameError::Malformed);
    }
    if !crate::plugin::is_known(name) {
        return Err(PluginNameError::NotBundled { name: name.to_string() });
    }
    Ok(())
}

/// Check whether a plugin name is a simple identifier (not a path).
///
/// Only allows ASCII alphanumerics, dots, underscores, and hyphens (`[a-zA-Z0-9._-]+`).
/// Rejects path separators, null bytes, spaces, shell metacharacters, and empty strings.
fn is_valid_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && !name.bytes().all(|b| b == b'.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod config_tests;
