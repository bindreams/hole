use crate::attempt_id::AttemptId;
use crate::config::{FilterRule, ServerEntry};
use crate::settings::{Revision, SettingsChange, SettingsView};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// On the answer to a start, a stop, an unblock or a change of Lockdown: the editions of the public status
/// ([`crate::edition::Edition`]), separated by commas, that a reader may still find and that may tell of the time before
/// the answer. One with another edition follows as soon as the bridge has read its state again and the system takes the
/// line: the bridge tries until it ends. Absent if there is no such edition, as where the bridge publishes no status.
pub const SUPERSEDED_HEADER: &str = "x-hole-superseded";

/// Typify-generated API types from `api/openapi.yaml` — `StatusResponse`,
/// `ErrorResponse`, `EmptyResponse`, and route constants.
#[allow(clippy::derivable_impls)]
mod api_generated {
    include!(concat!(env!("OUT_DIR"), "/api_generated.rs"));
}
pub use api_generated::*;

impl ConnectionState {
    /// Whether a session carries the machine's traffic.
    pub fn is_connected(self) -> bool {
        match self {
            ConnectionState::Stopped => false,
            ConnectionState::Connecting => false,
            ConnectionState::Reconnecting => false,
            ConnectionState::Connected => true,
            ConnectionState::Disconnecting => false,
        }
    }

    /// Whether the bridge is making or ending a session.
    pub fn is_under_way(self) -> bool {
        match self {
            ConnectionState::Stopped => false,
            ConnectionState::Connecting => true,
            ConnectionState::Reconnecting => true,
            ConnectionState::Connected => false,
            ConnectionState::Disconnecting => true,
        }
    }
}

impl CoverPresence {
    /// Wire-side mirror of `tun_engine::routing::CoverPresence::is_present`.
    ///
    /// The rule has to exist on this type too: `crates/hole` cannot depend on
    /// tun-engine, so the GUI cannot reach the bridge-side method, and the
    /// tray is exactly where getting it wrong hides a live kill switch behind
    /// a silent-green menu.
    pub fn is_present(self) -> bool {
        !matches!(self, CoverPresence::Absent)
    }

    /// What holds of this reading once a block may have come since.
    pub fn once_one_may_have_come(self) -> Self {
        match self {
            CoverPresence::Live => CoverPresence::Live,
            CoverPresence::Recorded => CoverPresence::Recorded,
            CoverPresence::Absent => CoverPresence::Indeterminate,
            CoverPresence::Indeterminate => CoverPresence::Indeterminate,
            CoverPresence::Unreachable => CoverPresence::Unreachable,
        }
    }

    /// What a confirmed Disconnect leaves of this reading, until the next Status. The success proves that every block
    /// the bridge could see is gone, not that it could see them all.
    pub fn after_disconnect(self) -> Self {
        match self {
            CoverPresence::Live => CoverPresence::Absent,
            CoverPresence::Recorded => CoverPresence::Absent,
            CoverPresence::Absent => CoverPresence::Absent,
            // Only a Windows query answers so. Success there takes a confirmed delete of every filter, or a later query
            // that answers `Absent`.
            CoverPresence::Indeterminate => CoverPresence::Absent,
            // A Mac bridge without root answers success without having been able to ask pf.
            CoverPresence::Unreachable => CoverPresence::Unreachable,
        }
    }
}

#[allow(clippy::derivable_impls)] // FilterMetrics is code-generated without Default
impl Default for FilterMetrics {
    fn default() -> Self {
        Self {
            total_connections: 0,
            proxied: 0,
            bypassed: 0,
            blocked: 0,
            sniffer_hits: 0,
            sniffer_misses: 0,
            active_udp_flows: 0,
            udp_drops_backpressure: 0,
        }
    }
}

// Types ===============================================================================================================

/// Client-side request enum. Used by the GUI client API and elevation flow
/// (base64 CLI serialization). Not part of the wire protocol — the client
/// maps variants to HTTP endpoints internally.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum BridgeRequest {
    /// Connect. Maps to `POST /v1/start`, whose body is `source`.
    ///
    /// Whether the start is auto-connect-covered is for the bridge alone to know. Do not add a field that carries
    /// that decision from the GUI.
    Start {
        source: SessionSource,
        /// Minted for this request (a UUID), and sent on the wire as the
        /// `X-Hole-Attempt-Id` header. A [`Stop`](Self::Stop) or an
        /// [`Unblock`](Self::Unblock) names the request by it. A struct field,
        /// not a client-side-only header, so it survives the elevation
        /// re-serialization path (`encode_request` / `write_request_file`).
        attempt_id: AttemptId,
    },
    /// Disconnect. Maps to `POST /v1/stop`.
    Stop {
        /// See [`StopRequest::supersedes`].
        #[serde(default)]
        supersedes: Vec<AttemptId>,
    },
    Status,
    Metrics,
    Diagnostics,
    TestServer {
        target: TestTarget,
    },
    /// Set the standing kill switch intent (last-writer-wins). Maps to `POST /v1/lockdown`.
    LockdownOn {
        /// As in [`Start`](Self::Start), and sent as the same header: it lets an [`Unblock`](Self::Unblock) name the
        /// request.
        attempt_id: AttemptId,
    },
    /// As [`LockdownOn`](Self::LockdownOn). It has no id: an Unblock turns Lockdown off itself.
    LockdownOff,
    /// Read the system-wide settings. Maps to `GET /v1/settings`.
    GetSettings,
    /// Make one change to the system-wide settings. Maps to `POST /v1/settings`.
    ChangeSettings(SettingsChange),
    /// Unconditionally clear every fail-closed cover no running session owns
    /// and turn the kill-switch intent off. Maps to `POST /v1/unblock` — the
    /// tray's escape from a cover stranded by an unclean exit.
    Unblock {
        /// See [`UnblockRequest::supersedes`].
        #[serde(default)]
        supersedes: Vec<AttemptId>,
    },
    /// Ask the running bridge to rebuild its socket's access list from the `hole` group as the account database
    /// holds it now. Maps to `POST /v1/refresh-access`. Takes nothing and sets nothing a client names; sent by
    /// `hole bridge grant-access` after it adds a user to the group.
    RefreshAccess,
    /// Apply a verified update via the service-manager cutover. Maps to
    /// `POST /v1/update-apply`. `consent`: REQUIRED true when the bridge expects no standing cover.
    ApplyUpdate {
        payload_path: PathBuf,
        /// See [`UpdateApplyRequest::target_version`].
        target_version: String,
        consent: bool,
        /// The release `SHA256SUMS` manifest text the GUI already fetched, so the
        /// privileged bridge can re-verify the payload offline (no network).
        sha256sums: String,
        /// The minisign signature over `sha256sums`.
        sha256sums_minisig: String,
        /// See [`UpdateApplyRequest::asset_name`].
        asset_name: String,
        /// macOS only: the GUI's `current_exe`-derived `.app` swap target. A
        /// HINT the bridge re-validates (the bundle there must be a genuine
        /// `com.hole.app`) — never a trust anchor. `None` on Windows.
        app_dest: Option<String>,
    },
}

/// The connection to the bridge that a request of the app goes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionKind {
    /// The one the app keeps. It carries one request at a time, so only what the bridge answers at once goes here.
    Shared,
    /// One of its own.
    Own,
}

/// The requests the app sends as they come. A `Start`, a `Stop`, a change of Lockdown or an `Unblock` has a
/// sender of its own, and is not one of these.
#[derive(Debug, Clone, PartialEq)]
pub enum PlainRequest {
    Status,
    Metrics,
    Diagnostics,
    /// See [`BridgeRequest::TestServer`].
    TestServer {
        target: TestTarget,
    },
    GetSettings,
    ChangeSettings(SettingsChange),
    /// See [`BridgeRequest::ApplyUpdate`].
    ApplyUpdate {
        payload_path: PathBuf,
        target_version: String,
        consent: bool,
        sha256sums: String,
        sha256sums_minisig: String,
        asset_name: String,
        app_dest: Option<String>,
    },
}

impl PlainRequest {
    pub fn connection(&self) -> ConnectionKind {
        match self {
            Self::Status => ConnectionKind::Shared,
            Self::Metrics => ConnectionKind::Shared,
            Self::Diagnostics => ConnectionKind::Shared,
            Self::TestServer { .. } => ConnectionKind::Own,
            Self::GetSettings => ConnectionKind::Own,
            Self::ChangeSettings(_) => ConnectionKind::Own,
            Self::ApplyUpdate { .. } => ConnectionKind::Own,
        }
    }
}

impl From<PlainRequest> for BridgeRequest {
    fn from(request: PlainRequest) -> Self {
        match request {
            PlainRequest::Status => Self::Status,
            PlainRequest::Metrics => Self::Metrics,
            PlainRequest::Diagnostics => Self::Diagnostics,
            PlainRequest::TestServer { target } => Self::TestServer { target },
            PlainRequest::GetSettings => Self::GetSettings,
            PlainRequest::ChangeSettings(change) => Self::ChangeSettings(change),
            PlainRequest::ApplyUpdate {
                payload_path,
                target_version,
                consent,
                sha256sums,
                sha256sums_minisig,
                asset_name,
                app_dest,
            } => Self::ApplyUpdate {
                payload_path,
                target_version,
                consent,
                sha256sums,
                sha256sums_minisig,
                asset_name,
                app_dest,
            },
        }
    }
}

/// The top of the same ladder, and the last rung: this is what the elevation
/// flow serializes whole. `BridgeRequest` derives `Serialize` and reaches a
/// [`ServerEntry`] through three of its variants, so without this impl
/// `dump!(&request)` renders the serde tree, the two transparent newtypes
/// come out as their inner strings, and neither
/// [`ProxyConfig`]'s nor [`ServerEntry`]'s `Dump` is ever reached.
///
/// Exhaustive, no `_` arm: a new variant states whether it carries a secret
/// instead of inheriting the answer chosen for its neighbours.
impl dump::Dump for BridgeRequest {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        let field = |k: &str, v: DumpValue| (DumpValue::String(k.to_string()), v);
        let variant = |name: &str, body: Vec<(DumpValue, DumpValue)>| {
            DumpValue::Map(vec![(DumpValue::String(name.to_string()), DumpValue::Map(body))])
        };
        match self {
            BridgeRequest::Start { source, attempt_id } => variant(
                "Start",
                vec![
                    field("source", source.dump()),
                    field("attempt_id", dump::from_serialize(attempt_id)),
                ],
            ),
            BridgeRequest::TestServer { target } => variant("TestServer", vec![field("target", target.dump())]),
            BridgeRequest::ChangeSettings(change) => {
                DumpValue::Map(vec![(DumpValue::String("ChangeSettings".to_string()), change.dump())])
            }
            // No `ServerEntry` anywhere in these, so the derived `Serialize`
            // tree is the whole rendering. Narrowly a *secret* claim, not a
            // PII one: `ApplyUpdate` renders `payload_path` / `app_dest`
            // verbatim, which are filesystem paths — the same treatment they
            // already get elsewhere in `gui.log`.
            BridgeRequest::Stop { .. }
            | BridgeRequest::Status
            | BridgeRequest::Metrics
            | BridgeRequest::Diagnostics
            | BridgeRequest::LockdownOn { .. }
            | BridgeRequest::LockdownOff
            | BridgeRequest::GetSettings
            | BridgeRequest::Unblock { .. }
            | BridgeRequest::RefreshAccess
            | BridgeRequest::ApplyUpdate { .. } => dump::from_serialize(self),
        }
    }
}

/// Host-free censorship toast text shown when the reachability probe finds the
/// network is resetting/dropping the server handshake. The canonical source of
/// this sentence.
pub const NETWORK_BLOCKED_MESSAGE: &str = "The network is blocking the connection to this server — the handshake was \
     reset or got no response. This usually means a firewall or censorship; \
     try a different server.";

/// Shown when no configured resolver is in reach because each needs IPv6. True of a computer where IPv6 is off and of
/// one whose network has none.
pub const ONLY_IPV6_RESOLVERS_MESSAGE: &str = "Hole cannot use your DNS resolvers: they all have IPv6 addresses, and \
     this computer has no IPv6 connection. In Settings, under DNS forwarder, add an IPv4 address to Resolver IPs, or \
     choose another Resolver.";

/// Shown when the connection is up and its target was not stored.
pub const TARGET_NOT_RECORDED_MESSAGE: &str =
    "Hole could not record this connection. After a restart it may do what it did before.";

/// Shown when a start is refused because Hole is exiting.
pub const EXITING_MESSAGE: &str = "Hole is exiting.";

/// Shown when a start is refused because Hole already tries to connect again by itself.
pub const RECONNECTING_MESSAGE: &str = "Hole is reconnecting. Disconnect first.";

/// The 500 body of `POST /v1/start`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FailedStart {
    #[serde(flatten)]
    pub error: StartError,
    /// Whether the bridge, as it answers, tries by itself to make a connection: it is [`ConnectionState::Reconnecting`].
    pub tried_again: bool,
}

/// Typed outcome of a failed `POST /v1/start`. The concurrent-start
/// rejection is a `ClientError::ConcurrentStart`, not a variant here, so `Failed`
/// is always a genuine `ProxyError`. A connection is up after `AlreadyRunning` and
/// `TargetNotRecorded`, and after no other.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StartError {
    /// An Unblock or a Disconnect took this attempt back, or the end of the bridge interrupted it.
    Cancelled,
    /// The proxy was already running — idempotent success GUI-side.
    AlreadyRunning,
    /// Hole tries to connect again by itself: Disconnect before connecting to something else.
    Reconnecting,
    /// The network reset/dropped the server handshake (DPI / censorship).
    NetworkBlocked,
    /// Hole is exiting: the bridge took on no start.
    Exiting,
    /// The system-wide settings name no server to connect to.
    NoServerSelected,
    /// The bridge cannot read the system-wide settings.
    SettingsUnreadable,
    /// The bridge cannot use the system-wide settings yet.
    UpdateUnfinished(UnfinishedUpdate),
    /// The connection is up, but the bridge could not record that it is wanted: its next start goes by the record from
    /// before.
    TargetNotRecorded,
    /// Any other `ProxyError`. `message` is the system-authored, PII-free reason.
    Failed { message: String },
}

impl StartError {
    /// The answer of a bridge that tries nothing by itself.
    pub fn not_tried_again(self) -> FailedStart {
        FailedStart {
            error: self,
            tried_again: false,
        }
    }
}

/// The bridge brings its files to the form its release uses when it starts, and could not do that with one of them.
/// Until a later start finishes it, the system-wide settings are neither used nor changed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnfinishedUpdate {
    /// The file's name in the bridge's state folder.
    pub file: String,
    pub problem: FileProblem,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileProblem {
    NotRead,
    NotStored,
    /// Something else has the file's name, such as a folder.
    NotAFile,
}

impl FileProblem {
    /// The problem `file` has, as a clause for a person.
    pub fn with(self, file: &str) -> String {
        match self {
            FileProblem::NotRead => format!("{file} could not be read"),
            FileProblem::NotStored => format!("{file} could not be saved"),
            FileProblem::NotAFile => format!("{file} is not a file"),
        }
    }
}

impl UnfinishedUpdate {
    /// What a person is told, wherever they meet it.
    pub fn message(&self) -> String {
        let cause = self.problem.with(&self.file);
        format!(
            "Hole could not finish updating its settings: {cause}. Restart the computer. If this stays, see \
             Troubleshooting."
        )
    }
}

/// Why the bridge does not take on what it was asked.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The bridge is exiting, or already ending.
    Exiting,
    /// An update is under way.
    Updating,
}

impl Refusal {
    /// The reason as the `message` of an [`ErrorResponse`].
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Exiting => "Hole is exiting",
            Refusal::Updating => "Hole is updating",
        }
    }
}

/// What a Disconnect could not undo. The sentence for a person is written where it is shown.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Leftover {
    /// The record that Hole is meant to be disconnected was not saved.
    Target,
    /// A record of installed routes is still there.
    Routes,
    /// The record of installed routes cannot be read, so whether any is still there is not known.
    RoutesUnknown,
    /// A block is still in force.
    Cover,
    /// The block could not be lifted for certain, and whether one is in force could not be found out.
    CoverUnknown,
}

impl Leftover {
    /// Whether the network may still be blocked.
    pub fn may_block(self) -> bool {
        match self {
            Self::Target => false,
            Self::Routes => false,
            Self::RoutesUnknown => false,
            Self::Cover => true,
            Self::CoverUnknown => true,
        }
    }
}

/// Why a `POST /v1/stop` did not undo everything (the 500 body).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StopError {
    /// The connection has ended, and `left` stayed.
    Incomplete { left: Vec<Leftover> },
    /// The disconnect did not run to its end. `message` is the system-authored, PII-free reason.
    Failed { message: String },
}

/// The body of a 409 on `POST /v1/attach`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Refused {
    pub reason: Refusal,
    /// The process that refused: a client that waits for the next bridge waits for this one to end.
    pub bridge: cosca::identity::ProcessIdRecord,
}

/// The first line of an attachment's stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Hello {
    /// The process the client is talking to.
    pub bridge: cosca::identity::ProcessIdRecord,
}

/// Client-side response enum. Used by the GUI client API and elevation flow.
/// Not part of the wire protocol — the client maps HTTP responses back to
/// these variants internally.
///
/// Error channels split by operation: `Start` failures are the typed
/// [`StartFailed`](BridgeResponse::StartFailed), `Stop` failures the typed
/// [`StopFailed`](BridgeResponse::StopFailed); every other operation uses
/// the stringly `Error { message }`.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub enum BridgeResponse {
    Ack,
    Status {
        state: ConnectionState,
        uptime_secs: u64,
        error: Option<String>,
        /// Whether the bridge can still connect by itself: it has yet to find out if "On system startup" applies now.
        startup_choice_pending: bool,
        invalid_filters: Vec<InvalidFilter>,
        udp_proxy_available: bool,
        ipv6_bypass_available: bool,
        lockdown_enabled: bool,
        /// Whether the bridge expects a standing lockdown cover to hold the host. Its consent gate goes by this, so a
        /// client asks for consent by it; `lockdown_enabled` is what to show.
        standing_cover_expected: bool,
        /// What the bridge measured about a standing lockdown cover on the
        /// host, as opposed to whether this process owns one.
        cover_presence: CoverPresence,
        /// Whether a cover that `cover_presence` does not measure may still block: the bridge could not confirm its
        /// release.
        release_unconfirmed: bool,
        /// Whether a covered start failed and left the host fail-closed (blocked,
        /// not leaked) while not running. Drives the GUI's distinct blocked state
        /// (Retry / Disconnect).
        blocked_until_connected: bool,
        /// A client holding another revision reads the settings again.
        settings_revision: Revision,
        /// What the service had to do to its own folders when it started.
        folder_repair: FolderRepair,
    },
    Error {
        message: String,
    },
    /// Typed `POST /v1/start` failure.
    StartFailed(FailedStart),
    /// Typed `POST /v1/stop` failure. See [`StopError`].
    StopFailed(StopError),
    Metrics {
        bytes_in: u64,
        bytes_out: u64,
        speed_in_bps: u64,
        speed_out_bps: u64,
        uptime_secs: u64,
        filter: Option<FilterMetrics>,
    },
    Diagnostics {
        app: String,
        bridge: String,
        network: String,
        vpn_server: String,
        internet: String,
    },
    TestServerResult {
        outcome: ServerTestOutcome,
    },
    /// The settings as they are, or as a change left them.
    Settings(SettingsView),
}

/// [`Settings`](BridgeResponse::Settings) holds server addresses, which the derived `Serialize` writes in clear.
impl dump::Dump for BridgeResponse {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        match self {
            BridgeResponse::Settings(view) => {
                DumpValue::Map(vec![(DumpValue::String("Settings".to_string()), view.dump())])
            }
            // None of these has a field for a server's address or password.
            BridgeResponse::Ack
            | BridgeResponse::Status { .. }
            | BridgeResponse::Error { .. }
            | BridgeResponse::StartFailed(_)
            | BridgeResponse::StopFailed(_)
            | BridgeResponse::Metrics { .. }
            | BridgeResponse::Diagnostics { .. }
            | BridgeResponse::TestServerResult { .. } => dump::from_serialize(self),
        }
    }
}

/// Which parts of the network stack the bridge should install when starting
/// a proxy.
///
/// Per-request on `ProxyConfig` so the client can choose at start time. The
/// GUI currently always uses [`TunnelMode::Full`]; [`TunnelMode::SocksOnly`]
/// is exposed for advanced users (browser-only SOCKS5 usage), future
/// containerized deployments where routing is managed externally, and tests
/// that need to exercise the real bridge binary without elevation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    /// TUN adapter + SOCKS5 listener + split host routes. Requires
    /// elevation (admin on Windows, root on macOS). Production default.
    #[default]
    Full,
    /// SOCKS5 listener only. No TUN adapter is created; no host routes
    /// are installed; no DNS resolution or gateway detection is performed.
    /// Works without elevation. Clients must configure their own
    /// SOCKS5-aware traffic routing (browser proxy setting, curl --socks5,
    /// container netns, etc.).
    SocksOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyConfig {
    pub server: ServerEntry,
    pub local_port: u16,
    /// Defaults to [`TunnelMode::Full`] when absent, so a client that doesn't
    /// send this field keeps the full-tunnel behavior.
    #[serde(default)]
    pub tunnel_mode: TunnelMode,
    /// Filter rules applied by the bridge dispatcher. Defaults to empty
    /// (no filtering — all captured traffic proxied).
    #[serde(default)]
    pub filters: Vec<FilterRule>,
    /// Built-in DNS forwarder configuration. Defaults to
    /// `DnsConfig::default()`. Older clients that don't send this field get
    /// the default, which silently enables the forwarder on upgrade.
    #[serde(default)]
    pub dns: crate::config::DnsConfig,
    /// Whether to bind a user-facing SOCKS5 listener on
    /// `127.0.0.1:{local_port}`. Defaults to `true` so older clients that
    /// omit the field keep their existing behaviour. In
    /// `tunnel_mode == Full`, `false` is only valid together with
    /// `proxy_http == false` — the pure-VPN start, where the TUN
    /// data plane binds an internal SOCKS5 instance on an ephemeral
    /// loopback port and nothing listens on `local_port`; `false` with
    /// `proxy_http == true` is rejected (`TunnelRequiresSocks5`).
    #[serde(default = "proxy_config_defaults::proxy_socks5")]
    pub proxy_socks5: bool,
    /// Whether to bind an HTTP CONNECT listener on
    /// `127.0.0.1:{local_port_http}`. Defaults to `false`. HTTP CONNECT is
    /// TCP-only (RFC 7231 §4.3.6); UDP flows still require SOCKS5 UDP
    /// ASSOCIATE.
    #[serde(default)]
    pub proxy_http: bool,
    /// Port for the HTTP CONNECT listener when `proxy_http` is enabled.
    /// Defaults to the same value as the GUI's `local_port_http` setting.
    /// Must differ from `local_port` when both listeners are enabled
    /// (enforced at bridge start).
    #[serde(default = "proxy_config_defaults::local_port_http")]
    pub local_port_http: u16,
    /// Enable per-TCP-connection plugin tap diagnostics in `bridge.log`.
    /// Defaults to `false`. When `true`, the bridge wraps the plugin
    /// chain in `garter::TapPlugin` so per-connection
    /// `bytes_to_plugin` / `bytes_from_plugin` / `ttfb_ms` / `close_kind`
    /// land in the log. Sourced from
    /// [`crate::settings::SystemSettings::diagnostic_plugin_tap`]; the bridge
    /// can also be opted in via the `HOLE_BRIDGE_PLUGIN_TAP=1` env var
    /// (dev-shell only — env vars don't survive into SCM/launchd). The
    /// config flag exists so service-mode reproductions have a knob the
    /// env var can't reach.
    #[serde(default)]
    pub diagnostic_plugin_tap: bool,
}

/// Where a session's config comes from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SessionSource {
    /// The system-wide settings, as they are at each connect.
    Settings,
    /// This config, whatever the settings are.
    Explicit(Box<ProxyConfig>),
}

/// `Serialize` is derived and writes the server's address and password in clear.
impl dump::Dump for SessionSource {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        match self {
            SessionSource::Settings => DumpValue::String("settings".to_string()),
            SessionSource::Explicit(config) => {
                DumpValue::Map(vec![(DumpValue::String("explicit".to_string()), config.dump())])
            }
        }
    }
}

/// Same ladder trap as [`crate::config::ServerEntry`]'s, one level up:
/// `ProxyConfig` derives `Serialize` and holds a `ServerEntry`, so without
/// this impl `dump!(&config)` renders the address and the password in clear.
impl dump::Dump for ProxyConfig {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        let key = |k: &str| DumpValue::String(k.to_string());
        DumpValue::Map(vec![
            (key("server"), self.server.dump()),
            (key("local_port"), dump::from_serialize(&self.local_port)),
            (key("tunnel_mode"), dump::from_serialize(&self.tunnel_mode)),
            (key("filters"), dump::from_serialize(&self.filters)),
            (key("dns"), dump::from_serialize(&self.dns)),
            (key("proxy_socks5"), dump::from_serialize(&self.proxy_socks5)),
            (key("proxy_http"), dump::from_serialize(&self.proxy_http)),
            (key("local_port_http"), dump::from_serialize(&self.local_port_http)),
            (
                key("diagnostic_plugin_tap"),
                dump::from_serialize(&self.diagnostic_plugin_tap),
            ),
        ])
    }
}

mod proxy_config_defaults {
    pub(super) fn proxy_socks5() -> bool {
        true
    }
    pub(super) fn local_port_http() -> u16 {
        4074
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            server: crate::config::ServerEntry::default_placeholder(),
            local_port: 4073,
            tunnel_mode: TunnelMode::default(),
            filters: Vec::new(),
            dns: crate::config::DnsConfig::default(),
            proxy_socks5: true,
            proxy_http: false,
            local_port_http: 4074,
            diagnostic_plugin_tap: false,
        }
    }
}

// Server test outcome =================================================================================================

/// Outcome of a one-shot per-server test (see `crates/bridge/src/server_test.rs`).
///
/// Hand-written, NOT generated from `openapi.yaml`. The OpenAPI spec contains
/// only a documentation-only stub for `TestTarget`/`TestServerResponse`
/// because typify's discriminated-union support for unit variants is awkward
/// and the type is referenced from both `protocol.rs` and `config.rs`
/// (`ValidationState`), which would create a circular generation dependency.
///
/// Granularity ceiling: the shadowsocks protocol does not let a client
/// distinguish "wrong cipher" from "wrong password" from "v2ray-plugin
/// handshake rejected at the server side". All three collapse into
/// `TunnelHandshakeFailed`. The orthogonal "the network reset/dropped the
/// transport before any handshake" axis is separable out-of-band via the
/// reachability probe (`NetworkBlocked`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerTestOutcome {
    /// All phases succeeded. `latency_ms` is the wall-clock test duration,
    /// clamped to `>= 1` so it can never collide with the
    /// `LATENCY_VALIDATED_ON_CONNECT` sentinel.
    Reachable { latency_ms: u64 },
    /// Pre-flight `tokio::net::lookup_host` failed (only when `entry.server`
    /// is a domain name).
    DnsFailed,
    /// The name was not looked up: every resolver has an IPv6 address, and the
    /// computer is connected by IPv4 alone
    /// ([`ONLY_IPV6_RESOLVERS_MESSAGE`]).
    OnlyIpv6Resolvers,
    /// Pre-flight TCP connect to `entry.server:entry.server_port` got
    /// `ConnectionRefused`.
    TcpRefused,
    /// Pre-flight TCP connect timed out.
    TcpTimeout,
    /// `Plugin::start` returned `Err`, OR `wait_started` returned `false`,
    /// OR the plugin process exited within the wait window. The string
    /// carries the underlying error message.
    PluginStartFailed { detail: String },
    /// Pre-flight passed and `ProxyClientStream::connect` succeeded, but the
    /// shadowsocks server stopped responding without ever closing the stream.
    /// On the rust shadowsocks server with v1 AEAD ciphers, this is the
    /// canonical anti-probing behavior on AEAD decryption failure: the
    /// server enters `ignore_until_end` and silently drains forever. Catches
    /// wrong password, wrong cipher, and v2ray-plugin handshake rejected at
    /// the server side, indistinguishably.
    TunnelHandshakeFailed,
    /// Pre-flight reached the server at TCP but the network reset/dropped the
    /// transport handshake (e.g. DPI range-blocking). Out-of-band signal
    /// produced by the reachability probe; distinct from `TunnelHandshakeFailed`
    /// (credentials/config).
    NetworkBlocked,
    /// Tunnel established (server decrypted credentials successfully) but
    /// the upstream sentinel was unreachable through the tunnel. The
    /// shadowsocks server tried to forward our request and either could not
    /// connect to the sentinel or saw the upstream close immediately,
    /// causing it to close our tunnel side cleanly (EOF on the client).
    ServerCannotReachInternet,
    /// Bytes flowed back from the sentinel but did not start with the
    /// ASCII bytes "HTTP". `detail` carries the hex of the first bytes of the
    /// reply, for diagnostics.
    SentinelMismatch { detail: String },
    /// Bug in the test runner; should not normally happen. `detail` carries
    /// the underlying message.
    InternalError { detail: String },
}

/// Sentinel value of `latency_ms` meaning "validated by a successful proxy
/// start, not by an explicit test run".
///
/// The bridge test runner clamps real latencies to `>= 1` so it can never
/// produce this value organically. The bridge writes it when a connect from the
/// system-wide settings succeeds.
pub const LATENCY_VALIDATED_ON_CONNECT: u64 = 0;

// Test-server request/response (hand-written; OpenAPI has stub schemas only)

/// The server a test is of, and the body of `POST /v1/test-server`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TestTarget {
    /// The server `id` of the system-wide settings, with their DNS resolver. The bridge keeps the result with the
    /// server.
    Stored { id: String },
    /// A server from elsewhere. The result is only answered.
    Explicit {
        entry: Box<ServerEntry>,
        /// Resolves the server's hostname, over private DoH (never the OS resolver).
        dns: crate::config::DnsConfig,
    },
}

/// Same ladder trap as [`ProxyConfig`]'s: this holds a [`ServerEntry`].
impl dump::Dump for TestTarget {
    fn dump(&self) -> dump::DumpValue {
        use dump::DumpValue;
        let key = |k: &str| DumpValue::String(k.to_string());
        match self {
            TestTarget::Stored { id: _ } => dump::from_serialize(self),
            TestTarget::Explicit { entry, dns } => DumpValue::Map(vec![(
                key("explicit"),
                DumpValue::Map(vec![
                    (key("entry"), entry.dump()),
                    (key("dns"), dump::from_serialize(dns)),
                ]),
            )]),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TestServerResponse {
    pub outcome: ServerTestOutcome,
}

/// Body of `POST /v1/lockdown`: the absolute lockdown intent to set
/// (last-writer-wins). Hand-written, not generated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockdownRequest {
    pub enabled: bool,
}

/// Body of `POST /v1/stop`. A client may send none. Hand-written, not generated.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopRequest {
    /// The attempt ids of the starts that the person took back with this Disconnect and that the client has no answer for.
    /// The bridge refuses such a start if it comes after the Disconnect.
    #[serde(default)]
    pub supersedes: Vec<AttemptId>,
}

/// Body of `POST /v1/unblock`. A client may send none. Hand-written, not generated.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnblockRequest {
    /// The attempt ids of the requests the person made before this Unblock and that the client has no answer for. The
    /// bridge refuses such a request if it comes after the Unblock, and cancels a start that is under way.
    #[serde(default)]
    pub supersedes: Vec<AttemptId>,
}

impl From<UnblockRequest> for BridgeRequest {
    fn from(UnblockRequest { supersedes }: UnblockRequest) -> Self {
        Self::Unblock { supersedes }
    }
}

/// Wire body for `POST /v1/update-apply`. Hand-written (the openapi schema is
/// doc-only). `payload_path` is the GUI's already-downloaded+verified MSI/DMG;
/// the bridge re-verifies it offline against the supplied manifest + signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateApplyRequest {
    pub payload_path: String,
    /// Ignored: the bridge takes the version from `asset_name`. An app sends it because the bridge of 0.7.2 and earlier
    /// refuses a request without it.
    #[serde(default)]
    pub target_version: String,
    pub consent: bool,
    /// The release `SHA256SUMS` manifest text (for offline re-verification).
    pub sha256sums: String,
    /// The minisign signature over `sha256sums`.
    pub sha256sums_minisig: String,
    /// The payload's filename in `sha256sums`. The bridge takes the update's version and platform from it, and refuses
    /// what is not newer than itself or not for its platform
    /// ([`UpdateAsset::installable`](crate::update_asset::UpdateAsset::installable)).
    pub asset_name: String,
    /// macOS only: the GUI's `current_exe`-derived `.app` swap target. A HINT the
    /// bridge re-validates against `CFBundleIdentifier == com.hole.app` — never a
    /// trust anchor. `None` on Windows (the SCM install dir is canonical there).
    pub app_dest: Option<String>,
}

// Constants ===========================================================================================================

/// Default bridge socket path.
pub fn default_bridge_socket_path() -> PathBuf {
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/var/run/hole-bridge.sock")
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join("hole")
            .join("hole-bridge.sock")
    }
}

/// Actionable instructions shown when a client is denied access to the bridge.
/// Both platform instructions are always printed regardless of the current OS.
pub const PERMISSION_DENIED_HELP: &str = "\
error: permission denied — you are not authorized to control the Hole bridge.

How to fix:

  macOS:
    sudo dseditgroup -o edit -a $(whoami) -t user hole
    Then log out and back in for the change to take effect.
    Or prefix your command with: sudo

  Windows:
    net localgroup hole %USERNAME% /add
    Then log out and back in for the change to take effect.
    Or run your terminal as Administrator.
";

#[cfg(test)]
#[path = "protocol_tests.rs"]
mod protocol_tests;
