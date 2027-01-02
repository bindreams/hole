// Shared type definitions for the Hole Dashboard UI.

/// Result of a one-shot test run against a `Server`. Mirrors the Rust
/// `ServerTestOutcome` enum in `crates/common/src/protocol.rs`.
export type ServerTestOutcome =
  | { kind: "reachable"; latency_ms: number }
  | { kind: "dns_failed" }
  | { kind: "only_ipv6_resolvers" }
  | { kind: "tcp_refused" }
  | { kind: "tcp_timeout" }
  | { kind: "plugin_start_failed"; detail: string }
  | { kind: "tunnel_handshake_failed" }
  | { kind: "network_blocked" }
  | { kind: "server_cannot_reach_internet" }
  | { kind: "sentinel_mismatch"; detail: string }
  | { kind: "internal_error"; detail: string };

/// Persisted result of the most recent server test. `tested_at` is an
/// RFC3339 string serialized from `time::OffsetDateTime` on the Rust side
/// and parses cleanly into JS `Date`.
export interface ValidationState {
  tested_at: string;
  outcome: ServerTestOutcome;
}

/// A server as the bridge shows it: whether it has a password, not which. Mirrors the Rust `ServerView` in
/// `crates/common/src/settings.rs`.
export interface Server {
  id: string;
  name: string;
  server: string;
  server_port: number;
  method: string;
  has_password: boolean;
  plugin: string | null;
  plugin_opts: string | null;
  validation: ValidationState | null;
}

export interface FilterRule {
  address: string;
  matching: "exactly" | "with_subdomains" | "wildcard" | "subnet";
  action: "proxy" | "bypass" | "block";
}

/// Result of evaluating the Test box input through the bridge filter engine.
/// Mirrors the Rust `FilterEvaluation` in `crates/hole/src/commands.rs`.
export interface FilterEvaluation {
  action: "proxy" | "bypass" | "block";
  /// Index of the matched rule among those that were sent; null when none
  /// matched, which the default rule stands for.
  rule_index: number | null;
  matched_address: string | null;
}

/// DNS upstream transport. Mirrors the Rust `DnsProtocol` enum in
/// `crates/common/src/config.rs`. Values are snake_case to match the
/// serde representation on the wire.
export type DnsProtocol = "plain_udp" | "plain_tcp" | "tls" | "https";

/// Built-in DNS forwarder configuration. Mirrors the Rust `DnsConfig`
/// struct in `crates/common/src/config.rs`. The bridge reads it at proxy start.
export interface DnsConfig {
  enabled: boolean;
  servers: string[];
  protocol: DnsProtocol;
  /// Fail-open opt-out for the always-on DoH bootstrap resolve. Mirrors the
  /// Rust `DnsConfig.allow_insecure_bootstrap`.
  allow_insecure_bootstrap: boolean;
}

/// A filter rule as the bridge stores it. `id` names it wherever it moves.
export interface StoredRule {
  id: string;
  rule: FilterRule;
}

export type StartupBehavior = "do_not_connect" | "restore_last_state" | "always_connect";

/// The settings every account on the machine shares. Mirrors the Rust `SystemSettings<ServerView>` in
/// `crates/common/src/settings.rs`.
export interface SystemSettings {
  servers: Server[];
  selected_server: string | null;
  local_port: number;
  local_port_http: number;
  proxy_server_enabled: boolean;
  proxy_socks5: boolean;
  proxy_http: boolean;
  filters: StoredRule[];
  dns: DnsConfig;
  on_startup: StartupBehavior;
  diagnostic_plugin_tap: boolean;
}

/// The answer of `get_settings`. Mirrors the Rust `ShownSettings` in `crates/hole/src/commands.rs`.
export type ShownSettings =
  | { kind: "read"; settings: SystemSettings; notice: string | null }
  | { kind: "defaults"; settings: SystemSettings; notice: string }
  | { kind: "none"; notice: string };

/// One change to the settings, as one control makes it. Mirrors those variants of the Rust `SettingsChange` in
/// `crates/common/src/settings.rs` that have a control here.
export type SettingsChange =
  | { delete_server: { id: string } }
  | { select_server: { id: string } }
  | { add_rule: StoredRule }
  | { set_rule_address: { id: string; value: string } }
  | { set_rule_matching: { id: string; value: FilterRule["matching"] } }
  | { set_rule_action: { id: string; value: FilterRule["action"] } }
  | { move_rule: { id: string; before: string | null } }
  | { delete_rule: { id: string } }
  | { set_local_port: number }
  | { set_local_port_http: number }
  | { set_proxy_server_enabled: boolean }
  | { set_proxy_socks5: boolean }
  | { set_proxy_http: boolean }
  | { set_dns_enabled: boolean }
  | { set_dns_servers: string[] }
  | { set_dns_protocol: DnsProtocol }
  | { set_dns_allow_insecure_bootstrap: boolean }
  | { set_on_startup: StartupBehavior };

/// How a change that the page handed to the app has ended.
export type ChangeAnswer =
  | { kind: "kept" }
  /// An exit took it back before it was carried out. The app tells of it, if it stays.
  | { kind: "taken_back" }
  | ({ kind: "failed" } & PageFailure);

/// A failure for the page to show. It then confirms the `id` with `failure_shown`: until it has, the app shows the failure
/// in a message if the page goes. `null` if there is nothing to confirm.
export interface PageFailure {
  text: string;
  id: number | null;
}

export type Theme = "light" | "dark" | "system";

/// This account's own settings. The answer of `get_user_config`.
export interface UserConfig {
  theme: Theme;
}

/// A filter rule of the running session that the bridge could not use. Mirrors the Rust `InvalidFilter`, generated from
/// `crates/common/api/openapi.yaml`.
export interface InvalidFilter {
  rule: FilterRule;
  error: string;
}

/// What the tray and every dashboard show of the connection. Mirrors `ShownConnection` in `crates/hole/src/state.rs`.
export type ConnectionState =
  | "stopped"
  | "connecting"
  | "reconnecting"
  | "connected"
  | "disconnecting"
  | "connect_failed"
  | "disconnect_failed"
  /// The bridge has fallen silent, and last told of a connection, or of one that it was making or ending.
  | "silent"
  /// The app has started, and nothing is known of the bridge yet.
  | "checking";

/// What the app says of the connection. Mirrors the JSON of `ProxySnapshot` in `crates/hole/src/state.rs`.
export type Snapshot = SnapshotOfAnyState & NamedState;

/// The state, and the text that names a bridge that did not answer: `null` when it answered.
export type NamedState =
  | { state: Unheard; bridge_notice: string }
  | { state: Exclude<ConnectionState, Unheard>; bridge_notice: string | null };

/// The states that only a bridge that did not answer has.
type Unheard = "silent" | "checking";

interface SnapshotOfAnyState {
  /// Grows with each change.
  seq: number;
  /// Whether the bridge answers this account. `bridge_notice` is also `null` for an account that the bridge refuses, if
  /// the service has published the state. Nothing that only an answer tells is known then.
  bridge_answers: boolean;
  /// Why no connection runs, if nobody asked for that. Kept until the next connection.
  breakdown: Breakdown | null;
  /// Whether a Disconnect lifts a block that the bridge told of. A block that the bridge could not rule out counts.
  disconnect_lifts_block: boolean;
  /// Whether a connection may still run while the state shows none.
  may_still_run: boolean;
}

export interface Breakdown {
  /// The number of the snapshot it came with.
  seq: number;
  /// It holds no path.
  reason: string;
}

/// The answer of `get_proxy_status`.
export type ProxyStatus = Snapshot & StatusDetails;

interface StatusDetails {
  uptime_secs: number;
  /// Filter rules the bridge rejected and is NOT enforcing. `null` when the
  /// bridge could not vouch this poll (a non-Status arm); the UI keeps the
  /// last-known list in that case.
  invalid_filters: InvalidFilter[] | null;
  /// `null` when the bridge could not vouch for the capability (a non-Status
  /// poll arm); the UI keeps the last-known value in that case.
  udp_proxy_available: boolean | null;
  ipv6_bypass_available: boolean | null;
  /// What the service had to do to its own folders when it started. `null` when the bridge could not vouch for it; the UI
  /// keeps the last-known value in that case.
  folder_repair: FolderRepair | null;
}

/// `FolderRepair` in `crates/common/api/openapi.yaml`.
export type FolderRepair = "none" | "permissions" | "link_removed" | "log_folder_unusable";

export interface Metrics {
  bytes_in: number;
  bytes_out: number;
  speed_in_bps: number;
  speed_out_bps: number;
  uptime_secs: number;
}

export interface PublicIpData {
  ip: string;
  country_code: string;
}

export interface DiagnosticsData {
  app: string;
  bridge: string;
  network: string;
  vpn_server: string;
  internet: string;
  [key: string]: string;
}

/**
 * Payload of the `servers-imported` event. Matches
 * `crates/hole/src/import_dialog.rs::ImportOutcome`; `failed` counts files
 * the user has already been shown a dialog for.
 */
export interface ImportOutcome {
  /** The ids of the imported servers. */
  appended: string[];
  failed: number;
}
