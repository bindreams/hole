// Tauri IPC commands (frontend ↔ Rust).

use crate::bridge_client::ClientError;
use crate::state::AppState;
use hole_bridge::filter::{decide_test, RuleSet, TestInput};
use hole_common::config::{AppConfig, FilterAction, FilterRule, PluginNameError, ServerEntry, ValidationState};
use hole_common::import;
use hole_common::protocol::{
    BridgeResponse, PlainRequest, ProxyConfig, ServerTestOutcome, LATENCY_VALIDATED_ON_CONNECT,
};
use serde::Serialize;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use tauri::{Emitter, State};
use time::OffsetDateTime;
use tracing::{debug, info, warn};

const MAX_IMPORT_FILE_SIZE: u64 = 10 * 1024 * 1024;

// ImportFailure =======================================================================================================

/// Why an import failed, in the categories the user needs told apart.
/// `import_dialog::describe_failure` turns one into the dialog text; the
/// `match` there is exhaustive, so a variant added here cannot quietly go
/// unworded.
#[derive(Debug, Clone)]
pub enum ImportFailure {
    /// File-system layer: not found / not accessible / not a regular
    /// file / wrong extension / too large to import. The `detail` is
    /// pre-scrubbed of paths and safe to show verbatim.
    FileError { detail: String },
    /// JSON syntax error. No detail — `serde_json` parse errors echo
    /// fragments of file content, which we never surface to the user
    /// (the file might contain credentials). The full underlying error
    /// is logged via `warn!` for diagnosis.
    CorruptedJson,
    /// JSON parsed but required Shadowsocks fields are missing.
    /// `missing_field` names the first missing one (e.g.
    /// `"server (or 'address')"`) so the user sees which field shape
    /// Hole was looking for.
    UnrecognizedFormat { missing_field: String },
    /// The file specifies a plugin Hole doesn't bundle. `plugin` is the
    /// offending name; `supported` is the canonical list of bundled
    /// plugin names from `hole_common::plugin::KNOWN_PLUGINS`.
    UnsupportedPlugin { plugin: String, supported: Vec<String> },
    /// A field value was out-of-range (e.g. port > 65535) or malformed
    /// (e.g. plugin name with path separators). `detail` is safe to
    /// show — it never echoes file content (covered by tests in
    /// `import_tests.rs` and `commands_tests.rs`).
    InvalidValue { detail: String },
    /// Config save to disk failed. Deliberately detail-free; the full
    /// `ConfigError` (whose Display is path- and content-free) plus the
    /// config path is recorded in `gui.log` via `warn!`.
    SaveFailed,
}

/// Convert an `ImportError` from the parser into the user-facing
/// `ImportFailure`. The categorization is the only thing this function
/// does — it's not a one-to-one map; for example,
/// `ImportError::Parse { .. }` collapses to `CorruptedJson` (no detail),
/// which is defense in depth over the variant itself carrying no
/// `serde_json::Error` (it echoes file content). The `supported`
/// plugin list is fetched directly
/// from the single source of truth via
/// [`hole_common::plugin::user_visible_plugin_names`] — no comma-string
/// round-trip, and the non-user-visible `ex-ray` impl-detail entry is
/// filtered out.
fn to_import_failure(err: import::ImportError) -> ImportFailure {
    match err {
        import::ImportError::Parse { .. } => ImportFailure::CorruptedJson,
        import::ImportError::MissingField(name) => ImportFailure::UnrecognizedFormat {
            missing_field: name.to_string(),
        },
        import::ImportError::Plugin(PluginNameError::NotBundled { name }) => ImportFailure::UnsupportedPlugin {
            plugin: name,
            // Only user-visible plugins — `ex-ray` is an impl detail of
            // `v2ray-plugin` and must not appear in the GUI's supported
            // list.
            supported: hole_common::plugin::user_visible_plugin_names()
                .map(String::from)
                .collect(),
        },
        import::ImportError::Plugin(e @ PluginNameError::Malformed) => {
            ImportFailure::InvalidValue { detail: e.to_string() }
        }
        import::ImportError::InvalidValue(detail) => ImportFailure::InvalidValue { detail },
    }
}

#[tauri::command]
pub fn get_config(state: State<AppState>) -> AppConfig {
    state.config.lock().unwrap().clone()
}

/// Apply a webview settings snapshot to `config`: merge the UI-owned portion by
/// id (membership stays backend-owned) then heal the selection so it
/// always names a real server — a stale snapshot can name one deleted
/// concurrently. Pure helper — `save_config` wraps it with the lock + persist.
fn apply_ui_settings(config: &mut AppConfig, settings: crate::ui_settings::UiSettings) {
    settings.apply(config);
    auto_select_first_server(config);
    // The address is UI-owned and editable, so a save can introduce one this
    // process has never seen. Armed here rather than in `save_config` so the
    // literal is covered even if the save that follows fails.
    hole_common::logging::redact_arm::arm_config(config);
}

#[tauri::command]
pub fn save_config(state: State<AppState>, settings: crate::ui_settings::UiSettings) -> Result<(), String> {
    let mut current = state.config.lock().unwrap();
    // Apply to a copy so a failed save leaves in-memory state unchanged.
    let mut updated = current.clone();
    apply_ui_settings(&mut updated, settings);
    state.config_store.save(&updated).map_err(|e| {
        warn!(error = &e as &dyn std::error::Error, path = %state.config_store.path().display(), "save_config: config save failed");
        e.to_string()
    })?;
    *current = updated;
    Ok(())
}

/// Helper: wrap a static user-facing string in `ImportFailure::FileError`.
fn file_error(detail: impl Into<String>) -> ImportFailure {
    ImportFailure::FileError { detail: detail.into() }
}

/// Validate a file path, read it, and parse server entries from it.
///
/// Returns an `ImportFailure` — the file-system layer maps to
/// `FileError { detail }` (with already-scrubbed detail), and parser
/// errors flow through `to_import_failure`.
fn validate_and_read_import(path: &Path) -> Result<Vec<ServerEntry>, ImportFailure> {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("json") => {}
        _ => return Err(file_error("only .json files can be imported")),
    }

    // Open once, then fstat the fd to avoid TOCTOU races.
    let mut file = std::fs::File::open(path).map_err(|e| {
        debug!(error = &e as &dyn std::error::Error, "failed to open import file");
        file_error("file not found or not accessible")
    })?;
    let metadata = file.metadata().map_err(|e| {
        debug!(error = &e as &dyn std::error::Error, "failed to read file metadata");
        file_error("file not found or not accessible")
    })?;
    if !metadata.is_file() {
        return Err(file_error("path is not a regular file"));
    }
    if metadata.len() > MAX_IMPORT_FILE_SIZE {
        return Err(file_error("file is too large to import (max 10 MB)"));
    }

    let mut json = String::new();
    file.read_to_string(&mut json).map_err(|e| {
        debug!(error = &e as &dyn std::error::Error, "failed to read import file");
        file_error("failed to read file")
    })?;
    import::import_servers(&json).map_err(to_import_failure)
}

/// Append `parsed` server entries into `config`, deduplicating by
/// (server, port, method, password). Returns the actually-appended entries
/// and the count of dropped duplicates. Emits a single `info!` summary so
/// every import attempt leaves a trace in `gui.log`.
///
/// Pure helper — no Tauri `State`, no `AppHandle`, no `Mutex` — so it is
/// unit-testable without standing up a real Tauri app. [`import_file`] holds
/// the lock and persists the resulting config; this helper does NOT save.
/// Arms every resulting entry: this is the one seam both `import_file` and
/// the import-dialog / dropped-file paths funnel through.
fn apply_import(config: &mut AppConfig, parsed: Vec<ServerEntry>) -> (Vec<ServerEntry>, usize) {
    let parsed_count = parsed.len();
    let existing_count = config.servers.len();

    let mut appended = Vec::new();
    for server in parsed {
        let already_exists = config.servers.iter().any(|s| {
            s.server == server.server
                && s.server_port == server.server_port
                && s.method == server.method
                && s.password == server.password
        });
        if !already_exists {
            config.servers.push(server.clone());
            appended.push(server);
        }
    }
    // Before the summary `info!` below, and before the caller's save: an
    // imported entry the process has never seen must be covered from its
    // first mention.
    hole_common::logging::redact_arm::arm_config(config);

    let appended_count = appended.len();
    let deduped_count = parsed_count - appended_count;

    let selected_before = config.selected_server.clone();
    auto_select_first_server(config);
    let selected_after = config.selected_server.clone();
    let selection_initialized_from_none = selected_before.is_none() && selected_after.is_some();
    let selection_healed = selected_before.is_some() && selected_before != selected_after;

    info!(
        parsed = parsed_count,
        appended = appended_count,
        deduped = deduped_count,
        existing_before = existing_count,
        total_after = existing_count + appended_count,
        selection_initialized_from_none,
        selection_healed,
        "import_file: apply summary"
    );

    (appended, deduped_count)
}

/// Select the first server if no valid server is currently selected.
///
/// Handles both `None` and stale selections (pointing to a server ID that no longer exists).
fn auto_select_first_server(config: &mut AppConfig) {
    let has_valid_selection = config
        .selected_server
        .as_ref()
        .is_some_and(|id| config.servers.iter().any(|s| &s.id == id));

    if !has_valid_selection {
        config.selected_server = config.servers.first().map(|s| s.id.clone());
    }
}

/// Remove the server with `id` from `config` (matched by id) and heal the
/// selection if it pointed at the removed entry. Returns whether an entry was
/// actually removed.
///
/// Pure helper — no Tauri `State`, no `Mutex` — so it is unit-testable. The
/// `#[tauri::command]` wrapper [`delete_server`] holds the lock and persists.
fn remove_server(config: &mut AppConfig, id: &str) -> bool {
    let before = config.servers.len();
    config.servers.retain(|s| s.id != id);
    let removed = config.servers.len() != before;
    auto_select_first_server(config);
    removed
}

/// Import servers from a config file path. Reads the file and parses it.
///
/// Returns only the entries that were actually appended to the config —
/// duplicates of existing servers are silently dropped. The caller uses the
/// returned IDs to auto-test *new* entries; returning phantom IDs for
/// deduped entries would produce silent "no server with id …" errors in
/// the auto-test loop.
///
/// Not a Tauri command: every import the user can start goes through
/// `import_dialog`, which owns the picker and the failure dialogs. Keeping
/// this off the IPC surface is what stops a second, unguarded import path
/// from growing back.
///
/// Logging: emits `info!` at entry and through [`apply_import`]'s summary;
/// emits `warn!` on validate/parse failure and on config-save failure. The
/// save-failure path returns `ImportFailure::SaveFailed` (no detail) — the
/// full `ConfigError` (path- and content-free) plus the config path land in
/// `gui.log` via `warn!`.
pub fn import_file(state: &AppState, path: &Path) -> Result<Vec<ServerEntry>, ImportFailure> {
    info!(path = %path.display(), "import_file: start");
    let parsed = validate_and_read_import(path).inspect_err(|e| {
        warn!(path = %path.display(), error = ?e, "import_file: validate/parse failed");
    })?;

    let mut current = state.config.lock().unwrap();
    // Apply to a copy so a failed save leaves in-memory state unchanged.
    let mut updated = current.clone();
    let (appended, _deduped) = apply_import(&mut updated, parsed);

    state.config_store.save(&updated).map_err(|e| {
        warn!(error = &e as &dyn std::error::Error, path = %state.config_store.path().display(), "import_file: config save failed");
        ImportFailure::SaveFailed
    })?;
    *current = updated;

    Ok(appended)
}

/// Delete the server with `entry_id` from the config (by id) and persist.
///
/// Membership is backend-owned: removal is a dedicated by-id operation,
/// like import is for addition — never a side effect of the wholesale
/// `save_config`, which would drop servers imported concurrently. Idempotent:
/// deleting an absent id persists the unchanged config and returns `Ok`.
#[tauri::command]
pub fn delete_server(state: State<AppState>, entry_id: String) -> Result<(), String> {
    let mut current = state.config.lock().unwrap();
    // Apply to a copy so a failed save leaves in-memory state unchanged.
    let mut updated = current.clone();
    let removed = remove_server(&mut updated, &entry_id);
    state.config_store.save(&updated).map_err(|e| {
        warn!(error = &e as &dyn std::error::Error, path = %state.config_store.path().display(), "delete_server: config save failed");
        e.to_string()
    })?;
    *current = updated;
    info!(entry_id = %entry_id, removed, remaining = current.servers.len(), "delete_server");
    Ok(())
}

/// Poll the proxy's status. The exchange commits the observation to the
/// `ProxyStateCell` (inside `BridgeLink::send`); `running`, `state_seq`, and
/// `error` all come from the committed snapshot so the frontend applies
/// observations monotonically and the death `error` is the same
/// string the `proxy-state-changed` event carries — see `map_status_response`.
/// The remaining fields are cosmetics from the raw response.
///
/// A bridge that did not answer (refused, or unreachable) is named by
/// `bridge_notice`, from the same snapshot.
#[tauri::command]
pub async fn get_proxy_status(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let result = state.bridge_send(PlainRequest::Status).await;
    let snap = state.proxy_snapshot();
    Ok(map_status_response(result, snap))
}

// Response mappers (extracted for testability) ========================================================================

/// Map a Status exchange + the committed snapshot to the GUI status JSON.
/// `state`, `state_seq`, and `error` come from the snapshot — the single
/// committed source of truth, so they agree with the `proxy-state-changed`
/// event regardless of which channel wins the death-seq race. The
/// cosmetics come from the response. Capabilities are `null` (unknown) when the
/// exchange did not return a Status: the bridge cannot vouch for them, and a
/// `true` default would flicker the connected-state dots on a transient
/// DACL/transport hiccup.
fn map_status_response(
    result: Result<BridgeResponse, ClientError>,
    snap: crate::state::ProxySnapshot,
) -> serde_json::Value {
    let (uptime_secs, invalid_filters, udp, ipv6, folder_repair) = match &result {
        Ok(BridgeResponse::Status {
            uptime_secs,
            invalid_filters,
            udp_proxy_available,
            ipv6_bypass_available,
            folder_repair,
            ..
        }) => (
            *uptime_secs,
            serde_json::json!(invalid_filters),
            serde_json::json!(*udp_proxy_available),
            serde_json::json!(*ipv6_bypass_available),
            serde_json::json!(folder_repair),
        ),
        Ok(BridgeResponse::Error { message }) => {
            warn!(error = %message, "bridge returned error for status");
            (
                0,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
            )
        }
        Ok(_) => (
            0,
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
        Err(e) => {
            warn!(error = e as &dyn std::error::Error, "bridge unreachable for status");
            (
                0,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
            )
        }
    };
    serde_json::json!({
        "state": snap.bridge.connection(),
        "bridge_notice": snap.bridge.notice(),
        "state_seq": snap.seq,
        "error": snap.error,
        "block_in_force": snap.block().in_force(),
        "uptime_secs": uptime_secs,
        "invalid_filters": invalid_filters,
        "udp_proxy_available": udp,
        "ipv6_bypass_available": ipv6,
        "folder_repair": folder_repair,
    })
}

fn map_metrics_response(result: Result<BridgeResponse, ClientError>) -> serde_json::Value {
    match result {
        Ok(BridgeResponse::Metrics {
            bytes_in,
            bytes_out,
            speed_in_bps,
            speed_out_bps,
            uptime_secs,
            filter,
        }) => serde_json::json!({
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "speed_in_bps": speed_in_bps,
            "speed_out_bps": speed_out_bps,
            "uptime_secs": uptime_secs,
            "filter": filter,
        }),
        _ => serde_json::json!({
            "bytes_in": 0,
            "bytes_out": 0,
            "speed_in_bps": 0,
            "speed_out_bps": 0,
            "uptime_secs": 0,
            "filter": null,
        }),
    }
}

fn map_diagnostics_response(result: Result<BridgeResponse, ClientError>) -> serde_json::Value {
    match result {
        Ok(BridgeResponse::Diagnostics {
            app,
            bridge,
            network,
            vpn_server,
            internet,
        }) => serde_json::json!({
            "app": app,
            "bridge": bridge,
            "network": network,
            "vpn_server": vpn_server,
            "internet": internet,
        }),
        _ => serde_json::json!({
            "app": "ok",
            "bridge": "unknown",
            "network": "unknown",
            "vpn_server": "unknown",
            "internet": "unknown",
        }),
    }
}

// Tauri commands ======================================================================================================

#[tauri::command]
pub async fn get_metrics(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    Ok(map_metrics_response(state.bridge_send(PlainRequest::Metrics).await))
}

#[tauri::command]
pub async fn get_diagnostics(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let bridge_result = state.bridge_send(PlainRequest::Diagnostics).await;
    Ok(map_diagnostics_response(bridge_result))
}

/// Run a one-shot test against the server with the given `entry_id`. The
/// outcome is persisted on the corresponding `ServerEntry.validation` field
/// and a `validation-changed` event is emitted to the frontend so cards
/// rerender.
///
/// Per-entry serialization: a per-entry async lock is held for the entire
/// test duration. Two concurrent calls on the same entry are serialized so
/// that completion order — not start order — determines the persisted
/// result. Different entries do NOT contend.
#[tauri::command]
pub async fn test_server(state: State<'_, AppState>, entry_id: String) -> Result<ServerTestOutcome, String> {
    let entry_lock = state.entry_test_lock(&entry_id).await;
    let _guard = entry_lock.lock().await;

    // Snapshot the entry and the user's DNS config under the std::sync::Mutex
    // (no `.await` held), so the test bootstraps over the same resolver a real
    // connect uses.
    let (entry, dns) = {
        let cfg = state.config.lock().unwrap();
        let entry = cfg
            .servers
            .iter()
            .find(|s| s.id == entry_id)
            .cloned()
            .ok_or_else(|| format!("no server with id {entry_id}"))?;
        (entry, cfg.dns.clone())
    };

    let outcome = match state.bridge_send(PlainRequest::TestServer { entry, dns }).await {
        Ok(BridgeResponse::TestServerResult { outcome }) => outcome,
        Ok(_) => ServerTestOutcome::InternalError {
            detail: "unexpected bridge response".into(),
        },
        Err(e) => ServerTestOutcome::InternalError {
            detail: format!("bridge unreachable: {e}"),
        },
    };

    // Persist. The per-entry async lock guarantees no other test_server on
    // the same entry is running, so this write is the freshest.
    {
        let mut cfg = state.config.lock().unwrap();
        if let Some(s) = cfg.servers.iter_mut().find(|s| s.id == entry_id) {
            s.validation = Some(ValidationState {
                tested_at: OffsetDateTime::now_utc(),
                outcome: outcome.clone(),
            });
            state.config_store.save(&cfg).map_err(|e| {
                warn!(error = &e as &dyn std::error::Error, path = %state.config_store.path().display(), "test_server: persist validation failed");
                e.to_string()
            })?;
        }
    }

    state
        .app_handle
        .emit("validation-changed", &entry_id)
        .map_err(|e| e.to_string())?;

    Ok(outcome)
}

/// Mark the given server as "validated by a successful proxy start" — used
/// when the GUI observes a Stopped → Running transition. If a real test
/// result is already on file (`Reachable { latency_ms != 0 }`), only the
/// timestamp is refreshed; otherwise a fresh sentinel
/// (`Reachable { latency_ms = LATENCY_VALIDATED_ON_CONNECT }`) is written.
///
/// Atomicity: the std::sync::Mutex around `config` is held for the entire
/// read-modify-write below. This cannot race with another sync command.
/// It CAN race with `test_server`'s persist (which is async): if
/// `test_server` is mid-flight when this fires, its later persist will
/// overwrite this sentinel with the real result — that's the right
/// priority.
#[tauri::command]
pub fn mark_validated_by_proxy_start(state: State<AppState>, entry_id: String) -> Result<(), String> {
    let mut cfg = state.config.lock().unwrap();
    if let Some(s) = cfg.servers.iter_mut().find(|s| s.id == entry_id) {
        let already_real_tested = matches!(
            &s.validation,
            Some(ValidationState {
                outcome: ServerTestOutcome::Reachable { latency_ms },
                ..
            }) if *latency_ms != LATENCY_VALIDATED_ON_CONNECT
        );

        if already_real_tested {
            if let Some(v) = s.validation.as_mut() {
                v.tested_at = OffsetDateTime::now_utc();
            }
        } else {
            s.validation = Some(ValidationState {
                tested_at: OffsetDateTime::now_utc(),
                outcome: ServerTestOutcome::Reachable {
                    latency_ms: LATENCY_VALIDATED_ON_CONNECT,
                },
            });
        }
        state.config_store.save(&cfg).map_err(|e| {
            warn!(error = &e as &dyn std::error::Error, path = %state.config_store.path().display(), "mark_validated_by_proxy_start: persist failed");
            e.to_string()
        })?;
    }
    Ok(())
}

/// Map Cloudflare's `/cdn-cgi/trace` `key=value` body to the badge's shape.
/// `ip=` is the source IP Cloudflare's edge sees — the VPN exit when
/// connected, the ISP otherwise; `loc=` is its 2-letter country. Absent
/// fields fall back to display placeholders.
fn parse_cf_trace(body: &str) -> serde_json::Value {
    let mut ip = "unknown";
    let mut country = "??";
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = v;
        } else if let Some(v) = line.strip_prefix("loc=") {
            country = v;
        }
    }
    serde_json::json!({ "ip": ip, "country_code": country })
}

#[tauri::command]
pub async fn get_public_ip() -> Result<serde_json::Value, String> {
    // Routing is a system-wide split-default (all traffic → TUN when
    // connected), so a direct fetch already reflects the active egress — VPN
    // exit when connected, ISP otherwise — with no bridge round-trip.
    // Cloudflare's trace echoes the source IP + country with no per-IP daily
    // cap. ureq is blocking, so run it on a blocking thread.
    tokio::task::spawn_blocking(|| {
        // www host avoids the apex 301 → www redirect round-trip.
        let body = ureq::get("https://www.cloudflare.com/cdn-cgi/trace")
            .call()
            .map_err(|e| format!("IP lookup failed: {e}"))?
            .into_body()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
            .map_err(|e| format!("read error: {e}"))?;
        Ok::<_, String>(parse_cf_trace(&body))
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
}

/// Build a `ProxyConfig` from the currently selected server in app config.
///
/// Always requests `TunnelMode::Full`; `TunnelMode::SocksOnly` is reachable
/// via `hole proxy start --tunnel-mode socks-only` and direct IPC.
///
/// The "Local proxy server" master toggle (`proxy_server_enabled`) gates
/// both listener flags: with it off, the bridge receives
/// `proxy_socks5 = proxy_http = false` and runs a pure-VPN start — the
/// TUN data plane binds an internal ephemeral SOCKS5 instance and
/// nothing listens on `local_port` / `local_port_http`. The
/// nested toggles keep their persisted values for re-enable.
pub fn build_proxy_config(config: &AppConfig) -> Option<ProxyConfig> {
    let selected_id = config.selected_server.as_ref()?;
    let entry = config.servers.iter().find(|s| &s.id == selected_id)?;
    Some(ProxyConfig {
        server: entry.clone(),
        local_port: config.local_port,
        tunnel_mode: hole_common::protocol::TunnelMode::Full,
        filters: config.filters.clone(),
        dns: config.dns.clone(),
        proxy_socks5: config.proxy_socks5 && config.proxy_server_enabled,
        proxy_http: config.proxy_http && config.proxy_server_enabled,
        local_port_http: config.local_port_http,
        diagnostic_plugin_tap: config.diagnostic_plugin_tap,
    })
}

/// Reload the proxy's filter rules from the current config. If the bridge
/// says the proxy is not running, or cannot be connected to, this is a
/// no-op (a bridge that restarts on its own keeps its old rules);
/// if the bridge does not say whether it runs, it fails.
///
/// The running check rides the same client-lock acquisition as the
/// Reload (`BridgeLink::reload_if_running`), so it cannot go stale
/// against a concurrent Start/Stop: a reload landing during an in-flight
/// Start queues behind it and applies iff that Start succeeded, and a
/// stopped proxy is never reloaded — bridge-side `reload` would START it.
#[tauri::command]
pub async fn reload_proxy_filters(state: State<'_, AppState>) -> Result<(), String> {
    let config = {
        let app_config = state.config.lock().unwrap();
        build_proxy_config(&app_config)
    };

    let Some(proxy_config) = config else {
        return Ok(()); // No server selected.
    };

    state.link.reload_if_running(proxy_config).await.map(|_| ())
}

// Filter Test box =====================================================================================================

/// Result of evaluating a single typed domain/IP against the user's filter
/// rules. `rule_index` is the index into the user's `config.filters`
/// (`None` = terminal fallback, no rule matched); `matched_address` is that
/// rule's address for the UI label.
#[derive(Debug, Clone, Serialize)]
pub struct FilterEvaluation {
    pub action: FilterAction,
    pub rule_index: Option<usize>,
    pub matched_address: Option<String>,
}

/// Evaluate the Filters "Test" box input through the exact engine the tunnel
/// runs (`decide_test`). Pure: no bridge IPC, no proxy — works whether or not
/// the proxy is connected. The frontend passes its live `config.filters` (the
/// rows on screen, including the injected default) so the preview always
/// matches what the user sees. Invalid rules are dropped by
/// `RuleSet::from_user_rules`, so they never match — the same as the tunnel.
#[tauri::command]
pub fn evaluate_filter(input: String, filters: Vec<FilterRule>) -> FilterEvaluation {
    let trimmed = input.trim();
    let ruleset = RuleSet::from_user_rules(&filters);
    let test_input = match IpAddr::from_str(trimmed) {
        Ok(ip) => TestInput::Ip(ip),
        Err(_) => TestInput::Domain(trimmed.to_string()),
    };
    let decision = decide_test(&ruleset, &test_input);
    let matched_address = decision
        .rule_index
        .and_then(|i| filters.get(i).map(|r| r.address.clone()));
    FilterEvaluation {
        action: decision.action,
        rule_index: decision.rule_index,
        matched_address,
    }
}

#[cfg(test)]
#[path = "commands_tests.rs"]
mod commands_tests;
