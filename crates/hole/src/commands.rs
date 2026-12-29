// Tauri IPC commands (frontend ↔ Rust).

use crate::bridge_client::ClientError;
use crate::settings_change::{self, ChangeFailure};
use crate::state::AppState;
use hole_bridge::filter::{decide_test, RuleSet, TestInput};
use hole_common::config::{AppConfig, FilterAction, FilterRule, PluginNameError, ServerEntry, ValidationState};
use hole_common::import;
use hole_common::protocol::{BridgeRequest, BridgeResponse, ServerTestOutcome, TestTarget};
use hole_common::settings::{SettingsChange, SettingsView};
use serde::Serialize;
use std::future::Future;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use tauri::{AppHandle, Emitter, State};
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
    /// The file is fine, and its servers are not known to be in the settings.
    Change(ChangeFailure),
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

/// The settings as the bridge last showed them. `None` until it has, and while it does not admit this account.
#[tauri::command]
pub fn get_settings(state: State<AppState>) -> Option<SettingsView> {
    state.settings.view()
}

/// Makes one change to the system-wide settings, and answers them as they are then: see [`settings_change::change`].
#[tauri::command]
pub async fn change_settings(app: AppHandle, change: SettingsChange) -> Result<Option<SettingsView>, String> {
    settings_change::change(&app, change)
        .await
        .map_err(|failure| failure.text())
}

/// Adds the servers of the file at `path` to the settings, as one change, which `send` makes. Answers the ids of the
/// ones now listed: a server the settings already had is not added again.
///
/// Not a Tauri command: every import the user can start goes through `import_dialog`, which owns the picker and the
/// failure dialogs.
pub(crate) async fn import_file<F>(
    path: &Path,
    send: impl FnOnce(SettingsChange) -> F,
) -> Result<Vec<String>, ImportFailure>
where
    F: Future<Output = Result<Option<SettingsView>, ChangeFailure>>,
{
    info!(path = %path.display(), "import_file: start");
    let servers = validate_and_read_import(path).inspect_err(|e| {
        warn!(path = %path.display(), error = ?e, "import_file: validate/parse failed");
    })?;
    if servers.is_empty() {
        return Ok(Vec::new());
    }
    let offered: Vec<String> = servers.iter().map(|server| server.id.clone()).collect();
    let view = send(SettingsChange::AddServers(servers))
        .await
        .map_err(ImportFailure::Change)?;
    let parsed = offered.len();
    let listed = listed_of(offered, view.as_ref());
    info!(parsed, listed = listed.len(), "import_file: imported");
    Ok(listed)
}

/// Those of `offered` that `view` lists. All of them when the bridge did not show the settings: it keeps the change, and
/// which servers it already had is not known.
fn listed_of(offered: Vec<String>, view: Option<&SettingsView>) -> Vec<String> {
    match view {
        Some(SettingsView::Read { settings, .. }) => offered
            .into_iter()
            .filter(|id| settings.servers.iter().any(|server| server.id == *id))
            .collect(),
        Some(SettingsView::Unreadable { .. }) => Vec::new(),
        None => offered,
    }
}

/// Deletes the server `entry_id` from the settings. A server that is not there is no error.
#[tauri::command]
pub async fn delete_server(app: AppHandle, entry_id: String) -> Result<(), String> {
    settings_change::change(&app, SettingsChange::DeleteServer { id: entry_id })
        .await
        .map(drop)
        .map_err(|failure| failure.text())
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
    let result = state.bridge_send(BridgeRequest::Status).await;
    let snap = state.proxy_snapshot();
    Ok(map_status_response(result, snap))
}

// Response mappers (extracted for testability) ========================================================================

/// Map a Status exchange + the committed snapshot to the GUI status JSON.
/// `running`, `state_seq`, and `error` come from the snapshot — the single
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
    let (uptime_secs, invalid_filters, udp, ipv6) = match &result {
        Ok(BridgeResponse::Status {
            uptime_secs,
            invalid_filters,
            udp_proxy_available,
            ipv6_bypass_available,
            ..
        }) => (
            *uptime_secs,
            serde_json::json!(invalid_filters),
            serde_json::json!(*udp_proxy_available),
            serde_json::json!(*ipv6_bypass_available),
        ),
        Ok(BridgeResponse::Error { message }) => {
            warn!(error = %message, "bridge returned error for status");
            (
                0,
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
        ),
        Err(e) => {
            warn!(error = e as &dyn std::error::Error, "bridge unreachable for status");
            (
                0,
                serde_json::Value::Null,
                serde_json::Value::Null,
                serde_json::Value::Null,
            )
        }
    };
    serde_json::json!({
        "running": snap.running(),
        "bridge_notice": snap.bridge.notice(),
        "state_seq": snap.seq,
        "error": snap.error,
        "block_in_force": snap.block().in_force(),
        "uptime_secs": uptime_secs,
        "invalid_filters": invalid_filters,
        "udp_proxy_available": udp,
        "ipv6_bypass_available": ipv6,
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
    Ok(map_metrics_response(state.bridge_send(BridgeRequest::Metrics).await))
}

#[tauri::command]
pub async fn get_diagnostics(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let bridge_result = state.bridge_send(BridgeRequest::Diagnostics).await;
    Ok(map_diagnostics_response(bridge_result))
}

/// Has the bridge test the server `entry_id` of the settings and keep the result with it. The settings are fetched
/// then, and `validation-changed` is emitted.
#[tauri::command]
pub async fn test_server(state: State<'_, AppState>, entry_id: String) -> Result<ServerTestOutcome, String> {
    let target = TestTarget::Stored { id: entry_id.clone() };
    let outcome = match state.bridge_send(BridgeRequest::TestServer { target }).await {
        Ok(BridgeResponse::TestServerResult { outcome }) => outcome,
        Ok(BridgeResponse::Error { message }) => return Err(message),
        Ok(_) => ServerTestOutcome::InternalError {
            detail: "unexpected bridge response".into(),
        },
        Err(e) => ServerTestOutcome::InternalError {
            detail: format!("bridge unreachable: {e}"),
        },
    };
    state.settings.fetch(&state.link).await;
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
#[tauri::command]
pub fn mark_validated_by_proxy_start(state: State<AppState>, entry_id: String) -> Result<(), String> {
    let mut cfg = state.config.lock().unwrap();
    if let Some(s) = cfg.servers.iter_mut().find(|s| s.id == entry_id) {
        s.validation = Some(ValidationState::after_connect(s.validation.as_ref()));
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
