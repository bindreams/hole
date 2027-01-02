// Tauri IPC commands (frontend ↔ Rust).

use crate::asked::{AskedChange, Asks, Change, FailureId, Message};
use crate::bridge_client::ClientError;
use crate::bridge_state::{BridgeState, PERMISSION_REQUIRED};
use crate::settings_change::{self, ChangeAnswer, ChangeFailure, PageFailure};
use crate::state::{announce, AppState, EVENT_THEME_CHANGED};
use dump::{Dump, DumpValue};
use hole_bridge::filter::{decide_test, RuleSet, TestInput};
use hole_common::config::{describe_parse_error, FilterAction, FilterRule, PluginNameError, ServerEntry, Theme};
use hole_common::import;
use hole_common::protocol::{BridgeResponse, PlainRequest, ServerTestOutcome, TestTarget};
use hole_common::settings::{Loss, OldRecord, ServerView, SettingsChange, SettingsView, SystemSettings};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::future::Future;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use tracing::{debug, error, info, warn};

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
    /// JSON syntax error. No detail: `serde_json` parse errors echo
    /// fragments of file content, which can hold a password. So the error
    /// is neither shown nor logged; the `warn!` names this variant and the
    /// file's path.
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

/// The settings as the dashboard shows them.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShownSettings {
    Read {
        settings: SystemSettings<ServerView>,
        notice: Option<String>,
    },
    /// The bridge cannot use its settings. A change then starts from the defaults, so these are shown.
    Defaults {
        settings: SystemSettings<ServerView>,
        notice: &'static str,
    },
    /// The bridge has not shown its settings to this account, or makes no change to them now.
    None { notice: String },
}

impl Dump for ShownSettings {
    fn dump(&self) -> DumpValue {
        let (kind, content) = match self {
            Self::Read { settings, notice: _ } => ("read", settings.dump()),
            Self::Defaults { settings, notice: _ } => ("defaults", settings.dump()),
            Self::None { notice } => ("none", DumpValue::String(notice.clone())),
        };
        DumpValue::Map(vec![(DumpValue::String(kind.to_owned()), content)])
    }
}

impl ShownSettings {
    fn of(view: Option<SettingsView>, bridge: BridgeState) -> Self {
        match view {
            Some(SettingsView::Read {
                settings,
                unused_records,
                ..
            }) => Self::Read {
                notice: unused_records_notice(&unused_records),
                settings,
            },
            Some(SettingsView::Unreadable) => Self::Defaults {
                settings: SystemSettings::default(),
                notice:
                    "Hole could not read its settings, so these are the defaults, and it does not connect by itself.",
            },
            Some(SettingsView::ReadFailed) => Self::None {
                notice: "Hole could not read its settings, so they are not shown, and it does not connect by itself. \
                         Restart the computer. If this stays, see Troubleshooting."
                    .to_owned(),
            },
            Some(SettingsView::UpdateUnfinished { unfinished }) => Self::None {
                notice: format!("{} Until then Hole does not connect by itself.", unfinished.message()),
            },
            None => Self::None {
                notice: bridge.missing_settings_notice().to_owned(),
            },
        }
    }
}

/// What to say of `records`.
fn unused_records_notice(records: &[OldRecord]) -> Option<String> {
    let loss = records.iter().map(|record| record.loss()).reduce(Loss::and)?;
    let names: Vec<_> = records.iter().map(|record| record.file_name()).collect();
    let names = names.join(" and ");
    let (files, left) = match records {
        [_] => ("a file", "The file was left as it is."),
        _ => ("files", "The files were left as they are."),
    };
    let (lost, advice) = match loss {
        Loss::Server => ("your server is", "Import your servers again."),
        Loss::ServerAndStartupChoice => (
            "your server and your choice for \"On system startup\" are",
            "Import your servers again, and choose \"On system startup\" again.",
        ),
        Loss::StartupChoice => (
            "your choice for \"On system startup\" is",
            "Choose \"On system startup\" again.",
        ),
    };
    Some(format!(
        "Hole could not use {names}, {files} of an earlier version, so {lost} not here. {left} {advice}"
    ))
}

#[tauri::command]
pub fn get_settings(state: State<AppState>) -> ShownSettings {
    ShownSettings::of(state.settings.view(), state.proxy_snapshot().bridge)
}

/// Take over a change to the system-wide settings that the person has made in the dashboard ([`settings_change::change`]).
/// It is carried out after the changes before it, whether or not the page lives, and `done` gets how it ended. What the
/// settings are then is what `get_settings` answers. Fails only for a change that Hole cannot read.
///
/// Not `async`, for the reason `start_proxy` is not.
#[tauri::command]
pub fn change_settings(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<AppState>,
    change: serde_json::Value,
    done: Channel<ChangeAnswer>,
) -> Result<(), PageFailure> {
    let (asked, change) = take_change(state.link.asks(), Change::Settings, window.label(), change)?;
    tauri::async_runtime::spawn(async move {
        let asked = Arc::new(asked);
        let result = settings_change::change(&app, &asked, change).await;
        tell_end(&asked, result.map(drop), &done, show_in(&app));
    });
    Ok(())
}

/// Records what the dashboard window `page` has sent as a change of this `kind`. One that cannot be read is refused, and
/// leaves no entry.
fn take_change<T: DeserializeOwned>(
    asks: &Asks,
    kind: Change,
    page: &str,
    sent: serde_json::Value,
) -> Result<(AskedChange, T), PageFailure> {
    let change = serde_json::from_value(sent).map_err(|e| {
        warn!(?kind, reason = %describe_parse_error(&e), "the dashboard sent a change that cannot be read");
        let text = "Hole cannot use this value. The change was not saved.".to_owned();
        let id = Some(asks.tell_in_page(page, &text));
        PageFailure { text, id }
    })?;
    Ok((asks.ask_change(kind, Some(page)), change))
}

/// The change has ended with this `result`: its page is told through `done`, and `show` tells the person where the page
/// cannot.
fn tell_end(
    asked: &AskedChange,
    result: Result<(), ChangeFailure>,
    done: &Channel<ChangeAnswer>,
    show: impl Fn(String, Message),
) {
    let (answer, message) = settings_change::end(asked, result);
    if let Some((text, told)) = message {
        show(text, told);
    }
    let in_page = match &answer {
        ChangeAnswer::Kept => None,
        ChangeAnswer::TakenBack => None,
        ChangeAnswer::Failed(failure) => failure.id,
    };
    if let Err(e) = done.send(answer) {
        debug!(error = &e as &dyn std::error::Error, "the page of a change is gone");
        if let Some((text, told)) = in_page.and_then(|id| asked.asks().take_from_page(id)) {
            show(text, told);
        }
    }
}

fn show_in(app: &AppHandle) -> impl Fn(String, Message) + '_ {
    |text, told| crate::tray::show_message(app, "Settings", text, told)
}

/// The page has shown the failure `id` to the person ([`PageFailure::id`]).
#[tauri::command]
pub fn failure_shown(state: State<AppState>, id: FailureId) {
    drop(state.link.asks().take_from_page(id));
}

/// This account's own settings, as the dashboard shows them.
#[derive(Debug, Serialize)]
pub struct UserConfig {
    pub theme: Theme,
}

/// Off the main thread: it may wait for another app of this account.
#[tauri::command(async)]
pub fn get_user_config(state: State<AppState>) -> UserConfig {
    UserConfig {
        theme: state.user_store.load().theme,
    }
}

/// Take over a change of this account's theme, as [`change_settings`] does one of the system-wide settings.
#[tauri::command]
pub fn set_theme(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<AppState>,
    theme: serde_json::Value,
    done: Channel<ChangeAnswer>,
) -> Result<(), PageFailure> {
    let (asked, theme) = take_change(state.link.asks(), Change::Theme, window.label(), theme)?;
    tauri::async_runtime::spawn(async move {
        let keeper = app.clone();
        let store = move || {
            let stored = keeper
                .state::<AppState>()
                .user_store
                .update(|config| config.theme = theme);
            stored.map(drop).map_err(|why| ChangeFailure::NotStored(why.message()))
        };
        let result = settings_change::change_theme(&asked, store, || announce(&app, EVENT_THEME_CHANGED)).await;
        tell_end(&asked, result, &done, show_in(&app));
    });
    Ok(())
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
        Some(SettingsView::Unreadable) => Vec::new(),
        Some(SettingsView::ReadFailed) => Vec::new(),
        Some(SettingsView::UpdateUnfinished { .. }) => Vec::new(),
        None => offered,
    }
}

/// What the app knows of the connection, as the `proxy-state-changed` event carries it. Asks the bridge nothing.
#[tauri::command]
pub fn get_snapshot(state: State<AppState>) -> crate::state::ProxySnapshot {
    state.proxy_snapshot()
}

/// Poll the proxy's status. The exchange commits the observation to the
/// `ProxyStateCell` (inside `BridgeLink::send`); `seq`, `state` and
/// `breakdown` all come from the committed snapshot so the frontend applies
/// observations monotonically and the `breakdown` is the same
/// one the `proxy-state-changed` event carries — see `map_status_response`.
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
/// The JSON is the snapshot as the `proxy-state-changed` event carries it, and
/// the cosmetics beside that. The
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
    let mut status = serde_json::json!(snap);
    status["uptime_secs"] = uptime_secs.into();
    status["invalid_filters"] = invalid_filters;
    status["udp_proxy_available"] = udp;
    status["ipv6_bypass_available"] = ipv6;
    status["folder_repair"] = folder_repair;
    status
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

const TEST_NOT_ANSWERED: &str = "Hole's service did not answer. See gui.log for details.";

/// What a test gave, or what a person is told when the bridge kept no result of it.
fn kept_test_result(answer: Result<BridgeResponse, ClientError>) -> Result<ServerTestOutcome, String> {
    match answer {
        Ok(BridgeResponse::TestServerResult { outcome }) => Ok(outcome),
        Ok(BridgeResponse::Error { message }) => Err(message),
        Ok(other) => {
            error!(answer = ?other, "a server test is never answered with this");
            Err(TEST_NOT_ANSWERED.to_owned())
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "a server test was not answered");
            Err(match e {
                ClientError::PermissionDenied => PERMISSION_REQUIRED.to_owned(),
                ClientError::Unavailable(_) => format!("{e}."),
                ClientError::StartRefused => format!("{e}."),
                _ => TEST_NOT_ANSWERED.to_owned(),
            })
        }
    }
}

/// Has the bridge test the server `entry_id` of the settings and keep the result with it. The settings are fetched
/// before this answers.
#[tauri::command]
pub async fn test_server(state: State<'_, AppState>, entry_id: String) -> Result<ServerTestOutcome, String> {
    let target = TestTarget::Stored { id: entry_id };
    let result = kept_test_result(state.bridge_send(PlainRequest::TestServer { target }).await);
    state.settings.fetch(&state.link).await;
    result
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
/// rules. `rule_index` is the index into the rules that were sent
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
/// the proxy is connected. The frontend passes the rules it shows, without the
/// default one, which is what happens when none matches. Invalid rules are dropped by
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
