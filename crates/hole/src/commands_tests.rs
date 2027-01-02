use super::*;
use crate::bridge_client::ClientError;
use crate::bridge_state::ServiceState;
use crate::setup::BridgeInstallStatus;
use hole_common::config::ServerEntry;
use hole_common::protocol::{ConnectionState, CoverPresence, FileProblem, UnfinishedUpdate};
use hole_common::settings::Revision;
use skuld::temp_dir;
use std::path::Path;

fn test_entry(id: &str) -> ServerEntry {
    ServerEntry {
        id: id.to_string(),
        name: format!("Server {id}"),
        server: "1.2.3.4".into(),
        server_port: 8388,
        method: "aes-256-gcm".to_string(),
        password: "pw".to_string().into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

// get_metrics / get_diagnostics response mapping + public-IP parsing tests ============================================

/// Verify that a Metrics BridgeResponse maps to the expected JSON.
#[skuld::test]
fn get_metrics_returns_json() {
    let resp = BridgeResponse::Metrics {
        bytes_in: 1024,
        bytes_out: 512,
        speed_in_bps: 2048,
        speed_out_bps: 1024,
        uptime_secs: 120,
        filter: None,
    };
    let json = map_metrics_response(Ok(resp));
    assert_eq!(json["bytes_in"], 1024);
    assert_eq!(json["bytes_out"], 512);
    assert_eq!(json["speed_in_bps"], 2048);
    assert_eq!(json["speed_out_bps"], 1024);
    assert_eq!(json["uptime_secs"], 120);
    assert!(json["filter"].is_null());
}

/// Verify that a failed metrics request returns zero defaults.
#[skuld::test]
fn get_metrics_fallback_on_error() {
    let err = ClientError::Connection(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "bridge unreachable",
    ));
    let json = map_metrics_response(Err(err));
    assert_eq!(json["bytes_in"], 0);
    assert_eq!(json["bytes_out"], 0);
    assert_eq!(json["speed_in_bps"], 0);
    assert_eq!(json["speed_out_bps"], 0);
    assert_eq!(json["uptime_secs"], 0);
}

/// Verify that an unexpected response type falls back to zero defaults.
#[skuld::test]
fn get_metrics_unexpected_response_falls_back() {
    let json = map_metrics_response(Ok(BridgeResponse::Ack));
    assert_eq!(json["bytes_in"], 0);
    assert_eq!(json["uptime_secs"], 0);
}

/// Verify that a Diagnostics BridgeResponse maps to the expected JSON.
#[skuld::test]
fn get_diagnostics_returns_json() {
    let resp = BridgeResponse::Diagnostics {
        app: "ok".into(),
        bridge: "ok".into(),
        network: "degraded".into(),
        vpn_server: "ok".into(),
        internet: "ok".into(),
    };
    let json = map_diagnostics_response(Ok(resp));
    assert_eq!(json["app"], "ok");
    assert_eq!(json["bridge"], "ok");
    assert_eq!(json["network"], "degraded");
    assert_eq!(json["vpn_server"], "ok");
    assert_eq!(json["internet"], "ok");
}

/// Verify that a failed diagnostics request returns unknown defaults.
#[skuld::test]
fn get_diagnostics_fallback_on_error() {
    let err = ClientError::Connection(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "bridge unreachable",
    ));
    let json = map_diagnostics_response(Err(err));
    assert_eq!(json["app"], "ok");
    assert_eq!(json["bridge"], "unknown");
    assert_eq!(json["network"], "unknown");
    assert_eq!(json["vpn_server"], "unknown");
    assert_eq!(json["internet"], "unknown");
}

/// Verify that an unexpected response type falls back to unknown defaults.
#[skuld::test]
fn get_diagnostics_unexpected_response_falls_back() {
    let json = map_diagnostics_response(Ok(BridgeResponse::Ack));
    assert_eq!(json["app"], "ok");
    assert_eq!(json["bridge"], "unknown");
}

// map_status_response =================================================================================================

fn status_snap(seq: u64, state: ConnectionState, reason: Option<&str>) -> crate::state::ProxySnapshot {
    crate::state::ProxySnapshot {
        seq,
        bridge: crate::bridge_state::BridgeState::Answered(state),
        told: Some(state),
        startup_choice_pending: false,
        breakdown: reason.map(|reason| crate::state::Breakdown {
            seq,
            reason: reason.into(),
        }),
        lockdown: crate::lockdown_setting::LockdownSetting::Told(false),
        cover: Some(crate::state::CoverReport::NONE),
        blocked_until_connected: false,
        own: None,
        failed: None,
        is_refused: false,
    }
}

/// The bridge has not heard of this app's own connect yet. A dashboard opened now offers the way out of it.
#[skuld::test]
fn a_dashboard_is_told_of_this_apps_own_connect_over_what_the_bridge_says() {
    let snap = crate::state::ProxySnapshot {
        own: Some(crate::state::OwnRequest::Connect),
        ..status_snap(7, ConnectionState::Stopped, None)
    };
    let polled = map_status_response(Err(ClientError::PermissionDenied), snap);
    assert_eq!(polled["state"], "connecting");
}

/// The page draws whichever comes first: the event, the poll, or the answer to a click.
#[skuld::test]
fn a_poll_tells_what_the_event_tells() {
    let snap = crate::state::ProxySnapshot {
        failed: Some(crate::state::OwnChange::Connecting),
        cover: Some(crate::state::state_tests::standing(CoverPresence::Live)),
        ..status_snap(7, ConnectionState::Stopped, Some("the session died"))
    };
    let event = serde_json::to_value(snap.clone()).unwrap();
    let expected = serde_json::json!({
        "seq": 7,
        "state": "connect_failed",
        "bridge_notice": null,
        "bridge_answers": true,
        "breakdown": { "seq": 7, "reason": "the session died" },
        "disconnect_lifts_block": true,
        "may_still_run": false,
    });
    assert_eq!(event, expected);
    let polled = map_status_response(Err(ClientError::PermissionDenied), snap);
    for (key, value) in expected.as_object().unwrap() {
        assert_eq!(&polled[key], value, "{key}");
    }
}

/// Every key is present on the Status-Ok arm; cosmetics come from the
/// response, state/seq from the snapshot.
#[skuld::test]
fn map_status_emits_full_shape_on_status_ok() {
    let resp = Ok(BridgeResponse::Status {
        state: ConnectionState::Connected,
        uptime_secs: 42,
        error: None,
        invalid_filters: vec![hole_common::protocol::InvalidFilter {
            rule: hole_common::config::FilterRule {
                address: "10.0.0.0/99".into(),
                matching: hole_common::config::MatchType::Subnet,
                action: hole_common::config::FilterAction::Block,
            },
            error: "bad".into(),
        }],
        udp_proxy_available: false,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::LinkRemoved,
    });
    let j = map_status_response(resp, status_snap(7, ConnectionState::Connected, None));
    for k in [
        "state",
        "seq",
        "breakdown",
        "uptime_secs",
        "invalid_filters",
        "udp_proxy_available",
        "ipv6_bypass_available",
        "folder_repair",
    ] {
        assert!(j.get(k).is_some(), "missing key {k}");
    }
    assert_eq!(j["state"], "connected");
    assert_eq!(j["seq"], 7);
    assert_eq!(j["uptime_secs"], 42);
    assert_eq!(j["udp_proxy_available"], false);
    assert_eq!(j["ipv6_bypass_available"], true);
    assert_eq!(
        j["invalid_filters"],
        serde_json::json!([{
            "rule": { "address": "10.0.0.0/99", "matching": "subnet", "action": "block" },
            "error": "bad",
        }])
    );
    assert_eq!(j["folder_repair"], "link_removed");
}

/// state/seq/breakdown come from the SNAPSHOT, not the response — distinct
/// values prove the snapshot wins.
#[skuld::test]
fn map_status_sources_running_seq_error_from_snap() {
    let resp = Ok(BridgeResponse::Status {
        state: ConnectionState::Connected, // response disagrees with the committed snapshot
        uptime_secs: 0,
        error: Some("RESPONSE-ERROR".into()),
        invalid_filters: vec![],
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    });
    let j = map_status_response(
        resp,
        status_snap(9, ConnectionState::Stopped, Some("proxy task exited unexpectedly")),
    );
    assert_eq!(j["state"], "stopped", "state from snap");
    assert_eq!(j["seq"], 9, "seq from snap");
    assert_eq!(
        j["breakdown"]["reason"], "proxy task exited unexpectedly",
        "the reason from snap, not the response"
    );
}

/// Error arm: caps null (unknown), error from snap, state stale from snap.
#[skuld::test]
fn map_status_error_arm_caps_null_error_from_snap() {
    let j = map_status_response(
        Ok(BridgeResponse::Error { message: "boom".into() }),
        status_snap(3, ConnectionState::Connected, None),
    );
    assert!(j["udp_proxy_available"].is_null(), "caps unknown on non-Status arm");
    assert!(j["folder_repair"].is_null());
    assert!(j["ipv6_bypass_available"].is_null());
    assert!(
        j["breakdown"].is_null(),
        "breakdown from snap (None), not the response message"
    );
    assert_eq!(j["state"], "connected", "state from snap (stale truth)");
    assert!(
        j["invalid_filters"].is_null(),
        "invalid_filters unknown on non-Status arm"
    );
    assert_eq!(j["uptime_secs"], 0);
}

/// Transport error: caps null, state/seq/error from snap.
#[skuld::test]
fn map_status_transport_error_caps_null() {
    let err = ClientError::Connection(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "x"));
    let j = map_status_response(Err(err), status_snap(1, ConnectionState::Stopped, None));
    assert!(j["udp_proxy_available"].is_null());
    assert!(j["ipv6_bypass_available"].is_null());
    assert_eq!(j["state"], "stopped");
    assert_eq!(j["seq"], 1);
    assert!(j["breakdown"].is_null());
}

#[skuld::test]
fn map_status_names_a_bridge_that_did_not_answer() {
    use crate::bridge_state::{BridgeState, NoAnswer, ServiceState};
    use crate::setup::BridgeInstallStatus;
    let refused = || ClientError::PermissionDenied;
    let unreachable = || ClientError::Connection(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
    let cases: [(NoAnswer, ClientError, &str); 2] = [
        (NoAnswer::NoAccess(None), refused(), "No access to the bridge"),
        (
            NoAnswer::Unreachable(ServiceState::Managed(BridgeInstallStatus::Installed)),
            unreachable(),
            "Bridge stopped",
        ),
    ];
    for (why, err, notice) in cases {
        let mut snap = status_snap(3, ConnectionState::Stopped, None);
        snap.bridge = BridgeState::Unanswered(why);
        let j = map_status_response(Err(err), snap);
        assert_eq!(j["state"], "stopped", "{why:?}");
        assert_eq!(j["bridge_notice"], notice, "{why:?}");
    }
    let answered = Ok(BridgeResponse::Status {
        state: ConnectionState::Stopped,
        uptime_secs: 0,
        error: None,
        invalid_filters: vec![],
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    });
    let j = map_status_response(answered, status_snap(3, ConnectionState::Stopped, None));
    assert!(j["bridge_notice"].is_null(), "a bridge that answered has no notice");
}

/// The poll that found the bridge silent still names the block it last reported.
#[skuld::test]
fn map_status_names_a_block_from_the_snapshot() {
    let open = map_status_response(
        Err(ClientError::PermissionDenied),
        status_snap(3, ConnectionState::Stopped, None),
    );
    assert_eq!(open["disconnect_lifts_block"], false);
    let mut snap = status_snap(3, ConnectionState::Stopped, None);
    snap.cover.as_mut().unwrap().standing = CoverPresence::Live;
    let blocked = map_status_response(Err(ClientError::PermissionDenied), snap);
    assert_eq!(blocked["disconnect_lifts_block"], true);
}

/// PII guard: on a death the mapper emits the snapshot's path-free sentinel,
/// never the response's (possibly PII) error.
#[skuld::test]
fn map_status_death_error_is_the_sentinel_only() {
    let resp = Ok(BridgeResponse::Status {
        state: ConnectionState::Stopped,
        uptime_secs: 0,
        error: Some("/home/user/secret/path failed".into()), // would-be PII on the wire
        invalid_filters: vec![],
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    });
    let j = map_status_response(
        resp,
        status_snap(4, ConnectionState::Stopped, Some("proxy task exited unexpectedly")),
    );
    assert_eq!(j["breakdown"]["reason"], "proxy task exited unexpectedly");
    assert!(
        !j["breakdown"]["reason"].as_str().unwrap().contains('/'),
        "the snapshot error (path-free sentinel) is used, never the response's"
    );
}

/// `parse_cf_trace` pulls `ip=` / `loc=` out of Cloudflare's trace body.
#[skuld::test]
fn parse_cf_trace_extracts_ip_and_country() {
    let body = "fl=123abc\nh=cloudflare.com\nip=203.0.113.42\nts=1700000000.1\nvisit_scheme=https\nloc=DE\ncolo=FRA\n";
    let out = parse_cf_trace(body);
    assert_eq!(out["ip"], "203.0.113.42");
    assert_eq!(out["country_code"], "DE");
}

/// Absent fields fall back to the display placeholders.
#[skuld::test]
fn parse_cf_trace_falls_back_when_fields_absent() {
    let out = parse_cf_trace("fl=123abc\nh=cloudflare.com\ncolo=FRA\n");
    assert_eq!(out["ip"], "unknown");
    assert_eq!(out["country_code"], "??");
}

/// CRLF line endings: `str::lines()` strips the trailing `\r`.
#[skuld::test]
fn parse_cf_trace_handles_crlf() {
    let out = parse_cf_trace("ip=203.0.113.42\r\nloc=DE\r\n");
    assert_eq!(out["ip"], "203.0.113.42");
    assert_eq!(out["country_code"], "DE");
}

/// Present-but-empty fields stay empty; the UI renders its own placeholder.
#[skuld::test]
fn parse_cf_trace_present_but_empty_fields() {
    let out = parse_cf_trace("ip=\nloc=\n");
    assert_eq!(out["ip"], "");
    assert_eq!(out["country_code"], "");
}

// validate_and_read_import tests ======================================================================================

const VALID_SERVER_JSON: &str = r#"{"server":"1.2.3.4","server_port":8388,"password":"pw","method":"aes-256-gcm"}"#;

#[skuld::test]
fn import_rejects_non_json_extension(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("data.txt");
    std::fs::write(&file, VALID_SERVER_JSON).unwrap();
    let err = validate_and_read_import(&file).unwrap_err();
    match err {
        ImportFailure::FileError { detail } => assert!(detail.contains("only .json"), "{detail}"),
        other => panic!("expected FileError, got {other:?}"),
    }
}

#[skuld::test]
fn import_rejects_no_extension(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("shadow");
    std::fs::write(&file, "root:x:0:0:root").unwrap();
    let err = validate_and_read_import(&file).unwrap_err();
    match err {
        ImportFailure::FileError { detail } => assert!(detail.contains("only .json"), "{detail}"),
        other => panic!("expected FileError, got {other:?}"),
    }
}

#[skuld::test]
fn import_rejects_directory(#[fixture(temp_dir)] dir: &Path) {
    let subdir = dir.join("not-a-file.json");
    std::fs::create_dir(&subdir).unwrap();
    let err = validate_and_read_import(&subdir).unwrap_err();
    match err {
        ImportFailure::FileError { detail } => {
            // On Windows, File::open on a directory fails before the is_file() check.
            assert!(
                detail.contains("not a regular file") || detail.contains("not found or not accessible"),
                "unexpected detail: {detail}"
            );
        }
        other => panic!("expected FileError, got {other:?}"),
    }
}

#[skuld::test]
fn import_rejects_nonexistent_path() {
    let err = validate_and_read_import(Path::new("/nonexistent/path.json")).unwrap_err();
    match err {
        ImportFailure::FileError { detail } => assert!(detail.contains("not found"), "{detail}"),
        other => panic!("expected FileError, got {other:?}"),
    }
}

#[skuld::test]
fn import_rejects_oversized_file(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("huge.json");
    let data = vec![b' '; 11 * 1024 * 1024];
    std::fs::write(&file, &data).unwrap();
    let err = validate_and_read_import(&file).unwrap_err();
    match err {
        ImportFailure::FileError { detail } => assert!(detail.contains("too large"), "{detail}"),
        other => panic!("expected FileError, got {other:?}"),
    }
}

#[skuld::test]
fn import_accepts_valid_json_file(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("servers.json");
    std::fs::write(&file, VALID_SERVER_JSON).unwrap();
    let result = validate_and_read_import(&file);
    assert!(result.is_ok());
    assert_eq!(result.unwrap().len(), 1);
}

#[skuld::test]
fn import_accepts_uppercase_json_extension(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("servers.JSON");
    std::fs::write(&file, VALID_SERVER_JSON).unwrap();
    let result = validate_and_read_import(&file);
    assert!(result.is_ok());
}

/// Corrupted JSON must produce `ImportFailure::CorruptedJson` with NO
/// detail field — `serde_json::Error`'s Display includes a fragment of
/// the input near the parse error, which can include credentials.
#[skuld::test]
fn corrupted_json_does_not_leak_content(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("bad.json");
    std::fs::write(&file, "SUPER_SECRET_CONTENT_HERE").unwrap();
    let err = validate_and_read_import(&file).unwrap_err();
    // A unit variant structurally cannot carry the file's content, which is
    // a stronger guarantee than any assertion about a rendered string.
    // `import_dialog_tests` covers what the user is actually shown.
    match err {
        ImportFailure::CorruptedJson => {}
        other => panic!("expected CorruptedJson, got {other:?}"),
    }
}

/// `InvalidValue` is allowed to surface a port number — it's
/// information the user needs to fix their config and not PII. Sensitive
/// fragments (raw passwords, server hostnames) are NOT in the
/// `InvalidValue` detail because they don't trigger this variant.
#[skuld::test]
fn invalid_value_keeps_port_for_diagnosis(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("bad-port.json");
    std::fs::write(
        &file,
        r#"{"server":"1.2.3.4","server_port":99999,"password":"pw","method":"aes-256-gcm"}"#,
    )
    .unwrap();
    let err = validate_and_read_import(&file).unwrap_err();
    match err {
        ImportFailure::InvalidValue { detail } => {
            assert!(detail.contains("99999"), "user needs to see which value: {detail}");
            assert!(!detail.contains("pw"), "must not leak password: {detail}");
            assert!(!detail.contains("1.2.3.4"), "must not leak server: {detail}");
        }
        other => panic!("expected InvalidValue, got {other:?}"),
    }
}

// import_file tests ===================================================================================================

use std::sync::{Arc, Mutex};

/// The bridge lists one of the two servers of the file already, under the id it has there.
#[skuld::test]
async fn import_sends_add_servers(#[fixture(temp_dir)] dir: &Path) {
    use crate::state::state_tests::{noop_hook, serve_router, test_link, test_socket_path};
    use axum::{routing::post, Json, Router};
    use hole_common::settings::{Revision, SystemSettings};

    let file = dir.join("servers.json");
    let known = VALID_SERVER_JSON.replace("1.2.3.4", "192.0.2.9");
    std::fs::write(&file, format!(r#"{{"configs":[{VALID_SERVER_JSON},{known}]}}"#)).unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let bridge = Router::new().route(
        hole_common::protocol::ROUTE_SETTINGS,
        post({
            let received = Arc::clone(&received);
            move |Json(change): Json<SettingsChange>| async move {
                received.lock().unwrap().push(change.clone());
                let mut settings = SystemSettings::default();
                settings.servers.push(ServerEntry {
                    server: "192.0.2.9".into(),
                    ..test_entry("listed")
                });
                change.apply(&mut settings).unwrap();
                Json(SettingsView::of(&Revision::fresh(), &settings, &[]))
            }
        }),
    );
    let path = test_socket_path("import");
    let _bridge = serve_router(&path, bridge).await;
    let link = test_link(path, noop_hook());
    let settings = crate::state::SettingsCell::new(Box::new(|| {}));
    let send = async |change| settings_change::send_change(&link, &settings, change).await.map(Some);

    let imported = import_file(&file, send).await.unwrap();

    let received = received.lock().unwrap();
    let [SettingsChange::AddServers(sent)] = &received[..] else {
        panic!("not one import: {received:?}");
    };
    let addresses: Vec<_> = sent.iter().map(|server| server.server.expose()).collect();
    assert_eq!(addresses, ["1.2.3.4", "192.0.2.9"]);
    assert_eq!(imported, [sent[0].id.clone()], "the one that is new");
}

/// The bridge kept the change and does not admit this account, so it shows no list to look in.
#[skuld::test]
async fn an_import_the_bridge_does_not_show_reports_every_server(#[fixture(temp_dir)] dir: &Path) {
    let file = dir.join("servers.json");
    std::fs::write(&file, VALID_SERVER_JSON).unwrap();

    let imported = import_file(&file, async |_| Ok(None)).await.unwrap();

    assert_eq!(imported.len(), 1);
}

// ImportFailure sanitization ==========================================================================================
// `to_import_failure` converts the file-I/O + parse error surface into
// the tagged enum the frontend deserializes, so the frontend can show the
// right blocking dialog without any string parsing. Dropping the parse
// detail is defense in depth, not the cure: `ImportError::Parse` holds no
// `serde_json::Error` (it echoes file content)
// (`import::the_parse_variant_never_carries_the_input`).

#[skuld::test]
fn to_import_failure_parse_error_becomes_corrupted_json() {
    let err =
        hole_common::import::ImportError::from(serde_json::from_str::<serde_json::Value>("not-json").unwrap_err());
    let failure = to_import_failure(err);
    assert!(matches!(failure, ImportFailure::CorruptedJson), "got {failure:?}");
}

#[skuld::test]
fn to_import_failure_missing_field_becomes_unrecognized_format() {
    let err = hole_common::import::ImportError::MissingField("server (or 'address')");
    let failure = to_import_failure(err);
    match failure {
        ImportFailure::UnrecognizedFormat { missing_field } => {
            assert_eq!(missing_field, "server (or 'address')");
        }
        other => panic!("expected UnrecognizedFormat, got {other:?}"),
    }
}

#[skuld::test]
fn to_import_failure_unsupported_plugin_carries_name_and_list() {
    let err = hole_common::import::ImportError::Plugin(hole_common::config::PluginNameError::NotBundled {
        name: "kcptun".to_string(),
    });
    let failure = to_import_failure(err);
    match failure {
        ImportFailure::UnsupportedPlugin { plugin, supported } => {
            assert_eq!(plugin, "kcptun");
            // `supported` is derived from the single source of truth
            // (`KNOWN_PLUGINS`), so this assertion stays correct
            // automatically when new plugins are added.
            assert!(supported.contains(&"v2ray-plugin".to_string()), "got {supported:?}");
            assert!(supported.contains(&"galoshes".to_string()), "got {supported:?}");
        }
        other => panic!("expected UnsupportedPlugin, got {other:?}"),
    }
}

#[skuld::test]
fn to_import_failure_invalid_value_keeps_safe_detail() {
    let err = hole_common::import::ImportError::InvalidValue("server_port 99999 out of range".to_string());
    let failure = to_import_failure(err);
    match failure {
        ImportFailure::InvalidValue { detail } => {
            // Port detail is safe to show (numeric, not file content).
            assert!(detail.contains("99999"), "port detail should survive: {detail}");
        }
        other => panic!("expected InvalidValue, got {other:?}"),
    }
}

// evaluate_filter (Filters "Test" box) ================================================================================

use hole_common::config::{FilterAction, FilterRule, MatchType};

fn frule(addr: &str, kind: MatchType, action: FilterAction) -> FilterRule {
    FilterRule {
        address: addr.to_string(),
        matching: kind,
        action,
    }
}

/// The single locked default the UI injects at index 0.
fn default_rule() -> FilterRule {
    frule("*", MatchType::Wildcard, FilterAction::Proxy)
}

#[skuld::test]
fn evaluate_filter_question_mark_wildcard_matches_single_char() {
    // Divergence #1: JS escaped '?'; the engine maps it to single-char '.'.
    let filters = vec![
        default_rule(),
        frule("ex?mple.com", MatchType::Wildcard, FilterAction::Block),
    ];
    let r = evaluate_filter("example.com".into(), filters);
    assert_eq!(r.action, FilterAction::Block);
    assert_eq!(r.rule_index, Some(1));
    assert_eq!(r.matched_address.as_deref(), Some("ex?mple.com"));
}

#[skuld::test]
fn evaluate_filter_canonicalizes_case_trailing_dot_and_idna() {
    // Divergence #2.
    let filters = vec![
        default_rule(),
        frule("example.com", MatchType::WithSubdomains, FilterAction::Block),
    ];
    assert_eq!(
        evaluate_filter("WWW.Example.com".into(), filters.clone()).action,
        FilterAction::Block
    );
    assert_eq!(
        evaluate_filter("example.com.".into(), filters.clone()).action,
        FilterAction::Block
    );

    // Unicode label vs its punycode rule form.
    let puny = vec![
        default_rule(),
        frule("xn--r8jz45g.com", MatchType::Exactly, FilterAction::Block),
    ];
    assert_eq!(evaluate_filter("例え.com".into(), puny).action, FilterAction::Block);
}

#[skuld::test]
fn evaluate_filter_ipv6_subnet_and_exact() {
    // Divergence #3.
    let subnet = vec![
        default_rule(),
        frule("2001:db8::/32", MatchType::Subnet, FilterAction::Block),
    ];
    assert_eq!(
        evaluate_filter("2001:db8::1".into(), subnet).action,
        FilterAction::Block
    );

    let exact = vec![
        default_rule(),
        frule("2001:db8::1", MatchType::Exactly, FilterAction::Bypass),
    ];
    let r = evaluate_filter("2001:db8::1".into(), exact);
    assert_eq!(r.action, FilterAction::Bypass);
    assert_eq!(r.rule_index, Some(1));
}

#[skuld::test]
fn evaluate_filter_domain_rule_does_not_match_raw_ip() {
    // Divergence #4: a domain rule must not fire on a typed IP.
    let filters = vec![
        default_rule(),
        frule("example.com", MatchType::WithSubdomains, FilterAction::Block),
    ];
    let r = evaluate_filter("1.2.3.4".into(), filters);
    assert_eq!(
        r.action,
        FilterAction::Proxy,
        "raw IP matches no domain rule -> terminal fallback"
    );
    assert_eq!(r.rule_index, None);
    assert_eq!(r.matched_address, None);
}

#[skuld::test]
fn evaluate_filter_drops_invalid_rules_and_reports_original_index() {
    // Divergence #5 + index mapping: an invalid with_subdomains-on-IP rule
    // (#1) is dropped; the real winner is the user's rule #2.
    let filters = vec![
        default_rule(),
        frule("1.2.3.4", MatchType::WithSubdomains, FilterAction::Bypass), // invalid -> dropped
        frule("blocked.com", MatchType::Exactly, FilterAction::Block),
    ];
    let r = evaluate_filter("blocked.com".into(), filters);
    assert_eq!(r.action, FilterAction::Block);
    assert_eq!(
        r.rule_index,
        Some(2),
        "index must skip the dropped rule, naming the user's row"
    );
    assert_eq!(r.matched_address.as_deref(), Some("blocked.com"));
}

#[skuld::test]
fn evaluate_filter_default_rule_for_unmatched_domain() {
    let filters = vec![
        default_rule(),
        frule("example.com", MatchType::Exactly, FilterAction::Block),
    ];
    let r = evaluate_filter("other.com".into(), filters);
    assert_eq!(r.action, FilterAction::Proxy);
    assert_eq!(r.rule_index, Some(0));
    assert_eq!(r.matched_address.as_deref(), Some("*"));
}

#[skuld::test]
fn evaluate_filter_trims_whitespace_and_tolerates_empty() {
    // Whitespace trims to a real domain; an empty token does not panic and
    // matches the wildcard default. The frontend short-circuits empty input
    // before invoking, but the command must stay total.
    let filters = vec![default_rule()];
    let trimmed = evaluate_filter("  example.com  ".into(), filters.clone());
    assert_eq!(trimmed.action, FilterAction::Proxy);
    assert_eq!(trimmed.rule_index, Some(0));

    let empty = evaluate_filter("".into(), filters);
    assert_eq!(empty.action, FilterAction::Proxy);
    assert_eq!(
        empty.rule_index,
        Some(0),
        "empty token matches the '*' wildcard default"
    );
}

/// Lock the wire shape the JS deserializes: snake_case fields, lowercase action.
#[skuld::test]
fn evaluate_filter_serializes_with_expected_wire_shape() {
    let filters = vec![
        default_rule(),
        frule("blocked.com", MatchType::Exactly, FilterAction::Block),
    ];
    let r = evaluate_filter("blocked.com".into(), filters);
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["action"], "block");
    assert_eq!(json["rule_index"], 1);
    assert_eq!(json["matched_address"], "blocked.com");
}

// Settings on the dashboard ===========================================================================================

#[skuld::test]
fn what_the_dashboard_is_told_of_the_settings() {
    use crate::bridge_state::{NoAnswer, ServiceState};
    let shown = |view, bridge| serde_json::to_value(ShownSettings::of(view, bridge)).unwrap();
    let answered = BridgeState::Answered(ConnectionState::Stopped);
    let refused = BridgeState::Unanswered(NoAnswer::NoAccess(None));
    let unreachable = BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Unmanaged));

    let settings = SystemSettings {
        servers: vec![test_entry("a")],
        ..SystemSettings::default()
    };
    let read = shown(Some(SettingsView::of(&Revision::fresh(), &settings, &[])), answered);
    assert_eq!(read["kind"], "read");
    assert_eq!(read["settings"]["servers"][0]["id"], "a");
    assert_eq!(read["settings"]["servers"][0]["has_password"], true);

    assert_eq!(read["notice"], serde_json::Value::Null);

    use hole_common::settings::Loss::{Server, ServerAndStartupChoice, StartupChoice};
    use OldRecord::{Startup, Target};
    let rows = [
        (
            &[Target][..],
            "Hole could not use bridge-target.json, a file of an earlier version, so your server is not here. The file \
             was left as it is. Import your servers again.",
        ),
        (
            &[Startup(ServerAndStartupChoice)],
            "Hole could not use bridge-startup.json, a file of an earlier version, so your server and your choice for \
             \"On system startup\" are not here. The file was left as it is. Import your servers again, and choose \
             \"On system startup\" again.",
        ),
        (
            &[Target, Startup(ServerAndStartupChoice)],
            "Hole could not use bridge-target.json and bridge-startup.json, files of an earlier version, so your \
             server and your choice for \"On system startup\" are not here. The files were left as they are. Import \
             your servers again, and choose \"On system startup\" again.",
        ),
        (
            &[Startup(StartupChoice)],
            "Hole could not use bridge-startup.json, a file of an earlier version, so your choice for \"On system \
             startup\" is not here. The file was left as it is. Choose \"On system startup\" again.",
        ),
        (
            &[Startup(Server)],
            "Hole could not use bridge-startup.json, a file of an earlier version, so your server is not here. The \
             file was left as it is. Import your servers again.",
        ),
    ];
    for (records, notice) in rows {
        let shown = shown(Some(SettingsView::of(&Revision::fresh(), &settings, records)), answered);
        assert_eq!(shown["kind"], "read");
        assert_eq!(shown["notice"], notice);
    }

    let unreadable = shown(Some(SettingsView::Unreadable), answered);
    assert_eq!(unreadable["kind"], "defaults");
    assert_eq!(unreadable["settings"]["local_port"], 4073);
    assert_eq!(
        unreadable["notice"],
        "Hole could not read its settings, so these are the defaults, and it does not connect by itself."
    );

    // No change is made in these, so no defaults are shown that one would start from.
    let unfinished = UnfinishedUpdate {
        file: "bridge-target.json".into(),
        problem: FileProblem::NotRead,
    };
    for (view, notice) in [
        (
            SettingsView::ReadFailed,
            "Hole could not read its settings, so they are not shown, and it does not connect by itself. Restart the \
             computer. If this stays, see Troubleshooting.",
        ),
        (
            SettingsView::UpdateUnfinished { unfinished },
            "Hole could not finish updating its settings: bridge-target.json could not be read. Restart the computer. \
             If this stays, see Troubleshooting. Until then Hole does not connect by itself.",
        ),
    ] {
        assert_eq!(
            shown(Some(view), answered),
            serde_json::json!({ "kind": "none", "notice": notice })
        );
    }

    for (bridge, notice) in [
        (answered, "Hole's service isn't answering."),
        (
            BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Stopped)),
            "Checking status...",
        ),
        (unreachable, "Hole's service isn't answering."),
        (
            refused,
            "Hole requires administrator permissions to use the VPN and change its settings.",
        ),
    ] {
        assert_eq!(
            shown(None, bridge),
            serde_json::json!({ "kind": "none", "notice": notice })
        );
    }
}

#[skuld::test]
fn a_dump_of_the_shown_settings_omits_the_address() {
    let settings = SystemSettings {
        servers: vec![test_entry("dumped")],
        ..SystemSettings::default()
    };
    let view = SettingsView::of(&Revision::fresh(), &settings, &[]);
    let shown = ShownSettings::of(Some(view), BridgeState::Answered(ConnectionState::Stopped));
    let text = dump::dump!(&shown).to_string();
    assert!(text.contains("dumped"), "{text}");
    assert!(!text.contains("1.2.3.4"), "{text}");
}

// Server test =========================================================================================================

/// The dashboard shows a result only from the settings, so one that is not in them is told as an error.
#[skuld::test]
fn a_test_with_no_kept_result_is_an_error() {
    let outcome = ServerTestOutcome::TcpRefused;
    assert_eq!(
        kept_test_result(Ok(BridgeResponse::TestServerResult {
            outcome: outcome.clone()
        })),
        Ok(outcome)
    );
    let refused = || std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
    for (answer, message) in [
        (Ok(BridgeResponse::Error { message: "why".into() }), "why"),
        (
            Err(ClientError::PermissionDenied),
            "Hole requires administrator permissions to use the VPN and change its settings.",
        ),
        (
            Err(ClientError::Unavailable(ServiceState::Managed(
                BridgeInstallStatus::NotInstalled,
            ))),
            "Hole's service is not installed.",
        ),
        (
            Err(ClientError::StartRefused),
            "Hole's service is not running, and your account may not start it.",
        ),
        (
            Err(ClientError::Connection(refused())),
            "Hole's service did not answer. See gui.log for details.",
        ),
        (
            Ok(BridgeResponse::Ack),
            "Hole's service did not answer. See gui.log for details.",
        ),
    ] {
        assert_eq!(kept_test_result(answer), Err(message.to_owned()));
    }
}

// Changes from the dashboard ==========================================================================================

/// A refused change must not keep an Exit waiting for it. The reason names no part of what was sent.
#[skuld::test]
fn a_change_that_cannot_be_read_is_refused_and_leaves_nothing_open() {
    let sent = [
        serde_json::json!({ "set_dns_servers": ["8.8.8.08"] }),
        serde_json::json!({ "set_dns_servers": ["1:2"] }),
        serde_json::json!({ "no_such_change": 1 }),
    ];
    for sent in sent {
        let asks = Asks::default();
        let refused = take_change::<SettingsChange>(&asks, Change::Settings, "dashboard-1", sent.clone());
        let expected = "Hole cannot use this value. The change was not saved.";
        let PageFailure { text, id } = refused.unwrap_err();
        assert_eq!(text, expected, "{sent}");
        let untold = asks
            .take_from_page(id.unwrap())
            .expect("the page goes before it has shown it");
        assert_eq!(untold.0, expected, "{sent}");
        asks.begin_exit(|| {}).unwrap();
        let mut exit = crate::asked::asked_tests::Task::spawn(asks.exit_ended(async || true, || "given up", || "goes"));
        assert!(
            matches!(exit.poll(), std::task::Poll::Ready(("goes", None))),
            "{sent}: the exit waits"
        );
    }
}

/// The webview is gone, and the app has not heard of that yet.
#[skuld::test]
fn a_failure_that_cannot_be_sent_to_its_page_is_shown_by_the_app() {
    for arrives in [true, false] {
        let asks = Asks::default();
        let asked = asks.ask_change(Change::Theme, Some("dashboard-1"));
        let done = Channel::new(move |_| match arrives {
            true => Ok(()),
            false => Err(tauri::Error::WindowNotFound),
        });
        let shown = Mutex::new(Vec::new());

        let failed = Err(ChangeFailure::NotStored("no room".into()));
        tell_end(&asked, failed, &done, |text, _| shown.lock().unwrap().push(text));
        for (text, _) in asks.page_gone("dashboard-1") {
            shown.lock().unwrap().push(format!("{text}, once it was gone"));
        }

        let expected = match arrives {
            true => "no room, once it was gone",
            false => "no room",
        };
        assert_eq!(*shown.lock().unwrap(), [expected]);
    }
}
