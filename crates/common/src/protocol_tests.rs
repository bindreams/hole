use super::*;
use crate::config::ServerEntry;

fn sample_server() -> ServerEntry {
    ServerEntry {
        id: "test-id".to_string(),
        name: "Test".to_string(),
        server: "1.2.3.4".into(),
        server_port: 8388,
        method: "aes-256-gcm".to_string(),
        password: "pw".to_string().into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

fn sample_config() -> ProxyConfig {
    ProxyConfig {
        server: sample_server(),
        local_port: 4073,
        tunnel_mode: TunnelMode::Full,
        filters: Vec::new(),
        dns: crate::config::DnsConfig::default(),
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    }
}

#[skuld::test]
fn version_response_roundtrips_and_route_const_exists() {
    use crate::protocol::{VersionResponse, ROUTE_VERSION};
    assert_eq!(ROUTE_VERSION, "/v1/version");
    let v = VersionResponse {
        version: "1.2.3".to_string(),
    };
    assert_eq!(serde_json::to_string(&v).unwrap(), r#"{"version":"1.2.3"}"#);
    let back: VersionResponse = serde_json::from_str(r#"{"version":"1.2.3"}"#).unwrap();
    assert_eq!(back.version, "1.2.3");
}

// BridgeRequest/BridgeResponse JSON serialization (used by elevation flow) --------------------------------------------

#[skuld::test]
fn bridge_request_start_json_roundtrip() {
    let req = BridgeRequest::Start {
        source: SessionSource::Explicit(Box::new(sample_config())),
        attempt_id: "attempt-1".parse().unwrap(),
    };
    let json = serde_json::to_vec(&req).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, req);
}

#[skuld::test]
fn bridge_request_stop_json_roundtrip() {
    let req = BridgeRequest::Stop { supersedes: Vec::new() };
    let json = serde_json::to_vec(&req).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, req);
}

#[skuld::test]
fn bridge_request_status_json_roundtrip() {
    let req = BridgeRequest::Status;
    let json = serde_json::to_vec(&req).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, req);
}

#[skuld::test]
fn bridge_request_test_server_carries_dns_through_roundtrip() {
    // The bridge must bootstrap over the resolver the request names, not the default.
    let custom_dns = crate::config::DnsConfig {
        enabled: true,
        servers: vec!["9.9.9.9".parse().unwrap()],
        protocol: crate::config::DnsProtocol::Https,
        allow_insecure_bootstrap: true,
    };
    assert_ne!(custom_dns, crate::config::DnsConfig::default());
    let req = BridgeRequest::TestServer {
        target: TestTarget::Explicit {
            entry: Box::new(sample_server()),
            dns: custom_dns.clone(),
        },
    };
    let json = serde_json::to_vec(&req).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, req);
    match decoded {
        BridgeRequest::TestServer {
            target: TestTarget::Explicit { dns, .. },
        } => assert_eq!(dns, custom_dns),
        other => panic!("expected TestServer, got {other:?}"),
    }
}

#[skuld::test]
fn bridge_response_ack_json_roundtrip() {
    let resp = BridgeResponse::Ack;
    let json = serde_json::to_vec(&resp).unwrap();
    let decoded: BridgeResponse = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, resp);
}

#[skuld::test]
fn bridge_response_status_json_roundtrip() {
    let resp = BridgeResponse::Status {
        state: ConnectionState::Connected,
        uptime_secs: 3600,
        error: Some("minor issue".to_string()),
        invalid_filters: vec![InvalidFilter {
            rule: crate::config::FilterRule {
                address: "10.0.0.0/99".into(),
                matching: crate::config::MatchType::Subnet,
                action: crate::config::FilterAction::Block,
            },
            error: "bad pattern".to_string(),
        }],
        udp_proxy_available: true,
        ipv6_bypass_available: false,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: true,
        startup_choice_pending: false,
        settings_revision: Revision::absent(),
        folder_repair: FolderRepair::None,
    };
    let json = serde_json::to_vec(&resp).unwrap();
    let decoded: BridgeResponse = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, resp);
}

#[skuld::test]
fn bridge_response_error_json_roundtrip() {
    let resp = BridgeResponse::Error {
        message: "port in use".to_string(),
    };
    let json = serde_json::to_vec(&resp).unwrap();
    let decoded: BridgeResponse = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, resp);
}

// SessionSource wire form =============================================================================================

/// The body of `POST /v1/start`, and what the target file holds.
#[skuld::test]
fn a_session_source_has_one_wire_form() {
    let config = sample_config();
    let explicit = format!(r#"{{"explicit":{}}}"#, serde_json::to_string(&config).unwrap());
    for (source, json) in [
        (SessionSource::Settings, r#""settings""#.to_owned()),
        (SessionSource::Explicit(Box::new(config)), explicit),
    ] {
        assert_eq!(serde_json::to_string(&source).unwrap(), json);
        assert_eq!(serde_json::from_str::<SessionSource>(&json).unwrap(), source);
    }
}

#[skuld::test]
fn an_unfinished_update_names_the_file_and_what_to_do() {
    for (problem, cause) in [
        (FileProblem::NotRead, "bridge-target.json could not be read"),
        (FileProblem::NotStored, "bridge-target.json could not be saved"),
        (FileProblem::NotAFile, "bridge-target.json is not a file"),
    ] {
        let file = "bridge-target.json".into();
        assert_eq!(
            UnfinishedUpdate { file, problem }.message(),
            format!(
                "Hole could not finish updating its settings: {cause}. Restart the computer. If this stays, see \
                 Troubleshooting."
            )
        );
    }
}

// StartError wire compatibility =======================================================================================

#[skuld::test]
fn start_error_round_trips() {
    for (e, json) in [
        (StartError::Cancelled, r#"{"kind":"cancelled"}"#),
        (StartError::AlreadyRunning, r#"{"kind":"already_running"}"#),
        (StartError::Reconnecting, r#"{"kind":"reconnecting"}"#),
        (StartError::NetworkBlocked, r#"{"kind":"network_blocked"}"#),
        (StartError::Exiting, r#"{"kind":"exiting"}"#),
        (StartError::NoServerSelected, r#"{"kind":"no_server_selected"}"#),
        (StartError::SettingsUnreadable, r#"{"kind":"settings_unreadable"}"#),
        (StartError::TargetNotRecorded, r#"{"kind":"target_not_recorded"}"#),
        (
            StartError::UpdateUnfinished(UnfinishedUpdate {
                file: "bridge-target.json".into(),
                problem: FileProblem::NotRead,
            }),
            r#"{"kind":"update_unfinished","file":"bridge-target.json","problem":"not_read"}"#,
        ),
    ] {
        assert_eq!(serde_json::to_string(&e).unwrap(), json);
        assert_eq!(serde_json::from_str::<StartError>(json).unwrap(), e);
    }
    let failed = StartError::Failed { message: "boom".into() };
    assert_eq!(
        serde_json::to_string(&failed).unwrap(),
        r#"{"kind":"failed","message":"boom"}"#
    );
    assert_eq!(
        serde_json::from_str::<StartError>(r#"{"kind":"failed","message":"boom"}"#).unwrap(),
        failed
    );
}

#[skuld::test]
fn a_failed_start_is_its_error_and_whether_it_is_tried_again() {
    let message = "boom".into();
    for (error, tried_again, json) in [
        (
            StartError::NetworkBlocked,
            false,
            r#"{"kind":"network_blocked","tried_again":false}"#,
        ),
        (
            StartError::Failed { message },
            true,
            r#"{"kind":"failed","message":"boom","tried_again":true}"#,
        ),
        (
            StartError::UpdateUnfinished(UnfinishedUpdate {
                file: "bridge-target.json".into(),
                problem: FileProblem::NotRead,
            }),
            false,
            r#"{"kind":"update_unfinished","file":"bridge-target.json","problem":"not_read","tried_again":false}"#,
        ),
    ] {
        let failed = FailedStart { error, tried_again };
        assert_eq!(serde_json::to_string(&failed).unwrap(), json);
        assert_eq!(serde_json::from_str::<FailedStart>(json).unwrap(), failed);
    }
}

#[skuld::test]
fn bridge_response_start_failed_round_trips() {
    let resp = BridgeResponse::StartFailed(StartError::NetworkBlocked.not_tried_again());
    assert_eq!(
        serde_json::from_slice::<BridgeResponse>(&serde_json::to_vec(&resp).unwrap()).unwrap(),
        resp
    );
}

#[skuld::test]
fn a_stop_error_has_one_wire_form() {
    let left = vec![
        Leftover::Target,
        Leftover::Routes,
        Leftover::RoutesUnknown,
        Leftover::Cover,
        Leftover::CoverUnknown,
    ];
    let cases = [
        (
            StopError::Incomplete { left },
            r#"{"kind":"incomplete","left":["target","routes","routes_unknown","cover","cover_unknown"]}"#,
        ),
        (
            StopError::Failed { message: "boom".into() },
            r#"{"kind":"failed","message":"boom"}"#,
        ),
    ];
    for (error, json) in cases {
        assert_eq!(serde_json::to_string(&error).unwrap(), json);
        assert_eq!(serde_json::from_str::<StopError>(json).unwrap(), error);
    }
}

// Attach and refusal wire form ========================================================================================

#[skuld::test]
fn a_refusal_names_its_reason_and_the_process() {
    let bridge = cosca::identity::ProcessId::current().to_record().unwrap();
    let process = serde_json::to_value(&bridge).unwrap();
    for (reason, name) in [(Refusal::Exiting, "exiting"), (Refusal::Updating, "updating")] {
        let refused = Refused {
            reason,
            bridge: bridge.clone(),
        };
        let json = serde_json::json!({ "reason": name, "bridge": process });
        assert_eq!(serde_json::to_value(&refused).unwrap(), json);
        assert_eq!(serde_json::from_value::<Refused>(json).unwrap(), refused);
    }
}

#[skuld::test]
fn a_hello_is_one_line_that_names_the_process() {
    let hello = Hello {
        bridge: cosca::identity::ProcessId::current().to_record().unwrap(),
    };
    let line = serde_json::to_string(&hello).unwrap();
    assert!(!line.contains('\n'), "{line}");
    assert_eq!(serde_json::from_str::<Hello>(&line).unwrap(), hello);
}

/// Ensure old clients that still send `plugin_path` in JSON don't break deserialization.
/// Guards against a future `deny_unknown_fields` accidentally breaking backward compatibility.
#[skuld::test]
fn proxy_config_ignores_unknown_plugin_path_field() {
    let json = r#"{
        "server": {
            "id": "test-id", "name": "Test", "server": "1.2.3.4",
            "server_port": 8388, "method": "aes-256-gcm", "password": "pw"
        },
        "local_port": 4073,
        "plugin_path": "/usr/bin/evil"
    }"#;
    let config: ProxyConfig = serde_json::from_str(json).unwrap();
    assert_eq!(config.local_port, 4073);
}

// Generated type tests ------------------------------------------------------------------------------------------------

#[skuld::test]
fn status_response_json_roundtrip() {
    let resp = StatusResponse {
        state: ConnectionState::Connected,
        uptime_secs: 3600,
        error: Some("minor issue".to_string()),
        invalid_filters: vec![InvalidFilter {
            rule: crate::config::FilterRule {
                address: "10.0.0.0/99".into(),
                matching: crate::config::MatchType::Subnet,
                action: crate::config::FilterAction::Block,
            },
            error: "bad pattern".to_string(),
        }],
        udp_proxy_available: false,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: true,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: Revision::absent(),
        folder_repair: FolderRepair::None,
    };
    let json = serde_json::to_string(&resp).unwrap();
    let decoded: StatusResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, resp);
}

#[skuld::test]
fn status_response_without_error() {
    let resp = StatusResponse {
        state: ConnectionState::Stopped,
        uptime_secs: 0,
        error: None,
        invalid_filters: Vec::new(),
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: Revision::absent(),
        folder_repair: FolderRepair::None,
    };
    let json = serde_json::to_string(&resp).unwrap();
    assert!(!json.contains("error"), "None error should be skipped in serialization");
    let decoded: StatusResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, resp);
}

#[skuld::test]
fn error_response_json_roundtrip() {
    let resp = ErrorResponse {
        message: "port in use".to_string(),
    };
    let json = serde_json::to_string(&resp).unwrap();
    let decoded: ErrorResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, resp);
}

#[skuld::test]
fn empty_response_serializes_to_empty_object() {
    let resp = EmptyResponse {};
    let json = serde_json::to_string(&resp).unwrap();
    assert_eq!(json, "{}");
}

#[skuld::test]
fn each_connection_state_has_its_wire_name_and_says_whether_it_carries_traffic_or_is_changing() {
    use crate::protocol::ConnectionState::{self, *};
    // (state, wire name, connected, under way)
    let table: [(ConnectionState, &str, bool, bool); 5] = [
        (Stopped, "stopped", false, false),
        (Connecting, "connecting", false, true),
        (Reconnecting, "reconnecting", false, true),
        (Connected, "connected", true, false),
        (Disconnecting, "disconnecting", false, true),
    ];
    for (state, wire, connected, under_way) in table {
        assert_eq!(serde_json::to_value(state).unwrap(), wire);
        assert_eq!(
            (state.is_connected(), state.is_under_way()),
            (connected, under_way),
            "{wire}"
        );
    }
}

#[skuld::test]
fn status_response_explicit_null_error() {
    let json = r#"{"state": "stopped", "uptime_secs": 0, "startup_choice_pending": false, "error": null, "cover_presence": "absent", "standing_cover_expected": false, "settings_revision": "absent", "folder_repair": "none"}"#;
    let decoded: StatusResponse = serde_json::from_str(json).unwrap();
    assert_eq!(decoded.error, None);
    // Default values should be applied for missing fields
    assert!(decoded.invalid_filters.is_empty());
    assert!(decoded.udp_proxy_available);
    assert!(decoded.ipv6_bypass_available);
}

#[skuld::test]
fn route_constants_are_correct() {
    assert_eq!(ROUTE_STATUS, "/v1/status");
    assert_eq!(ROUTE_START, "/v1/start");
    assert_eq!(ROUTE_STOP, "/v1/stop");
}

#[skuld::test]
fn route_lockdown_path_is_stable() {
    use crate::protocol::ROUTE_LOCKDOWN;
    assert_eq!(ROUTE_LOCKDOWN, "/v1/lockdown");
}

#[skuld::test]
fn route_unblock_matches_the_spec_path() {
    use crate::protocol::ROUTE_UNBLOCK;
    assert_eq!(ROUTE_UNBLOCK, "/v1/unblock");
}

#[skuld::test]
fn status_response_block_flags_default_false_when_a_bridge_does_not_send_them() {
    use crate::protocol::StatusResponse;
    // An old bridge sends a StatusResponse JSON without these fields; serde-default fills them as false.
    // The JSON carries the required fields, which have no default (see the next test).
    let json = r#"{"state":"connected","uptime_secs":0,"startup_choice_pending":false,"cover_presence":"absent","standing_cover_expected":false,"settings_revision":"absent","folder_repair":"none"}"#;
    let s: StatusResponse = serde_json::from_str(json).unwrap();
    assert!(!s.lockdown_enabled);
    assert!(!s.release_unconfirmed);
}

#[skuld::test]
fn status_response_without_cover_presence_fails_to_decode() {
    use crate::protocol::StatusResponse;
    // Unlike `lockdown_enabled`, `cover_presence` is a REQUIRED field: a
    // version-skewed reply is already rejected earlier, by the
    // `x-hole-bridge-version` header check, before this body is ever parsed
    // (`bridge_client.rs`'s `check_version`) — so a client that reaches this
    // decode is never missing the field for a legitimate reason, and a
    // silent default here would hide a genuine protocol mismatch instead of
    // surfacing it.
    let json = r#"{"state":"connected","uptime_secs":0,"startup_choice_pending":false,"standing_cover_expected":false,"settings_revision":"absent","folder_repair":"none"}"#;
    assert!(serde_json::from_str::<StatusResponse>(json).is_err());
}

/// A default would say that nothing can connect by itself.
#[skuld::test]
fn status_response_without_startup_choice_pending_fails_to_decode() {
    let json = r#"{"state":"stopped","uptime_secs":0,"cover_presence":"absent","standing_cover_expected":false,"settings_revision":"absent","folder_repair":"none"}"#;
    let error = serde_json::from_str::<StatusResponse>(json).unwrap_err();
    assert!(error.to_string().contains("startup_choice_pending"), "{error}");
}

#[skuld::test]
fn status_response_without_standing_cover_expected_fails_to_decode() {
    use crate::protocol::StatusResponse;
    let json = r#"{"state":"connected","uptime_secs":0,"startup_choice_pending":false,"cover_presence":"absent","settings_revision":"absent","folder_repair":"none"}"#;
    let error = serde_json::from_str::<StatusResponse>(json).unwrap_err();
    assert!(error.to_string().contains("`standing_cover_expected`"), "{error}");
}

#[skuld::test]
fn lockdown_request_json_roundtrip() {
    use crate::protocol::LockdownRequest;
    let req = LockdownRequest { enabled: true };
    let json = serde_json::to_string(&req).unwrap();
    assert_eq!(json, r#"{"enabled":true}"#);
    let decoded: LockdownRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, req);
}

#[skuld::test]
fn bridge_request_lockdown_on_json_roundtrip() {
    let req = BridgeRequest::LockdownOn {
        attempt_id: "a".parse().unwrap(),
    };
    let json = serde_json::to_vec(&req).unwrap();
    let decoded: BridgeRequest = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, req);
}

#[skuld::test]
fn update_apply_request_json_roundtrip() {
    use crate::protocol::UpdateApplyRequest;
    // Windows: no app_dest (the SCM install dir is canonical).
    let req = UpdateApplyRequest {
        payload_path: "/tmp/x.msi".into(),
        target_version: "0.3.0".into(),
        consent: true,
        sha256sums: "deadbeef  hole.msi\n".into(),
        sha256sums_minisig: "untrusted comment: x\nsig\n".into(),
        asset_name: "hole.msi".into(),
        app_dest: None,
    };
    let json = serde_json::to_string(&req).unwrap();
    let decoded: UpdateApplyRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, req);

    // macOS: app_dest carries the GUI's current_exe-derived bundle hint.
    let mac = UpdateApplyRequest {
        app_dest: Some("/Applications/Hole.app".into()),
        ..req
    };
    let json = serde_json::to_string(&mac).unwrap();
    let decoded: UpdateApplyRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, mac);
}

#[skuld::test]
fn an_update_request_needs_no_version_of_its_own() {
    let json = r#"{"payload_path":"p","consent":true,"sha256sums":"s","sha256sums_minisig":"m","asset_name":"a","app_dest":null}"#;
    let decoded: crate::protocol::UpdateApplyRequest = serde_json::from_str(json).unwrap();
    assert_eq!(decoded.asset_name, "a");
}

#[skuld::test]
fn route_update_apply_path_is_stable() {
    use crate::protocol::ROUTE_UPDATE_APPLY;
    // Single-segment so the route-const generator yields a valid ident
    // (a two-segment path would generate the invalid `ROUTE_UPDATE/APPLY`).
    assert_eq!(ROUTE_UPDATE_APPLY, "/v1/update-apply");
}

// New response types --------------------------------------------------------------------------------------------------

#[skuld::test]
fn metrics_response_roundtrips() {
    let resp = MetricsResponse {
        bytes_in: 1_000_000,
        bytes_out: 500_000,
        speed_in_bps: 1_048_576,
        speed_out_bps: 524_288,
        uptime_secs: 3600,
        filter: Some(FilterMetrics::default()),
    };
    let json = serde_json::to_string(&resp).unwrap();
    let parsed: MetricsResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(resp, parsed);
}

#[skuld::test]
fn diagnostics_response_roundtrips() {
    let resp = DiagnosticsResponse {
        app: "ok".to_string(),
        bridge: "ok".to_string(),
        network: "ok".to_string(),
        vpn_server: "ok".to_string(),
        internet: "unknown".to_string(),
    };
    let json = serde_json::to_string(&resp).unwrap();
    let parsed: DiagnosticsResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(resp, parsed);
}

#[skuld::test]
fn route_constants_for_new_endpoints_exist() {
    assert_eq!(ROUTE_METRICS, "/v1/metrics");
    assert_eq!(ROUTE_DIAGNOSTICS, "/v1/diagnostics");
}

// Protocol variant roundtrips -----------------------------------------------------------------------------------------

#[skuld::test]
fn bridge_request_metrics_roundtrips() {
    let req = BridgeRequest::Metrics;
    let json = serde_json::to_string(&req).unwrap();
    let parsed: BridgeRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(req, parsed);
}

#[skuld::test]
fn bridge_request_diagnostics_roundtrips() {
    let req = BridgeRequest::Diagnostics;
    let json = serde_json::to_string(&req).unwrap();
    let parsed: BridgeRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(req, parsed);
}

#[skuld::test]
fn bridge_response_metrics_roundtrips() {
    let resp = BridgeResponse::Metrics {
        bytes_in: 100,
        bytes_out: 50,
        speed_in_bps: 1024,
        speed_out_bps: 512,
        uptime_secs: 60,
        filter: Some(FilterMetrics::default()),
    };
    let json = serde_json::to_string(&resp).unwrap();
    let parsed: BridgeResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(resp, parsed);
}

#[skuld::test]
fn bridge_response_diagnostics_roundtrips() {
    let resp = BridgeResponse::Diagnostics {
        app: "ok".to_string(),
        bridge: "ok".to_string(),
        network: "error".to_string(),
        vpn_server: "unknown".to_string(),
        internet: "unknown".to_string(),
    };
    let json = serde_json::to_string(&resp).unwrap();
    let parsed: BridgeResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(resp, parsed);
}

// ServerTestOutcome wire compatibility ================================================================================

#[skuld::test]
fn network_blocked_round_trips() {
    let o = ServerTestOutcome::NetworkBlocked;
    let j = serde_json::to_string(&o).unwrap();
    assert_eq!(j, r#"{"kind":"network_blocked"}"#);
    assert_eq!(serde_json::from_str::<ServerTestOutcome>(&j).unwrap(), o);
}

#[skuld::test]
fn only_ipv6_resolvers_round_trips() {
    let o = ServerTestOutcome::OnlyIpv6Resolvers;
    let j = serde_json::to_string(&o).unwrap();
    assert_eq!(j, r#"{"kind":"only_ipv6_resolvers"}"#);
    assert_eq!(serde_json::from_str::<ServerTestOutcome>(&j).unwrap(), o);
}

// TunnelMode wire compatibility =======================================================================================

#[skuld::test]
fn tunnel_mode_default_is_full() {
    // Explicit assertion — TunnelMode::default() MUST be Full because
    // older clients that omit the field rely on this to preserve
    // pre-existing behavior (TUN + routing).
    assert_eq!(TunnelMode::default(), TunnelMode::Full);
}

#[skuld::test]
fn tunnel_mode_serializes_as_snake_case() {
    // snake_case is the project-wide serialization convention and is
    // load-bearing for the OpenAPI spec's enum values.
    assert_eq!(serde_json::to_string(&TunnelMode::Full).unwrap(), r#""full""#);
    assert_eq!(
        serde_json::to_string(&TunnelMode::SocksOnly).unwrap(),
        r#""socks_only""#,
    );
}

#[skuld::test]
fn proxy_config_parses_without_tunnel_mode_field() {
    // Wire compat: a client that omits `tunnel_mode` must parse and yield the
    // default (Full). This is the test that prevents an accidental
    // #[serde(default)] removal from silently breaking every such client.
    let json = r#"{
        "server": {
            "id": "x",
            "name": "x",
            "server": "1.2.3.4",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "pw"
        },
        "local_port": 4073
    }"#;
    let cfg: ProxyConfig = serde_json::from_str(json).expect("legacy payload must parse");
    assert_eq!(cfg.tunnel_mode, TunnelMode::Full);
    assert_eq!(cfg.local_port, 4073);
}

#[skuld::test]
fn proxy_config_parses_with_socks_only_tunnel_mode() {
    let json = r#"{
        "server": {
            "id": "x",
            "name": "x",
            "server": "1.2.3.4",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "pw"
        },
        "local_port": 4073,
        "tunnel_mode": "socks_only"
    }"#;
    let cfg: ProxyConfig = serde_json::from_str(json).expect("socks_only payload must parse");
    assert_eq!(cfg.tunnel_mode, TunnelMode::SocksOnly);
}

#[skuld::test]
fn proxy_config_tunnel_mode_full_roundtrips() {
    let cfg = ProxyConfig {
        server: sample_server(),
        local_port: 4073,
        tunnel_mode: TunnelMode::Full,
        filters: Vec::new(),
        dns: crate::config::DnsConfig::default(),
        proxy_socks5: true,
        proxy_http: true,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let decoded: ProxyConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, cfg);
}

#[skuld::test]
fn proxy_config_tunnel_mode_socks_only_roundtrips() {
    let cfg = ProxyConfig {
        server: sample_server(),
        local_port: 4073,
        tunnel_mode: TunnelMode::SocksOnly,
        filters: Vec::new(),
        dns: crate::config::DnsConfig::default(),
        proxy_socks5: false,
        proxy_http: true,
        local_port_http: 5555,
        diagnostic_plugin_tap: false,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let decoded: ProxyConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, cfg);
}

/// `diagnostic_plugin_tap` survives the JSON roundtrip. Anchors the IPC
/// contract for the field so a future rename breaks this test rather
/// than silently dropping the field at the bridge.
#[skuld::test]
fn proxy_config_diagnostic_plugin_tap_field_roundtrips() {
    let cfg = ProxyConfig {
        server: sample_server(),
        local_port: 4073,
        tunnel_mode: TunnelMode::Full,
        filters: Vec::new(),
        dns: crate::config::DnsConfig::default(),
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: true,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let decoded: ProxyConfig = serde_json::from_str(&json).unwrap();
    assert!(decoded.diagnostic_plugin_tap);
    assert_eq!(decoded, cfg);
}

/// A legacy client that omits the `diagnostic_plugin_tap` field must
/// deserialize with the field defaulting to `false` — backward-compat
/// contract.
#[skuld::test]
fn proxy_config_diagnostic_plugin_tap_defaults_on_legacy_payload() {
    let json = r#"{
        "server": {
            "id": "x",
            "name": "x",
            "server": "1.2.3.4",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "p"
        },
        "local_port": 4073,
        "tunnel_mode": "full"
    }"#;
    let cfg: ProxyConfig = serde_json::from_str(json).expect("legacy payload must parse");
    assert!(
        !cfg.diagnostic_plugin_tap,
        "diagnostic_plugin_tap must default to false for backward compat"
    );
}

#[skuld::test]
fn proxy_config_defaults_on_deserialize() {
    // Legacy client omitting the listener-selection fields: must default to
    // SOCKS5-on, HTTP-off, the default local_port_http. Wire-level backward-compat
    // contract — do not change without a migration plan.
    let json = r#"{
        "server": {
            "id": "x",
            "name": "x",
            "server": "1.2.3.4",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "pw"
        },
        "local_port": 4073
    }"#;
    let cfg: ProxyConfig = serde_json::from_str(json).expect("legacy payload must parse");
    assert!(cfg.proxy_socks5);
    assert!(!cfg.proxy_http);
    assert_eq!(cfg.local_port_http, 4074);
}

// Server-address redaction ============================================================================================

const SECRET_ADDR: &str = "203.0.113.7";
const SECRET_PW: &str = "super-secret-do-not-leak";

fn secret_config() -> ProxyConfig {
    let mut config = ProxyConfig {
        server: sample_server(),
        ..ProxyConfig::default()
    };
    config.server.server = SECRET_ADDR.into();
    config.server.password = SECRET_PW.to_string().into();
    config
}

/// `ProxyConfig` is what `handle_start` holds and dumps, and it has the same
/// ladder shape as `ServerEntry`: `Serialize` derived, no `Dump`, so the
/// nested transparent newtype serializes as its inner string.
#[skuld::test]
fn proxy_config_dump_omits_the_address() {
    let rendered = dump::dump!(&secret_config()).to_string();
    assert!(
        !rendered.contains(SECRET_ADDR),
        "dump! must not carry the server address: {rendered}"
    );
    assert!(!rendered.contains(SECRET_PW), "nor the password: {rendered}");
}

#[skuld::test]
fn proxy_config_json_round_trips_the_exact_address() {
    let json = serde_json::to_string(&secret_config()).expect("serialize");
    assert!(json.contains(SECRET_ADDR), "the IPC wire must carry the real address");
    let back: ProxyConfig = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.server.server.expose(), SECRET_ADDR);
}

/// One level further up than `ProxyConfig`'s. `BridgeRequest` derives
/// `Serialize` and reaches a `ServerEntry` through three of its variants, so
/// without its own `Dump` impl `dump!(&request)` renders the serde tree and
/// both transparent newtypes come out as their inner strings.
#[skuld::test]
fn bridge_request_dump_omits_the_address_and_password() {
    let requests = [
        BridgeRequest::Start {
            source: SessionSource::Explicit(Box::new(secret_config())),
            attempt_id: "attempt-1".parse().unwrap(),
        },
        BridgeRequest::TestServer {
            target: explicit_test(secret_config().server),
        },
    ];
    for req in requests {
        let rendered = dump::dump!(&req).to_string();
        assert!(
            !rendered.contains(SECRET_ADDR),
            "dump! must not carry the server address: {rendered}"
        );
        assert!(!rendered.contains(SECRET_PW), "nor the password: {rendered}");
    }
}

#[skuld::test]
fn the_dump_of_a_settings_change_or_answer_carries_no_secret() {
    let entry = secret_config().server;
    let (address, password) = (entry.server.expose().to_string(), entry.password.expose().to_string());
    let settings = crate::settings::SystemSettings {
        servers: vec![entry.clone()],
        ..Default::default()
    };
    let view = SettingsView::of(&Revision::absent(), &settings, &[]);

    let request = dump::dump!(&BridgeRequest::ChangeSettings(SettingsChange::AddServers(vec![
        entry.clone()
    ])))
    .to_string();
    let answer = dump::dump!(&BridgeResponse::Settings(view)).to_string();

    for dumped in [&request, &answer] {
        assert!(!dumped.contains(&address) && !dumped.contains(&password), "{dumped}");
        assert!(dumped.contains(&entry.id), "the rest is still there: {dumped}");
    }
}

/// The paired negative. A hand-written `Dump` that flattened everything to a
/// variant name would pass the test above and make the impl useless, so both
/// the secret-free variants and the non-secret fields *inside* a
/// secret-bearing one have to keep rendering.
#[skuld::test]
fn bridge_request_dump_still_renders_non_secret_payload() {
    let rendered = dump::dump!(&BridgeRequest::LockdownOn {
        attempt_id: "attempt-7".parse().unwrap(),
    })
    .to_string();
    assert!(rendered.contains("LockdownOn"), "{rendered}");
    assert!(rendered.contains("attempt-7"), "{rendered}");

    let mut config = secret_config();
    config.local_port = 40731;
    let rendered = dump::dump!(&BridgeRequest::Start {
        source: SessionSource::Explicit(Box::new(config)),
        attempt_id: "attempt-8".parse().unwrap(),
    })
    .to_string();
    assert!(rendered.contains("Start"), "{rendered}");
    assert!(rendered.contains("attempt-8"), "the variant's own fields: {rendered}");
    assert!(
        rendered.contains("40731"),
        "and the nested ProxyConfig's non-secret fields: {rendered}"
    );
}

#[skuld::test]
fn test_target_dump_omits_the_address_and_password() {
    let req = explicit_test(secret_config().server);
    let rendered = dump::dump!(&req).to_string();
    assert!(
        !rendered.contains(SECRET_ADDR),
        "dump! must not carry the server address: {rendered}"
    );
    assert!(!rendered.contains(SECRET_PW), "nor the password: {rendered}");
}

/// The paired positive, matching every other hand-written `Dump` impl's.
/// Without it the test above would pass against an impl that returned
/// `DumpValue::Null` — the failure that is worse than no impl at all,
/// because it reads as covered and renders nothing.
#[skuld::test]
fn test_target_dump_still_renders_non_secret_payload() {
    // Distinct values: an id that shares digits with the port would satisfy
    // the port assertion on its own and prove nothing about it.
    let mut entry = secret_config().server;
    entry.id = "id-becfd".into();
    entry.server_port = 40731;
    let rendered = dump::dump!(&explicit_test(entry)).to_string();
    assert!(
        rendered.contains("id-becfd"),
        "the entry's non-secret fields: {rendered}"
    );
    assert!(rendered.contains("40731"), "including the port: {rendered}");
    assert!(rendered.contains("dns"), "and the DnsConfig beside it: {rendered}");
}

/// The `Dump` impls are hand-written beside a derived `Serialize`; the wire
/// form is what the bridge parses and must not drift with them.
#[skuld::test]
fn test_target_json_round_trips_the_exact_secrets() {
    let req = explicit_test(secret_config().server);
    let json = serde_json::to_string(&req).expect("serialize");
    let TestTarget::Explicit { entry, .. } = serde_json::from_str(&json).expect("deserialize") else {
        panic!("not the explicit target: {json}");
    };
    assert_eq!(entry.password.expose(), SECRET_PW);
    assert_eq!(entry.server.expose(), SECRET_ADDR);
}

fn explicit_test(entry: ServerEntry) -> TestTarget {
    TestTarget::Explicit {
        entry: Box::new(entry),
        dns: crate::config::DnsConfig::default(),
    }
}
