//! The records Hole 0.7.0 to 0.7.2 keep of a connection, written out as those releases write them.

use std::path::Path;

use hole_common::config::{DnsConfig, DnsProtocol, FilterAction, FilterRule, MatchType, ServerEntry, StartupBehavior};
use hole_common::protocol::{ProxyConfig, TunnelMode};
use hole_common::settings::{RuleId, StoredRule, SystemSettings};
use serde_json::{json, Value};

pub(crate) const TARGET_FILE: &str = "bridge-target.json";
pub(crate) const STARTUP_FILE: &str = "bridge-startup.json";

/// A connection to the server `id`. Nearly every setting differs from its default.
pub(crate) fn config(id: &str) -> Value {
    json!({
        "server": {
            "id": id,
            "name": id,
            "server": format!("{id}.example.invalid"),
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "super-secret-password"
        },
        "local_port": 1080,
        "tunnel_mode": "full",
        "filters": [
            { "address": "*", "matching": "wildcard", "action": "proxy" },
            { "address": "example.com", "matching": "exactly", "action": "block" },
            { "address": "10.0.0.0/8", "matching": "subnet", "action": "bypass" }
        ],
        "dns": { "enabled": false, "servers": ["9.9.9.9"], "protocol": "https", "allow_insecure_bootstrap": true },
        "proxy_socks5": true,
        "proxy_http": true,
        "local_port_http": 4099,
        "diagnostic_plugin_tap": true
    })
}

/// [`config`] with `key` set to `value`.
pub(crate) fn config_with(id: &str, key: &str, value: Value) -> Value {
    let mut config = config(id);
    config[key] = value;
    config
}

/// `None`: disconnected.
pub(crate) fn target(connected: Option<Value>) -> String {
    let target = match connected {
        Some(config) => json!({ "state": "connected", "config": config }),
        None => json!({ "state": "off" }),
    };
    json!({ "version": 1, "target": target }).to_string()
}

pub(crate) fn startup(on_startup: &str, candidate: Option<Value>) -> String {
    json!({ "version": 1, "on_startup": on_startup, "candidate": candidate }).to_string()
}

/// A state folder of Hole 0.7.2: connected to the server `connected`, with `candidate` as the last one kept for
/// "Always connect".
pub(crate) fn write_connected(dir: &Path, connected: &str, candidate: &str) {
    std::fs::write(dir.join(TARGET_FILE), target(Some(config(connected)))).unwrap();
    std::fs::write(
        dir.join(STARTUP_FILE),
        startup("restore_last_state", Some(config(candidate))),
    )
    .unwrap();
}

/// The session [`config`] describes, without the rule that sends everything through the proxy.
pub(crate) fn session(id: &str) -> ProxyConfig {
    ProxyConfig {
        server: server(id),
        local_port: 1080,
        tunnel_mode: TunnelMode::Full,
        filters: rules(),
        dns: dns(),
        proxy_socks5: true,
        proxy_http: true,
        local_port_http: 4099,
        diagnostic_plugin_tap: true,
    }
}

/// The settings [`config`] describes.
pub(crate) fn settings(id: &str, on_startup: StartupBehavior) -> SystemSettings {
    SystemSettings {
        servers: vec![server(id)],
        selected_server: Some(id.into()),
        local_port: 1080.try_into().unwrap(),
        local_port_http: 4099.try_into().unwrap(),
        proxy_server_enabled: true,
        proxy_socks5: true,
        proxy_http: true,
        filters: ["1", "2"]
            .into_iter()
            .zip(rules())
            .map(|(id, rule)| StoredRule {
                id: RuleId(id.into()),
                rule,
            })
            .collect(),
        dns: dns(),
        on_startup,
        diagnostic_plugin_tap: true,
    }
}

fn server(id: &str) -> ServerEntry {
    ServerEntry {
        id: id.into(),
        name: id.into(),
        server: format!("{id}.example.invalid").as_str().into(),
        server_port: 8388,
        method: "aes-256-gcm".into(),
        password: "super-secret-password".to_owned().into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

fn rules() -> Vec<FilterRule> {
    vec![
        FilterRule {
            address: "example.com".into(),
            matching: MatchType::Exactly,
            action: FilterAction::Block,
        },
        FilterRule {
            address: "10.0.0.0/8".into(),
            matching: MatchType::Subnet,
            action: FilterAction::Bypass,
        },
    ]
}

fn dns() -> DnsConfig {
    DnsConfig {
        enabled: false,
        servers: vec!["9.9.9.9".parse().unwrap()],
        protocol: DnsProtocol::Https,
        allow_insecure_bootstrap: true,
    }
}
