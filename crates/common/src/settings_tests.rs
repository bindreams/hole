use super::*;
use crate::config::Password;
use crate::protocol::ServerTestOutcome;
use std::slice::from_ref;

const SECRET_ADDR: &str = "vpn.secret.example";
const SECRET_PW: &str = "hunter2-secret";

// Fixtures ============================================================================================================

fn server(id: &str, address: &str) -> ServerEntry {
    ServerEntry {
        id: id.to_string(),
        name: format!("server {id}"),
        server: ServerAddress::new(address),
        server_port: 8388,
        method: "aes-256-gcm".to_string(),
        password: Password::new(SECRET_PW),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

fn rule(address: &str) -> FilterRule {
    FilterRule {
        address: address.to_string(),
        matching: MatchType::Exactly,
        action: FilterAction::Proxy,
    }
}

fn rule_id(id: &str) -> RuleId {
    RuleId(id.to_string())
}

fn stored(id: &str, address: &str) -> StoredRule {
    StoredRule {
        id: rule_id(id),
        rule: rule(address),
    }
}

/// Servers `a` (selected) and `b`, rules `1`, `2` and `3`.
fn base() -> SystemSettings {
    SystemSettings {
        servers: vec![server("a", "203.0.113.1"), server("b", "203.0.113.2")],
        selected_server: Some("a".to_string()),
        local_port: 4073,
        local_port_http: 4074,
        proxy_server_enabled: true,
        proxy_socks5: true,
        proxy_http: false,
        filters: vec![stored("1", "one"), stored("2", "two"), stored("3", "three")],
        dns: DnsConfig {
            enabled: true,
            servers: vec!["1.1.1.1".parse().unwrap()],
            protocol: DnsProtocol::Https,
            allow_insecure_bootstrap: false,
        },
        on_startup: StartupBehavior::RestoreLastState,
        diagnostic_plugin_tap: false,
    }
}

/// One change, what it makes of [`base`], and when a running session sees it.
struct Row {
    change: SettingsChange,
    effect: LiveEffect,
    expected: SystemSettings,
}

fn row(change: SettingsChange, effect: LiveEffect, edit: impl FnOnce(&mut SystemSettings)) -> Row {
    let mut expected = base();
    edit(&mut expected);
    Row {
        change,
        effect,
        expected,
    }
}

fn rows() -> Vec<Row> {
    use LiveEffect::{NextConnect, SwapFilters};
    use SettingsChange::*;

    // A result the sender claims: only the bridge records one.
    let mut claims_validation = server("c", "203.0.113.3");
    claims_validation.validation = Some(ValidationState {
        tested_at: time::macros::datetime!(2026-06-10 14:23:05 UTC),
        outcome: ServerTestOutcome::Reachable { latency_ms: 5 },
    });

    vec![
        row(AddServers(vec![claims_validation]), NextConnect, |s| {
            s.servers.push(server("c", "203.0.113.3"));
        }),
        row(DeleteServer { id: "b".to_string() }, NextConnect, |s| {
            s.servers = vec![server("a", "203.0.113.1")];
        }),
        row(SelectServer { id: "b".to_string() }, NextConnect, |s| {
            s.selected_server = Some("b".to_string());
        }),
        row(
            AddRule {
                id: rule_id("4"),
                rule: rule("four"),
            },
            SwapFilters,
            |s| s.filters.push(stored("4", "four")),
        ),
        row(
            SetRuleAddress {
                id: rule_id("2"),
                value: "deux".to_string(),
            },
            SwapFilters,
            |s| s.filters[1].rule.address = "deux".to_string(),
        ),
        row(
            SetRuleMatching {
                id: rule_id("2"),
                value: MatchType::Subnet,
            },
            SwapFilters,
            |s| s.filters[1].rule.matching = MatchType::Subnet,
        ),
        row(
            SetRuleAction {
                id: rule_id("2"),
                value: FilterAction::Block,
            },
            SwapFilters,
            |s| s.filters[1].rule.action = FilterAction::Block,
        ),
        row(
            MoveRule {
                id: rule_id("3"),
                before: Some(rule_id("1")),
            },
            SwapFilters,
            |s| s.filters = vec![stored("3", "three"), stored("1", "one"), stored("2", "two")],
        ),
        row(DeleteRule { id: rule_id("2") }, SwapFilters, |s| {
            s.filters = vec![stored("1", "one"), stored("3", "three")];
        }),
        row(SetLocalPort(5000), NextConnect, |s| s.local_port = 5000),
        row(SetLocalPortHttp(5001), NextConnect, |s| s.local_port_http = 5001),
        row(SetProxyServerEnabled(false), NextConnect, |s| {
            s.proxy_server_enabled = false;
        }),
        row(SetProxySocks5(false), NextConnect, |s| s.proxy_socks5 = false),
        row(SetProxyHttp(true), NextConnect, |s| s.proxy_http = true),
        row(SetDnsEnabled(false), NextConnect, |s| s.dns.enabled = false),
        row(
            SetDnsServers(vec!["9.9.9.9".parse().unwrap(), "2620:fe::fe".parse().unwrap()]),
            NextConnect,
            |s| s.dns.servers = vec!["9.9.9.9".parse().unwrap(), "2620:fe::fe".parse().unwrap()],
        ),
        row(SetDnsProtocol(DnsProtocol::Tls), NextConnect, |s| {
            s.dns.protocol = DnsProtocol::Tls;
        }),
        row(SetDnsAllowInsecureBootstrap(true), NextConnect, |s| {
            s.dns.allow_insecure_bootstrap = true;
        }),
        row(SetOnStartup(StartupBehavior::AlwaysConnect), NextConnect, |s| {
            s.on_startup = StartupBehavior::AlwaysConnect;
        }),
        row(SetDiagnosticPluginTap(true), NextConnect, |s| {
            s.diagnostic_plugin_tap = true;
        }),
    ]
}

fn after(changes: &[SettingsChange], mut settings: SystemSettings) -> SystemSettings {
    for change in changes {
        assert_eq!(change.clone().apply(&mut settings), Ok(()), "{change:?}");
    }
    settings
}

// Applying a change ===================================================================================================

#[skuld::test]
fn each_change_touches_only_its_field() {
    for Row { change, expected, .. } in rows() {
        assert_eq!(after(from_ref(&change), base()), expected, "{change:?}");
    }
}

#[skuld::test]
fn a_change_applied_twice_is_applied_once() {
    for Row { change, expected, .. } in rows() {
        assert_eq!(after(&[change.clone(), change.clone()], base()), expected, "{change:?}");
    }
}

#[skuld::test]
fn an_import_skips_a_server_already_listed() {
    let listed_under_another_id = server("c", "203.0.113.1");
    let mut other_password = server("d", "203.0.113.1");
    other_password.password = Password::new("another");
    let mut twice_in_the_import = other_password.clone();
    twice_in_the_import.id = "e".to_string();
    let taken_id = server("b", "203.0.113.9");

    let import = SettingsChange::AddServers(vec![
        listed_under_another_id,
        other_password.clone(),
        twice_in_the_import,
        taken_id,
    ]);

    let mut expected = base();
    expected.servers.push(other_password);
    assert_eq!(after(&[import], base()), expected);
}

#[skuld::test]
fn a_change_to_a_missing_id_changes_nothing() {
    use SettingsChange::*;
    let gone = || rule_id("gone");
    let changes = [
        DeleteServer { id: "gone".to_string() },
        SelectServer { id: "gone".to_string() },
        SetRuleAddress {
            id: gone(),
            value: "x".to_string(),
        },
        SetRuleMatching {
            id: gone(),
            value: MatchType::Subnet,
        },
        SetRuleAction {
            id: gone(),
            value: FilterAction::Block,
        },
        MoveRule {
            id: gone(),
            before: Some(rule_id("1")),
        },
        MoveRule {
            id: gone(),
            before: None,
        },
        MoveRule {
            id: rule_id("1"),
            before: Some(gone()),
        },
        DeleteRule { id: gone() },
    ];
    for change in changes {
        assert_eq!(after(from_ref(&change), base()), base(), "{change:?}");
    }
}

#[skuld::test]
fn rule_moves_and_deletes_follow_ids_not_positions() {
    let move_rule = |id: &str, before: Option<&str>| SettingsChange::MoveRule {
        id: rule_id(id),
        before: before.map(rule_id),
    };
    let delete = |id: &str| SettingsChange::DeleteRule { id: rule_id(id) };

    let cases: [(Vec<SettingsChange>, &[&str]); 6] = [
        (vec![move_rule("1", Some("3"))], &["2", "1", "3"]),
        (vec![move_rule("3", Some("2"))], &["1", "3", "2"]),
        (vec![move_rule("1", None)], &["2", "3", "1"]),
        (vec![move_rule("2", Some("2"))], &["1", "2", "3"]),
        // The second change names a rule whose position the first one shifted.
        (vec![delete("1"), delete("2")], &["3"]),
        (vec![move_rule("3", Some("1")), delete("1")], &["3", "2"]),
    ];
    for (changes, expected) in cases {
        let settings = after(&changes, base());
        let order: Vec<&str> = settings.filters.iter().map(|r| r.id.0.as_str()).collect();
        assert_eq!(order, expected, "{changes:?}");
    }
}

#[skuld::test]
fn delete_or_add_heals_the_selection() {
    let listed = |selected: Option<&str>, ids: &[&str]| SystemSettings {
        servers: ids.iter().map(|id| server(id, &format!("{id}.example"))).collect(),
        selected_server: selected.map(str::to_string),
        ..base()
    };
    let delete = |id: &str| SettingsChange::DeleteServer { id: id.to_string() };
    let add = |id: &str| SettingsChange::AddServers(vec![server(id, &format!("{id}.example"))]);

    let cases = [
        (listed(Some("a"), &["a", "b"]), delete("a"), Some("b")),
        (listed(Some("b"), &["a", "b", "c"]), delete("b"), Some("a")),
        (listed(Some("b"), &["a", "b"]), delete("a"), Some("b")),
        (listed(Some("a"), &["a"]), delete("a"), None),
        (listed(None, &[]), add("a"), Some("a")),
        (listed(Some("b"), &["a", "b"]), add("c"), Some("b")),
        (listed(Some("gone"), &["a", "b"]), add("c"), Some("a")),
    ];
    for (before, change, expected) in cases {
        let settings = after(from_ref(&change), before);
        assert_eq!(settings.selected_server.as_deref(), expected, "{change:?}");
    }
}

#[skuld::test]
fn bad_values_are_rejected() {
    let mut bad_plugin = server("d", "203.0.113.4");
    bad_plugin.plugin = Some("../x".to_string());

    let cases = [
        (SettingsChange::SetLocalPort(0), Rejected::PortZero),
        (SettingsChange::SetLocalPortHttp(0), Rejected::PortZero),
        // The good entry ahead of the bad one is not added either.
        (
            SettingsChange::AddServers(vec![server("c", "203.0.113.3"), bad_plugin]),
            Rejected::PluginName,
        ),
    ];
    for (change, expected) in cases {
        let mut settings = base();
        assert_eq!(change.clone().apply(&mut settings), Err(expected), "{change:?}");
        assert_eq!(settings, base(), "{change:?}");
    }
}

#[skuld::test]
fn only_rule_changes_swap_live() {
    for Row { change, effect, .. } in rows() {
        assert_eq!(change.live_effect(), effect, "{change:?}");
    }
}

// What leaves the bridge ==============================================================================================

#[skuld::test]
fn a_view_carries_no_password() {
    let mut settings = base();
    settings.servers[1].password = Password::new("");

    let json = serde_json::to_value(SettingsView::of(&Revision::fresh(), &settings)).unwrap();

    assert!(!json.to_string().contains(SECRET_PW), "{json}");
    let servers = &json["settings"]["servers"];
    assert_eq!(servers[0]["id"], "a");
    assert_eq!(servers[0]["server"], "203.0.113.1");
    assert_eq!(servers[0]["has_password"], true);
    assert_eq!(servers[1]["has_password"], false);
}

#[skuld::test]
fn a_view_reads_back_as_sent() {
    let unreadable = SettingsView::unreadable();
    assert_eq!(
        serde_json::to_value(&unreadable).unwrap(),
        serde_json::json!({ "unreadable": true, "revision": "unreadable" })
    );
    for view in [SettingsView::of(&Revision::fresh(), &base()), unreadable] {
        let json = serde_json::to_string(&view).unwrap();
        assert_eq!(serde_json::from_str::<SettingsView>(&json).unwrap(), view, "{json}");
    }
}

/// Each of these is `Serialize`: without its own `Dump` impl, `dump!` renders the inner strings.
#[skuld::test]
fn no_dump_or_debug_carries_the_address_or_password() {
    let settings = SystemSettings {
        servers: vec![server("a", SECRET_ADDR)],
        ..base()
    };
    let change = SettingsChange::AddServers(settings.servers.clone());
    let view = SettingsView::of(&Revision::fresh(), &settings);

    let rendered = [
        dump::dump!(&settings).to_string(),
        dump::dump!(&change).to_string(),
        dump::dump!(&view).to_string(),
        format!("{settings:?}"),
        format!("{change:?}"),
        format!("{view:?}"),
    ];
    for text in rendered {
        assert!(!text.contains(SECRET_ADDR), "{text}");
        assert!(!text.contains(SECRET_PW), "{text}");
        assert!(text.contains("server a"), "the rest must still render: {text}");
    }
}
