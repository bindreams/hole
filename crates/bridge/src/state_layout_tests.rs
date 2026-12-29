use serde_json::json;
use util::versioned_file::VersionedFile;

use super::*;
use crate::filter::engine::{decide_test, TestInput};
use crate::filter::rules::RuleSet;
use crate::test_support::old_records::{self, config, config_with, startup, target};

/// What the file of `S` reads as when it holds `text`, or is missing.
fn read<S: VersionedState>(text: Option<&str>) -> Loaded<S> {
    let dir = tempfile::tempdir().unwrap();
    if let Some(text) = text {
        std::fs::write(dir.path().join(S::FILE_NAME), text).unwrap();
    }
    VersionedFile::new(dir.path()).observe().loaded
}

fn rule(address: &str, matching: MatchType, action: FilterAction) -> FilterRule {
    FilterRule {
        address: address.into(),
        matching,
        action,
    }
}

#[skuld::test]
fn seed_table() {
    use StartupBehavior::{AlwaysConnect, DoNotConnect, RestoreLastState};
    let from = old_records::settings;
    let connected = |config| Some(target(Some(config)));
    let off = Some(target(None));
    let last = |on_startup, id| Some(startup(on_startup, Some(config(id))));
    let later_release = Some(json!({ "version": 2, "target": { "state": "off" } }).to_string());

    let cli = || config_with("cli", "tunnel_mode", json!("socks_only"));
    let command_line = connected(cli());
    let mut no_listeners = config("home");
    no_listeners["proxy_socks5"] = json!(false);
    no_listeners["proxy_http"] = json!(false);
    let mut no_ports = config("home");
    no_ports["local_port"] = json!(0);
    no_ports["local_port_http"] = json!(0);
    let default_rule_last = json!([
        { "address": "example.com", "matching": "exactly", "action": "block" },
        { "address": "*", "matching": "wildcard", "action": "proxy" }
    ]);
    let stored = |id: &str, rule| StoredRule {
        id: RuleId(id.into()),
        rule,
    };

    let rows = [
        (
            "connected: that connection's config, not the last one kept",
            connected(config("home")),
            last("always_connect", "older"),
            from("home", AlwaysConnect),
        ),
        (
            "the app's proxy server is off",
            connected(no_listeners),
            None,
            SystemSettings {
                proxy_server_enabled: false,
                proxy_socks5: true,
                proxy_http: false,
                ..from("home", RestoreLastState)
            },
        ),
        (
            "one listener is off",
            connected(config_with("home", "proxy_socks5", json!(false))),
            None,
            SystemSettings {
                proxy_socks5: false,
                ..from("home", RestoreLastState)
            },
        ),
        (
            "both ports are 0",
            connected(no_ports),
            None,
            SystemSettings {
                local_port: 4073.try_into().unwrap(),
                local_port_http: 4074.try_into().unwrap(),
                ..from("home", RestoreLastState)
            },
        ),
        (
            "the rule for everything is not the first",
            connected(config_with("home", "filters", default_rule_last)),
            None,
            SystemSettings {
                filters: vec![
                    stored("1", rule("example.com", MatchType::Exactly, FilterAction::Block)),
                    stored("2", rule("*", MatchType::Wildcard, FilterAction::Proxy)),
                ],
                ..from("home", RestoreLastState)
            },
        ),
        (
            "disconnected",
            off.clone(),
            last("do_not_connect", "older"),
            from("older", DoNotConnect),
        ),
        (
            "connected in another tunnel mode",
            command_line.clone(),
            last("do_not_connect", "older"),
            from("older", DoNotConnect),
        ),
        (
            "connected in another tunnel mode, no last one kept",
            command_line.clone(),
            None,
            SystemSettings::default(),
        ),
        (
            "connected from the command line: 0.7.x wrote its config to both files",
            command_line.clone(),
            Some(startup("restore_last_state", Some(cli()))),
            SystemSettings::default(),
        ),
        (
            "connected from the command line, always connect",
            command_line,
            Some(startup("always_connect", Some(cli()))),
            SystemSettings {
                on_startup: AlwaysConnect,
                ..SystemSettings::default()
            },
        ),
        (
            "after an Unblock",
            off,
            Some(startup("always_connect", None)),
            SystemSettings {
                on_startup: AlwaysConnect,
                ..SystemSettings::default()
            },
        ),
        ("no records", None, None, SystemSettings::default()),
        (
            "the startup file is not JSON",
            connected(config("home")),
            Some("not json".to_owned()),
            from("home", RestoreLastState),
        ),
        (
            "the target is this release's",
            later_release.clone(),
            last("do_not_connect", "older"),
            from("older", DoNotConnect),
        ),
        (
            "the target is this release's, no last one kept",
            later_release,
            None,
            SystemSettings::default(),
        ),
        (
            "the target is not JSON",
            Some("not json".to_owned()),
            last("do_not_connect", "older"),
            from("older", DoNotConnect),
        ),
    ];

    let mut wrong = Vec::new();
    for (name, target, startup, expected) in rows {
        let seeded = seed(&read(target.as_deref()), &read(startup.as_deref()));
        if seeded != expected {
            wrong.push(format!("{name}:\n  {seeded:?}\n  expected\n  {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The rule the app put first is not carried over, and nothing goes another way for it.
#[skuld::test]
fn the_seeded_rules_decide_as_the_old_ones() {
    let everything = rule("*", MatchType::Wildcard, FilterAction::Proxy);
    let block = rule("example.com", MatchType::WithSubdomains, FilterAction::Block);
    let bypass = rule("10.0.0.0/8", MatchType::Subnet, FilterAction::Bypass);
    let domain = |name: &str| TestInput::Domain(name.into());
    let ip = |ip: &str| TestInput::Ip(ip.parse().unwrap());
    let samples = [
        (domain("example.com"), FilterAction::Block),
        (domain("www.example.com"), FilterAction::Block),
        (domain("example.org"), FilterAction::Proxy),
        (ip("10.1.2.3"), FilterAction::Bypass),
        (ip("192.0.2.1"), FilterAction::Proxy),
    ];
    for old in [
        vec![everything, block.clone(), bypass.clone()],
        vec![block.clone(), bypass.clone()],
    ] {
        let seeded: Vec<_> = stored_rules(&old).into_iter().map(|stored| stored.rule).collect();
        assert_eq!(seeded, [block.clone(), bypass.clone()]);
        for (sample, action) in &samples {
            let decide = |rules: &[FilterRule]| decide_test(&RuleSet::from_user_rules(rules), sample).action;
            assert_eq!((decide(&old), decide(&seeded)), (*action, *action), "{sample:?}");
        }
    }
}

#[skuld::test]
fn the_startup_record_dumps_no_secret() {
    let record = StartupPreferenceV1 {
        on_startup: StartupBehavior::AlwaysConnect,
        candidate: Some(Box::new(old_records::session("home"))),
    };

    let dumped = dump::dump!(&record).to_string();

    assert!(dumped.contains("always_connect"), "{dumped}");
    assert!(dumped.contains("1080"), "{dumped}");
    assert!(!dumped.contains("example.invalid"), "{dumped}");
    assert!(!dumped.contains("super-secret-password"), "{dumped}");
}
