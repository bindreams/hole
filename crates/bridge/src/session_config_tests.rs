use super::*;
use hole_common::config::{
    DnsConfig, DnsProtocol, FilterAction, FilterRule, MatchType, ServerEntry, StartupBehavior, ValidationState,
};
use hole_common::settings::{Revision, RuleId, StoredRule};

fn server(id: &str) -> ServerEntry {
    ServerEntry {
        id: id.into(),
        name: format!("server {id}"),
        server: format!("{id}.example.invalid").as_str().into(),
        server_port: 8388,
        method: "aes-256-gcm".into(),
        password: "pw".to_owned().into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

fn rule() -> FilterRule {
    FilterRule {
        address: "example.com".into(),
        matching: MatchType::Exactly,
        action: FilterAction::Block,
    }
}

fn dns() -> DnsConfig {
    DnsConfig {
        enabled: true,
        servers: vec!["9.9.9.9".parse().unwrap()],
        protocol: DnsProtocol::Https,
        allow_insecure_bootstrap: true,
    }
}

/// Every setting that reaches a session differs from its default.
fn settings() -> SystemSettings {
    SystemSettings {
        servers: vec![server("a"), server("b")],
        selected_server: Some("b".into()),
        local_port: NonZeroU16::new(5001).unwrap(),
        local_port_http: NonZeroU16::new(5002).unwrap(),
        proxy_server_enabled: true,
        proxy_socks5: true,
        proxy_http: true,
        filters: vec![StoredRule {
            id: RuleId("r1".into()),
            rule: rule(),
        }],
        dns: dns(),
        diagnostic_plugin_tap: true,
        ..SystemSettings::default()
    }
}

fn read(settings: SystemSettings) -> Settings {
    Settings::Read {
        revision: Revision::absent(),
        settings,
        unused_records: Vec::new(),
    }
}

/// What a session from [`settings`] is.
fn expected() -> ProxyConfig {
    ProxyConfig {
        server: server("b"),
        local_port: 5001,
        tunnel_mode: TunnelMode::Full,
        filters: vec![rule()],
        dns: dns(),
        proxy_socks5: true,
        proxy_http: true,
        local_port_http: 5002,
        diagnostic_plugin_tap: true,
    }
}

fn explicit() -> ProxyConfig {
    ProxyConfig {
        server: server("elsewhere"),
        local_port: 6001,
        tunnel_mode: TunnelMode::SocksOnly,
        ..expected()
    }
}

#[skuld::test]
fn session_config_table() {
    use NoConfig::{NoServerSelected, SettingsUnreadable};
    let with = |change: fn(&mut SystemSettings)| {
        let mut settings = settings();
        change(&mut settings);
        read(settings)
    };
    let listeners = |proxy_socks5, proxy_http| ProxyConfig {
        proxy_socks5,
        proxy_http,
        ..expected()
    };
    let failed = Settings::ReadFailed {
        kind: std::io::ErrorKind::Other,
    };
    let from_settings = [
        ("the selected server", with(|_| {}), Ok(expected())),
        (
            "both listeners behind the master switch",
            with(|s| s.proxy_server_enabled = false),
            Ok(listeners(false, false)),
        ),
        (
            "SOCKS5 alone off",
            with(|s| s.proxy_socks5 = false),
            Ok(listeners(false, true)),
        ),
        (
            "HTTP alone off",
            with(|s| s.proxy_http = false),
            Ok(listeners(true, false)),
        ),
        (
            "no selection",
            with(|s| s.selected_server = None),
            Err(NoServerSelected),
        ),
        (
            "a selected server that is gone",
            with(|s| s.selected_server = Some("gone".into())),
            Err(NoServerSelected),
        ),
        (
            "a fresh install",
            read(SystemSettings::default()),
            Err(NoServerSelected),
        ),
        ("an unreadable file", Settings::Unreadable, Err(SettingsUnreadable)),
        ("a failed read", failed, Err(SettingsUnreadable)),
    ];
    let own = SessionSource::Explicit(Box::new(explicit()));
    for (case, settings, answer) in from_settings {
        assert_eq!(session_config(&SessionSource::Settings, &settings), answer, "{case}");
        assert_eq!(
            session_config(&own, &settings),
            Ok(explicit()),
            "an own config with {case}"
        );
    }
}

/// A later try reads the routes by [`tunnel_mode`], without a config.
#[skuld::test]
fn the_mode_of_a_source_is_that_of_its_config() {
    let explicit = |tunnel_mode| {
        let config = ProxyConfig {
            tunnel_mode,
            ..explicit()
        };
        SessionSource::Explicit(Box::new(config))
    };
    for source in [
        SessionSource::Settings,
        explicit(TunnelMode::Full),
        explicit(TunnelMode::SocksOnly),
    ] {
        let config = session_config(&source, &read(settings())).unwrap();
        assert_eq!(tunnel_mode(&source), config.tunnel_mode, "{source:?}");
    }
}

#[skuld::test]
fn another_config_is_one_that_only_a_new_session_can_take() {
    type Edit = fn(&mut SystemSettings);
    let rows: [(&str, bool, Edit); 15] = [
        ("nothing", false, |_| {}),
        ("another server selected", true, |s| {
            s.selected_server = Some("a".into())
        }),
        ("none selected", true, |s| s.selected_server = None),
        ("the selected server deleted", true, |s| drop(s.servers.pop())),
        ("another server deleted", false, |s| drop(s.servers.remove(0))),
        ("a server added", false, |s| s.servers.push(server("c"))),
        ("the selected server tested", false, |s| {
            s.servers[1].validation = Some(ValidationState::after_connect(None));
        }),
        ("the port", true, |s| s.local_port = NonZeroU16::new(5003).unwrap()),
        ("the HTTP port", true, |s| {
            s.local_port_http = NonZeroU16::new(5003).unwrap()
        }),
        ("no proxy server", true, |s| s.proxy_server_enabled = false),
        ("no SOCKS5", true, |s| s.proxy_socks5 = false),
        ("DNS", true, |s| s.dns.enabled = false),
        ("the filters", false, |s| s.filters.clear()),
        ("what happens on startup", false, |s| {
            s.on_startup = StartupBehavior::AlwaysConnect
        }),
        ("the plugin tap", true, |s| s.diagnostic_plugin_tap = false),
    ];
    for (change, another, edit) in rows {
        let mut after = settings();
        edit(&mut after);
        assert_eq!(makes_another_config(&read(settings()), &after), another, "{change}");
    }
    assert!(makes_another_config(&Settings::Unreadable, &settings()));
}
