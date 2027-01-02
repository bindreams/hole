use super::*;

// Debug redaction tests -----------------------------------------------------------------------------------------------

#[skuld::test]
fn server_entry_debug_redacts_password() {
    let entry = ServerEntry {
        id: "test-id".to_string(),
        name: "Test".to_string(),
        server: "1.2.3.4".into(),
        server_port: 8388,
        method: "aes-256-gcm".to_string(),
        password: "super-secret-do-not-leak".to_string().into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    };
    let debug_output = format!("{:?}", entry);
    assert!(
        !debug_output.contains("super-secret-do-not-leak"),
        "Debug output must not contain the actual password: {debug_output}"
    );
    assert!(
        debug_output.contains("<redacted>"),
        "Debug output must contain redacted placeholder: {debug_output}"
    );
}

#[skuld::test]
fn server_entry_debug_shows_non_sensitive_fields() {
    let entry = ServerEntry {
        id: "unique-id-123".to_string(),
        name: "MyServer".to_string(),
        server: "10.20.30.40".into(),
        server_port: 9999,
        method: "chacha20-ietf-poly1305".to_string(),
        password: "do-not-show-this".to_string().into(),
        plugin: Some("v2ray-plugin".to_string()),
        plugin_opts: Some("server;tls".to_string()),
        validation: None,
    };
    let debug_output = format!("{:?}", entry);
    assert!(debug_output.contains("unique-id-123"), "should contain id");
    assert!(debug_output.contains("MyServer"), "should contain name");
    assert!(
        !debug_output.contains("10.20.30.40"),
        "server is sensitive and must not appear"
    );
    assert!(debug_output.contains("9999"), "should contain server_port");
    assert!(debug_output.contains("chacha20-ietf-poly1305"), "should contain method");
    assert!(debug_output.contains("v2ray-plugin"), "should contain plugin");
    assert!(debug_output.contains("server;tls"), "should contain plugin_opts");
}

// Filter types --------------------------------------------------------------------------------------------------------

#[skuld::test]
fn filter_rule_roundtrips_via_json() {
    let rule = FilterRule {
        address: "google.com".to_string(),
        matching: MatchType::WithSubdomains,
        action: FilterAction::Bypass,
    };
    let json = serde_json::to_string(&rule).unwrap();
    let parsed: FilterRule = serde_json::from_str(&json).unwrap();
    assert_eq!(rule, parsed);
}

#[skuld::test]
fn match_type_serializes_as_lowercase() {
    let json = serde_json::to_string(&MatchType::WithSubdomains).unwrap();
    assert_eq!(json, r#""with_subdomains""#);
}

#[skuld::test]
fn filter_action_serializes_as_lowercase() {
    let json = serde_json::to_string(&FilterAction::Bypass).unwrap();
    assert_eq!(json, r#""bypass""#);
}

#[skuld::test]
fn startup_behavior_all_variants_roundtrip() {
    for variant in [
        StartupBehavior::DoNotConnect,
        StartupBehavior::RestoreLastState,
        StartupBehavior::AlwaysConnect,
    ] {
        let json = serde_json::to_string(&variant).unwrap();
        let parsed: StartupBehavior = serde_json::from_str(&json).unwrap();
        assert_eq!(variant, parsed);
    }
}

#[skuld::test]
fn theme_all_variants_roundtrip() {
    for variant in [Theme::Light, Theme::Dark, Theme::System] {
        let json = serde_json::to_string(&variant).unwrap();
        let parsed: Theme = serde_json::from_str(&json).unwrap();
        assert_eq!(variant, parsed);
    }
}

// DNS config ==========================================================================================================

#[skuld::test]
fn dns_config_default_is_doh_cloudflare() {
    let cfg = DnsConfig::default();
    assert!(cfg.enabled);
    assert_eq!(cfg.protocol, DnsProtocol::Https);
    assert_eq!(cfg.servers.len(), 2);
    assert_eq!(cfg.servers[0], "1.1.1.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(cfg.servers[1], "1.0.0.1".parse::<std::net::IpAddr>().unwrap());
}

#[skuld::test]
fn dns_protocol_variants_serialize_as_snake_case() {
    assert_eq!(serde_json::to_string(&DnsProtocol::PlainUdp).unwrap(), r#""plain_udp""#);
    assert_eq!(serde_json::to_string(&DnsProtocol::PlainTcp).unwrap(), r#""plain_tcp""#);
    assert_eq!(serde_json::to_string(&DnsProtocol::Tls).unwrap(), r#""tls""#);
    assert_eq!(serde_json::to_string(&DnsProtocol::Https).unwrap(), r#""https""#);
}

#[skuld::test]
fn dns_protocol_variants_all_roundtrip() {
    for variant in [
        DnsProtocol::PlainUdp,
        DnsProtocol::PlainTcp,
        DnsProtocol::Tls,
        DnsProtocol::Https,
    ] {
        let json = serde_json::to_string(&variant).unwrap();
        let parsed: DnsProtocol = serde_json::from_str(&json).unwrap();
        assert_eq!(variant, parsed);
    }
}

#[skuld::test]
fn dns_config_accepts_mixed_v4_v6_servers() {
    let cfg = DnsConfig {
        enabled: true,
        servers: vec!["1.1.1.1".parse().unwrap(), "2606:4700:4700::1111".parse().unwrap()],
        protocol: DnsProtocol::Https,
        allow_insecure_bootstrap: false,
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let parsed: DnsConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, parsed);
    assert!(parsed.servers[1].is_ipv6());
}

#[skuld::test]
fn dns_config_loads_and_drops_legacy_intercept_udp53_key() {
    // An older on-disk config carries the retired intercept_udp53 key. It must
    // still deserialize (unknown key ignored — DnsConfig has no
    // deny_unknown_fields), and re-serializing must not reintroduce the dead key.
    let json = r#"{"enabled":true,"servers":["1.1.1.1"],"protocol":"https","intercept_udp53":false}"#;
    let dns: DnsConfig = serde_json::from_str(json).expect("the old form must still load");
    assert!(dns.enabled);
    let reserialized = serde_json::to_string(&dns).unwrap();
    assert!(
        !reserialized.contains("intercept_udp53"),
        "retired key must not round-trip back out, got: {reserialized}"
    );
}

// Plugin name validation ==============================================================================================

#[skuld::test]
fn valid_plugin_names_accepted() {
    assert!(is_valid_plugin_name("v2ray-plugin"));
    assert!(is_valid_plugin_name("kcptun"));
    assert!(is_valid_plugin_name("simple-obfs"));
    assert!(is_valid_plugin_name("xray-plugin"));
    assert!(is_valid_plugin_name("plugin_v2"));
    assert!(is_valid_plugin_name("plugin.exe"));
}

#[skuld::test]
fn plugin_name_with_forward_slash_rejected() {
    assert!(!is_valid_plugin_name("/usr/bin/evil"));
    assert!(!is_valid_plugin_name("../evil"));
}

#[skuld::test]
fn plugin_name_with_backslash_rejected() {
    assert!(!is_valid_plugin_name("..\\evil"));
    assert!(!is_valid_plugin_name("C:\\Windows\\evil.exe"));
}

#[skuld::test]
fn plugin_name_with_null_byte_rejected() {
    assert!(!is_valid_plugin_name("evil\0"));
}

#[skuld::test]
fn plugin_name_empty_rejected() {
    assert!(!is_valid_plugin_name(""));
}

#[skuld::test]
fn plugin_name_with_space_rejected() {
    assert!(!is_valid_plugin_name("evil plugin"));
}

#[skuld::test]
fn plugin_name_dot_and_dotdot_rejected() {
    assert!(!is_valid_plugin_name("."));
    assert!(!is_valid_plugin_name(".."));
    assert!(!is_valid_plugin_name("..."));
}

#[skuld::test]
fn plugin_name_shell_metacharacters_rejected() {
    assert!(!is_valid_plugin_name("evil;rm"));
    assert!(!is_valid_plugin_name("evil|cat"));
    assert!(!is_valid_plugin_name("evil$PATH"));
    assert!(!is_valid_plugin_name("evil`id`"));
    assert!(!is_valid_plugin_name("evil(1)"));
    assert!(!is_valid_plugin_name("evil{1}"));
}

// allow_insecure_bootstrap ============================================================================================

#[skuld::test]
fn dns_config_default_allow_insecure_bootstrap_is_false() {
    assert!(!DnsConfig::default().allow_insecure_bootstrap);
}

#[skuld::test]
fn dns_config_deserializes_missing_allow_insecure_bootstrap_as_false() {
    // Back-compat: a config written before this field existed must load with
    // the fail-closed default (false), never error on the absent key.
    let json = r#"{
        "enabled": true,
        "servers": ["1.1.1.1", "1.0.0.1"],
        "protocol": "https"
    }"#;
    let dns: DnsConfig = serde_json::from_str(json).expect("legacy DnsConfig must deserialize");
    assert!(!dns.allow_insecure_bootstrap, "absent key must default to false");
    assert!(dns.enabled);
    assert_eq!(dns.protocol, DnsProtocol::Https);
}

#[skuld::test]
fn dns_config_round_trips_allow_insecure_bootstrap() {
    let dns = DnsConfig {
        allow_insecure_bootstrap: true,
        ..DnsConfig::default()
    };
    let json = serde_json::to_string(&dns).expect("serialize");
    let back: DnsConfig = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(dns, back);
    assert!(back.allow_insecure_bootstrap);
}

// Server-address redaction ============================================================================================
//
// The address is documentation-range (RFC 5737) so it appears in no other
// fixture and reads unambiguously as the secret.

const SECRET_ADDR: &str = "203.0.113.7";
const SECRET_PW: &str = "super-secret-do-not-leak";

fn secret_entry() -> ServerEntry {
    ServerEntry {
        id: "8f2a1c04-0000-0000-0000-000000000000".to_string(),
        name: "Test".to_string(),
        server: SECRET_ADDR.into(),
        server_port: 8388,
        method: "aes-256-gcm".to_string(),
        password: SECRET_PW.to_string().into(),
        plugin: None,
        plugin_opts: None,
        validation: None,
    }
}

#[skuld::test]
fn server_entry_debug_omits_the_address() {
    let rendered = format!("{:?}", secret_entry());
    assert!(
        !rendered.contains(SECRET_ADDR),
        "Debug must not carry the server address: {rendered}"
    );
}

/// On the **container**, not the newtype. `dump!`'s ladder resolves per
/// top-level expression: `ServerEntry` derives `Serialize`, so without its
/// own `Dump` impl the whole serde tree is rendered and a transparent
/// newtype serializes as its inner string — `ServerAddress::dump` is never
/// reached. A test on the newtype alone proves nothing about this.
#[skuld::test]
fn server_entry_dump_omits_the_address() {
    let rendered = dump::dump!(&secret_entry()).to_string();
    assert!(
        !rendered.contains(SECRET_ADDR),
        "dump! must not carry the server address: {rendered}"
    );
    assert!(
        !rendered.contains(SECRET_PW),
        "the same ladder bypasses ServerEntry's password-redacting Debug: {rendered}"
    );
}

#[skuld::test]
fn server_address_dump_renders_as_a_secret() {
    let addr = ServerAddress::new(SECRET_ADDR);
    let rendered = dump::dump!(&addr).to_string();
    assert!(!rendered.contains(SECRET_ADDR), "{rendered}");
    assert!(rendered.contains("REDACTED"), "{rendered}");
}

#[skuld::test]
fn password_debug_is_redacted() {
    let password = Password::new(SECRET_PW);
    assert_eq!(format!("{password:?}"), "Password(<redacted>)");
}

#[skuld::test]
fn password_dump_renders_as_a_secret() {
    let password = Password::new(SECRET_PW);
    let rendered = dump::dump!(&password).to_string();
    assert!(!rendered.contains(SECRET_PW), "{rendered}");
    assert!(rendered.contains("REDACTED"), "{rendered}");
}

/// `#[serde(transparent)]` keeps the on-disk and on-the-wire form a bare
/// string, so a bridge of either vintage still parses the other's
/// `ProxyConfig`.
#[skuld::test]
fn password_json_form_is_a_bare_string() {
    let entry = secret_entry();
    let json = serde_json::to_value(&entry).expect("serialize");
    assert_eq!(json["password"], serde_json::Value::String(SECRET_PW.to_string()));

    let back: ServerEntry = serde_json::from_value(json).expect("deserialize");
    assert_eq!(back.password.expose(), SECRET_PW);
}

#[skuld::test]
fn server_entry_json_round_trips_the_exact_address() {
    let entry = secret_entry();
    let json = serde_json::to_string(&entry).expect("serialize");
    assert!(json.contains(SECRET_ADDR), "the stored form must keep the real address");
    let back: ServerEntry = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.server.expose(), SECRET_ADDR);
}

/// The content-safe replacement for `serde_json::Error`'s own `Display`,
/// which echoes the bytes around the failure — for any payload Hole parses,
/// that can be the password.
#[skuld::test]
fn describe_parse_error_never_echoes_the_input() {
    // A password mistyped as a JSON number: the value serde_json names IS the
    // secret.
    const MISTYPED_PW: &str = "9876543210";
    let json = format!(
        r#"{{"id":"x","name":"x","server":"203.0.113.7","server_port":8388,"method":"aes-256-gcm","password":{MISTYPED_PW}}}"#
    );
    let e = serde_json::from_str::<ServerEntry>(&json).expect_err("must not parse");

    // Guard: without it this passes against a serde_json that stopped echoing.
    assert!(
        e.to_string().contains(MISTYPED_PW),
        "guard: serde_json echoes the offending value: {e}"
    );

    let described = describe_parse_error(&e);
    assert!(!described.contains(MISTYPED_PW), "the secret survived: {described}");
    assert!(described.contains("line 1"), "position must survive: {described}");
}

// Secret-newtype shape ------------------------------------------------------------------------------------------------

/// `Password` and `ServerAddress` are pinned by *shape*, not only by
/// consequence.
///
/// The consequence — a rendered secret — is already caught two ways for
/// `Debug` and for `dump!`. But `impl Display for Password` or
/// `impl Deref<Target = str> for Password` compiles cleanly and fails no
/// test: the single named exit (`expose()`) silently becomes two, and
/// `rg '\.expose\(\)'` stops enumerating the sites that read a real secret.
/// These probes fail to compile today; the day one of them compiles is the
/// day this test fails.
///
/// The `.stderr` fixtures are regenerated with `TRYBUILD=overwrite cargo test
/// -p hole-common -- the_secret_newtypes_have_no_second_exit`; the toolchain
/// is pinned in `rust-toolchain.toml`, so they move only when it does.
#[skuld::test]
fn the_secret_newtypes_have_no_second_exit() {
    trybuild::TestCases::new().compile_fail("tests/secret_shape/*.rs");
}
