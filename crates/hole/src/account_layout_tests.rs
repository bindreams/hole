use std::path::Path;

use serde_json::json;
use util::versioned_file::VersionedFile;

use super::*;
use crate::user_store::UserStore;

const CONFIG_FILE: &str = LegacyConfig::FILE_NAME;
const PASSWORD: &str = "correct horse";

fn config_0_7_2() -> serde_json::Value {
    json!({
        "servers": [{
            "id": "5e0c1f4e-5b1f-4c62-9d4e-0f2f3e1d7a10", "name": "Home", "server": "home.example.com",
            "server_port": 443, "method": "chacha20-ietf-poly1305", "password": PASSWORD,
            "plugin": "galoshes", "plugin_opts": null, "validation": null
        }],
        "selected_server": "5e0c1f4e-5b1f-4c62-9d4e-0f2f3e1d7a10",
        "local_port": 4073,
        "enabled": true,
        "elevation_prompt_shown": true,
        "filters": [{ "address": "example.org", "matching": "with_subdomains", "action": "bypass" }],
        "on_startup": "restore_last_state",
        "theme": "light",
        "proxy_server_enabled": true,
        "proxy_socks5": true,
        "proxy_http": false,
        "dns": {
            "enabled": true, "servers": ["1.1.1.1", "1.0.0.1"], "protocol": "https", "allow_insecure_bootstrap": false
        },
        "local_port_http": 4074,
        "diagnostic_plugin_tap": false
    })
}

/// Hole 0.3.0 had no per-server `validation` and no `allow_insecure_bootstrap`.
fn config_0_3_0() -> serde_json::Value {
    let mut config = config_0_7_2();
    config["servers"][0].as_object_mut().unwrap().remove("validation");
    config["dns"]
        .as_object_mut()
        .unwrap()
        .remove("allow_insecure_bootstrap");
    config
}

fn assert_keeps_the_theme_and_the_memo(config: serde_json::Value) {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let config = serde_json::to_vec_pretty(&config).unwrap();
    std::fs::write(dir.join(CONFIG_FILE), &config).unwrap();

    let kept = UserStore::open(dir).load();

    let expected = UserConfig {
        theme: Theme::Light,
        elevation_prompt_shown: true,
    };
    assert_eq!(kept, expected);
    assert_eq!(UserStore::open(dir).load(), expected, "at the next start");
    assert_eq!(std::fs::read(dir.join(CONFIG_FILE)).unwrap(), config);
    let stored = std::fs::read_to_string(dir.join(UserConfig::FILE_NAME)).unwrap();
    assert!(
        !stored.contains("home.example.com") && !stored.contains(PASSWORD),
        "{stored}"
    );
}

#[skuld::test]
fn an_update_keeps_the_theme() {
    assert_keeps_the_theme_and_the_memo(config_0_7_2());
}

#[skuld::test]
fn an_update_from_0_3_keeps_the_theme() {
    assert_keeps_the_theme_and_the_memo(config_0_3_0());
}

fn read(dir: &Path, config: &str) -> Loaded<LegacyConfig> {
    std::fs::write(dir.join(CONFIG_FILE), config).unwrap();
    VersionedFile::new(dir).observe().loaded
}

#[skuld::test]
fn user_config_of_table() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let absent = VersionedFile::new(dir).observe().loaded;
    let config = |theme, elevation_prompt_shown| {
        Some(UserConfig {
            theme,
            elevation_prompt_shown,
        })
    };
    let raw = || match read(dir, "not json") {
        Loaded::Corrupt { raw, .. } => raw,
        other => panic!("{other:?}"),
    };
    let unreadable = Loaded::Unreadable {
        error: std::sync::Arc::new(std::io::Error::other("refused")),
        kind: util::versioned_file::UnreadableKind::NotAFile,
    };
    let table = [
        ("no file", absent, None),
        (
            "both fields",
            read(dir, r#"{"theme":"light","elevation_prompt_shown":true}"#),
            config(Theme::Light, true),
        ),
        ("neither field", read(dir, "{}"), config(Theme::default(), false)),
        ("not json", read(dir, "not json"), None),
        ("an unknown theme", read(dir, r#"{"theme":"sepia"}"#), None),
        ("a later version", read(dir, r#"{"version":2,"theme":"dark"}"#), None),
        ("dropped", Loaded::Obsolete { found: 0, raw: raw() }, None),
        ("refused", unreadable, None),
    ];
    for (case, old, expected) in table {
        assert_eq!(user_config_of(&old), expected, "{case}");
    }
}
