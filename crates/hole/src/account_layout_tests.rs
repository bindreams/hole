use std::path::Path;

use serde_json::json;
use util::versioned_file::{UnreadableKind, VersionedFile};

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
        OldSettings::Read(UserConfig {
            theme,
            elevation_prompt_shown,
        })
    };
    let raw = || match read(dir, "not json") {
        Loaded::Corrupt { raw, .. } => raw,
        other => panic!("{other:?}"),
    };
    let unreadable = |kind| Loaded::Unreadable {
        error: std::sync::Arc::new(std::io::Error::other("refused")),
        kind,
    };
    let table = [
        ("no file", absent, OldSettings::Absent),
        (
            "both fields",
            read(dir, r#"{"theme":"light","elevation_prompt_shown":true}"#),
            config(Theme::Light, true),
        ),
        ("neither field", read(dir, "{}"), config(Theme::default(), false)),
        ("not json", read(dir, "not json"), OldSettings::Unusable),
        (
            "an unknown theme",
            read(dir, r#"{"theme":"sepia"}"#),
            OldSettings::Unusable,
        ),
        (
            "a later version",
            read(dir, r#"{"version":2,"theme":"dark"}"#),
            OldSettings::Unusable,
        ),
        (
            "dropped",
            Loaded::Obsolete { found: 0, raw: raw() },
            OldSettings::Unusable,
        ),
        ("a link", unreadable(UnreadableKind::NotAFile), OldSettings::Unusable),
        (
            "another account's",
            unreadable(UnreadableKind::ForeignFile),
            OldSettings::Unusable,
        ),
    ];
    for (case, old, expected) in table {
        assert_eq!(user_config_of(&old), expected, "{case}");
    }
}

// An old file that was not used =======================================================================================

fn stamped_layout(dir: &Path) -> serde_json::Value {
    let stamp = std::fs::read(dir.join(AccountLayout::STAMP_FILE)).unwrap();
    serde_json::from_slice::<serde_json::Value>(&stamp).unwrap()["layout"].clone()
}

/// The first start names the old file, and the next one does not.
fn assert_named_once(dir: &Path) {
    let first = UserStore::open(dir);
    assert_eq!(first.unused_old_settings(), Some(CONFIG_FILE));
    assert_eq!(first.load(), UserConfig::default());
    assert_eq!(stamped_layout(dir), 1);
    assert_eq!(UserStore::open(dir).unused_old_settings(), None, "at the next start");
}

#[skuld::test]
fn an_old_settings_file_that_cannot_be_understood_is_named_once_and_left_alone() {
    for config in ["not json", r#"{"theme":"sepia"}"#, r#"{"version":2,"theme":"light"}"#] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CONFIG_FILE), config).unwrap();

        assert_named_once(dir.path());

        assert_eq!(std::fs::read_to_string(dir.path().join(CONFIG_FILE)).unwrap(), config);
    }
}

#[skuld::test]
fn a_link_in_the_place_of_the_old_settings_file_is_named_once_and_left_alone() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("hole");
    let target = parent.path().join("dotfiles");
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&target).unwrap();
    util::dir::testing::plant_link(&target, &dir.join(CONFIG_FILE));

    assert_named_once(&dir);

    let left = std::fs::symlink_metadata(dir.join(CONFIG_FILE)).unwrap();
    assert!(left.file_type().is_symlink(), "{left:?}");
}

#[skuld::test]
fn an_old_settings_file_that_is_read_or_missing_is_not_named() {
    for config in [Some(r#"{"theme":"light"}"#), None] {
        let dir = tempfile::tempdir().unwrap();
        if let Some(config) = config {
            std::fs::write(dir.path().join(CONFIG_FILE), config).unwrap();
        }

        assert_eq!(UserStore::open(dir.path()).unused_old_settings(), None, "{config:?}");
    }
}

/// The step runs again when the folder's stamp is lost. The settings it made are still there then, so nothing is at the
/// defaults.
#[skuld::test]
fn a_run_after_a_lost_stamp_does_not_name_the_old_file_over_kept_settings() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::fs::write(dir.join(CONFIG_FILE), r#"{"theme":"light"}"#).unwrap();
    UserStore::open(dir);
    std::fs::remove_file(dir.join(AccountLayout::STAMP_FILE)).unwrap();
    std::fs::write(dir.join(CONFIG_FILE), "not json").unwrap();

    let again = UserStore::open(dir);

    assert_eq!(again.unused_old_settings(), None);
    assert_eq!(again.load().theme, Theme::Light);
}
