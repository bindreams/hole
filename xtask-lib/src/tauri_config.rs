//! The Tauri config of a target as `tauri-build` reads it: `tauri.conf.json` with the platform file
//! (`tauri.macos.conf.json`, ...) merged over it. One reader, so the build script, its sidecar stubs and the
//! conformance tests never disagree about what a platform's config says.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// The merged config for `triple` read from `config_dir`, and the files it read (the ones a build script must watch).
pub fn merged_tauri_config(triple: &str, config_dir: &Path) -> Result<(serde_json::Value, Vec<PathBuf>)> {
    let target = tauri_utils::platform::Target::from_triple(triple);
    tauri_utils::config::parse::read_from(target, config_dir)
        .with_context(|| format!("failed to read the Tauri config for {triple}"))
}

/// `base` with `tauri_config`, the `TAURI_CONFIG` environment variable (a JSON merge patch), merged over it: the config
/// the app is built with.
pub fn with_env_patch(mut base: serde_json::Value, tauri_config: Option<&str>) -> Result<serde_json::Value> {
    if let Some(patch) = tauri_config {
        let patch: serde_json::Value = serde_json::from_str(patch).context("TAURI_CONFIG is not valid JSON")?;
        json_patch::merge(&mut base, &patch);
    }
    Ok(base)
}
