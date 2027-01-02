//! The one place a session's config is built.

use std::num::NonZeroU16;

use hole_common::config::ServerEntry;
use hole_common::protocol::{ProxyConfig, SessionSource, TunnelMode, UnfinishedUpdate};
use hole_common::settings::SystemSettings;

use crate::settings::Settings;

/// Why there is no config to connect with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoConfig {
    #[error("no server is selected")]
    NoServerSelected,
    #[error("the settings cannot be read")]
    SettingsUnreadable,
    /// `Display` is what a person is told.
    #[error("{}", .0.message())]
    UpdateUnfinished(UnfinishedUpdate),
}

/// The config of a session from `source`, with the `settings` as they are now.
pub fn session_config(source: &SessionSource, settings: &Settings) -> Result<ProxyConfig, NoConfig> {
    match source {
        SessionSource::Explicit(config) => Ok((**config).clone()),
        SessionSource::Settings => match settings {
            Settings::Read { settings, .. } => from_settings(settings),
            Settings::Unreadable => Err(NoConfig::SettingsUnreadable),
            Settings::ReadFailed { .. } => Err(NoConfig::SettingsUnreadable),
            Settings::UpdateUnfinished(unfinished) => Err(NoConfig::UpdateUnfinished(unfinished.clone())),
        },
    }
}

/// Whether a session from the settings `after` a change is made from another config than one from those `before`. Its
/// filters do not count: a session takes them while it runs. Nor does what the last test found of the server.
pub(crate) fn makes_another_config(before: &Settings, after: &SystemSettings) -> bool {
    let compared = |config: Result<ProxyConfig, NoConfig>| {
        config.map(|config| ProxyConfig {
            filters: Vec::new(),
            server: ServerEntry {
                validation: None,
                ..config.server
            },
            ..config
        })
    };
    compared(session_config(&SessionSource::Settings, before)) != compared(from_settings(after))
}

/// How a session of `source` carries traffic.
pub fn tunnel_mode(source: &SessionSource) -> TunnelMode {
    match source {
        SessionSource::Settings => TunnelMode::Full,
        SessionSource::Explicit(config) => config.tunnel_mode,
    }
}

/// With `proxy_server_enabled` off, no listener is asked for: a pure-VPN start.
fn from_settings(settings: &SystemSettings) -> Result<ProxyConfig, NoConfig> {
    // Destructured, so that a new setting does not compile until someone decides what it does to a session.
    let SystemSettings {
        servers,
        selected_server,
        local_port,
        local_port_http,
        proxy_server_enabled,
        proxy_socks5,
        proxy_http,
        filters,
        dns,
        on_startup: _,
        diagnostic_plugin_tap,
    } = settings;
    let selected = selected_server.as_ref().ok_or(NoConfig::NoServerSelected)?;
    let server = servers
        .iter()
        .find(|server| server.id == *selected)
        .ok_or(NoConfig::NoServerSelected)?;
    Ok(ProxyConfig {
        server: server.clone(),
        local_port: NonZeroU16::get(*local_port),
        tunnel_mode: tunnel_mode(&SessionSource::Settings),
        filters: filters.iter().map(|stored| stored.rule.clone()).collect(),
        dns: dns.clone(),
        proxy_socks5: *proxy_socks5 && *proxy_server_enabled,
        proxy_http: *proxy_http && *proxy_server_enabled,
        local_port_http: NonZeroU16::get(*local_port_http),
        diagnostic_plugin_tap: *diagnostic_plugin_tap,
    })
}

#[cfg(test)]
#[path = "session_config_tests.rs"]
mod session_config_tests;
