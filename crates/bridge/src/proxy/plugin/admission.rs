//! Which plugin, with which options, a start or a server test accepts.

use garter::OptionSegment;
use hole_common::config::ServerEntry;

use crate::proxy::{BundledPlugin, HandoffKey, PluginSource, ProxyError};

/// A plugin and the options it was accepted with. Only [`new`](Self::new) builds one, so no chain is started on options
/// that do not parse, or that set an end of the handoff for a plugin that takes Hole's directives.
pub struct AdmittedPlugin<'a> {
    plugin: BundledPlugin,
    opts: Option<&'a str>,
    segments: Vec<OptionSegment<'a>>,
}

impl<'a> AdmittedPlugin<'a> {
    /// Refuses `opts` that do not parse, and, for a plugin that takes Hole's directives, `opts` that set an end of the
    /// handoff ([`HandoffKey`]).
    pub fn new(plugin: BundledPlugin, opts: Option<&'a str>) -> Result<Self, ProxyError> {
        let descriptor = plugin.descriptor();
        let segments = garter::split_plugin_options(opts.unwrap_or_default()).map_err(|source| {
            ProxyError::MalformedPluginOptions {
                plugin: descriptor.name,
                source,
            }
        })?;
        if descriptor.takes_hole_directives {
            // Keys compare as the plugin reads them.
            let handoff: Vec<HandoffKey> = HandoffKey::ALL
                .into_iter()
                .filter(|key| segments.iter().any(|s| s.key == key.name()))
                .collect();
            if !handoff.is_empty() {
                return Err(ProxyError::PluginOptionSetsHandoff(handoff));
            }
        }
        Ok(Self { plugin, opts, segments })
    }

    pub(crate) fn plugin(&self) -> &BundledPlugin {
        &self.plugin
    }

    /// The options as written.
    pub(crate) fn opts(&self) -> Option<&'a str> {
        self.opts
    }

    /// The options split as the plugin reads them.
    pub(super) fn segments(&self) -> &[OptionSegment<'a>] {
        &self.segments
    }
}

/// The plugin `server` names, or why a start or a server test refuses it: Hole cannot run it, or
/// [`AdmittedPlugin::new`] refuses its options. It reads only the plugin folder, so callers ask before they dial,
/// release or stop anything.
pub(crate) fn admit_plugin<'a>(
    source: &PluginSource,
    server: &'a ServerEntry,
) -> Result<Option<AdmittedPlugin<'a>>, ProxyError> {
    let Some(name) = server.plugin.as_deref() else {
        return Ok(None);
    };
    AdmittedPlugin::new(source.resolve(name)?, server.plugin_opts.as_deref()).map(Some)
}
