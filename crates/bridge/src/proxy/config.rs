// Shadowsocks config construction, error types, and TUN/plugin constants.
//
// `proxy.rs` holds the `Proxy` / `RunningProxy` trait definitions and
// `proxy/shadowsocks.rs` their production implementation.

use crate::session_config::NoConfig;
use hole_common::protocol::ProxyConfig;
use shadowsocks::config::{Mode, ServerAddr, ServerConfigError};
use shadowsocks::ServerConfig;
use shadowsocks_service::config::{
    Config, ConfigType, LocalConfig, LocalInstanceConfig, ProtocolType, ServerInstanceConfig,
};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use thiserror::Error;
use tun_engine::device::interface::INTERFACE_BOUND;
use tun_engine::gateway::GatewayError;

// Errors ==============================================================================================================

/// Why the configured password is unusable as key material for the cipher.
///
/// A closed set of causes carrying no decode detail, which is the entire
/// point: upstream's [`ServerConfigError`] renders the offending base64
/// symbol and its offset — one character of the user's key and where to find
/// it — and a `ProxyError`'s `Display` reaches a GUI toast and `bridge.log`.
/// The lengths the two length faults carry are the whole diagnostic and are
/// not key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyMaterialFault {
    #[error("the password is not valid base64")]
    PskNotBase64,
    #[error("an identity key in the password is not valid base64")]
    IdentityKeyNotBase64,
    #[error("the password decodes to {found} bytes, but this cipher needs {expected}")]
    PskLength { expected: usize, found: usize },
    #[error("an identity key decodes to {found} bytes, but this cipher needs {expected}")]
    IdentityKeyLength { expected: usize, found: usize },
}

/// Per-variant policy on the type: the ONE exhaustive match on
/// [`ServerConfigError`] in the workspace. No `_` arm — a new upstream
/// variant fails compilation here rather than defaulting into a message that
/// carries its `Display`. `shadowsocks` is pinned to an exact version, so that
/// break arrives with a deliberate bump.
///
/// `pub(crate)` for [`crate::server_test`], which builds its own
/// `ServerConfig` and has the same leak on the same error.
pub(crate) fn classify_key_material(e: ServerConfigError) -> KeyMaterialFault {
    match e {
        ServerConfigError::InvalidKeyEncoding(..) => KeyMaterialFault::PskNotBase64,
        ServerConfigError::InvalidUserKeyEncoding(..) => KeyMaterialFault::IdentityKeyNotBase64,
        ServerConfigError::InvalidKeyLength(_, expected, found) => KeyMaterialFault::PskLength { expected, found },
        ServerConfigError::InvalidUserKeyLength(_, expected, found) => {
            KeyMaterialFault::IdentityKeyLength { expected, found }
        }
    }
}

/// A plugin option that names an end of the handoff. Hole passes both ends to the plugin in `SS_*`, and ex-ray lets
/// an option of the same name win over them, so the plugin would dial or listen somewhere Hole does not route, guard
/// or permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffKey {
    RemoteAddr,
    RemotePort,
    LocalAddr,
    LocalPort,
}

impl HandoffKey {
    pub const ALL: [Self; 4] = [Self::RemoteAddr, Self::RemotePort, Self::LocalAddr, Self::LocalPort];

    /// The option's name as the plugin reads it.
    pub fn name(self) -> &'static str {
        match self {
            Self::RemoteAddr => "remoteAddr",
            Self::RemotePort => "remotePort",
            Self::LocalAddr => "localAddr",
            Self::LocalPort => "localPort",
        }
    }

    /// What the option takes the place of.
    fn overrides(self) -> &'static str {
        match self {
            Self::RemoteAddr => "the server's address",
            Self::RemotePort => "the server's port",
            Self::LocalAddr => "the local address Hole chooses",
            Self::LocalPort => "the local port Hole chooses",
        }
    }

    /// The field of the server's config that takes a wanted value. None for the local end, which only Hole chooses.
    fn server_field(self) -> Option<&'static str> {
        match self {
            Self::RemoteAddr => Some("address"),
            Self::RemotePort => Some("port"),
            Self::LocalAddr => None,
            Self::LocalPort => None,
        }
    }
}

/// The message of [`ProxyError::PluginOptionSetsHandoff`].
fn handoff_refusal(keys: &[HandoffKey]) -> String {
    let names: Vec<String> = keys.iter().map(|key| format!("\"{}\"", key.name())).collect();
    let overridden: Vec<String> = keys.iter().map(|key| key.overrides().to_string()).collect();
    let (verb, them) = match keys {
        [_] => ("overrides", "it"),
        _ => ("override", "them"),
    };
    let conditions: String = keys
        .iter()
        .filter_map(|key| key.server_field().map(|field| (key.name(), field)))
        .map(|(name, field)| {
            format!(" If the {field} in \"{name}\" is the one you want, put it in the server's {field} field.")
        })
        .collect();
    format!(
        "This server's plugin options contain {}, which {verb} {}. In the config file you imported, remove {them}.\
         {conditions} Then remove the server from the list and import the file again.",
        listed(&names),
        listed(&overridden),
    )
}

/// `items` as a sentence lists them: "a", "a and b", "a, b and c".
fn listed(items: &[String]) -> String {
    match items.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => items.concat(),
    }
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("invalid cipher method: {0}")]
    InvalidMethod(String),
    /// The cipher name parsed, but the password is not usable as its key —
    /// the 2022-blake3 ciphers take base64 key material, so
    /// `ServerConfig::new` can reject a password the method check accepted.
    ///
    /// A separate variant from [`InvalidMethod`](Self::InvalidMethod), which
    /// is a cipher name Hole does not know: these are different faults in
    /// different fields, and reporting one as the other sends the user to
    /// edit the wrong box. PII-free by construction — see
    /// [`KeyMaterialFault`].
    #[error("invalid key for cipher {method}: {fault}")]
    InvalidKeyMaterial { method: String, fault: KeyMaterialFault },
    #[error("proxy runtime error: {0}")]
    Runtime(#[from] std::io::Error),
    /// Gateway failure; log it as an error value.
    #[error("gateway detection failed: {0}")]
    Gateway(#[source] GatewayError),
    /// Private DoH bootstrap could not resolve the proxy server's hostname and
    /// `dns.allow_insecure_bootstrap` is off. PII-free `Display` (the wrapped
    /// error names neither host nor path) so it is safe to surface verbatim to
    /// the start-error toast; the hostname is logged at the resolve call site.
    #[error("{0}")]
    DohBootstrap(#[from] crate::dns::bootstrap::BootstrapError),
    #[error("route setup failed: {0}")]
    RouteSetup(String),
    /// The operating system removed the TUN device while the start used it. A new start gets a new device.
    #[error("Hole's network adapter went away while the connection was being set up")]
    DeviceLost(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// Windows gave the adapter no IPv4 interface, or took it away during the start and did not give it back. It is not
    /// known to have removed the adapter, so a start does not begin again by itself.
    #[error("Hole's network adapter got no IPv4 from Windows within {} seconds. A program or a policy may be turning it off for new adapters, or Windows is removing the adapter.", INTERFACE_BOUND.as_secs())]
    NoIpv4,
    /// Windows took an IP interface of the adapter away after the start had set it up, and with it the address and the
    /// routes, also if the interface is back. The adapter is not known to be lost, so a start does not begin again by
    /// itself.
    #[error("Windows took the address of Hole's network adapter away while the connection was being set up")]
    AddressTaken,
    /// An adapter has an address that Hole's needs.
    #[error(transparent)]
    AddressConflict(tun_engine::AddressConflict),
    /// The packet engine ended by itself during the start, and not because its adapter was lost. Why is in the log.
    #[error("Hole's packet engine stopped while the connection was being set up")]
    EngineStopped(crate::dispatcher::DriverExit),
    /// There is no config to connect with. Refused before anything is touched.
    #[error(transparent)]
    NoConfig(#[from] NoConfig),
    #[error("proxy already running")]
    AlreadyRunning,
    /// The bridge tries to connect again by itself: Disconnect before connecting to something else.
    #[error("Hole tries to connect again already")]
    Reconnecting,
    /// The start was cancelled via `CancellationToken` before it could complete.
    /// Not recorded as `last_error` — the user asked for the cancel, so it is not
    /// a diagnostic failure.
    #[error("cancelled")]
    Cancelled,
    #[error("wintun.dll not found (tried: {})", .tried.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "))]
    WintunMissing { tried: Vec<PathBuf> },
    #[error("wintun.dll load failed at {}: {message}", .path.display())]
    WintunLoad { path: PathBuf, message: String },
    #[error("plugin error: {0}")]
    Plugin(String),
    /// The configured plugin is not one Hole ships, or its binary cannot be
    /// found next to the bridge. Refused before anything is spawned.
    #[error(transparent)]
    PluginResolve(#[from] PluginResolveError),
    /// Plugin options a SIP003 parser rejects. Refused rather than forwarded:
    /// ex-ray fails fatally on the same string, so refusing here fails earlier
    /// and attributably. PII-free
    /// `Display` by construction — the wrapped `MalformedOptions` names the
    /// fault class and a segment index, never the segment, which can carry a
    /// per-connection secret.
    #[error("malformed plugin options: {plugin}: {source}")]
    MalformedPluginOptions {
        plugin: &'static str,
        #[source]
        source: garter::MalformedOptions,
    },
    /// Plugin options set ends of the handoff: each such key once, in [`HandoffKey::ALL`] order. Refused by presence,
    /// whatever the value. The message never holds the value. The server has to leave the list before the import, which
    /// skips an entry that matches a listed one by address, port, method and password, whatever its plugin options. The
    /// file comes first: removing the server cannot be undone, and they may no longer have the file.
    #[error("{}", handoff_refusal(.0))]
    PluginOptionSetsHandoff(Vec<HandoffKey>),
    /// A plugin reported a typed bind conflict (`StartError::BindConflict`
    /// via sitrep) at its local listener. This is the retryable
    /// class: `proxy_err_to_io_err` synthesizes an `AddrInUse`-kind
    /// `io::Error` from it so `bind_ephemeral` allocates a fresh port and
    /// retries. The `errno` is the plugin's host-native OS error (0 if
    /// unknown), preserved for `bridge.log` diagnostics.
    #[error("plugin bind conflict on {addr} (errno {errno})")]
    BindRace { errno: i32, addr: SocketAddr },
    /// `tunnel_mode == Full` with the HTTP listener enabled requires the
    /// user-facing SOCKS5 listener: the TUN data plane either rides the
    /// user-facing SOCKS5 listener on `local_port`, or — when no
    /// user-facing listener is requested at all (pure-VPN) — an
    /// internal one on an ephemeral port. A mixed user-facing-HTTP +
    /// internal-SOCKS5 split is rejected.
    #[error("tunnel_mode=full with proxy_http requires the SOCKS5 listener; enable proxy_socks5, or disable proxy_http for a pure-VPN start, or switch to tunnel_mode=socks-only")]
    TunnelRequiresSocks5,
    /// SocksOnly mode with both `proxy_socks5` and `proxy_http` false —
    /// there is nothing to listen on and no TUN to serve.
    #[error("no local listeners enabled: at least one of proxy_socks5 / proxy_http must be true")]
    NoListenersEnabled,
    /// Both listeners enabled with identical ports. Each listener needs
    /// its own port because SOCKS5 and HTTP CONNECT are different
    /// handshake protocols.
    #[error("local_port and local_port_http must differ when both listeners are enabled (got {port})")]
    DuplicateListenerPort { port: u16 },
    /// A listener is enabled but its port is 0.
    #[error("{field} must be non-zero when the corresponding listener is enabled")]
    InvalidListenerPort { field: &'static str },
    /// The DNS forwarder self-test failed before TUN routes were installed.
    /// `routes` / `system DNS` were never touched on this path — the user's
    /// system DNS is untouched. Used by the start-time self-test gate so the
    /// GUI never reports "Running" while a dead plugin chain would hijack all
    /// DNS into the tunnel.
    #[error("forwarder self-test failed after {elapsed_ms}ms: {reason}")]
    ForwarderSelfTestFailed {
        reason: String,
        attempts: u32,
        elapsed_ms: u64,
    },
    /// The start-time DNS self-test opened a connection into the tunnel and not
    /// one byte came back. Two causes produce this and the bridge cannot tell
    /// them apart: a plugin whose transport is dead is indistinguishable here
    /// from a live tunnel whose exit cannot reach the configured resolvers. The
    /// message names both rather than picking one and being confidently wrong.
    /// `Display` interpolates only integers, so it is PII-free by construction.
    ///
    /// Do not claim `shadowsocks-service` answers the SOCKS5 CONNECT as soon as
    /// it reaches the plugin's local port: field captures show the acknowledgement
    /// staying outstanding for seconds. That case is
    /// [`Self::TunnelSetupIncomplete`], not this one.
    #[error("Nothing came back through the tunnel ({elapsed_ms}ms). Either the proxy connection could not be established, or the server cannot reach your DNS resolver.")]
    TunnelSilent { attempts: u32, elapsed_ms: u64 },
    /// The DNS self-test never established a connection into the tunnel, and
    /// every attempt to open one failed OUTRIGHT — a refusal, an unreachable
    /// address, or a hard socket error. Distinct from [`Self::TunnelSilent`],
    /// whose first cause is the plugin's own outward connection, and from
    /// [`Self::TunnelSetupIncomplete`], where an attempt was still in flight
    /// when its budget fired.
    ///
    /// The message names no side, deliberately. `Socks5Connector::connect_tcp`
    /// flattens every failure into one `io::Error` at `UpstreamLayer::Connect`,
    /// so a genuine refusal by the local listener and a SOCKS5 error reply
    /// caused by shadowsocks' own outbound to the plugin failing — a fact about
    /// the REMOTE hop — arrive here indistinguishable. Naming the local proxy
    /// would be a guess, and guessing wrong is exactly what this variant
    /// exists to avoid.
    ///
    /// A UDP DNS transport's ASSOCIATE completing DOES disprove this variant
    /// (the local SOCKS5 listener demonstrably accepted something) without
    /// being strong enough evidence for `TunnelSilent` either, since
    /// `shadowsocks-service` answers ASSOCIATE without touching the plugin —
    /// that reading falls through to the generic self-test failure instead.
    /// `Display` interpolates only integers.
    #[error(
        "Could not open a connection into the tunnel ({elapsed_ms}ms). Every attempt to open one failed outright."
    )]
    NoTunnelConnection { attempts: u32, elapsed_ms: u64 },
    /// Nothing was established, and at least one attempt's budget fired with
    /// its connect STILL OUTSTANDING. Split out of [`Self::NoTunnelConnection`]
    /// because that variant's claim — every attempt failed outright — is false
    /// here: a SOCKS5 CONNECT is not acknowledged until the plugin's own outer
    /// connection is up, so an outstanding one means the tunnel was still
    /// coming up, not that anything refused us.
    ///
    /// The message names a slow server AND an unreachable one, and picks
    /// neither: a pending connect is equally consistent with both, and telling
    /// a censored user to wait would be the same class of misattribution this
    /// variant exists to remove. `Display` interpolates only integers.
    #[error("The tunnel did not finish connecting ({elapsed_ms}ms). The connection to the server was still being set up when the attempt ran out — the server may be slow, or unreachable from your network.")]
    TunnelSetupIncomplete { attempts: u32, elapsed_ms: u64 },
    /// The start-time reachability probe found the network is resetting/dropping
    /// the server handshake (DPI / censorship), distinct from a credential/config
    /// failure. `Display` is the host-free censorship sentence
    /// ([`hole_common::protocol::NETWORK_BLOCKED_MESSAGE`]).
    #[error("{}", hole_common::protocol::NETWORK_BLOCKED_MESSAGE)]
    NetworkBlocked,
    /// Routes an earlier session left could not be confirmed deleted, so none was added beside them.
    #[error(transparent)]
    LeftoverRoutes(tun_engine::LeftoverRoutes),
    /// The server has an IPv6 address, and no network adapter has IPv6.
    #[error("the server has an IPv6 address, and no network adapter on this computer has IPv6")]
    ServerNeedsIpv6,
    /// Hole's adapter has no IPv6, and the system did not block IPv6. Fail-fatal, as [`Self::DnsConfinementFailed`]
    /// is: IPv6 could leave outside the tunnel.
    #[error(transparent)]
    TunIpv6(tun_engine::RoutingError),
    /// Every configured resolver has an IPv6 address, and the computer has no IPv6 to reach one by.
    #[error("every DNS resolver has an IPv6 address, and the computer has no IPv6 connection")]
    OnlyIpv6Resolvers,
    /// Another program's adapter has, or was created with, the name Hole asks
    /// for. PII-free by construction: `alias` is a network-adapter friendly
    /// name, never a filesystem path.
    #[error("{}", tun_engine::DeviceError::ForeignAdapter { alias: alias.clone() })]
    ForeignAdapter { alias: String },
    /// The DNS-egress confinement (Windows-only) could not be engaged.
    /// Fail-fatal: the confinement is the only thing standing between OS
    /// DNS and the LAN resolver, so a session that could not confine it
    /// must not go live. PII-free by construction — `Display` is the
    /// confinement error's own text, which names no path; its OS cause is
    /// reachable through `source()` for the log.
    #[error("could not confine DNS to the tunnel: {source}")]
    DnsConfinementFailed {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// How a start ended without a session, for what follows from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartFailure {
    /// It was taken back.
    Cancelled,
    /// There was nothing to connect with.
    NoConfig,
    /// None was made: a connection is there, or is being tried.
    Refused,
    /// It was tried, and did not connect.
    Failed,
}

impl ProxyError {
    /// The one exhaustive match behind [`StartedBy::is_tried_again`](crate::started_by::StartedBy::is_tried_again).
    pub(crate) fn start_failure(&self) -> StartFailure {
        match self {
            Self::Cancelled => StartFailure::Cancelled,
            Self::NoConfig(_) => StartFailure::NoConfig,
            Self::AlreadyRunning => StartFailure::Refused,
            Self::Reconnecting => StartFailure::Refused,
            Self::InvalidMethod(_) => StartFailure::Failed,
            Self::InvalidKeyMaterial { .. } => StartFailure::Failed,
            Self::Runtime(_) => StartFailure::Failed,
            Self::Gateway(_) => StartFailure::Failed,
            Self::DohBootstrap(_) => StartFailure::Failed,
            Self::RouteSetup(_) => StartFailure::Failed,
            Self::DeviceLost(_) => StartFailure::Failed,
            Self::NoIpv4 => StartFailure::Failed,
            Self::AddressTaken => StartFailure::Failed,
            Self::AddressConflict(_) => StartFailure::Failed,
            Self::EngineStopped(_) => StartFailure::Failed,
            Self::WintunMissing { .. } => StartFailure::Failed,
            Self::WintunLoad { .. } => StartFailure::Failed,
            Self::Plugin(_) => StartFailure::Failed,
            Self::PluginResolve(_) => StartFailure::Failed,
            Self::MalformedPluginOptions { .. } => StartFailure::Failed,
            Self::PluginOptionSetsHandoff(_) => StartFailure::Failed,
            Self::BindRace { .. } => StartFailure::Failed,
            Self::TunnelRequiresSocks5 => StartFailure::Failed,
            Self::NoListenersEnabled => StartFailure::Failed,
            Self::DuplicateListenerPort { .. } => StartFailure::Failed,
            Self::InvalidListenerPort { .. } => StartFailure::Failed,
            Self::ForwarderSelfTestFailed { .. } => StartFailure::Failed,
            Self::TunnelSilent { .. } => StartFailure::Failed,
            Self::NoTunnelConnection { .. } => StartFailure::Failed,
            Self::TunnelSetupIncomplete { .. } => StartFailure::Failed,
            Self::NetworkBlocked => StartFailure::Failed,
            Self::LeftoverRoutes(_) => StartFailure::Failed,
            Self::ServerNeedsIpv6 => StartFailure::Failed,
            Self::TunIpv6(_) => StartFailure::Failed,
            Self::OnlyIpv6Resolvers => StartFailure::Failed,
            Self::ForeignAdapter { .. } => StartFailure::Failed,
            Self::DnsConfinementFailed { .. } => StartFailure::Failed,
        }
    }
}

/// Shown for a machine that is offline as well as for one whose route to the server is blocked: the system answers both
/// alike.
const NO_SERVER_ROUTE_MESSAGE: &str = "This computer has no usable network route to the server. Check that it is \
     connected to the Internet, and that no firewall or other VPN blocks the way to the server.";

/// The leftover can be a route to another server, or a split, so the text says "a route" only.
const LEFTOVER_ROUTE_MESSAGE: &str =
    "Hole could not remove a route that an earlier connection left behind. Try again, or restart the computer.";

/// No network setting is named: what takes IPv6 off the adapters is not known.
const SERVER_NEEDS_IPV6_MESSAGE: &str = "Hole cannot reach this server: the server has an IPv6 address, and no \
     network adapter on this computer has IPv6. Turn IPv6 on, or use a server with an IPv4 address.";

impl From<&ProxyError> for hole_common::protocol::StartError {
    fn from(e: &ProxyError) -> Self {
        use hole_common::protocol::StartError;
        match e {
            ProxyError::Cancelled => StartError::Cancelled,
            ProxyError::AlreadyRunning => StartError::AlreadyRunning,
            ProxyError::Reconnecting => StartError::Reconnecting,
            ProxyError::NetworkBlocked => StartError::NetworkBlocked,
            ProxyError::NoConfig(NoConfig::NoServerSelected) => StartError::NoServerSelected,
            ProxyError::NoConfig(NoConfig::SettingsUnreadable) => StartError::SettingsUnreadable,
            ProxyError::NoConfig(NoConfig::UpdateUnfinished(unfinished)) => {
                StartError::UpdateUnfinished(unfinished.clone())
            }
            ProxyError::Gateway(GatewayError::NoServerRoute) => StartError::Failed {
                message: NO_SERVER_ROUTE_MESSAGE.to_string(),
            },
            ProxyError::LeftoverRoutes(left) => StartError::Failed {
                message: match &left.unreadable_record {
                    // The file's advice comes first: after a restart Hole can give the file another name.
                    Some(path) => {
                        let path = path.to_path_buf();
                        let record = ProxyError::from(tun_engine::RoutingError::StateUnreadable { path });
                        format!("{record}. {LEFTOVER_ROUTE_MESSAGE}")
                    }
                    None => LEFTOVER_ROUTE_MESSAGE.to_string(),
                },
            },
            ProxyError::ServerNeedsIpv6 => StartError::Failed {
                message: SERVER_NEEDS_IPV6_MESSAGE.to_string(),
            },
            ProxyError::OnlyIpv6Resolvers => StartError::Failed {
                message: hole_common::protocol::ONLY_IPV6_RESOLVERS_MESSAGE.to_string(),
            },
            // Every other start failure is generic; its `Display` is the reason.
            // Listed exhaustively (no `_`) so a new `ProxyError` variant forces a
            // deliberate classification choice here.
            ProxyError::InvalidMethod(_)
            | ProxyError::InvalidKeyMaterial { .. }
            | ProxyError::Runtime(_)
            | ProxyError::Gateway(GatewayError::NoDefaultRoute)
            | ProxyError::Gateway(GatewayError::RouteQueryFailed { .. })
            | ProxyError::Gateway(GatewayError::InterfaceNameUnavailable { .. })
            | ProxyError::DohBootstrap(_)
            | ProxyError::RouteSetup(_)
            | ProxyError::DeviceLost(_)
            | ProxyError::NoIpv4
            | ProxyError::AddressTaken
            | ProxyError::AddressConflict(_)
            | ProxyError::EngineStopped(_)
            | ProxyError::WintunMissing { .. }
            | ProxyError::WintunLoad { .. }
            | ProxyError::Plugin(_)
            | ProxyError::PluginResolve(_)
            | ProxyError::MalformedPluginOptions { .. }
            | ProxyError::PluginOptionSetsHandoff(_)
            | ProxyError::BindRace { .. }
            | ProxyError::TunnelRequiresSocks5
            | ProxyError::NoListenersEnabled
            | ProxyError::DuplicateListenerPort { .. }
            | ProxyError::InvalidListenerPort { .. }
            | ProxyError::ForwarderSelfTestFailed { .. }
            | ProxyError::TunnelSilent { .. }
            | ProxyError::TunnelSetupIncomplete { .. }
            | ProxyError::NoTunnelConnection { .. }
            | ProxyError::ForeignAdapter { .. }
            | ProxyError::TunIpv6(_)
            | ProxyError::DnsConfinementFailed { .. } => StartError::Failed { message: e.to_string() },
        }
    }
}

// Error conversions from tun-engine ===================================================================================
//
// `Routing` trait methods return `tun_engine::RoutingError`; wintun loading
// returns `tun_engine::DeviceError`. Bridge keeps its own `ProxyError` enum
// as the canonical proxy-lifecycle error, mapping incoming tun-engine
// errors into the matching variants so existing `?` propagation keeps
// working.

impl From<tun_engine::RoutingError> for ProxyError {
    fn from(e: tun_engine::RoutingError) -> Self {
        match e {
            tun_engine::RoutingError::Gateway(s) => ProxyError::Gateway(s),
            tun_engine::RoutingError::RouteSetup(s) => ProxyError::RouteSetup(s),
            // The path is in the bridge log (tun-engine logged it); the toast names the file only.
            tun_engine::RoutingError::StateUnreadable { .. } => ProxyError::RouteSetup(e.redacted()),
            tun_engine::RoutingError::RulesChanged => ProxyError::RouteSetup(e.redacted()),
            // Whether the device is lost is known once its engine has ended.
            tun_engine::RoutingError::TunClosed => ProxyError::RouteSetup(e.redacted()),
            tun_engine::RoutingError::NoTunInterface => ProxyError::RouteSetup(e.redacted()),
            tun_engine::RoutingError::LeftoverRoutes(left) => ProxyError::LeftoverRoutes(left),
            tun_engine::RoutingError::ServerNeedsIpv6 => ProxyError::ServerNeedsIpv6,
            e @ tun_engine::RoutingError::Ipv6NotBlocked(_) => ProxyError::TunIpv6(e),
            tun_engine::RoutingError::RecordNotWritten(_) => ProxyError::RouteSetup(e.redacted()),
        }
    }
}

impl From<tun_engine::DeviceError> for ProxyError {
    fn from(e: tun_engine::DeviceError) -> Self {
        match e {
            tun_engine::DeviceError::Cancelled => ProxyError::Cancelled,
            tun_engine::DeviceError::WintunMissing { tried } => ProxyError::WintunMissing { tried },
            tun_engine::DeviceError::WintunLoad { path, message } => ProxyError::WintunLoad { path, message },
            tun_engine::DeviceError::TunOpen(err) => ProxyError::Runtime(err),
            tun_engine::DeviceError::InvalidConfig(msg) => ProxyError::RouteSetup(format!("device config: {msg}")),
            tun_engine::DeviceError::ForeignAdapter { alias } => ProxyError::ForeignAdapter { alias },
            tun_engine::DeviceError::Lost(cause) => ProxyError::DeviceLost(cause),
            tun_engine::DeviceError::NoIpv4 => ProxyError::NoIpv4,
            tun_engine::DeviceError::AddressConflict(conflict) => ProxyError::AddressConflict(conflict),
            tun_engine::DeviceError::Ipv6Assign { index, message } => {
                ProxyError::RouteSetup(format!("TUN IPv6 address on interface {index}: {message}"))
            }
        }
    }
}

/// `Tun::open` keeps `DeviceError` distinguishable from its other
/// start-time I/O failures (metric set, engine build). The `Device` arm
/// delegates to the `DeviceError` impl above, so `ProxyError::ForeignAdapter`
/// is reachable from `start_inner`.
impl From<crate::dispatcher::DispatcherStartError> for ProxyError {
    fn from(e: crate::dispatcher::DispatcherStartError) -> Self {
        match e {
            crate::dispatcher::DispatcherStartError::Device(e) => e.into(),
            crate::dispatcher::DispatcherStartError::Io(e) => ProxyError::Runtime(e),
        }
    }
}

// Config builder ======================================================================================================

pub use tun_engine::device::{TUN_GATEWAY, TUN_GATEWAY6, TUN_SUBNET, TUN_SUBNET6};

/// The TUN adapter alias Hole requests on Windows. On macOS the kernel names the device (`dispatcher/macos.rs`), so
/// nothing outside Windows reads it.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) const WINDOWS_TUN_ALIAS: &str = "hole-tun";

/// Build a shadowsocks-service Config from our ProxyConfig.
///
/// Emits one local instance per enabled listener:
///
/// * **SOCKS5** (`proxy_socks5`): `127.0.0.1:{local_port}`, always
///   `TcpAndUdp`. In Full mode the TUN dispatcher uses UDP ASSOCIATE
///   to relay datagrams through the SS tunnel; in SocksOnly mode the
///   listener exposes UDP ASSOCIATE to local SOCKS5 clients
///   (hev-socks5-tunnel, ss-tunnel, proxychains-ng UDP, …).
/// * **HTTP CONNECT** (`proxy_http`): `127.0.0.1:{local_port_http}`,
///   always `TcpOnly` (HTTP CONNECT is TCP-only by RFC 7231 §4.3.6).
///
/// # Pure-VPN starts
///
/// `Full && !proxy_socks5 && !proxy_http` is the pure-VPN configuration
/// (the GUI's "Local proxy server" master toggle off): no user-facing
/// listeners, but the TUN data plane still rides an SS SOCKS5 instance.
/// The caller allocates an ephemeral loopback port (via
/// `port_alloc::bind_ephemeral`) and passes it as `internal_socks5_port`;
/// a single SOCKS5 instance is emitted there instead of `local_port`,
/// so nothing is bound on the user-configured ports.
/// `internal_socks5_port` must be `Some` exactly on that path — see the
/// `debug_assert!`s.
///
/// # Validation
///
/// Rejected configurations (returns `ProxyError`, see
/// [`validate_proxy_config`]):
///
/// 1. `tunnel_mode == Full && !proxy_socks5 && proxy_http` — a mixed
///    user-facing-HTTP + internal-SOCKS5 split
///    (`TunnelRequiresSocks5`).
/// 2. `tunnel_mode == SocksOnly && !proxy_socks5 && !proxy_http` —
///    nothing to listen on and no TUN to serve (`NoListenersEnabled`).
/// 3. `proxy_socks5 && proxy_http && local_port == local_port_http` —
///    each listener needs its own port (`DuplicateListenerPort`).
/// 4. Port `0` on an enabled listener (`InvalidListenerPort`).
///
/// # Plugin handling
///
/// When `plugin_local` is `Some`, the server address is overridden to point
/// at the Garter-managed plugin chain's local port. The cipher and password
/// remain the original server's — the server address is just the transport
/// endpoint, not part of the shadowsocks protocol. No `PluginConfig` is set
/// on the `ServerConfig` because Garter owns the plugin lifecycle.
///
/// When `plugin_local` is `None` (bare shadowsocks), the endpoint is
/// `server_ip` — the IP the caller already resolved over private DoH — NOT the
/// hostname. Shadowsocks has no hostname dependency (no SNI, no cert name; AEAD
/// keys off password+method), so dialing the resolved IP is equivalent and
/// avoids shadowsocks-rust re-resolving the proxy domain via the OS resolver at
/// connect time (which would leak it in plaintext DNS).
pub fn build_ss_config(
    config: &ProxyConfig,
    plugin_local: Option<SocketAddr>,
    server_ip: IpAddr,
    internal_socks5_port: Option<u16>,
) -> Result<Config, ProxyError> {
    validate_proxy_config(config)?;

    let full = config.tunnel_mode == hole_common::protocol::TunnelMode::Full;
    // Contract with proxy_manager::start_inner: the internal port exists
    // exactly when this is a Full-mode pure-VPN start. Production code
    // structurally upholds this (start_inner's pure-VPN branch always
    // passes Some); the asserts document the contract for future callers.
    debug_assert!(
        internal_socks5_port.is_none() || (full && !config.proxy_socks5),
        "internal_socks5_port is only meaningful for a Full-mode pure-VPN start"
    );
    debug_assert!(
        !full || config.proxy_socks5 || internal_socks5_port.is_some(),
        "a Full-mode pure-VPN start must supply internal_socks5_port"
    );

    let entry = &config.server;

    // Parse cipher method (validated by `validate_proxy_config` above).
    let method = entry
        .method
        .parse()
        .map_err(|_| ProxyError::InvalidMethod(entry.method.clone()))?;

    // Bare SS dials the DoH-resolved IP (not the hostname) so shadowsocks-rust
    // never OS-resolves the proxy domain at connect time.
    let server_addr = match plugin_local {
        Some(addr) => ServerAddr::SocketAddr(addr),
        None => ServerAddr::SocketAddr(SocketAddr::new(server_ip, entry.server_port)),
    };
    let server_config = ServerConfig::new(server_addr, entry.password.expose().to_owned(), method).map_err(|e| {
        ProxyError::InvalidKeyMaterial {
            method: entry.method.clone(),
            fault: classify_key_material(e),
        }
    })?;

    // No PluginConfig is set — Garter manages the plugin lifecycle externally.
    let mut ss_config = Config::new(ConfigType::Local);

    // Server
    ss_config
        .server
        .push(ServerInstanceConfig::with_server_config(server_config));

    // User-facing SOCKS5 listener, or — on a Full-mode pure-VPN start —
    // the internal data-plane instance on the caller-allocated port.
    let socks5_port = if config.proxy_socks5 {
        Some(config.local_port)
    } else {
        internal_socks5_port
    };
    if let Some(port) = socks5_port {
        ss_config.local.push(build_local_instance(
            ProtocolType::Socks,
            loopback(port),
            Mode::TcpAndUdp,
        ));
    }

    if config.proxy_http {
        // HTTP CONNECT is TCP-only; do not honour tunnel_mode here.
        ss_config.local.push(build_local_instance(
            ProtocolType::Http,
            loopback(config.local_port_http),
            Mode::TcpOnly,
        ));
    }

    Ok(ss_config)
}

/// Typed, side-effect-free validation of everything [`build_ss_config`]
/// checks: listener invariants and cipher method. Whether the configured plugin
/// may run is [`PluginSource::resolve`]'s question, asked before any start work.
/// `proxy_manager::start_inner` runs this before the Full-mode preamble
/// when the config can only be built later (pure-VPN: the internal
/// SOCKS5 port arrives from `bind_ephemeral`), so rejects stay fast and
/// typed.
pub fn validate_proxy_config(config: &ProxyConfig) -> Result<(), ProxyError> {
    validate_listeners(config)?;
    config
        .server
        .method
        .parse::<shadowsocks::crypto::CipherKind>()
        .map_err(|_| ProxyError::InvalidMethod(config.server.method.clone()))?;
    Ok(())
}

fn validate_listeners(config: &ProxyConfig) -> Result<(), ProxyError> {
    let full = config.tunnel_mode == hole_common::protocol::TunnelMode::Full;
    // Full mode with NO user-facing listeners is the pure-VPN
    // configuration (GUI "Local proxy server" master toggle off): the
    // TUN data plane binds an internal SOCKS5 instance on an ephemeral
    // port instead (proxy_manager::start_inner). The mixed split —
    // user-facing HTTP with an internal SOCKS5 — is rejected: the fixed
    // HTTP port must not live inside bind_ephemeral's unbounded retry
    // loop (a genuine conflict on a fixed port must surface, not spin).
    if full && !config.proxy_socks5 && config.proxy_http {
        return Err(ProxyError::TunnelRequiresSocks5);
    }
    if !full && !config.proxy_socks5 && !config.proxy_http {
        return Err(ProxyError::NoListenersEnabled);
    }
    if config.proxy_socks5 && config.local_port == 0 {
        return Err(ProxyError::InvalidListenerPort { field: "local_port" });
    }
    if config.proxy_http && config.local_port_http == 0 {
        return Err(ProxyError::InvalidListenerPort {
            field: "local_port_http",
        });
    }
    if config.proxy_socks5 && config.proxy_http && config.local_port == config.local_port_http {
        return Err(ProxyError::DuplicateListenerPort {
            port: config.local_port,
        });
    }
    Ok(())
}

fn loopback(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}")
        .parse()
        .expect("127.0.0.1:{u16} is always a valid SocketAddr")
}

fn build_local_instance(protocol: ProtocolType, addr: SocketAddr, mode: Mode) -> LocalInstanceConfig {
    let mut local = LocalConfig::new_with_addr(ServerAddr::SocketAddr(addr), protocol);
    local.mode = mode;
    LocalInstanceConfig::with_local_config(local)
}

// Plugin resolution ===================================================================================================

pub use super::plugin_source::{BridgeExe, BundledPlugin, PluginResolveError, PluginSource};

#[cfg(test)]
#[path = "config_tests.rs"]
mod config_tests;
