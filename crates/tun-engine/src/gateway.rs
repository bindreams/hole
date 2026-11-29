//! Default gateway detection.
//!
//! On Windows the upstream route comes from the OS routing table
//! (`platform::best_route` -> `GetBestRoute2`), which names every adapter class.
//! On macOS it comes from the `default-net` crate. `gateway/error.rs` holds the
//! failure vocabulary both share.

pub mod error;

// Named `platform`, not `windows`, so the module does not shadow the `windows`
// crate in this file. Matches `routing/failclosed.rs`.
#[cfg(target_os = "windows")]
#[path = "gateway/windows.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "gateway/macos.rs"]
mod platform;

pub use error::GatewayError;

/// The raw upstream-route lookup. Public so the privileged integration test can
/// drive it against a real wintun adapter, which is the only proof that this
/// path does not have `default-net`'s interface-type blind spot.
#[cfg(target_os = "windows")]
pub use platform::best_route;
#[cfg(all(target_os = "windows", test))]
pub(crate) use platform::from_sockaddr_inet;
#[cfg(target_os = "windows")]
pub(crate) use platform::to_sockaddr_inet;

use std::net::{IpAddr, Ipv6Addr};

use tracing::{debug, warn};

/// The upstream route's form: a real gateway to bypass through, or on-link
/// (no gateway — the destination is directly reachable off the interface
/// itself). `routing.rs`'s IPv4 bypass builder reads this to choose which
/// route form to emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextHop {
    /// A real next-hop gateway to route the bypass through.
    Via(IpAddr),
    /// The route has no gateway — the destination is directly attached to
    /// the interface.
    OnLink,
}

/// Gateway detection result, bundling the gateway IP with the original
/// interface name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayInfo {
    /// Default gateway IP address (IPv4 in practice — the default-route lookup
    /// is issued for the IPv4 unspecified address). Unspecified
    /// (`0.0.0.0`/`::`) when [`next_hop`](Self::next_hop) is
    /// [`NextHop::OnLink`] — prefer `next_hop` where the on-link/gateway
    /// distinction matters, since a bare `IpAddr` cannot tell "the unspecified
    /// address" from "no gateway" apart.
    pub gateway_ip: IpAddr,
    /// The route's form — see [`NextHop`].
    pub next_hop: NextHop,
    /// The interface's name: on Windows its connection alias (e.g., "Wi-Fi"), which routes do not use (IP Helper
    /// names the interface by `interface_luid`); on macOS its BSD name (e.g., "en0"), which `route(8)` does.
    pub interface_name: String,
    /// OS interface index, used by bypass socket helpers to bind to the upstream NIC. No route names it: an index
    /// can change when an adapter is disabled and enabled.
    pub interface_index: u32,
    /// The interface's LUID, from the same route row as `interface_index`: the
    /// Windows bypass's add and delete and the route record name its interface
    /// by it. Zero on macOS, which has no LUID: the record keeps the zero, and no
    /// macOS route reads it.
    pub interface_luid: u64,
    /// What IPv6 can do through this interface: see [`Ipv6Uplink`].
    pub ipv6: Ipv6Uplink,
}

/// Whether IPv6 reaches out through the uplink now, and whether it can during the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Uplink {
    /// IPv6 is disabled on this host, as each platform's `host_ipv6` reads it, so no IPv6 can leave it during the
    /// session.
    StackUnavailable,
    /// Windows: `DisabledComponents` is set to turn IPv6 off on native interfaces, Hole's adapter among them, and not on
    /// tunnel interfaces, which can carry IPv6 out during the session. Windows applies the value at a restart, so it
    /// may not be in effect yet; `reaches_now` says whether the uplink reaches an IPv6 destination now.
    NativeOff {
        disabled_components: u32,
        reaches_now: bool,
    },
    /// Windows: no interface but loopback has IPv6, and `DisabledComponents` (`None`: absent) is not set to turn it off
    /// everywhere: the value changed since Windows started, or IPv6 is unbound from every adapter. An adapter can gain
    /// IPv6 during the session.
    LoopbackOnly { disabled_components: Option<u32> },
    /// The host has IPv6, but the uplink reaches no IPv6 destination now. A route can appear during the session (a
    /// router advertisement).
    NoRouteNow,
    /// The uplink reaches an IPv6 destination now.
    Routed,
}

impl Ipv6Uplink {
    /// Whether a connection to an IPv6 destination can go out through the uplink now.
    pub fn reaches_now(self) -> bool {
        match self {
            Ipv6Uplink::StackUnavailable => false,
            Ipv6Uplink::NativeOff { reaches_now, .. } => reaches_now,
            Ipv6Uplink::LoopbackOnly { .. } => false,
            Ipv6Uplink::NoRouteNow => false,
            Ipv6Uplink::Routed => true,
        }
    }
}

/// One upstream route, as the OS resolved it.
///
/// Lives here rather than in the platform module so [`classify_hop`] has one
/// body for every platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHop {
    /// Next hop the route names. Unspecified (`0.0.0.0` / `::`) means the route
    /// is **on-link** — there is no gateway address to point a bypass route at.
    pub next_hop: IpAddr,
    pub interface_index: u32,
    /// The interface's LUID; zero on macOS (see [`GatewayInfo::interface_luid`]).
    pub interface_luid: u64,
    /// OS interface alias.
    pub interface_alias: String,
}

/// Detect the system's default gateway IP and original interface name.
#[cfg(target_os = "windows")]
pub fn get_default_gateway_info() -> Result<GatewayInfo, GatewayError> {
    // The IPv4 unspecified address: a lookup for `::` returns ERROR_NOT_FOUND on
    // a working IPv4-only host, which would render as "no default route".
    let dest = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    let hop = platform::best_route(dest)?;
    let ipv6 = hop
        .as_ref()
        .map(|h| uplink_ipv6(platform::host_ipv6(), || platform::routes_ipv6(h.interface_index)))
        .unwrap_or(Ipv6Uplink::NoRouteNow);
    classify_hop(hop, ipv6)
}

/// `default-net` reports a failed query as text only, so that text becomes the
/// error's `source()`. `code` is `0`: `default-net` exposes no OS status, so
/// there is none to record.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn default_net_query_failed(default_net_error: String) -> GatewayError {
    GatewayError::RouteQueryFailed {
        code: 0,
        source: std::io::Error::other(default_net_error),
    }
}

/// The OS index of the default interface `name`, which `default-net` reported
/// at `default_net_index`. A failed lookup is logged with that index, as the
/// Windows path does: the error's `Display` omits it, and a logged error chain renders
/// `Display` only.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn index_or_unavailable(
    name: &str,
    default_net_index: u32,
    lookup: impl FnOnce(&str) -> std::io::Result<u32>,
) -> Result<u32, GatewayError> {
    lookup(name).map_err(|source| {
        warn!(
            interface_index = default_net_index,
            error = &source as &dyn std::error::Error,
            "the default interface's name does not resolve to an OS index"
        );
        GatewayError::InterfaceNameUnavailable {
            interface_index: default_net_index,
            source,
        }
    })
}

/// Detect the system's default gateway IP and original interface name.
#[cfg(target_os = "macos")]
pub fn get_default_gateway_info() -> Result<GatewayInfo, GatewayError> {
    let iface = default_net::get_default_interface().map_err(default_net_query_failed)?;

    let interface_alias = iface.name.clone();
    let interface_index = index_or_unavailable(&iface.name, iface.index, interface_index_by_name)?;
    let next_hop = iface
        .gateway
        .as_ref()
        .map(|gw| gw.ip_addr)
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

    let ipv6 = uplink_ipv6(platform::host_ipv6(), || platform::routes_ipv6(interface_index));
    let info = classify_hop(
        Some(RouteHop {
            next_hop,
            interface_index,
            interface_luid: 0,
            interface_alias,
        }),
        ipv6,
    )?;
    reject_macos_on_link(info)
}

/// Detect the upstream route to `dest` — the destination-scoped counterpart
/// of [`get_default_gateway_info`], used where the caller has a specific
/// server address to route around (`SystemRouting::default_gateway`).
///
/// On Windows this asks `GetBestRoute2` for `dest` specifically. `default-net`
/// (the macOS backend) has no destination-scoped query — it can only answer
/// "what is the default route" — so `dest` is unused there and the answer is
/// always [`get_default_gateway_info`]'s.
#[cfg(target_os = "windows")]
pub fn upstream_route(dest: IpAddr) -> Result<GatewayInfo, GatewayError> {
    let hop = platform::best_route(dest)?;
    let ipv6 = hop
        .as_ref()
        .map(|h| uplink_ipv6(platform::host_ipv6(), || platform::routes_ipv6(h.interface_index)))
        .unwrap_or(Ipv6Uplink::NoRouteNow);
    classify_hop(hop, ipv6)
}

/// Detect the upstream route to `dest` — see the Windows doc above for why
/// `dest` is unused on macOS.
#[cfg(target_os = "macos")]
pub fn upstream_route(_dest: IpAddr) -> Result<GatewayInfo, GatewayError> {
    get_default_gateway_info()
}

/// Turn a resolved route into a [`GatewayInfo`], or into the reason Hole cannot
/// use it.
///
/// Every branch keys on a **structural** property of what the OS returned — the
/// absence of a route, an unnamed interface. None of them inspects the
/// adapter's type or name: separating "another VPN's tunnel" from "a
/// point-to-point physical link" would take an `IfType` allowlist, which is
/// the heuristic class this codebase does not allow. An unspecified next hop
/// is a route **form** (on-link), not a refusal — see [`NextHop`]; a caller
/// that cannot use an on-link route (macOS has no interface-scoped IPv4
/// bypass — see `reject_macos_on_link`) rejects it itself, after this
/// classification, rather than this shared function guessing on the caller's
/// behalf.
pub(crate) fn classify_hop(hop: Option<RouteHop>, ipv6: Ipv6Uplink) -> Result<GatewayInfo, GatewayError> {
    let Some(hop) = hop else {
        warn!("no default route: nothing routes off this host");
        return Err(GatewayError::NoDefaultRoute);
    };

    if hop.interface_alias.is_empty() {
        warn!(
            interface_index = hop.interface_index,
            %hop.next_hop,
            "upstream route names an interface with no alias"
        );
        return Err(GatewayError::InterfaceNameUnavailable {
            interface_index: hop.interface_index,
            source: std::io::Error::other("interface alias is empty"),
        });
    }

    let next_hop = if hop.next_hop.is_unspecified() {
        debug!(
            interface_alias = %hop.interface_alias,
            interface_index = hop.interface_index,
            "default route is on-link — no next-hop gateway"
        );
        NextHop::OnLink
    } else {
        NextHop::Via(hop.next_hop)
    };

    Ok(GatewayInfo {
        gateway_ip: hop.next_hop,
        next_hop,
        interface_name: hop.interface_alias,
        interface_index: hop.interface_index,
        interface_luid: hop.interface_luid,
        ipv6,
    })
}

/// macOS has no interface-scoped IPv4 bypass form (`routing.rs`'s Windows IPv4
/// bypass builder does; the macOS one does not), so an on-link default route is
/// a refusal there even though [`classify_hop`] accepts it. The error is
/// `NoDefaultRoute`.
///
/// Pure and platform-independent so it is testable without macOS; the platform
/// gate is at its one call site, not in this function.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn reject_macos_on_link(info: GatewayInfo) -> Result<GatewayInfo, GatewayError> {
    match info.next_hop {
        NextHop::OnLink => Err(GatewayError::NoDefaultRoute),
        NextHop::Via(_) => Ok(info),
    }
}

// Interface index detection ===========================================================================================

/// Resolve an interface's OS index from its route-command name (Windows:
/// friendly name/alias, e.g. `hole-tun`; macOS: BSD name, e.g. `utun7`).
///
/// `pub` because `crates/bridge/src/dispatcher_privileged_tests.rs` uses it as
/// the OS-name-table oracle for a `Dispatcher`'s `TunIdentity::alias`.
#[cfg(target_os = "windows")]
pub fn interface_index_by_name(name: &str) -> std::io::Result<u32> {
    use crate::device::identity::{alias_luid, luid_index};

    let not_found = || std::io::Error::new(std::io::ErrorKind::NotFound, format!("no interface is named '{name}'"));
    let luid = alias_luid(name)?.ok_or_else(not_found)?;
    luid_index(luid)?.ok_or_else(not_found)
}

/// Resolve an interface's OS index from its route-command name (Windows:
/// friendly name/alias; macOS: BSD name, e.g. `utun7`). Used by the
/// upstream-gateway lookup.
///
/// `pub` because `crates/bridge/src/dispatcher_privileged_tests.rs` uses it as
/// the OS-name-table oracle for a `Dispatcher`'s `TunIdentity::alias`.
#[cfg(target_os = "macos")]
pub fn interface_index_by_name(name: &str) -> std::io::Result<u32> {
    let c_name =
        std::ffi::CString::new(name).map_err(|e| std::io::Error::other(format!("invalid interface name: {e}")))?;
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(std::io::Error::other(format!("if_nametoindex failed for '{name}'")));
    }
    Ok(idx)
}

// IPv6 availability probes ============================================================================================

/// Whether IPv6 is enabled on this host, as the platform's `host_ipv6` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostIpv6 {
    /// No interface can carry IPv6 during the session.
    Disabled,
    /// See [`Ipv6Uplink::NativeOff`]. Only Windows reads it.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    NativeOff { disabled_components: u32 },
    /// See [`Ipv6Uplink::LoopbackOnly`]. Only Windows reads it.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    LoopbackOnly { disabled_components: Option<u32> },
    /// IPv6 can leave the host, now or once a route appears.
    Enabled,
}

/// What IPv6 can do through the uplink on a host whose IPv6 is `host`; `routes_now` asks whether the uplink reaches an
/// IPv6 destination now (production: the platform's `routes_ipv6`).
///
/// A host with IPv6 disabled is [`Ipv6Uplink::StackUnavailable`], unasked. Under every other reading the uplink is
/// asked, because `DisabledComponents` takes effect only at a restart: on a host where it was written and Windows has
/// not restarted, IPv6 still works, and without the answer the DNS forwarder's IPv6 upstream and the IPv6 bypass would
/// be off until the restart. [`Ipv6Uplink::NativeOff`] keeps the answer beside the value. Under
/// [`HostIpv6::LoopbackOnly`] an uplink that reaches IPv6 contradicts the table read, so it reads as
/// [`Ipv6Uplink::Routed`].
fn uplink_ipv6(host: HostIpv6, routes_now: impl FnOnce() -> bool) -> Ipv6Uplink {
    match host {
        HostIpv6::Disabled => Ipv6Uplink::StackUnavailable,
        HostIpv6::NativeOff { disabled_components } => Ipv6Uplink::NativeOff {
            disabled_components,
            reaches_now: routes_now(),
        },
        HostIpv6::LoopbackOnly { disabled_components } => {
            if routes_now() {
                Ipv6Uplink::Routed
            } else {
                Ipv6Uplink::LoopbackOnly { disabled_components }
            }
        }
        HostIpv6::Enabled => {
            if routes_now() {
                Ipv6Uplink::Routed
            } else {
                Ipv6Uplink::NoRouteNow
            }
        }
    }
}

/// The global IPv6 destination each platform's `routes_ipv6` asks a route and a source address for.
const IPV6_PROBE_DESTINATION: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

#[cfg(test)]
#[path = "gateway_tests.rs"]
mod gateway_tests;
