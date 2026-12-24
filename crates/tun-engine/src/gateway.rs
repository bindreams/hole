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
mod upstream;

pub use error::GatewayError;
pub use upstream::{enters_tun, upstream, Upstream};

/// The raw upstream-route lookup. Public so the privileged integration test can
/// drive it against a real wintun adapter, which is the only proof that this
/// path does not have `default-net`'s interface-type blind spot.
#[cfg(target_os = "windows")]
pub use platform::best_route;
/// The source the kernel picks for a destination on one interface: the key of the path MTU it enforces.
#[cfg(target_os = "windows")]
pub(crate) use platform::best_source_on;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tracing::{debug, info, warn};

use crate::net::{bind_to_interface_v4, bind_to_interface_v6};

/// The upstream route's form: a gateway to bypass through, on-link (no gateway —
/// the destination is directly reachable off the interface itself), or a
/// destination that is the gateway. `routing.rs`'s bypass builders read this to
/// choose the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextHop {
    /// A real next-hop gateway to route the bypass through.
    Via(IpAddr),
    /// The route has no gateway — the destination is directly attached to
    /// the interface.
    OnLink,
    /// The destination is the default gateway, at this address, so it needs no route of its own. Only macOS's
    /// [`upstream_route`] answers this.
    ServerIsGateway(IpAddr),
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
    /// Platform-appropriate interface name for route commands.
    /// On Windows: connection alias (e.g., "Wi-Fi"). On macOS: BSD name (e.g., "en0").
    pub interface_name: String,
    /// OS interface index (used by bypass socket helpers to bind to the
    /// upstream NIC).
    pub interface_index: u32,
    /// Whether the upstream interface can reach an IPv4 destination: false for loopback, or an adapter with no IPv4.
    pub ipv4_available: bool,
    /// Whether the upstream interface can reach an IPv6 destination.
    pub ipv6_available: bool,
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
    /// OS interface alias.
    pub interface_alias: String,
}

/// A global IPv4 address: [`probe_ipv4`] connects to it.
const IPV4_REACH_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// A global IPv6 address: the IPv6 upstream is the interface of the route to it, and [`probe_ipv6`] connects to it.
const IPV6_REACH_TARGET: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

/// The interfaces `Bypass` flows leave by, one per address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassUpstream {
    /// `None`: no interface reaches IPv4, so there is no IPv4 `Bypass`.
    pub ipv4_index: Option<u32>,
    /// `None`: no interface reaches IPv6, so there is no IPv6 `Bypass`.
    pub ipv6_index: Option<u32>,
}

impl BypassUpstream {
    /// The interface a flow to `dst` leaves by; `None` when no interface reaches `dst`'s family.
    pub fn interface_for(&self, dst: IpAddr) -> Option<u32> {
        match dst {
            IpAddr::V4(_) => self.ipv4_index,
            IpAddr::V6(_) => self.ipv6_index,
        }
    }
}

/// Each address family's default interface, as the OS routes that family with no tunnel up. Each lookup fails on its
/// own.
#[derive(Debug)]
pub struct DefaultInterfaces {
    /// The interface of the IPv4 default route, when it reaches IPv4; `Ok(None)` when it does not.
    pub ipv4: Result<Option<u32>, GatewayError>,
    /// The interface of the route to a global IPv6 address, when it reaches that address; `Ok(None)` when no route
    /// does.
    pub ipv6: Result<Option<u32>, GatewayError>,
}

/// Detect the system's default gateway IP and original interface name.
#[cfg(target_os = "windows")]
pub fn get_default_gateway_info() -> Result<GatewayInfo, GatewayError> {
    classify_probed(platform::best_route(IPV4_DEFAULT)?)
}

/// The IPv4 unspecified address: a lookup for `::` returns ERROR_NOT_FOUND on a working IPv4-only host, which would
/// render as "no default route".
#[cfg(target_os = "windows")]
const IPV4_DEFAULT: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Each family's default interface: the interface of `GetBestRoute2`'s route to `0.0.0.0` when [`probe_ipv4`] passes
/// on it, and of its route to [`IPV6_REACH_TARGET`] when [`probe_ipv6`] passes on it. Read apart from `server_route`,
/// which names one interface for one destination.
#[cfg(target_os = "windows")]
pub fn default_interfaces(_server_route: &GatewayInfo) -> DefaultInterfaces {
    let ipv4 = platform::best_route_interface(IPV4_DEFAULT)
        .and_then(|index| index.ok_or(GatewayError::NoDefaultRoute))
        .map(Some);
    let ipv6 = platform::best_route_interface(IpAddr::V6(IPV6_REACH_TARGET));
    reachable_defaults(ipv4, ipv6, probe_ipv4, probe_ipv6)
}

/// Each family's default interface as read (`ipv4`, `ipv6`), kept only where that family's probe passes on it.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn reachable_defaults(
    ipv4: Result<Option<u32>, GatewayError>,
    ipv6: Result<Option<u32>, GatewayError>,
    reaches_ipv4: impl Fn(u32) -> bool,
    reaches_ipv6: impl Fn(u32) -> bool,
) -> DefaultInterfaces {
    DefaultInterfaces {
        ipv4: ipv4.map(|index| index.filter(|&index| reaches_ipv4(index))),
        ipv6: ipv6.map(|index| index.filter(|&index| reaches_ipv6(index))),
    }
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
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let info = classify_probed(Some(RouteHop {
        next_hop,
        interface_index,
        interface_alias,
    }))?;
    reject_macos_on_link(info)
}

/// Each family's default interface: `server_route`'s, for each family whose probe ([`probe_ipv4`], [`probe_ipv6`])
/// passed on it. `default-net` names one interface for every destination, so `server_route` ([`upstream_route`]) is
/// already the default; reading it again could name another interface.
#[cfg(target_os = "macos")]
pub fn default_interfaces(server_route: &GatewayInfo) -> DefaultInterfaces {
    DefaultInterfaces {
        ipv4: Ok(server_route.ipv4_available.then_some(server_route.interface_index)),
        ipv6: Ok(server_route.ipv6_available.then_some(server_route.interface_index)),
    }
}

/// Detect the upstream route to `dest` — the destination-scoped counterpart
/// of [`get_default_gateway_info`], used where the caller has a specific
/// server address to route around (`SystemRouting::default_gateway`).
///
/// On Windows this asks `GetBestRoute2` for `dest` specifically. `default-net`
/// (the macOS backend) has no destination-scoped query — it can only answer
/// "what is the default route" — so there the answer is
/// [`get_default_gateway_info`]'s.
#[cfg(target_os = "windows")]
pub fn upstream_route(dest: IpAddr) -> Result<GatewayInfo, GatewayError> {
    classify_probed(platform::best_route(dest)?)
}

/// Detect the upstream route to `dest` — see the Windows doc above: on macOS
/// the default route, marked [`NextHop::ServerIsGateway`] when `dest` is its
/// gateway.
#[cfg(target_os = "macos")]
pub fn upstream_route(dest: IpAddr) -> Result<GatewayInfo, GatewayError> {
    get_default_gateway_info().map(|default_route| route_to(dest, default_route))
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
/// that cannot use an on-link route (see `reject_macos_on_link`) rejects it itself, after this
/// classification, rather than this shared function guessing on the caller's
/// behalf.
pub(crate) fn classify_hop(
    hop: Option<RouteHop>,
    ipv4_available: bool,
    ipv6_available: bool,
) -> Result<GatewayInfo, GatewayError> {
    let Some(hop) = hop else {
        debug!("the OS resolved no route");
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
        ipv4_available,
        ipv6_available,
    })
}

/// [`classify_hop`], with [`probe_ipv4`] and [`probe_ipv6`] run on the hop's interface.
fn classify_probed(hop: Option<RouteHop>) -> Result<GatewayInfo, GatewayError> {
    let index = hop.as_ref().map(|h| h.interface_index);
    classify_hop(hop, index.is_some_and(probe_ipv4), index.is_some_and(probe_ipv6))
}

/// `default_route` as the route to `dest`: [`NextHop::ServerIsGateway`] when `dest` is the default gateway itself.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn route_to(dest: IpAddr, default_route: GatewayInfo) -> GatewayInfo {
    debug_assert!(
        matches!(default_route.next_hop, NextHop::Via(_)),
        "macOS's default route names a gateway: `reject_macos_on_link` refuses the rest"
    );
    if default_route.next_hop != NextHop::Via(dest.to_canonical()) {
        return default_route;
    }
    info!("the server is the default gateway: it needs no route of its own");
    GatewayInfo {
        next_hop: NextHop::ServerIsGateway(default_route.gateway_ip),
        ..default_route
    }
}

/// An on-link default route is a refusal on macOS even though [`classify_hop`]
/// accepts it: a server beyond it needs a host route that names the interface,
/// and macOS maps such a route to this machine's own hardware address. The
/// error is `NoDefaultRoute`.
///
/// Pure and platform-independent so it is testable without macOS; the platform
/// gate is at its one call site, not in this function.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn reject_macos_on_link(info: GatewayInfo) -> Result<GatewayInfo, GatewayError> {
    match info.next_hop {
        NextHop::OnLink => Err(GatewayError::NoDefaultRoute),
        NextHop::Via(_) => Ok(info),
        NextHop::ServerIsGateway(_) => Ok(info),
    }
}

// Interface index detection ===========================================================================================

/// Resolve an interface's OS index from its route-command name (Windows:
/// friendly name/alias, e.g. `hole-tun`; macOS: BSD name, e.g. `utun7`).
/// Shared by upstream-gateway lookup and [`tun_ipv6_available`], which needs
/// the TUN's own index rather than the upstream one.
///
/// `pub` because `crates/bridge/src/dispatcher_privileged_tests.rs` uses it as
/// the OS-name-table oracle for a `Dispatcher`'s `TunIdentity::alias`.
#[cfg(target_os = "windows")]
pub fn interface_index_by_name(name: &str) -> std::io::Result<u32> {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex};
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let alias = HSTRING::from(name);
    let mut luid = NET_LUID_LH::default();
    let err = unsafe { ConvertInterfaceAliasToLuid(&alias, &mut luid) };
    if err != NO_ERROR {
        return Err(std::io::Error::other(format!(
            "ConvertInterfaceAliasToLuid: error {err:?}"
        )));
    }
    let mut index = 0u32;
    let err = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if err != NO_ERROR {
        return Err(std::io::Error::other(format!(
            "ConvertInterfaceLuidToIndex: error {err:?}"
        )));
    }
    Ok(index)
}

/// Resolve an interface's OS index from its route-command name (Windows:
/// friendly name/alias; macOS: BSD name, e.g. `utun7`). Shared by
/// upstream-gateway lookup and [`tun_ipv6_available`], which needs the TUN's
/// own index rather than the upstream one.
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

// Reachability probes =================================================================================================

/// Whether `interface_index` can reach a real IPv4 destination: a UDP socket bound to it connects to
/// [`IPV4_REACH_TARGET`], as [`probe_ipv6`] does for IPv6. Fails on loopback and on an adapter with no IPv4.
fn probe_ipv4(interface_index: u32) -> bool {
    let Ok(socket) = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) else {
        return false;
    };
    if bind_to_interface_v4(&socket, interface_index).is_err() {
        return false;
    }
    let target = std::net::SocketAddrV4::new(IPV4_REACH_TARGET, 443);
    socket
        .connect(&socket2::SockAddr::from(std::net::SocketAddr::V4(target)))
        .is_ok()
}

/// A fresh IPv6 UDP socket scoped to `interface_index`, or `None` if that
/// interface has no IPv6 binding at all (e.g. `DisabledComponents`, or an EDR
/// policy that unbinds IPv6 from the adapter) — the scoping call itself is
/// what fails there, before any network I/O.
fn bound_ipv6_socket(interface_index: u32) -> Option<socket2::Socket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .ok()?;
    bind_to_interface_v6(&socket, interface_index).ok()?;
    Some(socket)
}

/// Whether `interface_index` has an IPv6 binding, with no attempt to reach
/// anywhere. Used where the question is "can a route command targeting this
/// specific interface succeed", not "can this interface reach the internet"
/// — see [`tun_ipv6_available`].
fn probe_ipv6_bound(interface_index: u32) -> bool {
    bound_ipv6_socket(interface_index).is_some()
}

/// Whether `interface_index` can reach a real IPv6 destination. Used for the
/// upstream gateway, where "bound but no route to the internet" is a
/// legitimate state — see [`GatewayInfo::ipv6_available`]'s doc.
///
/// A socket probe on both platforms: `connect()` on a UDP
/// socket sends nothing — it is a route lookup **plus source-address
/// selection** — and `GetBestRoute2` reports the second half separately, so a
/// route-table replacement is not equivalent on a host that has a route but no
/// usable source address.
fn probe_ipv6(interface_index: u32) -> bool {
    let Some(socket) = bound_ipv6_socket(interface_index) else {
        return false;
    };
    let target = std::net::SocketAddrV6::new(IPV6_REACH_TARGET, 443, 0, 0);
    socket
        .connect(&socket2::SockAddr::from(std::net::SocketAddr::V6(target)))
        .is_ok()
}

/// Whether the TUN device named `tun_name` has an IPv6 binding. Meant to be
/// probed AFTER the OS creates the adapter, so it reflects the interface the
/// IPv6 split-route commands (`SetupCommand`) actually target, unlike
/// [`GatewayInfo::ipv6_available`], which measures the upstream interface the
/// commands do NOT name. `false` on any resolution failure (including the
/// adapter not existing yet). `SetupCommand::fatal` reads it to decide whether
/// the route runner stops at a failure of an IPv6 split command; it never
/// decides whether the command is issued.
pub fn tun_ipv6_available(tun_name: &str) -> bool {
    match interface_index_by_name(tun_name) {
        Ok(index) => probe_ipv6_bound(index),
        Err(_) => false,
    }
}

#[cfg(test)]
#[path = "gateway_tests.rs"]
mod gateway_tests;
