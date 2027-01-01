//! Default gateway detection.
//!
//! The routes come from the system's own routing table: on Windows by
//! `GetBestRoute2` and `GetIpForwardTable2`, which name every adapter class, on
//! macOS by the routing socket and `sysctl` (`gateway/upstream/macos.rs`).
//! `gateway/error.rs` holds the failure vocabulary both share.

pub mod error;

// Named `platform`, not `windows`, so the module does not shadow the `windows`
// crate in this file. Matches `routing/failclosed.rs`.
#[cfg(target_os = "windows")]
#[path = "gateway/windows.rs"]
mod platform;
mod upstream;

pub use error::GatewayError;
#[cfg(target_os = "macos")]
use upstream::platform;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use upstream::platform::macos_tests::assert_the_choice_is_the_kernels;
pub use upstream::{enters_tun, has_default_route, upstream, Upstream};

/// The raw upstream-route lookup. Public so the privileged integration test can
/// drive it against a real wintun adapter, which is the only proof that this
/// path sees every interface type.
#[cfg(target_os = "windows")]
pub use platform::best_route;
/// The source the kernel picks for a destination on one interface: the key of the path MTU it enforces.
#[cfg(target_os = "windows")]
pub(crate) use platform::best_source_on;
#[cfg(all(test, target_os = "windows"))]
pub(crate) use platform::from_sockaddr_inet;
#[cfg(target_os = "windows")]
pub(crate) use platform::to_sockaddr_inet;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tracing::{debug, info, warn};

use crate::device::TunIdentity;
use crate::net::{bind_to_interface_v4, bind_to_interface_v6};

/// The upstream route's form: a gateway to bypass through, or on-link (no gateway —
/// the destination is directly reachable off the interface itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextHop {
    /// A real next-hop gateway to route the bypass through.
    Via(IpAddr),
    /// The route has no gateway — the destination is directly attached to
    /// the interface.
    OnLink,
}

/// One route out of the machine: its form, and the interface it leaves by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayInfo {
    /// The route's form — see [`NextHop`].
    pub next_hop: NextHop,
    /// Platform-appropriate interface name for route commands.
    /// On Windows: connection alias (e.g., "Wi-Fi"). On macOS: BSD name (e.g., "en0").
    pub interface_name: String,
    /// OS interface index (used by bypass socket helpers to bind to the
    /// upstream NIC).
    pub interface_index: u32,
    /// The interface's LUID, from the same route row as `interface_index`.
    #[cfg(target_os = "windows")]
    pub interface_luid: u64,
    /// Whether the upstream interface can reach an IPv4 destination: false for loopback, or an adapter with no IPv4.
    pub ipv4_available: bool,
    /// Whether the upstream interface can reach an IPv6 destination.
    pub ipv6_available: bool,
}

impl GatewayInfo {
    /// The gateway the route goes through; `None` when it is on-link.
    pub fn gateway_ip(&self) -> Option<IpAddr> {
        match self.next_hop {
            NextHop::Via(gateway) => Some(gateway),
            NextHop::OnLink => None,
        }
    }
}

/// The route to the server as read before the split routes go in, and whether it outlasts them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerRoute {
    /// The machine's own route is narrower than the split that covers the server and stays in force: the server needs
    /// no bypass.
    Stands(GatewayInfo),
    /// The splits would take the server into the tunnel: it needs a bypass by this hop.
    NeedsBypass(GatewayInfo),
}

impl ServerRoute {
    /// The way to the server, by the machine's own route or by the bypass.
    pub fn route(&self) -> &GatewayInfo {
        match self {
            Self::Stands(route) => route,
            Self::NeedsBypass(route) => route,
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
    /// See [`GatewayInfo::interface_luid`].
    #[cfg(target_os = "windows")]
    pub interface_luid: u64,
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
pub fn get_default_gateway_info() -> Result<GatewayInfo, GatewayError> {
    classify_probed(platform::default_ipv4()?)
}

/// Each family's default interface: the interface of the IPv4 default route when [`probe_ipv4`] passes on it, and of
/// the route to [`IPV6_REACH_TARGET`] when [`probe_ipv6`] passes on it.
pub fn default_interfaces() -> DefaultInterfaces {
    let ipv4 = platform::default_ipv4_interface()
        .and_then(|index| index.ok_or(GatewayError::NoDefaultRoute))
        .map(Some);
    let ipv6 = platform::best_route_interface(IpAddr::V6(IPV6_REACH_TARGET));
    reachable_defaults(ipv4, ipv6, probe_ipv4, probe_ipv6)
}

/// Each family's default interface as read (`ipv4`, `ipv6`), kept only where that family's probe passes on it.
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

/// Detect the upstream route to `dest` — the destination-scoped counterpart
/// of [`get_default_gateway_info`], used where the caller has a specific
/// server address to route around (`SystemRouting::default_gateway`).
///
/// `dest` is never IPv4-mapped: that traffic takes the route of the IPv4 address.
pub fn upstream_route(dest: IpAddr) -> Result<ServerRoute, GatewayError> {
    debug_assert_eq!(dest, dest.to_canonical());
    let found = upstream::server_route(dest)?.ok_or(GatewayError::NoServerRoute)?;
    let route = classify_probed(Some(found.hop))?;
    Ok(if found.stands {
        ServerRoute::Stands(route)
    } else {
        ServerRoute::NeedsBypass(route)
    })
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
/// that cannot use an on-link route rejects it itself, rather than this shared
/// function guessing on the caller's behalf.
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
            "the route is on-link — no next-hop gateway"
        );
        NextHop::OnLink
    } else {
        NextHop::Via(hop.next_hop)
    };

    Ok(GatewayInfo {
        next_hop,
        interface_name: hop.interface_alias,
        interface_index: hop.interface_index,
        #[cfg(target_os = "windows")]
        interface_luid: hop.interface_luid,
        ipv4_available,
        ipv6_available,
    })
}

/// [`classify_hop`], with [`probe_ipv4`] and [`probe_ipv6`] run on the hop's interface.
fn classify_probed(hop: Option<RouteHop>) -> Result<GatewayInfo, GatewayError> {
    let index = hop.as_ref().map(|h| h.interface_index);
    classify_hop(hop, index.is_some_and(probe_ipv4), index.is_some_and(probe_ipv6))
}

// Interface index detection ===========================================================================================

/// The index of the interface named `name`. Hole's own adapter is not looked up with it: a person may rename one.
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

/// The index of the interface with the BSD name `name`, e.g. `utun7`. Shared by the upstream-gateway lookup and
/// [`tun_ipv6_available`].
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

/// The index of the open `tun`, whatever its name is now.
#[cfg(target_os = "windows")]
fn tun_index(tun: &TunIdentity) -> std::io::Result<u32> {
    crate::device::identity::luid_index(tun.luid())?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "the adapter is gone"))
}

/// The index of the open `tun`. Nothing can rename a `utun`.
#[cfg(target_os = "macos")]
fn tun_index(tun: &TunIdentity) -> std::io::Result<u32> {
    interface_index_by_name(tun.alias())
}

/// The BSD name of the interface at `interface_index`.
#[cfg(target_os = "macos")]
pub(crate) fn interface_name(interface_index: u32) -> std::io::Result<String> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `name` is exactly the IF_NAMESIZE bytes `if_indextoname` requires.
    if unsafe { libc::if_indextoname(interface_index, name.as_mut_ptr()) }.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: on success the buffer holds a NUL-terminated interface name.
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    Ok(name.to_string_lossy().into_owned())
}

// Reachability probes =================================================================================================

/// Whether `interface_index` can reach a real IPv4 destination, as [`connect_ipv4`] finds. A failure is logged.
fn probe_ipv4(interface_index: u32) -> bool {
    reached("IPv4", interface_index, connect_ipv4(interface_index))
}

/// Connects a UDP socket bound to `interface_index` to [`IPV4_REACH_TARGET`], as [`probe_ipv6`] does for IPv6. Fails on
/// loopback and on an adapter with no IPv4.
fn connect_ipv4(interface_index: u32) -> std::io::Result<()> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    bind_to_interface_v4(&socket, interface_index)?;
    let target = std::net::SocketAddrV4::new(IPV4_REACH_TARGET, 443);
    socket.connect(&socket2::SockAddr::from(std::net::SocketAddr::V4(target)))
}

/// Whether a probe of `family` on `interface_index` connected. Its socket error says why the family is unavailable.
fn reached(family: &str, interface_index: u32, connected: std::io::Result<()>) -> bool {
    if let Err(e) = &connected {
        info!(
            interface_index,
            error = e as &dyn std::error::Error,
            "{family} is unavailable on the interface"
        );
    }
    connected.is_ok()
}

/// A fresh IPv6 UDP socket scoped to `interface_index`. It fails if that
/// interface has no IPv6 binding at all (e.g. `DisabledComponents`, or an EDR
/// policy that unbinds IPv6 from the adapter) — the scoping call itself is
/// what fails there, before any network I/O.
fn bound_ipv6_socket(interface_index: u32) -> std::io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    bind_to_interface_v6(&socket, interface_index)?;
    Ok(socket)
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
    let connected = bound_ipv6_socket(interface_index).and_then(|socket| {
        let target = std::net::SocketAddrV6::new(IPV6_REACH_TARGET, 443, 0, 0);
        socket.connect(&socket2::SockAddr::from(std::net::SocketAddr::V6(target)))
    });
    reached("IPv6", interface_index, connected)
}

/// Whether the opened `tun` has an IPv6 binding. Meant to be
/// probed AFTER the OS creates the adapter, so it reflects the interface the
/// IPv6 split-route commands (`SetupCommand`) actually target, unlike
/// [`GatewayInfo::ipv6_available`], which measures the upstream interface the
/// commands do NOT name. The binding is all it asks: the question is whether a route command on this interface can
/// succeed, not whether the interface reaches the internet. `false` on any failure, the adapter not existing yet
/// included, and the failure is logged. `SetupCommand::fatal` reads the answer to decide whether the route runner
/// stops at a failure of an IPv6 split command; it never decides whether the command is issued.
pub fn tun_ipv6_available(tun: &TunIdentity) -> bool {
    match tun_index(tun).and_then(bound_ipv6_socket) {
        Ok(_) => true,
        Err(e) => {
            warn!(
                tun_name = tun.alias(),
                error = %e,
                "no IPv6 binding seen on the TUN; a failed IPv6 route command will not stop the start"
            );
            false
        }
    }
}

#[cfg(test)]
#[path = "gateway_tests.rs"]
mod gateway_tests;
