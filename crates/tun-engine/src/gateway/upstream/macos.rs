//! macOS: the route table, copied in one read (`sysctl`, `NET_RT_DUMP`), and the kernel's own lookup of one address
//! over a routing socket (`RTM_GET`).
//!
//! A network can be in the table more than once: general, for every socket, and scoped, for the sockets bound to one
//! interface.

use std::collections::HashMap;
use std::ffi::c_int;
use std::fmt;
use std::io::{Error, ErrorKind};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicI32, Ordering};

use ipnet::IpNet;
use tracing::{debug, info, warn};

use super::{in_either_family, outlasts_the_splits, ServerHop, Upstream};
use crate::device::TunIdentity;
use crate::gateway::{interface_name, GatewayError, RouteHop};
use crate::routing_socket::{header, open, receive};

const DEFAULT_V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const DEFAULT_V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// The loopback interface.
const LOOPBACK: &str = "lo0";

/// Where a route sends its traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableNextHop {
    /// The destination itself: the route names no gateway.
    OnLink,
    Via(IpAddr),
    /// A gateway that is no IP address.
    NotIp,
}

/// One route, from the table or from a lookup's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TableRoute {
    /// The network the route is keyed on, a single address for a host route.
    network: IpNet,
    next_hop: TableNextHop,
    interface_index: u32,
    /// The interface's name, or the `errno` of the read that failed.
    interface: Result<String, c_int>,
    flags: c_int,
}

impl TableRoute {
    fn is_scoped(&self) -> bool {
        self.flags & libc::RTF_IFSCOPE != 0
    }

    fn is_host(&self) -> bool {
        self.flags & libc::RTF_HOST != 0
    }

    /// Whether the kernel made the route for one address from a network's. It expires.
    fn is_clone(&self) -> bool {
        self.flags & libc::RTF_WASCLONED != 0
    }

    /// Whether the route rejects its traffic, or drops it.
    fn discards(&self) -> bool {
        self.flags & (libc::RTF_REJECT | libc::RTF_BLACKHOLE) != 0
    }

    fn is_on(&self, interface: &str) -> bool {
        self.interface.as_ref().is_ok_and(|name| name == interface)
    }

    /// The hop of a route that is taken. An interface whose name cannot be read, or a gateway that is no IP address, is
    /// an error only here.
    fn hop(&self) -> Result<RouteHop, GatewayError> {
        let next_hop = match self.next_hop {
            TableNextHop::OnLink => unspecified_like(self.network.addr()),
            TableNextHop::Via(gateway) => gateway,
            TableNextHop::NotIp => return Err(query_failed(malformed("a gateway route with no IP gateway"))),
        };
        Ok(RouteHop {
            next_hop,
            interface_index: self.interface_index,
            interface_alias: self.interface_alias()?,
        })
    }

    fn interface_alias(&self) -> Result<String, GatewayError> {
        let interface_index = self.interface_index;
        self.interface.clone().map_err(|errno| {
            let source = Error::from_raw_os_error(errno);
            warn!(
                interface_index,
                error = &source as &dyn std::error::Error,
                "the name of a route's interface cannot be read"
            );
            GatewayError::InterfaceNameUnavailable {
                interface_index,
                source,
            }
        })
    }
}

/// The unspecified address of `address`'s family.
fn unspecified_like(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => DEFAULT_V4,
        IpAddr::V6(_) => DEFAULT_V6,
    }
}

/// What the kernel's lookup of an address answers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Route(TableRoute),
    /// The route that matches discards its traffic.
    Discards(TableRoute),
    NoRoute,
}

impl Answer {
    /// The route, if it carries traffic.
    fn route(self) -> Option<TableRoute> {
        match self {
            Self::Route(route) => Some(route),
            Self::Discards(_) => None,
            Self::NoRoute => None,
        }
    }
}

/// For the log. A network is given by its length alone: a host route's is the address that was looked up.
impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, route) = match self {
            Self::Route(route) => ("a route", route),
            Self::Discards(route) => ("a route that discards its traffic", route),
            Self::NoRoute => return f.write_str("no route"),
        };
        write!(
            f,
            "{what}: /{} on interface {} ({:?}), {:?}, flags {:#x}",
            route.network.prefix_len(),
            route.interface_index,
            route.interface,
            route.next_hop,
            route.flags
        )
    }
}

pub(super) fn upstream(tun: Option<&TunIdentity>) -> Result<Upstream, GatewayError> {
    upstream_in(&read_table()?, tun.map(TunIdentity::alias))
}

pub(super) fn has_default_route(tun: Option<&TunIdentity>) -> Result<bool, GatewayError> {
    has_default_route_in(&read_table()?, tun.map(TunIdentity::alias))
}

pub(super) fn enters_tun(dest: IpAddr, tun: &TunIdentity) -> Result<bool, GatewayError> {
    Ok(lookup(dest)?.route().is_some_and(|route| route.is_on(tun.alias())))
}

/// Both families' default routes in `table`, the routes on the interface `tun` left out.
fn upstream_in(table: &[TableRoute], tun: Option<&str>) -> Result<Upstream, GatewayError> {
    let hop = |unspecified| {
        default_route_outside(table, unspecified, tun)
            .map(TableRoute::hop)
            .transpose()
    };
    Ok(Upstream {
        ipv4: hop(DEFAULT_V4)?,
        ipv6: hop(DEFAULT_V6)?,
    })
}

/// Whether either family has a default route in `table`, the routes on the interface `tun` left out. A route counts
/// whatever its next hop is. One whose interface cannot be named may be the TUN's: with no other, its family has no
/// answer.
fn has_default_route_in(table: &[TableRoute], tun: Option<&str>) -> Result<bool, GatewayError> {
    in_either_family(|unspecified| {
        let is_no_tun = |route: &TableRoute| tun.is_none_or(|tun| route.interface.is_ok() && !route.is_on(tun));
        if default_route(table, unspecified, is_no_tun).is_some() {
            return Ok(true);
        }
        let route = default_route_outside(table, unspecified, tun);
        Ok(route.map(TableRoute::interface_alias).transpose()?.is_some())
    })
}

/// [`default_route`] among the routes that are not on the interface `tun`.
fn default_route_outside<'a>(
    table: &'a [TableRoute],
    unspecified: IpAddr,
    tun: Option<&str>,
) -> Option<&'a TableRoute> {
    default_route(table, unspecified, |route| !tun.is_some_and(|tun| route.is_on(tun)))
}

/// The default route, as [`Upstream`] defines it, of the family whose unspecified address is `unspecified`, among the
/// routes that `counts` accepts.
///
/// The longest general network that holds the address picks the interface. The longest scoped one on that interface, if
/// there is one, answers in its place.
fn default_route(
    table: &[TableRoute],
    unspecified: IpAddr,
    counts: impl Fn(&TableRoute) -> bool,
) -> Option<&TableRoute> {
    let networks = || {
        table.iter().filter(|route| {
            route.network.contains(&unspecified) && !route.is_host() && !route.discards() && counts(route)
        })
    };
    let length = |route: &&TableRoute| route.network.prefix_len();
    let general = networks().filter(|route| !route.is_scoped()).max_by_key(length)?;
    networks()
        .filter(|route| route.is_scoped() && route.interface_index == general.interface_index)
        .max_by_key(length)
        .or(Some(general))
}

/// The IPv4 default route, from the table: the kernel's lookup of `0.0.0.0` can answer with a route to that address or
/// block alone, such as a clone.
pub(in crate::gateway) fn default_ipv4() -> Result<Option<RouteHop>, GatewayError> {
    default_route(&read_table()?, DEFAULT_V4, |_| true)
        .map(TableRoute::hop)
        .transpose()
}

/// The interface of [`default_ipv4`], also when its name cannot be read.
pub(in crate::gateway) fn default_ipv4_interface() -> Result<Option<u32>, GatewayError> {
    Ok(default_route(&read_table()?, DEFAULT_V4, |_| true).map(|route| route.interface_index))
}

/// The interface of the route to `dest` now. `None`: no route, or one that discards its traffic.
pub(in crate::gateway) fn best_route_interface(dest: IpAddr) -> Result<Option<u32>, GatewayError> {
    Ok(lookup(dest)?.route().map(|route| route.interface_index))
}

/// The route to `dest`, read before the splits go in. `None`: the machine has no usable route to it.
pub(super) fn server_route(dest: IpAddr) -> Result<Option<ServerHop>, GatewayError> {
    server_route_with(dest, || lookup(dest), read_table)
}

/// [`server_route`]. The hop is the kernel's answer and `stands` comes from the table, so the kernel is asked before and
/// after the table is read, and all three are read again unless both answers are the same route.
///
/// A change made and undone between the two lookups goes unseen.
fn server_route_with(
    dest: IpAddr,
    lookup: impl Fn() -> Result<Answer, GatewayError>,
    read_table: impl Fn() -> Result<Vec<TableRoute>, GatewayError>,
) -> Result<Option<ServerHop>, GatewayError> {
    let (route, table) = loop {
        let before = lookup()?;
        let route = match &before {
            Answer::Route(route) => route.clone(),
            Answer::Discards(_) => {
                warn!(answer = %before, "the route to the server discards its traffic, so the server cannot be reached");
                return Ok(None);
            }
            Answer::NoRoute => return Ok(None),
        };
        let table = read_table()?;
        let after = lookup()?;
        if after == before {
            break (route, table);
        }
        debug!(%before, %after, "the route to the server changed while the table was read; reading again");
    };
    let own = route.hop()?;
    let stands = stands(dest, &table);
    // This machine's own addresses leave by `lo0`: the gateway is no way to them.
    let looks_for_a_gateway = !stands && route.next_hop == TableNextHop::OnLink && !route.is_on(LOOPBACK);
    let gateway = looks_for_a_gateway.then(|| default_gateway(dest, &table)).flatten();
    let hop = gateway.map_or(Ok(own), TableRoute::hop)?;
    let (interface, next_hop) = (&hop.interface_alias, hop.next_hop);
    if stands {
        info!(%interface, %next_hop, "the machine's own route keeps the server outside the tunnel");
    } else if next_hop.is_unspecified() {
        info!(%interface, "the server needs a route of its own, by the interface");
    } else {
        info!(%interface, %next_hop, "the server needs a route of its own, through the gateway");
    }
    Ok(Some(ServerHop { hop, stands }))
}

/// Whether the machine's own routes still carry `dest` once the splits are in. The kernel's lookup starts from the
/// longest general route, so one that is longer than the split keeps every lookup as it is, whichever interface it
/// names.
fn stands(dest: IpAddr, table: &[TableRoute]) -> bool {
    table.iter().any(|route| {
        let is_general = !route.is_scoped() && !route.is_clone();
        let carries_dest = route.network.contains(&dest) && !route.discards();
        is_general && carries_dest && outlasts_the_splits(dest, route.network.prefix_len())
    })
}

/// The `/0` route whose gateway can carry a bypass to `dest`. `None`: there is no such route, it names no gateway or one
/// that is no IP address, or `dest` is that gateway.
fn default_gateway(dest: IpAddr, table: &[TableRoute]) -> Option<&TableRoute> {
    default_route(table, unspecified_like(dest), |route| route.network.prefix_len() == 0)
        .filter(|route| matches!(route.next_hop, TableNextHop::Via(gateway) if gateway != dest))
}

fn query_failed(source: Error) -> GatewayError {
    warn!(error = &source as &dyn std::error::Error, "reading the routes failed");
    GatewayError::RouteQueryFailed {
        code: source.raw_os_error().unwrap_or(0) as u32,
        source,
    }
}

// The route table =====================================================================================================

/// The routes of both families, as they were at one moment.
fn read_table() -> Result<Vec<TableRoute>, GatewayError> {
    dump()
        .and_then(|dump| parse_table(&dump, interface_name))
        .map_err(query_failed)
}

/// The kernel's copy of the table: one `RTM_GET` message per route. The kernel writes it under one hold of the table's
/// lock (`sysctl_rtsock`, `bsd/net/rtsock.c`), and tells no routing socket.
fn dump() -> std::io::Result<Vec<u8>> {
    const BOTH_FAMILIES: c_int = 0;
    let mut name = [libc::CTL_NET, libc::PF_ROUTE, 0, BOTH_FAMILIES, libc::NET_RT_DUMP, 0];
    let mut read = |buffer: *mut u8, size: &mut usize| {
        // SAFETY: `name` holds as many numbers as its length says, and `buffer` is null or has room for `size` bytes.
        let status = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                name.len() as libc::c_uint,
                buffer.cast(),
                size,
                std::ptr::null_mut(),
                0,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(Error::last_os_error())
        }
    };
    loop {
        let mut size = 0;
        read(std::ptr::null_mut(), &mut size)?;
        let mut table = vec![0; size];
        match read(table.as_mut_ptr(), &mut size) {
            Ok(()) => {
                table.truncate(size);
                return Ok(table);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => {
                debug!("the route table grew while it was read; reading again");
            }
            Err(e) => return Err(e),
        }
    }
}

/// The routes in `dump`. `name_of` is asked once for each interface, so all its routes hold one answer.
fn parse_table(mut dump: &[u8], name_of: impl Fn(u32) -> std::io::Result<String>) -> std::io::Result<Vec<TableRoute>> {
    let mut names = HashMap::new();
    let mut routes = Vec::new();
    while !dump.is_empty() {
        let length = header(dump).map(|header| usize::from(header.rtm_msglen));
        let (message, rest) = length
            .and_then(|length| dump.split_at_checked(length))
            .ok_or_else(|| malformed("a route table that ends within a message"))?;
        dump = rest;
        let message = Message::read(message)?;
        let index = u32::from(message.header.rtm_index);
        let name = names.entry(index).or_insert_with(|| name_or_errno(index, &name_of));
        if let Some(name) = name {
            routes.push(message.route(name.clone())?);
        }
    }
    Ok(routes)
}

/// What `name_of` answers for the interface at `interface_index`. `None`: the interface is gone. The kernel takes the
/// name away first and the interface's routes after it (`ifnet_detach`, `bsd/net/dlil.c`), so the table can still hold
/// them.
fn name_or_errno(
    interface_index: u32,
    name_of: impl Fn(u32) -> std::io::Result<String>,
) -> Option<Result<String, c_int>> {
    let errno = match name_of(interface_index) {
        Ok(name) => return Some(Ok(name)),
        Err(e) => e.raw_os_error().expect("`if_indextoname` fails with an errno"),
    };
    if errno == libc::ENXIO {
        debug!(interface_index, "an interface is gone, so its routes are left out");
        return None;
    }
    Some(Err(errno))
}

// The routing socket ==================================================================================================

/// The route a new connection to `dest` takes. The kernel sends the answer to every routing socket on the machine.
fn lookup(dest: IpAddr) -> Result<Answer, GatewayError> {
    let route = loop {
        match ask(dest) {
            Ok(Reply::Lost) => debug!("the routing socket dropped the answer; asking again"),
            Ok(Reply::NoRoute) => return Ok(Answer::NoRoute),
            Ok(Reply::Message(message)) => break parse_answer(&message),
            Err(e) => break Err(e),
        }
    };
    let route = route.map_err(query_failed)?;
    if route.discards() {
        debug!("the route that matches discards its traffic");
        return Ok(Answer::Discards(route));
    }
    Ok(Answer::Route(route))
}

enum Reply {
    /// The `RTM_GET` message that answers the question.
    Message(Vec<u8>),
    NoRoute,
    /// The socket's buffer had no room for the answer.
    Lost,
}

/// Tells one question's answer from another's on the same process id.
static SEQUENCE: AtomicI32 = AtomicI32::new(0);

/// Asks the kernel once, on a socket of its own.
///
/// The kernel appends the answer to the socket's buffer within the `write` (`route_output`, `bsd/net/rtsock.c`), so
/// a buffer read empty without it means it was dropped, and no read waits.
fn ask(dest: IpAddr) -> std::io::Result<Reply> {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let socket = open()?;
    if let Err(e) = socket.send(&request(dest, sequence)) {
        return match e.raw_os_error() {
            Some(libc::ESRCH) => Ok(Reply::NoRoute),
            _ => Err(e),
        };
    }
    loop {
        let message = match receive(&socket) {
            Ok(message) => message,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Reply::Lost),
            Err(e) => return Err(e),
        };
        // Every routing socket also gets the messages of other processes and of the kernel.
        let Some(header) = header(&message) else {
            continue;
        };
        if c_int::from(header.rtm_type) == libc::RTM_GET
            && header.rtm_pid == std::process::id() as libc::pid_t
            && header.rtm_seq == sequence
        {
            return Ok(Reply::Message(message));
        }
    }
}

/// The `RTM_GET` message that asks for the route to `dest`: the header, then the socket addresses `rtm_addrs` names, in
/// bit order.
fn request(dest: IpAddr, sequence: i32) -> Vec<u8> {
    let mut addresses = sockaddr_of(dest);
    // An empty interface address asks for the interface's name in the answer.
    // SAFETY: all zeroes is a valid `sockaddr_dl`.
    let mut interface: libc::sockaddr_dl = unsafe { std::mem::zeroed() };
    interface.sdl_len = size_of::<libc::sockaddr_dl>() as u8;
    interface.sdl_family = libc::AF_LINK as u8;
    addresses.extend_from_slice(bytes_of(&interface));

    // SAFETY: all zeroes is a valid `rt_msghdr`.
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_msglen = (size_of::<libc::rt_msghdr>() + addresses.len()) as u16;
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_type = libc::RTM_GET as u8;
    header.rtm_addrs = libc::RTA_DST | libc::RTA_IFP;
    header.rtm_seq = sequence;

    let mut message = bytes_of(&header).to_vec();
    message.extend(addresses);
    message
}

/// `address` as the `sockaddr_in` or `sockaddr_in6` a routing message carries. Both lengths are multiples of four, so
/// none needs padding.
fn sockaddr_of(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => bytes_of(&libc::sockaddr_in {
            sin_len: size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as u8,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(address.octets()),
            },
            sin_zero: [0; 8],
        })
        .to_vec(),
        IpAddr::V6(address) => bytes_of(&libc::sockaddr_in6 {
            sin6_len: size_of::<libc::sockaddr_in6>() as u8,
            sin6_family: libc::AF_INET6 as u8,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: address.octets(),
            },
            sin6_scope_id: 0,
        })
        .to_vec(),
    }
}

/// The bytes of a C struct without padding.
fn bytes_of<T: Copy>(value: &T) -> &[u8] {
    // SAFETY: the callers pass libc structs whose every byte belongs to a field.
    unsafe { std::slice::from_raw_parts((value as *const T).cast(), size_of::<T>()) }
}

// The messages ========================================================================================================

/// The route in the kernel's answer to [`request`].
fn parse_answer(message: &[u8]) -> std::io::Result<TableRoute> {
    let message = Message::read(message)?;
    let interface = message
        .addresses
        .interface
        .and_then(link_name)
        .ok_or_else(|| malformed("a route with no interface name"))?;
    message.route(Ok(interface))
}

/// An `RTM_GET` message about one route.
struct Message<'a> {
    header: libc::rt_msghdr,
    addresses: Addresses<'a>,
}

impl<'a> Message<'a> {
    fn read(message: &'a [u8]) -> std::io::Result<Self> {
        let header = header(message).ok_or_else(|| malformed("a routing message shorter than its header"))?;
        let addresses = Addresses::read(header.rtm_addrs, &message[size_of::<libc::rt_msghdr>()..])
            .ok_or_else(|| malformed("a routing message shorter than its addresses"))?;
        Ok(Self { header, addresses })
    }

    /// The route the message describes. `interface` is the name of its interface, or the `errno` of reading it.
    fn route(&self, interface: Result<String, c_int>) -> std::io::Result<TableRoute> {
        let Self { header, addresses } = self;
        let destination = addresses
            .destination
            .and_then(ip_of)
            .ok_or_else(|| malformed("a route with no IP destination"))?;
        let length = if header.rtm_flags & libc::RTF_HOST != 0 {
            IpNet::from(destination).prefix_len()
        } else {
            addresses.netmask.map_or(0, |mask| mask_length(mask, destination))
        };
        let next_hop = if header.rtm_flags & libc::RTF_GATEWAY == 0 {
            TableNextHop::OnLink
        } else {
            let gateway = addresses.gateway.and_then(ip_of);
            gateway.map_or(TableNextHop::NotIp, TableNextHop::Via)
        };
        Ok(TableRoute {
            network: IpNet::new(destination, length).map_err(|_| malformed("a netmask longer than its address"))?,
            next_hop,
            interface_index: u32::from(header.rtm_index),
            interface,
            flags: header.rtm_flags,
        })
    }
}

fn malformed(what: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

/// The socket addresses of a routing message, each cut to its own length.
#[derive(Default)]
struct Addresses<'a> {
    destination: Option<&'a [u8]>,
    gateway: Option<&'a [u8]>,
    netmask: Option<&'a [u8]>,
    interface: Option<&'a [u8]>,
}

impl<'a> Addresses<'a> {
    /// `present` is the header's `rtm_addrs`: one bit per address, in the order they follow. `None` when `rest` ends
    /// before they do.
    fn read(present: c_int, mut rest: &'a [u8]) -> Option<Self> {
        let mut addresses = Self::default();
        for bit in (0..libc::RTAX_MAX).map(|index| 1 << index) {
            if present & bit == 0 {
                continue;
            }
            let length = usize::from(*rest.first()?);
            let address = rest.get(..length)?;
            // Each address is padded to a multiple of four bytes, and an empty one takes four.
            let padded = length.max(1).next_multiple_of(4);
            rest = rest.get(padded..).unwrap_or_default();
            match bit {
                libc::RTA_DST => addresses.destination = Some(address),
                libc::RTA_GATEWAY => addresses.gateway = Some(address),
                libc::RTA_NETMASK => addresses.netmask = Some(address),
                libc::RTA_IFP => addresses.interface = Some(address),
                _ => {}
            }
        }
        Some(addresses)
    }
}

/// The IP address in `sockaddr`, without the interface index the kernel writes into a link-local one: the route's
/// interface already names the scope.
fn ip_of(sockaddr: &[u8]) -> Option<IpAddr> {
    match c_int::from(*sockaddr.get(1)?) {
        libc::AF_INET => {
            let octets: [u8; 4] = field(sockaddr, offset_of!(libc::sockaddr_in, sin_addr))?;
            Some(IpAddr::from(octets))
        }
        libc::AF_INET6 => {
            let mut octets: [u8; 16] = field(sockaddr, offset_of!(libc::sockaddr_in6, sin6_addr))?;
            if Ipv6Addr::from(octets).is_unicast_link_local() {
                octets[2..4].fill(0);
            }
            Some(IpAddr::from(octets))
        }
        _ => None,
    }
}

fn field<const N: usize>(sockaddr: &[u8], offset: usize) -> Option<[u8; N]> {
    sockaddr.get(offset..offset + N)?.try_into().ok()
}

/// The prefix length of `mask`, the netmask of a route to `destination`. The kernel cuts a mask's trailing zero bytes
/// off and does not fill in its family.
fn mask_length(mask: &[u8], destination: IpAddr) -> u8 {
    let offset = match destination {
        IpAddr::V4(_) => offset_of!(libc::sockaddr_in, sin_addr),
        IpAddr::V6(_) => offset_of!(libc::sockaddr_in6, sin6_addr),
    };
    let width = usize::from(IpNet::from(destination).prefix_len()) / 8;
    let bytes = mask.get(offset..).unwrap_or_default().iter().take(width);
    bytes.map(|byte| byte.count_ones() as u8).sum()
}

/// The interface name in a `sockaddr_dl`.
fn link_name(sockaddr: &[u8]) -> Option<String> {
    let length = usize::from(*sockaddr.get(offset_of!(libc::sockaddr_dl, sdl_nlen))?);
    if length == 0 {
        return None;
    }
    let start = offset_of!(libc::sockaddr_dl, sdl_data);
    let name = sockaddr.get(start..start + length)?;
    Some(String::from_utf8_lossy(name).into_owned())
}

#[cfg(test)]
#[path = "macos_tests.rs"]
pub(in crate::gateway) mod macos_tests;
