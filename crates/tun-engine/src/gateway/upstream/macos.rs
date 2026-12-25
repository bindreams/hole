//! macOS: the route table, copied in one read (`sysctl`, `NET_RT_DUMP`), and the kernel's own lookup of one address
//! over a routing socket (`RTM_GET`).
//!
//! A network can be in the table more than once: general, for every socket, and scoped, for the sockets bound to one
//! interface.

use std::ffi::c_int;
use std::io::{Error, ErrorKind};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicI32, Ordering};

use ipnet::IpNet;
use tracing::{debug, info, warn};

use super::{outlasts_the_splits, ServerHop, Upstream};
use crate::device::TunIdentity;
use crate::gateway::{interface_name, GatewayError, RouteHop};
use crate::routing_socket::{header, open, receive};

const DEFAULT_V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const DEFAULT_V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// The loopback interface.
const LOOPBACK: &str = "lo0";

/// One route in the table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TableRoute {
    /// The network the route is keyed on, a single address for a host route.
    network: IpNet,
    /// Unspecified for a route with no gateway. `None`: the gateway is no IP address.
    next_hop: Option<IpAddr>,
    interface_index: u32,
    flags: c_int,
}

impl TableRoute {
    fn is_scoped(&self) -> bool {
        self.flags & libc::RTF_IFSCOPE != 0
    }

    fn is_host(&self) -> bool {
        self.flags & libc::RTF_HOST != 0
    }

    /// What the kernel takes for a default route: any length counts, so `0.0.0.0/1` is one.
    fn starts_at_zero(&self) -> bool {
        self.network.addr().is_unspecified()
    }

    /// Whether the kernel made the route for one address from a network's. It expires.
    fn is_clone(&self) -> bool {
        self.flags & libc::RTF_WASCLONED != 0
    }

    /// Whether the route rejects its traffic, or drops it.
    fn discards(&self) -> bool {
        self.flags & (libc::RTF_REJECT | libc::RTF_BLACKHOLE) != 0
    }

    /// Whether both are one route, read twice. The flags may differ: only a lookup's answer has `RTF_DONE`.
    fn is_same_as(&self, other: &Self) -> bool {
        let key = |route: &Self| (route.network, route.interface_index, route.next_hop);
        key(self) == key(other)
    }

    fn hop(&self, interface_alias: String) -> Result<RouteHop, GatewayError> {
        let next_hop = self
            .next_hop
            .ok_or_else(|| query_failed(malformed("a gateway route with no IP gateway")))?;
        Ok(RouteHop {
            next_hop,
            interface_index: self.interface_index,
            interface_alias,
        })
    }
}

/// The route the kernel's lookup of an address found.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundRoute {
    route: TableRoute,
    interface_alias: String,
}

/// What the kernel's lookup of an address answers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Route(FoundRoute),
    /// The route that matches discards its traffic.
    Discards(FoundRoute),
    NoRoute,
}

impl Answer {
    /// The route, if it carries traffic.
    fn route(self) -> Option<FoundRoute> {
        match self {
            Self::Route(found) => Some(found),
            Self::Discards(_) => None,
            Self::NoRoute => None,
        }
    }
}

pub(super) fn upstream(tun: Option<&TunIdentity>) -> Result<Upstream, GatewayError> {
    upstream_with(tun.map(TunIdentity::alias), read_table, alias_of)
}

pub(super) fn enters_tun(dest: IpAddr, tun: &TunIdentity) -> Result<bool, GatewayError> {
    let found = lookup(dest)?.route();
    Ok(found.is_some_and(|found| found.interface_alias == tun.alias()))
}

/// Both families' default routes from one read of the table, the routes on the interface `tun` left out.
fn upstream_with(
    tun: Option<&str>,
    read_table: impl Fn() -> Result<Vec<TableRoute>, GatewayError>,
    alias_of: impl Fn(u32) -> Result<Option<String>, GatewayError>,
) -> Result<Upstream, GatewayError> {
    let counts = |route: &TableRoute| match alias_of(route.interface_index) {
        Ok(Some(alias)) => Some(alias.as_str()) != tun,
        Ok(None) => false,
        // An error if the route is taken.
        Err(_) => true,
    };
    loop {
        let table = read_table()?;
        let mut hops = [None, None];
        let mut interface_gone = false;
        for (hop, unspecified) in hops.iter_mut().zip([DEFAULT_V4, DEFAULT_V6]) {
            if let Some(route) = default_route(&table, unspecified, counts, is_loopback(&alias_of)) {
                *hop = hop_of(route, &alias_of)?;
                interface_gone |= hop.is_none();
            }
        }
        if !interface_gone {
            let [ipv4, ipv6] = hops;
            return Ok(Upstream { ipv4, ipv6 });
        }
    }
}

/// The hop of `route`. `None`: its interface is gone.
fn hop_of(
    route: &TableRoute,
    alias_of: impl Fn(u32) -> Result<Option<String>, GatewayError>,
) -> Result<Option<RouteHop>, GatewayError> {
    let alias = alias_of(route.interface_index)?;
    alias.map(|alias| route.hop(alias)).transpose()
}

/// The default route, as [`Upstream`] defines it, of the family whose unspecified address is `unspecified`, among the
/// routes that `counts` accepts.
fn default_route(
    table: &[TableRoute],
    unspecified: IpAddr,
    counts: impl Fn(&TableRoute) -> bool,
    is_loopback: impl Fn(u32) -> bool,
) -> Option<&TableRoute> {
    let is_network = |route: &TableRoute| !route.is_host();
    let counts = |route: &TableRoute| is_network(route) && !route.discards() && counts(route);
    lookup_in(table, unspecified, counts, is_loopback)
}

/// The kernel's lookup of `dest` for a socket bound to no interface (`rt_lookup_common`, `bsd/net/route.c`), among the
/// routes that `counts` accepts. `None`: no general route holds `dest`. The kernel then takes one on its primary
/// interface, which the table does not name: the longest scoped one, or else the default route.
///
/// The longest general route picks the interface. The longest scoped route there answers in its place, unless the general
/// one is of a narrower kind: a host route beside a network, or any other beside a default route.
fn lookup_in(
    table: &[TableRoute],
    dest: IpAddr,
    counts: impl Fn(&TableRoute) -> bool,
    is_loopback: impl Fn(u32) -> bool,
) -> Option<&TableRoute> {
    let general = longest(table, dest, |route| !route.is_scoped() && counts(route))?;
    if general.flags & libc::RTF_GATEWAY == 0 && is_loopback(general.interface_index) {
        return Some(general);
    }
    let on_its_interface = |route: &TableRoute| route.is_scoped() && route.interface_index == general.interface_index;
    let scoped = longest(table, dest, |route| on_its_interface(route) && counts(route));
    let gives_way = |scoped: &TableRoute| {
        (scoped.starts_at_zero() && !general.starts_at_zero()) || (!scoped.is_host() && general.is_host())
    };
    Some(scoped.filter(|scoped| !gives_way(scoped)).unwrap_or(general))
}

/// The longest route to `dest` among those that `counts` accepts and that the kernel did not clone.
fn longest(table: &[TableRoute], dest: IpAddr, counts: impl Fn(&TableRoute) -> bool) -> Option<&TableRoute> {
    table
        .iter()
        .filter(|route| route.network.contains(&dest) && !route.is_clone() && counts(route))
        .max_by_key(|route| route.network.prefix_len())
}

/// Whether `route`, which the kernel's lookup of `dest` answered, is the answer by `table` too.
fn still_answers(route: &TableRoute, dest: IpAddr, table: &[TableRoute], is_loopback: impl Fn(u32) -> bool) -> bool {
    if route.network.prefix_len() == route.network.max_prefix_len() {
        // None is longer. This machine's own addresses are such routes, on `lo0` while their network is elsewhere.
        return table.iter().any(|held| held.is_same_as(route));
    }
    let unspecified = if dest.is_ipv4() { DEFAULT_V4 } else { DEFAULT_V6 };
    let on_its_interface = |held: &TableRoute| held.interface_index == route.interface_index;
    lookup_in(table, dest, |_| true, is_loopback)
        .or_else(|| longest(table, dest, |held| held.is_scoped() && on_its_interface(held)))
        // Its half of the addresses need not hold `dest`.
        .or_else(|| longest(table, unspecified, |held| !held.is_scoped()).filter(|held| on_its_interface(held)))
        .is_some_and(|answer| answer.is_same_as(route))
}

/// The route to `dest`, read before the splits go in. `None`: the machine has no route to it.
pub(super) fn server_route(dest: IpAddr) -> Result<Option<ServerHop>, GatewayError> {
    server_route_with(dest, || lookup(dest), read_table, alias_of)
}

/// The interface of the route to `dest` now.
pub(in crate::gateway) fn best_route_interface(dest: IpAddr) -> Result<Option<u32>, GatewayError> {
    Ok(lookup(dest)?.route().map(|found| found.route.interface_index))
}

fn server_route_with(
    dest: IpAddr,
    lookup: impl Fn() -> Result<Answer, GatewayError>,
    read_table: impl Fn() -> Result<Vec<TableRoute>, GatewayError>,
    alias_of: impl Fn(u32) -> Result<Option<String>, GatewayError>,
) -> Result<Option<ServerHop>, GatewayError> {
    let mut last = None;
    loop {
        let FoundRoute { route, interface_alias } = match lookup()? {
            Answer::Route(found) => found,
            Answer::Discards(found) => {
                warn!(
                    interface = %found.interface_alias,
                    prefix_length = found.route.network.prefix_len(),
                    "the route to the server discards its traffic, so the server cannot be reached"
                );
                return Ok(None);
            }
            Answer::NoRoute => return Ok(None),
        };
        let own = route.hop(interface_alias)?;
        if route.flags & libc::RTF_GATEWAY != 0 {
            return Ok(Some(ServerHop {
                hop: own,
                stands: false,
            }));
        }
        let table = read_table()?;
        // The lookup and the table are two reads, and routes can change between them.
        if !still_answers(&route, dest, &table, is_loopback(&alias_of)) {
            let lasting = table
                .iter()
                .filter(|held| !held.is_clone())
                .cloned()
                .collect::<Vec<_>>();
            let seen = Some((route.clone(), lasting));
            if seen != last {
                debug!("the route to the server changed while it was read; reading again");
                last = seen;
                continue;
            }
            // Nothing changes, so the kernel chose by a rule that `lookup_in` does not have, and the table tells nothing
            // more about the server. A clone's network is not known, so it does not stand.
            warn!("the system's route to the server is not the one its route table leads to; using the system's");
            let stands = !route.is_clone() && outlasts_the_splits(dest, route.network.prefix_len());
            return Ok(Some(ServerHop { hop: own, stands }));
        }
        let stands = stands(dest, &table);
        // This machine's own addresses leave by `lo0`: the gateway is no way to them.
        let gateway = if stands || own.interface_alias == LOOPBACK {
            None
        } else {
            default_gateway(dest, &table, &alias_of)
        };
        let hop = match gateway {
            Some(gateway) => hop_of(gateway, &alias_of)?,
            None => Some(own),
        };
        let Some(hop) = hop else {
            continue;
        };
        info!(
            interface = %hop.interface_alias,
            stands,
            "the server is reached directly, through no gateway"
        );
        return Ok(Some(ServerHop { hop, stands }));
    }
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

/// The `/0` route whose gateway can carry a bypass to `dest`. `None`: there is no such route, it names no gateway, or
/// `dest` is that gateway.
fn default_gateway(
    dest: IpAddr,
    table: &[TableRoute],
    alias_of: impl Fn(u32) -> Result<Option<String>, GatewayError>,
) -> Option<&TableRoute> {
    let unspecified = if dest.is_ipv4() { DEFAULT_V4 } else { DEFAULT_V6 };
    let is_gone = |route: &TableRoute| matches!(alias_of(route.interface_index), Ok(None));
    let counts = |route: &TableRoute| route.network.prefix_len() == 0 && !is_gone(route);
    default_route(table, unspecified, counts, is_loopback(&alias_of))
        .filter(|route| ![Some(unspecified), Some(dest)].contains(&route.next_hop))
}

fn is_loopback(alias_of: impl Fn(u32) -> Result<Option<String>, GatewayError>) -> impl Fn(u32) -> bool {
    move |interface_index| matches!(alias_of(interface_index), Ok(Some(alias)) if alias == LOOPBACK)
}

/// The name of the interface at `interface_index`. `None`: it is gone. The kernel takes the name away first and the
/// interface's routes after it (`ifnet_detach`, `bsd/net/dlil.c`), so the table can still hold them.
fn alias_of(interface_index: u32) -> Result<Option<String>, GatewayError> {
    match interface_name(interface_index) {
        Ok(name) => Ok(Some(name)),
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => Ok(None),
        Err(source) => Err(GatewayError::InterfaceNameUnavailable {
            interface_index,
            source,
        }),
    }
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
    dump().and_then(|dump| parse_table(&dump)).map_err(query_failed)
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

/// The routes in `dump`.
fn parse_table(mut dump: &[u8]) -> std::io::Result<Vec<TableRoute>> {
    let mut routes = Vec::new();
    while !dump.is_empty() {
        let length = header(dump).map(|header| usize::from(header.rtm_msglen));
        let (message, rest) = length
            .and_then(|length| dump.split_at_checked(length))
            .ok_or_else(|| malformed("a route table that ends within a message"))?;
        routes.push(parse(message)?.0);
        dump = rest;
    }
    Ok(routes)
}

// The routing socket ==================================================================================================

/// The route a new connection to `dest` takes. The kernel sends the answer to every routing socket on the machine.
fn lookup(dest: IpAddr) -> Result<Answer, GatewayError> {
    let found = loop {
        match ask(dest) {
            Ok(Reply::Lost) => debug!("the routing socket dropped the answer; asking again"),
            Ok(Reply::NoRoute) => return Ok(Answer::NoRoute),
            Ok(Reply::Message(message)) => break parse_answer(&message),
            Err(e) => break Err(e),
        }
    };
    let found = found.map_err(query_failed)?;
    if found.route.discards() {
        debug!("the route that matches discards its traffic");
        return Ok(Answer::Discards(found));
    }
    Ok(Answer::Route(found))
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
fn parse_answer(message: &[u8]) -> std::io::Result<FoundRoute> {
    let (route, addresses) = parse(message)?;
    let interface_alias = addresses
        .interface
        .and_then(link_name)
        .ok_or_else(|| malformed("a route with no interface name"))?;
    Ok(FoundRoute { route, interface_alias })
}

/// The route an `RTM_GET` message describes, and the message's addresses.
fn parse(message: &[u8]) -> std::io::Result<(TableRoute, Addresses<'_>)> {
    let header = header(message).ok_or_else(|| malformed("a routing message shorter than its header"))?;
    let addresses = Addresses::read(header.rtm_addrs, &message[size_of::<libc::rt_msghdr>()..])
        .ok_or_else(|| malformed("a routing message shorter than its addresses"))?;

    let destination = addresses
        .destination
        .and_then(ip_of)
        .ok_or_else(|| malformed("a route with no IP destination"))?;
    let full = IpNet::from(destination).prefix_len();
    let length = if header.rtm_flags & libc::RTF_HOST != 0 {
        full
    } else {
        addresses.netmask.map_or(0, |mask| mask_length(mask, destination))
    };
    let next_hop = if header.rtm_flags & libc::RTF_GATEWAY != 0 {
        addresses.gateway.and_then(ip_of)
    } else if destination.is_ipv4() {
        Some(DEFAULT_V4)
    } else {
        Some(DEFAULT_V6)
    };
    let route = TableRoute {
        network: IpNet::new(destination, length).map_err(|_| malformed("a netmask longer than its address"))?,
        next_hop,
        interface_index: u32::from(header.rtm_index),
        flags: header.rtm_flags,
    };
    Ok((route, addresses))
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
