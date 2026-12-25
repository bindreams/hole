//! macOS: the kernel's own lookups, over a routing socket (`RTM_GET`).
//!
//! A default route of the machine is the longest prefix that holds the unspecified address, as Windows' is chosen:
//! traffic follows another VPN's `0.0.0.0/1`, so its hop is the machine's default. The lookup of that address itself
//! answers with it, since Hole's splits leave the address out.

use std::ffi::c_int;
use std::io::{Error, ErrorKind};
use std::mem::{offset_of, size_of, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicI32, Ordering};

use ipnet::IpNet;
use socket2::{Domain, Socket, Type};
use tracing::{debug, info, warn};

use super::{outlasts_the_splits, ServerHop, Upstream};
use crate::device::TunIdentity;
use crate::gateway::{GatewayError, RouteHop};

const DEFAULT_V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const DEFAULT_V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// The loopback interface.
const LOOPBACK: &str = "lo0";

/// What the kernel is asked for.
#[derive(Debug, Clone, Copy)]
enum Query {
    /// The route a new connection to this address takes.
    Host(IpAddr),
    /// The route whose key is exactly this network.
    Network(IpNet),
}

/// One route as the kernel holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KernelRoute {
    /// The network the route is keyed on, a single address for a host route.
    network: IpNet,
    hop: RouteHop,
    flags: c_int,
}

impl KernelRoute {
    /// Whether every socket's lookup finds the route: not a clone, which expires, nor one that only sockets bound to
    /// its interface look up.
    fn is_general(&self) -> bool {
        self.flags & (libc::RTF_WASCLONED | libc::RTF_IFSCOPE) == 0
    }
}

/// What the kernel answers to a [`Query`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Route(KernelRoute),
    /// The route that matches rejects its traffic, or drops it.
    Discards(KernelRoute),
    NoRoute,
}

impl Answer {
    /// The route, if it carries traffic.
    fn route(self) -> Option<KernelRoute> {
        match self {
            Self::Route(route) => Some(route),
            Self::Discards(_) => None,
            Self::NoRoute => None,
        }
    }
}

pub(super) fn upstream(tun: Option<&TunIdentity>) -> Result<Upstream, GatewayError> {
    let tun = tun.map(TunIdentity::alias);
    Ok(Upstream {
        ipv4: default_hop(DEFAULT_V4, tun, lookup)?,
        ipv6: default_hop(DEFAULT_V6, tun, lookup)?,
    })
}

pub(super) fn enters_tun(dest: IpAddr, tun: &TunIdentity) -> Result<bool, GatewayError> {
    let route = lookup(Query::Host(dest))?.route();
    Ok(route.is_some_and(|route| route.hop.interface_alias == tun.alias()))
}

/// The network of `length` that holds `address`.
fn network_of(address: IpAddr, length: u8) -> IpNet {
    IpNet::new(address, length).expect("no longer than the address").trunc()
}

/// Whether `answer`, the kernel's for a family's unspecified address or for a network that holds it, names the family's
/// default route with the interface `tun` left out. Otherwise a shorter prefix may.
///
/// A longer prefix than the default route's counts only when it is general and a network. Where one interface holds a
/// prefix both general and scoped, the kernel answers the scoped one: for the default route itself that names the same
/// hop.
fn names_the_default(answer: &Answer, tun: Option<&str>) -> bool {
    match answer {
        Answer::Route(route) => {
            let of_the_tun = tun == Some(route.hop.interface_alias.as_str());
            let general_network = route.is_general() && route.flags & libc::RTF_HOST == 0;
            !of_the_tun && (route.network.prefix_len() == 0 || general_network)
        }
        Answer::Discards(_) => false,
        // No route holds the address.
        Answer::NoRoute => true,
    }
}

/// The default route of the family whose unspecified address is `unspecified`, when the interface `tun` has none: the
/// longest prefix that holds that address.
///
/// The kernel sends each answer to every routing socket on the machine, so the prefixes are asked for one by one only
/// when its answer for the address itself does not settle it.
fn default_hop(
    unspecified: IpAddr,
    tun: Option<&str>,
    lookup: impl Fn(Query) -> Result<Answer, GatewayError>,
) -> Result<Option<RouteHop>, GatewayError> {
    let answer = lookup(Query::Host(unspecified))?;
    if names_the_default(&answer, tun) {
        return Ok(answer.route().map(|route| route.hop));
    }
    for length in (0..=IpNet::from(unspecified).prefix_len()).rev() {
        let answer = lookup(Query::Network(network_of(unspecified, length)))?;
        if answer != Answer::NoRoute && names_the_default(&answer, tun) {
            return Ok(answer.route().map(|route| route.hop));
        }
    }
    Ok(None)
}

/// The route to `dest`, read before the splits go in. `None`: the machine has no route to it.
pub(super) fn server_route(dest: IpAddr) -> Result<Option<ServerHop>, GatewayError> {
    server_route_with(dest, lookup)
}

/// The interface of the route to `dest` now.
pub(in crate::gateway) fn best_route_interface(dest: IpAddr) -> Result<Option<u32>, GatewayError> {
    Ok(lookup(Query::Host(dest))?
        .route()
        .map(|route| route.hop.interface_index))
}

fn server_route_with(
    dest: IpAddr,
    lookup: impl Fn(Query) -> Result<Answer, GatewayError>,
) -> Result<Option<ServerHop>, GatewayError> {
    let mut read = lookup(Query::Host(dest))?;
    loop {
        let route = match read {
            Answer::Route(route) => route,
            Answer::Discards(route) => {
                warn!(
                    interface = %route.hop.interface_alias,
                    prefix_length = route.network.prefix_len(),
                    "the route to the server discards its traffic, so the server cannot be reached"
                );
                return Ok(None);
            }
            Answer::NoRoute => return Ok(None),
        };
        if route.flags & libc::RTF_GATEWAY != 0 {
            return Ok(Some(ServerHop {
                hop: route.hop,
                stands: false,
            }));
        }
        let stands = stands(dest, &route, &lookup)?;
        let hop = if stands {
            route.hop.clone()
        } else {
            bypass_hop(dest, &route, &lookup)?
        };
        // The table may have changed between the reads above: they describe one route only if it still stands.
        read = lookup(Query::Host(dest))?;
        if !matches!(&read, Answer::Route(again) if again.hop == route.hop) {
            continue;
        }
        info!(
            interface = %hop.interface_alias,
            stands,
            "the server is reached directly, through no gateway"
        );
        return Ok(Some(ServerHop { hop, stands }));
    }
}

/// Whether the machine's own route still carries `dest` once the splits are in; `route` is the direct one `dest` takes
/// now. An unscoped lookup starts from the longest unscoped prefix, so a route there that is longer than the split
/// keeps every lookup as it is, whichever interface it names.
///
/// `false` also means "cannot be told": where one interface holds a prefix both scoped and unscoped, the kernel answers
/// the scoped one. A scoped route on another interface hides nothing.
fn stands(
    dest: IpAddr,
    route: &KernelRoute,
    lookup: impl Fn(Query) -> Result<Answer, GatewayError>,
) -> Result<bool, GatewayError> {
    if route.is_general() && outlasts_the_splits(dest, route.network.prefix_len()) {
        return Ok(true);
    }
    // A clone hides the network it was cloned from.
    let lengths = (0..=IpNet::from(dest).prefix_len()).rev();
    for length in lengths.filter(|&length| outlasts_the_splits(dest, length)) {
        let network = Query::Network(network_of(dest, length));
        if lookup(network)?.route().is_some_and(|route| route.is_general()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The hop of the bypass to `dest`, whose direct `route` the splits would replace: the default gateway, or the route's
/// own interface when there is none. The default gateway and this machine's own addresses, which leave by `lo0`, have
/// no way through the gateway.
fn bypass_hop(
    dest: IpAddr,
    route: &KernelRoute,
    lookup: impl Fn(Query) -> Result<Answer, GatewayError>,
) -> Result<RouteHop, GatewayError> {
    if route.hop.interface_alias == LOOPBACK {
        return Ok(route.hop.clone());
    }
    let unspecified = if dest.is_ipv4() { DEFAULT_V4 } else { DEFAULT_V6 };
    let default = lookup(Query::Network(network_of(unspecified, 0)))?.route();
    let gateway = default.filter(|default| ![unspecified, dest].contains(&default.hop.next_hop));
    Ok(gateway.unwrap_or_else(|| route.clone()).hop)
}

// The routing socket ==================================================================================================

/// The kernel's answer to `query`.
fn lookup(query: Query) -> Result<Answer, GatewayError> {
    let answer = loop {
        match ask(query) {
            Ok(Reply::Lost) => debug!("the routing socket dropped the answer; asking again"),
            Ok(Reply::NoRoute) => return Ok(Answer::NoRoute),
            Ok(Reply::Message(message)) => break parse(&message),
            Err(e) => break Err(e),
        }
    };
    let route = answer.map_err(|source| {
        warn!(
            error = &source as &dyn std::error::Error,
            "the routing socket's lookup failed"
        );
        GatewayError::RouteQueryFailed {
            code: source.raw_os_error().unwrap_or(0) as u32,
            source,
        }
    })?;
    Ok(answer_to(query, route))
}

/// What `route`, the kernel's reply to `query`, says.
fn answer_to(query: Query, route: KernelRoute) -> Answer {
    // For a key that is not in the table the kernel may answer with the default route instead.
    if let Query::Network(network) = query {
        if route.network != network || route.flags & libc::RTF_HOST != 0 {
            return Answer::NoRoute;
        }
    }
    if route.flags & (libc::RTF_REJECT | libc::RTF_BLACKHOLE) != 0 {
        debug!("the route that matches discards its traffic");
        return Answer::Discards(route);
    }
    Answer::Route(route)
}

enum Reply {
    /// The `RTM_GET` message that answers the query.
    Message(Vec<u8>),
    NoRoute,
    /// The socket's buffer had no room for the answer.
    Lost,
}

/// Tells one query's answer from another's on the same process id.
static SEQUENCE: AtomicI32 = AtomicI32::new(0);

/// Asks the kernel once, on a socket of its own.
///
/// The kernel appends the answer to the socket's buffer within the `write` (`route_output`, `bsd/net/rtsock.c`), so
/// a buffer read empty without it means it was dropped, and no read waits.
fn ask(query: Query) -> std::io::Result<Reply> {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let socket = Socket::new(Domain::from(libc::PF_ROUTE), Type::RAW, None)?;
    if let Err(e) = socket.send(&request(query, sequence)) {
        return match e.raw_os_error() {
            Some(libc::ESRCH) => Ok(Reply::NoRoute),
            _ => Err(e),
        };
    }
    let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
    loop {
        let read = match socket.recv_with_flags(&mut buffer, libc::MSG_DONTWAIT) {
            Ok(read) => read,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Reply::Lost),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        // SAFETY: `recv` initialized the first `read` bytes.
        let message: Vec<u8> = buffer[..read]
            .iter()
            .map(|byte| unsafe { byte.assume_init() })
            .collect();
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

/// The message's header; `None` for a message too short for one, as a link or address event may be.
fn header(message: &[u8]) -> Option<libc::rt_msghdr> {
    (message.len() >= size_of::<libc::rt_msghdr>())
        // SAFETY: the bytes are there, and every bit pattern is a valid `rt_msghdr`.
        .then(|| unsafe { message.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() })
}

/// The `RTM_GET` message for `query`: the header, then the socket addresses `rtm_addrs` names, in bit order.
fn request(query: Query, sequence: i32) -> Vec<u8> {
    let (address, mask) = match query {
        Query::Host(address) => (address, None),
        Query::Network(network) => (network.network(), Some(network.netmask())),
    };
    let mut addresses = sockaddr_of(address);
    if let Some(mask) = mask {
        addresses.extend(sockaddr_of(mask));
    }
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
    header.rtm_addrs = libc::RTA_DST | libc::RTA_IFP | if mask.is_some() { libc::RTA_NETMASK } else { 0 };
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

// The answer ==========================================================================================================

/// The route an `RTM_GET` answer describes.
fn parse(message: &[u8]) -> std::io::Result<KernelRoute> {
    let malformed = |what: &'static str| Error::new(ErrorKind::InvalidData, what);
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
        addresses
            .gateway
            .and_then(ip_of)
            .ok_or_else(|| malformed("a gateway route with no IP gateway"))?
    } else if destination.is_ipv4() {
        DEFAULT_V4
    } else {
        DEFAULT_V6
    };
    Ok(KernelRoute {
        network: IpNet::new(destination, length).map_err(|_| malformed("a netmask longer than its address"))?,
        hop: RouteHop {
            next_hop,
            interface_index: u32::from(header.rtm_index),
            interface_alias: addresses
                .interface
                .and_then(link_name)
                .ok_or_else(|| malformed("a route with no interface name"))?,
        },
        flags: header.rtm_flags,
    })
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
mod macos_tests;
