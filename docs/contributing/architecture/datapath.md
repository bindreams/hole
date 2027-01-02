# The datapath: from a packet to an endpoint

The datapath is what happens to traffic once the routes have sent it into the {term}`TUN` device: the packet loop reads
it, a router decides what to do with each connection, UDP flow or {term}`ICMP` query, and an endpoint carries it. The user-level picture is
in [the TUN device and the routes](../../how-it-works/tun.md), [UDP: dropped, never
bypassed](../../how-it-works/udp.md) and [ping and traceroute](../../how-it-works/ping.md).

## The path of a flow

```{raw} html
<div class="diagram-scroll">
```

```{raw} html
---
file: datapath.svg
---
```

```{raw} html
</div>
```

The `Driver` ({src}`crates/tun-engine/src/engine/driver.rs`, in `tun-engine`) runs the packet loop and the TCP/IP stack
([smoltcp](https://github.com/smoltcp-rs/smoltcp)). It knows nothing about filters or proxies: it hands each accepted TCP
connection, each new UDP flow and each ICMP query to a `Router` trait object ({src}`crates/tun-engine/src/engine/router.rs`) and takes
no routing decision itself. The {term}`bridge` supplies the one implementation,
`HoleRouter` ({src}`crates/bridge/src/hole_router.rs`), built by `Dispatcher::new`
({src}`crates/bridge/src/dispatcher.rs`) together with the TUN device and the engine.

Every endpoint implements `Endpoint` ({src}`crates/bridge/src/endpoint.rs`): it serves a TCP flow or a UDP flow, and it
reports two capabilities, `supports_udp` and `supports_dst_family`, which the cascade below reads. `HoleRouter` holds three
endpoints, named by the *role* they play (the filter action that picks them), a pinger and a drop sink:

| Field       | Type                                                                 | Carries                                                                        |
| ----------- | -------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `proxy`     | `Socks5Endpoint` ({src}`crates/bridge/src/endpoint/socks5.rs`)       | Flows to dial through the {term}`Shadowsocks` client's {term}`SOCKS5` listener |
| `bypass`    | `InterfaceEndpoint` ({src}`crates/bridge/src/endpoint/interface.rs`) | Flows to send from a socket bound to the real network interface                |
| `local_dns` | `LocalDnsEndpoint` ({src}`crates/bridge/src/endpoint/local_dns.rs`)  | UDP port 53 flows, answered by [the DNS forwarder](dns-forwarder.md)           |
| `pinger`    | `BypassPinger` ({src}`crates/tun-engine/src/helpers/pinger.rs`)      | [ICMP queries](#icmp-queries) the rules bypass, sent from the real interface   |
| `drops`     | `DropSink` ({src}`crates/bridge/src/drop_sink.rs`)                   | Where a refused flow or query, or a failed bypassed query, is recorded         |

Per flow, the router does four things. For TCP, and only when the rule set has a domain rule (`has_domain_rules`), it
peeks at the first bytes (at most `PEEK_BUF_SIZE`, waiting at most `PEEK_TIMEOUT`) to recover a TLS server name or an
HTTP `Host` header. UDP is never peeked and always matches on the address. It then builds a `ConnInfo` and calls
`filter::engine::decide`, runs the cascade, and either serves the flow on the chosen endpoint or records the drop.

## The cascade

`HoleRouter` has one resolve per protocol: `resolve_tcp` and `resolve_udp` map the {term}`filter` decision plus the shape
of the flow to an endpoint or to a drop, and `resolve_icmp` maps it to the pinger or to a drop. They are the only places
that do. Together they read top to bottom:

| Flow                                                                                                            | Result                                     |
| --------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| UDP to port 53, and a `local_dns` endpoint is present, unless the flow is to the address and port of the server | `LocalDnsEndpoint`, whatever the rules say |
| `Proxy`, TCP or UDP, to the address of the server                                                               | drop: `OwnServer`                          |
| `Proxy`, UDP, and the proxy endpoint cannot carry UDP                                                           | drop: `UdpDrop::ProxyUnavailable`          |
| `Proxy`, an ICMP query                                                                                          | drop: `IcmpDrop::ProxyUnavailable`         |
| `Proxy`                                                                                                         | `Socks5Endpoint`                           |
| `Bypass`, and the bypass endpoint has no interface of the destination's family                                  | drop: `BypassUnreachable`                  |
| `Bypass`                                                                                                        | `InterfaceEndpoint`; for ICMP, the pinger  |
| `Block`                                                                                                         | drop: `RuleBlock`                          |

A drop is not a dispatch: the resolve returns a drop reason in place of an endpoint, and the router closes the
flow itself. The reasons are one enum per protocol, `TcpDrop`, `UdpDrop` and `IcmpDrop`
({src}`crates/bridge/src/hole_router/drop_reason.rs`), each holding only what that protocol can be dropped for and the
index of the rule that decided, or none for the default action. `DropSink` has one method per reason (the rule block has a TCP, a UDP and an ICMP form, and the unreachable bypass one for flows and one for ICMP), so a test can tell an explicit
rule block from a privacy drop from an unreachable destination. Production wires `LoggingDropSink`
({src}`crates/bridge/src/drop_sink/logging.rs`), which logs them; tests wire a recording sink, which is what makes the
invariant below assertable.

## The connection to the server is never proxied

The routes send the address of the server around the {term}`TUN` device, so Hole's own connections to the server do not
enter the tunnel. Where that route is missing, as after macOS deletes it when the network interface goes down, such a
connection arrives on the TUN. Proxying it would open another connection to the server, which arrives the same way,
until the bridge runs out of file descriptors.

`HoleRouter` therefore drops a TCP or UDP flow to the address of the server that resolves to `Proxy`, on any port. A TCP
connection is accepted and then closed. An IPv4-mapped IPv6 address counts as the IPv4 address it holds. `Bypass` and
`Block` rules apply to the address as to any other, since a bypass socket is bound to the real interface and does not
enter the tunnel.

A UDP flow to port 53 of the address goes to `local_dns` when the server listens on another port, because it is an
application's DNS query. When the server itself listens on port 53, the flow is Hole's own connection. The rules above then
apply to it, and `local_dns` does not take it: the forwarder would send it back through the proxy.

The drop does not bring the route back. The server stays unreachable for new connections until the bridge notices, at its
next look at the network, and [makes the connection again](crash-recovery.md#making-a-running-connection-again). The log
line for the drop holds the port and not the address.

## UDP is dropped, never bypassed

Hole is a {term}`VPN client`. A flow whose decision is `Proxy` has to leave through the tunnel, and a UDP flow cannot
when the plugin on the connection to the server carries only TCP. The cascade drops it. It never falls back to the
`bypass` endpoint, because that would send the flow to its destination outside the encrypted tunnel. Do not "fix" a
failing UDP application by cascading to `InterfaceEndpoint`: the drop is the product's behaviour, and the user-facing
escape (a Bypass rule the user writes) is in [the how-it-works page](../../how-it-works/udp.md#what-stops-working).

A datagram addressed to a multicast group, to `255.255.255.255`, to the TUN subnet's directed broadcast address or to a
link-local unicast address (`169.254.0.0/16`, `fe80::/10`) is dropped by `Driver::handle_udp_packet` before any flow
exists, whatever the filter says. The operating system sends LLMNR and mDNS lookups to the groups out of every adapter,
and NetBIOS ones to the broadcast address of each adapter where [NetBIOS is
on](tun-device.md#netbios-is-off-for-the-adapter-windows). A link-local address is valid only on the link the datagram
leaves from, which here is the TUN, and no server sits on it.

Where `supports_udp` comes from for the proxy endpoint:

- `udp_available_from_chain` in {src}`crates/bridge/src/proxy_manager.rs` reads the transports the running plugin chain
  reported when it became ready. With no plugin the answer is yes, since the SOCKS5 listener always relays UDP.
- {term}`galoshes` reports TCP and UDP (`GALOSHES_TRANSPORTS`). {term}`ex-ray` in client mode reports TCP only, so
  `v2ray-plugin` configs are TCP-only. The name of the plugin plays no part in the decision.
- The result is passed to `Tun::open` as `TunSpec::plugin_supports_udp` and fixed for the life of the endpoint. The same
  value feeds the dashboard's **UDP proxy** dot.

`Socks5Endpoint::serve_udp` carries a `debug_assert!` that its capability is true: the cascade is what keeps a UDP flow
away from a TCP-only endpoint, and the assertion states that contract.

**UDP port 53 is the exception, and it comes first.** With DNS enabled the router sends every UDP/53 flow to
`LocalDnsEndpoint` ahead of the action cascade (the filter decision is made but its answer is ignored for these flows), to
any destination, so DNS keeps working on a TCP-only plugin and
a hard-coded resolver is answered too. TCP port 53 is not intercepted; it takes the normal cascade. `Driver` also has a
generic `DnsInterceptor` hook ({src}`crates/tun-engine/src/engine/dns.rs`), but the bridge does not register one:
`Dispatcher::new` leaves it unset, and the interception lives in the cascade.

## ICMP queries

The `Driver` reads ICMP and ICMPv6 itself; smoltcp never sees them. `Driver::handle_icmp_packet` reassembles fragments
first (`IcmpReassembler`, {src}`crates/tun-engine/src/engine/fragment.rs`), then sorts the whole packet with
`classify_icmp` ({src}`crates/tun-engine/src/engine/icmp.rs`), which walks an IPv6 packet's extension headers to reach
the ICMPv6 message. Only a query, a message that asks for a reply, reaches the router:

| Packet from the host                                                                                                                           | What the engine does                                                                                                                                                                                        |
| ---------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Any packet to a multicast group, a broadcast address or a link-local address (`is_addressed_to_the_link`, the set UDP drops), a query included | Drops it                                                                                                                                                                                                    |
| An ICMP Echo, Timestamp, Information Request, Address Mask or Extended Echo request; an ICMPv6 Echo, Node Information or Extended Echo query   | Hands it to `Router::route_icmp_query`, which answers it at once or forwards it; drops a forwarded query when `max_icmp_in_flight` forwarded queries (256 by default) already await their answer or the TUN |
| An error message, such as Destination Unreachable or Time Exceeded                                                                             | Drops it                                                                                                                                                                                                    |
| Any other message: a reply, router or neighbour discovery, an unknown type                                                                     | Drops it                                                                                                                                                                                                    |
| A truncated packet, a query cut short of its identifier, a packet whose source names no single host                                            | Drops it                                                                                                                                                                                                    |

Nothing is written back for a dropped packet. An answer longer than the TUN's MTU is fragmented to it on the way back.
Only a forwarded query counts against `max_icmp_in_flight`: Hole's own refusals are written at once, so bypassed
queries waiting out `QUERY_FAILURE_BOUND` never crowd them out.

`HoleRouter::dispatch_icmp` decides a query as it decides a UDP flow, on the destination address alone: a query carries
no name, so a domain rule never matches it. The [cascade](#the-cascade) then gives the answer, named as in
[RFC 792](https://www.rfc-editor.org/rfc/rfc792) and [RFC 1812, section
5.2.7.1](https://www.rfc-editor.org/rfc/rfc1812#section-5.2.7.1) for ICMP and
[RFC 4443, section 3.1](https://www.rfc-editor.org/rfc/rfc4443#section-3.1) for ICMPv6:

| Decision                                                                                                           | Answer to an ICMP query (type/code)                                                                                         | Answer to an ICMPv6 query (type/code)                                                                                 |
| ------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `Block`                                                                                                            | Destination Unreachable, Communication Administratively Prohibited (3/13)                                                   | Destination Unreachable, Communication with destination administratively prohibited (1/1)                             |
| `Proxy`                                                                                                            | Destination Unreachable, Protocol Unreachable (3/2)                                                                         | Destination Unreachable, No route to destination (1/0)                                                                |
| `Bypass`, and the upstream has no interface of the query's family                                                  | Destination Unreachable, Net Unreachable (3/0)                                                                              | Destination Unreachable, No route to destination (1/0)                                                                |
| `Bypass`                                                                                                           | The destination's reply or a router's error, through `BypassPinger`                                                         | The destination's reply or a router's error, through `BypassPinger`                                                   |
| `Bypass`, and the query must leave unfragmented and is larger than the MTU the kernel enforces for its destination | Destination Unreachable, Fragmentation Needed (3/4), carrying that MTU ([RFC 1191](https://www.rfc-editor.org/rfc/rfc1191)) | Packet Too Big (2/0), carrying that MTU ([RFC 4443, section 3.2](https://www.rfc-editor.org/rfc/rfc4443#section-3.2)) |

The MTU a too-big query is answered with is read from the kernel after it refuses the query, and is used only if it is
below the size of the query's datagram (IP header and message). Otherwise the refusal is logged as a bypass failure and
the host gets no answer.

On Windows the MTU is the smaller of the upstream interface's MTU and the path MTU the kernel holds for the destination
on that interface, such as one a router's earlier Packet Too Big set. On macOS it is the upstream interface's MTU: macOS
still sends a query larger than the path MTU a router reported, and refuses one only above the interface's MTU.

Two macOS cases follow the source of XNU's `ip_output` and `ip6_output` (xnu-12377) and have not been run on a network
that has them ([#1491](https://github.com/bindreams/hole/issues/1491)): an IPv6 MTU lowered by a router advertisement,
and IPv4 on an IPv6-only network that translates it (CLAT46), where the MTU is the IPv6 one less 20 bytes.

A rule block is a refusal: Hole could carry the query and a rule says it will not, which is what Administratively
Prohibited reports. A proxied query is an inability: no plugin carries ICMP, so the tunnel cannot. That is reported as
Protocol Unreachable, and in ICMPv6, whose Destination Unreachable has no code for a protocol
([RFC 4443, section 3.1](https://www.rfc-editor.org/rfc/rfc4443#section-3.1)), as No Route. A proxied query is never
sent by the bypass instead, for [the reason UDP is not](#udp-is-dropped-never-bypassed). The answer for each drop reason
is one match, `IcmpDrop::refusal` ({src}`crates/bridge/src/hole_router/drop_reason.rs`).

Hole's refusals come from the tunnel's gateway, `10.255.0.2` and `fdf8:f6d5:536e::2` (`TUN_GATEWAY` and
`TUN_GATEWAY6` in {src}`crates/tun-engine/src/device/addresses.rs`), which `Dispatcher::new` hands the engine. The gateway is an
address on the TUN's subnet that the host does not hold. The host's own addresses there, `10.255.0.1` and
`fdf8:f6d5:536e::1`, would make an error come from the host itself rather than from a router. A reply comes from the query's destination, and a relayed
error from the router that sent it.

`BypassPinger` sends a bypassed query out of the upstream interface for real, on one raw ICMP and one raw ICMPv6
socket, each opened by the first query of its family. Each socket is pinned to its family's interface in
`BypassUpstream`, the one TCP and UDP `Bypass` leave by (`IP_UNICAST_IF` and
`IPV6_UNICAST_IF` on Windows, `IP_BOUND_IF` and `IPV6_BOUND_IF` on macOS), and the kernel picks the source address. On
Windows the socket is bound to the unspecified address, since a raw socket there receives nothing until it is bound. The
pinger takes only what the kernel reports arrived on the upstream interface (`IP_PKTINFO` and `IPV6_PKTINFO` on
Windows, `IP_RECVIF` and `IPV6_RECVPKTINFO` on macOS), so the ICMP the engine writes into the TUN never reaches a query.

A query leaves with the TTL or hop limit it entered the TUN with, and with fragmentation refused (`IP_DONTFRAGMENT`
and `IPV6_DONTFRAG` on Windows, `IP_DONTFRAG` and `IPV6_DONTFRAG` on macOS) if it entered the TUN in one packet with,
on IPv4, Don't Fragment set. An IPv6 query has no such bit, and only its source may fragment it, so one that arrived
whole leaves whole. A query the host fragmented may leave fragmented. It leaves with an identifier of the pinger's own (for Node
Information, a nonce of its own), so two programs' queries with the same identifier never take each other's replies. The
program's own identifier is put back on the answer. A reply is taken only from the query's destination, and only when
it carries back what the query sent: an echo's data, a Timestamp request's originate timestamp. A router's Destination
Unreachable, Time Exceeded, Parameter Problem or ICMPv6 Packet Too Big about the query ends it, and the engine relays
that error from the router's address; a Redirect or a Source Quench leaves the query waiting. An error the program
cannot be told, such as a Parameter Problem that points into the IP header, ends the query unanswered. On Windows a
bypassed query gets the destination's reply but no error from a router on the path, since Windows hands a raw ICMP
socket no ICMP error message, so `tracert`'s intermediate hops time out, and a host a router cannot reach looks like a
timeout ([#1468](https://github.com/bindreams/hole/issues/1468)).

Nothing is written back for a bypassed query when no answer arrives within `QUERY_FAILURE_BOUND` (30 seconds), when the
socket's send buffer is full, or when the pinger fails: a socket that cannot be opened or sent on, an upstream interface
whose MTU cannot be read, a socket that stops receiving, every identifier in flight. A failure is logged as a warning through the drop log's window, `BlockLog`
({src}`crates/bridge/src/drop_sink/block_log.rs`): once a rule and destination are logged, no record of the same pair,
an ICMP drop included, is logged for `SUPPRESS_DURATION` (1 second), while the pair is among the 1024 the log
remembers, the most recently looked up. A query ended because the pinger is shutting down is logged at debug.

`traceroute -I` on macOS sends ICMP Echo with a rising TTL, so it traces a bypassed destination: each router's Time
Exceeded comes back from that router. `tracert` on Windows sends the same, and gets only the destination's reply. The
default `traceroute` on macOS sends UDP and
cannot. The engine hands the router a UDP flow without its datagrams' TTL, and the bypass sends them from a socket of
its own, so every probe leaves with the system's default TTL and no router on the path answers it. A proxied
destination cannot be traced either way: an ICMP tracer's probes are refused from the gateway, and UDP probes go through
the proxy, or are dropped for a TCP-only plugin, without their TTL.

## The listener the datapath dials

The `proxy` endpoint dials the Shadowsocks client's SOCKS5 listener on `127.0.0.1`. In a full-tunnel start that
listener is either the one the user enabled (**Local proxy server** on) or an internal one on an ephemeral port
(**Local proxy server** off, the pure-VPN start). The rules that pick between them are in
{src}`crates/bridge/src/proxy/config.rs`:

- `build_ss_config` pushes at most two local instances: SOCKS5 (`Mode::TcpAndUdp`, always) and HTTP CONNECT
  (`Mode::TcpOnly`, because CONNECT is TCP-only).
- `validate_proxy_config` runs `validate_listeners`, which rejects four combinations, each a `ProxyError` (it also
  rejects a cipher name it cannot parse, `InvalidMethod`). `build_ss_config` calls it, and the pure-VPN start calls it
  directly. Both run inside `ProxyManager::acquire`, after the plugin chain has started:

| Error                   | When                                                                     |
| ----------------------- | ------------------------------------------------------------------------ |
| `TunnelRequiresSocks5`  | Full tunnel, HTTP listener enabled, SOCKS5 listener disabled             |
| `NoListenersEnabled`    | SOCKS-only mode with neither listener enabled                            |
| `DuplicateListenerPort` | both listeners enabled on the same port                                  |
| `InvalidListenerPort`   | an enabled listener has port 0 (`local_port` or `local_port_http` named) |

- Full tunnel with neither listener enabled is the pure-VPN start, not an error. `ProxyManager::acquire` allocates a
  loopback port with `port_alloc::bind_ephemeral` (TCP and UDP), `build_ss_config` receives it as `internal_socks5_port`, and
  nothing is bound on the configured ports. A connect from the settings asks for this when the master toggle is off:
  `session_config` ({src}`crates/bridge/src/session_config.rs`) ANDs both listener flags with `proxy_server_enabled`.
- `TunnelRequiresSocks5` exists because the mixed case (a fixed HTTP port next to an internal SOCKS5 one) would put the
  fixed port inside `bind_ephemeral`'s retry loop, which has no bound by design. A real conflict on a fixed port must
  surface instead.

The dispatcher, the DNS forwarder and its self-test all dial the port `ProxyManager::acquire` ends up
with (`socks5_port`), never the configured one blindly.

## Related pages

- [The TUN device](tun-device.md): the name, the addresses and IPv6 of the device the `Driver` reads.
- [TCP accept refusal](tcp-admission.md): what the `Driver` does between a SYN and a connection reaching the router.
