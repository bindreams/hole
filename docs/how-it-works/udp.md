# UDP: dropped, never bypassed

Hole is a {term}`VPN client`, and one rule follows from that. When a UDP flow is supposed to go through the proxy and the
connection to the server cannot carry UDP, Hole **drops** the flow. It does not send it around the tunnel to its
destination, even though that would make the application work.

## The rule

A {term}`filter` decides, for each connection, whether it goes through the proxy, around it, or nowhere. Everything is
proxied unless a rule says otherwise. If a flow that is meant to be proxied has to leave the machine outside the tunnel
to work, the application would reach its destination, but with its address, and the content if it is not itself
encrypted, visible to the network the tunnel is there to hide from. Hole counts that as a leak and prefers a flow that
fails to one that leaks.

| The UDP flow                                                           | What happens to it                                                                                             |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Goes to a multicast group, a broadcast address or a link-local address | Dropped, whatever the rules say                                                                                |
| Goes to port 53 while the {term}`DNS forwarder` is on                  | Answered by the DNS forwarder, whatever the rules say                                                          |
| A rule says **Block**                                                  | Dropped                                                                                                        |
| A rule says **Bypass**                                                 | Sent directly, outside the tunnel. Dropped if the destination is IPv6 and the real network has no working IPv6 |
| **Proxy**, by a rule or because no rule matches                        | Relayed through the tunnel if the connection to the server can carry UDP. Dropped if it cannot                 |

Only the last drop is the UDP rule. The others are a **Block** rule doing what it says, a **Bypass** flow that has no
usable route, and a datagram to a multicast group, a broadcast address or a link-local address (`169.254.0.0/16`,
`fe80::/10`). The operating system sends its LLMNR, mDNS and NetBIOS name lookups to groups and broadcast addresses. A
link-local address is valid only on the link the datagram leaves from, and no server sits on it. Hole drops all of
these without a log entry. The {term}`bridge` logs the other drops, once per rule and destination for a stretch of time
rather than per packet. The UDP rule's entry is a warning that names the plugin that cannot carry the flow.

## Who can carry UDP

It depends on what runs between the {term}`Shadowsocks` client and your server.

| The config's plugin             | UDP through the tunnel                                                                             |
| ------------------------------- | -------------------------------------------------------------------------------------------------- |
| None                            | Yes: the Shadowsocks client relays UDP to the server, and Hole assumes the server relays it onward |
| {term}`ex-ray` (`v2ray-plugin`) | No: it carries TCP only                                                                            |
| {term}`galoshes`                | Yes: it carries UDP over its multiplexed connection                                                |

With no plugin, UDP to the server is blocked by [the kill switch](kill-switch.md) on macOS, which permits only TCP to
the server. With Lockdown on, UDP stops working there while the dashboard dot stays green. {term}`galoshes` and
{term}`ex-ray` are unaffected, since their connection to the server is TCP.

Hole does not guess from the plugin's name. Each plugin reports the transports it can carry when it starts, and Hole
uses that report. The dashboard shows the result as the **UDP proxy** dot, red when UDP is unavailable on the current
connection.

## What stops working

With a TCP-only plugin, anything that is proxied and needs UDP stops working, and anything that can fall back to TCP
does. A web browser that tries HTTP/3 over UDP falls back to ordinary HTTPS over TCP; a voice call, a game or a service
with no TCP alternative does not connect. With the default settings DNS is not affected, because the forwarder carries it over TCP.

If an application has to work without a UDP-capable plugin, there are two ways:

- Use a server and a client that run {term}`galoshes`. It carries UDP through the tunnel.
- Add a **Bypass** rule for the destination. That traffic then leaves outside the tunnel, where the network can see it,
  and only for the destinations you chose.

```{dropdown} Where in the code
The cascade for UDP is `HoleRouter::resolve_udp` in {src}`crates/bridge/src/hole_router.rs`; the capability comes from the
transports the plugin reports, read in `udp_available_from_chain` in {src}`crates/bridge/src/proxy_manager.rs`. The drop
reasons are the methods of `DropSink` in {src}`crates/bridge/src/drop_sink.rs`.
```
