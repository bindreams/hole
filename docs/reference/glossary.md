# Glossary

Terms that Hole's documentation uses.

```{glossary}
---
sorted:
---
bridge
  The privileged half of Hole. It runs as a background service with administrator rights, owns the {term}`TUN` device
  and the routes, and does what the app asks over a local socket. See [How Hole is put together](../how-it-works/overview.md).

CDN
  Content delivery network: a company's servers, spread over many locations, that receive a website's traffic and pass
  it on to the site's own server. Many unrelated sites share a CDN's addresses. See
  [Content delivery network](https://en.wikipedia.org/wiki/Content_delivery_network).

ClientHello
  The first message of a TLS handshake, sent by the client. It lists what the client supports and, in its {term}`SNI`
  extension, normally names the server in the clear. See
  [RFC 8446, section 4.1.2](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2).

config
  A small `.json` file that describes one or more Shadowsocks servers: address, port, password, cipher and an optional
  plugin. Hole imports it; whoever runs the server hands it out, and it is as private as a password. See
  [Getting a server](../getting-started/server.md).

cover
  The operating-system firewall rule the {term}`bridge` installs to block outgoing traffic that is not on a short permit
  list. The **standing** cover is the {term}`kill switch`; a **transient** cover is a bounded block for one connect
  attempt, which no start engages today. See [the contributor reference](../contributing/architecture/kill-switch.md).

dashboard
  Hole's main window: the list of servers, the filters, the settings, and the connection status. See
  [Settings reference](../getting-started/settings.md).

DoH
  DNS over HTTPS: DNS queries sent inside an HTTPS connection, so the network can neither read nor alter them. Hole uses
  it for DNS inside the tunnel by default, and ex-ray uses it to fetch {term}`ECH` configs. See
  [ECH and DoH](../how-it-works/ech-and-doh.md) and [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484).

ECH
  Encrypted Client Hello, a TLS extension that hides the name of the server you connect to from anyone watching the
  connection. In Hole, {term}`ex-ray` uses it to hide the proxy server's domain, not the sites you browse. See
  [ECH and DoH](../how-it-works/ech-and-doh.md) and [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849).

ex-ray
  Hole's own {term}`SIP003 plugin`, built on v2ray-core and wire-compatible with `shadowsocks/v2ray-plugin`. See
  {src}`its README <crates/ex-ray/README.md>`.

DNS forwarder
  The part of the {term}`bridge` that answers the machine's DNS lookups by sending them to the resolver you chose, through
  the tunnel. See [DNS through the tunnel](../how-it-works/dns.md).

filter
  A rule that sends traffic to an address through the tunnel (proxy), around it (bypass) or nowhere (block). Rules are
  checked per connection, and the last rule that matches wins.

galoshes
  A {term}`SIP003 plugin` that embeds {term}`ex-ray` and adds UDP support by carrying many streams over one multiplexed
  connection. See [Distributions](distributions.md).

ICMP
  Internet Control Message Protocol: the messages hosts and routers exchange about delivering IP packets, such as the
  echo that `ping` sends and the errors a router returns. ICMPv6 is its IPv6 counterpart. See
  [Ping and traceroute through the tunnel](../how-it-works/ping.md),
  [RFC 792](https://www.rfc-editor.org/rfc/rfc792) and [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443).

keepalive
  A probe a connection sends when it has been quiet, so the sender can tell a dead connection from an idle one. Hole has
  two. {term}`galoshes` probes its transport once nothing has arrived for an interval, and treats the transport as dead if
  still nothing arrives; see [the galoshes transport](../contributing/architecture/galoshes-transport.md#telling-that-the-transport-is-dead).
  ex-ray's `tcp-keepalive` option is the operating system's TCP keepalive on the socket to the server; see
  {src}`ex-ray's README <crates/ex-ray/README.md>`.

kill switch
  An optional setting, off by default, that the tray calls **Lockdown**. While it is on and Hole is connecting or
  connected, traffic that would leave outside the tunnel is blocked, including to devices on your local network such as
  a printer, through brief drops, reconnects and restarts; the block lifts when you disconnect or Hole gives up on the
  connection. See [the contributor reference](../contributing/architecture/kill-switch.md).

lockdown
  See {term}`kill switch`: the name the tray menu uses.

MGTS
  Moscow City Telephone Network, a telephone and internet provider in Moscow, Russia. Russian providers carry the
  state's {term}`TSPU` inspection equipment, so a connection through MGTS is subject to Russian censorship. See
  [Moscow City Telephone Network](https://en.wikipedia.org/wiki/Moscow_City_Telephone_Network).

Postern
  A self-hosted portal that runs Shadowsocks servers and gives each person you invite a ready-made client config. It is
  Hole's companion project. See [its documentation](https://postern.readthedocs.io).

reachability check
  A connection the {term}`bridge` makes straight to the server's address, beside every connect and after a failed
  **Test**, to tell a
  network that blocks the handshake from a server that rejects the config. See
  [The reachability check](../how-it-works/reachability-check.md).

self-test
  The check the {term}`bridge` runs before it opens the {term}`TUN` device: one test DNS lookup, sent through the
  {term}`DNS forwarder` and the proxy. Hole reports "Connected" only once it is answered. It runs only with the forwarder
  on. See [DNS through the tunnel](../how-it-works/dns.md#the-test-lookup-before-a-connection).

SNI
  Server Name Indication: the name of the server a client wants to reach, which a TLS handshake normally sends unencrypted.
  {term}`ECH` is what hides it. See [ECH and DoH](../how-it-works/ech-and-doh.md) and
  [RFC 6066, section 3](https://www.rfc-editor.org/rfc/rfc6066#section-3).

Shadowsocks
  An encrypted proxy protocol. A client sends traffic to a Shadowsocks server, which forwards it to the open internet.
  See [shadowsocks.org](https://shadowsocks.org/).

split tunnel
  Another name for what Hole calls a {term}`filter`.

SOCKS5
  A simple proxy protocol (RFC 1928). The Shadowsocks client in the {term}`bridge` listens for it on the loopback address,
  and every proxied connection goes through that listener. See
  [Shadowsocks and its plugins](../how-it-works/plugins.md).

SIP003 plugin
  A program that Shadowsocks starts on each end to wrap its traffic in another protocol, such as WebSocket over TLS.
  SIP003 is the specification of how it is started and configured. See
  [Shadowsocks and its plugins](../how-it-works/plugins.md) and [the specification](https://shadowsocks.org/doc/sip003.html).

TCP Fast Open
  An extension to TCP that lets a client put data in the first packet of a connection, the SYN, saving a round trip on
  repeat connections to the same server. See [TCP Fast Open: expediting web services](https://lwn.net/Articles/508865/)
  and [RFC 7413](https://www.rfc-editor.org/rfc/rfc7413).

TSPU
  The traffic-inspection equipment that Russian internet providers install, which can block or slow connections by
  address, protocol or content. See
  [TSPU: Russia's Decentralized Censorship System](https://doi.org/10.1145/3517745.3561461) and the
  [field reports](../knowledge-base/field-reports/index.md).

TTL
  Time to live: how long a DNS answer may be kept before it has to be looked up again. A "no such record" answer has one
  too, the negative TTL. See [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308) and
  [How long ex-ray keeps an ECH config](../how-it-works/ech-and-doh.md#how-long-ex-ray-keeps-an-ech-config).

tray
  Hole's icon in the Windows notification area or the macOS menu bar. Click it to open the {term}`dashboard`; right-click
  it for the menu. See [Connecting](../getting-started/connect.md#the-tray).

TUN
  A virtual network adapter that a program creates through the operating system. Hole routes the machine's traffic into
  one, so it sees the packets of every app. See [the TUN device and the routes](../how-it-works/tun.md) and
  [TUN/TAP](https://en.wikipedia.org/wiki/TUN/TAP).

yamux
  A stream multiplexing protocol: many independent streams over one connection. {term}`galoshes` uses it to carry every
  TCP connection and UDP exchange of a client on one connection to the server. See
  [the galoshes transport](../contributing/architecture/galoshes-transport.md) and
  [the specification](https://github.com/hashicorp/yamux/blob/master/spec.md).

VPN client
  An app that sends a machine's traffic through a server somebody else runs. Hole is a client of that kind, not a VPN
  service: it comes with no server.

ULA
  Unique local address: an IPv6 address from the private `fc00::/7` range (RFC 4193), the IPv6 counterpart of a
  `192.168.x.x` address. Hole's tunnel uses one. See
  [the TUN device](../contributing/architecture/tun-device.md#ipv6-in-the-tunnel).

crash marker
  A small file that Hole's crash handler writes when the process dies of a native fault, such as a segmentation fault. The
  next start reports it in the log and deletes it. See [native crashes](../contributing/architecture/native-crashes.md).

state directory
  The folder where the {term}`bridge` keeps its records across a restart: the routes it installed, the plugin processes it
  started and the {term}`kill switch`'s intent. The next start reads them to clean up after a crash. See
  [crash recovery](../contributing/architecture/crash-recovery.md).

Unblock Network
  The last-resort tray action, shown while Hole is blocking traffic, for when disconnecting and connecting again do not
  work. It lifts the {term}`kill switch`'s block and turns Lockdown off, but does not end a running connection. See
  [Restoring internet access](../getting-started/troubleshooting.md#restoring-internet-access).
```
