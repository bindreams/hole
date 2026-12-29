# Ping and traceroute through the tunnel

`ping` uses {term}`ICMP`, as do `tracert` on Windows and `traceroute -I` on macOS. The tunnel to your server does not
carry ICMP: the {term}`Shadowsocks` protocol carries TCP streams and UDP datagrams, each to an address and port, and
defines nothing for ICMP ([What is Shadowsocks](https://shadowsocks.org/doc/what-is-shadowsocks.html),
[AEAD ciphers](https://shadowsocks.org/doc/aead.html)). Hole therefore answers a ping of a proxied address itself, from
the tunnel's gateway `10.255.0.2`, and sends a ping out for real only when a **Bypass** rule covers the address.

## What Hole sends back

While Hole is connected, a ping goes into the tunnel like any other traffic, unless a more specific route sends it
elsewhere. Your server's own address is one: it is routed around the tunnel
([Routes into the tunnel](tun.md#routes-into-the-tunnel)), so its pings leave by the real network.

A {term}`filter` then decides for each pinged address, and everything is proxied unless a rule says otherwise. A ping
carries no name, so only **exactly** rules written with an IP address and **subnet** rules can match it. **with
subdomains** and **wildcard** rules are domain patterns and never match a ping, even one written like an address; the
locked default rule is a wildcard too. **Test filtering** shows the action your rules give an address you type, which is the action its ping gets. It does not
read the routes or the real network, so it shows neither that your server's address leaves by the real network nor that
a bypassed ping is refused when the real network has no route of its address family.

Hole's answers are the ICMP messages of [RFC 792](https://www.rfc-editor.org/rfc/rfc792) and
[RFC 1812, section 5.2.7.1](https://www.rfc-editor.org/rfc/rfc1812#section-5.2.7.1) for IPv4, and of
[RFC 4443](https://www.rfc-editor.org/rfc/rfc4443#section-3.1) for IPv6:

| The pinged address                                                                                    | What Hole sends back to an IPv4 ping                                                                                                                                                                       | What Hole sends back to an IPv6 ping                                                                                                                                                                      |
| ----------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Proxy**, by a rule or because no rule matches                                                       | Destination Unreachable (type 3), code 2, Protocol Unreachable, from `10.255.0.2`                                                                                                                          | Destination Unreachable (type 1), code 0, No route to destination, from `fdf8:f6d5:536e::2`                                                                                                               |
| A rule says **Block**                                                                                 | Destination Unreachable (type 3), code 13, Communication Administratively Prohibited, from `10.255.0.2`                                                                                                    | Destination Unreachable (type 1), code 1, Communication with destination administratively prohibited, from `fdf8:f6d5:536e::2`                                                                            |
| A rule says **Bypass**                                                                                | Nothing on macOS while the [kill switch](kill-switch.md) is blocking. Otherwise the destination's Echo Reply; or a router's error about the ping, such as Time Exceeded (type 11) code 0, from that router | Nothing on macOS while the [kill switch](kill-switch.md) is blocking. Otherwise the destination's Echo Reply; or a router's error about the ping, such as Time Exceeded (type 3) code 0, from that router |
| A rule says **Bypass**, and the real network had no route of the address's family when Hole connected | Destination Unreachable (type 3), code 0, Net Unreachable, from `10.255.0.2`                                                                                                                               | Destination Unreachable (type 1), code 0, No route to destination, from `fdf8:f6d5:536e::2`                                                                                                               |

On Windows a bypassed ping gets the destination's reply but no error from a router on the path, so `tracert`'s
intermediate hops time out, and a host a router cannot reach looks like a timeout
([#1468](https://github.com/bindreams/hole/issues/1468)).

`ping` and `traceroute` show these messages in their own wording. On macOS, `ping` and `traceroute` handle IPv4 only; an
IPv6 address needs `ping6` and `traceroute6`, and `ping6` shows an error message only with `-v`. Without it, a refused
IPv6 ping looks like one that got no answer.

`10.255.0.2` and `fdf8:f6d5:536e::2` exist only inside the tunnel. An answer from either means the ping went into the
tunnel and Hole answered it there; the ping never left your machine.

Hole sends Protocol Unreachable when it cannot carry the ping, because the tunnel has no way to take ICMP to your
server, and Communication Administratively Prohibited when it could and a rule of yours says no. It sends Net
Unreachable for a bypassed IPv4 address when the real network has no IPv4 route. For IPv6 it sends No route to
destination both when it cannot carry the ping and when a bypassed IPv6 address has no route on the real network.

A bypassed ping gets no answer at all when nothing comes back within 30 seconds, when Hole's ICMP socket has a full
send buffer, or when that socket fails: it cannot be opened, a send on it fails, it stops receiving, or every ping
identifier is in use. It also gets none on macOS while the [kill switch](kill-switch.md) is blocking: the macOS firewall
does not know which program sent a ping, so it blocks Hole's own too, and Hole waits its 30 seconds. Only a failure of
the socket is logged, as `bypass ICMP query failed` in the bridge's log, which the logs from
[Collecting the logs](../getting-started/troubleshooting.md#collecting-the-logs) include. Hole also drops a ping
unanswered while 256 pings already wait for their answers.

A proxied ping is not sent around the tunnel instead, for the reason a proxied UDP flow is not: it would reach its
destination from your real network, which the tunnel is there to hide your traffic from. See [UDP: dropped, never
bypassed](udp.md#the-rule). To ping an address for real, add a **Bypass** rule for it.

## Tracing a route

`traceroute -I` and `traceroute6 -I` on macOS send pings with a rising hop limit. Through a **Bypass** rule each router
on the way answers one of them with Time Exceeded, which Hole passes back from that router, so they trace the address as
they would without Hole. `tracert` on Windows sends the same pings, but only the destination's reply reaches it
([what Hole sends back](#what-hole-sends-back)). Plain `traceroute` and `traceroute6` on macOS send UDP instead.
Hole sends that UDP on from a connection of its own, without the probe's hop limit, so no router answers it and the
trace shows no hops. Use `-I`.

A proxied address cannot be traced. Every ping a tracer sends to it gets the answer a ping gets: Protocol Unreachable
from `10.255.0.2`, or for an IPv6 address No route to destination from `fdf8:f6d5:536e::2`, at the first hop. Plain `traceroute`'s UDP goes through your server, or is dropped
where the plugin cannot carry UDP, and loses its hop limit either way.

```{dropdown} Where in the code
The engine reads ICMP off the TUN device and hands each ping to the bridge's router, which decides it by the rules and
either answers it or sends it out of the real network adapter. The mechanism, the codes and what is dropped unanswered
are in [the datapath](../contributing/architecture/datapath.md#icmp-queries).
```
