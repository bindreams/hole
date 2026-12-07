# Ping and traceroute through the tunnel

`ping` uses {term}`ICMP`, as do `tracert` on Windows and `traceroute -I` on macOS. The tunnel to your server does not
carry ICMP: the {term}`Shadowsocks` protocol carries TCP streams and UDP datagrams, each to an address and port, and
defines nothing for ICMP ([What is Shadowsocks](https://shadowsocks.org/doc/what-is-shadowsocks.html),
[AEAD ciphers](https://shadowsocks.org/doc/aead.html)). Hole therefore answers a ping of a proxied address itself, from
the tunnel's gateway `10.255.0.2`, and sends a ping out for real only when a **Bypass** rule covers the address.

## What Hole sends back

While Hole is connected, a ping goes into the tunnel like any other traffic, unless a more specific route sends it
elsewhere. Your server's own address is one: it is routed around the tunnel
([two routes per address family](tun.md#two-routes-per-address-family)), so its pings leave by the real network.

A {term}`filter` then decides for each pinged address, and everything is proxied unless a rule says otherwise. A ping
carries no name, so only **exactly** rules written with an IP address and **subnet** rules can match it. **with
subdomains** and **wildcard** rules are domain patterns and never match a ping, even one written like an address; the
locked default rule is a wildcard too. **Test filtering** shows the action your rules give an address you type, which is the action its ping gets. It does not
show the routes or the state of the real network, so not the server's own address or the bypassed IPv6 address without a
route in the table below.

| The pinged address                                                                                      | What Hole sends back to an IPv4 ping                                                                 | What Hole sends back to an IPv6 ping                                                                          |
| ------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| **Proxy**, by a rule or because no rule matches                                                         | Destination Unreachable, Protocol Unreachable, from `10.255.0.2`                                     | Destination Unreachable, No Route to Destination, from `fdf8:f6d5:536e::2`                                    |
| A rule says **Block**                                                                                   | Destination Unreachable, Communication Administratively Prohibited, from `10.255.0.2`                | Destination Unreachable, Communication with Destination Administratively Prohibited, from `fdf8:f6d5:536e::2` |
| A rule says **Bypass**                                                                                  | The destination's reply; or a router's error about the ping, such as Time Exceeded, from that router | The destination's reply; or a router's error about the ping, such as Time Exceeded, from that router          |
| A rule says **Bypass**, the address is IPv6, and the real network had no IPv6 route when Hole connected | Does not apply                                                                                       | Destination Unreachable, No Route to Destination, from `fdf8:f6d5:536e::2`                                    |

`10.255.0.2` and `fdf8:f6d5:536e::2` exist only inside the tunnel. An answer from either means the ping went into the
tunnel and Hole answered it there; the ping never left your machine.

Hole sends Protocol Unreachable when it cannot carry the ping, because the tunnel has no way to take ICMP to your
server, and Administratively Prohibited when it could and a rule of yours says no. For IPv6 it sends No Route both when
it cannot carry the ping and when a bypassed IPv6 address has no route on the real network.

A bypassed ping gets no answer at all when nothing comes back within 30 seconds, when Hole's ICMP socket has a full
send buffer, or when that socket fails: it cannot be opened, a send on it fails, it stops receiving, or every ping
identifier is in use. Only a failure is logged, as `bypass ICMP query failed` in the bridge's log, which the logs from
[Collecting the logs](../getting-started/troubleshooting.md#collecting-the-logs) include. Hole also drops a ping
unanswered while 256 pings already wait for their answers.

A proxied ping is not sent around the tunnel instead, for the reason a proxied UDP flow is not: it would reach its
destination from your real network, which the tunnel is there to hide your traffic from. See [UDP: dropped, never
bypassed](udp.md#the-rule). To ping an address for real, add a **Bypass** rule for it.

## What ping prints

On macOS, `ping` and `traceroute` handle IPv4 only; an IPv6 address needs `ping6` and `traceroute6`. `ping6` prints an
answer that is not a reply only with `-v`.

| Command                 | The pinged address                    | What it prints                                                       |
| ----------------------- | ------------------------------------- | -------------------------------------------------------------------- |
| `ping` on macOS         | **Proxy**                             | `Destination Protocol Unreachable`, from `10.255.0.2`                |
| `ping` on macOS         | **Block**                             | `Communication prohibited by filter`, from `10.255.0.2`              |
| `ping6 -v` on macOS     | **Proxy**, or **Bypass** with no IPv6 | `No Route to Destination`, from `fdf8:f6d5:536e::2`                  |
| `ping6 -v` on macOS     | **Block**                             | `Destination Administratively Unreachable`, from `fdf8:f6d5:536e::2` |
| `ping` on Windows, IPv4 | **Proxy**                             | `Reply from 10.255.0.2: Destination protocol unreachable.`           |

## Tracing a route

`tracert` on Windows, `traceroute -I` and `traceroute6 -I` on macOS send pings with a rising hop limit. Through a
**Bypass** rule each router on the way answers one of them with Time Exceeded, which Hole passes back from that router,
so they trace the address as they would without Hole. Plain `traceroute` and `traceroute6` on macOS send UDP instead.
Hole sends that UDP on from a connection of its own, without the probe's hop limit, so no router answers it, and every
line shows asterisks, the mark for a probe nothing answered. Use `-I`.

A proxied address cannot be traced. Every ping a tracer sends to it is answered from `10.255.0.2`, with Protocol
Unreachable, or for an IPv6 address from `fdf8:f6d5:536e::2`, with No Route. `traceroute -I` prints `10.255.0.2` with
`!P` at its first hop and stops there; `traceroute6 -I` prints `fdf8:f6d5:536e::2` with `!N` at its first hop and stops
there. Plain `traceroute`'s UDP goes through your server, or is dropped
where the plugin cannot carry UDP, and loses its hop limit either way.

```{dropdown} Where in the code
The engine reads ICMP off the TUN device and hands each ping to the bridge's router, which decides it by the rules and
either answers it or sends it out of the real network adapter. The mechanism, the codes and what is dropped unanswered
are in [the datapath](../contributing/architecture/datapath.md#icmp-queries).
```
