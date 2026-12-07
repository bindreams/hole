# Ping and traceroute through the tunnel

`ping` and `traceroute` use {term}`ICMP`, and the tunnel to your server does not carry ICMP: {term}`Shadowsocks` relays
TCP and UDP only. Hole therefore answers a ping of a proxied address itself, from the tunnel's gateway `10.255.0.2`, and
sends a ping out for real only when a **Bypass** rule covers the address.

## What ping shows

A {term}`filter` decides for each pinged address, and everything is proxied unless a rule says otherwise. With no rules
of your own, a ping of any address on the internet is answered by Hole. Only rules for addresses and networks apply: a
ping carries no name, so a rule for a domain never matches it, even when you ping that domain by name.

| The pinged address                                                                   | What `ping` shows                                                                                 |
| ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------- |
| **Proxy**, by a rule or because no rule matches                                      | Destination Protocol Unreachable from `10.255.0.2`; for IPv6, No Route from `fdf8:f6d5:536e::2`   |
| A rule says **Block**                                                                | Communication Administratively Prohibited from `10.255.0.2`, or from `fdf8:f6d5:536e::2` for IPv6 |
| A rule says **Bypass**                                                               | The destination's own replies, with real round-trip times, or nothing if it does not answer       |
| A rule says **Bypass**, the address is IPv6 and the real network has no working IPv6 | No Route from `fdf8:f6d5:536e::2`                                                                 |

`10.255.0.2` and `fdf8:f6d5:536e::2` exist only inside the tunnel. An answer from either means the ping went into the
tunnel and Hole answered it there; the ping never left your machine.

The two answers say different things. Protocol Unreachable (No Route, for IPv6) means Hole cannot carry the ping: the
tunnel has no way to take ICMP to your server. Administratively Prohibited means Hole could, and a rule of yours says no.

A proxied ping is not sent around the tunnel instead, for the reason a proxied UDP flow is not: it would reach its
destination from your real network, which the tunnel is there to hide your traffic from. See [UDP: dropped, never
bypassed](udp.md#the-rule). To ping an address for real, add a **Bypass** rule for it.

## Tracing a route

`tracert` on Windows and `traceroute -I` on macOS send pings, so they trace an address that a **Bypass** rule covers
the way they would without Hole, hop by hop. Plain `traceroute` on macOS sends UDP instead, and through a **Bypass**
rule it shows no hops: every line is asterisks, the mark for a probe that nothing answered. Use `traceroute -I`.

An address that is proxied cannot be traced: Hole answers every probe from `10.255.0.2`.

```{dropdown} Where in the code
The engine reads ICMP off the TUN device and hands each ping to the bridge's router, which decides it by the rules and
either answers it or sends it out of the real network adapter. The mechanism, the codes and what is dropped unanswered
are in [the datapath](../contributing/architecture/datapath.md#icmp-queries).
```
