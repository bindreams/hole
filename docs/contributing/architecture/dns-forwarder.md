# The DNS forwarder

A plugin that carries only TCP, such as {term}`ex-ray`, cannot carry ordinary DNS, which is UDP, and [the datapath drops
UDP it cannot carry](datapath.md#udp-is-dropped-never-bypassed). So the {term}`bridge` runs a {term}`DNS forwarder` that carries DNS over the
tunnel's TCP path. The user-level story is [DNS through the tunnel](../../how-it-works/dns.md).

## The pieces

| Piece              | Where                                            | What it does                                                                                                                            |
| ------------------ | ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------- |
| `DnsForwarder`     | {src}`crates/bridge/src/dns/forwarder.rs`        | Takes a wire-format query, returns a wire-format reply. Walks the configured resolvers in order over one transport.                     |
| `LocalDnsEndpoint` | {src}`crates/bridge/src/endpoint/local_dns.rs`   | The router's endpoint for UDP port 53. Each datagram goes to `DnsForwarder::forward`, and the reply is written back into the same flow. |
| `Socks5Connector`  | {src}`crates/bridge/src/dns/socks5_connector.rs` | The forwarder's way out: every upstream connection goes through the Shadowsocks client's local {term}`SOCKS5` listener.                 |
| `SystemDns`        | {src}`crates/bridge/src/dns/system.rs`           | Points the operating system's resolvers at the TUN interface, and undoes it.                                                            |
| The self-test      | {src}`crates/bridge/src/dns/self_test.rs`        | Sends one lookup through the forwarder before anything on the machine changes.                                                          |

**The forwarder.** `DnsConfig` ({src}`crates/common/src/config.rs`) picks one transport, `DnsProtocol`: plain UDP, plain
TCP, DNS over TLS or {term}`DoH`. The forwarder uses that one transport against each resolver in `servers`, in order,
and returns the first reply. Bytes go through unmodified, so the client's transaction ID survives, and a resolver whose
address is IPv6 is skipped, with one warning per address, when the upstream interface has no IPv6
(`ipv6_bypass_available`). When every resolver fails, `forward` returns a synthesized SERVFAIL that copies the
transaction ID and question (`synthesize_servfail`), because the in-tunnel endpoint must always have bytes to write back.

**The connector.** Going through the SOCKS5 listener is what keeps a user's `Block` rule for a resolver from stranding
the forwarder: the forwarder's own traffic is a loopback connection to the listener, not a flow through the TUN device,
so no filter sees it. TCP transports use `tokio-socks`; plain UDP uses a hand-written UDP ASSOCIATE (RFC 1928), which
the Shadowsocks listener can only relay when the plugin carries UDP.

**The endpoint.** UDP/53 reaches `LocalDnsEndpoint` before the filter decision does
([the cascade](datapath.md#the-cascade)). TCP port 53 does not: it takes the ordinary cascade to the real resolver, so the user's
rule for that address decides (`Proxy` goes over the tunnel, `Bypass` leaves from the real interface, `Block` drops). On
Windows a `Bypass` TCP/53 flow fails, because the confinement below refuses the connect out the physical adapter
([#1317](https://github.com/bindreams/hole/issues/1317)). The endpoint refuses TCP by contract (`debug_assert!`), since port 53 over TCP is not necessarily DNS.

`DnsConfig::default()` is enabled and uses DoH with its default resolvers. A config with no DNS
section gets the default, so the forwarder is enabled. With `enabled` and an empty `servers`,
`build_local_dns` refuses the start with `ProxyError::ForwarderSelfTestFailed` ("no DNS servers configured"), because a
live TUN with nothing to forward to would strand every DNS flow.

## How the operating system reaches it

`Dns::apply` points the operating system's resolvers at the configured resolver addresses. Where the split routes carry those addresses into the device, a lookup arrives at the bridge, and
`LocalDnsEndpoint` intercepts it. Hole reads nothing of the user's own DNS configuration, so there is nothing to capture
or restore on a fresh apply. On Windows it writes DNS to no adapter except the tunnel's own. On macOS it writes to no
adapter at all and publishes one machine-wide resolver instead, as the tab below describes.

On both platforms `routed_resolvers` ({src}`crates/bridge/src/dns/system.rs`) first filters the resolver list to the
address families the tunnel carries (`RoutedFamilies`). They are read once from the routes `Routing::install` just
landed, never from the TUN's IPv6 read-back or the upstream's IPv6 reachability, which answer different questions. Where
[the TUN has no IPv6](route-failure-policy.md#a-tunnel-adapter-without-ipv6) the IPv6 resolvers drop out. When none is
left the start fails with `DnsError::NoRoutedResolver`, and nothing of the system's DNS was touched. Most such starts
end sooner: where the uplink has no IPv6 either, `build_local_dns` refuses a list that the forwarder would skip whole.
Where the server has a name, its lookup through these resolvers comes first and fails first: a lookup that had no route
to any of them, on a computer connected by IPv4 alone, ends with `BootstrapError::OnlyIpv6Resolvers`. A person reads one
message for all three (`ProxyError::OnlyIpv6Resolvers`), and so does one who tests the server
(`ServerTestOutcome::OnlyIpv6Resolvers`). A resolver that refuses was reached, so the lookup keeps its own error.

`````{tab-set}
````{tab-item} Windows
`apply_windows` runs two leak-bearing steps, in this order:

1. **Confine.** `tun_engine::confine` ({src}`crates/tun-engine/src/confine.rs`) engages a WFP filter set that
   permits UDP and TCP port 53 only on `hole-tun` (by LUID), on loopback and to the Shadowsocks server, and blocks it
   elsewhere. The server permit has no port condition, so the tunnel's own handshake survives a server on port 53. The set
   lives in a **dynamic, process-scoped** FWPM session, so it dies with the bridge and needs no crash recovery. That is
   the opposite lifetime from [the kill-switch cover](kill-switch-windows.md#the-filter-set), on purpose; the reason is
   there.
1. **Set servers.** The resolver addresses are set on the adapter, IPv4 and IPv6 separately, each family from its own
   resolvers. A family with none is left untouched, never cleared: clearing it would revert it to the
   DHCP-assigned resolver, an on-link router outside the tunnel. The adapter is addressed by the LUID of the device this
   process opened, never by alias: a person can rename it, and another adapter can then have the name.

`Dispatcher::new` also gives `hole-tun` the lowest interface metric (`TUNNEL_INTERFACE_METRIC`) so Windows prefers the
resolver Hole advertises over a physical adapter's. Only port 53 is confined: DNS over TLS on port 853 is not.
````
````{tab-item} macOS
`networksetup`'s DNS commands take a network *service* name such as "Wi-Fi", never an interface name, so the TUN
interface cannot be named to it. `apply_macos` instead publishes a supplemental resolver at a synthetic
`SCDynamicStore` key ({src}`crates/tun-engine/src/dns_steer.rs`): a dictionary naming a service that does not exist, whose
empty match-domain makes `configd` merge it as a resolver for every query, ranked above its own default.

The store session is opened with `session_keys(true)`, so the key belongs to the bridge's own dynamic-store session and
`configd` discards it when the session closes, which the bridge's comments take to include an abrupt exit such as
`SIGKILL`; no test kills the bridge to check. This is the analogue of the Windows session's
process-scoped lifetime. Two live bridges publish two keys, and `configd` merges both.

The `TunIdentity` parameter is not used: the key covers the whole machine.
````
`````

**Both platforms fail the start when the pointing fails.** A session that reports connected while DNS leaks is worse than
no session. The type system enforces it: `phase::run` ({src}`crates/bridge/src/dns/system/phase.rs`) is the only place an
apply step's result is consumed, and each call picks a sealed `DnsPhase`, `LeakBearing` (the error propagates) or
`Cosmetic` (a warning). Warning on a leak-bearing call means choosing `Cosmetic` at the call site, a reviewable act, and
mirrors `FatalPhase` and `BestEffortPhase` in route installation. Only the resolver-cache flush and the macOS steering
withdraw (after a cancel, and on shutdown) are `Cosmetic`.

Residuals the design accepts: DoH to an on-link resolver is not caught by the port-53 confinement, which names no port
but 53, so on both platforms it leaves as ordinary HTTPS to that host. On Windows DoT on port 853 is not confined. macOS has no per-port egress filter to evade, since the key only
adds a resolver.

## The start-time gate

The order of the start in {src}`crates/bridge/src/proxy_manager.rs` is load-bearing. The first step is in `acquire`; the
rest are in `bring_up_tunnel`, which begins at step 2:

1. The Shadowsocks client starts and binds its SOCKS5 listener.
1. `build_local_dns` builds the endpoint and the forwarder.
1. **The self-test runs.** A failure ends the start, and the session's teardown releases the client and the plugin chain.
1. `Dispatcher::new` opens the TUN device; only now is `LocalDnsEndpoint` reachable.
1. `routing.install` makes routes live, and later `Dns::apply` points the system at the resolvers.

The gate runs first so a dead tunnel never takes the machine's DNS with it. Reordering them brings back a
DNS hijack into a dead tunnel with the GUI reporting *Running*; `start_blocks_on_forwarder_self_test_failure` asserts that
`routing.install` was not called when the gate fails.

`run_forwarder_self_test` sends an `example.com` A query through `try_forward` once, giving each resolver
`TUNNEL_QUERY_TIMEOUT`, the same call and bound `forward` makes at run time, so the gate can never be looser than the
forwarder. There is no retry: with two or more resolvers a single walk already dials each, and a retry would only add
cost to slow but working tunnels. This is a trade-off: with a single configured resolver a retry would be the only
second independent dial, and the gate forgoes it, so one slow attempt there fails the start. Success is any well-formed reply that is not SERVFAIL; NXDOMAIN counts, since it proves
the path. The walk races the cancel token and drops on cancel.

**Reading a failure.** `classify_failure` turns what the run observed into the claim the error may make. Each claim rests
on a positive observation and never on an error code, because a local hop that hangs never reaches the connect layer, so
its code would file it under the wrong sentence. The first row that holds wins:

| Observed                                               | `SelfTestReason`        | `ProxyError`              |
| ------------------------------------------------------ | ----------------------- | ------------------------- |
| no upstream was dialled (every resolver skipped)       | `Other`                 | `ForwarderSelfTestFailed` |
| a reply arrived and was rejected (SERVFAIL, too short) | `Other`                 | `ForwarderSelfTestFailed` |
| any byte came back from an upstream                    | `Other`                 | `ForwarderSelfTestFailed` |
| a SOCKS5 CONNECT completed                             | `TunnelSilent`          | `TunnelSilent`            |
| only a UDP ASSOCIATE completed                         | `InconclusiveTransport` | `ForwarderSelfTestFailed` |
| a connect was still outstanding when its budget fired  | `TunnelSetupPending`    | `TunnelSetupIncomplete`   |
| nothing opened, and every attempt failed definitely    | `NoConnection`          | `NoTunnelConnection`      |

A SOCKS5 CONNECT is not acknowledged until the plugin's outer connection is up, so an outstanding one means the tunnel
was still being set up, not that the local proxy turned the attempt away. An ASSOCIATE never reaches the plugin and
proves nothing about it. An out-of-band reachability probe of the server runs beside the gate, so a passing gate waits
on nothing. On failure the start awaits the probe's verdict, which costs at most the probe's remaining budget, and the
verdict can replace the self-test's reading (`self_test_error_for`): `Blocked` becomes `ProxyError::NetworkBlocked`, and
a refused or timed-out server port rewrites the reason. The probe is skipped when a cover is, or is about to be, in
force (`suppresses_reachability_probe`), because Hole's own block would read as censorship. The plugin's recent output
is quoted beside a failure only when the self-test's reading implicates the transport and the probe has not blamed the
network (`implicates_plugin_transport`).

## Failure reporting and budgets

`forward` is infallible by design. `try_forward` is the same walk without the SERVFAIL: it returns the observed
`UpstreamCause` of highest `UpstreamCause::rank`, ties keeping the first, because a rejected certificate says more than a
refused connect. It takes the per-upstream budget as a parameter and callers must pass it rather than wrap the call in
their own `timeout`: an outer timer that fires first drops the future before the upstream's own deadline, so nothing is
classified and nothing is logged. A walk costs at most `servers × budget`.

The tunnel's bound, `TUNNEL_QUERY_TIMEOUT`, is a considered constant, not a derivation. One attempt on the shipped
DoH-with-ECH configuration is nine serialized round trips, which took about 1.05 s on the reference link the bound was
sized for, so the bound admits a link roughly nine times slower. The direct bound, `DIRECT_UPSTREAM_TIMEOUT`, prices the
bootstrap's three round trips with no plugin, so it is the smaller of the two.

The DoH bootstrap resolver also uses `try_forward`, with `DIRECT_UPSTREAM_TIMEOUT`, so `BootstrapError` can tell a user
that something is intercepting TLS (a certificate chain that did not verify, decided by `is_trust_chain_rejection`) from a
resolver that simply did not answer, and from a computer that had no route to any (`UpstreamCause::NoRoute`, decided
from the connect's error by `is_no_route`). `is_trust_chain_rejection` is deliberately narrow: an expired certificate or
a name mismatch is the user's configuration or clock, and switching resolvers would fix it. See
[ECH and DoH](../../how-it-works/ech-and-doh.md) for the user-level view.
