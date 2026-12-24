# Route commands and what failing means

The {term}`bridge` points the machine's routes at the {term}`TUN` device by running the platform's `route` and `netsh`
tools. Whether a failed command stops what is running is a security decision, and the code makes it by type. Which
routes Hole may delete is a separate question, answered in [route ownership](route-ownership.md).

## The split routes

An install sends traffic into the TUN with one split route per prefix of `split_prefixes()`
({src}`crates/tun-engine/src/routing.rs`), the one definition of the set. Its two tables are in
{src}`crates/tun-engine/src/routing/split.rs`. `scripts/network-reset.py` keeps its own list of the macOS prefixes,
which `network_reset_deletes_every_split_prefix_hole_installs` checks against both tables.

| Platform | Table        | Prefixes                                                                  | Covers                                    |
| -------- | ------------ | ------------------------------------------------------------------------- | ----------------------------------------- |
| Windows  | `HALVES`     | `0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`                            | Every address                             |
| macOS    | `SUB_RANGES` | 8 IPv4, `1.0.0.0/8` to `128.0.0.0/1`, and 16 IPv6, `1::/16` to `8000::/1` | Every address but `0.0.0.0/8` and `::/16` |

### Sockets bound to the upstream interface

The bridge sends a `Bypass` flow from a socket bound to the upstream interface, with `IP_BOUND_IF` or `IPV6_BOUND_IF` on
macOS and `IP_UNICAST_IF` or `IPV6_UNICAST_IF` on Windows ({src}`crates/tun-engine/src/net.rs`). XNU looks up the route
of such a socket in that interface's scope
([`rt_lookup_common`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3183)).
When the interface holds no default route scoped to it, the lookup's last fallback is
[`node_lookup_default`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3123): a
longest-prefix match on the unspecified address, `0.0.0.0` or `::`, kept only if the route it finds leaves through the
socket's interface. A split route that contains the unspecified address wins that match for the TUN, and the socket
gets no route. The sub-ranges leave out the blocks that hold `0.0.0.0` and `::`, so the match finds the unscoped default
route instead, unless another program holds a more specific route containing the unspecified address, such as another
VPN's `0.0.0.0/1` on its own interface, which fails the scope check the same way.

That fallback works only when the unscoped default route of the flow's family is on the upstream interface. The bridge
takes one upstream interface per address family from `Routing::default_interfaces` in `start_inner`
({src}`crates/bridge/src/proxy_manager.rs`), before the split routes go in. On Windows these are the interfaces of the
routes to `0.0.0.0` and to `2606:4700:4700::1111`: the IPv4 one when a socket bound to it can connect to `1.1.1.1`, the
IPv6 one when it can connect to `2606:4700:4700::1111`. The route to the server, read first, feeds the server bypass
route and stands in for a family whose default cannot be read, when a socket bound to its interface can connect to
`1.1.1.1` for IPv4 or `2606:4700:4700::1111` for IPv6. Otherwise that family has no upstream, as under a loopback
server, whose route is on the loopback interface, and the router drops its `Bypass` flows
([the cascade](datapath.md#the-cascade)). On macOS the upstream is the interface of the route to the server, since
`upstream_route` answers the default route for every destination, so a default route that cannot be read fails the start, and a family for which
the same socket test fails on that interface has no upstream. There
`get_default_gateway_info` ({src}`crates/tun-engine/src/gateway.rs`) answers through `default-net` 0.22, which picks the interface holding the
address that an unscoped UDP socket is given when it connects to `1.1.1.1`
([`get_local_ipaddr`](https://github.com/shellrow/netdev/blob/v0.22.0/src/interface/shared.rs)). That is the
interface of the unscoped IPv4 default route, unless a more specific route covers `1.1.1.1`. Nothing picks an IPv6
upstream: IPv6 `Bypass` flows leave by the same interface, and where it holds no IPv6 default route, scoped or
unscoped, a flow finds a route only to a destination that a more specific route through that interface covers, such as
its on-link prefix.

`routing_global_net_state_a_bound_socket_reaches_off_box_while_the_splits_are_installed`
({src}`crates/tun-engine/src/routing/bound_egress_privileged_tests.rs`) installs the splits through
`SystemRouting::install` and sends from a bound socket. On macOS it first removes the upstream interface's scoped
default routes, so its lookups reach the fallback. On CI's windows/amd64 leg it passes under the halves, which Windows
keeps.

### What macOS leaves outside the tunnel

On macOS traffic to `0.0.0.0/8` and `::/16` does not enter the TUN. [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890)
marks `0.0.0.0/8`, "this host on this network", not forwardable. `::/16` lies in `::/8`, which the [IANA IPv6 address
space registry](https://www.iana.org/assignments/ipv6-address-space/) lists as reserved by the IETF, and the only
blocks RFC 6890 lists inside `::/16` are `::/128`, `::1/128` and `::ffff:0:0/96`, none of them forwardable. The carve-out
stops at `::/16` rather than `::/8`, so NAT64's well-known prefix `64:ff9b::/96`
([RFC 6052](https://www.rfc-editor.org/rfc/rfc6052#section-2.1)) stays in the tunnel.

### Another TUN on the same prefixes

macOS keeps one unscoped route per prefix: an add for a prefix already in the table is refused with `EEXIST`
([`rtrequest_common_locked`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L1918)).
While another program's TUN holds one of the split prefixes that way, Hole's add of it fails and the install fails
([a failed install](#a-failed-install)). The TUN inbound of sing-box 1.14.8 on macOS, outside a Network Extension,
with `auto_route` on and no `route_address` or `route_exclude_address`, adds unscoped routes that are all split
prefixes: the eight IPv4 sub-ranges when the TUN has an IPv4 address, and `100::/8` to `8000::/1`, eight of the IPv6
sub-ranges, when it has an IPv6 address (`BuildAutoRouteRanges` and `setRoutes` in its sing-tun,
[`tun_rules.go`](https://github.com/SagerNet/sing-tun/blob/5ecc80f39d21a450778c3ed461c70c947e7e01e4/tun_rules.go) and
[`tun_darwin.go`](https://github.com/SagerNet/sing-tun/blob/5ecc80f39d21a450778c3ed461c70c947e7e01e4/tun_darwin.go)).

### Connect and stop times on macOS

A macOS install runs 25 route commands, the bypass and 24 splits, where Windows runs five, and the record is rewritten
around each ([checkpointing](route-ownership.md#checkpointing)). In December 2026, on GitHub's macOS runners,
`e2e_full_tunnel_bypass_rule_reaches_an_internet_address`
({src}`crates/bridge/src/proxy_manager_bypass_rule_e2e_tests.rs`) measured the time from sending `Start` and `Stop` to
the bridge's answer, one run each:

| Split set  | Runner       | Start  | Stop   |
| ---------- | ------------ | ------ | ------ |
| Halves     | darwin/arm64 | 55 ms  | 176 ms |
| Sub-ranges | darwin/arm64 | 389 ms | 254 ms |
| Sub-ranges | darwin/amd64 | 687 ms | 439 ms |

## Two runners

Every route command runs in a *phase*, and a phase belongs to one of two families. The code is in
{src}`crates/tun-engine/src/routing.rs`.

|                                 | Fatal                                                                                                                             | Best-effort                                                                                                                       |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Phases                          | `FatalPhase::Setup` (and the macOS firewall engage)                                                                               | `BestEffortPhase`: `Teardown`, `RecoverSplit`, `RecoverBypass` (and the macOS firewall recovery)                                  |
| Runner                          | `run_setup_commands`, reached through `setup_routes`. The macOS firewall engage uses no route runner (`run_capturing`)            | `run_teardown_commands`, reached through the route guards and the rollback; `recover_groups` for recovery and for install's sweep |
| A command that does not confirm | Stops the phase and returns a `RouteCommandError`                                                                                 | Is logged and kept in the record; the next command still runs                                                                     |
| Why                             | A route that was never installed but is reported as installed sends traffic outside the tunnel while the app says it is protected | A cleanup that stops at the first failure strands routes, and leaves the user worse off than if Hole had never run                |

Install is not transactional: a command can fail halfway through the set. That is why *teardown* is best-effort too, and
not only crash recovery. The defensive teardown after a failed install may be asked to delete a route that never went in,
and the platform tools exit non-zero for that.

## The pairing is a type

A phase is a value of `FatalPhase` or `BestEffortPhase`. Both implement the sealed trait `Phase`, whose constant
`BEST_EFFORT` also picks the log level of the runner (an unconfirmed best-effort command is logged at debug, since a
failure is expected; the teardown and recovery callers then log it again at warn, keeping the route recorded) and which
question the runner asks of a command's result ([what confirmed means](#what-confirmed-means)). Each runner accepts only
its own family, and the two command types differ as well (`SetupCommand` and `RouteCommand`). Wiring a teardown phase into
the fatal runner does not compile.

The best-effort runners return no `Result`. `run_teardown_commands` narrows a `Vec<RouteId>` accumulator and returns
nothing, and `recover_groups` returns the groups it could not confirm. There is nothing for a later edit to `?` out of.
That is the second half of the guarantee: the cleanup path has no way to stop early.

## What confirmed means

The runner reports a command as confirmed when the route's state is now what the phase wanted: *it went in* for the fatal
phase, *it is gone* for every best-effort phase. The two questions are separate functions (`route_command_installed` and
`route_confirmed_absent`), and they read different evidence per platform. The evidence, and why a best-effort delete that
fails stays recorded, is under [what counts as gone](route-ownership.md#what-counts-as-gone).

## Fatality is per command

Within the fatal phase, one field decides: `SetupCommand::fatal`. The IPv4 splits and the server bypass are always fatal.
The IPv6 splits are fatal only when the TUN device has an IPv6 binding, which
`gateway::tun_ipv6_available` probes by the TUN's own name once the OS has created it. The probe is of the TUN, not of the
IPv6 upstream interface (`BypassUpstream::ipv6_index`), because the TUN's name is what those commands carry.

The intent: where a host has no IPv6 on the TUN (a `DisabledComponents` setting, or an EDR policy that unbinds IPv6 from
new adapters), the IPv6 commands may fail outright, a host with no IPv6 stack has no IPv6 traffic to leak, and so the
start should go on without them.

```{warning}
Today the tolerance does not reach the start. The flag stops at `run_setup_commands`: it drops a tolerated command from the confirmed set and carries on. `install_with`
then compares that set with `planned_routes`, which always lists every IPv6 split, so on an unbound TUN the install
still fails ([a failed install](#a-failed-install)). The per-command flag decides whether the runner stops, not whether
the start succeeds. The unit tests cover the flag in `run_setup_commands` only; none runs `install_with` over it.
Tracked in [#1299](https://github.com/bindreams/hole/issues/1299).
```

## A failed install

A partial route set is a real state. When `setup_routes` reports a failure, `SystemRouting::install_with` does four
things and nothing else; its doc comment is the source of truth.

1. It issues no further setup commands.
1. It deletes the split routes that the per-command checkpointing confirmed installed, never the planned set. The bypass
   stays for the session to release after its proxy: see
   [the bypass goes in first and comes out last](route-ownership.md#the-bypass-goes-in-first-and-comes-out-last).
1. It clears the persisted record only once nothing is left unconfirmed, and while the bypass is in, leaves the record to
   the bypass's guard. A command whose fate is unknown stays recorded for the next start to retry. That includes a
   command that could not be spawned, even though it certainly did not run: see
   [checkpointing](route-ownership.md#checkpointing).
1. It returns `Err(InstallFailure)`, carrying `RoutingError::RouteSetup` and the bypass's guard if the bypass went in. No
   split guard is built, so no caller can report the tunnel up.

A command that ran but did not confirm is the same failure. If `setup_routes` finishes without error but fewer routes are
confirmed than `planned_routes` lists, `install_with` rolls back and returns `Err` too. A partial tunnel is
worse than no tunnel: the user believes traffic is captured when some of it is not. The error text lists each missing
route with what its command failed on. It names another process holding a conflicting route as the suspected cause only
when no command said why. A route whose command ran and did not confirm is not left in the record, and Hole's stop leaves
it alone; the exception is a command that could not be spawned.

## The accepted trade

A false start failure is preferred to a silent leak. Nothing in the tree measures whether a healthy install can legitimately
exit non-zero, for example over a route that is already there, and no test runs `setup_routes` against a real elevated
`netsh` or `route` under that condition. Install therefore treats every unconfirmed command as a failure. Do not add
tolerance for an "already exists" exit code to make a start succeed: a stranded route is better surfaced than routed around.

## Error text

`RouteCommandError`'s `Display` carries the program name and the command's position in the phase, then one of: the exit
code, the kernel's reason as macOS `route(8)` printed it, or, when the program could not start, the OS error text. It never
holds the argv, so it does not hold the server address or an interface name. It reaches a toast through `StartError::Failed`, and `redact_outgoing` in the bridge's IPC
layer runs the message through the server-address redactor on the way out. The full argv and the child's output go to
`bridge.log` from the runner (`run_command`).
