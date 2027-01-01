# Route commands and what failing means

The {term}`bridge` points the machine's routes at the {term}`TUN` device: on Windows by the system's own calls,
[`CreateIpForwardEntry2`](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2)
and
[`DeleteIpForwardEntry2`](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-deleteipforwardentry2),
on macOS by running `route`. One such add or delete is a *route command* on either platform. Whether a failed command
stops what is running is a security decision, and the code makes it by type. Which routes Hole may delete is a separate
question, answered in [route ownership](route-ownership.md).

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
({src}`crates/bridge/src/proxy_manager.rs`), before the split routes go in. The IPv4 one is the interface of the
default route, another VPN's `0.0.0.0/1` included, when a socket bound to it can connect to `1.1.1.1`. The IPv6 one is the
interface of the route to `2606:4700:4700::1111`, when a socket bound to it can connect to that address. The route to
the server, read first, feeds the server bypass route and stands in for a family whose default cannot be read, when a
socket bound to its interface can connect to `1.1.1.1` for IPv4 or `2606:4700:4700::1111` for IPv6. Otherwise that
family has no upstream, as under a loopback server, whose route is on the loopback interface, and the router drops its
`Bypass` flows ([the cascade](datapath.md#the-cascade)).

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

|                                 | Fatal                                                                                                                             | Best-effort                                                                                                                    |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Phases                          | `FatalPhase::Setup` (and the macOS firewall engage)                                                                               | `BestEffortPhase`: `Teardown`, `RecoverSplit`, `RecoverBypass` (and the macOS firewall recovery)                               |
| Runner                          | `run_setup_commands`, reached through `setup_routes`. The macOS firewall engage uses no route runner (`run_capturing`)            | `run_teardown_commands`, reached through the route guards and the rollback, and through `sweep_record` by recovery and a start |
| A command that does not confirm | Stops the phase and returns a `RouteCommandError`                                                                                 | Is logged and kept in the record; the next command still runs                                                                  |
| Why                             | A route that was never installed but is reported as installed sends traffic outside the tunnel while the app says it is protected | A cleanup that stops at the first failure strands routes, and leaves the user worse off than if Hole had never run             |

Install is not transactional: a command can fail halfway through the set. That is why *teardown* is best-effort too, and
not only crash recovery.

## The pairing is a type

A phase is a value of `FatalPhase` or `BestEffortPhase`. Both implement the sealed trait `Phase`, whose constant
`BEST_EFFORT` also picks the log level of the runner (an unconfirmed best-effort command is logged at debug, since a
failure is expected; the teardown and recovery callers then log it again at warn, keeping the route recorded) and which
question the runner asks of a command's result ([what confirmed means](#what-confirmed-means)). Each runner accepts only
its own family, and the two command types differ as well (`SetupCommand` and `RouteCommand`). Wiring a teardown phase into
the fatal runner does not compile.

A failed delete never reaches the caller of `run_teardown_commands` as an error: it narrows a `Vec<RouteId>` accumulator,
and a route that is not confirmed gone stays in it. That is the second half of the guarantee: no failed command stops the
cleanup early. The runner returns only the error of its checkpoint. A stop passes a checkpoint that cannot fail
(`Infallible`). The [sweep of a leftover route](route-ownership.md#a-start-over-a-leftover-route) ends at the first write
that fails, because a delete it cannot record would run again.

A start reads the outcome once every delete has been tried: a route of an earlier session that is not confirmed gone
[ends the start](route-ownership.md#a-start-over-a-leftover-route). A stop and crash recovery only keep it recorded.

## What confirmed means

The runner reports a command as confirmed when the route's state is now what the phase wanted: *it went in* for the
fatal phase (`exec_setup`), *it is gone* for every best-effort phase (`exec_teardown`). The evidence differs per
platform. For a delete, and why one that fails stays recorded, it is under [what counts as
gone](route-ownership.md#what-counts-as-gone).

On Windows the evidence is the call's status, which `CreateOutcome` and `DeleteOutcome` read
({src}`crates/tun-engine/src/routing/route_table.rs`). An add has these outcomes:

| Status                        | Meaning                                                             | A split                               | The server bypass |
| ----------------------------- | ------------------------------------------------------------------- | ------------------------------------- | ----------------- |
| `NO_ERROR`                    | The route went in                                                   | In                                    | In                |
| `ERROR_OBJECT_ALREADY_EXISTS` | The interface already has a route to this prefix over this next hop | In: recorded, and deleted at the stop | Fails the install |
| `ERROR_NOT_FOUND`             | No interface has the LUID, or it lacks the route's address family   | Fails with `RoutingError::TunLost`    | Fails the install |
| Any other                     | The route did not go in                                             | Fails the install                     | Fails the install |

A split that is there already goes through the TUN's gateway, which only Hole routes a split prefix through, so Hole
takes it as its own and removes it at the stop. An
existing bypass is on the machine's own interface and may be another program's, so Hole neither uses nor deletes it.

`route_table_global_net_state_a_luid_no_interface_has_takes_no_route_and_holds_none`
({src}`crates/tun-engine/src/routing/route_table_privileged_tests.rs`) checks the `ERROR_NOT_FOUND` of an add on an
adapter that was deleted.

## A computer without IPv6

Which prefixes an install routes follows from the computer's IPv6, which `gateway::host_ipv6`
({src}`crates/tun-engine/src/gateway/host_ipv6.rs`) reads once, with the TUN open and before the first route command.
`HostIpv6::splits` turns the reading into the prefixes or a refusal. Every route it plans has to go in.

| Reading          | On Windows                                                                                                                                                       | On macOS                                         | The install                                           |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ | ----------------------------------------------------- |
| `Enabled`        | A network adapter has IPv6                                                                                                                                       | An IPv6 socket opens                             | Adds the splits of both families                      |
| `Off`            | No adapter has IPv6, and `DisabledComponents` turns it off on network and tunnel adapters (`0xFF`) and was not written since Windows started                     | Opening an IPv6 socket fails with `EAFNOSUPPORT` | Adds the IPv4 splits alone                            |
| `PendingRestart` | No network adapter has IPv6, and `DisabledComponents` turns it off everywhere, but its key was written since Windows started                                     | Does not occur                                   | Adds nothing and fails with `Ipv6Off::PendingRestart` |
| `AdaptersOff`    | No network adapter has IPv6, and `DisabledComponents` turns it off on network adapters alone (`0x10`)                                                            | Does not occur                                   | Adds nothing and fails with `Ipv6Off::OnAdapters`     |
| `Unexplained`    | No network adapter has IPv6, and `DisabledComponents` leaves it on for them, or has turned it off everywhere since Windows started while a tunnel adapter has it | Does not occur                                   | Adds nothing and fails with `Ipv6Off::Unexplained`    |

[`DisabledComponents`](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-ipv6-in-windows)
is a registry value that Windows applies when it starts. The table of IPv6 interfaces (`GetIpInterfaceTable`) says what
is in effect now, and the value says whether it stays so until the next restart. Hole's own adapter is a network adapter
in that table, so a computer where a person unbound IPv6 from every other adapter reads as `Enabled`.

Leaving the IPv6 splits out is safe only under `Off`, where no program can send IPv6. Under `AdaptersOff` another
program's tunnel adapter can, and under `PendingRestart` and `Unexplained` an adapter has IPv6 or can get it while the
tunnel is up; Hole's adapter has none in any of the three, so no split can catch that traffic. A read that fails counts as
`Enabled`: the install then needs the IPv6 splits, and fails if they do not go in. An uplink with no IPv6 route now
changes nothing either, because a route can appear later.

The table alone cannot show that `0xFF` was written after Windows started with another value, so the last write time of the
value's key is compared with the time Windows started. Windows keeps that time for the key and not for each value: while
`DisabledComponents` is `0xFF`, any later change in the key reads as `PendingRestart`, and the person is told to restart
Windows. As measured on Windows, writing the same value again leaves the time as it is, and deleting the value and
writing it again moves it. A policy or program that deletes the setting and writes it again therefore keeps Hole from
connecting until the next restart each time it does so; no such policy was run to confirm this. The start time is the
computer's clock less `GetTickCount64`, so the comparison trusts that clock: setting it after the write can turn the
answer either way until the next restart. `GetTickCount64`
[counts the time in sleep and hibernation](https://learn.microsoft.com/en-us/windows/win32/sysinfo/interrupt-time), and a
shutdown with Fast Startup
[is a hibernation](https://learn.microsoft.com/en-us/troubleshoot/windows-client/setup-upgrade-and-drivers/updates-not-install-with-fast-startup).
The time Windows started is therefore that of the last full start.

A start to an IPv6 server meets the same reading earlier, before the TUN is open. When the lookup of the server's route
fails and the computer has a network adapter, `server_route_or_why` gives `Ipv6Off::ServerNeedsIt` under every reading but
`Enabled`. Its text offers to turn IPv6 on and never off, as IPv6 off everywhere would keep the server out of reach. Under
`Enabled`, and on a Windows computer with no network adapter (none in the IPv4 interface table), the error is the
lookup's own: a computer without adapters lists no IPv6 either, whatever its settings.

Where the lookup succeeds, because a tunnel adapter gives an IPv6 server a route or the server is on loopback, the
install fails with the error of the table. Its `server_needs_ipv6` is set for an IPv6 address that is not loopback, and
the text then asks for IPv6 to be on and leaves out the advice to turn it off.

## A failed install

A partial route set is a real state, and the first command that does not confirm ends the setup. When `setup_routes` reports a failure, `SystemRouting::install_with` does four
things and nothing else; its doc comment is the source of truth.

1. It issues no further setup commands.
1. It deletes the split routes that the per-command checkpointing confirmed installed, never the planned set. The bypass
   stays for the session to release after its proxy: see
   [the bypass goes in first and comes out last](route-ownership.md#the-bypass-goes-in-first-and-comes-out-last).
1. It clears the persisted record only once nothing is left unconfirmed, and while the bypass is in, leaves the record to
   the bypass's guard. A command whose fate is unknown stays recorded for the next start to retry: see
   [checkpointing](route-ownership.md#checkpointing).
1. It returns `Err(InstallFailure)`, carrying the error and the bypass's guard if the bypass went in. No
   split guard is built, so no caller can report the tunnel up. The error is `RoutingError::RouteSetup`;
   `RoutingError::TunLost` when Windows found no interface for a split, because the TUN, or its IPv6, has gone since it was
   opened; `RoutingError::RecordNotWritten` or `RoutingError::StateUnreadable` when the record of the next command could
   not be written.

A partial tunnel is worse than no tunnel: the user believes traffic is captured when some of it is not. A route whose
command ran and did not confirm is not left in the record, and Hole's stop leaves it alone; the exception is a command
whose answer was lost.

## The accepted trade

A false start failure is preferred to a silent leak, so install treats every unconfirmed command as a failure. A route
that is already there is one, except [a split on Hole's own adapter on Windows](#what-confirmed-means). Do not extend
that tolerance to the bypass or to macOS to make a start succeed: there the route may belong to another program, and
Hole's stop would delete it. `routing_global_net_state_a_bypass_that_is_there_already_fails_the_install`
({src}`crates/tun-engine/src/routing/bound_egress_privileged_tests.rs`) checks the bypass on both platforms, except one
form that macOS [does not refuse](route-ownership.md#what-is-not-covered).

## Error text

`RouteCommandError`'s `Display` carries the program name (`IP Helper` for a Windows call) and the command's position in
the phase, then one of: the exit code, the kernel's reason as macOS `route(8)` printed it, what a Windows call answered,
or, when the program could not start or its answer was lost, the OS error text. It never holds the route or the argv, so it does not hold the
server address or an interface name. It reaches a toast through `StartError::Failed`, and `redact_outgoing` in the
bridge's IPC layer runs the message through the server-address redactor on the way out. The route, or the full argv and
the child's output, goes to `bridge.log` from the runner (`exec_call`, `run_command`).
