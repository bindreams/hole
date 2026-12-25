# Route ownership

When Hole stops, or recovers from a crash, it deletes routes. It must delete only the routes it put in, because the
route table is shared: if another VPN has taken over a prefix Hole failed to install, deleting that prefix takes the
other VPN's tunnel down. What a failed route command means is in [route commands and what failing
means](route-failure-policy.md).

## The rule

Teardown and recovery delete **only** the routes in the `installed` list of `bridge-routes.json`. A route whose install
failed is not recorded once the install knows it failed, so it is never deleted: it belongs to whoever holds it now. The one
exception is a setup command that could not be spawned ([checkpointing](#checkpointing)).

The routes are the values of `RouteId` ({src}`crates/tun-engine/src/routing.rs`): `Split`, which carries its prefix, one
per prefix of [the split routes](route-failure-policy.md#the-split-routes), and `ServerBypass`, which keeps traffic to the
proxy server out of the tunnel. A loopback server has no bypass, nor has [a server the machine's own route keeps
reaching](#a-server-the-machines-own-route-keeps-reaching), and `planned_routes` leaves it out.

## Why only the record can say "ours"

A delete command could in principle say "delete this route only if it is mine". No macOS command can, and a Windows
delete can only narrow itself (see the tabs), so *provenance*, the record of what this run installed, is the handle the
code relies on. It also outlives the interface: the device of a crashed run is gone.

A stop deletes the split routes
before it closes the {term}`TUN` device that carries them (see [what one connect holds](overview.md#what-one-connect-holds)).
Closing the device removes its routes with it on both platforms. On macOS the close detaches the utun, and a kernel
thread finishes the detach after the close returns
([`ifnet_detach_final`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/dlil.c#L5645)):
it unplumbs each protocol, and freeing a protocol deletes every route through the interface (`if_proto_free` calls
[`if_rtproto_del`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/if.c#L6143)). On
Windows a later delete that names the closed device then fails, and the route table no longer holds the route, so it
counts as gone ([what counts as gone](#what-counts-as-gone)). On macOS a split delete names no interface, so once the detach has run, one can only remove another owner's route to the same prefix.

````{tab-set}
---
sync-group: os
---
```{tab-item} Windows
:sync: windows

`route delete <server> mask 255.255.255.255 <gateway>` accepts a gateway, and it scopes which entry is deleted. The
install knows the gateway, so the record carries it as `original_gateway` and the bypass teardown uses it. A takeover
VPN's route to the same destination has a different gateway, so Hole's delete fails to match it and is a no-op. In
December 2026, on Windows 11, `route.exe` answered "Element not found" to a delete that named another gateway, and the
route stayed.

The split-route deletes name the TUN interface (`netsh interface ip delete route 0.0.0.0/1 <tun name>`, and the `ipv6`
form for `::/1` and `8000::/1`), so they match an entry on that interface only. That is from `netsh`'s syntax; nothing in the tree
measures a delete against a route another VPN placed on the same prefix.

A record from an old schema has no gateway. Schemas 1 and 2 never stored one, so `original_gateway` is `None` and the
bypass delete falls back to the unscoped form.
```
```{tab-item} macOS
:sync: macos

No qualifier on `route delete` can express "only if it is ours", and the code deliberately names no interface and no
gateway in any macOS delete (`split_teardown_command`, `platform_bypass_teardown_command`): a split delete
carries only the prefix, and the bypass delete only the server address.

- `route delete` is read, from the sources of `route(8)` and the kernel, as choosing its victim by destination and
  netmask alone. `-interface <name>` would then scope nothing, and with a name that no longer resolves the command exits
  before it reaches the kernel, so the delete never happens.
- `-ifscope` does scope, but a route carrying it is skipped by unscoped lookups. Scoping the install would leave the
  tunnel capturing nothing.
- Reading the table back before deleting is check-then-act: it narrows the window, not the race.

These are conclusions from reading source. Nothing in the tree measures them on a Mac, and the tests that touch the
oracle below use fixed `route(8)` output as their fixture.
```
````

## The bypass goes in first and comes out last

The proxy already runs when the routes go in, and still runs while the splits come out. A split in the table without the
bypass would capture the proxy's own connections to the server and send them back into the TUN. So `install` adds the
bypass first, and a bypass that fails to go in fails the install before any split is added. A successful install returns
one guard per kind (`InstalledRoutes`): the splits' guard, dropped while the TUN is still open, and the bypass's, dropped
after the proxy has stopped. The stop always attempts the bypass delete then, whatever became of the splits. Both guards
narrow one record, and the one that empties it removes the file.

The rollback of a failed install also runs while the proxy still runs. It deletes the splits that went in, never the
bypass, and hands the bypass's guard back with the error (`InstallFailure`). The session holds it like a stop's, and its
teardown releases it after the proxy has stopped. Crash recovery and the sweep before an install run with no proxy of
the recorded session, and delete its bypass after its splits regardless. The sweep runs while the new session's proxy
does, but a split still recorded from an earlier session carries no traffic: that session's stop closed its TUN, which
removed the split.

## The record

`bridge-routes.json` is a {src}`RouteState <crates/tun-engine/src/routing/state.rs>` in a `VersionedFile` of role
`OsRecord`: it is the only evidence of what a run left in the route table, so a record this release cannot read is never
replaced, removed or acted on, and a connect is refused over it.

| Field                                     | Holds                                                                                                         |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `tun_name`, `server_ip`, `interface_name` | What the run installed against                                                                                |
| `original_gateway`                        | The gateway of the route to the server; `None` for a direct route or a record migrated from schema 1 or 2     |
| `route_form`                              | `Via` or `OnLink`: whether the bypass names a gateway or only the interface                                   |
| `installed`                               | The `RouteId`s this run got into the table, each split by its prefix: the only routes a delete may touch      |
| `stale`                                   | Groups an earlier `install` or recovery could not confirm gone, each with its own copy of the identity fields |

`route_form` is a field of its own, apart from `original_gateway`, because "no gateway was ever recorded" (a migrated
record) and "the route was on-link" are different facts. A record from before schema 4, which added the field, is read as
`Via`. Before schema 5 the bypass of an IPv6 server was always added by the interface, whatever the record says, so the
migration sets the form whose delete finds it: `OnLink` on Windows, and `Via` on macOS, where it was a host route.

The current schema is 5. Schemas 2 to 4 named the four halves (`RouteIdV4`), and a schema-1 record, which names no
routes, is read as naming every route its install planned. The migration turns each half into the `Split` of its own
prefix ({src}`crates/tun-engine/src/routing/state.rs`). A split is deleted by the prefix its record
names, whether or not `split_prefixes()` still holds it, so recovery on macOS deletes the halves an older release
recorded although no install there plans them now. A record may name only a prefix of `HALVES` or `SUB_RANGES`
({src}`crates/tun-engine/src/routing/split.rs`); one naming any other is unreadable, because the record's folder may be
the user's and the bridge would otherwise delete any route a planted record named.

## Checkpointing

Install rewrites the record before and after every single route command, not once per phase. At any instant, including
in a crash, `installed` names at most one route more than the table confirms: the command in flight. A pre-command write
that fails stops the install before the command runs, since a mutation Hole could not record is not run. Teardown and
recovery have no pre-write: they rewrite the record after each command, narrowing it. A route is dropped from the record
only once its delete is confirmed gone ([what counts as gone](#what-counts-as-gone)); one that is not confirmed, or whose
command fails to spawn, stays recorded so the next start retries it, and nothing after it is skipped.

A setup command that fails to spawn is the one case where the record is left naming a route Hole never installed. The
pre-command write has already named the id, and `setup_routes` corrects the record after a failed command only when the
program ran: it exited non-zero (`CommandFailure::Exit`), or macOS `route(8)` printed the kernel's refusal
(`CommandFailure::Refused`). On `CommandFailure::Spawn` it leaves the id, and `install_with`
keeps it recorded as `uncertain` after the rollback. The next recovery then deletes it like any other recorded route. On
macOS the split and bypass deletes are unscoped, so if another VPN holds that prefix by then, the delete takes its route
down. A spawn failure means the `route` or `netsh` binary could not be started at all.

"Next start" means the next `install`, not only the next process. `recover_routes` runs once per bridge process, but one
process can install several times (a reconnect, a server switch), so `install` itself sweeps a record a previous install
left (`sweep_leftover_before_install`). Whatever that sweep cannot confirm gone is carried forward in `stale`. The new
session's checkpoints touch only `installed`, never `stale`, so a leak from an earlier session survives being overwritten;
`recover_routes` tries every `stale` group as well as the primary one, and clears the file only when all are empty.

A record that cannot be read stops this: install refuses to run over it (`RoutingError::StateUnreadable`), and recovery
leaves it as it is and deletes no route, because what it names cannot be told apart from routes another VPN now holds.

## One command, issued once

`state::coalesce` is the one place that folds groups together. Groups with the same identity (`tun_name`, `server_ip`,
`interface_name`, `original_gateway`, `route_form`, the tuple that decides the argv) merge into one whose `installed` is the
union; each survivor keeps only the ids `RouteId::has_teardown` accepts for its `server_ip` (every split, and the bypass
unless the server is loopback), because an id with no teardown command can never drain and would keep `stale` non-empty
for ever; an empty survivor is dropped.

Without that, a reconnect to the same server, which shares `tun_name` and often `server_ip` with a carried-forward
group, would issue a byte-identical delete twice. On macOS the split deletes are unscoped, so the second one removes
whatever a third party claimed after the first freed the prefix, which is the harm route ownership exists to prevent.
`recover_groups` also runs every group's split deletes before any bypass delete, and issues each distinct argv once across all groups: a split delete's
argv depends only on its prefix and, on Windows, `tun_name`, so two groups with different servers can still produce the
same command.

## What counts as gone

The fatal phase asks whether the add worked; every best-effort phase asks whether the route is gone. A delete that could
not be started confirms nothing on either platform.

- **macOS** `route(8)` is read as exiting 0 whenever it gets as far as the routing socket, so a zero exit is no evidence
  of success. A non-zero exit is: the command never reached the kernel, so neither oracle confirms anything. Past that,
  the signal is text on stderr: `macos_route_command_succeeded` treats `writing to routing socket` as a failed add, and
  `macos_route_confirmed_absent` accepts a delete only if that text is absent or says `not in table` (already gone). Any
  other failure text keeps the route recorded. A failed add that exited 0 becomes `CommandFailure::Refused`, which
  carries the kernel's reason to the error a person reads ("reported: Can't assign requested address"), whether or not
  the command was fatal; the reason names no address. Parsing a tool's diagnostics is fragile. Like the reading of `route(8)`
  above, the oracle rests on source reading, not on a measurement in the tree.

- **Windows** judges an add by its exit code. Every add runs `netsh`, which exits 1 when the route is already there.
  `route.exe` exits 0 then, so no add uses it.

  A delete is judged by the active route table (`GetIpForwardTable2`), whatever its exit code. For a route that is not
  there `netsh` exits 1, as it does for a delete it was refused, and `route.exe` exits 0. `route_confirmed_absent` reads
  the table once the delete has run, and the route is gone when no row matches the `RouteTarget` of its delete:

  | Route            | A row matches when it has                                                                                           |
  | ---------------- | ------------------------------------------------------------------------------------------------------------------- |
  | Split            | The split's prefix, on the TUN's own interface. Other VPNs route the same `/1` prefixes on theirs                   |
  | Bypass, `Via`    | The server's single-address prefix and the recorded gateway, on any interface. With no gateway recorded, the prefix |
  | Bypass, `OnLink` | The server's single-address prefix, on any interface                                                                |

  Every row counts, those of a disconnected interface included. A split whose interface no longer exists went with it. If
  the interface lookup fails in any other way, or the table cannot be read, the route stays recorded.

  The interface does not decide for a bypass because the record holds the adapter's name. After a rename that name finds
  no adapter, or another one that took the name, while the route stays in the table: in November 2026, on Windows 11,
  `netsh` answered "Element not found" to a delete by the old name. The delete of an IPv4 bypass through a gateway runs
  `route.exe`, which names no interface, so it finds the route after a rename too.

  The exit codes were measured in December 2026, on Windows 11, in an elevated process. Without elevation `route.exe`
  exits 1 for an add and a delete.

The table read covers the active store only. In December 2026, on Windows 11, a `netsh ... delete route` for an adapter
that was not present, also after a reboot, cleared the route from the persistent store and exited 0, so a delete that
fails leaves nothing there for the name it was given.

## The form of the bypass

`Routing::default_gateway` asks the operating system for the route to the server's own address. It answers
`ServerRoute::Stands` for a server that [needs no bypass](#a-server-the-machines-own-route-keeps-reaching), and
`ServerRoute::NeedsBypass` with the hop the bypass takes for any other.

| Route to the server            | Windows                                                                          | macOS                                                                                   |
| ------------------------------ | -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Through a gateway, IPv4 server | `netsh interface ip add route <server>/32 <interface> <gateway> store=active`    | `route -n add -host <server> <gateway>`                                                 |
| Through a gateway, IPv6 server | `netsh interface ipv6 add route <server>/128 <interface> <gateway> store=active` | `route -n add -inet6 -host <server> <gateway>`                                          |
| Direct, IPv4 server            | `netsh interface ip add route <server>/32 <interface> store=active`              | `route -n add -net <server>/32 -cloning -interface <interface>`                         |
| Direct, IPv6 server            | `netsh interface ipv6 add route <server>/128 <interface> store=active`           | `route -n add -inet6 -net <server> -netmask <all ones> -cloning -interface <interface>` |

A link-local IPv6 gateway belongs to one interface. On macOS it is written with it, `fe80::1%en0`; `netsh` takes it from
the interface the command names. The record holds the gateway and the interface name apart.

A server given by an IPv4-mapped IPv6 address is looked up, routed and recorded as the IPv4 address its traffic goes to.

`netsh` writes an added route to its persistent store too unless the command says `store=active`, and such a route comes
back after a reboot and survives an uninstall. Every add of Hole on Windows, the splits' included, says it. The `netsh`
deletes name no store, which by `netsh`'s own help deletes from both, so they also clear a route that an older release
left in the persistent one.

A delete names the hop its add named, and `route_form` says which one it was: a direct route has no gateway to scope the
Windows delete by, and macOS keeps a host route and a one-address network apart.

## A server the machine's own route keeps reaching

A server whose own route is narrower than the split that covers it gets no bypass, and the record names no
`ServerBypass` to delete: the longest prefix wins a lookup, so the split changes nothing for that address. That is a
server on the machine's own network, the default gateway included, an address of the machine itself, or an address
another VPN routes. On Windows the route is the row `GetBestRoute2` answers, with or without a gateway. On macOS it is a
direct route: a server reached through a gateway always gets a bypass there.

When a bypass an earlier session left for the same server could not be confirmed deleted, the route read may be that
leftover, which the sweep before the install deletes. The server then gets a bypass whatever its route is.

The macOS kernel's lookup starts from the longest unscoped prefix
([`rt_lookup_common`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3183)), so a
split changes nothing for an address that has a longer one, whichever interface that one names. A neighbour's own host
entry does not count: it is a clone, and it expires.

Any other direct route on macOS would lose to the splits: another VPN's default route through its `utun`, or a network
that only interface-bound sockets look up. Such a server gets a bypass:

- through the default gateway of its address family, when there is one and the server is neither that gateway nor the Mac
  itself;
- otherwise by the interface of its direct route.

So a start fails with `GatewayError::NoDefaultRoute` only when the Mac has no route to the server, or has one that
rejects or drops its traffic (`RTF_REJECT`, `RTF_BLACKHOLE`), which `bridge.log` then names at `WARN`.

The kernel answers a lookup by exact prefix with the unscoped route, unless the same interface also holds a scoped one
for that prefix; then it answers the scoped one, and Hole cannot see that the unscoped one stands. It adds a bypass,
which is harmless through the gateway. By the interface, the add is refused if the network it duplicates is the server's
own single-address one, and the start fails with the reason `route` gives.

Hole does not add a bypass by the interface to every direct server, because macOS already holds a single-address network
for the default gateway and for the Mac's own address, and refuses a second one.

The bypass by the interface is a cloning network, the form of macOS's own direct routes. A host route does not work
there. In December 2026, on macOS 27.2.1 (arm64), `route add -host <gateway> <gateway>` was refused ("Can't assign
requested address"), and `route add -host <gateway> -interface en0` was accepted but gave the address the Mac's own
hardware address. With no other neighbour entry for the gateway, that cut the machine off its network. For a cloning
route the kernel drops the hardware address it was handed
([`arp_rtrequest`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in_arp.c#L887)), and
the entries it clones resolve their own. `routing_global_net_state_a_bypass_by_interface_resolves_the_servers_own_address`
checks that on CI.

## What is not covered

A VPN that takes a prefix over *mid-session*, necessarily by deleting Hole's entry first, is still torn down by Hole's
stop on macOS, because macOS has no compare-and-delete. sing-box does this when its add is refused: it deletes the route
holding the prefix and adds its own (`setRoutes` in
[`tun_darwin.go`](https://github.com/SagerNet/sing-tun/blob/5ecc80f39d21a450778c3ed461c70c947e7e01e4/tun_darwin.go)).
Each of its up to 16 automatic routes is one of Hole's split prefixes, so a stop deletes every one of them that
replaced Hole's.
Closing that needs a different mechanism, not a different flag. Windows has no equivalent: the takeover's route has a
different gateway and Hole's scoped delete does not match it.

Crash recovery and the sweep before an install delete a recorded split on macOS after its utun has closed, so once the
detach has run, the delete can only remove a route another program holds on the same prefix. The automatic routes of a
sing-box TUN are all split prefixes ([another TUN on the same
prefixes](route-failure-policy.md#another-tun-on-the-same-prefixes)): one started after Hole crashed and before the
bridge's recovery runs loses each of them that the crashed run's record names. A crash after a complete install names
them all. A record from an older release names halves instead, and of those only `128.0.0.0/1` and `8000::/1` are sing-box
routes.

## The escape

`scripts/network-reset.py` deliberately does not honour the record's `installed` list for the splits. It takes
`server_ip` from the record for the bypass. On Windows it deletes the bypass only when the record names one to that
server, in `installed` or in a `stale` group. On macOS it does so only for a bypass by the interface, because macOS holds
a route of the same form for its default gateway; one through a gateway is deleted regardless. It also stops the bridge and `ex-ray` processes. On macOS it deletes every prefix of both split tables
unconditionally and names no interface, so it also removes another program's route on any of them, a running sing-box
TUN's included. On Windows it removes the halves only on an interface whose alias starts with `hole-tun`, and the bypass
by destination prefix. It is the escape for when the in-bridge recovery cannot run; see [crash
recovery](crash-recovery.md#the-escape).
