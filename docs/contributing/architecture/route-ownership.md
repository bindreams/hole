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

A delete could in principle say "delete this route only if it is mine". No macOS command can, and a Windows delete can
only name one row of the table (see the tabs), so *provenance*, the record of what this run installed, is the handle the
code relies on. It also outlives the interface: the device of a crashed run is gone.

A stop deletes the split routes before it closes the {term}`TUN` device that carries them (see [what one connect
holds](overview.md#what-one-connect-holds)). Closing the device removes its routes with it on both platforms. On macOS
the close detaches the utun, and a kernel thread finishes the detach after the close returns
([`ifnet_detach_final`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/dlil.c#L5645)): it
unplumbs each protocol, and freeing a protocol deletes every route through the interface (`if_proto_free` calls
[`if_rtproto_del`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/if.c#L6143)). On Windows
the delete of a split whose adapter is gone finds no such row, and the split counts as gone. On macOS a split delete names no
interface, so once the detach has run, one can only remove another owner's route to the same prefix.

````{tab-set}
---
sync-group: os
---
```{tab-item} Windows
:sync: windows

A delete names one row of the route table by its key, a `RouteKey`
({src}`crates/tun-engine/src/routing/route_table.rs`): the interface's LUID, the destination prefix and the next hop. A
split is on the TUN, through `TUN_GATEWAY` or `TUN_GATEWAY6` ({src}`crates/tun-engine/src/routing.rs`). The bypass is on
the interface of the route to the server, through its gateway if it has one. Another program's route to the same prefix,
on another interface or through another gateway, is another row, and the delete leaves it. An identical row on the same
interface cannot be told from Hole's.

A direct bypass has no gateway to name. Windows then deletes the direct row or, if that is gone already, one to the
server through any gateway on that interface. So if the way to the server has no gateway, and another program has its own
route to the same server through a gateway on that same connection, Hole can delete that route when its own is already
gone. Restarting that program puts it back.

The record keeps the two LUIDs. A LUID stays with the interface when it is renamed, and the name does not. But Windows
can give the LUID of a deleted adapter to the next adapter of the same type, and another VPN's adapter can hold routes
to the same prefixes. The next hop tells them apart: only Hole routes a split prefix through that address, and Windows
matches the LUID, the prefix and the next hop in the one delete call. The record does not hold the next hop.

A record without LUIDs, as every release that wrote schema 4 or older left it, names its interfaces, and Hole deletes
from the adapter that has exactly the recorded name now ({src}`crates/tun-engine/src/routing/old_records.rs`). An
adapter that is absent, as the TUN is after a crash, keeps its name and its index until its device is removed, and its
routes go with the device. So if no adapter has the name, the route counts as gone, and Hole runs nothing. Otherwise:

- **An IPv4 server's bypass** was only ever in force, not stored. Hole reads the table and deletes each row to the
  server on that adapter through the recorded gateway.
- **The splits and an IPv6 server's bypass** were added with `netsh`, which also put them into the store that Windows
  restores from. One `netsh` delete that names no store takes them from both. It names the adapter by its index, which
  also reaches the stored routes of an absent one.

This leaves four cases:

- **The server's adapter was renamed after the old Hole crashed and before the new one first started,** for example from
  "Ethernet" to "Ethernet 2". Hole logs one line and connects as usual. An IPv4 server's old route stays until the
  computer restarts. An IPv6 server's stays until it is removed by hand:
  `netsh interface ipv6 delete route <server>/128 "<new name>"`.
- **The record is from Hole 0.5.0 or older.** It names no gateway, so every route to that server on the recorded adapter
  goes.
- **The bridge was started by hand without administrator rights.** It can forget the stored route of an absent adapter
  without having deleted it.
- **Windows shut down during the new Hole's first clean-up, and did not wait for it to end.** Hole can then forget a
  stored route that is still there. The splits go when Hole next creates its adapter. An IPv6 server's route stays, and
  that server may not be reachable, until it is removed by hand:
  `netsh interface ipv6 delete route <server>/128 "<adapter>"`.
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
| `luids`                                   | Windows: the LUIDs of the TUN and of the bypass's interface; `null` on macOS and in a record without them     |
| `installed`                               | The `RouteId`s this run got into the table, each split by its prefix: the only routes a delete may touch      |
| `stale`                                   | Groups an earlier `install` or recovery could not confirm gone, each with its own copy of the identity fields |

`route_form` is a field of its own, apart from `original_gateway`, because "no gateway was ever recorded" (a migrated
record) and "the route was on-link" are different facts. A record from before schema 4, which added the field, is read as
`Via`. Before schema 5 the bypass of an IPv6 server was always added by the interface, whatever the record says, so the
migration sets the form whose delete finds it: `OnLink` on Windows, and `Via` on macOS, where it was a host route.

The current schema is 5. A development build may have written it without `luids`, which reads as `None`. Schemas 2 to 4
named the four halves (`RouteIdV4`), and a schema-1 record, which names no routes, is read as naming every route its
install planned. The migration turns each half into the `Split` of its own prefix
({src}`crates/tun-engine/src/routing/state.rs`). A split is deleted by the prefix its record names, whether or not
`split_prefixes()` still holds it, so recovery on macOS deletes the halves an older release recorded although no install
there plans them now. A record may name only a prefix of `HALVES` or `SUB_RANGES`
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
command ran: it exited non-zero (`CommandFailure::Exit`), or macOS `route(8)` printed the kernel's refusal
(`CommandFailure::Refused`), or a Windows call failed. On `CommandFailure::Spawn` it leaves the id, and `install_with`
keeps it recorded as `uncertain` after the rollback. The next recovery then deletes it like any other recorded route. On
macOS the split and bypass deletes are unscoped, so if another VPN holds that prefix by then, the delete takes its route
down. A spawn failure means the program could not be started at all, so no Windows install has one.

"Next start" means the next `install`, not only the next process. `recover_routes` runs once per bridge process, but one
process can install several times (a reconnect, a server switch), so `install` itself sweeps a record a previous install
left (`sweep_leftover_before_install`). Whatever that sweep cannot confirm gone is carried forward in `stale`. The new
session's checkpoints touch only `installed`, never `stale`, so a leak from an earlier session survives being overwritten;
`recover_routes` tries every `stale` group as well as the primary one, and clears the file only when all are empty.

A record that cannot be read stops this: install refuses to run over it (`RoutingError::StateUnreadable`), and recovery
leaves it as it is and deletes no route, because what it names cannot be told apart from routes another VPN now holds.

## One command, issued once

`state::coalesce` is the one place that folds groups together. Groups with the same identity (`tun_name`, `server_ip`,
`interface_name`, `original_gateway`, `route_form`, `luids`, the tuple that decides the command) merge into one whose
`installed` is the union; each survivor keeps only the ids `RouteId::has_teardown` accepts for its `server_ip` (every
split, and the bypass unless the server is loopback), because an id with no teardown command can never drain and would
keep `stale` non-empty for ever; an empty survivor is dropped.

Without that, a reconnect to the same server, which shares `tun_name` and often `server_ip` with a carried-forward
group, would issue an identical delete twice. On Windows a second delete could remove a row that another program added
after the first. For a record without LUIDs it finds the route absent and exits non-zero, which does not count as
confirmed ([what counts as gone](#what-counts-as-gone)), so the group stays recorded. On macOS the split deletes are
unscoped, so the second one removes whatever a third party claimed after the first freed the prefix, which is the harm
route ownership exists to prevent. `recover_groups` also runs every group's split deletes before any bypass delete, and
issues each distinct command once across all groups: a split delete depends only on its prefix and, on Windows, the TUN,
so two groups with different servers can still produce the same command.

## What counts as gone

`exec_setup` and `exec_teardown` decide from the result whether the route's state is confirmed. The first asks whether
the add worked ([what confirmed means](route-failure-policy.md#what-confirmed-means)), the second whether the route is
gone.

- **macOS** `route(8)` is read as exiting 0 whenever it gets as far as the routing socket, so a zero exit is no evidence
  of success. A non-zero exit is: the command never reached the kernel, so neither oracle confirms anything. Past that,
  the signal is text on stderr: `macos_route_command_succeeded` treats `writing to routing socket` as a failed add, and
  `macos_route_confirmed_absent` accepts a delete only if that text is absent or says `not in table` (already gone). Any
  other failure text keeps the route recorded. A failed add that exited 0 becomes `CommandFailure::Refused`, which
  carries the kernel's reason to the error a person reads ("reported: Can't assign requested address"), whether or not
  the command was fatal; the reason names no address. Parsing a tool's diagnostics is fragile. Like the reading of `route(8)`
  above, the oracle rests on source reading, not on a measurement in the tree.
- **Windows** `DeleteIpForwardEntry2` answers `NO_ERROR` for a route it deleted and `ERROR_NOT_FOUND` for one that is
  not there, whether the row is missing or the whole interface. Both are gone, whoever deleted the route. Any other
  status keeps the route recorded. The tests in {src}`crates/tun-engine/src/routing/route_table_privileged_tests.rs`
  check both answers on a real adapter. `netsh`, which deletes the stored routes of a record without LUIDs, exits 1 for an
  absent route, for one it could not delete, and while Windows shuts down, when it can no longer load its commands.
  After an exit 1 Hole reads the table, and a route that is still on the recorded adapter stays recorded. If it shows
  none, the route counts as gone. The route also stays recorded if the delete exits with any other code or does not
  start, or the table cannot be read.

## The form of the bypass

`Routing::default_gateway` asks the operating system for the route to the server's own address. It answers
`ServerRoute::Stands` for a server that [needs no bypass](#a-server-the-machines-own-route-keeps-reaching), and
`ServerRoute::NeedsBypass` with the hop the bypass takes for any other.

| Route to the server            | Windows: the row's LUID, prefix and next hop | macOS                                                                                   |
| ------------------------------ | -------------------------------------------- | --------------------------------------------------------------------------------------- |
| Through a gateway, IPv4 server | The interface, `<server>/32`, the gateway    | `route -n add -host <server> <gateway>`                                                 |
| Through a gateway, IPv6 server | The interface, `<server>/128`, the gateway   | `route -n add -inet6 -host <server> <gateway>`                                          |
| Direct, IPv4 server            | The interface, `<server>/32`, `0.0.0.0`      | `route -n add -net <server>/32 -cloning -interface <interface>`                         |
| Direct, IPv6 server            | The interface, `<server>/128`, `::`          | `route -n add -inet6 -net <server> -netmask <all ones> -cloning -interface <interface>` |

A link-local IPv6 gateway belongs to one interface. On macOS it is written with it, `fe80::1%en0`; on Windows the row's
LUID names it. The record holds the gateway and the interface name apart.

A server given by an IPv4-mapped IPv6 address is looked up, routed and recorded as the IPv4 address its traffic goes to.

Windows keeps the routes in force (the active store) apart from those it puts back at boot (the persistent store), which
survive an uninstall. `CreateIpForwardEntry2` writes the active store only, as the privileged tests of `route_table`
check. Older releases let `netsh` write the persistent one too, and
`routing_global_net_state_recovery_deletes_an_old_sessions_routes_from_both_stores` checks that recovery clears both.

A delete repeats the form of the add, and `route_form` says which one it was: a direct route has no gateway for the
Windows row's next hop, and macOS keeps a host route and a one-address network apart.

## A server the machine's own route keeps reaching

A server whose own route is narrower than the split that covers it gets no bypass, and the record names no
`ServerBypass` to delete: the longest prefix wins a lookup, so the split changes nothing for that address. That is a
server on the machine's own network, the default gateway included, an address of the machine itself, or an address
another VPN routes, through a gateway or not. On Windows the route is the row `GetBestRoute2` answers. On macOS it is any
unscoped route in the table that carries the address.

When a bypass an earlier session left for the same server could not be confirmed deleted, the route read may be that
leftover, which the sweep before the install deletes. The server then gets a bypass whatever its route is.

The macOS kernel's lookup starts from the longest unscoped prefix
([`rt_lookup_common`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3183)), so a
split changes nothing for an address that has a longer one, whichever interface that one names. A neighbour's own host
entry does not count: it is a clone, and it expires.

On macOS the route the server has now is the kernel's own answer (`RTM_GET`), and whether a route outlasts the splits is
read from one copy of the whole table (`NET_RT_DUMP`). Hole asks the kernel before and after it copies the table, and
starts over unless both answers are the same route. A change made and undone between the two answers goes unseen.

Any other route on macOS would lose to the splits. A server reached through a gateway then gets a bypass through that
gateway. A server reached directly, by another VPN's default route through its `utun` or a network that only
interface-bound sockets look up, gets one:

- through the default gateway of its address family, when there is one with an IP address and the server is neither that
  gateway nor the Mac itself;
- otherwise by the interface of its direct route.

A start fails with `GatewayError::NoServerRoute` when the machine has no route to the server. On macOS it also fails so
when the route rejects or drops its traffic (`RTF_REJECT`, `RTF_BLACKHOLE`), which `bridge.log` then names at `WARN`.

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
Each of its up to 16 automatic routes is one of Hole's split prefixes, so a stop deletes every one of them that replaced
Hole's. Closing that needs a different mechanism, not a different flag. Windows has no equivalent: the takeover's route
is on another interface or has another gateway, and Hole's delete does not match it.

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
