# Route ownership

When Hole stops, or recovers from a crash, it deletes routes. It must delete only the routes it put in, because the
route table is shared: if another VPN has taken over a prefix Hole failed to install, deleting that prefix takes the
other VPN's tunnel down. What a failed route command means is in [route commands and what failing
means](route-failure-policy.md).

## The rule

Teardown and recovery delete **only** the routes in the `installed` list of [the route record](#the-record). A route whose install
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
split is on the TUN, through `TUN_GATEWAY` or `TUN_GATEWAY6` ({src}`crates/tun-engine/src/device/addresses.rs`). The bypass is on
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

A record without LUIDs, which every release that wrote schema 4 or older left, is discarded, and no route it names is
deleted. So a crash of such a release can leave its routes behind when a newer one starts. The splits are gone once
Hole's next session has ended. An IPv4 server's route goes at the next restart of the computer. An IPv6 server's route stays until
someone deletes it, with `netsh interface ipv6 delete route <server>/128 "<adapter>"`.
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
teardown releases it after the proxy has stopped. [Crash recovery and a start's sweep](#a-start-over-a-leftover-route)
run with no proxy of the recorded session, and delete its bypass after its splits regardless. A start sweeps while its
own plugin runs, but a split still recorded from an earlier session carries no traffic: that session's stop closed its
TUN, which removed the split.

## The record

The record is `bridge-routes.<start>.json` in the state directory, where `<start>` names [the start of the
computer](#a-record-counts-until-the-computer-restarts) in which the routes went in. It is a {src}`RouteState <crates/tun-engine/src/routing/state.rs>` in a `VersionedFile` of role
`OsRecord`: it is the only evidence of what a run left in the route table, so a record this release cannot read is never
replaced, removed or acted on, and a connect is refused over it. That holds [until the computer
restarts](#a-record-counts-until-the-computer-restarts).

| Field                                     | Holds                                                                                                         |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `tun_name`, `server_ip`, `interface_name` | What the run installed against                                                                                |
| `original_gateway`                        | The gateway of the route to the server; `None` for a direct route or a record migrated from schema 1 or 2     |
| `route_form`                              | `Via` or `OnLink`: whether the bypass names a gateway or only the interface                                   |
| `luids`                                   | Windows: the LUIDs of the TUN and of the bypass's interface; `null` on macOS and in an older release's record |
| `installed`                               | The `RouteId`s this run got into the table, each split by its prefix: the only routes a delete may touch      |

`route_form` is a field of its own, apart from `original_gateway`, because "no gateway was ever recorded" (a migrated
record) and "the route was on-link" are different facts. A record from before schema 4, which added the field, is read as
`Via`. Before schema 5 the bypass of an IPv6 server was always added by the interface, whatever the record says. On macOS
that made a host route, so the migration sets `Via`, the form whose delete finds it.

The current schema is 5. A development build may have written it without `luids`, which reads as `None`. Schemas 2 to 4
named the four halves (`RouteIdV4`), and a schema-1 record, which names no routes, is read as naming every route its
install planned. The migration turns each half into the `Split` of its own prefix
({src}`crates/tun-engine/src/routing/state.rs`). A split is deleted by the prefix its record names, whether or not
`split_prefixes()` still holds it, so recovery on macOS deletes the halves an older release recorded although no install
there plans them now. A record may name only a prefix of `HALVES` or `SUB_RANGES`
({src}`crates/tun-engine/src/routing/split.rs`); one naming any other is unreadable, because the record's folder may be
the user's and the bridge would otherwise delete any route a planted record named.

One record holds the routes of one session. A release that wrote schema 3 or 4 could also record the routes of earlier
sessions, in a field named `stale`. That field is not read. On macOS those routes stay in the table until the computer
restarts. On Windows [no route of such a record is deleted](#why-only-the-record-can-say-ours).

## A record counts until the computer restarts

A restart empties the route table of everything Hole added, on both platforms. A route that matches the record after that
was added by another program, for example another VPN with the same server. So a record of an earlier start of the computer
is removed, and none of its routes is deleted. The record's name says which start it is of, so this holds for a record
that cannot be read too.

"Start of the computer" means a start of its kernel, because the routes live as long as the kernel does. `BootId` names it
({src}`crates/tun-engine/src/routing/state.rs`):

- **Windows:** the time at which the kernel's own process, `System`, was created, read from the system's process list.
- **macOS:** `kern.bootsessionuuid`.

| What happened                                 | The kernel  | The record |
| --------------------------------------------- | ----------- | ---------- |
| A full boot, **Restart**, a power loss        | Starts anew | Removed    |
| Windows **Shut down** with Fast Startup       | Goes on     | Counts     |
| Hibernation or sleep                          | Goes on     | Counts     |
| A restart, a crash or an update of the bridge | Goes on     | Counts     |

This differs from [**On system startup**](crash-recovery.md#on-system-startup-applies-once-per-boot), for which a power-on
with Fast Startup does count as turning the computer on. It also does not need the Windows Event Log, which can be off, or
late to tell of a start.

A record named `bridge-routes.json`, with no start, is from release 0.7.2 or older, or from a bridge that the system did
not tell the start. `sweep_records` ({src}`crates/tun-engine/src/routing.rs`) decides for every bridge, at its start and
before each start of a full tunnel:

| The record          | Can be read                      | Cannot be read                                                                                   |
| ------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------ |
| Names another start | Removed unread, no route deleted | Removed unread, no route deleted                                                                 |
| Names this start    | Its routes are deleted           | Kept; a full-tunnel start fails and tells the person to restart                                  |
| Names no start      | Its routes are deleted           | Renamed to this start's name, so this start refuses and the next one removes it. Exception below |

The record of this start and the one that names no start are one set (`state::files`). A route that both name is deleted
once, and each record is then written down to what is left, or removed. An unreadable record that names no start takes the
name of this start only if no record has it, or one that cannot be read either. Beside one that can be read, or whose
read failed for the moment, it keeps its own: the routes named there may still be in the table. A later sweep renames it.

A record of another start that cannot be removed is logged and has no other effect. The next bridge or full-tunnel start
tries again.

If the system does not tell the start of the computer, a bridge writes and reads only `bridge-routes.json`, and `bridge.log`
has a warning. Then:

- The routes in it are deleted after a restart too, which can take an identical route of another program.
- If it cannot be read, a full-tunnel start fails, also after a restart, and a bridge that is told the start again only
  renames it. So the message tells the person to delete the file before the restart, as it does for every unreadable
  record that names no start (`state_unreadable`, {src}`crates/tun-engine/src/error.rs`).
- A record that names a start stays, and none of its routes is deleted: they can be another program's by now. Each sweep
  logs a warning that names these records. If the record is of this start, a server bypass that a crash left stays in the
  table. A start to the same server may then fail until the computer restarts.

## Checkpointing

Install rewrites the record before and after every single route command, not once per phase. At any instant, including
in a crash, `installed` names at most one route more than the table confirms: the command in flight. A pre-command write
that fails stops the install before the command runs, since a mutation Hole could not record is not run. [The sweep of a
leftover route](#a-start-over-a-leftover-route) follows the same rule. A stop has to take its routes out whether or not
it can write, so it has no pre-write and goes on after a write that fails: it rewrites the record after each command,
narrowing it. A route is dropped from the record only once its delete is confirmed gone ([what counts as
gone](#what-counts-as-gone)); one that is not confirmed, or whose command fails to spawn, stays recorded so the next
start retries it, and nothing after it is skipped.

After a failed setup command, `setup_routes` takes its id out of the record again. The exception is a macOS command that
started and whose answer was lost (`CommandFailure::Unanswered`): the route may be in, so the id is reported as
`fate_unknown` and stays recorded after the rollback. The next recovery deletes it like any other recorded route. The
failure alone decides this: when the write that corrects the record fails, the next write still leaves the id out.

## A start over a leftover route

A start of a full tunnel calls `Routing::delete_leftover_routes`, then looks up the route to the server
(`Routing::default_gateway`), and adds its own routes later (`Routing::install`). One process starts many sessions (a
reconnect, a server switch), so a route that a stop could not delete is tried again here. A leftover bypass to the same
server is the longest prefix there is, so a lookup beside it would answer with the earlier session's gateway.

`sweep` ({src}`crates/tun-engine/src/routing.rs`) does the work. It deletes every route the records name, and removes
each record once all of its routes are [confirmed gone](#what-counts-as-gone). Crash recovery (`recover_routes`, once per
bridge process) runs it too. There, what is not confirmed gone stays recorded, and the bridge starts anyway.

A route that is not confirmed gone ends the start with `RoutingError::LeftoverRoutes`, whichever server it leads to,
before the lookup and before any route is added. The other recorded routes are deleted all the same. The next start
tries the delete again. After a restart of the computer [the record is
removed](#a-record-counts-until-the-computer-restarts), and the start goes on. If the record that names no start cannot be
read at the same time, the message gives the advice for that file first and then the advice for the route.

A recorded route that no delete can name does not end the start. It is dropped from the record undeleted, and the start
goes on beside it. On Windows that is every route of [a record without LUIDs](#why-only-the-record-can-say-ours). On both
platforms it is the bypass of a loopback server, which no install adds.

No delete runs that cannot be recorded. The sweep writes each record before its first delete, and those that name a
route after its delete. Otherwise every try would delete the same routes again, when another VPN may hold them by then.

- A record whose first write fails is left as it is, and no route it names is deleted, also one that the other record
  names too. The other record's routes are deleted, and the sweep, and the start, fail with the write's error.
- A later write that fails ends the sweep, and the start. The last route deleted before it is still recorded, as after a
  crash between a delete and its write, and a later sweep that can write deletes it a second time.

`install` deletes nothing of an earlier session. Over a record that names a route it fails with
`RoutingError::LeftoverRoutes` before its first command.

A record that cannot be read names routes that cannot be told apart from those another VPN now holds. The sweep leaves
it as it is and deletes no route, and a start fails with `RoutingError::StateUnreadable`, which tells the person to
restart the computer, and first to delete a record that names no start.

## What counts as gone

`exec_setup` and `exec_teardown` decide from the result whether the route's state is confirmed. The first asks whether
the add worked ([what confirmed means](route-failure-policy.md#what-confirmed-means)), the second whether the route is
gone.

- **macOS** `route(8)` is read as exiting 0 whenever it gets as far as the routing socket, so a zero exit is no evidence
  of success. A non-zero exit is: the command never reached the kernel, so neither oracle confirms anything. Past that,
  the signal is text on stderr: `macos_route_command_succeeded` treats `writing to routing socket` as a failed add, and
  `macos_route_confirmed_absent` accepts a delete only if that text is absent or says `not in table` (already gone). Any
  other failure text keeps the route recorded. A failed add that exited 0 becomes `CommandFailure::Refused`, which
  carries the kernel's reason to the error a person reads ("reported: Can't assign requested address"); the reason names no address. Parsing a tool's diagnostics is fragile. Like the reading of `route(8)`
  above, the oracle rests on source reading, not on a measurement in the tree.
- **Windows** `DeleteIpForwardEntry2` answers `NO_ERROR` for a route it deleted and `ERROR_NOT_FOUND` for one that is
  not there, whether the row is missing or the whole interface. Both are gone, whoever deleted the route. So is a route
  whose delete answers `ERROR_NOT_SUPPORTED`, which Microsoft documents for a computer with no IP stack of the route's
  address family. Any other status keeps the route recorded. The tests in
  {src}`crates/tun-engine/src/routing/route_table_privileged_tests.rs` check `NO_ERROR` and `ERROR_NOT_FOUND` on a real
  adapter.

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
check. Older releases let `netsh` write the persistent one too, so their splits and an
IPv6 server's route can come back at boot.

A delete repeats the form of the add, and `route_form` says which one it was: a direct route has no gateway for the
Windows row's next hop, and macOS keeps a host route and a one-address network apart.

## A server the machine's own route keeps reaching

A server whose own route is narrower than the split that covers it gets no bypass, and the record names no
`ServerBypass` to delete: the longest prefix wins a lookup, so the split changes nothing for that address. That is a
server on the machine's own network, the default gateway included, an address of the machine itself, or an address
another VPN routes, through a gateway or not. On Windows the route is the row `GetBestRoute2` answers. On macOS it is any
unscoped route in the table that carries the address.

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

A start fails with `GatewayError::NoServerRoute` when the machine has no route to the server. A connection that should
exist is [tried again](crash-recovery.md#trying-a-failed-connection-again). On macOS it also fails so
when the route rejects or drops its traffic (`RTF_REJECT`, `RTF_BLACKHOLE`), which `bridge.log` then names at `WARN`.

Hole does not add a bypass by the interface to every direct server, because macOS already holds a single-address network
for the default gateway and for the Mac's own address, and refuses a second one (shown for IPv4 only; for IPv6 see
[below](#what-is-not-covered)).

The bypass by the interface is a cloning network, the form of macOS's own direct routes. A host route does not work
there. On macOS 27.2.1 (arm64), `route add -host <gateway> <gateway>` was refused ("Can't assign requested address"),
and `route add -host <gateway> -interface en0` was accepted but gave the address the Mac's own hardware address. With no
other neighbour entry for the gateway, that cut the machine off its network. For a cloning route the kernel drops the
hardware address it was handed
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

On macOS, the bypass by the interface to an IPv6 server can replace another program's route to that address without an
error, and Hole's stop then deletes it. In January 2027, on macOS 26 (arm64), the second of two identical
`route add -inet6 -net <server> -netmask <all ones> -cloning -interface en0` was accepted. The same pair for an IPv4 server
was refused. As read from the source ([`rtrequest_common_locked`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L1918)),
the kernel removes the route that is in the way when it has cloned an entry for the address from it, and adds again; that
does not explain why IPv4 refuses. Hole reads the route to the server early in a start, and adds none when that server's
own route leads outside the tunnel. So it takes another program that adds its route between that read and Hole's add,
while the proxy starts. Traffic to that one address then leaves by Hole's route, and after the stop by the Mac's ordinary
one, until the other program restarts. Do not start another VPN that routes the same server while Hole connects.

Crash recovery and a start's sweep delete a recorded split on macOS after its utun has closed, so once the
detach has run, the delete can only remove a route another program holds on the same prefix. The automatic routes of a
sing-box TUN are all split prefixes ([another TUN on the same
prefixes](route-failure-policy.md#another-tun-on-the-same-prefixes)): one started after Hole crashed and before the
bridge's recovery runs loses each of them that the crashed run's record names. A crash after a complete install names
them all. A record from an older release names halves instead, and of those only `128.0.0.0/1` and `8000::/1` are sing-box
routes.

## The escape

`scripts/network-reset.py` deliberately does not honour the record's `installed` list. It takes the bypass of each
`server_ip` from every readable record, one of an earlier start of the computer included, and on macOS reads
`installed` for one thing: a bypass by the interface is deleted only when the record names it, because macOS holds a
route of the same form for its default gateway. It also stops the bridge and `ex-ray` processes. On macOS it deletes
every prefix of both split tables unconditionally and names no interface, so it also removes another program's route
on any of them, a running sing-box TUN's included. On Windows it removes the halves only on an interface whose alias
starts with `hole-tun`, and the bypass by destination prefix. It is the escape for when the in-bridge recovery cannot
run; see [crash recovery](crash-recovery.md#the-escape).
