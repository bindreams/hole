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
proxy server out of the tunnel. A loopback server has no bypass, and `planned_routes` leaves it out.

## Why only the record can say "ours"

A delete command could in principle say "delete this route only if it is mine". No macOS command can, and a Windows
delete can only narrow itself (see the tabs), so *provenance*, the record of what this run installed, is the handle the
code relies on. It also outlives the interface: the device of a crashed run is gone.

A stop deletes the split routes before it closes the {term}`TUN` device that carries them (see [what one connect
holds](overview.md#what-one-connect-holds)). Closing the device removes its routes with it on both platforms. On Windows
a later delete that names the closed device then fails and the route stays recorded.

On macOS the routes leave inside the last close of the utun's descriptor, unless [a packet is in
flight](#a-connect-right-after-a-crash):
[`utun_ctl_disconnect`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/if_utun.c#L2300)
detaches each protocol the interface has, and the last release of a protocol deletes every route of its family through
the interface
([`if_proto_free`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/dlil_subr.c#L517)). A
utun with no IPv6 has no IPv6 routes to remove: the kernel refuses to add one. The kernel closes the descriptors of a
process that dies, so a crash removes them too. The descriptor is close-on-exec, so no program the bridge starts keeps
the utun open after it ([one exception](#a-program-started-while-the-tun-opens)).

A macOS split delete names no interface, so after that close it could only remove another program's route to the same
prefix. Recovery and the sweep before an install therefore issue no split delete for a record whose descriptor was
close-on-exec. A record from an older release gives no such guarantee: a plugin could have inherited the descriptor and
kept the utun and its routes. Its splits are still deleted.

````{tab-set}
---
sync-group: os
---
```{tab-item} Windows
:sync: windows

`route delete <server> mask 255.255.255.255 <gateway>` accepts a gateway, and it scopes which entry is deleted. The
install knows the gateway, so the record carries it as `original_gateway` and the bypass teardown uses it. A takeover
VPN's route to the same destination has a different gateway, so Hole's delete fails to match it and is a no-op. That
scoping is from `route.exe`'s documented syntax; nothing in the tree measures a takeover.

The split-route deletes name the TUN interface (`netsh interface ip delete route 0.0.0.0/1 <tun name>`, and the `ipv6`
form for `::/1` and `8000::/1`), so they match an entry on that interface only. That is from `netsh`'s syntax; nothing in the tree
measures a delete against a route another VPN placed on the same prefix.

A record from an old schema has no gateway. Schemas 1 and 2 never stored one, so `original_gateway` is `None` and the
bypass delete falls back to the unscoped form. That is a disclosed residual.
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
the recorded session, and delete its bypass after its splits regardless. On macOS the bypass is all they delete of a
record whose descriptor was close-on-exec. The sweep runs while the new session's proxy does, but a split still recorded
from an earlier session of the same process carries no traffic: that session's stop closed its TUN, which removed the
split.

## The record

`bridge-routes.json` is a {src}`RouteState <crates/tun-engine/src/routing/state.rs>` in a `VersionedFile` of role
`OsRecord`: it is the only evidence of what a run left in the route table, so a record this release cannot read is never
replaced, removed or acted on, and a connect is refused over it.

| Field                                     | Holds                                                                                                                                                      |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tun_name`, `server_ip`, `interface_name` | What the run installed against                                                                                                                             |
| `original_gateway`                        | The gateway the bypass went through; `None` only for a record migrated from schema 1 or 2                                                                  |
| `route_form`                              | `Via` or `OnLink`: which shape of bypass command was used                                                                                                  |
| `tun_descriptor`                          | `close-on-exec` in every record a macOS bridge writes. `maybe-inherited` in every record a Windows bridge writes, and in one migrated from an older schema |
| `installed`                               | The `RouteId`s this run got into the table, each split by its prefix: the only routes a delete may touch                                                   |
| `stale`                                   | Groups an earlier `install` or recovery could not confirm gone, each with its own copy of the identity fields                                              |

`route_form` is a field of its own, apart from `original_gateway`, because "no gateway was ever recorded" (a migrated
record) and "the route was on-link" are different facts. A migrated record is read as `Via`.

The current schema is 6. Schemas 2 to 4 named the four halves (`RouteIdV4`), and a schema-1 record, which names no
routes, is read as naming every route its install planned. The migration turns each half into the `Split` of its own
prefix ({src}`crates/tun-engine/src/routing/state.rs`). A split is deleted by the prefix its record names, whether or
not `split_prefixes()` still holds it, so recovery on macOS still deletes the halves an older release recorded although
no install there plans them now. A record may name only a prefix of `HALVES` or `SUB_RANGES`
({src}`crates/tun-engine/src/routing/split.rs`); one naming any other is unreadable, because the record's folder may be
the user's and the bridge would otherwise delete any route a planted record named.

## Checkpointing

Install rewrites the record before and after every single route command, not once per phase. At any instant, including
in a crash, `installed` names at most one route more than the table confirms: the command in flight. A pre-command write
that fails stops the install before the command runs, since a mutation Hole could not record is not run. Teardown and
recovery have no pre-write: they rewrite the record after each command, narrowing it. A route that needs a delete is
dropped from the record only once it is confirmed gone ([what counts as gone](#what-counts-as-gone)); one that is not
confirmed, or whose command fails to spawn, stays recorded so the next start retries it, and nothing after it is
skipped.

A setup command that fails to spawn is the one case where the record is left naming a route Hole never installed. The
pre-command write has already named the id, and `setup_routes` corrects the record after a failed command only when the
program ran and exited non-zero (`CommandFailure::Exit`); on `CommandFailure::Spawn` it leaves the id, and
`install_with` keeps it recorded as `uncertain` after the rollback. The next recovery then treats it like any other
recorded route. On macOS that means a delete for the bypass, and for a split only in a `maybe-inherited` record. Those
deletes are unscoped, so if another VPN holds that prefix by then, the delete takes its route down. A spawn failure
means the `route` or `netsh` binary could not be started at all.

"Next start" means the next `install`, not only the next process. `recover_routes` runs once per bridge process, but one
process can install several times (a reconnect, a server switch), so `install` itself sweeps a record a previous install
left (`sweep_leftover_before_install`). Whatever that sweep cannot confirm gone is carried forward in `stale`. The new
session's checkpoints touch only `installed`, never `stale`, so a leak from an earlier session survives being overwritten;
`recover_routes` tries every `stale` group as well as the primary one, and clears the file only when all are empty.

A record that cannot be read stops this: install refuses to run over it (`RoutingError::StateUnreadable`), and recovery
leaves it as it is and deletes no route, because what it names cannot be told apart from routes another VPN now holds.

## One command, issued once

`state::coalesce` is the one place that folds groups together. Groups with the same identity (`tun_name`, `server_ip`,
`interface_name`, `original_gateway` and `route_form`, which decide the argv, and `tun_descriptor`, which decides whether
the splits are deleted) merge into one whose `installed` is the union. `RouteId::recovery` then says what recovery does
with each id, as a `RouteRecovery`:

| `RouteRecovery`  | Which routes                                                                                   | Stays recorded                |
| ---------------- | ---------------------------------------------------------------------------------------------- | ----------------------------- |
| `Delete`         | The bypass of any other server, and every split except those of a macOS `close-on-exec` record | Until its delete is confirmed |
| `WentWithTun`    | The splits of a macOS `close-on-exec` record                                                   | No: they left with their utun |
| `NeverInstalled` | The bypass of a loopback server                                                                | No: no install puts it in     |

An id with no delete can never drain and would keep `stale` non-empty for ever, so `coalesce` drops it, and drops a
group left empty.

Without that, a reconnect to the same server, which shares `tun_name` and often `server_ip` with a carried-forward
group, would issue a byte-identical delete twice. On Windows the first delete removes the route, the second finds it
absent and exits non-zero, which Windows never counts as confirmed ([what counts as gone](#what-counts-as-gone)), so the
group stays recorded. On macOS the split deletes are unscoped, so the second one removes whatever a third party claimed
after the first freed the prefix, which is the harm route ownership exists to prevent. `recover_groups` also runs every
group's split deletes before any bypass delete, and issues each distinct argv once across all groups: a split delete's
argv depends only on its prefix and, on Windows, `tun_name`, so two groups with different servers can still produce the
same command.

## What counts as gone

`exec_one` decides from the process result whether the route's state is confirmed. The fatal phase asks whether the add
worked; every best-effort phase asks whether the route is gone.

- **macOS** `route(8)` is read as exiting 0 whenever it gets as far as the routing socket, so a zero exit is no evidence
  of success. A non-zero exit is: the command never reached the kernel, so neither oracle confirms anything. Past that,
  the signal is text on stderr: `macos_route_command_succeeded` treats `writing to routing socket` as a failed add, and
  `macos_route_confirmed_absent` accepts a delete only if that text is absent or says `not in table` (already gone). Any
  other failure text keeps the route recorded. Parsing a tool's diagnostics is fragile. Like the reading of `route(8)`
  above, the oracle rests on source reading, not on a measurement in the tree.
- **Windows** `route.exe` and `netsh` exit non-zero on a failed add, so the exit code is enough there. For a delete it is
  not: the code records that an absent route and one that needed elevation both exited 1 with no distinguishing text. So
  `route_confirmed_absent` trusts only exit 0, and a delete that fails for any reason stays recorded rather than risk
  forgetting a route that is still there. That is a second disclosed residual. No test in the tree pins the observation
  itself.

## The on-link bypass

When the route to the server has no gateway (`NextHop::OnLink`), Windows has no address to scope the delete by, so the
bypass is added and deleted with `netsh interface ip ... route <server>/32 <interface>`, as the IPv6 bypass always is.
`route_form` says which argv to rebuild. macOS has no interface-scoped IPv4 bypass form, so `reject_macos_on_link`
refuses an on-link default route there before `install` is reached.

## What is not covered

A VPN that takes a prefix over *mid-session*, necessarily by deleting Hole's entry first, is still torn down by Hole's
stop on macOS, because macOS has no compare-and-delete. sing-box does this when its add is refused: it deletes the route
holding the prefix and adds its own (`setRoutes` in
[`tun_darwin.go`](https://github.com/SagerNet/sing-tun/blob/5ecc80f39d21a450778c3ed461c70c947e7e01e4/tun_darwin.go)).
Each of its up to 16 automatic routes is one of Hole's split prefixes, so a stop deletes every one of them that
replaced Hole's.
Closing that needs a different mechanism, not a different flag. Windows has no equivalent: the takeover's route has a
different gateway and Hole's scoped delete does not match it.

Crash recovery and the sweep before an install still delete the splits of a macOS record from an older release. Such a
delete can remove a route another program has since put on the same prefix. Those records name halves, and sing-box puts
routes on two of them, `128.0.0.0/1` and `8000::/1` ([another TUN on the same
prefixes](route-failure-policy.md#another-tun-on-the-same-prefixes)).

### A connect right after a crash

On macOS a connect made the instant after the bridge crashed can fail with a route-setup error. A packet in flight on
the old utun delays the removal of its routes until that packet is done, which can be after the close returned. Until
then the new install's add of the same prefix fails and the install rolls back.

The connect this can hit is the bridge's own: launchd restarts a crashed bridge, which connects again if the startup
setting says so. It tries once ([#1471](https://github.com/bindreams/hole/issues/1471)). If that attempt fails, the
tunnel stays down until the person connects again, and traffic leaves outside it unless the kill switch is on.

### A program started while the TUN opens

macOS cannot open a utun that is close-on-exec from the start, so the bridge sets the flag in a second call. A program
the bridge starts between the two calls, such as the plugin of a server test, inherits the descriptor. If the bridge
then crashes while that program runs, the old utun and its split routes stay, and traffic keeps going into a tunnel no
bridge reads. Connecting again fails with a route-setup error until that program exits. Closing inherited descriptors in
the started program needs support in the process library ([cosca#248](https://github.com/bindreams/cosca/issues/248)).

## The escape

`scripts/network-reset.py` deliberately does not honour the record's `installed` list. It reads only `server_ip` from it,
for the bypass, and stops the bridge and `ex-ray` processes. On macOS it deletes every prefix of both split tables
unconditionally and names no interface, so it also removes another program's route on any of them, a running sing-box
TUN's included. On Windows it removes the halves only on an interface whose alias starts with `hole-tun`, and the bypass
by destination prefix. It is the escape for when the in-bridge recovery cannot run; see [crash
recovery](crash-recovery.md#the-escape).
