# Route ownership

When Hole stops, or recovers from a crash, it deletes routes. It must delete only the routes it put in, because the
route table is shared: if another VPN has taken over a prefix Hole failed to install, deleting that prefix takes the
other VPN's tunnel down. What a failed route command means is in [route commands and what failing
means](route-failure-policy.md).

## The rule

Teardown and recovery delete **only** the routes in the `installed` list of `bridge-routes.json`. A route whose install
failed is not recorded once the install knows it failed, so it is never deleted: it belongs to whoever holds it now. The one
exception is a setup command that could not be spawned ([checkpointing](#checkpointing)). A route already in the table when
the install adds it is used, not recorded, and stays after the stop
([the accepted trade](route-failure-policy.md#the-accepted-trade)).

The routes are the five values of `RouteId` ({src}`crates/tun-engine/src/routing.rs`): the four split routes (`0.0.0.0/1`,
`128.0.0.0/1`, `::/1`, `8000::/1`) and the server bypass, which keeps traffic to the proxy server out of the tunnel. A
loopback server has no bypass, and `planned_routes` leaves it out.

## Why only the record can say "ours"

A delete command could in principle say "delete this route only if it is mine". No macOS command can, and a Windows
delete can only narrow itself (see the tabs), so *provenance*, the record of what this run installed, is the handle the
code relies on. It also outlives the interface: the device of a crashed run is gone.

A stop deletes the split routes
before it closes the {term}`TUN` device that carries them (see [what one connect holds](overview.md#what-one-connect-holds)).
On Windows closing the device removes its routes with it, so a later delete of one is answered "not found", which counts
as gone ([what counts as gone](#what-counts-as-gone)). On macOS a split delete names no interface, so one issued after the utun closed could remove
another owner's route to the same prefix.

````{tab-set}
---
sync-group: os
---
```{tab-item} Windows
:sync: windows

Every delete names the route as IP Helper keys it (`DeleteIpForwardEntry2`): the interface by its LUID, the
destination prefix and the next hop. The splits are on-link on the TUN, the bypass is on the uplink through the gateway.
The record keeps each interface's LUID (`tun_luid`, `interface_luid`). A LUID outlives a rename of the adapter, where
an alias does not: after a rename the old alias can name another interface, or none. No delete names an index, which
[Microsoft documents](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2) as
able to change when an adapter is disabled and enabled. A delete matches only the entry on that interface with that next
hop ([Microsoft's documentation](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-deleteipforwardentry2)),
so a takeover VPN's route to the same destination through another gateway is not matched.
`route_table_privileged_tests.rs` checks that a delete through another next hop leaves the route; nothing in the tree
measures a takeover.
```
```{tab-item} macOS
:sync: macos

No qualifier on `route delete` can express "only if it is ours", and the code deliberately names no interface and no
gateway in any macOS delete (`platform_split_teardown_commands`, `platform_bypass_teardown_command`): a split delete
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
| `tun_luid`, `interface_luid`              | The LUIDs of the TUN and the uplink, the interfaces of the splits and of the bypass; zero on macOS            |
| `original_gateway`                        | The gateway the bypass went through; the unspecified address for an on-link bypass                            |
| `route_form`                              | `Via` or `OnLink`: which shape of bypass command was used                                                     |
| `installed`                               | The `RouteId`s this run got into the table: the only routes a delete may touch                                |
| `stale`                                   | Groups an earlier `install` or recovery could not confirm gone, each with its own copy of the identity fields |

The record is schema 5. A record of schema 4 or older names its interfaces by alias only, so it is dropped as obsolete:
nothing is deleted for it, it blocks no connect, and the next write replaces it.

## Checkpointing

Install rewrites the record before and after every single route command, not once per phase. At any instant, including
in a crash, `installed` names at most one route more than the table confirms: the command in flight. A pre-command write
that fails stops the install before the command runs, since a mutation Hole could not record is not run. Teardown and
recovery have no pre-write: they rewrite the record after each command, narrowing it. A route is dropped from the record
only once its delete is confirmed gone ([what counts as gone](#what-counts-as-gone)); one that is not confirmed, or whose
command fails to spawn, stays recorded so the next start retries it, and nothing after it is skipped.

A crash between a command's pre-command write and the write that narrows the record after it leaves the id recorded,
including when the add found the route already in the table (`AddRouteOutcome::Present`). The next recovery deletes it,
and with it an identical route Hole did not add ([#1437](https://github.com/bindreams/hole/issues/1437)). A narrowing
write that fails without a crash leaves the same id on disk until a later write lands. The install knows the route is
not its own, so when the record on disk does not name exactly its own routes at its end, it writes the record once more,
and neither the rollback's record nor the guards' writes name the route. If that last write fails, the install fails
closed: see [a failed install](route-failure-policy.md#a-failed-install).

A setup command that fails to spawn is the one case where the record names a route Hole may never have installed. The
pre-command write has already named the id, and `setup_routes` corrects the record after a failed command only when the
OS answered (`CommandFailure::answered`: `route` exited non-zero, or IP Helper refused the add). On
`CommandFailure::Spawn` the id moves to `setup_routes`'s `uncertain` set, and every later write keeps naming it, whether
the command was fatal or not. After a rollback the next recovery deletes it like any other recorded route; after a
complete install the stop does. On
macOS the split and bypass deletes are unscoped, so if another VPN holds that prefix by then, the delete takes its route
down. A spawn failure means the `route` binary could not be started at all. Windows starts no process for a route, so
the case is macOS's alone.

"Next start" means the next `install`, not only the next process. `recover_routes` runs once per bridge process, but one
process can install several times (a reconnect, a server switch), so `install` itself sweeps a record a previous install
left (`sweep_leftover_before_install`). Whatever that sweep cannot confirm gone is carried forward in `stale`. The new
session's checkpoints touch only `installed`, never `stale`, so a leak from an earlier session survives being overwritten;
`recover_routes` tries every `stale` group as well as the primary one, and clears the file only when all are empty.

A record that cannot be read stops this: install refuses to run over it (`RoutingError::StateUnreadable`), and recovery
leaves it as it is and deletes no route, because what it names cannot be told apart from routes another VPN now holds.

## One command, issued once

`state::coalesce` is the one place that folds groups together. Groups with the same identity (every field but
`installed`, the tuple that decides the commands) merge into one whose `installed` is the union; each survivor is cut to `planned_routes(server_ip)`, because an id with no possible teardown command can never
drain and would keep `stale` non-empty for ever; an empty survivor is dropped.

Without that, a reconnect to the same server, which shares `tun_name` and often `server_ip` with a carried-forward
group, would issue the same delete twice. On Windows the first delete removes the route and the second is answered "not
found" ([what counts as gone](#what-counts-as-gone)). On macOS the split deletes are unscoped, so the second one removes whatever a third party claimed
after the first freed the prefix, which is the harm route ownership exists to prevent. `recover_groups` also runs every
group's split deletes before any bypass delete, and issues each distinct command once across all groups: a split delete
depends on the TUN alone, and a macOS bypass delete on the server alone, so two groups can produce the same command. A
command is the route operation it issues, and a confirmation narrows only the groups whose own command it is: on
Windows two sessions to one server on different uplinks have two bypasses, each deleted and judged on its own.

## What counts as gone

An add is judged by what the OS answers (`exec_one`): the fatal phase asks whether the add worked. A delete is judged by
`route`'s exit code and text on macOS and by IP Helper's status on Windows (`exec_teardown`): every best-effort phase
asks whether the route is gone.

- **macOS** `route(8)` is read as exiting 0 whenever it gets as far as the routing socket, so a zero exit is no evidence
  of success. A non-zero exit is: the command never reached the kernel, so neither oracle confirms anything. Past that,
  the signal is text on stderr: `macos_route_command_succeeded` treats `writing to routing socket` as a failed add, and
  `macos_route_confirmed_absent` accepts a delete only if that text is absent or says `not in table` (already gone). Any
  other failure text keeps the route recorded. Parsing a tool's diagnostics is fragile. Like the reading of `route(8)`
  above, the oracle rests on source reading, not on a measurement in the tree.

- **Windows** Hole adds and deletes routes through IP Helper and runs no process. An add is confirmed when
  `CreateIpForwardEntry2` returns `NO_ERROR`, or `ERROR_OBJECT_ALREADY_EXISTS` for a route that was already there
  ([the rule](#the-rule)). A delete is judged by the status `DeleteIpForwardEntry2` returns
  (`route_table::Deletion`):

  | The delete's status                                                                                                                                      | The route                      |
  | -------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
  | `NO_ERROR`: deleted                                                                                                                                      | is gone, and leaves the record |
  | `ERROR_NOT_FOUND`: no entry with that prefix and next hop is on the interface, or no interface has the LUID (a phantom or deleted adapter took it along) | is gone, and leaves the record |
  | any other status, such as `ERROR_ACCESS_DENIED`                                                                                                          | stays recorded                 |

  Microsoft documents `ERROR_NOT_FOUND` for an interface the call cannot find. That it is also the answer for a route
  that is not there, and for the LUID of a deleted adapter, is checked by `route_table_privileged_tests.rs` in the
  elevated lane. The same test checks that an added route goes to the active store and not to the persistent one: a
  persistent route outlives a crash on the phantom adapter and comes back with the next adapter of the same name.
  `msi-installer/tests/installed/test_route_record.py` checks the installed product after an adapter restart and after
  a bridge crash. A restart (`pnputil /restart-device`) leaves the adapter a phantom with no IP interface; the bridge's
  engine, reading an error from it, then closes it, and the adapter is deleted within a second.

## The on-link bypass

When the route to the server has no gateway (`NextHop::OnLink`), Windows has no address to scope the delete by, so the
bypass is added and deleted on-link, on the uplink's LUID with no next hop. An IPv6 bypass takes the same two forms,
from the route to the server: through its gateway (a link-local address, named without a scope, since the LUID names
the interface), or on-link.
`route_form` says which form to rebuild. macOS has no interface-scoped IPv4 bypass form, so `reject_macos_on_link`
refuses an on-link default route there before `install` is reached.

## What is not covered

A VPN that takes a prefix over *mid-session*, necessarily by deleting Hole's entry first, is still torn down by Hole's
stop on macOS, because macOS has no compare-and-delete. Closing that needs a different mechanism, not a different flag.
Windows has no equivalent: the takeover's route has a different gateway and Hole's scoped delete does not match it.

## The escape

`scripts/network-reset.py` deliberately does not honour the record's `installed` list. It reads only `server_ip` from it,
for the bypass, and stops the bridge and `ex-ray` processes. On macOS it deletes the four split routes unconditionally. On
Windows it removes them only on an interface whose alias starts with `hole-tun`, and the bypass by destination prefix. It is the escape for when the in-bridge
recovery cannot run; see [crash recovery](crash-recovery.md#the-escape).
