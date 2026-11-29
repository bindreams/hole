# Route ownership

When Hole stops, or recovers from a crash, it deletes routes. It must delete only the routes it put in, because the
route table is shared: if another VPN has taken over a prefix Hole failed to install, deleting that prefix takes the
other VPN's tunnel down. What a failed route command means is in [route commands and what failing
means](route-failure-policy.md).

## The rule

Teardown and recovery delete **only** the routes in the `installed` list of `bridge-routes.json`. A route whose install
failed is not recorded once the install knows it failed, so it is never deleted: it belongs to whoever holds it now. The one
exception is a setup command that could not be spawned ([checkpointing](#checkpointing)).

The routes are the five values of `RouteId` ({src}`crates/tun-engine/src/routing.rs`): the four split routes (`0.0.0.0/1`,
`128.0.0.0/1`, `::/1`, `8000::/1`) and the server bypass, which keeps traffic to the proxy server out of the tunnel. A
loopback server has no bypass, and `planned_routes` leaves it out.

## Why only the record can say "ours"

A delete command could in principle say "delete this route only if it is mine". No macOS command can, and a Windows
delete can only narrow itself (see the tabs), so *provenance*, the record of what this run installed, is the handle the
code relies on. It also outlives the interface: the device of a crashed run is gone.

A stop deletes the split routes
before it closes the {term}`TUN` device that carries them (see [what one connect holds](overview.md#what-one-connect-holds)).
On Windows closing the device removes its routes with it, so a later delete that names the closed device fails, and only
a read of the route table can tell the route is gone ([what counts as gone](#what-counts-as-gone)). On macOS a split delete names no interface, so one issued after the utun closed could remove
another owner's route to the same prefix.

````{tab-set}
---
sync-group: os
---
```{tab-item} Windows
:sync: windows

Every delete names an interface, by the index its LUID has when the delete runs: the splits
`netsh interface ip delete route 0.0.0.0/1 <tun index>` (and the `ipv6` form for the other two), the bypass
`netsh interface ip delete route <server>/32 <uplink index> nexthop=<gateway>`. The record keeps each interface's LUID
(`tun_luid`, `interface_luid`), which outlives a rename of the adapter, where an alias does not: after a rename the old
alias can name another interface, or none. A delete matches an entry on that interface only, and the `nexthop` scopes
the bypass delete to the entry through that gateway, so a takeover VPN's route to the same destination is not matched.
That scoping is from `netsh`'s syntax, and a delete by index and by next hop was measured in a Windows 11 VM for
[#1416](https://github.com/bindreams/hole/issues/1416); nothing in the tree measures a takeover.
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

A setup command that fails to spawn is the one case where the record is left naming a route Hole never installed. The
pre-command write has already named the id, and `setup_routes` corrects the record after a failed command only when the
program ran and exited non-zero (`CommandFailure::Exit`); on `CommandFailure::Spawn` it leaves the id, and `install_with`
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

`state::coalesce` is the one place that folds groups together. Groups with the same identity (every field but
`installed`, the tuple that decides the commands) merge into one whose `installed` is the union; each survivor is cut to `planned_routes(server_ip)`, because an id with no possible teardown command can never
drain and would keep `stale` non-empty for ever; an empty survivor is dropped.

Without that, a reconnect to the same server, which shares `tun_name` and often `server_ip` with a carried-forward
group, would issue a byte-identical delete twice. On Windows the first delete removes the route and the second exits
non-zero, which costs a read of the route table ([what counts as gone](#what-counts-as-gone)). On macOS the split deletes are unscoped, so the second one removes whatever a third party claimed
after the first freed the prefix, which is the harm route ownership exists to prevent. `recover_groups` also runs every
group's split deletes before any bypass delete, and issues each distinct command once across all groups: a split delete
depends on the TUN alone, and a macOS bypass delete on the server alone, so two groups can produce the same command. A
command is its argv and the route it deletes, and a confirmation narrows only the groups whose own command it is: on
Windows two sessions to one server on different uplinks have two bypasses, each deleted and judged on its own.

## What counts as gone

An add is judged by its process result (`exec_one`): the fatal phase asks whether the add worked. A delete is judged by
its exit code, then on Windows by the table read when the code is non-zero (`exec_teardown`): every best-effort phase
asks whether the route is gone.

- **macOS** `route(8)` is read as exiting 0 whenever it gets as far as the routing socket, so a zero exit is no evidence
  of success. A non-zero exit is: the command never reached the kernel, so neither oracle confirms anything. Past that,
  the signal is text on stderr: `macos_route_command_succeeded` treats `writing to routing socket` as a failed add, and
  `macos_route_confirmed_absent` accepts a delete only if that text is absent or says `not in table` (already gone). Any
  other failure text keeps the route recorded. Parsing a tool's diagnostics is fragile. Like the reading of `route(8)`
  above, the oracle rests on source reading, not on a measurement in the tree.

- **Windows** `netsh` exits non-zero on a failed add, so the exit code is enough there. For a delete it is
  not: `netsh ... delete route` exits 1 for a route that is still there, one that is already gone, and one whose
  interface no longer exists, and only its text differs (measured on Windows 11 in
  [#1416](https://github.com/bindreams/hole/issues/1416)). Before the delete runs, the LUID the record keeps is turned
  into the interface's index; when no interface has that LUID, the interface is gone and its routes with it, and no
  delete runs. Exit 0 confirms. Otherwise `route_table::lookup_route` reads the active route table through IP Helper
  (`GetIpForwardTable2`), by the interface's LUID and the destination prefix:

  | The table says                                                                                           | The route                      |
  | -------------------------------------------------------------------------------------------------------- | ------------------------------ |
  | no interface has that LUID: the interface is gone                                                        | is gone, and leaves the record |
  | the interface has no route to that prefix: a phantom adapter a crash or a restart left, or a new adapter | is gone, and leaves the record |
  | the interface has a route to that prefix                                                                 | stays recorded                 |
  | the read failed                                                                                          | stays recorded                 |

  Every `netsh` add is `store=active`. netsh defaults to the persistent store, whose routes outlive a crash on the phantom
  adapter and come back with the next adapter of the same name. `route_table_privileged_tests.rs` checks the read and the
  delete by index against routes it adds on a wintun adapter, and `msi-installer/tests/installed/test_route_record.py`
  checks the installed product after an adapter restart and after a bridge crash. A restart (`pnputil /restart-device`)
  leaves the adapter a phantom with no IP interface; the bridge's engine, reading an error from it, then closes it, and
  the adapter is deleted within a second.

## The on-link bypass

When the route to the server has no gateway (`NextHop::OnLink`), Windows has no address to scope the delete by, so the
bypass is added and deleted with `netsh interface ip ... route <server>/32 <uplink index>` and no `nexthop`, as the IPv6
bypass always is.
`route_form` says which argv to rebuild. macOS has no interface-scoped IPv4 bypass form, so `reject_macos_on_link`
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
