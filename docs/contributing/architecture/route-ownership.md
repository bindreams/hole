# Route ownership

While Hole is connected, the machine's route table holds routes that Hole added. Hole deletes them when it disconnects,
and deletes what is left of them after a crash. The route table is shared with every other program on the machine, so a
route to the same addresses may belong to another VPN, and deleting that one would break the other VPN's tunnel.

Hole tells the two apart by *route provenance*: a record on disk of which routes Hole itself added. It deletes a route
only if the record names it.

## Routes added by Hole

| Route             | Purpose                                                                                                                                              | How many                                   |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| **Split routes**  | Send the machine's traffic into the {term}`TUN` device. Each one covers part of the address space ([list](route-failure-policy.md#the-split-routes)) | 4 on Windows, 24 on macOS                  |
| **Server bypass** | Sends traffic for the {term}`Shadowsocks` server out through the real network, so that the tunnel's own connection does not enter the tunnel         | 1, or 0 for a server at a loopback address |

In the code both are values of `RouteId` ({src}`crates/tun-engine/src/routing.rs`): `Split`, which holds its prefix, and
`ServerBypass`.

## Why route provenance is needed

The commands that delete a route have no way to say "only if Hole added it". They describe the route, and the
description may fit another program's route too:

| Platform | Command that deletes a split route                    | Command that deletes the server bypass                 | What the commands match                                                       |
| -------- | ----------------------------------------------------- | ------------------------------------------------------ | ----------------------------------------------------------------------------- |
| Windows  | `netsh interface ip delete route <prefix> <tun name>` | `route delete <server> mask 255.255.255.255 <gateway>` | A route to that destination through the named TUN device or the named gateway |
| macOS    | `route -n delete -net <prefix>`                       | `route -n delete -host <server>`                       | A route to that destination, whichever program added it                       |

IPv6 routes use the `ipv6` and `-inet6` forms of these commands. On Windows a server bypass that has no gateway, and
every IPv6 one, is deleted with `netsh` and names the network interface instead.

On macOS the kernel looks up the route to delete by its
[destination and netmask](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L2018).
Three apparent ways to narrow the macOS commands do not work:

- **Adding `-interface <name>`** does not change which route is deleted. If the interface no longer exists, `route`
  exits before it deletes anything.
- **Adding `-ifscope <name>`** matches only routes that were added with it. Hole cannot add the split routes that way,
  because ordinary traffic ignores such routes and would not enter the tunnel.
- **Reading the route table before the delete** leaves a moment in which another program can replace the route.

## When Hole runs the delete commands

| Event                                                    | Split routes on Windows | Split routes on macOS              | Server bypass        |
| -------------------------------------------------------- | ----------------------- | ---------------------------------- | -------------------- |
| Disconnecting                                            | Yes                     | Yes                                | Yes                  |
| A connect that fails while adding routes                 | For those added         | For those added                    | Yes, if it was added |
| The bridge starts after a crash                          | Yes                     | No: macOS has already removed them | Yes                  |
| A connect finds routes recorded by an earlier connection | Yes                     | No: macOS has already removed them | Yes                  |

macOS removes the split routes itself because they go through the TUN device, and the device disappears when the last
program holding it open closes it. The {term}`bridge` marks the device's file descriptor close-on-exec, so the programs
it starts do not hold the device open, and a crash closes the bridge's own descriptor. A delete at that point could only
remove another program's route. The exceptions are [records written by older releases](#records-written-by-older-releases)
and [programs started while the TUN device opens](#programs-started-while-the-tun-device-opens-on-macos).

## Order of adding and deleting routes

The Shadowsocks client is already running when Hole adds routes, and is still running when Hole deletes the split
routes. If a split route were present without the server bypass, the client's connection to the server would enter the
tunnel it is supposed to carry. The order prevents that:

1. Connecting adds the server bypass, then the split routes. If the server bypass cannot be added, no split route is.
1. Disconnecting deletes the split routes, closes the TUN device, stops the Shadowsocks client, and then deletes the
   server bypass.
1. A connect that fails deletes the split routes it added. The server bypass is deleted after the client has stopped.

The split routes are deleted before the TUN device closes because closing it removes them. On Windows a delete after
that fails, and the routes stay in the record. On macOS it could remove another program's route.

In the code, a successful `install` returns `InstalledRoutes`, which holds one guard for the split routes and one for the
server bypass. Dropping a guard deletes its routes. The [session](overview.md#what-one-connect-holds) sets the order in
which they are dropped.

## The route record

Route provenance is stored in `bridge-routes.json`, one of the [bridge's records](crash-recovery.md#what-is-recorded).
The type is {src}`RouteState <crates/tun-engine/src/routing/state.rs>`.

| Field              | Contents                                                                                                                                                                                     |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `installed`        | The routes Hole added in this connection                                                                                                                                                     |
| `tun_name`         | The name of the TUN device the split routes go through                                                                                                                                       |
| `server_ip`        | The destination of the server bypass                                                                                                                                                         |
| `interface_name`   | The network interface the server bypass goes through                                                                                                                                         |
| `original_gateway` | The gateway on the way to the server, or `0.0.0.0` or `::` if there is none. Empty in a record converted from schema 1 or 2, which did not store it                                          |
| `route_form`       | `via` if there is a gateway on the way to the server, `on-link` if there is none. Decides which command deletes an IPv4 server bypass on Windows                                             |
| `tun_descriptor`   | `close-on-exec` if programs started by the bridge do not hold the TUN device open, which is the case on macOS. `maybe-inherited` on Windows and in a record converted from schema 5 or older |
| `stale`            | Routes from earlier connections that Hole has not yet confirmed deleted, with the fields above for each connection                                                                           |

A split route in the record must have a prefix that some release of Hole has used. The folder that holds the record can
belong to an ordinary user, while the bridge runs with full privileges. Without this check, an edited record could make
the bridge delete a route to any network.

If the record cannot be read, Hole deletes nothing and refuses to connect
([records that cannot be read](crash-recovery.md#records-that-cannot-be-read)).

### Updates to the route record

Hole writes the record around every command, so that a crash does not leave behind a route the record does not name:

- **Adding a route.** The route is recorded before the command runs, and removed from the record if the command reports
  failure. If the record cannot be written, the command is not run.
- **Deleting a route.** The route is removed from the record after the delete is
  [confirmed](#confirming-that-a-route-was-deleted). Otherwise it stays recorded, and is handled at the next connect or start of the bridge
  [like any route left by an earlier connection](#when-hole-runs-the-delete-commands).

A new connection moves routes left by an earlier one to `stale`, so they are not forgotten when the record is rewritten.

### Confirming that a route was deleted

| Platform | The delete is confirmed when                                                                                                      |
| -------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Windows  | The command exits with 0                                                                                                          |
| macOS    | The command exits with 0, and its error output either has no `writing to routing socket` line or has one that says `not in table` |

On macOS the exit code is not enough: when the kernel refuses a delete, `route` prints the error and
[still exits with 0](https://github.com/apple-oss-distributions/network_cmds/blob/network_cmds-741.100.2/route.tproj/route.c#L326-L330).
`not in table` means the route was already gone.

### Routes recorded more than once

Two recorded connections can name the same route, for example after reconnecting to the same server. On macOS running
the same delete twice could remove a route that another program added after the first one. Crash recovery and the cleanup
before a connect therefore run each distinct command once, and apply the result to every connection that named the route.
The lookup of the gateway at the start of a connect also deletes a leftover server bypass, and can still run that command
twice ([#1498](https://github.com/bindreams/hole/issues/1498)).

## Known limitations

### Another VPN replacing Hole's routes on macOS

If another VPN deletes one of Hole's split routes while Hole is connected and adds its own in the same place, Hole
deletes that route when it disconnects. The record still names the route, and the macOS command cannot tell the two
apart. sing-box replaces routes this way when it finds them taken (`setRoutes` in
[`tun_darwin.go`](https://github.com/SagerNet/sing-tun/blob/5ecc80f39d21a450778c3ed461c70c947e7e01e4/tun_darwin.go)).

### Records written by older releases

Older releases did not mark the TUN device's descriptor close-on-exec on macOS, so a program started by the bridge could
still hold the device open after a crash. When Hole finds a record from such a release, it deletes the split routes named
there, and can delete another VPN's route to the same addresses.

On Windows, a record from schema 1 or 2 has no gateway. Hole then deletes an IPv4 server bypass by destination only.

### Connecting right after a crash on macOS

macOS can take a moment to remove the crashed bridge's split routes, because it first finishes with any packet still in
the TUN device. A connect during that moment fails with a route-setup error.

This affects the bridge's automatic reconnect. After a crash the system restarts the bridge, and the bridge connects
again if the startup setting says so. It tries once ([#1471](https://github.com/bindreams/hole/issues/1471)). If that
fails, the machine stays disconnected until the user connects, and its traffic leaves outside the tunnel unless the
[kill switch](kill-switch.md) is on.

### Programs started while the TUN device opens on macOS

macOS cannot open a TUN device with close-on-exec already set, so the bridge sets it immediately afterwards. A program
the bridge starts between the two steps, such as the plugin of a server test, holds the device open too. If the bridge
crashes while that program is running, the split routes stay and send traffic into a tunnel that nothing reads.
Connecting fails with a route-setup error until the program exits. The fix needs a change in the library Hole starts
programs with ([cosca#248](https://github.com/bindreams/cosca/issues/248)).

### Route commands that cannot be started

If the `route` or `netsh` program itself fails to start while Hole is adding a route, the route stays in the record
although it was never added, and is handled like any route left by an earlier connection. On macOS the delete of a server
bypass recorded this way can remove another program's route to the same server.

## Deleting routes with the network reset script

`scripts/network-reset.py` is the manual way out when the bridge cannot clean up after itself. It does not use route
provenance beyond reading the server's address from the record:

- On macOS it deletes every route to a prefix Hole uses for split routes, including those of another VPN, and then runs
  `route -n flush`.
- On Windows it deletes the split routes only on devices whose name starts with `hole-tun`.
- On both it deletes the server bypass by its destination.

[Crash recovery](crash-recovery.md#the-escape) describes the rest of what the script does.
