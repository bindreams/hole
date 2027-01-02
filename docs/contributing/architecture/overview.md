# Architecture overview

Hole is one Rust binary, `hole`, that runs as two programs. The user-level picture is in [How Hole is put
together](../../how-it-works/overview.md).

## Two modes, one binary

`hole` with no arguments is the **app**: a Tauri program with the tray, the settings window and the config file. It runs
with the user's rights. `hole bridge run` is the {term}`bridge`: it manages the {term}`TUN` device, the routes, the
{term}`Shadowsocks` connection and the firewall block, and it needs administrator rights. Run by hand it stays in the
foreground; with `--service` the operating system's service manager (Windows SCM, macOS launchd) starts it. `main` in
{src}`crates/hole/src/main.rs` chooses the mode: no subcommand starts the app, and any subcommand goes to the command
line. `handle_bridge` in {src}`crates/hole/src/cli.rs` then dispatches the `bridge` subcommands, of which `run` is one;
`install`, `uninstall`, `unlock` and the rest do not start a bridge.

On macOS launchd holds the bridge's socket. It starts the bridge at boot, on a connection while none runs, and again after
any end but exit code 0 ({src}`crates/bridge/src/supervision.rs`). The connection waits in the socket until the new
bridge serves it. launchd leaves at least 10 seconds between two starts of a job, and gives the bridge 60 seconds to end
before it kills it.

launchd reads the job's plist when the Mac starts or the service is installed. An update replaces only the program, so
each start of the bridge compares the plist with the one it would install, and writes it anew if they differ. Until the
Mac restarts, the updated bridge runs in the job launchd has. Where that job is from a release without the socket, the
bridge binds the socket itself and launchd starts it again however it ends.

On Windows the service's access list lets the `hole` group and each of its members start the service, and not stop it
({src}`crates/bridge/src/platform/windows/service_access.rs`). Each member has an entry because a person who was added to
the group since they signed in does not carry it in their token. The entries are brought up to date when the service is
installed, each time it starts, and by `hole bridge grant-access`. An entry that allows an account the start and nothing else
is taken to be one of these: it goes if the account is not in the group, even if an administrator made it. An account that
was removed from the group keeps the right in what it runs from before, until it signs in again. If Windows does
not tell who the members are, their entries stay as they are and only the group's own is made sure of. Whoever changes the
list reads the group under [a lock](file-lock.md#cross-process-locks), so that no change is undone by one that read earlier.

The two modes talk HTTP/1.1 with JSON bodies over an AF_UNIX socket on both platforms. The listener is
{src}`crates/bridge/src/socket.rs` (`tokio::net::UnixListener` on macOS, `socket2` on Windows), the server is axum in
{src}`crates/bridge/src/ipc.rs`, and the wire contract is {src}`crates/common/api/openapi.yaml`. Types shared by both
sides live in `hole-common`.

## The layers

```{raw} html
<div class="diagram-scroll">
```

```{raw} html
---
file: layers.svg
---
```

```{raw} html
</div>
```

- **`hole`** ({src}`crates/hole/`) is the binary: the Tauri app, the command line, and the entry points of the bridge.
- **`hole-bridge`** ({src}`crates/bridge/`) is the bridge as a library. {src}`crates/bridge/src/ipc.rs` answers the app;
  {src}`crates/bridge/src/proxy_manager.rs` owns at most one session; {src}`crates/bridge/src/boot.rs` runs recovery once at
  startup, after the socket is bound and before it is served, and then the reconciliation while the bridge serves.
- **`tun-engine`** ({src}`crates/tun-engine/`) holds the TUN device, the packet loop, route installation and the
  firewall covers.
- **`hole-common`** ({src}`crates/common/`) holds the protocol types, the config and the log setup both modes use.
- The **state directory** holds the bridge's records, such as `bridge-target.json` and `bridge-lockdown.json`. The
  `--service` bridge keeps it in a system location (`%ProgramData%\hole\state` on Windows, `/var/db/hole/state` on
  macOS), owned by the system. A bridge started by hand defaults to the invoking user's profile and gives its files to
  that user, so a directory the user can write holds the records of a privileged process. That is why records are
  written through `util::dir::Dir` handles.

## What one connect holds

A start builds a `Session` ({src}`crates/bridge/src/session.rs`). Every acquisition is recorded in it the moment it
exists, so a failure anywhere in the start, a stop and a health-check give-up all end in the same `Session::teardown`.
The field order of `Session` is the release order.

1. `dns`: the resolver steering, undone first so queries still in flight leave by the restored path.
1. `splits`: the split routes, removed by RAII while the TUN device they name is still open ([route
   ownership](route-ownership.md#why-only-the-record-can-say-ours)). A connection that uses the TUN's address cannot
   then leave by another interface: Windows sends strong-host by default, and macOS limits the route lookup to the
   interface that owns the source address, finds no route there, and fails the send.
1. `dispatcher`: closes the TUN device and cancels the connection handlers.
1. `plugins`: the plugin chain, then a reap of the plugin processes by their recorded identity.
1. `proxy`: the Shadowsocks client, stopped with `stop().await`.
1. `bypass`: the server's host route, removed once the proxy dials the server no more, so a split that outlived its
   delete cannot carry the proxy's connections back into the TUN ([route
   ownership](route-ownership.md#the-bypass-goes-in-first-and-comes-out-last)).
1. `lockdown`: the [standing kill-switch cover](kill-switch.md). `Session::teardown` does not release it: it hands the
   cover back still in force, after the routes are gone, and the caller releases it or lets go of it, so the cover's
   persistent filters can outlive the routes.

A teardown never observes a cancel token: a cancelled start still runs it to the end ([cancellation and
teardown](cancellation.md#every-exit-of-a-start-ends-in-one-teardown)).

## What Status answers from

A start or a stop holds the proxy lock until it ends, which can be never. The app must be able to ask what is
going on meanwhile, so the handlers of Status, Metrics and Diagnostics take no proxy lock. What only `ProxyManager`
knows, it writes into a `Connection` ({src}`crates/bridge/src/connection.rs`), a `watch` cell that the handlers read. A
fact that something else can change, such as the Lockdown setting or whether a block is in force, is not in the cell: the
handler asks for it each time.

| `state`         | When                                                                                                                                                                 |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `stopped`       | There is no session, and none is being made or ended                                                                                                                 |
| `connecting`    | The first try of a connection is under way: a person's Connect, or the connect at system startup from the moment the bridge has decided on it                        |
| `reconnecting`  | A connection that should exist failed to start: a later try is under way, or the wait before it ([trying again](crash-recovery.md#trying-a-failed-connection-again)) |
| `connected`     | A session runs                                                                                                                                                       |
| `disconnecting` | A stop is under way, or the session died by itself and its teardown has not ended                                                                                    |

It is the current state and not the target. The counters, the uptime and the capabilities are those of a session that is
`connected`.

## The trait seams

Everything in the bridge that changes the machine goes through one of four traits, which `ProxyManager` is given
when it is built:

| Trait     | Defined in                              | Owns                                                                        |
| --------- | --------------------------------------- | --------------------------------------------------------------------------- |
| `Proxy`   | {src}`crates/bridge/src/proxy.rs`       | Starting the Shadowsocks client; a single-use `RunningProxy` handle         |
| `Routing` | {src}`crates/tun-engine/src/routing.rs` | The route table and the kill-switch covers                                  |
| `Dns`     | {src}`crates/bridge/src/dns/system.rs`  | Pointing the operating system's resolvers at the TUN device, and undoing it |
| `Tun`     | {src}`crates/bridge/src/dispatcher.rs`  | Opening the TUN device, and the packet engine that runs over it             |

The reason is test isolation: a unit test that reached the real route table or firewall would change the machine it
runs on, so tests substitute a mock. [The seams](test-isolation.md) is the full contract and says what keeps it closed.

Resource guards are RAII: a `Routing::Splits` or `Routing::Bypass` removes its routes on drop and a `Routing::Cover`
removes its block on drop, with the one exception that a cover can be *disarmed*, which leaves the block in force while the process lets go
of it (see [the kill switch](kill-switch.md)).

Cancellation is cooperative; see [cancellation and teardown](cancellation.md).

## Where to read next

- [The kill switch](kill-switch.md): the one subsystem that outlives the bridge process, and so the one with the most
  state to reconcile.
- The datapath, from a packet to an endpoint:
  - [The datapath](datapath.md): the router's cascade, the UDP drop policy and the listener the datapath dials.
  - [The TUN device](tun-device.md): where its name comes from, and its IPv6 address.
  - [TCP accept refusal](tcp-admission.md): admitting, refusing and retiring TCP connections.
  - [The DNS forwarder](dns-forwarder.md): carrying DNS over the tunnel, and the check before a connection starts.
- Plugins: [where the plugin binaries come from](plugin-binaries.md) and [the galoshes transport](galoshes-transport.md).
- Routes: [what a failed route command does](route-failure-policy.md), and [which routes Hole may delete](route-ownership.md).
- State and recovery: [crash recovery](crash-recovery.md) of what a killed bridge left behind, [the
  account's own settings](account-settings.md), and [native crashes](native-crashes.md).
- Privilege: [folders a user may own](privileged-folders.md), [the file lock and state files](file-lock.md), [system
  tools](system-tools.md) and [the update cutover](update-cutover.md).
- Windows service: [stop reporting](windows-service-stop.md). Test infrastructure: [spawn contention and
  ports](contention-and-ports.md).
- The app and the rules that cross the process boundary:
  - [The app process](app-process.md): single instance, the tray menu, and the app and bridge version handoff.
  - [The seams](test-isolation.md): the `Proxy`, `Routing`, `Dns` and `Tun` traits, in full.
  - [Cancellation and teardown](cancellation.md) and [the proxy shutdown contract](proxy-shutdown.md).
- Logs: [logging and diagnostics](logging.md), and [server-address redaction](redaction.md).
