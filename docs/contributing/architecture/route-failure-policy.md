# Route commands and what failing means

The {term}`bridge` points the machine's routes at the {term}`TUN` device: on macOS by running `route`, on Windows through
IP Helper's route functions. Whether a failed command stops what is running is a security decision, and the code makes it by type. Which
routes Hole may delete is a separate question, answered in [route ownership](route-ownership.md).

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
and the platform refuses that: `route` prints "not in table", IP Helper answers `ERROR_NOT_FOUND`.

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
phase, *it is gone* for every best-effort phase. The two questions are separate runners (`exec_one` and `exec_teardown`),
and they read different evidence per platform. The evidence, and why a best-effort delete that
fails stays recorded, is under [what counts as gone](route-ownership.md#what-counts-as-gone).

## Fatality is per command

Within the fatal phase, one method decides: `RouteId::add_is_fatal`, which sets `SetupCommand::fatal`. The IPv4 splits
and the server bypass are always fatal.
The two IPv6 splits (`::/1` and `8000::/1`) are fatal on every host with IPv6 enabled, as `GatewayInfo::ipv6` (an
`Ipv6Uplink`) reports it. They are fatal when the uplink reaches IPv6 now (`Routed`), and also when it does not yet
(`NoRouteNow`): a router advertisement can add an IPv6 route during the session, and IPv6 that no split captures would
then leave outside the tunnel. This holds whatever the TUN's own IPv6 binding, so a host whose security software unbinds
IPv6 from new adapters fails the start.

Only on a host with IPv6 disabled (`StackUnavailable`) is there no IPv6 to leak, and the start goes on without the IPv6
splits if they fail. The install succeeds with the IPv4 splits and the bypass, and `RoutesInstalled::routed_families`
reports IPv6 as not routed. A tolerated command whose fate is unknown (it could not be spawned) stays recorded, so the
stop deletes it, and it does not count as routed.

Each platform reads "disabled" its own way, in its `host_ipv6`:

- **Windows** ({src}`crates/tun-engine/src/gateway/windows.rs`): two readings must agree. The registry value
  `DisabledComponents` turns IPv6 off on native and tunnel interfaces (bits `0x10` and `0x01`, as `0xFF` does), and no
  interface but loopback has an IPv6 IP interface (`GetIpInterfaceTable`), which shows the value is in effect. The value
  takes effect, and is undone, only at a restart, so no interface gains IPv6 during the session. On such a host
  `hole-tun` gets no IPv6 interface either and the `::/1` add is refused, so without this rule no start could succeed.
  A value or a table that cannot be read counts as IPv6 enabled.

  Two more readings keep the IPv6 splits fatal but name the cause when an IPv6 split is refused, so the start fails
  with an error that says what to change (`RouteId::add_failure`):

  - `NativeOff`: the value has the native bit without the tunnel bit (`0x10`), whatever the table says. With that
    value in effect, `hole-tun`, a native interface, gets no IPv6, while a tunnel interface (6to4 on a public IPv4
    address, IP-HTTPS) can carry IPv6 out during the session. Such a host cannot connect: this is a stated limit, and
    the error names the value and the remedy (`0xFF`, or no value, then a restart). The table cannot tell this value
    in effect from `0xFF` in effect with `0x10` written since: both show only loopback.
  - `LoopbackOnly`: the table shows no interface but loopback, yet the value does not turn IPv6 off everywhere. The
    value changed since Windows started (for example `0xFF` deleted without a restart), or IPv6 is unbound from every
    adapter; the two read the same. The error names the value and asks for a restart if the value changed, and otherwise
    for `0xFF` and a restart, or IPv6 bound to the adapter again. On a host with IPv6 unbound from its adapters, `hole-tun` still gets IPv6 and its IPv6 split
    adds succeed.

  The uplink's route lookup still runs under either reading, since a value written and not yet applied leaves IPv6
  working. Under `NativeOff` its answer is kept beside the value, so a refused IPv6 split still names the setting.
  Under `LoopbackOnly` an uplink that reaches IPv6 contradicts the table, and it reads as `Routed`. An IPv6 source
  address that is link-local does not count as reaching IPv6.

- **macOS** ({src}`crates/tun-engine/src/gateway/macos.rs`): the host cannot open an IPv6 socket. An interface list
  with no IPv6 address does not count, since a network service's IPv6 can be turned back on without a restart.

## A failed install

A partial route set is a real state. When `setup_routes` reports a failure (a fatal command that did not confirm, or a
record write before a command), or the write that corrects the record after the last command fails,
`SystemRouting::install_with` does four things and nothing else; its doc comment is the source of truth.

1. It issues no further setup commands.
1. It deletes the split routes that the per-command checkpointing confirmed installed, never the planned set. The bypass
   stays for the session to release after its proxy: see
   [the bypass goes in first and comes out last](route-ownership.md#the-bypass-goes-in-first-and-comes-out-last).
1. It clears the persisted record only once nothing is left unconfirmed, and while the bypass is in, leaves the record to
   the bypass's guard. A command whose fate is unknown stays recorded for the next start to retry. That includes a
   command that could not be spawned, even though it certainly did not run: see
   [checkpointing](route-ownership.md#checkpointing).
1. It returns `Err(InstallFailure)`, carrying the error and the bypass's guard if the bypass went in. No split guard is
   built, so no caller can report the tunnel up. The error is `RoutingError::RouteSetup`, or for a refused IPv6 split
   on a Windows host whose `DisabledComponents` explains it, `Ipv6NativeOff` or `Ipv6LoopbackOnly`.

A fatal command that ran but did not confirm is the same failure: a partial tunnel is worse than no tunnel, since the
user believes traffic is captured when some of it is not. A common cause is another process holding a conflicting
route: one on the same prefix that is not identical, which an add on Windows does not report as already there. A route
whose command ran and did not confirm is not left in the record, and Hole's stop leaves it alone; the exception is a
command that could not be spawned.

## The accepted trade

A false start failure is preferred to a silent leak, so install treats every unconfirmed fatal command as a failure.
The IPv6 splits on a host with IPv6 disabled are not fatal, since nothing can leak there (see
[fatality is per command](#fatality-is-per-command)). One reading of the OS's answer counts as confirmed. On Windows `CreateIpForwardEntry2` answers `ERROR_OBJECT_ALREADY_EXISTS` only for a route
with the same interface, prefix and next hop as the one asked for: the route is in the table and carries the traffic
it was meant to (`AddRouteOutcome::Present`). The install uses it and does not record it, so the stop leaves it to
whoever put it there. `route_table_privileged_tests.rs` checks both halves in the elevated lane: an
identical route is answered "already exists", and one through another next hop goes in beside it. Every other answer,
and on macOS every `route add` that does not confirm, fails the install: a stranded route is better surfaced than
routed around.

## Error text

`RouteCommandError`'s `Display` carries the program name (`route`, or `IP Helper`) and the command's position in the
phase, then the exit code, the OS error text of a program that could not start, or the text of IP Helper's status. It
never holds the route, so it does not hold the server address or an interface. It reaches a toast through
`StartError::Failed`, and `redact_outgoing` in the bridge's IPC layer runs the message through the server-address
redactor on the way out. The full command and the child's output go to `bridge.log` from the runner (`run_command` on
macOS, `exec_one` on Windows).
