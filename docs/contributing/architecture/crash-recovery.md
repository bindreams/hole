# Crash recovery

The {term}`bridge` changes the machine: routes, a plugin process or two, and on Windows a diagnostics session. A bridge
that is killed, loses power or crashes never runs its teardown. So while a proxy is active the bridge keeps small
records in its {term}`state directory`, clears them on a clean shutdown, and replays them at the next start.

## When recovery runs

All recovery runs after the IPC socket has bound and with the bridge's liveness lock held
({src}`crates/bridge/src/liveness.rs`). The lock, not the bind, is what keeps a second bridge from the first one's state:
one started on the same state directory waits for it until the first has ended. The lock is taken only in a directory that was
[checked, and repaired if need be](privileged-folders.md#one-way-into-a-state-folder). With the lock taken, and before anything
reads a record, the bridge brings the directory to the layout its release uses
(`StateFolder::open`, {src}`crates/bridge/src/state_folder.rs`). The order of the rest, in {src}`crates/bridge/src/foreground.rs` and the two service entry points
({src}`crates/bridge/src/platform/windows.rs`, {src}`crates/bridge/src/platform/macos.rs`):

1. **DNS recovery** (`dns::recovery::recover_dns_config`) runs first of the state recoveries. If recovery itself is
   interrupted, the user is left with working DNS and broken routes, which is easier to diagnose than the reverse.
1. **The plugin reap** (`boot::end_left_plugins`, {src}`crates/bridge/src/boot.rs`) comes before the reconcile because it
   kills every recorded plugin and cannot tell a previous bridge's from the one an auto-connect is about to start. The
   reconcile takes a value that only the reap makes. On macOS the reap runs before the DNS recovery: the plugin folders
   are repaired between the two, and a plugin left running may still work in one:
   [plugin binaries](plugin-binaries.md#macos-the-folder-the-service-keeps).
1. **`boot::recover_then_reconcile`** comes last: route recovery (which also decides what becomes of a cover left
   behind), then the reconcile of the persisted target. The bridge serves IPC beside the reconcile, and the call returns
   when the bridge stops.

The sweeps come after the DNS recovery and before that call: a later sweep of the update marker could remove the claim of a
new update. On the foreground bridge and on macOS their order is:

1. The ETW consumer starts (foreground bridge on Windows); its sweep is in the table below.
1. The crash-marker sweep reports a native crash of an earlier run; see [native crashes](native-crashes.md).
1. The update marker is swept.

The Windows service path differs. Right after the bind and the
liveness lock it sweeps the stale update marker and reports Running, before any other step. Its remaining steps
(`registration::run_startup_steps`) then run in this order: the startup repairs (`registration::run_startup_repairs`),
DNS recovery, the crash-marker sweep, the sweep of `hole.exe.old-*` leftovers from a cutover, the start of the ETW
consumer, the plugin reap, and `boot::recover_then_reconcile`.

### The connect at system startup

The connect can hang, on a server that never answers or on a system command, and a person must be able to get past it. So
the reconcile runs in a task of its own while the bridge serves:

- **It learns the boot first**: [when the computer was turned on](#on-system-startup-applies-once-per-boot). If the system has
  said so by the time the bridge is ready to serve, as on macOS and for a bridge run by hand, the reconcile takes the proxy
  lock and decides before the bridge reads its first request. Otherwise the bridge serves at once with the proxy lock free, and
  the reconcile takes the lock when the system answers. The Windows Event Log may never answer: then nothing connects by
  itself, and every command still works.
- **A command given before it decides stands**, unless the computer was turned on after the command. The reconcile then
  leaves the tunnel alone, and a session that runs keeps its cover, whatever the saved target says.
- **A Start that comes later waits for it.** If the connect succeeded, the answer is "already running". The session is then
  saved as the target again, since an Unblock during the connect has saved `Off`.
- **Disconnect ends it.** Its token comes from the same `Lifecycle` as that of any other start, so a Disconnect, an
  Exit and the bridge's stop cancel it. They wait for a step that cannot be interrupted, such as a route command
  ([cancellation](cancellation.md)).
- **Unblock Network is answered at once**, since it takes no proxy lock. The connect goes on
  ([the order of clicks](app-process.md#the-order-of-the-clicks)), but it installs no cover after an
  Unblock.
- **Status, Metrics and Diagnostics are answered at once.** They take no proxy lock either
  ([what Status answers from](overview.md#what-status-answers-from)), so the app shows "Connecting..." and offers
  Disconnect and, with Lockdown on, Unblock Network. Until the reconcile has decided to connect, Status says `stopped`, and
  `startup_choice_pending` as long as a choice may still come: until the system has told of the latest power-on and the
  choice for it is decided. The app counts a pending choice as something that a Disconnect ends, so it does not take a
  Disconnect for done before the bridge has it.
- **If it panics, the bridge serves on**, so Unblock Network still works. Status tells that the connect ended unexpectedly, and
  Diagnostics says `error` for the bridge.
- **If it fails, or panics, the bridge [tries again](#trying-a-failed-connection-again).**

At a power-on that the process was kept for, the reconcile runs again by the same rules (`OwnStart`,
{src}`crates/bridge/src/boot.rs`).

### Trying a failed connection again

A connection that should exist is tried again after each failure of any kind, with no limit on the number of tries. That is
so for the connect at system startup, and for a person's Connect while the saved target is `Connected`. A person's Connect
over any other target, or with no usable settings to connect from, fails once, and the person is told. The tries live in
the process: a bridge that starts goes by the saved target. The answer to a Connect that failed says whether the
bridge tries again (`FailedStart`), so the app shows **Reconnecting...** with that answer and not only with the next
Status.

`Driver` ({src}`crates/bridge/src/reconciler/driver.rs`) makes the tries, in the same task as the reconcile, so the two never
start at once, and it does so from the moment the bridge serves, also while the operating system has not yet said whether the
computer has just started. Each try reads the settings as they are then. A try that loses its TUN device counts as failed.

Every look reads the machine's default routes, Hole's own left out, and decides with `net_step`
({src}`crates/bridge/src/reconciler/net_step.rs`), whatever woke it:

| The last try, which failed                                                         | The step                                                                 |
| ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Full tunnel: a default route differs from the one last read, or there is a new one | Start now; the wait after a failure is 5 seconds again                   |
| The wait is over, and the routes are the last read, or could not be read           | Start; the wait after a failure is twice the last one, 5 minutes at most |
| The wait is not over, and the routes are the last read, or could not be read       | Wait                                                                     |

- **What wakes it:** a change of the routes or interfaces that the operating system announces (`NetChanges`,
  {src}`crates/tun-engine/src/net_change.rs`), the end of the wait, and, for a full tunnel, 30 seconds since the last
  look, because macOS does not announce every change.
- **A SOCKS-only connection** reads no routes and only follows the wait.
- **The first read of the routes begins with the first try**, so a change during the try counts as one.
- **Nobody waits longer than 10 seconds for a read of the routes**, which the operating system may never answer.
  `NetworkReader` ({src}`crates/bridge/src/network_reader.rs`) reads on a thread of its own, one read at a time. After 10
  seconds without an answer, whoever waits goes on as if the routes could not be read. `Driver` does not hold the proxy
  meanwhile, and makes the look again if the connection changes before it can act. A first try begins a read and does not
  wait for it.
- **A try that gets as far as the route to the server** first reads the default routes, in the same way, before it changes
  any, and a cancel ends the wait. A later change is one from these, or from the read before if this one has no answer.
- **A person's connection that comes up on a later try is saved as the target**, by the function that saves a first success
  (`ProxyManager::persist_after_start`).
- **A change of the settings** that gives the connection another config is tried at once, and the wait after a failure is 5
  seconds again. It cancels a try that is under way, and the block of the kill switch stays. It does not cancel a person's
  own first Connect or the first try at a start of the bridge, and does nothing to a connection that got a config of its
  own from the command line. New filters do not count, since a running session takes them.
- **A connection that was made** resets the wait only once it has run for 30 seconds and a look finds no cause to make it
  again.
- **A Disconnect ends the tries**, and so does a startup choice that is applied. A Connect is refused with
  `StartError::Reconnecting`. An Unblock saves `Off` and lifts the block, and the tries go on, the next one
  at once; so it is when Lockdown is turned off. A later try that connects is saved as the target if a person's Connect, refused or failed, came after the last Unblock.
- **During an Exit no try begins.** If the Exit fails, the tries go on.

### Making a running connection again

`Driver` looks after a full tunnel that runs in the same way, from the moment it is up. What it compares the machine with is
what the tunnel was built over: the default routes from before the start changed any. It also reads whether a connection to
the server would enter Hole's own tunnel (`Routing::enters_tun`), as it does once the server's own route is gone. It reads
that first: the server's route goes with the default route, and a network that goes in between must not look like a lost
server route.

| The machine now                                                                                               | The step                                                                     |
| ------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| The default routes could not be read                                                                          | Nothing. A connection that was to be made again still is                     |
| The server's address family has no default route                                                              | Nothing, until it has one: the connection stays up and is shown as connected |
| A family leaves by another interface or gateway than the tunnel was built over, or the server's route is gone | Make the connection again                                                    |
| Anything else: a family without a default route has one, another adapter came, Hole changed its own routes    | Nothing                                                                      |

To make it again is to end the session (`SessionEvent::Blipped`) and start one from the same source, with the settings as
they are then. If the selected server was changed since, the new one is used. The saved target stays, and the state is
`reconnecting` from the look that finds the reason, also while the pace or an Exit holds the restart back. With Lockdown
on, a block is in force before the teardown begins ([T18](kill-switch.md#transitions)). A start that fails is [tried again](#trying-a-failed-connection-again).

If the block cannot be put up, the session runs on and is made again by the pace. Until then the diagnostics tell of the
failure. That ends when the connection is made again, or when a look finds nothing to make it again for. Turning Lockdown
off, an Unblock and a change of the settings as above end the wait: each asks the driver for a look
(`Connection::ask_for_a_look`), which counts the requests, so none is taken for an earlier one.

- **The pace** is that of the tries. A network that is another one than at the last look resets it, and the connection is
  made again at once. Without that, the first is at once, and the next ones at least 5, 10, 20 seconds after the one
  before, up to 5 minutes. So a program that keeps deleting the server's route does not cause one restart after another.
  A start that a person asks for begins with a fresh pace.
- **`RestartCause` names what a session is made again for.** A proxy or plugin that has ended is no such cause:
  `ProxyManager::check_health` finds it, and the connection is given up.
- **A SOCKS-only connection** has no routes of its own and is never made again.
- **A Disconnect, an Exit and a Connect** meet a restart as they meet a later try: the first ends it, an Exit holds it back,
  and a Connect is refused with `StartError::Reconnecting`. An Unblock lifts the block, and the connection is still looked
  after. A change of the settings cancels a restart as it does a later try.

### "On system startup" applies once per boot

`boot_session::BootSession` ({src}`crates/bridge/src/boot_session.rs`) decides whether the **On system startup** choice is
due. It is due once each time the computer is turned on, and not over a command (Connect, Disconnect, Unblock or Exit) that
the person gave since.

| The choice is | At a start of the bridge                                                              | At a power-on that the process was kept for |
| ------------- | ------------------------------------------------------------------------------------- | ------------------------------------------- |
| Due           | Applied to the target, which the tunnel then follows                                  | The same                                    |
| Not due       | The tunnel follows the target as it is, as after an update or a crash                 | Nothing                                     |
| Commanded     | Nothing: this process was given a command that stands, and carried it out or will     | Nothing                                     |
| Unknown       | **Always connect** applies. With the other two the tunnel follows the target as it is | The same                                    |

`BootSession::decide` decides, the target is saved, and the power-on that was decided about is then recorded as handled
(`StartupDecision::carried_out`). All of it runs under the cover lock, which orders it with an Unblock. A start that could
not read the settings or save the target, or that an Exit forestalled, records nothing, so the next start finds the choice
still due. If a command stands over the choice, the power-on is recorded all the same.

- **A command is noted in the process when it is taken on, and recorded before it has any effect** (`Lifecycle`,
  {src}`crates/bridge/src/lifecycle.rs`), so a bridge that ends in the middle of one leaves a next one that knows of it. The
  record is written on a blocking thread and with no lock of `Lifecycle` held: a disk that stalls holds up that command, and
  neither Status nor an Unblock. A Connect and an Unblock are noted under a lock of their own, never held over a disk, so
  an update that is writing its marker does not hold up an Unblock. A Connect that is refused is no command.
- **An Unblock does not wait for its record to lift the block**, only to answer. A stop of the bridge waits for the record
  before it gives up the state directory. If the bridge dies between the two, the next one does not know of the Unblock, and
  the choice may apply.
- **`hole bridge install` counts as a command**: an install or a reinstall is no start of the computer. On macOS the
  order is: stop the installed bridge, wait until no bridge runs in the state directory (the install says that it waits),
  record, and only then replace the service's files. If the record fails, the install fails with the reason: a first install has changed
  nothing, and a reinstall loads the old job again. An install that is ended while it waits leaves the old files, so the old
  service starts with the computer.
- **`hole bridge unlock` does not count**: it works only while no bridge runs, and records no command.
- **A command whose record failed still stands in the process it was given to**.
- **A bridge run by hand** (`EveryStart`) applies the choice at each of its starts, unless it was given a command first, and
  records nothing.
- **macOS** keeps the boot that was handled last in `bridge-boot.json` in the state directory, and compares it with
  `kern.bootsessionuuid`. A process lives in one boot, and the kernel always names it, so a command marks the boot as handled.

#### Windows

**Restart** begins a new kernel session. **Shut down** with Fast Startup keeps the session, and can keep the service's
process. So a power-on is known by the newest event 27 of `Kernel-Boot` in the System log that is no resume from
hibernation. The volatile registry key `Boot` under the service's own key, which goes with the kernel's session, holds two
values:

- `HandledPowerOn`: the power-on that was handled last, or that the log had none. An empty log is never another power-on, so
  clearing the log makes nothing due.
- `LastCommand`: the time of the person's last command, and the log's end as it was read in the wake in which the command was
  given: its newest power-on, or its newest event 42 of `Kernel-Power` ("entering sleep") if that is newer. "Shut down" with
  Fast Startup writes one too.

Whether a command came after the newest power-on is told in this order (`stands`,
{src}`crates/bridge/src/boot_session/windows.rs`):

1. It did if it is later than the computer's last wake (`CallNtPowerInformation(LastWakeTime)`), which a power-on with Fast
   Startup also is. This is the only comparison of times. It is needed for a command in whose wake the log was not read. The
   times are interrupt time, which goes on through sleep and hibernation and does not change when the clock is set.
1. It did if the power-on was a **Restart**, which leaves no command from before it.
1. It did if the log's end that was recorded with it is the power-on or a sleep after it.
1. It did not if the log has no sleep after the power-on: the last wake was the power-on.
1. It did if the recorded end is the "Shut down" just before the power-on, which the log ends with while it is late to tell of
   the power-on. It did not if the recorded end is an earlier one.

**If nothing tells, the command stands**, so a guess never overrides a Disconnect. That is so if the computer has slept
since the power-on and the log was not read in the wake of the command, was read there only as the computer shut down, or no
longer has the "Shut down". `windows/order_tests.rs` goes through every order of these events up to a length, and names the
orders that cannot be told.

This relies on Windows behaviour: both events are in the log in the order in which they happened, and event 42 can be read
from the wake on, while event 27 can come later. The last wake and the log are read as one moment: if the computer woke
between the two, both are read again.

The process keeps its first reading of the latest power-on, and the last command it was given
({src}`crates/bridge/src/boot_session/windows/memory.rs`). One function, `decide`, answers from the key and those.

A command is recorded with the log's end if the process has read the log in the same wake. If it has not, as after ordinary
sleep, which the watched event does not tell of, the command has the log read, and is then recorded once more with its end.

- **The log is watched** ({src}`crates/bridge/src/boot_session/windows/log_watch.rs`). The bridge subscribes to event 27,
  reads the log at each delivery, and decides about the choice again if the newest power-on is another one. A subscription that
  fails or breaks off is made again after a minute, without end, and the log is then read for what was missed.
- **A log that cannot be read** makes the choice unknown. If the key has neither value, the kernel's session is new, and the
  choice is due also without the log. The power-on has no name without the log, so nothing is recorded as handled: once the
  log can be read, the choice is due for the power-on it names, unless that one was handled before or a command stands over
  it.
- **A session that has died unnoticed** is ended first. If the choice is to connect, the target and the cover stay for the
  session that replaces it. If it is to be off, the session ends as by a Disconnect.
- **Limit:** where nothing tells, the command stands and that power-on's choice is skipped. `hole bridge install` does not
  read the log, so it is always such a command.
- **Limit:** if the System log is emptied before the process reads a power-on after **Shut down**, the choice is not applied
  for it. **Restart** is not affected: it takes the key with it.

## What is recorded

The state directory is described in [the architecture overview](overview.md). Its default is `default_state_dir` in
{src}`crates/common/src/paths.rs`; the service uses a system location.

| Record                                                                                                    | Holds                                                                                | The replay                                                                                                           | Gone when                                                    |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `bridge-routes.<start>.json`                                                                              | The routes this run installed, and the identity they went in under                   | `routing::recover_routes` deletes the routes in `installed`, and nothing else: [route ownership](route-ownership.md) | Every route is confirmed gone, or the computer has restarted |
| `bridge-plugins.json`                                                                                     | The identity of each running plugin process                                          | `plugin_recovery::reap_recorded_plugins` kills each, by exact identity, and waits for its exit                       | Every record is accounted for                                |
| `bridge-dns.json`                                                                                         | What an older build's crashed run changed on an adapter                              | `dns::recovery::recover_dns_config`, described below                                                                 | Always evaluated once                                        |
| The cover's records                                                                                       | Intent, pf state, the boot-time witness                                              | [Recovery, adoption and the cover lock](kill-switch-recovery.md#what-a-startup-measures-and-reads)                   | Per that page                                                |
| `bridge-boot.json` (macOS), the key `Boot` (Windows; a volatile registry key under the service's own key) | The last power-on whose startup choice was handled; on Windows also the last command | [Whether **On system startup** applies](#on-system-startup-applies-once-per-boot)                                    | Never; the key goes with a **Restart**                       |
| ETW sessions (Windows; no file)                                                                           | The `hole-bridge-etw-<pid>` trace session                                            | `etw_sweep::sweep_sessions_with_prefix`, run when the bridge starts its ETW consumer                                 | Always                                                       |
| `HoleDisabledByHole` (Windows; a registry value under the service's own key)                              | That an uninstall's Disabled start type is in force                                  | [The Disabled service and its record](kill-switch-uninstall.md#the-disabled-service-and-its-record)                  | The service's key goes                                       |

### Routes

Route recovery is driven by the record and by nothing else. A bridge that finds no route record deletes no route:
a bridge that unconditionally deleted the split routes on start would tear down those of another bridge running at the
same time. The record names the start of the computer it is of, and after a restart it is removed and no route deleted
([why, and what counts as a restart](route-ownership.md#a-record-counts-until-the-computer-restarts)). The [checkpointing](route-ownership.md#checkpointing) that keeps the record accurate, and [what a start does over a
route that recovery could not delete](route-ownership.md#a-start-over-a-leftover-route), are in route ownership.

### Plugins

The reap kills every recorded plugin, then waits for them to exit, at most `EXIT_LIMIT` for all of them
({src}`crates/bridge/src/exit_limit.rs`): until its exit a killed plugin can still change the folder it works in. The reap
removes a record only for a plugin it accounted for: one that has exited or is provably gone, or a record this build
cannot read (an earlier release's format, another platform or boot, or an invalid pid), which is dropped without a kill.
A plugin that has not exited in time is logged and keeps its record, and the start goes on. A record the reap
cannot judge keeps the file, and so do a file that is unreadable, from a newer release or corrupt: forgetting a record
could leave a plugin running that holds a server connection and a local port. A file at an obsolete schema is discarded,
which accepts a one-time orphan leak. The same reap runs at bridge start, in session teardown, and in the test harness's
teardown. After updating from 0.6.0, 0.7.0 or 0.7.1 on macOS, a plugin left running by a crashed bridge of that release
keeps running until the Mac restarts.

### DNS

On Windows, DNS egress is confined to the TUN adapter by a firewall filter set held in a process-scoped, dynamic session,
so it has no recovery state: it ends with the process. A sweep still undoes an older build's rewrite of another adapter's
resolvers. For each recorded adapter, and each address family on it separately, `recover_dns_config` restores the prior
setting only if the *live* setting still equals what that build advertised. A family someone else has changed since is
left alone. `bridge-dns.json` is evaluated once: it is deleted if every family settled, and otherwise renamed to
`bridge-dns.superseded.json`, a name the bridge never reads again. The rename never replaces an existing superseded
file: if that name is taken (a second crash, a reinstall, a rollback), the older file keeps it and the newer one is
archived under a numbered name that nothing reads. A superseded file exists because an earlier restore did not fully
succeed, so the newer file's recorded priors may already be Hole's own dead resolver addresses; the older file is closer
to the user's original DNS.

The sweep assumes one bridge reads `bridge-dns.json` at a time, and the single-instance guarantee behind that is not
airtight, so a second reader should be harmless. Two readers cannot write conflicting values, because every write is the
recorded prior, and each reader ends by deleting or superseding the file and treats a file the other already moved as
done. The gate itself is check-then-act: a family's live setting is read and compared, then the prior is written, and
the OS DNS APIs offer no compare-and-set. A change by DHCP, the user or another VPN that lands between the read and the
write is overwritten with the recorded prior, and a second concurrent reader widens that window. This is a known gap
(bindreams/hole#1321).

A confinement held by a bridge that is alive but unreachable has no file-based release. It ends only with its owning
process, and the escape below stops that process.

### ETW sessions

The bridge's session ends in `EtwGuard::drop`. When stopping it does not report success, `stop_session` issues a stop by
name as a backstop, and if that fails too the drop abandons the processing thread rather than risk an unbounded join. A
crashed bridge leaves its session running, so the sweep at the next consumer start stops every session whose name starts
with `hole-bridge-etw-`: by name prefix, not by the dead bridge's process id.

## Records that cannot be read

Every file record above is a `VersionedFile` ([file lock and state files](file-lock.md#state-files)), and each declares a
`Role` ({src}`crates/util/src/versioned_file/role.rs`) that decides what happens to a copy this release cannot read: one
from a newer release, a corrupt one, or one whose read failed. The ETW session is not a file and the
`HoleDisabledByHole` value is a registry value, so neither has a role. The records of what the bridge did to the machine are the
strictest. The route record and `bridge-plugins.json` are `OsRecord`s: an unreadable one is never replaced, removed or
acted on, since it is the only evidence of what the run left behind, and a route record also refuses a connect, [until the
computer restarts](route-ownership.md#a-record-counts-until-the-computer-restarts). The
cover's records have a role of their own. `bridge-dns.json` is a `LegacyRecord`: kept, never
overwritten, and it never blocks a connect. The consequences for the cover's records are in [recovery and
adoption](kill-switch-recovery.md).

## The escape

When in-bridge recovery cannot run, {src}`scripts/network-reset.py` does an equivalent clean-up from outside. It reads both
DNS record names, so the escape survives the rename above. It does not honour the route record: see [route
ownership](route-ownership.md#the-escape).
