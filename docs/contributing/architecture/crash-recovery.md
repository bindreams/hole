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

- **It learns the boot first.** The connect waits until the system has said
  [which boot this is](#on-system-startup-applies-once-per-boot), and does not hold the proxy lock meanwhile. The Windows
  Event Log may never answer: then nothing connects by itself, and every command still works.
- **A command given before it decides stands.** It then connects nothing and only records the boot.
- **A Start that comes later waits for it.** If the connect succeeded, the answer is "already running". The session is then
  saved as the target again, since an Unblock during the connect has saved `Off`.
- **Disconnect ends it.** Its token comes from the same `Lifecycle` as that of any other start, so a Disconnect, an
  Exit and the bridge's stop cancel it. They wait for a step that cannot be interrupted, such as a route command
  ([cancellation](cancellation.md)).
- **Unblock Network is answered at once**, since it takes no proxy lock. The connect goes on
  ([the order of clicks](app-process.md#the-order-of-connect-lockdown-and-unblock)), but it installs no cover after an
  Unblock.
- **Status, Metrics and Diagnostics are answered at once.** They take no proxy lock either
  ([what Status answers from](overview.md#what-status-answers-from)), so the app shows "Connecting..." and offers
  Disconnect and, with Lockdown on, Unblock Network.

### "On system startup" applies once per boot

`boot_session::BootSession` ({src}`crates/bridge/src/boot_session.rs`) tells the first start of a bridge in a boot of the
computer from a later one. The first applies the **On system startup** choice to the target. A later one, after an update, a
crash or a restart of the service, follows the target as it is.

| This start          | The choice                                                          |
| ------------------- | ------------------------------------------------------------------- |
| The boot's first    | Applied                                                             |
| A later one         | Not applied                                                         |
| Unknown which it is | **Always connect** applies. The other two leave the target as it is |

The boot is recorded once the choice is saved in the target. A start that could not read the settings or save the target
records nothing, so the next start applies the choice. A command in between (Connect, Disconnect, Unblock or Exit) records
the boot as well: `Lifecycle` ({src}`crates/bridge/src/lifecycle.rs`) notes each one and decides whether it is newer than a
start.

- **`hole bridge install` records the boot** before the service can start: an install or a reinstall is no start of the
  computer.
- **A bridge run by hand** (`EveryStart`) applies the choice at each of its starts and records nothing.
- **Windows** keeps the record in a volatile registry key, `Boot`, under the service's own key. **Restart** drops the key.
  **Shut down** with Fast Startup keeps it, so the key also names the boot: the newest event 27 of `Kernel-Boot` in the
  System log that is no resume from hibernation. A log without one is recorded as that. Only if the log cannot be read is the
  start unknown.
- **Windows can also keep the service's process** over **Shut down**. The bridge subscribes to event 27, and
  `reconcile_system_startup` then applies the choice to the bridge that runs. A session that has died unnoticed is torn down
  first. A subscription that fails or breaks off is made again, and the newest event is then read for a start that was missed.
- **A command given since the computer started stands.** The event's time does not tell, as the clock may have been set. The
  time asleep does: interrupt time less unbiased interrupt time, which grows over a shutdown with Fast Startup and not while
  the computer runs. It also grows with each sleep, so a command counts as older than the start if the computer slept between
  the command and the event's delivery. The log delivers within about two seconds, so that takes a log that failed.
- **macOS** keeps the record in `bridge-boot.json` in the state directory, and compares it with `kern.bootsessionuuid`.

## What is recorded

The state directory is described in [the architecture overview](overview.md). Its default is `default_state_dir` in
{src}`crates/common/src/paths.rs`; the service uses a system location.

| Record                                                                                                    | Holds                                                              | The replay                                                                                                           | Gone when                              |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| `bridge-routes.json`                                                                                      | The routes this run installed, and the identity they went in under | `routing::recover_routes` deletes the routes in `installed`, and nothing else: [route ownership](route-ownership.md) | Every route is confirmed gone          |
| `bridge-plugins.json`                                                                                     | The identity of each running plugin process                        | `plugin_recovery::reap_recorded_plugins` kills each, by exact identity, and waits for its exit                       | Every record is accounted for          |
| `bridge-dns.json`                                                                                         | What an older build's crashed run changed on an adapter            | `dns::recovery::recover_dns_config`, described below                                                                 | Always evaluated once                  |
| The cover's records                                                                                       | Intent, pf state, the boot-time witness                            | [Recovery, adoption and the cover lock](kill-switch-recovery.md#what-a-startup-measures-and-reads)                   | Per that page                          |
| `bridge-boot.json` (macOS), the key `Boot` (Windows; a volatile registry key under the service's own key) | The last boot a bridge started in                                  | [Whether **On system startup** applies](#on-system-startup-applies-once-per-boot)                                    | Never; the key goes with a **Restart** |
| ETW sessions (Windows; no file)                                                                           | The `hole-bridge-etw-<pid>` trace session                          | `etw_sweep::sweep_sessions_with_prefix`, run when the bridge starts its ETW consumer                                 | Always                                 |
| `HoleDisabledByHole` (Windows; a registry value under the service's own key)                              | That an uninstall's Disabled start type is in force                | [The Disabled service and its record](kill-switch-uninstall.md#the-disabled-service-and-its-record)                  | The service's key goes                 |

### Routes

Route recovery is driven by the record and by nothing else. A bridge that finds no `bridge-routes.json` deletes no route:
a bridge that unconditionally deleted the split routes on start would tear down those of another bridge running at the
same time. The checkpointing that keeps the record accurate, and what recovery does with a group it cannot clear, are in
[route ownership](route-ownership.md#checkpointing).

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
strictest. `bridge-routes.json` and `bridge-plugins.json` are `OsRecord`s: an unreadable one is never replaced, removed or
acted on, since it is the only evidence of what the run left behind, and a route record also refuses a connect. The
cover's records have a role of their own. `bridge-dns.json` is a `LegacyRecord`: kept, never
overwritten, and it never blocks a connect. The consequences for the cover's records are in [recovery and
adoption](kill-switch-recovery.md).

## The escape

When in-bridge recovery cannot run, {src}`scripts/network-reset.py` does an equivalent clean-up from outside. It reads both
DNS record names, so the escape survives the rename above. It does not honour the route record: see [route
ownership](route-ownership.md#the-escape).
