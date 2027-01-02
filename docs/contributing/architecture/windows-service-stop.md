# Windows service stop reporting

When Windows stops the {term}`bridge` service, the Service Control Manager (SCM) waits for the service to report that it
has stopped. A bridge that is stuck mid-teardown looks the same as one that is slow, unless it says where it is. So the
service reports its progress through a stop, and a hang points at a step. The uninstall's side of the same stop, waiting
it out, is under [the Windows service stop](kill-switch-uninstall.md#the-windows-service-stop). Only Windows CI
exercises the SCM side.

## Phases and checkpoints

`run_service` ({src}`crates/bridge/src/platform/windows.rs`) reports `SERVICE_STOP_PENDING` with one checkpoint per teardown
phase, and `Stopped` only after the last. The phases are the variants of `StopPhase`
({src}`crates/bridge/src/service_stop.rs`). Their declaration order is teardown order, and a phase's checkpoint is its position,
counting from 1 because checkpoint 0 means "no pending operation".

A phase is entered when the previous one has finished, and names the work *about to run*, so a checkpoint that stops moving
identifies the step that is stuck.

| Phase             | The work it announces                                                            |
| ----------------- | -------------------------------------------------------------------------------- |
| `StopRequested`   | Leave the current wait, close the socket, finish settings changes and records    |
| `AcquireProxy`    | Wait for the proxy: for the work that has it to end, and for its lock            |
| `PersistTarget`   | Record the session event in the target file                                      |
| `RestoreDns`      | Restore the operating system's DNS configuration                                 |
| `TearDownSplits`  | Delete the split routes, while the TUN device is still open                      |
| `StopEngine`      | Shut down the TUN dispatcher: close the device, cancel the connection handlers   |
| `ReapPlugins`     | Reap the plugin processes                                                        |
| `StopProxy`       | Stop the Shadowsocks task                                                        |
| `TearDownBypass`  | Delete the server bypass route, now that the proxy dials the server no more      |
| `SettleCover`     | Release the covers (the transient cover of a pending start, or the standing one) |
| `EndUpdate`       | Wait for an update to finish the step it is in, and end                          |
| `CloseEtw`        | Close the ETW consumer                                                           |
| `DropResources`   | Drop the proxy manager, then the shutdown token and the liveness lock            |
| `ShutdownRuntime` | Shut down the tokio runtime, which joins outstanding blocking tasks              |

The proxy-side phases are entered by `ProxyManager::stop_with_progress`, each just before the work it names, and only when
that work exists in the session: a SOCKS-only start has no TUN engine, a start with no plugin has no plugin chain, and a
bridge whose ETW consumer did not start has no `CloseEtw`. `EndUpdate` is entered only when an update is under way.
A path that fails before teardown, such as a failed bind, skips every phase between the stop report and `ShutdownRuntime`, `AcquireProxy` and `DropResources` included.

The order of a stop is the same on every platform (`serve_until_shutdown`, {src}`crates/bridge/src/foreground.rs`):

1. The socket is closed, so a new client gets an error and does not wait. Its file stays until the next bind replaces it or
   an uninstall removes it.
1. Every settings change under way is stored or refused, and the record of every Unblock is written or has failed.
1. Every request that has the proxy, or waits for it, runs to its end (`DetachedWork`,
   {src}`crates/bridge/src/detached.rs`). The stop has cancelled every start, so a start under way tears down
   what it set up. All of that is one phase, `AcquireProxy`, whose wait hint covers a whole teardown. Only a Disconnect
   reports its phases as it enters them; the stop's own teardown then finds no session, and the phases it enters again are
   not reported a second time.
1. Every refresh of the socket's access list, and the change to the firewall rules that follows it, is done. It has no
   phase of its own.
1. The proxy is stopped, which puts the routes and DNS back.
1. An update is waited for. It checks for the stop between its steps, between the chunks of its payload's copy, and before
   launching its cutover, then removes its staged files and marker, so the stop waits only for the current step. An update
   that has launched its cutover is not ended.

Each phase has a wait hint (`StopPhase::wait_hint`). It is advisory: the SCM or a service control program *may* treat a
checkpoint stuck past it as a failed stop, so the hints err long.

## Who reports

The first report is made by the control handler the moment the Stop or Shutdown control arrives, before the main task is
signalled. A stop that lands during a startup `await` therefore does not read as `Running`. After that, every report is made
when the previous phase finishes. **Nothing reports on a timer**: a wedged phase freezes the checkpoint, and that frozen value
is the signal, visible to `sc queryex` and to the `NotifyServiceStatusChange` waiters of the cutover and the uninstall.

The control handler and the main task both enter phases, so `StopProgress` serialises the reports and drops an entry that
would not advance the checkpoint. A status report is the only thing done under its lock.

## Logging

Each phase entered is logged at info (`service stop phase`, with its checkpoint) to `bridge.log`. The control handler does no
log I/O of its own: the SCM gives the handler a bounded time, and the file appender can apply back-pressure, so a log write
there could fail the caller's `ControlService`. The shutdown forwarder task logs the first phase's hand-off the moment it wakes
from the shutdown signal, so a stop that wedges before the first entry still leaves a line. The handler also catches a
panicking report, because it runs inside the service's `extern "system"` entry point and an unwinding panic there aborts the
process; a panic still passes through the process-wide panic hook first.

A Stop control that lands after the last entry (`ShutdownRuntime`) is not logged. When an `msiexec` run times out, the CI
diagnostics print `sc queryex HoleBridge` and these log lines ({src}`.github/scripts/invoke-msiexec-bounded.ps1`).
