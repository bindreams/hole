# The kill switch

The {term}`kill switch` is an operating-system firewall rule that the {term}`bridge` installs and that outlives the
bridge process. The user's view of it is [The kill switch](../../how-it-works/kill-switch.md).

## Summary

- A {term}`cover` is the installed rule: it permits a short list of outgoing connections and blocks every other one. The
  user-facing kill switch is the **standing** cover, installed by `Routing::install_lockdown`.
- It is installed at connect, right after the routes and before DNS is pointed at the tunnel, and only while the
  preference **Lockdown** is on and the connect builds a tunnel (SOCKS-only mode installs none).
- It is deliberately persistent. A crash, a restart or an update of the bridge leaves it in force, and the next bridge
  either adopts it or removes it according to what the user last asked for.
- Three facts drive every decision: the **intent** (the Lockdown preference, a persisted file), the **target** (what the
  user last asked to be connected to, a persisted file) and the **presence** of a cover (measured from the operating
  system, never remembered). Each is a closed type, and each decision is one exhaustive `match` with no wildcard arm.
- A fourth input acts at every bridge start, before anything is decided: the **startup preference** (**On system
  startup**), which is folded into the target.
- What happens to a cover on each event is one table, [Transitions](#transitions), and the other pages link its rows.
- Every mutation of a cover runs under one lock. See [Recovery, adoption and the cover lock](kill-switch-recovery.md).

## Vocabulary

| Term               | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Code                                                                                                                    |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Cover              | The installed rule, held in the bridge by an RAII guard. Dropping the guard removes the rule; `disarm` lets go and leaves it in force.                                                                                                                                                                                                                                                                                                                                                                  | `Routing::Cover`, `CoverGuard` in {src}`crates/tun-engine/src/routing.rs`                                               |
| Standing cover     | The kill switch. Persistent, adopted across a restart, removed by an escape or when the target or the intent says so.                                                                                                                                                                                                                                                                                                                                                                                   | `Routing::install_lockdown`                                                                                             |
| Transient cover    | A bounded block for a connect attempt. No start engages it today ([below](#the-transient-cover)).                                                                                                                                                                                                                                                                                                                                                                                                       | `Routing::install_failclosed_cover`                                                                                     |
| Intent             | The Lockdown preference: `On`, `Off`, `Unset` (no record) or `Unreadable` (a record that cannot be read). Stored in the state directory.                                                                                                                                                                                                                                                                                                                                                                | `Intent` in {src}`crates/tun-engine/src/routing/failclosed/lockdown_state.rs`                                           |
| Target             | What the user last asked for: `Off`, `Connected { source }` (the settings, or a config of its own) or `Unreadable`.                                                                                                                                                                                                                                                                                                                                                                                     | `Target` in {src}`crates/bridge/src/target.rs`                                                                          |
| Startup preference | **On system startup**: `DoNotConnect`, `RestoreLastState` or `AlwaysConnect`. It applies [once each time the computer is turned on](crash-recovery.md#on-system-startup-applies-once-per-boot). It is one of the system-wide settings, in `bridge-settings.json`. `AlwaysConnect` turns an `Off` or `Unreadable` target into `Connected` only when the settings give a server to connect to. Settings that are there and cannot be used hold the start: nothing connects and the target stays as it is. | `StartupBehavior` in {src}`crates/common/src/config.rs`, `resolve_startup_target` in {src}`crates/bridge/src/target.rs` |
| Presence           | What the operating system says about the standing cover; the values are below.                                                                                                                                                                                                                                                                                                                                                                                                                          | `CoverPresence` in {src}`crates/tun-engine/src/routing.rs`                                                              |
| Armed              | The intent reads `On` or `Unreadable`: the Lockdown checkbox is ticked. It says nothing about whether a rule is in force, which is the presence, and it is unrelated to `disarm`.                                                                                                                                                                                                                                                                                                                       | `Intent::reads_armed`                                                                                                   |
| Adopt              | A starting bridge finds a cover it did not install this run and keeps it: it records the claim that Lockdown is on and removes nothing itself. A later step can still release it ([T15 and T16](#transitions)).                                                                                                                                                                                                                                                                                         | `CoverRecovery::Adopt` in {src}`crates/tun-engine/src/routing.rs`                                                       |
| Disarm, kept       | `disarm` consumes the guard and lets go of the rule, which stays in force. A cover left that way is *kept*.                                                                                                                                                                                                                                                                                                                                                                                             | `CoverGuard::disarm`                                                                                                    |
| Session event      | Why a session ended: `GaveUp`, `CutoverRestart`, `ProcessExiting`.                                                                                                                                                                                                                                                                                                                                                                                                                                      | `SessionEvent` in {src}`crates/bridge/src/target.rs`                                                                    |

The intent is `bridge-lockdown.json` and the target is `bridge-target.json`, both in the bridge's state directory. The
two are separate on purpose. The intent is a preference that survives a disconnect; the target says whether a connection
is wanted *now*. A `Connected` target names where the connection's config comes from: the system-wide settings, read again at every
connect, or a config of its own, which the target holds. The bridge must be able to reconnect at boot, before any app
exists, so both files live in the bridge's state directory and depend on no other process. For the `--service` bridge that directory is a system location; a bridge started by hand
keeps it in the invoking user's profile ([overview](overview.md)). An unreadable intent counts as armed for the Lockdown
checkbox and label, and installs no cover at connect ([T1](#transitions)); an unreadable target authorises neither connecting nor
disarming. The tray's **Unblock Network** item follows what may still block, not the intent. When the bridge does not answer,
its last report of no block [holds no more](app-process.md#what-makes-a-report-old), unless Lockdown is known to be off. It also
reads the Lockdown setting while a connect or disconnect is under way: a connect installs the block before it ends, and one of
the app's own keeps the app's one client busy, so no Status reports the block. The item is never greyed, and its request
goes to the bridge on a connection of its own and takes no proxy lock, so a connect or disconnect that hangs does not
hold it up.

The presence values:

| Value           | Meaning                                                                                                                                                                                                                                 | Produced on |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `Live`          | The operating system shows the cover, or a residue of it. On Windows, at least one lockdown filter exists, other than [the permits an older release leaves behind](kill-switch-windows.md#filters-that-an-older-release-does-not-know). | Both        |
| `Recorded`      | The operating system shows no cover, but the bridge's own record of one remains and was never confirmed released. The state after a reboot.                                                                                             | macOS       |
| `Absent`        | The operating system was asked, said no, and no record contradicts it.                                                                                                                                                                  | Both        |
| `Indeterminate` | The operating system answered, but not in a usable way (a filter query denied by its access list).                                                                                                                                      | Windows     |
| `Unreachable`   | The operating system could not be asked (the Base Filtering Engine cannot be reached; `pfctl` did not answer a root bridge and no record exists).                                                                                       | Both        |
| `NotPermitted`  | pf refuses a bridge that is not root, and no record exists. The app is told `Unreachable`.                                                                                                                                              | macOS       |

Only `Absent` means nothing is blocking. `Indeterminate`, `Unreachable` and `NotPermitted` mean the probe could not
answer, and every site that offers an escape resolves them toward "still blocked", except Disconnect on `NotPermitted`
(below). `CoverPresence::is_present` is that rule written once; comparing against a single variant at a call site would
drop the uncertain answers, and a test forbids it.

A bridge that is not root can neither make a cover nor lift one, so on `NotPermitted` its Disconnect answers success. A
block that the installed service left is not mentioned by that Disconnect; Unblock Network and `hole bridge unlock` are
still refused without root.

The presence is measured for the standing cover only. When a release in this run could not confirm
that a transient cover is gone, Status says so in a field of its own, `release_unconfirmed`, until a release confirms it
(`UnreleasedCovers` in {src}`crates/bridge/src/unreleased_covers.rs`). The app offers its ways out when either the presence
or that field says that something may block (`CoverReport::may_block` in {src}`crates/hole/src/state.rs`). The label of the
Lockdown item reads the presence alone, so it still warns when the kill switch is on and not engaged.

## What the cover permits

````{tab-set}
---
sync-group: os
---
```{tab-item} Windows
:sync: windows

The cover is a set of persistent filters in the Windows Filtering Platform, installed in one transaction by
{src}`crates/tun-engine/src/routing/failclosed/windows.rs` under Hole's own provider and sublayer (fixed GUIDs). The
session is not dynamic, because a dynamic session deletes its filters when the process exits.

Outgoing connections (`ALE_AUTH_CONNECT`, IPv4 and IPv6) are permitted when they are:

- to loopback, matched by the loopback flag, by the address range and, for multicast and broadcast, by the interface
  type;
- on the TUN interface, matched by its LUID, which each engage takes from the session's open device and never from a
  record;
- from one of Hole's own programs, matched by file path (App-ID): the bridge's executable, every plugin Hole ships, and
  the {term}`ex-ray` that {term}`galoshes` unpacks;
- to the server's address, with any protocol and from any program.

A block-all filter at the lowest weight catches the rest, and the permits sit at a higher weight in the same sublayer
(`PERMIT_WEIGHT` over `BLOCK_WEIGHT`). Incoming connections are never blocked: the only filters at `RECV_ACCEPT` are
loopback permits, because a loopback connection is authorised on both directions. The block-all pair also has two
boot-time twins for the window before the Base Filtering Engine starts; see [Windows: filters and the boot
window](kill-switch-windows.md).
```
```{tab-item} macOS
:sync: macos

The cover is one self-contained pf ruleset, loaded with `pfctl -f -`, built by `build_lockdown_main_ruleset` in
{src}`crates/tun-engine/src/routing/failclosed/macos.rs`. In order, it:

- sets `block-policy drop`, so a blocked packet is silently dropped;
- exempts loopback twice, with `set skip on lo0` and with explicit `pass` rules;
- carries the host's own `nat` rules forward;
- permits any protocol to the server's address;
- permits TCP and UDP from Hole's own programs, by their user and group: root and the `hole` group;
- permits everything on the TUN interface, by its kernel-assigned `utunN` name;
- blocks all IPv6 that no earlier rule permitted;
- blocks everything else going out, under the label `hole-lockdown`.

pf matches the user and the group of a socket and not its program, so there is no App-ID permit: the bridge runs as
the `hole` group, and the plugins it starts inherit it. Every permit is `no state`. Only outgoing traffic is
blocked. See [macOS: the pf ruleset](kill-switch-macos.md).
```
````

Under both, local network devices are blocked, because nothing permits them. DNS is not a separate permit: the resolvers
Hole advertises are reached through the TUN device, and the TUN permit passes them.

```{dropdown} Behaviours that follow from the permit lists
- **Bypass rules.** A {term}`filter` that sends a destination around the tunnel makes the bridge open a socket on the
  real interface. On Windows that socket is the bridge's own executable, so the App-ID permit lets it out. On macOS it
  is a socket of root and the `hole` group, so the group permit lets TCP and UDP out. pf knows the owner of no other
  protocol, so there a ping that a Bypass rule sends around the tunnel meets the block.
- **The list of programs is the same for every server.** On Windows `OwnGroup::own_programs`
  ({src}`crates/bridge/src/own_group.rs`) names `current_exe()`, the files of all plugins in the bridge's plugin folder
  and the ex-ray that galoshes unpacks, whichever plugin the server uses. A block that a session with one plugin left
  therefore lets a connect or a server test through another plugin out.
- **The bridge's App-ID is `hole.exe`.** The app and every `hole` command run from the same file, so they pass the block
  too ([#1287](https://github.com/bindreams/hole/issues/1287)).
- **The unpacked ex-ray is checked when the block goes up.** If another account can change it, or the check fails, it is
  not permitted and the bridge logs a warning that says so. galoshes with ECH then cannot connect while the block
  stands. A foreground bridge on Windows never permits it, and its log says so once.
- **ECH config fetch.** Neither platform's rule set has an entry for the resolver that {term}`ex-ray` queries for the
  ECH config (`ech-doh`); the permit list above is complete. The ex-ray process makes that fetch. On Windows the App-ID
  permit lets it out, both for the ex-ray that Hole ships and for the one that galoshes unpacks. On macOS the group
  permit does, whichever plugin runs ex-ray.
```

## When a cover goes up

Both the app's Connect and the bridge's boot-time auto-connect call `ProxyManager::start_cancellable`. The standing
cover is engaged inside `acquire`, in this order: the proxy and plugin chain, the TUN device, **the routes**, **the
cover**, then DNS. The routes come first, so between the route install and the cover install traffic already flows into the
TUN device and nothing else is blocked yet. SOCKS-only mode returns from `acquire` before any routing step: it installs
no cover and does not refresh an adopted one.

Around the cover, the start takes these steps:

1. `ProxyManager` calls `standing_cover_expected()`. It is true when the intent is `On`, or when this run found its cover
   live at start, also one it has lifted since. It is false when the intent is `Off`, and once Lockdown was turned off in
   this run. An `Unreadable` intent with no cover found answers no: the start installs nothing, and the tray reads
   `Lockdown: On (warning: not engaged)`.
1. `Routing::install` installs the routes. Traffic now flows into the TUN device.
1. `ProxyManager` reads the intent again, under the cover lock. An `On` or `Off` read there decides, so an Unblock in the
   meantime wins, also when it could not save the `Off`. A record that has become missing or unreadable says nothing new,
   and the intent the start began with stands (`intent_at_install` in {src}`crates/bridge/src/known_lockdown.rs`).
1. `Routing::install_lockdown` installs the cover in the firewall (WFP or pf). The install is
   **fatal**: a failed engage aborts the start, and the session's teardown releases the routes. What a failed start
   does to the cover is T3 to T6 in [Transitions](#transitions).
1. The `Session` holds the cover.
1. `Dns` is applied, when the DNS forwarder is on.

Ticking Lockdown while connected only records the intent. `turn_lockdown_on` installs nothing, so the block arrives at
the next connect ([#1271](https://github.com/bindreams/hole/issues/1271)), or before Hole makes the connection again (T18).

Before a start looks the server up, and after a restart that found a cover, `Routing::admit_own_traffic` brings the
permits for Hole's own programs in that cover up to date. It installs nothing where no cover stands.

Engaging over an adopted cover is safe. The engage deletes every filter whose condition holds a runtime value (the TUN
LUID, the server address, the App-ID paths) inside its own transaction and adds them again, so a stale value from the
previous run cannot survive the engage; the persistent block-all stays in force throughout.

## Transitions

Each row is one event and what it does to a cover. The other pages name a row by its number. Up to four inputs decide a row (the effective intent, the target, the presence and the startup
preference); the row names the ones that matter. Where the platforms differ, the cell says so.

| #       | Event                                                                                                                                                                                                             | What decides it                                                                                                                                                                                                                                                  | The cover afterwards                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **T1**  | A connect that builds a tunnel (the app's Connect, or the boot connect)                                                                                                                                           | `standing_cover_expected()`: the intent is `On`, or this run found its cover live at start and the intent is not `Off`. It is false once Lockdown was turned off in this run, whatever is recorded. `Unreadable` with no such cover answers no                   | Yes: installed after the routes, or re-engaged in place when one is adopted. No: nothing is installed and a cover already in force is left as it is                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| **T2**  | A connect in SOCKS-only mode                                                                                                                                                                                      | Nothing                                                                                                                                                                                                                                                          | Unchanged: none is installed and an adopted one is not refreshed ([#1291](https://github.com/bindreams/hole/issues/1291))                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **T3**  | A connect fails before the install step                                                                                                                                                                           | Nothing                                                                                                                                                                                                                                                          | Unchanged: a cover already in force stays                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **T4**  | The install itself fails                                                                                                                                                                                          | Platform                                                                                                                                                                                                                                                         | Windows: the transaction aborts and an adopted cover stays as it was. macOS: a failed ruleset load restores the host before the install returns, and that also removes an adopted or recorded cover ([#1296](https://github.com/bindreams/hole/issues/1296)), and a failed load of the transient cover's ruleset reloads `/etc/pf.conf` over a still-live prior cover ([#1004](https://github.com/bindreams/hole/issues/1004))                                                                                                                                                                                                                                                                                                                                                |
| **T5**  | Windows only: the install commits and the read-back of the boot-time filters then fails                                                                                                                           | Nothing                                                                                                                                                                                                                                                          | In force with no guard over it, and the connect fails. Ways out: T8, T11 and T12 while the bridge runs, T13 and T14 once the service is stopped, and T16 at the next bridge start when the startup-resolved target is `Off` ([#1292](https://github.com/bindreams/hole/issues/1292))                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| **T6**  | A connect fails after the install, or the bridge is stopped during one                                                                                                                                            | The target (`failed_start_cover_disposition`)                                                                                                                                                                                                                    | `Connected`, as at the connect at system startup and at every [later try](crash-recovery.md#trying-a-failed-connection-again): `cover_step` decides, so it is kept while the intent is `On`. A later try goes by `Connected` whatever the record says (`StartedBy::cover_target`). `Off`, as at a person's first Connect, or `Unreadable`: released, whatever the intent and the presence say, so a first connect that fails leaves the host open. Each try of a connect that [starts again after losing its TUN device](tun-device.md#when-windows-removes-the-adapter) counts as a failed one                                                                                                                                                                               |
| **T7**  | Disconnect, or Exit (the app sends a Stop), while a session is running                                                                                                                                            | The target becomes `Off`                                                                                                                                                                                                                                         | Released, whatever the intent and the presence say, [another bridge's cover included](kill-switch-recovery.md#disclosed-residuals)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| **T8**  | Disconnect, or Exit, with no session running: for example after a failed connect, or when the Disconnect itself ended the connect (T3 or T6 first, then this)                                                     | The target becomes `Off`                                                                                                                                                                                                                                         | Released, as in T7. When the release fails, the presence measured after it decides the answer (`cover_left`): `Live` reports that the network is still blocked. `Recorded`, `Indeterminate` and `Unreachable` report that Hole could not check. `Absent` and `NotPermitted` are a success when only the standing cover failed, and "could not check" when a transient cover failed, since the presence does not measure that one. After any answer but a success the tray keeps offering Disconnect and Unblock Network: after a failed transient release, Status reports `release_unconfirmed`. A success takes both out of the menu at once, except when the presence last read was `Unreachable`: then they stay until the next Status (`CoverPresence::after_disconnect`) |
| **T9**  | The proxy or the plugin dies on its own (`GaveUp`)                                                                                                                                                                | `check_health`, which only the status and metrics handlers call, so it is noticed when the app next polls ([#1285](https://github.com/bindreams/hole/issues/1285)); the handler starts the teardown and answers without waiting for it; the target becomes `Off` | `cover_step` against `Off`: released when the presence is `Live`, `Recorded` or `Indeterminate`, otherwise left. A release takes [another bridge's cover too](kill-switch-recovery.md#disclosed-residuals)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **T10** | An update cutover (`CutoverRestart`), the bridge stopped with no update pending (`ProcessExiting`)                                                                                                                | `cover_step` over the effective intent, the presence and the target, which these events leave as it was ([The decisions](#the-decisions))                                                                                                                        | `Hold` and `Engage` keep it: the guard is disarmed and the filters stay. `Release` removes it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| **T11** | Untick **Lockdown**                                                                                                                                                                                               | Nothing                                                                                                                                                                                                                                                          | Every cover is released, then the intent is recorded `Off`. The target is untouched and a running session stays up                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| **T12** | **Unblock Network**                                                                                                                                                                                               | Nothing                                                                                                                                                                                                                                                          | Every cover is released, then the target and the intent are recorded `Off`. No session is stopped ([#1282](https://github.com/bindreams/hole/issues/1282))                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **T13** | `hole bridge unlock`                                                                                                                                                                                              | No bridge holds the liveness lock of the service's state directory                                                                                                                                                                                               | Every cover is released, then the target and the intent are recorded `Off`. A bridge started by hand is not seen, and its cover is lifted under it on both platforms ([#1290](https://github.com/bindreams/hole/issues/1290))                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| **T14** | `hole bridge release-covers`, and `hole bridge uninstall`                                                                                                                                                         | No bridge holds the liveness lock of the service's directory or of a peer directory                                                                                                                                                                              | Every cover kind is released. A bridge it cannot see has its standing cover removed while its session runs, so that session runs uncovered from that moment until its next connect installs the cover again (T1)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| **T15** | A bridge starts: crash recovery                                                                                                                                                                                   | The intent and the presence (`decide_cover_recovery`, [Recovery](kill-switch-recovery.md#the-decision))                                                                                                                                                          | Intent `Off` with a presence of `Live`, `Recorded` or `Indeterminate`: removed, [another bridge's cover included](kill-switch-recovery.md#disclosed-residuals). Otherwise adopted, or left alone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| **T16** | A bridge starts, or the computer starts and Windows kept the bridge for it: the reconcile. On Windows it can come about a minute late, when the Event Log has to be watched again                                 | The startup preference folded into the target (at the first start in a boot, **Do not connect** makes it `Off`; settings that cannot be used leave it as it is, and nothing connects), the effective intent and the presence, through `cover_step`               | Released, [another bridge's cover included](kill-switch-recovery.md#disclosed-residuals), when `cover_step` answers `Release`: the target is `Off` and the presence is `Live`, `Recorded` or `Indeterminate`, whatever the intent ([#1294](https://github.com/bindreams/hole/issues/1294)); or the target is `Connected` and the effective intent is `Off` or `Unset`. Held when the target is `Unreadable`. Nothing is installed here; the install belongs to T1                                                                                                                                                                                                                                                                                                             |
| **T17** | The host reboots                                                                                                                                                                                                  | Platform                                                                                                                                                                                                                                                         | Windows: the persistent filters return when the Base Filtering Engine starts, and the boot-time filters are meant to cover the time before that; nothing that spans a reboot has been measured ([Windows](kill-switch-windows.md#what-is-measured-and-what-is-not)). macOS: pf is off and the rule is gone; the record stays, so the presence is `Recorded`, and a bridge start alone does not install the rule again ([macOS](kill-switch-macos.md#no-reboot-survival))                                                                                                                                                                                                                                                                                                      |
| **T18** | The bridge makes a running session again because [the network under it changed](crash-recovery.md#making-a-running-connection-again), or replaces a dead one that it finds at a start of the computer (`Blipped`) | `cover_step` over the effective intent, the presence and a `Connected` target, whatever the record says (`SessionEvent::cover_target`)                                                                                                                           | Kept while the intent is `On` or `Unreadable`, and the start that follows installs it again (T1). If the network changed, the intent is `On`, the TUN device is open and no block is confirmed, as after Lockdown was ticked while connected, one is installed before the teardown (`ProxyManager::block_for_a_restart`). It lets out the old session's device, server and programs. If that install fails, the session runs on. A start that fails is T6. With the intent `Off` nothing is installed, and the host is open until the connection is up                                                                                                                                                                                                                        |

While the machine has no default route for the server's address family, no teardown runs and no cover changes.

Three rows read against the purpose of a kill switch: T6 (a person's first connect that fails lifts its block), T12 (Unblock Network does
not disconnect, although its label says it does) and T16 with **Do not connect** (the start of the computer lifts it). They are what
the code does today. Open issues sit behind T12 and T16; T6 is deliberate in the code.

With Lockdown off no row installs a cover, so the host is open between the tries of a connection that is tried again.

Only a connect installs a cover: T1, and T5 where the read-back then fails. A macOS reboot leaves the record without the
rule (T17). Every other row releases the cover or leaves it as it is, as its last column says.

```{raw} html
<div class="diagram-scroll">
```

```{raw} html
---
file: cover-states.svg
---
```

```{raw} html
</div>
```

A session's teardown settles its cover with `teardown_cover_disposition` in {src}`crates/bridge/src/reconciler.rs` (T9
and T10); a Disconnect (T7, T8) releases without asking it. The target is moved first (`target_after`), so the decision
reads the state *after* the event. `GaveUp` and the three events of T10 defer to `cover_step`, and `GaveUp` moves the
target to `Off` first, which makes `cover_step` release a present cover even though the intent is still `On`: the block
does not trap a machine whose connection Hole has abandoned. Whether one plugin crash should count as giving up is not
decided. An `Unreadable` target holds the cover whatever the intent says, because `cover_step` answers `Hold` for it
before it looks at anything else. The intent a teardown or a reconcile uses is `effective_lockdown_intent`
({src}`crates/bridge/src/proxy_manager.rs`), not the file alone: it reads the record through what this run knows
(`KnownLockdown`, {src}`crates/bridge/src/known_lockdown.rs`). A cover found live at start or installed in
this run turns an `Unset` or `Unreadable` intent into `On`, and a recorded `Off` still
wins. Lockdown turned off in this run is `Off`, also over a recorded `On` that could not be replaced.

*Kept* means `disarm`: the guard is consumed and the process lets go of its handle, but the filters stay. The next bridge
finds them (presence `Live`) and adopts them, and then decides again at its own start (T15, T16).

Two cases in T16 are easy to miss. On a measured `Live`, recovery adopts the cover and records the claim, so an `Unset`
intent reads `On` and the reconcile holds it. On macOS, a `Recorded` cover is adopted with no claim, because the
operating system did not confirm it, and on Windows an `Indeterminate` one is not adopted at all; both leave the intent
`Unset`, and with the target `Connected` the reconcile releases the cover with no user action.

## The decisions

`cover_step(intent, presence, target)` is the steady-state decision. `tunnel_step(session_live, target)` is its
counterpart for the session. Neither does I/O.

| Target       | Intent             | Presence                                | `cover_step` |
| ------------ | ------------------ | --------------------------------------- | ------------ |
| `Unreadable` | any                | any                                     | `Hold`       |
| `Off`        | any                | `Live`, `Recorded`, `Indeterminate`     | `Release`    |
| `Off`        | any                | `Absent`, `Unreachable`, `NotPermitted` | `Hold`       |
| `Connected`  | `On`, `Unreadable` | `Recorded`, `Indeterminate`, `Absent`   | `Engage`     |
| `Connected`  | `On`, `Unreadable` | `Live`, `Unreachable`, `NotPermitted`   | `Hold`       |
| `Connected`  | `Off`, `Unset`     | `Live`, `Recorded`, `Indeterminate`     | `Release`    |
| `Connected`  | `Off`, `Unset`     | `Absent`, `Unreachable`, `NotPermitted` | `Hold`       |

`Engage` is acted on only at connect, inside `start_cancellable`; at boot and in a teardown it is treated as `Hold`,
because the TUN device and routes it needs do not exist there. An unset intent is not evidence to arm, so it behaves
like `Off` here; turning an unset intent into `On` over a live cover is recovery's job, not this function's.

Policy keyed to a variant lives on the type, in one exhaustive match, and never at a call site: grouping two variants
because they share a consequence is what once let `ProcessExiting` inherit an answer chosen for a cutover. The sites are `SessionEvent::preserves_death_reason`,
`CoverPresence::is_present`, `StaleKeyPolicy::refuses_a_stale_key` and `Coverage::plan`, and a test for each fails on a
call site that re-derives the rule (`session_event_policy_lives_on_the_type_not_at_call_sites`,
`cover_presence_is_never_compared_against_a_variant`, `stale_key_policy_lives_on_the_type_not_at_call_sites`,
`coverage_policy_lives_on_the_type_not_at_call_sites`).

When a release and a tunnel step happen together, `step_order` puts the tunnel first: egress is never opened while the
tunnel is half-standing. For an engage and a tunnel start it lists the cover first, but the boot driver does nothing for
that step (`Phase::Cover(Engage)` in `reconcile_once`): the real engage runs inside `start_cancellable`, after the routes
([When a cover goes up](#when-a-cover-goes-up)). A boot connect therefore does not have the cover ahead of the tunnel.

## The escapes

Five doors release a cover on demand: T7 and T8, and T11 to T14, in [Transitions](#transitions). They differ in whether the
records move before or after the release.

| Door                                            | Entry                                                    | Runs while a bridge is up?   |
| ----------------------------------------------- | -------------------------------------------------------- | ---------------------------- |
| **Disconnect** (T7, T8)                         | `ProxyManager::disconnect_and_open`                      | Yes, under the proxy lock    |
| Untick **Lockdown** (T11)                       | `handle_lockdown` and `ProxyManager::turn_lockdown_off`  | Yes, under the proxy lock    |
| **Unblock Network** (T12)                       | `handle_unblock` in {src}`crates/bridge/src/ipc.rs`      | Yes, and takes no proxy lock |
| `hole bridge unlock` (T13)                      | `cutover::unlock` in {src}`crates/bridge/src/cutover.rs` | No: refuses                  |
| `hole bridge release-covers`, `uninstall` (T14) | `cutover::release_covers`                                | No: refuses                  |

- **Presence probe.** No door puts one in front of its release. On Windows the deletes are issued by key. On macOS every
  release of the standing cover reads the presence itself, under the cover lock: `Absent` returns `Ok` without touching
  pf, and `Unreachable`, `NotPermitted` or `Indeterminate` is an error that names `sudo pfctl -f /etc/pf.conf`.
- **Order.** Disconnect records the target `Off`, releases after, and leaves the intent as it is. Unblock and untick
  release first and write the records after, so a failed release leaves the intent on and the cover present, with
  Unblock still on the menu. Unblock tries each of its two writes whatever the other did, and reports the first that
  failed. `unlock` does the same, so a full disk does not keep the block up, with one difference: after a failed release
  it still records the target `Off`, so that the next bridge start lifts the cover, unless its startup preference makes it
  connect, and it leaves the intent as it is. `release-covers` records the target `Off` first and
  releases after. `unlock` prints what it could not prove.
- **What Unblock Network takes back.** It names the requests that the app made before it and has no answer for: starts,
  and turning **Lockdown** on. The bridge refuses one that comes later and cancels a start under way, also when the
  release fails. See
  [the order of the clicks](app-process.md#the-order-of-the-clicks).
- **`unlock` is not Unblock Network without the app.** When it succeeds the same two records end up written (target
  `Off`, intent `Off`). The differences: it refuses while a bridge runs; it does not bump
  `unblock_generation`, since no start can be in flight; and a failed release still records the target `Off`, as above.
- **What `unlock` detects.** It takes the liveness lock of the service's state directory only. A bridge started by hand
  keeps its own state directory and is not seen: `unlock` then records `Off` in the service directory and lifts the
  machine-wide cover under that bridge. On Windows it deletes the filters; on macOS it finds the ruleset by its pf label
  and replaces it. `release-covers` probes the peer directories as well ([Uninstall](kill-switch-uninstall.md)).

`unlock` is the way out when no bridge runs, which the tray cannot reach. Its refusal message names only the in-app
action, which cannot work when the app cannot reach the bridge ([#1278](https://github.com/bindreams/hole/issues/1278)).
In that case stop the service first, then run `unlock`:

`````{tab-set}
---
sync-group: os
---
````{tab-item} Windows
:sync: windows

In PowerShell run as administrator:

```powershell
Stop-Service -Name HoleBridge -Force
hole bridge unlock
```
````
````{tab-item} macOS
:sync: macos

```sh
sudo launchctl bootout system/com.hole.bridge
sudo /Applications/Hole.app/Contents/MacOS/hole bridge unlock
```

If `unlock` answers that a bridge is running, wait a moment and run it again.
````
`````

## The release contract

`failclosed::release_all` is the function behind every door in [The escapes](#the-escapes).
It makes five promises, and each exists because a weaker one strands a user.

1. **Unconditional.** The caller asks nothing about presence first, and a clean host returns `Ok`. macOS releases a
   cover by reloading the host's rules, which on a clean host would destroy another program's, so there the call itself
   looks for evidence. For the standing cover that is pf's `hole-lockdown` label or Hole's state file: with the file gone
   (an external wipe of the state directory) the label alone gets the block lifted, through `/etc/pf.conf`, and when pf
   cannot be asked and there is no file the answer is an error. The transient cover's ruleset has no label, so with its
   state file gone it is indistinguishable from a clean host. This is a [disclosed
   residual](kill-switch-recovery.md#disclosed-residuals), and only a cover left by an older bridge can meet it: no
   current start installs the transient cover ([below](#the-transient-cover)).
1. **Total.** It clears both cover kinds. Clearing one would leave a user with no way out.
1. **No short-circuit.** Every clear is attempted before any failure is examined. The only early return is a Windows
   engine-open failure, where nothing could have been issued.
1. **No false success over a detected cover.** `Ok` means every cover the call could detect is cleared. The converse
   does not hold: it may answer `Err` over a host that is in fact open. The asymmetry is deliberate, because a false
   `Err` keeps the escape on the tray menu and the intent armed, while a false `Ok` over a detected cover is the lockout
   the function exists to remove. Promise 1's transient cover with a lost state file is the one `Ok` over a blocked
   host, and it is no violation: the cover left no evidence to detect. `Ok` is also qualified, by the `Clearance` it
   carries ([What `Ok` proves](kill-switch-uninstall.md#what-ok-proves)).
1. **Bookkeeping is best-effort, except the state-file clear.** The macOS `pfctl -X` refcount drop logs a warning on
   failure, and the Windows sublayer and provider deletes discard their codes and log nothing: once the host's rules are
   restored, a refcount that will not drop or an empty container left behind blocks nothing, and a record kept for it
   would fail the same way on every retry. A cover's state-file clear is skipped whenever that cover's restore did not
   confirm, because the file is the cover's only record, and clearing it after an unconfirmed restore would make the
   next call read a clean host while the block persists. After a confirmed restore, a clear that cannot write is that
   cover's error. macOS orders the two so `pfctl -X` never runs while a record names its token
   ([Release](kill-switch-macos.md#release)). A record that could not be read is kept, after its restore, and the answer
   is an error.

Windows keeps no cover state file: the filter set is compiled-in fixed GUIDs, so nothing there can be corrupt or
version-skewed.

## The transient cover

`Routing::install_failclosed_cover` blocks everything except loopback and the server, with an optional permit for the
ECH-config resolver on TCP port 443. `ProxyManager` can hold one for a "covered" start, which `Coverage::plan` in
{src}`crates/bridge/src/coverage.rs` decides. But nothing in production constructs `Coverage::Covered`: the IPC start
handler always passes `Uncovered`, and the boot reconcile starts uncovered on purpose, so a failed boot connect installs
no transient cover ([#1270](https://github.com/bindreams/hole/issues/1270)). The host stays reachable unless a standing
cover is in force: one that was there already, or with Lockdown on the one that the failed start installed (T6). The tray's "Blocked -
connect failed" state depends on a held transient cover, and so cannot be reached.

What is still live is the sweep. `recover_routes` removes a transient cover left behind by an older bridge on every
start, and `release_all` clears both cover
kinds. The transient code, its resolver permit and the retry repair around it remain in the tree; their detail is in the module docs of {src}`crates/bridge/src/proxy_manager.rs` and
{src}`crates/tun-engine/src/routing/failclosed.rs`.

```{dropdown} Residuals of the dormant transient cover
- **The repair has a gap.** A resolver drift releases the held cover and engages a corrected one. Windows' engage is
  delete-then-add, and on macOS the release reloads `/etc/pf.conf`, so the host is briefly open between the two; if both
  the corrected engage and the compensating restore fail, the attempt runs uncovered
  ([#758](https://github.com/bindreams/hole/issues/758)).
- **A crash then a downgrade leaves permits behind.** The resolver permit added filters to `FILTER_GUIDS` in
  {src}`crates/tun-engine/src/routing/failclosed/windows.rs`, so an older build's recovery sweep does not know them. They
  are permits, never blocks, and a later build that knows the GUIDs deletes them
  ([#754](https://github.com/bindreams/hole/issues/754)).
- **An operator's own `ech-doh` is never permitted.** Hole did not author that address, so under a transient cover it
  stalls to ex-ray's client timeout, and `start_cancellable` logs a warning naming it.
- **The standing cover has no resolver permit at all**, which is the same gap as the ECH note above.
- **The ECH-config reachability gate.** The resolver permit must not widen for a fetch that cannot happen.
  `ech_fetch_is_reachable` and `ex_ray_fatal_config_error` in {src}`crates/bridge/src/proxy/plugin.rs` model ex-ray's own
  decision, reading the plugin options as ex-ray's parser does and mirroring every config error an option can make it
  exit on, in ex-ray's own evaluation order; the code names the Go function each check mirrors, and a test pins each
  literal against the vendored source. The `remoteAddr`, `remotePort`, `localAddr` and `localPort` options never reach
  the gate: `AdmittedPlugin::new` refuses them. So the address ex-ray dials is the server's IP, and a `host` that
  leaves no server name leaves no domain to look ECH up for. Three things are deliberately not modelled:
  - `loglevel`. ex-ray rejects an empty or unknown one, but `inject_plugin_directives` always strips the operator's and
    appends its own, so no operator value reaches ex-ray. Modelling it on the pre-injection options would report a
    fatal config that starts fine, the opposite of the over-permit risk the gate closes.
  - The content of `cert`/`certRaw`/`key`. Checking that the pair is a readable X509 pair needs file I/O, which this
    pure gate does not do; only their presence without TLS is checked.
  - Whether a `server`-mode listener fetches the ECH config at all. The gate reads it as it reads a client; settling it
    needs tracing the server listener's construction. Hole never spawns ex-ray as a server, so only an operator who
    writes `server` into their own `plugin_opts` reaches it.
```

## Where the limits are today

Each of these is the code's present behaviour. Where an issue is open, the behaviour is under question. Behaviours that
are transitions are rows of [Transitions](#transitions), and the rows that read against the purpose of a kill switch are
named under that table.

```{dropdown} Behaviours of the kill switch outside the table
- Lockdown ticked while connected blocks nothing until the next connect ([#1271](https://github.com/bindreams/hole/issues/1271)).
- On macOS, a bridge that could not take the `hole` group (there is no such group, or the bridge is not root) loads a
  ruleset without the group permit and warns in `bridge.log`. Under a block that is already up it loads nothing before
  its lookup, and the rules in force still name the last server: it reaches only that address, so it cannot look up a
  server given by name. It asks for the group again at a start under the kill switch and when `hole bridge grant-access`
  runs.
- On macOS, a failed load of the transient cover's ruleset over a still-live prior cover reloads `/etc/pf.conf` and so
  reopens the host that cover was blocking; `engage` cannot tell a first engage from a transition, so its warning is
  worded as a possibility ([#1004](https://github.com/bindreams/hole/issues/1004)).
- On macOS, the lockdown ruleset permits the TUN by `utunN` name and the kernel reuses those names, so a crashed
  bridge's stale permit can be inherited by another interface of the same name, and nothing reclaims it
  ([#1315](https://github.com/bindreams/hole/issues/1315)).
- Two bridges with different state directories can run at once, and the standing cover is machine-wide (fixed filter GUIDs
  on Windows, one pf ruleset on macOS), so one can lift or overwrite the other's cover. On macOS the tray of the bridge
  that lost its cover does not show the loss ([Disclosed residuals](kill-switch-recovery.md#disclosed-residuals),
  [#878](https://github.com/bindreams/hole/issues/878)).
```

## Related pages

- [Recovery, adoption and the cover lock](kill-switch-recovery.md): what the bridge does at startup, and what keeps two
  mutations of a cover from overlapping.
- [Windows: filters and the boot window](kill-switch-windows.md) and [macOS: the pf ruleset](kill-switch-macos.md).
- [Uninstall and the service](kill-switch-uninstall.md): how the uninstaller avoids leaving a machine blocked.
