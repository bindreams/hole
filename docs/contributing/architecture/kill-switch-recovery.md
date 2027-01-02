# Recovery, adoption and the cover lock

The standing cover outlives the process that installed it, so a new bridge starts into a host that may already be
blocked, and nothing in memory says whether that is wanted. At startup the bridge measures what is there and decides
whether to keep it; a cover it keeps leaves a claim in the process, and one lock serialises every change to a cover. The
terms are defined in [the kill switch](kill-switch.md#vocabulary).

## What a startup measures and reads

`boot::recover_then_reconcile` runs once, after the IPC socket is bound. It has two steps, in this order (the plugin reap
has already killed every plugin process the state directory records). The bridge serves while the second drives its result:

1. `route_recovery::recover_and_record` calls `recover_routes`: crash recovery of routes, then the cover decision below.
   Over a cover it adopts and finds `Live`, it then lets Hole's own programs through the block, which on macOS can
   [change the rules in force](kill-switch-macos.md#what-a-macos-restart-under-the-cover-has-to-do). It tries once and
   only logs a failure, because the bridge answers an Unblock only after this.
1. `plan_reconcile` folds the startup preference (**On system startup**) into the persisted target, if it is
   [due](crash-recovery.md#on-system-startup-applies-once-per-boot), then `reconcile_once` drives the
   result ([the kill switch](kill-switch.md#the-decisions)). The cover step of that pass releases or holds; the cover's
   engage is not done here but inside the connect it starts, after the routes.

The cover decision reads two things. The **intent** comes from `bridge-lockdown.json`. The **presence** is measured:

- **Windows** asks `FwpmFilterGetByKey0` about the boot-time twins and every lockdown filter key that each release since 0.3.0
  deletes. A permit under [a newer key](kill-switch-windows.md#filters-that-an-older-release-does-not-know) proves
  nothing: an older release leaves it behind when it lifts the cover. `Live` means *at least one* is found, because a
  sweep that was interrupted midway leaves a partial cover, and probing a single filter would call it `Absent` for ever.
- **macOS** reads the rule label `hole-lockdown` back out of `pfctl -s labels`. A listing that has the label shows the
  cover, even if it then failed or broke off. Any other listing that failed or broke off is no answer: "could not be
  asked" (`Unreachable`) in a root bridge, "pf refuses this process" (`NotPermitted`) in any other. When the label is
  not seen, whatever the reason, a record `bridge-lockdown-pf.json` makes the answer `Recorded`. That is the ordinary
  state after a reboot, with pf off, the label gone and the record kept.

The cover's records, all in the bridge's state directory:

- `bridge-lockdown.json`: the intent.
- `bridge-lockdown-pf.json` (macOS): the standing cover's pf enable token and the host's pre-cover rules. It is the record
  behind `Recorded`.
- `bridge-boottime.json` (Windows): the boot-time witness ([Windows](kill-switch-windows.md#the-witness)).
- `bridge-failclosed.json` (macOS): the transient cover's pf token, which the transient sweep below replays.

An unreadable record is not treated as absent; the details are under [Disclosed residuals](#disclosed-residuals).

Windows can produce `Live`, `Absent`, `Indeterminate` and `Unreachable`; macOS produces `Live`, `Recorded`, `Absent`,
`Unreachable` and `NotPermitted` (each value is defined under [Vocabulary](kill-switch.md#vocabulary)). The facade is {src}`crates/tun-engine/src/routing/failclosed.rs` (`lockdown_cover_presence`).

## The decision

`decide_cover_recovery(intent, presence)` in {src}`crates/tun-engine/src/routing.rs` is a pure function over the two
axes. Four rules produce it:

1. `Absent`, `Unreachable` and `NotPermitted` always give `Noop`. If there is no cover on Windows, the start then deletes
   [the permits that an older release left](kill-switch-windows.md#filters-that-an-older-release-does-not-know).
1. `Sweep` needs intent `Off` and a presence of `Live`, `Recorded` or `Indeterminate`. It is the only recovery action
   that removes the cover.
1. `Adopt` needs one of those presences and an intent of `On`, `Unreadable` or `Unset`; `Unset` additionally needs
   positive evidence (`Live` or `Recorded`), because no record plus an unusable answer is no evidence in either direction.
1. The intent file is repaired to `enabled: true` only for `Unset` over `Live`, and never over `Unreadable`: that record
   already reads armed and may hold the user's `Off`, which a write would turn into `On`.

| Intent       | `Live`               | `Recorded` | `Indeterminate` | `Absent` / `Unreachable` / `NotPermitted` |
| ------------ | -------------------- | ---------- | --------------- | ----------------------------------------- |
| `On`         | Adopt                | Adopt      | Adopt           | Noop                                      |
| `Off`        | Sweep                | Sweep      | Sweep           | Noop                                      |
| `Unset`      | Adopt, repair intent | Adopt      | Noop            | Noop                                      |
| `Unreadable` | Adopt                | Adopt      | Adopt           | Noop                                      |

A sweep of the *transient* cover (`recover_cover`) runs after this, unconditionally and outside every presence branch,
and is told whether the standing cover is being adopted so that macOS skips the `/etc/pf.conf` reload that would wipe it.
It exists for the leftovers of an older bridge. Startup therefore always touches the transient cover's objects. This
step removes the standing cover only on an explicit recorded `Off`; an adopt leaves it in place apart from the one Windows
delete of its TUN permit, below. An adopted cover is not safe yet: the reconcile that follows can release it, on a
target of `Off` and on an `Unset` intent as well (T16 in [Transitions](kill-switch.md#transitions)).

## What Adopt does

Adopt keeps the host blocked across the restart, until the reconcile after it decides otherwise, and it deliberately does
almost nothing itself. It never disengages the cover,
on either platform. It records the claim *Lockdown is on, because its cover was found up at start*
(`KnownLockdown::SeenOn`), and it does that only for a *measured* `Live`, since `Adopt` also covers
`Recorded` and `Indeterminate`, which the operating system did not confirm.

- **The server permit is refreshed by the next connect, not by recovery.** It names the previous run's server.
  Deleting it at recovery time would let a second bridge started with a fresh state directory delete a *running* first
  bridge's server permit while the block-all stayed in force, so the refresh lives inside `engage_lockdown`'s own
  transaction. Until the next connect, the adopted cover keeps a stale server permit. Hole's own
  programs get out in that window, on Windows by the App-ID permit and on macOS by the group permit. The bridge brings
  that permit up to date as soon as it has adopted the cover, since an older release's cover names fewer programs or none
  ([Windows](kill-switch-windows.md#programs-that-the-cover-permits),
  [macOS](kill-switch-macos.md#what-a-macos-restart-under-the-cover-has-to-do)).
- **The TUN permit is deleted, Windows only.** `delete_tun_permit` removes it, and the next connect adds it again. It
  names the adapter by its `NET_LUID`, a type and an index, and NDIS can hand a freed index to an unrelated wintun
  adapter, whose traffic the stale permit would then let through. Recovery does not ask whether a bridge
  holds the adapter, so it can delete the permit of a second bridge that is running
  ([Disclosed residuals](#disclosed-residuals)). macOS deletes nothing. Its permit names the interface, and the kernel
  reuses `utunN` names, so a stale permit can be inherited by another interface of the same name
  ([Disclosed residuals](#disclosed-residuals)).
- **The claim is about Lockdown, not about a cover.** Whether a cover is up is only ever measured. The claim stands in
  for `bridge-lockdown.json` while that file has no record or cannot be read, and `promote_adopted_claim` writes the
  file (over `Unset` only) the moment a start honours the claim with a real `install_lockdown`. The claim ends with the
  bridge process.
- **Lifting a cover does not clear the claim.** A Disconnect, a dead session and the boot reconcile release the cover and
  leave Lockdown on, so the next connect installs it again. Only turning Lockdown off (`turn_lockdown_off`, or
  `handle_unblock` for Unblock Network) clears the claim, once its release is confirmed. It then records
  `KnownLockdown::TurnedOff`, which holds for the rest of the run also when the `Off` could not be saved; turning Lockdown
  on again returns the decision to the record. `lockdown_enabled` and `standing_cover_expected` read this value together
  with the intent, and an explicit recorded `Off` wins over the claim.

`effective_lockdown_intent` is the same fold (`KnownLockdown::over`) for the reconcile.

## The cover lock

Every mutation of a cover inside the bridge runs under one lock per state directory, `CoverLock` in
{src}`crates/tun-engine/src/routing/failclosed/cover_lock.rs`, whose module doc is the reference. In short:

- **What it excludes.** An engage, a guard's release or drop, a sweep and crash recovery. A decision that reads cover
  state is made from a read taken *inside* the section that acts on it. Mutators take `&CoverLock` and readers take a
  path, so a mutation without the lock does not compile.
- **One directory, one owner.** The state directory and the owner of its files are read from `Routing::state_dir()` and
  `Routing::owner()` only, so a handler's records and its cover lock cannot name different directories.
- **Order.** `state.proxy`, then the cover lock, then the record files' own locks. The lock is `!Send` and `!Sync`, so no
  future holds it across an `.await`. The tray's Unblock takes the cover lock and not the proxy lock.
- **Stamps.** A guard keeps the stamp of its install and deletes only while it is current; a sweep outdates the stamps of
  the kinds it released. A guard that outlived its cover therefore deletes nothing (Windows keys are fixed and a macOS cover
  owns one pf token).
- **Drop rule.** A guard's `Drop` is the only code that deletes. On a thread that already holds the lock it deletes under
  the held one, and otherwise it acquires.
- **In-process only.** `unlock`, the uninstall and the cutover run with no live bridge, so nothing out of process writes a
  cover record while a bridge runs, and the lock does not try to exclude it.

The cost is disclosed in code and not hidden: an Unblock waits for an engage in flight, and a start that begins during
an Unblock waits and then reads `Off`. A start that the Unblock names is cancelled. Two guards cover any other start that
was already running when an Unblock committed.
The standing install asks again under the cover lock, from the record and from `KnownLockdown`, and an Unblock makes it
install nothing (`install_standing_cover`), also one that could not save its `Off`. A record that was lost since the
start began does not: the start's own answer stands, and with the install the run takes over the claim
(`KnownLockdown::SeenOn`), so that a later connect blocks again, for its own server. `unblock_generation` is read by the
handler before the proxy lock and compared under the cover lock when the start writes its records
(`persist_after_start`), so such a start does not write a `Connected` target over the
Unblock's `Off`. For a later try, it is the count when a person last asked for the connection:
when their first start failed, or at a Connect refused since. The same counter gates the transient cover's engage, which no production start reaches.

## Who owns a cover

Whether a cover exists is a measurement, `Routing::lockdown_cover_presence`, and not an answer derived from session state.
A model that derived it from the session could not see a cover stranded by an unclean exit or adopted at startup, since
those facts are about the host and not about anything a live process remembers. `Posture` in `ProxyManager` still tracks
whether the manager is idle, holds a pending start or holds a session, because teardown ordering needs it, but no site
derives cover state from it. Two structural tests hold this: `no_bridge_source_derives_cover_state_from_a_session`
counts reads of the session's cover field, and `cover_release_has_the_known_sanctioned_caller_set` lists every caller of
the unconditional cover release (`release_all_covers` and the free `release_all` behind it). Inside the bridge those are
`handle_unblock`, `turn_lockdown_off`, `ProxyManager::release_covers` and `reconcile_once`, all through
`UnreleasedCovers::release_all`, which remembers the kinds it could not confirm. Outside it they are `cutover::unlock` and
`cutover::release_covers`.

## Disclosed residuals

- **A second bridge on the same machine can lift the first one's block.** Another elevated bridge with its own state
  directory, such as a dev bridge beside an installed Hole, shares the cover with the first one: Windows uses
  compile-time filter GUIDs, macOS uses one pf ruleset, and the presence probe answers "is *a* Hole cover present",
  never "is it mine". It lifts it, for example, when it starts with its target `Off`, which a new state directory has
  (T16 in [Transitions](kill-switch.md#transitions)), when it starts with Lockdown off (T15), when it is disconnected
  while its session runs, whatever its own Lockdown setting (T7), and when its proxy or plugin dies (T9). A lifted block
  stays lifted until the first bridge connects again with Lockdown on: disconnect it, then connect. On Windows its tray
  reads `Lockdown: On (warning: not engaged)`. On macOS its tray still reads `Lockdown: On`, because the first bridge's
  own record makes the presence `Recorded`. A connect in the second bridge that installs a cover (T1) replaces the first
  one's permits, which leaves the first one's tunnel without traffic. On Windows, a second bridge that adopts the
  cover deletes the first one's TUN permit. Where it then neither releases the cover nor installs one (its connect
  fails before the install or is SOCKS-only, or its target cannot be read), the first one's tunnel carries no traffic,
  and nothing leaks: disconnect the first one, then connect. Telling the covers apart needs a per-install cover identity
  ([#878](https://github.com/bindreams/hole/issues/878)); not letting two bridges run at once is
  [#939](https://github.com/bindreams/hole/issues/939).
- **Windows: the TUN permit outlives its adapter.** The traffic of another program's adapter that is given the same
  LUID passes the block: after a crash until the next start of the bridge, at boot between the firewall's start and the
  bridge's, and while the bridge is stopped or reconnecting with the block kept. It also outlives a start that could not
  ask the firewall or whose delete failed. The traffic reaches the program that owns the adapter, on this computer. That
  program's own connection out is blocked, so nothing reaches the internet.
- **macOS: the TUN permit outlives its interface.** The traffic of another program's `utun` interface that is given the
  same name passes the block until the next connect loads the rules again or the block is lifted
  ([#1315](https://github.com/bindreams/hole/issues/1315)). It reaches that program, on this computer. The program's own
  connection out is blocked, so nothing reaches the internet.
- **`Unset` over `Unreachable` adopts nothing.** The routes in are the Base Filtering Engine not running or an RPC
  failure. Unblock is still offered, because `Unreachable` counts as present. What is left unset is the claim: the
  Lockdown checkbox reads unchecked and `standing_cover_expected` answers no, so a connect before the next start installs
  no cover, and if one is in force it blocks the new TUN, which names a different interface (connected, with no traffic). The next
  start, once BFE answers, adopts the cover.
- **macOS: an unusable state file.** A corrupt record, or one at a version this release cannot read, costs the captured
  pre-cover rules (the release falls back to `/etc/pf.conf`) and, when no token can be read out of it, leaks a pf enable
  refcount until reboot. A record that cannot be read at all is left in place, and every later release answers an error
  until it reads again.
- **macOS: a missing state file.** The standing cover is still found by its pf label and released, at the same cost as a
  corrupt record: the captured rules are lost, and the pf enable refcount stays until reboot. The transient cover has no
  label, so with its record gone `release_all` answers `Ok` over it. Neither has the kill switch of Hole 0.5.0 and older. If
  such a block is loaded and its record is gone, also because a link in the folder's place was removed, `unlock` reports
  success and the block stays. Restarting the Mac ends it.
- **An unreadable `bridge-lockdown.json` has two folds.** `reads_armed` (`On` or `Unreadable`) drives the status field
  `lockdown_enabled`, which the tray reads for the Lockdown checkbox and label. `installs_standing_cover` (`On` only)
  drives the connect path, so without a claim the same record installs nothing at connect, and the tray can read
  `Lockdown: On (warning: not engaged)`. The status field `standing_cover_expected` follows the connect path, as the
  [update's consent gate](update-cutover.md) does, so the app and `hole upgrade` ask for consent. The tray's Unblock
  item depends on neither while no connect or disconnect is under way: it follows the measured presence of a cover.
