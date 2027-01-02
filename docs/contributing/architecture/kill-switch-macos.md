# macOS: the pf ruleset

On macOS the cover is a pf ruleset that the bridge loads by running `pfctl`, because pf has no programmatic API and
`pfctl` text I/O is the interface. It lives in {src}`crates/tun-engine/src/routing/failclosed/macos.rs`, whose module doc
is the reference for each pf argument: it names the constant or function that owns every claim and the test that holds
it. The terms are defined in [the kill switch](kill-switch.md#vocabulary).

## The ruleset

`build_lockdown_main_ruleset(tun_name, server_ip, nat_snapshot, own)` returns the whole main ruleset, loaded with `pfctl -f -`
and never with `-Fa`:

```text
set block-policy drop
set skip on lo0
<the host's nat rules, carried forward>
pass out quick on lo0 all no state
pass in quick on lo0 all no state
pass out quick from any to <server> no state
pass out quick proto { tcp udp } from any to any port 1:65535 user root group <gid> label "hole-programs-<gid>" no state
pass out quick on <utunN> all no state
block drop out quick inet6 all
block drop out quick all label "hole-lockdown"
```

- **The ruleset is the host's whole egress policy while it is in force.** `set` lines are legal only in the main
  ruleset, and the host's `nat` rules (captured with `pfctl -sn`) are carried forward so the session does not flush
  translation. Order is `require-order`: options, translation, filter.
- **The server permit is by address, for any protocol.** The permit precedes the IPv6 block so an IPv6 server is not
  killed.
- **Hole's own programs are permitted by user and group.** pf cannot match a program, as the Windows App-ID permit does.
  It matches the *effective* user and group of the socket that sends a packet. The bridge takes the `hole` group before
  it starts a child (`OwnGroup::take`), and ex-ray and galoshes inherit it. Both halves of the rule are needed: people
  who may use Hole are in the group, and many macOS services run as root. pf knows the owner of TCP and UDP sockets
  only. The gid in the rule is the one the bridge took, and a bridge that has none loads the ruleset without this line.
- **The port range keeps out other programs' fragments.** `1:65535` is every port but 0. pf matches a fragment
  without comparing `user` and `group`, but it then skips a TCP or UDP rule that has a port condition
  (`pf_test_fragment` in xnu's `pf.c`). Without the range, the rule would let out a fragment that any program sends,
  such as a virtual machine. pf sees a packet from a Hole socket before the kernel fragments it.
- **A bridge without the group looks for it again** before it changes the rules (`OwnGroup::look_again`), because
  `hole bridge grant-access` can make the group while the bridge runs. It looks before the routes go in and before it
  takes the cover lock, so neither waits for the lookup. `setgid(2)` changes the whole process, whatever
  threads run. A plugin started before that keeps its old group until the next connect.
- **The group is looked up in the Mac's own directory node**, with `dscl . -read` (`group_gid` in
  {src}`crates/bridge/src/group.rs`), because `dseditgroup` makes it there. `getgrnam(3)` would also ask a network
  directory that the Mac is bound to, and could wait for one that the block makes unreachable. `dscl` exits with 56
  (`eDSRecordNotFound`) when there is no such group; any other failure is logged as one.
- **The TUN permit names the kernel-assigned `utunN`**, read back from `TunIdentity` for the session.
- **The label is load-bearing.** `hole-lockdown` is the only evidence of a live cover that does not come from the state
  directory, and `lockdown_cover_presence` reads it back out of `pfctl -s labels`. Without it presence is file-only, which
  cannot produce `Live`.
- Neither ruleset carries a `block in`, so the cover blocks outgoing traffic only.

### Two loopback exemptions, and `no state` on every permit

Loopback is exempted by `set skip on lo0` and by explicit `pass` rules, and both are mandatory. `pfctl` clears every
interface's skip flag at the start of a load, before it parses and before the rules commit, so across that span loopback
is filtered again while the *previous* ruleset is authoritative. If that ruleset is a live cover, loopback meets its block
and is discarded, which stalls an `ssh -L` forward or an IDE socket. Rules live inside the load's ticket and stay
authoritative until commit, so the *outgoing* ruleset's own loopback pass is what carries loopback across the *next*
load. The passes lead the filter section because `block drop out quick inet6 all` is `quick` and would otherwise end
evaluation on a `::1` packet.

Every permit is `no state` (`permit()`). `pfctl` rewrites a bare `pass out quick ... to <ip>` into `flags S/SA keep state`, which matches only a SYN: a mid-stream segment of a permitted flow that has no state entry falls through to the
block. The tunnel the ruleset protects is already carrying traffic when the ruleset commits, so a SYN-only permit would
drop it. A matching `nat` rule makes pf create state anyway, which is harmless.

## Engage

`engage_lockdown` is persist-before-mutate. It reads `pfctl -s info`, and `engage_pf_action` picks one of three cases from
whether pf is enabled and whether a record exists:

| pf enabled | record exists | Case          | What it does                                                                                                                                              |
| ---------- | ------------- | ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| any        | no            | `FreshEnable` | `pfctl -E` and keep its token; snapshot the host's filter (`-sr`) and nat (`-sn`) rules; persist token and snapshots; load the ruleset                    |
| yes        | yes           | `ReuseToken`  | Reuse the persisted token and snapshots. Snapshotting again would capture the cover's own ruleset as the host's                                           |
| no         | yes           | `Reenable`    | A reboot reset pf and its refcount, so the token is stale: `pfctl -E` for a fresh token, re-persist it with the same host snapshot, then load the ruleset |

The load is last in every case, so it cannot overwrite a snapshot that has not been taken yet. A `-sr` listing that
carries the label `hole-lockdown` is a cover already loaded and not the host's rules. There is no pre-lockdown ruleset
left to capture then, so the record says so (`main_snapshot_captured: false`) and a restore reloads `/etc/pf.conf`.
`pfctl` exits 0 when reading the rules failed, with an empty or cut-off listing and the failed `DIOCGET...` call on
stderr; Hole treats that as a failed read, so a cut-off snapshot is never saved and the engage fails.

A failed load commits no rules, so a cover that was in force still is. What the engage undoes depends on what it found
(T4 in [Transitions](kill-switch.md#transitions)):

- `ReuseToken`: nothing. It has changed nothing, and the record still names the token that holds pf enabled.
- `FreshEnable` over a cover whose record was lost or cannot be used (pf enabled, and `-sr` lists the label): nothing. The
  record it wrote stays, and a release acts by it.
- Otherwise no cover was in force: it restores the host, clears the record and drops the token.

The caller, which is fail-fatal, aborts the start. A failed load of the transient cover still restores the host each time,
also over a still-live prior cover, and so reopens the host that one was blocking
([#1004](https://github.com/bindreams/hole/issues/1004)); the warning the engage logs says so as a possibility, because
`engage` cannot tell a first engage from a transition.

`pfctl -E` is refcounted: Hole's token is Hole's hold on pf being enabled. The token is parsed from the line
`Token : <n>` that `pfctl -E` prints, on stderr or on some hosts stdout; that line is the only place pf exposes it.

The standing engage does **not** purge pf's state table (`purges_state`). `pfctl -F states` is host-wide and would kill the
tunnel the cover exists to protect, and pf matches state before rules, so a flow that already had a state entry when the
ruleset loaded keeps flowing ([#1015](https://github.com/bindreams/hole/issues/1015)).

## Release

A release restores the host, then clears the cover's record, then drops the `pfctl -E` token, and drops it only if that
clear took the record that named it. A record names only a token Hole holds, because pf can hand a freed token's value to
the next `pfctl -E` of any app, so `pfctl -X` never runs while a record names the token it drops.

- The restore is the captured snapshot, composed by `build_lockdown_restore_ruleset`, or `/etc/pf.conf` when the record
  has no captured baseline or the snapshot will not load. Neither restores `set` options: pf exposes no dump of them, so
  both restore under pf defaults.
- A failed restore leaves the block, its record and its token in place and returns the restore's own error. Hole's way
  out is to fix `/etc/pf.conf` and release again; the restore is retried. `sudo pfctl -d` and a reboot are not Hole
  escapes: each leaves the record, so the host is open but the cover can be installed again from it
  (`Reenable`, [below](#no-reboot-survival)). Which records a failed release leaves is in
  [The escapes](kill-switch.md#the-escapes).
- A clear that cannot write is the release's error and drops nothing, so the retry still has its token. A token that will
  not drop is logged only: with the rules restored it blocks nothing.
- A record that cannot be read is never treated as absent and never removed. After a good restore the release answers an
  error, never success.

macOS never leaves a boot-time key unproven. pf has no boot-time analogue, so `STANDING_COVER_ARMS_BOOT_TIME` is `false`
(a compile-time assertion keeps a platform from installing boot-time keys without also writing the witness), every macOS
sweep answers `Clearance::proven()`, and the witness machinery is Windows-only.

## No reboot survival

A pf ruleset does not survive a reboot, and neither does pf being enabled (T17 in
[Transitions](kill-switch.md#transitions)). The persisted record survives, so `engage_pf_action` reads "record exists,
pf disabled" and `Reenable` loads the ruleset into an *enabled* pf. Only a connect does that: startup reads the cover as
`Recorded`, and `Phase::Cover(Engage)` in the boot reconcile is a no-op. With the intent `On`, what follows a reboot is
one of three things:

- **The boot connect reaches the install step** (T1). `Reenable` installs the cover again from the record.
- **The boot connect fails before the install step** (T3). The host stays open and the record stays, so the next
  [try](crash-recovery.md#trying-a-failed-connection-again) that gets that far installs the cover again.
- **There is no boot connect.** At the first start in a boot, the startup preference **Do not connect** makes the target `Off` and T16 releases the
  record, so the host stays open; the intent stays `On`, so a later connect installs a fresh cover. A target that cannot
  be read holds the record and connects nothing, which leaves the host open too.

Windows is meant to cover the equivalent window with [boot-time filters](kill-switch-windows.md#the-boot-window).

## What a macOS restart under the cover has to do

A restart keeps the block but tears down the TUN device and its routes, and the new start resolves a hostname server over
DoH straight to the resolver. The ruleset in force may have been loaded by an older release, which had no group permit.
`Routing::admit_own_traffic` adds the permit for Hole's own programs to the rules in force, under the cover lock, and
takes none away. The other permits have to stay. Without its server permit a later bridge that has no group could not
reach its server, and the TUN permit may be that of another bridge's running tunnel.

It reads the rules back with `pfctl -sr` and `pfctl -sn`, puts the permit in front of the filter rules, and loads the
result. pf lists rules but no `set` options, so `build_admitting_ruleset` writes the block policy and the loopback skip
again. Three cases load nothing:

- the rules do not carry the label `hole-lockdown`: they are the host's own, and the call never installs a cover;
- the rules already have the permit for this gid, which its label shows, so repeated starts do not pile up copies;
- the bridge has no group. The rules in force then still name the last server, and that is all the bridge reaches.

A load that fails leaves the rules in force as they were. A change that another program makes between the read and the
load is overwritten, because `pfctl` has no load that depends on what it replaces. A listing that another program changed
while it was read is an error of its own.

| Who calls it                                                      | The listing changed while it was read    | The call failed                                              |
| ----------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------ |
| Startup recovery, over a cover it adopts and finds `Live`         | Logged                                   | Logged                                                       |
| A start under the kill switch, before it looks the server up      | Tried again until the start is cancelled | The start fails                                              |
| `POST /v1/refresh-access`, which `hole bridge grant-access` sends | Tried again until the bridge stops       | Logged; the answer says only whether the access list was set |

A refresh makes the call before it answers, so a bridge that has just taken the group gets out of a block that is already
up. The refresh is the bridge's own work: it goes on when the client leaves, and a shutdown waits for it.

`engage_lockdown` replaces the whole ruleset once the server and the TUN are known, as in any start.
