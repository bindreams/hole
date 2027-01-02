# The installers

Hole ships as a Windows MSI and a macOS DMG. The end-to-end runs that install them change the machine they run on, so
read the warnings before you run one.

## Windows installer

The installer is a WiX project in {src}`msi-installer/`, driven from Python. It installs Hole system-wide, registers the
`HoleBridge` service to run as LocalSystem, and adds `hole` to the system `PATH`.

```sh
cargo xtask build hole-msi                          # release build, slow; writes target\release\hole.msi
cd msi-installer && uv run --group dev pytest -v    # checks of the WiX source and of the built MSI
msiexec /i target\release\hole.msi /quiet           # install (drop /quiet for the wizard)
```

The installer always uses `%ProgramFiles%\hole` (usually `C:\Program Files\hole`). `INSTALLFOLDER` and `BINDIR`, the
properties that set the folder up to 0.7.1, are ignored. An MSI run over a Hole in another folder moves it to Program
Files.

The installer's own steps log to `C:\ProgramData\hole\logs\gui-cli.log`, except `hole path add` and `hole path remove`,
which log in SYSTEM's own log directory. If another account owns `C:\ProgramData\hole` or its `logs`, or could change
what is in it, or a link is in its place, a failed install leaves no such log. As an administrator, rename the folder
and install again.

`hole-msi` builds the front end first, because a release build embeds `ui/dist/` (see [Building in
detail](build.md#the-front-end-toggle)).

### Who stops the running app and service

With Hole running, Windows Installer's uninstall dialog lists the app and the `HoleBridge` service, and its default
closes both. If the person declines, or Restart Manager is off, Hole's own actions end both before `RemoveFiles`:
`BridgeUninstall` (`hole bridge uninstall`) stops the service, and `EndProcesses` (`hole end-processes`, as LocalSystem)
ends every app and command running the installed `hole.exe`, or a `hole.exe.old-<version>` an update left beside it.
It leaves alone another program named `hole.exe`, and names in its log each process of the service it finds. After 30
seconds of waiting it names in its log each process still there, fails, and the uninstall goes on. A Hole started while
its uninstall runs, or under another file name, is not ended. An uninstall started while an update is being installed can
leave a Hole running; close it, or sign out.

An upgrade skips `EndProcesses`: an app whose file it replaced relaunches itself on the new version. This installer does not
end or relaunch an app in a folder the upgrade moves Hole out of; Restart Manager may close it. An uninstall
that rolls back after `EndProcesses` does not restart the app. A Hole whose MSI is 0.7.1 or earlier, updated in-app
since, still uninstalls with that MSI, which has no `EndProcesses` action.

### The start-on-login entries

The app turns Start at Login on by writing the value `Hole` under `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` and
`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`, in HKLM when it runs elevated and in the
person's own hive otherwise. Turning it off deletes only the first. The `RemoveAutostart` action
(`hole remove-autostart`, as LocalSystem) deletes both values from HKLM and from the hives loaded under `HKEY_USERS`, which
holds the hive of each signed-in account. It runs before `EndProcesses`, so an account that signs in meanwhile finds no
entry to start Hole from, and again after it as `RemoveAutostartAgain`: an app that `EndProcesses` ends may have read
its entry and written it back. An upgrade skips both, so the setting survives. If the upgrade moves Hole out of another
folder, the entry still names the old path. Windows runs whatever `hole.exe` is there at sign-in: nothing while the file
is absent, but anyone who can write to that path can put one there. Delete such an entry as below. An uninstall that
rolls back after the first, because the person cancelled it or a later step failed, leaves Hole installed with Start at
Login off. A Hole whose MSI is 0.7.1 or earlier, updated in-app since, still uninstalls with that MSI, which has no
`RemoveAutostart` action and leaves every entry.

An account whose hive is loaded during neither action keeps its entry. That is a signed-out account that no task runs
as: its hive is a file in a folder that account owns. If a hive is loaded or unloaded while either runs or between them,
because an account signs in or out or a task runs as it, an entry may remain, its own or another account's. Each names
every place it knows it missed in `C:\ProgramData\hole\logs\gui-cli.log`, and the uninstall still succeeds. An app that
`EndProcesses` does not end, such as one started while the uninstall runs, may write its entry again after the second
action and keep running; quit it, and remove the entry as below.

An entry that remains names `%ProgramFiles%\hole\bin\hole.exe`, or, after an upgrade moved Hole out of another folder,
its old path. Once that file is gone, Windows starts nothing and shows nothing at that account's sign-in. To remove the
entry, sign in as that account and delete the value `Hole` under both keys of `HKEY_CURRENT_USER`. While that account is
signed in, an administrator can also delete an entry the log names under `HKU\<SID>` there. The log names only hives
that were loaded; if it says the list of the hives may be incomplete, a signed-in account it does not name may keep its
entry too. The log names an entry in HKLM as `HKLM`: it is every account's, and an administrator deletes it under the
same keys there. The Startup apps page of Task Manager, which lists the entry as "Program", only switches it off.

### The files an in-place update leaves

An in-place update writes these into the `bin` folder:

| Name                      | What it is                                                                               | When it stays                                                                   |
| ------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `<file>.old-<version>`    | each old file, renamed                                                                   | a process still runs it, or the update was cut short                            |
| `.update-staging\<file>`  | the new files, unpacked                                                                  | the update failed or was cut short, or the installed MSI does not ship the file |
| `.update-staging`         | the folder they are unpacked in                                                          | always                                                                          |
| `.update-payload\archive` | the update archive, copied, in a folder of its own (Hole 0.7.1 or earlier kept its name) | the update was cut short, or could not delete it                                |

When the service starts, it deletes each file named `hole.exe.old-` and any text, unless a process runs it. It deletes no
renamed copy of another file.

An uninstall deletes the files in the table, except in five cases described below: a file the installed MSI does not
ship, an update to Hole 10.0.0 or later, an update that is still running, a Hole whose MSI is 0.7.1 or earlier, and a
folder that an upgrade moved Hole out of. Windows Installer did not install these files, so `hole.wxs` lists their names
in `RemoveFile` rows. The rows cover the files that were there when the uninstall started. Windows Installer deletes them
after `BridgeUninstall` and `EndProcesses`. Then `.update-staging`, `.update-payload`, `bin` and the install folder are
deleted, each only if it is empty.

These names in the `bin` folder belong to Hole. An uninstall deletes a file that has one, whoever made it. A bundled file
is one the MSI installs into `bin`, such as `NOTICES.md`.

| Folder            | Name that belongs to Hole                                             |
| ----------------- | --------------------------------------------------------------------- |
| `bin`             | `<bundled file>.old-<digit>`, alone or followed by a dot and any text |
| `.update-staging` | `<bundled file>`                                                      |
| `.update-payload` | `archive`, or `hole-<digit>.<any text>-windows-amd64.zip`             |

For example, an uninstall deletes a person's `NOTICES.md.old-0.backup` and keeps their `NOTICES.md.old-backup`. It keeps
a file with any other name, and the folder the file is in. The next update, however, deletes
everything in `.update-payload`, and everything in `.update-staging` once its signature check passes, whatever its name.

The rows name the files the installed MSI ships. An uninstall keeps what an update left of any other file, and the
folders it is in. They can be deleted by hand. There are two such files:

- A file only a newer release ships. An update that unpacks it leaves it in `.update-staging`, whether the update then
  succeeds or fails ([#1264](https://github.com/bindreams/hole/issues/1264)).
- A file an older MSI shipped and the installed one does not. An upgrade keeps the copies of it that updates left.

Windows Installer patterns cannot spell out a version. It reads `.old-*.*.*` as `.old-*`, which would also delete
`NOTICES.md.old-backup`, so `<digit>` is exactly one digit. An uninstall therefore keeps the `<file>.old-<version>` files
left by an update to Hole 10.0.0 or later, and the folders they are in. It also keeps an archive that Hole 0.7.1 or earlier
copied while updating to Hole 10.0.0 or later; the update names its copy `archive` from Hole 0.7.2 on.

An uninstall started while an update is being installed can fail, or leave the update's files. Let the update finish first.
If the uninstall failed, run it again. If Hole is gone and files are left, delete them by hand, or install Hole and
uninstall it.

The rows delete nothing on an upgrade, because the app may still be running one of the files. They delete from the folder
`UpdateLeftoverFolder`, and an upgrade points that at a folder that does not exist. An upgrade that moves Hole out of
another folder leaves these files in that folder, and an uninstall of the new version does not look there.

An uninstall runs the rows of the MSI that installed Hole. An in-place update does not replace that MSI, so an uninstall
of a Hole whose MSI is 0.7.1 or earlier still leaves these files, whatever version it was updated to.

### The install, E2E and uninstall run

CI's installer lane installs the MSI, drives the installed app through WebDriver, uninstalls it and checks nothing is
left; the [journey table](#the-journey-table) says how its tests join the journeys a `hole` release needs. It also upgrades over a
second MSI linked from the same staged files. Both uninstall paths meet a running `HoleBridge` service, so the
harness passes `MSIRESTARTMANAGERCONTROL=Disable` (under `/quiet`, Restart Manager would otherwise stop the service
first); for the upgrade's nested removal it writes the property into the second MSI itself,
because the removal ignores the outer command line. The proof is a `stop wait: sending Stop` record with a `Running`
look in `C:\ProgramData\hole\logs\gui-cli.log`, gained during the `msiexec` call and, for the upgrade, written by
the old product's uninstall, not the new product's install. The upgrade then uninstalls on the shipped default and
expects Restart Manager to stop the service. The lifecycle runs against any MSI (`MSI_UNDER_TEST`); the upgrade case
also needs the working tree's staged files (`target\release\installer-stage`, from `cargo xtask build hole-msi`) and an MSI
under test whose version is not lower than the tree's.

Between the two, the lane installs once more and connects ({src}`msi-installer/tests/installed/test_connect.py`): the
installed `hole.exe` asks the `HoleBridge` service the MSI registered to start a SOCKS-only proxy for a server behind
`galoshes`, one behind `v2ray-plugin` and one with no plugin, and `curl` fetches a page through each. Here the
service manager started the service that runs the plugin; the bridge's own end-to-end tests start it as a child of the
test. A failure prints what `C:\ProgramData\hole\logs\bridge.log` gained during the case. It runs
against any MSI too, a published release included. The server is the `ss_plugin_server` example of
{src}`crates/plugin-e2e/`, with the working tree's `galoshes` and `ex-ray` builds on its side, so the plugins of the
MSI under test must still speak to the tree's.

A third install connects as the user the installer granted
({src}`msi-installer/tests/installed/test_member_access.py`). The connect case reaches the bridge from the elevated
test process, which the socket's Administrators entry admits whatever the bridge granted anyone else. This one runs the
installed `hole.exe` from a child that `gsudo` de-elevated, whose token was made before the install and so carries no
`hole` group. It connects to the server with no plugin, restarts the `HoleBridge` service, connects again, and does
both once more. A second test takes the user out of the group, restarts the service, checks that the user is now
refused, runs an elevated `hole bridge grant-access` and connects with no further restart. A third puts a member into
`hole` whose account does not exist, as a deleted domain account leaves one, restarts the service, and checks that the
bridge's log lists that member and that the user still connects. Each fails before its first connect when the child
still holds Administrators, already carries the group, or is not the user the installer added. The child cannot read
pytest's own temporary folder, so its files are in `member\<test name>\` under the log folder. A failure also says how
the child's own connect to the bridge's socket went: `hole` can exit before its own error text reaches a pipe.

Another install starts a full tunnel, the default of `hole proxy start`, as that same user
({src}`msi-installer/tests/installed/test_full_tunnel.py`), once for a server behind each plugin `cargo xtask bundled-plugins` lists and once for a
server with no plugin. The server runs on the test machine, so it dials out of the machine's default interface instead of
the routing table, which the tunnel now owns, and its sockets are bound to that interface's own IPv4 address. While the
module runs, the `HoleBridge` service's `Environment` value holds `RUST_LOG=info,yamux=debug` and the service is
restarted with it; both are put back afterwards. After a start that succeeded the case checks these things, and a
failure lists each one that did not hold:

| Check   | What must hold                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Pages   | `curl`, run by the de-elevated child, requests `http://1.1.1.1/` and, over IPv4, `http://one.one.one.one/`. Each answers `301` with a `Location` for the host the request named, and the server opened a relay to that address while the page was fetched. The answer alone arrives from a machine with no tunnel too.                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| DNS     | While the tunnel is up, Windows lists exactly one set of DNS servers it did not list before: `1.1.1.1` and `1.0.0.1`, the defaults of `hole proxy start`, on the tunnel's adapter.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Device  | While the tunnel is up, the machine has exactly one IP interface it did not have before, and the routes into it cover all of IPv4 but `0.0.0.0/8` and all of IPv6 but `::/16`, the blocks macOS leaves out of its split routes.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| UDP     | For a plugin that carries UDP (`galoshes`, and none), the de-elevated child sends a QUIC packet of 1237 bytes to `8.8.4.4:443`, again every second until it is answered or 60 seconds have passed: a long header with a reserved version, which a server answers with Version Negotiation. Its reply reaches the child's socket, is Version Negotiation (version 0), and carries the packet's own connection IDs, swapped; the server relayed the datagram at least once, from one client address. Under the two contracts below, a second client address is the server's own relay coming back through the tunnel, which draws no reply. The `v2ray-plugin` case sends none: the product drops UDP for a plugin without it, and the case does not see the drop. |
| Ping    | The de-elevated child runs the system's `ping` of `1.1.1.1`, one echo, for every plugin. The rules of `hole proxy start` proxy it, and the proxy carries no ICMP, so its output must show a Destination Protocol Unreachable from `10.255.0.2`, the tunnel's gateway, within 60 seconds. That address is only on the tunnel's link: the answer shows the echo entered the tunnel's device and was refused there, not let out of the machine. The case does not read `ping`'s exit status: on Windows 11 (build 26100, December 2026) `ping` exited 0 on a Time Exceeded answer, which it counted as received.                                                                                                                                                    |
| Restore | After `hole proxy stop`, the IP interfaces, routes, addresses and DNS servers equal those read before the start, and the de-elevated child looks up a name made up for the case under `github.io`, which no cache holds and which resolves, and gets an answer. Temporary IPv6 addresses are left out: Windows replaces them on its own timer.                                                                                                                                                                                                                                                                                                                                                                                                                   |

The server's sockets are bound to the interface's address because an IPv4 UDP relay of the server is sent on an IPv6
socket, which the interface alone does not hold on Windows: without the bind one datagram became 256 relays through the
tunnel. The bind makes the server IPv4-only, so a dial to an IPv6 target fails; the case asks for none. Only the Windows
server is bound to an address: on macOS the same bind makes every UDP relay fail with `EINVAL`.

The packet is 1237 bytes because a server answers with Version Negotiation only to a datagram of at least 1200. The
case reads the server's relay lines for that target and size, once, after the child exits. It rests on two contracts.
Nothing else on the runners sends to `8.8.4.4:443` during a case: the server's logs from the CI runs of the full-tunnel
cases on macOS (arm64 and amd64) and Windows show no relay to it but the case's own, and the size is a second
distinction only, since a QUIC connection sends packets of any size after its handshake. And the product keeps one UDP
association per source socket for the life of the child, so every send reaches the server from one client address (CI
runs 45953182365 and 45962345199, Windows, with `galoshes` and with no plugin: 60 resends, one address each, in runs
where the server was changed to make no address bind and so sent its own relay back through the tunnel, each pass of
the loop reaching it from a new address; the change was to the server only, not the product; macOS has been seen with
single sends only). The server (shadowsocks-service 1.24.0) keeps one outbound socket per address family per
association (`UdpAssociationContext` in `server/udprelay.rs`; on the runners an IPv4 target goes out on the IPv6 one,
and its replies arrive from `[::ffff:8.8.4.4]:443`), so a datagram that comes back to the server draws no reply: a second
client address names the cause of a case with no reply, and the case reports it, with the addresses printed. The child
resends the same packet, with the same connection IDs, so that a lost datagram or a rate-limited answer does not fail
the case, and a socket error does not end it. Because of the resends, a datagram the product relays twice from the one
address looks like another send, and the case does not see it; nor does it see a line the server writes after its one
read of the lines. The target answered on `macos-26-arm64`,
`macos-15`, `ubuntu-26.04` and `windows-2025`.

The lookup after the stop uses a name under `github.io` because Windows reports an unknown name by the same error
(`WSAHOST_NOT_FOUND`, Python's `[Errno 11001]`) that tells nothing about whether a resolver answered; every name under
`github.io` resolves to GitHub Pages, so an answer is required. A stop that leaves the port-53 confinement of the tunnel
engaged (a Windows filter set that the interface and route comparison cannot see) leaves the child's lookups with no
resolver, and the case fails on it. The lookup asks for IPv4 addresses only, and has 60 seconds to get its answer. It is
made once the comparison matches, so that it finds the resolver the system holds and not one still being restored, and
it is not made when the comparison does not match.

The DNS check reads what Windows was told. Nothing in the case shows that a lookup goes to those servers.

The case reads the machine after a command returns, so for each read it waits until the system has taken the change in.
It registers for IP Helper's notices of a change to an interface, a route or an address before it runs the command
(`NotifyIpInterfaceChange`, `NotifyRouteChange2`, `NotifyUnicastIpAddressChange`), and reads again on each one until the
state it expects holds: after the start, every check of the tunnel's DNS, interface and routes; after the stop, the
machine as it was. The 30 seconds are the failure bound on a notice the system never sends: when they run out the case
fails, giving how many readings it made and whether no notice came since the last reading began, a notice came at the
bound, too late for another reading, or the last reading and its check ended past the bound. A reading is begun only
while the bound has not passed. IP Helper has no notice for a change of an adapter's DNS servers, and the DNS read needs
none: Dnscache writes the adapter's servers inside the bridge's call that sets them, and the read reads them on each
call ({src}`.github/scripts/network-state.ps1`). Each case prints the machine's state, as `network-state.ps1` reports
it, before the start and while the tunnel is up.

The server listens at the default interface's own address. Windows keeps a route of its own for that address, so the
product adds none, and a further check reads from the route table that none was added while the tunnel is up. A tunnel to
a remote server needs a route that keeps the connection to it out of the tunnel, and a stop must remove it; this case
does not install, use or compare it ([#1412](https://github.com/bindreams/hole/issues/1412)).

The case needs the internet, and the machine's routes and DNS belong to the tunnel while each case runs: seconds when
everything answers, minutes when a wait or a command runs to its bound.
The tunnel's adapter must have IPv6: where it has none, the product adds no IPv6 split routes, and the case fails on its
route check.

The next install checks what the person waits on ({src}`msi-installer/tests/installed/test_bridge_children.py`): the
installed `hole.exe` starts no `powershell.exe` or `pwsh.exe`, no `pnputil.exe`, no `netsh.exe` and no `route.exe` from
a `HoleBridge` service start, through the user's first request, until the bridge answers the user's `hole proxy stop` of
a full tunnel and then of a SOCKS-only proxy, both through `galoshes`. The module turns on process-creation auditing
with command lines and reads the Security log (event 4688). It saves the machine's audit settings under `target\` first
and puts them back afterwards; after an interrupted run, `hole-msi-cleanup` puts them back. It also fails when the read
does not hold the plugin, which the bridge starts, or when the log has overwritten records written during the run or
recorded that it lost some.

Another install starts the same full tunnel to a server with no plugin and takes its adapter away
({src}`msi-installer/tests/installed/test_route_record.py`): one case restarts the adapter with `pnputil`, the other
ends the bridge's process, which the service manager starts again. After the user's `hole proxy stop` the machine is as
it was before the start and the route record is gone. Windows' persistent route store holds no route of the tunnel,
neither then nor while the tunnel is up.

Another install changes the system-wide settings as the app does
({src}`msi-installer/tests/installed/test_settings.py`): `hole bridge ipc-send` sends the app's requests from the
de-elevated child, and `curl` reads the settings from the bridge's socket. The user adds a server and selects it, and the
service is restarted under each startup choice. A restart is no start of the computer, so the choice does not apply. A
user who was connected, with "Restore last state" or "Do not connect", is connected again, and the tunnel passes the
checks of the table above. With "Always connect", a user who never connected stays disconnected, the machine is as it was
before, there is no route record and a page loads directly. The server is still listed each time. While connected there is
one route record, which names the start of the computer, and a restart of the service leaves its name. One case puts a
record of another start and a damaged `bridge-routes.json` into the state folder and restarts the service: the first must
be gone, the second must have the name of this start, and a connect is refused. After the
install and after a restart, the service must also have recorded the newest start of the computer that the Windows Event
Log names, and logged no failure to watch that log. The last case takes the user out of
the `hole` group and restarts the service. The user's own change is then refused and changes nothing, which is also what
is left when the user declines the administrator prompt. The elevated helper, `hole bridge ipc-send --request-file` with
`--result-file`, stores one change and reports that the bridge refused another, a server whose plugin Hole does not
ship. `hole bridge grant-access --then-send-file` stores a change and lets the user make the next one without the helper.
As in the app, the user makes the request's file and the report's file in their own temp folder, and reads the report.
The case runs the helper from the elevated test process: the app's start of it with `runas`, the prompt itself and the
app's dialogs are not tested.

Three installs of the published 0.7.2 are updated to the MSI under test
({src}`msi-installer/tests/installed/test_update_from_release.py`). Up to 0.7.2 each account's app kept the settings, and
the bridge had only what the app sent with the last connect. The update is a quiet `msiexec` of the MSI. Hole's own
update takes only a file signed with the release key, which a build in CI is not, so no case covers it.

| Case     | In 0.7.2                                                                                         | After the update                                                                                                                                                                                                                                                           |
| -------- | ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Settings | The user connects with a filter rule and "Do not connect", and stays connected                   | The service connects again by itself, and the tunnel passes the checks of the full tunnel. The server, the rule, the port and the startup choice are there, and after a disconnect a connect from the settings passes the same checks                                      |
| Unlock   | The user turns the kill switch on and connects with "Always connect", and the service is stopped | The new service is ended before it reads its records. An elevated `hole bridge unlock` lifts the block and turns the kill switch off. The service then starts with the server and stays disconnected, and a connect from the settings passes the checks of the full tunnel |
| Theme    | The user picks Light in the dashboard, and a second account's `config.json` holds System         | The user's dashboard is light, and the second account's app writes System to its own `ui.json`                                                                                                                                                                             |

The server of the first two cases listens on `127.0.0.1`, because 0.7.2 adds a route to any other server and Windows refuses
that route for an address of the machine's own. In the unlock case the test holds `bridge-liveness.lock` during the
update, which keeps the new service in `START_PENDING`. The second account of the theme case is a local account that the
case creates and deletes; WebDriver does not look at its dashboard.

Four more installs each uninstall with the dashboard open ({src}`msi-installer/tests/installed/test_uninstall.py`): the
one `LaunchApp` opened, or one the installing user opened by hand, not elevated, through `gsudo`; each with Restart
Manager off and on. A case fails if the product is still installed or any `hole.exe` runs after the uninstall, or if
`EndProcesses` did not run or did not log that it ended every process it should.

Two more installs in that file add the files that in-place updates leave. In the first, the open dashboard runs a renamed
`hole.exe`, as after a real update, and the case fails if the install folder is still there after the uninstall. In the
second, the folder also holds a person's own files, and the case fails unless exactly those are left. The upgrade case
adds the same leftovers. It fails if the upgrade deletes any of them, except those of `hole.exe`, which the new service
deletes when it starts.

One more install in that file turns Start at Login on from the dashboard, not elevated, through `gsudo`. It then writes
the entries the dashboard cannot be made to write here: an elevated app's in HKLM, and the one a second account keeps
after turning the setting off, in the loaded hive of a local account the case creates and deletes. It uninstalls and fails
if any `Hole` value is left in HKLM or under `HKEY_USERS`, or if `RemoveAutostart` did not log that it deleted each and
missed none, or `RemoveAutostartAgain` that it found none. The upgrade case checks that the person's entry is unchanged.

Two more cases check the install folder ({src}`msi-installer/tests/installed/test_upgrade.py`). One installs the MSI
with `INSTALLFOLDER` and `BINDIR`, and the installer's own directory ids as written and in capitals, set to another
folder. The other downloads the published 0.7.1 MSI, installs it to that folder, and upgrades it with the same
properties. In both, the service must then run from Program Files, with nothing left in the other folder.

```{warning}
This installs Hole system-wide on the machine you run it on. Use a throwaway machine or virtual machine, not the one you
work on.
```

```sh
# from an ELEVATED terminal
cargo xtask run hole-msi-install-tests    # MSI_UNDER_TEST=<path\to\hole.msi> tests a different MSI
cargo xtask run hole-msi-cleanup          # after an interrupted run
```

The cases about settings first move the state folder (`C:\ProgramData\hole\state`) and your own settings
(`%APPDATA%\hole`) of an earlier Hole away, and put them back at the end. After an interrupted run, `hole-msi-cleanup`
does. It leaves the local account that some cases create: delete the account whose name begins with `holetest`, and its
profile.

It needs the MSI built beforehand (`cargo xtask build hole-msi`, or the one `MSI_UNDER_TEST` names), the repo's
`node_modules`, and for the cases that start a proxy `cargo build -p plugin-e2e --example ss_plugin_server` plus
the `galoshes` and `ex-ray` builds `hole-msi` leaves (`cargo xtask build galoshes` alone builds both). The target builds none of these, so
run `cargo xtask build frontend-build` once if `hole-msi` has not left `node_modules`. The run refuses to start, before
it changes anything, when:

- the shell is not elevated, or there is no MSI at `target\release\hole.msi` (or at the path `MSI_UNDER_TEST` names);
- a Hole MSI product is registered, the `HoleBridge` service exists, `%ProgramFiles%\hole` or the install-folder cases'
  `%SystemDrive%\hole-install-folder-test` exists (even empty), the `bin` folder of either is in the machine `PATH`, a
  start-on-login entry of Hole's is set, or any `hole.exe` is running. It names what it found and kills nothing: a
  development build shares the single-instance id and the bridge socket with the installed one, so the E2E would drive
  the wrong process.

Before installing, it records the MSI's ProductCode in `target\.hole-installed-by-the-msi-test-harness`. The cleanup
uninstalls, by that ProductCode, only a Hole this harness installed, and reports any other it finds. An upgrade case
records both of its ProductCodes, so the cleanup removes whichever of the two an interrupted run left. It fails if
the uninstall left the product, the service, either folder, either `PATH` entry or a start-on-login entry.

The tools the E2E needs (`tauri-driver`, `msedgedriver`, `gsudo`) download into `.cache/installer-e2e/`; nothing is added
to `PATH` outside the test's child processes. Each phase that starts child processes has a failure bound
(`GSUDO_SELFTEST_TIMEOUT_SECONDS`, `DASHBOARD_E2E_TIMEOUT_SECONDS` and, for each `hole` command of the connect,
member-access, full-tunnel and bridge-children cases, for each `curl`, Python probe and `network-state.ps1` read of the
full tunnel, and for each Security-log read and `auditpol` call of the bridge children, `HOLE_CLI_TIMEOUT_SECONDS` in
{src}`msi-installer/tests/installed/support.py`), so a wedged phase fails by name and the uninstall still runs. The
bridge-children case also stops rereading the log `AUDIT_RECORD_SECONDS` after its own process exits. The server of
those cases is the tree's code: one behind a plugin panics when the plugin is not ready within 60 seconds, and one with
no plugin that never reports ready ends at the CI step's limit. Install and uninstall logs go to
`target\msi-test-logs\`, or to `MSI_TEST_LOG_DIR`. Nothing asserts what remains in `C:\ProgramData\hole` after the
uninstall.

In CI the `installer-tests` step runs this target, and `installer-cleanup` (which always runs) runs the cleanup. The
connect case's server is built by its own step, `installer-test-server`, right after the MSI build and before
`hole-build`: `installer-tests` runs after `hole-build`, and no step after that one may compile ([CI](ci.md)). The TUN
test lane runs only once the cleanup passed or no MSI was built.

## macOS installer

The app is built and bundled by Tauri, from the config in {src}`crates/hole/tauri.conf.json`. {src}`dmg-installer/` is the
Python project that wraps the app in the DMG (`dmgbuild`) and holds the tests of the result.

```sh
cargo xtask build hole-dmg       # writes the .dmg
cargo xtask run hole-dmg-tests   # mounts it and checks the payload and the code signature
```

`hole-dmg` runs the steps listed under its target in {src}`build.yaml`: `npx tauri build --no-bundle`, a copy of the
debug symbols, the installer background (`cargo xtask dmg-background`), `npx tauri bundle` to assemble the `.app`, and
`dmgbuild` (through `uv run --directory dmg-installer build`) to wrap it in the styled DMG.

`hole-dmg-tests` attaches the DMG with `hdiutil` and checks the one it finds in the release build, or the one
`DMG_UNDER_TEST` names.

Three things about the payload are checked by `hole-dmg-tests` ({src}`dmg-installer/tests/`):

- **The plugins are not in the app.** `hole` embeds ex-ray and galoshes in itself, and the bridge service copies them
  into a root-owned folder when it starts. The expected file list comes from
  `cargo xtask bindir-names --os darwin --bundle`, not from a copy in the tests.
- **The debug symbols sit next to the binary.** `hole.dSYM` is in `Contents/MacOS`, because the standard library's
  backtrace code finds a `*.dSYM` by scanning the running binary's folder and matching its Mach-O UUID. That UUID is
  fresh on every link, so the symbols and the shipped binary must come from the same one; this is why `hole-dmg`
  builds once and takes the symbols from that build. Cargo's packed debug info leaves `target/release/hole.dSYM` as a
  symlink, which the bundler would ship dangling, so the build copies it dereferenced into `.cache/` first.
- **The build leaves the tree clean.** The Tauri CLI can rewrite tracked files, `crates/hole/Cargo.toml` among them,
  before compiling, which would add `.dirty` to the version baked into the binary. The committed file already has the
  form the CLI writes. The tests fail if a build modifies a tracked file or the binary reports `.dirty`. They need a
  checkout with no uncommitted changes to tracked files, so with local edits `hole-dmg-tests` fails on these two
  checks alone.

### Installing the built app for real

```sh
cargo xtask run hole-dmg-install-e2e
```

runs the built app the way a person's Mac does. Each test module copies Hole.app out of the DMG into `/Applications`,
installs its bridge with `sudo hole bridge install`, and uninstalls it at the end, so a module that breaks the bridge does
not change what the next one meets. The First-Time Setup runs the same command behind macOS's password prompt. The person
of the cases is the runner's own user, who is not root and whom the install made a member of `hole`.

| Module                              | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test_install.py`                   | Installs from a copy with a browser's quarantine mark on every file. The helper must be root's alone and carry no mark, and the person must reach the bridge.                                                                                                                                                                                                                                                                                      |
| `test_install_without_sudo_user.py` | Installs as root with no `SUDO_USER` set. The person must be the one account the install made a member of `hole`.                                                                                                                                                                                                                                                                                                                                  |
| `test_install_connect.py`           | Connects through each bundled plugin and without one: first SOCKS-only, as root, then as the person with a full tunnel and the checks of [the Windows lane](#the-install-e2e-and-uninstall-run). Then loads a page directly.                                                                                                                                                                                                                       |
| `test_service_restart.py`           | Restarts the bridge (`launchctl kickstart -k`), connected and not, and kills it under a full tunnel. launchd starts it again, and it must go on as it was, whatever **On system startup** says. Ends it with SIGTERM too: launchd must leave it ended until the person's next request. No route, DNS setting or route record of the killed one may stay. Also restarts it beside a route record of another start and a damaged one, as on Windows. |
| `test_second_account.py`            | Makes a standard account outside `hole`. The bridge must refuse it, take its change through an elevated helper, and admit it after `hole bridge grant-access`.                                                                                                                                                                                                                                                                                     |
| `test_lockdown.py`                  | Turns Lockdown on and connects. `pf` must hold the block, and a page asked for out of the network card itself must not arrive. Disconnect and Unblock Network must each lift it.                                                                                                                                                                                                                                                                   |
| `test_lockdown_unlock.py`           | Stops the bridge under a Lockdown block and lifts the block with the troubleshooting page's commands.                                                                                                                                                                                                                                                                                                                                              |
| `test_update_from_release.py`       | Installs the published 0.7.2, connects, replaces the app and its helper, and connects with the server 0.7.2 had.                                                                                                                                                                                                                                                                                                                                   |
| `test_uninstall.py`                 | Runs `hole bridge uninstall`, connected and not. Only the service's log and state folders may stay, and a page must load.                                                                                                                                                                                                                                                                                                                          |

The steps a Windows case makes too are in {src}`tests/installed/service_journeys.py` and
{src}`tests/installed/connect_journey.py`.

No page loads through the tunnel while Lockdown blocks: the test's server is on the same machine, and the block stops it
from dialing out. Nor does any case restart the computer, which a runner cannot do.

A failed case prints what the Mac held: its routes, `scutil --dns`, `pf`'s rules, launchd's view of the service and the
end of the service's log. The server's address is replaced in everything the suite prints.

In the full-tunnel cases on macOS, the DNS servers are those of the one resolver `scutil --dns` gained. Each reads the machine again
after each post from configd that it rebuilt the DNS configuration and each routing-socket message about a route, an
interface or an address (`RTM_ADD`, `RTM_DELETE`, `RTM_CHANGE`, `RTM_IFINFO`, `RTM_NEWADDR`, `RTM_DELADDR`; not the
`RTM_GET` that the snapshot's own `route -n get` makes), the other tables the snapshot reads. Those values are from
XNU's `net/route.h`; the message type is the fourth byte of every routing message (`rt_msghdr` there, `if_msghdr` and
`ifa_msghdr` in `net/if.h`). The wait and its 30-second bound are those of the Windows lane. The
device is the new `utun` interface, and the comparison after the stop leaves out neighbour and cloned routes and
temporary IPv6 addresses. Each case prints, before the start and while the tunnel is up, everything the commands it
read printed (`netstat -rn -f inet`, `netstat -rn -f inet6`, `ifconfig -a`, `scutil --dns`, `route -n get default`,
and `route -n get 1.1.1.1` unscoped and in the default interface's scope), passing or failing.

`pf` is part of the comparison: whether it is enabled, its filter rules and its translation rules (`pfctl -s info`,
`-s rules` and `-s nat`, as root). It announces no change, and the bridge changes it before it answers a request.

The macOS server listens at the default interface's own address. macOS keeps a route of its own for that address, so the
product adds none, and a further check reads from the route table that none was added while the tunnel is up (the cloned
row the system keeps for the address, flags `L` and `W`, is left out like the other cloned routes). A tunnel to a remote
server needs a route that keeps the connection to it out of the tunnel, and a stop must remove it. This case covers
neither; the privileged tests of `tun-engine` do.

It is meant for CI: it needs passwordless `sudo`, refuses to run over an existing install or `/Applications/Hole.app`,
cuts the machine off the network while a Lockdown case holds its block, and expects `hole-dmg` to
have built the app and `cargo build -p plugin-e2e --example ss_plugin_server` to have built the test's server. The
[journey table](#the-journey-table) says how its tests join the journeys a `hole` release needs.

## The journey table

{src}`tests/installed/journeys.yaml` lists the journeys a `hole` release must have a test for: things a person does with
the installed product, each an `id` and what the person `does`. Its `installs` entry for each platform a release ships
for says how that platform's lane installs the product where a person would not, and names the issue that tracks it.
The table's reader refuses a repeated key or id, a merge key, a custom tag, an unknown key, an `id` that is not
lowercase letters, digits and hyphens, an empty `does` or `installs` text, and an `installs` that does not name exactly
those platforms; a table it refuses fails the collection of both lanes.

A test joins a journey with a marker, once for each journey it runs:

```python
@pytest.mark.journey("connect-full-tunnel", differs="Starts the tunnel with `hole proxy start`, not with the Connect button (bindreams/hole#1384)")
def test_installed_full_tunnel_carries_a_page(...): ...
```

`differs` says how the test differs from what the person does beyond the install, and names the issue that tracks it;
`differs=""` when nothing does. Both lanes load the marker from {src}`tests/installed/journey_marker.py`, which fails the
run at collection, before anything is installed, on any marker in the folder, selected or not, that does not hold
exactly one id the table holds and a `differs` text. When a marked test passes, not as an expected failure, the marker
writes the journey's id and `differs` into the lane's JUnit file in `target/journeys/`.

`cargo xtask verify-journeys` runs in CI on each leg whose installed lane passed, and reads every `*.xml` file in
`target/journeys/`. It prints each journey with the
tests that passed it on that platform and their `differs` texts, or `none`, and fails when a test names a journey the
table does not hold. In a draft release of `hole` it also fails on a journey that no test passed on that platform, so
the leg's `release-upload` step does not run until the journey has a test there. Its output in any pull request's run
lists the journeys that would fail a release.

To add a journey, add its `id` and `does` to the table. To give a journey a test on a platform, mark the test. Both lanes
run every test of their folder that carries the lane's marker (`system_wide` on Windows, `install_e2e` on macOS), so a
new test file named `test_*.py` runs with no change to {src}`build.yaml`.
