# Troubleshooting

## Testing the server first

Most problems are between the computer and the server, so test the server first. In the {term}`dashboard`, click **Test**
on its card. Hover over the status dot to read the result. The test does not need Hole to be connected.

### Test results

| Message                                                                                                                                                                  | What it usually means                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Reachable. Round-trip N ms.                                                                                                                                              | The server answered and passed traffic. The problem is elsewhere.                                                                                                                                                          |
| Validated by a recent successful connect.                                                                                                                                | Hole connected to this server not long ago. It is not a fresh test.                                                                                                                                                        |
| DNS resolution failed.                                                                                                                                                   | The server's domain name could not be turned into an address through the secure lookup. See below.                                                                                                                         |
| Hole cannot use your DNS resolvers: they all have IPv6 addresses ...                                                                                                     | Hole looks the server's name up through the **Resolver**, and this computer is connected by IPv4 alone. In [Settings](settings.md#dns-forwarder), add an IPv4 address to **Resolver IPs**, or choose another **Resolver**. |
| Connection refused by the server.                                                                                                                                        | Something answered at that address but nothing is listening on the port. Is the server running, and is the port right?                                                                                                     |
| No response from the server.                                                                                                                                             | Nothing answered in time. The server may be off, the address wrong, or the network may be dropping the traffic.                                                                                                            |
| Plugin failed to start: ...                                                                                                                                              | The server's plugin did not start. The text after the colon says why.                                                                                                                                                      |
| Server rejected the connection (wrong password, cipher, or plugin config).                                                                                               | The server was reached but refused the connection. Compare the password, cipher and plugin settings with the server's.                                                                                                     |
| The network is blocking the connection to this server — the handshake was reset or got no response. This usually means a firewall or censorship; try a different server. | The network between the computer and the server is cutting the connection. A different server, or a different network, is the way round it.                                                                                |
| Server cannot reach the public internet.                                                                                                                                 | The tunnel works but the server cannot get out to the internet. The problem is on the server.                                                                                                                              |
| Unexpected response from the test sentinel: ... / Internal error: ...                                                                                                    | Something unexpected happened. [Collect the logs](#collecting-the-logs). The one exception is "bridge unreachable"; see below.                                                                                             |

"DNS resolution failed." covers every other failure of one lookup. Hole looks the server's name up over {term}`DoH`, through
the **Resolver** you chose, and never through the computer's own DNS. The message appears when the resolver could not be reached
or did not answer in time, something on the network is interfering, the reply was not valid, or the resolver has no
address for the name. On a filtered network the usual cause is the resolver, not a typo. Try another **Resolver**, or see
**Allow insecure bootstrap** in [Settings](settings.md#dns-forwarder); then check the address in the config. A config
whose address is already an IP address never gets this result.

A message that begins "Internal error: bridge unreachable" means the test could not run: it goes through the
{term}`bridge`. On a
Mac the bridge is installed the first time you connect, so the servers Hole tests when you import them show this until
then. It also appears for an account that is not allowed to talk to the bridge. Connect once (see
[Installing Hole](install.md#administrator-rights)), then press **Test** again.

A message "Server test failed: Hole blocks IPv6 on this computer while it is connected ..." means the test failed, but
perhaps only because [this connection blocks IPv6](#ipv6-on-windows). The server, an address in **Resolver IPs** or the
resolver the plugin looks up its {term}`ECH` config at is an IPv6 one, or may be. The card keeps its last result.
Disconnect, then press **Test** again.

If you run the server yourself, check its side as well: Postern's
[Operations](https://postern.readthedocs.io/en/latest/operations/index.html) pages cover logs and the state of each
connection.

## Connection failures

If Hole says **Connection failed**, a message explains why. Hole writes the first six messages below, and the
network-blocked one, itself and shows them as they are. Every other row is a message the {term}`bridge` sent, and Hole
puts the prefix "Bridge error:" in front of it, for instance "Bridge error: server hostname is not a valid DNS name".
Where a message contains "(1234ms)", the number is how long the attempt ran, in milliseconds.

| Message                                                                                                                                            | What it usually means                                                                                                                                                                                                                                                                                                                               |
| -------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No server is selected. Open the Dashboard and select a server before connecting.                                                                   | Click a server card to select it.                                                                                                                                                                                                                                                                                                                   |
| The Hole bridge must be installed to connect.                                                                                                      | You chose **Later** at the setup prompt. Connect again and choose **Install**. See [Installing Hole](install.md#administrator-rights).                                                                                                                                                                                                              |
| An interrupted uninstall or update left Hole's service disabled; it must be repaired to connect.                                                   | You declined the **Repair** prompt. Connect again and choose **Repair**.                                                                                                                                                                                                                                                                            |
| The Hole service is disabled on this computer; it must be enabled to connect.                                                                      | You declined the **Enable** prompt. Connect again and choose **Enable**.                                                                                                                                                                                                                                                                            |
| The Hole service is being changed by an uninstall, a repair or an update that is in progress. Try again when it finishes.                          | Wait for that to finish, then connect again.                                                                                                                                                                                                                                                                                                        |
| The network is blocking the connection to this server ...                                                                                          | Same as the test result of that name above.                                                                                                                                                                                                                                                                                                         |
| Nothing came back through the tunnel (1234ms). Either the proxy connection could not be established, or the server cannot reach your DNS resolver. | Check the server with **Test**. If it passes, try another **Resolver** in [Settings](settings.md#dns-forwarder).                                                                                                                                                                                                                                    |
| Could not open a connection into the tunnel (1234ms). Every attempt to open one failed outright.                                                   | Hole cannot tell which side refused: the local proxy, or the connection onward to the server. Check the server with **Test**.                                                                                                                                                                                                                       |
| The tunnel did not finish connecting (1234ms). The connection to the server was still being set up ...                                             | The server is slow, or unreachable from this network.                                                                                                                                                                                                                                                                                               |
| this computer has no network route to a secure DNS resolver                                                                                        | Check that the computer is connected to the Internet. If it is, its network has no route to the address of your **Resolver**: choose another one in [Settings](settings.md#dns-forwarder).                                                                                                                                                          |
| could not reach a secure DNS resolver / a secure DNS resolver did not respond in time / the connection to a secure DNS resolver failed             | Hole looks up the server's name through the **Resolver** over {term}`DoH`, and could not reach it. Try another resolver, or see **Allow insecure bootstrap** in [Settings](settings.md#dns-forwarder).                                                                                                                                              |
| a secure DNS resolver presented a certificate that could not be verified ...                                                                       | Something on the network may be intercepting encrypted connections. Try another network.                                                                                                                                                                                                                                                            |
| could not resolve the proxy server address via secure DNS                                                                                          | The resolver answered but has no address for the server's name. Check the address in the config.                                                                                                                                                                                                                                                    |
| a secure DNS resolver returned a reply that is not valid DNS                                                                                       | The resolver's answer was unusable. Try another **Resolver**.                                                                                                                                                                                                                                                                                       |
| server hostname is not a valid DNS name                                                                                                            | The address in the config is not a valid domain name. Check it for typos.                                                                                                                                                                                                                                                                           |
| tunnel_mode=full with proxy_http requires the SOCKS5 listener ...                                                                                  | **HTTP** is on without **SOCKS5**. See [Settings](settings.md#local-proxy-server).                                                                                                                                                                                                                                                                  |
| local_port and local_port_http must differ ...                                                                                                     | **SOCKS5** and **HTTP** are both on and use the same port. Change one.                                                                                                                                                                                                                                                                              |
| Hole could not remove a route that an earlier connection left behind. Try again, or restart the computer.                                          | A route of an earlier connection is still in the computer's route table. If trying again does not help, a restart clears it.                                                                                                                                                                                                                        |
| Hole cannot reach this server: the server has an IPv6 address ...                                                                                  | Turn IPv6 on, or use a server with an IPv4 address. On Windows, see [IPv6 on Windows](#ipv6-on-windows).                                                                                                                                                                                                                                            |
| Hole's network adapter, or its IPv6, went away while its routes were being added                                                                   | Something turned IPv6 off for Hole's adapter, or removed it, during the connect. Connect again.                                                                                                                                                                                                                                                     |
| Hole's network adapter has no IPv6, and IPv6 could not be blocked                                                                                  | Windows. Hole did not connect, because IPv6 could have gone around the tunnel. Try again, or restart the computer. If it comes back, [collect the logs](#collecting-the-logs).                                                                                                                                                                      |
| Hole cannot use your DNS resolvers: they all have IPv6 addresses ...                                                                               | IPv6 is off on this computer, or the network has none. In [Settings](settings.md#dns-forwarder), add an IPv4 address to **Resolver IPs**, or choose another **Resolver**.                                                                                                                                                                           |
| Hole's packet engine stopped while the connection was being set up                                                                                 | A fault inside Hole. Connect again, and [collect the logs](#collecting-the-logs) if it comes back.                                                                                                                                                                                                                                                  |
| Hole's network adapter got no IPv4 from Windows within 5 seconds ...                                                                               | Something on this computer may be turning IPv4 off for new network adapters. Check your security software and, on a work computer, its policies, then connect again.                                                                                                                                                                                |
| Windows took the address of Hole's network adapter away while the connection was being set up                                                      | Connect again. If it happens every time, something on this computer changes new network adapters. Check your security software and, on a work computer, its policies.                                                                                                                                                                               |
| the network adapter '...' has the address 10.255.0.1/24, and Hole's adapter needs 10.255.0.1/24 ...                                                | Another network adapter uses Hole's own address. Close the program that the named adapter belongs to, or give that adapter another address, then connect again.                                                                                                                                                                                     |
| wintun.dll not found ... / wintun.dll load failed ...                                                                                              | Part of the Windows install is missing or damaged. Reinstall Hole.                                                                                                                                                                                                                                                                                  |
| route setup failed: the route record bridge-routes ... cannot be read ...                                                                          | The file in which Hole notes the routes it adds is damaged, or is from a newer version of Hole. Do what the message says: the restart removes those routes. On Windows choose **Restart**, not **Shut down**. If it says to delete the file, that is in `C:\ProgramData\hole\state` or, on a Mac, `/var/db/hole/state`, and needs an administrator. |

A message that is not here, or one that keeps coming back, is a reason to [collect the logs](#collecting-the-logs).

### IPv6 on Windows

Hole connects whether IPv6 is on or off. While it is connected and its own adapter has no IPv6, Hole blocks the
computer's IPv6, except to the server and what stays on the local network to keep it working, so that none goes around
the tunnel. The same holds where another adapter has IPv6 and only Hole's does not, as with security software that turns
IPv6 off for new adapters. Programs then use IPv4, and what has only an IPv6 address is out of reach until you
disconnect. This is decided at each connect: after you turn IPv6 on, connect again.

A server with an IPv6 address needs IPv6 on. It can be off for one adapter, in its properties under **Internet Protocol
Version 6 (TCP/IPv6)**, or for the computer, in the registry: see Microsoft's
[Configure IPv6 for advanced users](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-ipv6-in-windows).

### A connection that Hole keeps trying

**Reconnecting...** means that a connection Hole should have, such as the one it makes when the computer starts, failed, and
that Hole tries it again. The first wait is 5 seconds, and each one after it is twice as long, up to 5 minutes. When the
computer gets a network, or changes to another one, Hole tries at once. In SOCKS-only mode it does not follow the network
and only waits. When you change the server or another setting, Hole tries at once with the new one.

To stop it, choose **Disconnect**. To connect to something else from the command line, disconnect first: `hole proxy start`
answers "Hole is reconnecting. Disconnect first."

**Unblock Network** lifts the block and turns **Lockdown** off, and Hole goes on trying. With **Lockdown** off, traffic leaves
outside the tunnel until the connection is up. If it does not come up, [collect the logs](#collecting-the-logs):
`bridge.log` holds the reason each try failed.

### A connect that does not end

Windows can remove Hole's network adapter during a connect. Hole then tries again until it connects, and the app keeps
showing **Connecting...**. If something on the computer removes the adapter every time, choose **Disconnect** to end it.
Until then, a change of **Lockdown** or of the filters, and an update of Hole, wait. They are carried out after the
disconnect. If you shut Windows down meanwhile, **On system startup** waits in the same way when it starts again.

## A system folder Hole cannot use

On a Mac, setup or an update can stop with a message that begins "Hole does not put its service where someone other than
root can change it". Hole's service runs with administrator rights, so Hole installs it only in system folders that nobody
else can change and that it can check. The message names each folder to fix (`/Library`,
`/Library/PrivilegedHelperTools` or `/Library/LaunchDaemons`), what is wrong with it and what to do. Fix them all, then
try again. Until you do, a Hole that was already installed keeps running as it was. If `/Library` itself is a link, is
not a folder or cannot be checked, the folders in it are not looked at yet, and the next try can name them.

Where the message gives commands, run them in Terminal:

| Command in the message      | What it fixes                                                          |
| --------------------------- | ---------------------------------------------------------------------- |
| `sudo chown root:wheel ...` | The folder belongs to another account. It gives it back to the system. |
| `sudo chmod go-w ...`       | The folder's permissions let other accounts write in it.               |
| `sudo chmod -N ...`         | The folder's access list lets other accounts change it. It is removed. |

The other problems have no command:

| What the message says               | What to do                                                              |
| ----------------------------------- | ----------------------------------------------------------------------- |
| it is a link                        | Hole does not work through a link. Replace the link with a real folder. |
| it is not a folder                  | Move what is there out of the way.                                      |
| it could not be opened or checked   | The message includes the error from macOS. Try again.                   |
| it is missing and could not be made | The message includes the error from macOS. Try again.                   |

If one of the last two stays when you try again, [collect the logs](#collecting-the-logs) and report it as described in
[Getting help](#getting-help).

Any problem above with `/Library` or `/Library/Application Support`, which hold Hole's plugin folder, also stops a
connection to a server that uses a plugin. The message begins "Hole will not run its bundled plugin". Fix the
folder as the message says, then restart the computer: Hole checks the folder when its service starts.

### A folder an update cannot use

On a Mac, an update can also stop with a message that begins "Hole does not prepare an update where someone other than root
can change it". Hole prepares an update in `/var/db/hole/state`, so nobody but the system may be able to change that
folder, `/var/db/hole` or `/var/db`. Nothing was updated, and Hole keeps running as it was, connected or not. The message names
each folder to fix and what is wrong with it. The commands and the other steps are the ones above; run every command in the
message, then update again.

The commands change the named folders and not the files in them. If a file in `/var/db/hole/state` belongs to another
account, Hole does not use it once the folder is the system's again, so check your server and the **Lockdown** setting
after the update.

The message "an update needs Hole's installed service, and this bridge was started by hand" means the app is talking to a
{term}`bridge` that someone started from a terminal. End that bridge, restart the computer so that Hole's own service
answers, connect once, then update again.

## An update that did not finish with your settings

When Hole's service starts after an update, it brings its own files to the form the new version uses. If it cannot do
that with one of them, connecting and changing a setting stop with a message that begins "Hole could not finish updating
its settings" and names the file. The dashboard shows the message in place of your settings, and Hole does not connect by
itself when the computer starts, whatever you chose. **Disconnect** and **Unblock Network** still work. The service tries again each time it
starts, and it starts with the computer. Restart the computer first.

If the message comes back, its wording says what is wrong:

| What the message says about the file | Common causes                                                                                                                                                               |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| it could not be read                 | The file has a second name (a hard link), which Hole does not accept in its folder; or another program holds the file open, or the system does not let the service read it. |
| it could not be saved                | The disk is full, or something other than a file has the file's name.                                                                                                       |
| it is not a file                     | A folder or a link has the file's name.                                                                                                                                     |

If the disk is full, make room. Otherwise move the file that the message names out of Hole's folder, which needs
administrator rights. Then restart the computer.

| System  | Folder                      |
| ------- | --------------------------- |
| Windows | `C:\ProgramData\hole\state` |
| macOS   | `/var/db/hole/state`        |

`bridge-target.json` and `bridge-startup.json` hold the server you used before the update. If you moved either of them
and your server is missing afterwards, import it again. The file you moved holds the server's password: delete it when
Hole works again.

## Settings that Hole could not read

Your servers and settings are in `bridge-settings.json`, in the same folder. When Hole cannot read the file, it does not
connect by itself when the computer starts, because it cannot tell whether you chose **Do not connect**. The dashboard
says which case it is:

- **The defaults are shown.** The file is damaged, or it is not one that Hole may use. The first change you make starts
  from the defaults, and Hole keeps the old file beside the new one, with `.unreadable.bak` at the end of its name. Import
  your servers again.
- **No settings are shown.** The file may be good, but the system did not let Hole's service read it, for example because
  another program holds it open. Restart the computer. If the message comes back, move the file out of the folder, restart
  again, and import your servers.

After an update from Hole 0.7, the dashboard can say that Hole could not use `bridge-target.json` or
`bridge-startup.json`, because the file was damaged. It names each file until you have set again what was in it:

- `bridge-target.json` held the server you used before the update. Import your servers again.
- `bridge-startup.json` held your choice for **On system startup**, and the last server you used. Choose **On system
  startup** again, also if it already shows the choice you want. If no server is listed, import your servers again.

The damaged files can hold a server's password. Connect once: Hole then moves the damaged `bridge-target.json` aside.
After that, delete `bridge-startup.json` and `bridge-target.json.unreadable.bak`, if they are there. Do not delete
`bridge-target.json`: from then on it is where Hole keeps whether it is to be connected.

## A theme that is not saved

Hole keeps your theme in a folder of your own account. If you pick a theme and it goes back, a message gives the reason,
and in most cases names a file in that folder.

| System  | Folder                               |
| ------- | ------------------------------------ |
| Windows | `%APPDATA%\hole`                     |
| macOS   | `~/Library/Application Support/hole` |

| What the message says                         | What to do                                                                                                                                                                                     |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Your account may not open or replace the file | On a Mac, if Hole shows the dialog "Settings cannot be saved" when it starts, run the command from the dialog. Otherwise move the file out of the folder. Then quit Hole and open it again.    |
| The file could not be read or saved           | Quit Hole and open it again. If the message comes back, close programs that may hold the file open, and make room if the disk is full. If that does not help, move the file out of the folder. |
| The file is not a file                        | A folder or a link has the file's name. Move it out of the folder, then quit Hole and open it again.                                                                                           |
| A newer version of Hole wrote your settings   | Update Hole.                                                                                                                                                                                   |

After an update from Hole 0.7.2 or earlier, the dialog **Settings could not be loaded** means that Hole could not use the
old `config.json` in this folder. The file is left as it is, and Hole starts with the default theme: pick yours again. The
file holds the passwords of your servers, so delete it when you no longer need it.

On a Mac, Hole 0.7.2 or earlier could leave the folder to the administrator account when it was started with `sudo`. Hole
then shows the dialog **Settings cannot be saved** when it starts. The command in the dialog gives the folder and the files
in it back to you, and you keep your theme.

If you move `ui.json` out, or `config.json` while there is no `ui.json` yet, Hole starts with the default theme and you
pick yours again. Hole makes `layout.json` and `settings.lock` again by itself.

## A notice about Hole's folder

Hole checks the permissions of its service's folders each time the service starts, which it also does after an install or an
update. The notice stays in the dashboard, for every account, until the service starts again and finds nothing wrong.

| The notice says                                             | What Hole did                                                                       | What to do                                                                             |
| ----------------------------------------------------------- | ----------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| Other accounts on this computer could change Hole's folder. | It closed the folder to them and kept your settings, **Lockdown** included.         | Check that the servers and the filter rules are yours. Restart the computer.           |
| Hole's folder had been replaced by a link to another place. | It removed the link and made the folder again. What the link led to is still there. | Check your settings, **Lockdown** included: some may be missing.                       |
| Hole cannot use its log folder, so it runs without a log.   | It started without a log. It installs no update until the folder can be used.       | Delete `C:\ProgramData\hole\logs` or, on a Mac, `/var/log/hole`. Restart the computer. |

A program that already had the folder open keeps its access until you restart the computer.

### A service that does not start on Windows

If Hole's service cannot repair its folder, it stops, and it may write no new line in `C:\ProgramData\hole\logs\bridge.log`.
The reason is then in its exit code. In a terminal:

```powershell
sc.exe query HoleBridge
```

The number after `WIN32_EXIT_CODE` is an error of Windows, and `net helpmsg` with that number prints its text:

```powershell
net helpmsg 32
```

Error 32 means that another program has one of Hole's files open. End that program or restart the computer. For any other
number, restart the computer. If the service still does not start, [collect the logs](#collecting-the-logs) and report the
number as described in [Getting help](#getting-help).

On a Mac the reason is in `/var/log/hole/bridge.log`.

Hole may have closed the folder to other accounts before it stopped, and the dashboard does not show that later. On either
system, once the service starts, check that the servers and the filter rules are yours.

A program that holds Hole's lock file, `bridge-liveness.lock`, makes the service wait. `hole bridge unlock` then
refuses, saying that a bridge is running, and an uninstall fails. On a Mac an install fails too. End that program or
restart the computer.

### A service that cannot run on a Mac

If the program of Hole's service is missing or damaged, macOS refuses its signature, or it crashes as it starts, Hole gets
no answer at all, not even an error. After 10 seconds the app shows **Bridge not responding**, and a command in a terminal
waits until you press Ctrl+C.

Install the service again: choose **Uninstall Helper...** from the **Hole** menu, then **Connect**, and choose **Install**
when Hole asks. If the network is blocked meanwhile, see [Restoring internet access](#restoring-internet-access).

## Restoring internet access

Hole changes the computer's routes and DNS settings to send traffic through the tunnel, and it puts them back when it
disconnects. If it is stopped in the middle, or the {term}`kill switch` is holding traffic back, the computer can be left
without internet. Work down this list and stop when the internet is back. The first two steps need no terminal.

1. **Disconnect or Unblock Network.** Choose **Disconnect** in the {term}`tray` menu. If the tray menu shows **Unblock
   Network (disconnects, turns Lockdown off)**, choose that: it removes the block and turns the {term}`kill switch` off.

   The item is there also while Hole cannot reach its bridge, if the network may be blocked. If the bridge does
   not answer within 10 seconds, a message says so and names the next steps. The bridge can still answer later and lift
   the block, and the message stays open until you close it. If the network is still blocked, go on to the next step.

   If your account is [not allowed to use the bridge](connect.md#an-account-without-access-to-the-bridge), both items ask for
   an administrator. When the bridge hangs, **Disconnect** then stays at **Disconnecting...** without a message, and
   **Unblock Network** shows one 10 seconds after the prompt is confirmed: go on to the next step. If something other than
   Hole has removed the block, **Unblock Network** stays in the menu until Hole next connects, disconnects or unblocks.

1. **Restart the computer.** First write down the commands of the next step: after the restart **Unblock Network** may
   not be in the menu, and without internet you may be unable to open this page again.

   If an uninstall, a repair or an update of Hole is in progress, let it finish first, then
   start again at the first step: it is changing the service, and a restart can leave it disabled. The status does not
   always read **Bridge being changed** then. If it does not finish, restart.

   If the status is **Bridge disabled** or **Bridge needs repair**, go on to the next step: a
   restart does not start the bridge then. Otherwise Hole's bridge starts with the computer, and when it starts it cleans
   up the routes and plugin processes that a crashed run left behind. After updating from 0.6.0, 0.7.0 or 0.7.1 on macOS, a plugin left
   running by a crashed bridge of that release keeps running until you restart the Mac. If **Unblock Network** is in
   the tray menu afterwards, choose it.

1. **Stop the bridge and unlock from a terminal.** Do this if you still have no internet, or if you
   cannot restart. This step needs an administrator terminal, so it is for someone comfortable
   with one. `hole bridge unlock` refuses while Hole's bridge service is running, even when the app cannot reach it,
   so stop the service first, then unlock.

   On Windows, in PowerShell run as administrator:

   ```powershell
   Stop-Service -Name HoleBridge -Force
   (Start-Process -Wait -PassThru -FilePath hole -ArgumentList 'bridge', 'unlock').ExitCode
   ```

   `hole.exe` is a graphical program, so PowerShell would not wait for a plain `hole bridge unlock`; `Start-Process -Wait` makes it wait, and the number it prints is the result. `0` means the block is lifted. Anything else means
   unlock refused, could not lift the block, or could not save that the kill switch is off: run both lines again.

   If the internet is back but the number is not `0`, Hole's folder may have the wrong permissions, and running the lines again
   does not change that. The service repairs the folder when it next starts. If Hole blocks the network again after that, choose
   **Unblock Network** in its menu, or run both lines then. On a Mac the unlock line prints this.

   On a Mac, in Terminal:

   ```sh
   sudo launchctl bootout system/com.hole.bridge
   sudo /Applications/Hole.app/Contents/MacOS/hole bridge unlock
   ```

   On a Mac, if `launchctl bootout` says the service could not be found, it is already stopped: run the unlock line.
   If the unlock line answers that a bridge is running, wait a moment and run it again.
   If stopping the service does not finish, restart the computer and begin again from the top of this list. See
   the [command line reference](../reference/cli.md#hole-bridge-unlock). The bridge starts again the next time the
   computer starts.

If that did not fix it, run the network reset script.

### The network reset script

The script is not installed with Hole: it is `scripts/network-reset.py` in
[Hole's repository](https://github.com/bindreams/hole), and needs `scripts/_lib.py` saved in the same folder. You need
Python 3.9 or newer, and you may have to fetch the two files from another computer or a phone, since this computer has
no internet.

Run it from an administrator terminal. On Windows, open PowerShell as administrator and run:

```powershell
python network-reset.py
```

On a Mac, stop the bridge's launchd job first, so launchd does not start the bridge again behind the script, and then run
it:

```sh
sudo launchctl bootout system/com.hole.bridge
sudo python3 network-reset.py
```

What it does depends on the platform. Both remove Hole's split routes, restore DNS settings that an older version of
Hole recorded, if any, and flush the DNS cache; both need Hole's route records to find the host routes that lead to
your servers, name each record they cannot read, and print how to remove such a route by hand when they can read none.

- **Windows:** it stops the `HoleBridge` service, ends any bridge process and any `ex-ray` process, and removes Hole's
  network adapter.
- **macOS:** it ends bridge processes and `ex-ray` processes, and flushes the route table. It does not remove an adapter.
  It deletes Hole's split routes by prefix alone, so it also removes another program's routes on those prefixes, such as
  a running sing-box TUN's.

The script does not stop `galoshes`, the other plugin Hole ships, so a `galoshes` process left behind by a crashed
connection survives it. Restart the computer afterwards. If DNS still looks wrong, run it again with
`--force-dns-restore`: by default it restores only DNS settings that still look like Hole's own.

The script does not remove the block that Lockdown installs. Disconnect, Unblock Network and `hole bridge unlock` are the
steps that lift it.

## Collecting the logs

Choose **Help** → **Collect Logs...** in the dashboard. Hole gathers its logs into a zip file and asks where to save it.
Hole replaces the server's address in the logs with a placeholder token. The zip's `REDACTION.txt` lists what that does
not cover, such as older log lines. Read the logs before you post them anywhere public.

## Getting help

- A problem with the server, or a message that points at it, goes to whoever runs the server.
- A problem with Hole goes to [Hole's issue tracker](https://github.com/bindreams/hole/issues). Say which version you
  have, which operating system, what you did and the message you saw, and attach the zip if you are comfortable with it.
