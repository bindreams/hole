# The kill switch

A tunnel protects you only while it is up. If it drops and the machine falls back to its ordinary route, applications
carry on, now unencrypted and visible to the network, and nothing tells you. A {term}`kill switch` closes that gap:
while it is in force, traffic that would leave the machine outside the tunnel is blocked instead of sent. Hole's kill
switch is the **Lockdown** item in the tray menu. It is off by default.

## A block in the operating system's firewall

The kill switch is a block in the operating system's own firewall, installed by the {term}`bridge`. It is not a check
inside Hole: a firewall rule stays in force when Hole stops, crashes or is being updated, and a check in a program that
is not running does nothing. Windows holds the block as persistent filters in the Windows Filtering Platform; macOS
holds it as a ruleset that Hole loads into the `pf` packet filter.

While the block is in force, an outgoing connection is allowed only if it is one of these:

- traffic to the machine itself (loopback), multicast and broadcast between its programs included;
- traffic through Hole's own {term}`TUN` device, so [everything the tunnel carries](tun.md) flows normally;
- traffic to your {term}`Shadowsocks` server's address, from any program, since Hole's own connection to it has to leave
  outside the tunnel;
- on Windows, anything run from the files of Hole's own programs: the bridge, its plugins, and the program that the
  {term}`galoshes` plugin unpacks. They are identified by their file. The bridge, the app and the `hole` command line
  are one file, so the app's own connections pass too;
- on macOS, TCP and UDP from the bridge and the plugin, which are identified by the user and the group they run as. The
  app itself runs as you, so its own connections are blocked;
- on Windows, the messages by which a computer gets its address and finds the devices and the router on its own network
  (DHCP, IPv6 neighbor and router discovery), so that it is back online after the network was gone for a moment.

The connections the bridge opens for a **Bypass** rule are its own, so Bypass traffic still leaves. The one exception is
a ping on macOS, whose firewall does not know which program sent it.

Everything else is blocked, and that includes devices on your local network, such as a printer or a file server. The
block stops connections leaving the machine and does nothing about incoming ones.

## When the block is in force

Ticking **Lockdown** records a preference, which the bridge keeps across disconnects and restarts. The block is not
installed until Hole next connects. During a connect, it goes up right after the routes, before DNS is pointed at the
tunnel. If you tick Lockdown while connected, nothing is blocked yet: the block arrives at the next connect, also one that
Hole makes by itself because the network changed.

A connect in SOCKS-only mode has no tunnel, so it installs no block, and one that is already in force stays.

After that, what happens to the block depends on whether you or Hole decided to disconnect. The **Rule** column names
the row of the contributor reference's [transition table](../contributing/architecture/kill-switch.md#transitions) that
states the case exactly.

| What happens                                                               | The block                                                                                                                             | Rule     |
| -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| The network drops and comes back, or the computer moves to another network | Stays in force, also while Hole connects again over the network it has then. If you ticked Lockdown while connected, it goes up first | T18      |
| Hole restarts the session to apply a changed setting                       | Stays in force                                                                                                                        | T10      |
| The bridge is restarted by an update                                       | Stays in force, and the new bridge takes it over                                                                                      | T10, T16 |
| A connect fails before it installs the block                               | A block already in force stays                                                                                                        | T3       |
| A connect fails while it installs the block                                | Windows: a block already in force stays. macOS: lifted                                                                                | T4       |
| Your first connect fails after the block went up                           | Lifted, also while Hole tries the connect again. On Windows, if the check that the boot-time part is in place fails, the block stays  | T5, T6   |
| Hole is reconnecting, and a try fails after the block went up              | Stays in force until Hole connects or you disconnect                                                                                  | T6       |
| You click **Disconnect**, or the power button to disconnect                | Lifted, whether or not a connection is running, also while Hole is still connecting. If it cannot be lifted, Hole says so             | T7, T8   |
| The Shadowsocks client or the plugin stops on its own                      | Lifted when the app next asks for the status, because Hole gives up and disconnects then                                              | T9       |
| The machine shuts down or restarts while Hole is connected                 | Windows: meant to stay in force, but nothing that spans a reboot has been measured. macOS: gone until Hole connects again             | T17      |
| You choose **Unblock Network** in the tray                                 | Lifted, and Lockdown is switched off. A connection that is running is not ended                                                       | T12      |
| You untick **Lockdown**                                                    | Lifted at once, while still connected                                                                                                 | T11      |
| You run `hole bridge unlock`                                               | Lifted, and Lockdown is switched off; it refuses while the bridge service is running                                                  | T13      |

The block follows one model: it holds while Hole is *meant* to be connected, and lifts when it is not. A disconnect you
asked for, and a connection Hole has given up on, both mean it is not, so the block does not trap a machine whose
tunnel Hole has abandoned. Hole notices a Shadowsocks client or plugin that stopped only when the app next asks the bridge
for its status. With no app running, for instance after a boot-time connect with the tray gone, the block stays until one
does.

Three rows read against what a kill switch is for: your first connect lifts its block when it fails, **Unblock Network** does not
disconnect although its label says it does, and with **Do not connect** the start of the computer lifts it. Hole does all three today. Open
issues track the last two: [#1282](https://github.com/bindreams/hole/issues/1282) and
[#1294](https://github.com/bindreams/hole/issues/1294).

With **Lockdown** off nothing is blocked while Hole is
[reconnecting](../getting-started/troubleshooting.md#a-connection-that-hole-keeps-trying), so traffic leaves outside the
tunnel until the connection is up. That includes the time in which Hole makes a running connection again after a change of
the network.

A connection that starts under the block looks the server's name up through the resolver you picked, which the block
lets through. The [insecure bootstrap fallback](../getting-started/settings.md) does not work while the block is up.

``````{important}
If you are left with a block, choose **Disconnect** in the tray or the dashboard. When the app cannot reach the bridge,
stop the bridge service and run [`hole bridge unlock`](../reference/cli.md#hole-bridge-unlock) as an administrator:

`````{tab-set}
---
sync-group: os
---
````{tab-item} Windows
:sync: windows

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

[Restoring internet access](../getting-started/troubleshooting.md#restoring-internet-access) has the whole procedure.
``````

## What the block does not do

A connection that the list permits is not inspected: the server connection
leaves outside the tunnel by design, and the programs of Hole itself are trusted to behave. It also protects
only the computer it runs on, and only outgoing traffic.

The [contributor reference](../contributing/architecture/kill-switch.md) has the platform differences, how the block
and the tunnel are reconciled toward the state you last asked for, and the cases in which a block outlives a connection.

```{dropdown} Where in the code
The permitted set: `Routing::install_lockdown` in {src}`crates/tun-engine/src/routing.rs` and the platform code under
{src}`crates/tun-engine/src/routing/failclosed/`. The decisions in the table: `cover_step` and
`teardown_cover_disposition` in {src}`crates/bridge/src/reconciler.rs`; the events that produce them are
`SessionEvent` in {src}`crates/bridge/src/target.rs`.
```
