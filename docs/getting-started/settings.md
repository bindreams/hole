# Settings reference

Everything Hole offers is on the {term}`dashboard`, apart from a few actions in the {term}`tray` menu. You do not have
to change any of it to use Hole: the defaults connect and carry all of the computer's traffic through the server.

Settings take effect the next time you connect. The exceptions are filters, which apply at once if Hole is connected, and
the login setting and the theme, which apply at once.

The dashboard has two columns. The left column holds **Servers** (see [Connecting](connect.md)), **Filters** and
**Settings**, and each section folds away when you click its title. The right column shows the connection.

## Filters

A {term}`filter` decides what Hole does with traffic to an address. Each rule has an address, a way of matching it and
an action.

The action is one of three:

| Action     | What Hole does                                 |
| ---------- | ---------------------------------------------- |
| **Proxy**  | Sends the traffic through the server.          |
| **Bypass** | Sends the traffic directly, around the tunnel. |
| **Block**  | Refuses the traffic.                           |

The matching says how the address is compared:

| Matching            | Address to type                | What it matches                                                              |
| ------------------- | ------------------------------ | ---------------------------------------------------------------------------- |
| **exactly**         | `example.com` or `203.0.113.7` | That domain or that IP address only.                                         |
| **with subdomains** | `example.com`                  | The domain and everything under it, such as `www.example.com`. Domains only. |
| **wildcard**        | `*.example.com`                | A domain pattern: `*` stands for any run of characters and `?` for one.      |
| **subnet**          | `203.0.113.0/24`               | Every IP address in the block.                                               |

Hole reads the list from top to bottom and the last rule that matches decides, so a rule lower in the
list overrides one above it. The first row is the default rule, which sends everything through the server; it is locked
and cannot be edited, moved or deleted. Drag a rule by its handle to reorder it.

To add a rule, click **+ Add rule**, type the address, press Enter, and then pick the matching and the action from the
rule's drop-downs. A new rule starts as **wildcard** with the action **Proxy**. A rule Hole cannot apply, for instance a
subnet that is not valid, shows a **⚠** that says why ("Rule not applied: ..."). The **⚠** appears only while Hole is
connected, because it is the running connection that rejects the rule.

To see what the rules do, type a domain or an IP address into **Test filtering**. It reports the action and the rule that
decided it.

```{dropdown} How domain rules find a name
For web traffic Hole reads the name from the start of the connection: the server name a TLS connection announces, or the
`Host` header of plain HTTP. A domain rule matches on that name, so it cannot match a connection that hides it. UDP
traffic is matched by IP address only.
```

## Settings

### Start Hole on login

Starts Hole when you sign in to the computer. Hole starts in the tray without opening the dashboard. It is the same
setting as **Start at Login** in the tray menu, and it reads the operating system's current state, so a change made in
Windows or macOS shows up here.

### On system startup

What Hole does when the computer starts.

| Choice                 | What happens                                                                                                                            |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| **Do not connect**     | Hole does not connect.                                                                                                                  |
| **Restore last state** | Hole connects if the last thing you asked it to do was connect, and Hole has not since given up on the connection. This is the default. |
| **Always connect**     | Hole connects to the last server it connected to, even if you had disconnected.                                                         |

The {term}`bridge` carries out the choice, so the connection can come up before you sign in and without the dashboard open.
If the connection fails, for example because the network is not there yet, Hole
[keeps trying](troubleshooting.md#a-connection-that-hole-keeps-trying) until it is up or you disconnect.

The choice applies once each time the computer starts, after **Restart** and after **Shut down**. Waking from sleep or
hibernation does not count. What you do in Hole after turning the computer on comes first: the choice never undoes it.
[`hole bridge unlock`](../reference/cli.md#hole-bridge-unlock), run while Hole's service does not run, is not one of these
actions: if the choice has not been applied since you turned the computer on, it still applies when the service starts. When
Hole's service starts again while the computer runs, as after an update, Hole goes on as it was: a connection that was up
comes back, and one you ended stays ended. Installing Hole does not apply the choice either.

On Windows, Hole sometimes applies the choice only about a minute after you turn the computer on.

On Windows, Hole can sometimes not tell whether your last connect, disconnect, unblock, exit or install came before you
turned the computer on, mostly when the computer sleeps soon after you turn it on. It then lets that action stand and skips
the choice until the computer is next turned on. If the Windows System log is emptied before Hole has read in it that the
computer was turned on after **Shut down**, Hole does not apply the choice for that time. **Restart** is not affected.

If the Windows Event Log cannot be read, for example because its service is turned off, Hole cannot tell turning the
computer on after **Shut down** from a later start of its service. **Always connect** then connects at every start of the
service, also after you chose Exit, and **Do not connect** leaves the connection as it was, so Hole may come up connected.
It disconnects once the log can be read, even hours later, unless you connected, disconnected, unblocked the network or
exited Hole since you turned the computer on. What applies then is the choice set at that moment, and changing the setting
does not count as one of those actions, so Hole may also connect then. After **Restart** the choice applies at once as
usual, and in the same way once more when the log can be read. While the Event Log runs but does not answer, Hole connects
only when you click Connect.

### Theme

**Light**, **Dark** or **System**. **System** follows the operating system's theme and changes when it does. The default
is **Dark**.

### Local proxy server

Hole's tunnel needs no setup in the apps you use: the {term}`TUN` device catches their traffic. The local proxy server is
for the occasional app that you want to point at Hole yourself. It is a proxy that listens on this computer only.

| Control                        | What it does                                                                                              |
| ------------------------------ | --------------------------------------------------------------------------------------------------------- |
| **Local proxy server**         | The master switch. Off, Hole opens no port you can point an app at, and the next two keep their settings. |
| **SOCKS5**                     | A SOCKS5 proxy on the SOCKS5 port. On by default.                                                         |
| **HTTP**                       | An HTTP proxy on the HTTP port. Off by default.                                                           |
| **SOCKS5 port**, **HTTP port** | The ports to listen on. The HTTP port shows only when **HTTP** is on.                                     |

With **Local proxy server** on, two rules apply, and connecting fails with a message that says so when one is broken.
**HTTP** cannot be on alone: turn on **SOCKS5** as well, or turn **HTTP** off. When both are on, their ports must
differ. With **Local proxy server** off, neither rule applies, although the two port fields still turn red when both
listeners are on with the same port.

### DNS forwarder

A DNS lookup turns a website's name into an address. With the forwarder on, which is the default, Hole sends the
computer's lookups to the resolver you pick, through the tunnel, so the network you are on does not see them. Turned off,
Hole leaves the computer's DNS settings alone.

| Control                      | What it does                                                                                                                                          |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Protocol**                 | How Hole talks to the resolver: **DNS over HTTPS** (the default), **DNS over TLS**, **Plain TCP** or **Plain UDP**.                                   |
| **Resolver**                 | **Cloudflare** (the default), **Google**, **Quad9**, **OpenDNS**, **AdGuard**, or **Custom...**.                                                      |
| **Resolver IPs**             | Shown only while the saved resolver list matches no preset: one or more IP addresses, separated by commas. Hole tries them in order, first one first. |
| **Allow insecure bootstrap** | Off by default. See below.                                                                                                                            |

Choosing **Custom...** on its own does not reveal **Resolver IPs**: the row appears only when the saved list is already
custom, for instance after the config file was edited by hand. A custom resolver must speak {term}`DoH`, because Hole
always looks the server's name up over DoH through these IPs before it connects, whatever **Protocol** you chose. The
presets all do.

**Plain UDP** works only when the connection to the server can carry UDP: with no plugin, or with {term}`galoshes`.
With {term}`ex-ray` the lookups fail. The other three protocols work with any plugin.

The resolver also answers the lookup that {term}`ex-ray` makes for its {term}`ECH` settings.

```{dropdown} What "Allow insecure bootstrap" means
Before it connects, Hole must turn your server's name into an address. It does that over {term}`DoH`, through the
resolver you picked, and never through the computer's own DNS, because the network can read and alter those lookups. If
the secure lookup fails, Hole stops and says why, for instance that a resolver's certificate could not be verified, which
can mean something on the network is interfering.

With **Allow insecure bootstrap** on, a failed secure lookup falls back to the computer's ordinary DNS. Hole then
connects, but the network can see which server you looked up and could have changed the answer. The setting applies
whether or not the forwarder is on.

While the [kill switch](#lockdown) is blocking, this fallback does not work: the computer's own DNS is blocked like
everything else. Choose another resolver, or Disconnect and connect again.
```

## The right-hand column

- **The power button and status.** Click the button to connect or disconnect. The status reads **Disconnected**,
  **Connecting...**, **Reconnecting...**, **Connected**, **Disconnecting...**, **Connection failed** or **Disconnect
  failed**. A click while it connects or reconnects disconnects. That also lifts a [block](#lockdown) that was already up, and **Lockdown** stays on. The status
  also shows a connect or disconnect that Hole runs by itself, such as the connection it makes when the computer starts.
  In place of **Disconnected** it reads **Checking status...** or names why Hole cannot reach its
  bridge, as the [tray](connect.md#the-tray) does.
- **Disconnect (lifts the block).** A button shown while a [block](#lockdown) is in force with no connection running.
  **Lockdown** stays as it is. It reads **Disconnect** when no block is known of but a connection may still be running,
  as while the status is **Checking status...**.
- **The address.** The public IP address websites see, with its country's flag. Hole looks it up when the connection
  state changes and once a minute while the dashboard is visible, not while it is hidden or minimized. The copy button
  beside it copies the address.
- **The graph and the figures.** Throughput over the last minute, then **Downloaded**, **Uploaded**, **Download speed**,
  **Upload speed** and **Uptime**. The figures read `--` while the bridge does not answer your account.

### Diagnostics

Five dots, from the app to the internet. Gray is unknown, green is fine and red is a problem. They are coarse checks.

| Dot            | What it shows                                                                                                   |
| -------------- | --------------------------------------------------------------------------------------------------------------- |
| **App**        | Green whenever the dashboard is running.                                                                        |
| **Bridge**     | Red when the bridge's last start or stop failed, or the proxy or its plugin stopped on its own while connected. |
| **Network**    | Green when the computer has a default route. Hole does not probe it.                                            |
| **VPN Server** | The selected server's last test: red after a failed one. Hover over the dot to read the result.                 |
| **Internet**   | Green only after a **Test** passed, not merely after connecting. Gray otherwise, never red.                     |

### Capabilities

Two dots that describe the current connection. Both are gray while Hole is disconnected, and while the bridge does not answer your account.

| Dot             | What it shows                                                                                                                                                               |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **UDP proxy**   | Green when the connection can carry UDP traffic. Red with a plugin that carries TCP only, such as ex-ray: Hole then drops the UDP traffic that would go through the server. |
| **IPv6 bypass** | Red when a **Bypass** rule cannot send IPv6 traffic around the tunnel: the network has no working IPv6, or Hole blocks it.                                                  |

## The tray menu

The items are listed in [Connecting](connect.md#the-tray). **Start at Login** is described above, and **Lockdown** below.

### Lockdown

**Lockdown** is the {term}`kill switch`, and it is off by default. Click the item in the tray menu to turn it on or off.

The menu item shows **Lockdown: On** when the switch is on and the block is in force. **Lockdown: On (warning: not
engaged)** means the switch is on but no block is in force right now. Connect to engage it; if you turned Lockdown on
while connected, disconnect and connect again. **Lockdown: Unknown** means the bridge has not answered since the app started, or
did not say whether it turned Lockdown on or off.

**Disconnect** lifts the block and leaves Lockdown on, so the next connection installs it again. With no connection
running, the menu item reads **Disconnect (lifts the block)**.

While a block is in force, or may be, the menu offers **Unblock Network (disconnects, turns Lockdown off)**. It removes the block
and turns Lockdown off; despite its label, a running connection stays up. If Hole cannot reach its bridge, [Troubleshooting](troubleshooting.md) has the
command-line route.
