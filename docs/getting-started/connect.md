# Connecting

With a {term}`config` file and Hole installed, connecting takes three steps: import the config, switch Hole on, and
check that it works.

## Opening the dashboard

The {term}`dashboard` is Hole's main window. It opens by itself when Hole starts, unless Hole was started in the tray only. If you
closed it, click Hole's icon in the {term}`tray` or choose **Dashboard...** from the tray menu.

## Importing the config

There are three ways to import a config.

- Click **+ Import servers from file** under **Servers**.
- Choose **File** → **Import...** (Ctrl+O on Windows, Cmd+O on a Mac). On a Mac the menu bar is at the top of the screen
  and shows while the dashboard is open.
- Drag the config file onto the dashboard window.

Hole reads the file, adds its servers to the list and shows a message such as "Imported 1 server(s)." If a server is
already in the list, the message says "No new servers — already in the list." If something is wrong with the file, a
dialog says what, for instance that the file is not valid JSON or that it names a plugin Hole does not ship. A file is
imported whole or not at all: if one server in it is refused, none of its servers are added.

Hole imports `.json` files only. It does not read `ss://` links or QR codes.

## Testing the server

Each server is a card in the list.

- The name is the config's `remarks` field, or the address and port if it had none.
- The badge shows which plugin the server uses, if it uses one.
- The dot is gray for a server that has not been tested, green for one that answered and red for one that did not.
  Hover over it to read the message.
- **Test** checks the server on demand, without switching Hole on. Hole also tests every server it imports. The test
  runs in Hole's {term}`bridge`, so on a Mac it works only once the first connect has installed the bridge: until then,
  the dots of imported servers turn red with a message that begins "Internal error: bridge unreachable". Connect once, then test again.
- The **✕** removes the server from the list at once.

Click a card to select it. The selected server is the one Hole connects to. After an import, if no server in the list is
selected, Hole selects the first one.

A red dot does not stop you from trying to connect, but it says why a connection is likely to fail. The messages are
listed in [Troubleshooting](troubleshooting.md#test-results).

## Switching Hole on

Click the round power button at the top of the right-hand column. The status next to it changes from **You are
Disconnected** to **Connecting...** and then **Connected**. Clicking the button again while it says **Connecting...**
ends the attempt, and the status reads **Disconnecting...** until it has stopped. That also lifts a
[block](settings.md#lockdown) that was already up, and **Lockdown** stays on.

You can also choose **Connect** from the tray menu.

If Hole says **Connection failed**, a message names the reason. [Troubleshooting](troubleshooting.md) lists them.

On a Mac, the first connection asks to install Hole's background helper; see
[Installing Hole](install.md#administrator-rights).

## Checking the connection

Under the status, Hole shows the public IP address that websites see for this computer, with the flag of the country it
is in.

1. Before you connect, note the address and flag: they are your internet provider's.
1. Connect. After a moment the address and flag change to the server's. Websites now see the server's address.
1. If you want a second opinion, open a "what is my IP" website in a browser. It should show the same address.

Hole looks the address up with a request to Cloudflare, so Cloudflare sees it; while connected, the request goes through
the tunnel. A `--` shows before the first lookup has answered, and again whenever a lookup fails.

If the address does not change, or no website loads, see [Troubleshooting](troubleshooting.md).

## Switching Hole off

Click the power button again, or choose **Disconnect** from the tray menu. **Disconnect** also ends a connect that is
still under way, wherever you started it, and one that waits for your answer in an administrator prompt.

Closing the dashboard window does not disconnect: Hole keeps running in the tray. To disconnect and quit, choose **Exit**
from the **File** menu or the tray menu.

Exit cancels an update that Hole is still downloading or asking you about. Hole offers it again when it next starts and
finds it. An update that Hole's service has already taken over is still installed.

Hole first finishes the changes you made to the settings and to **Lockdown**. If one of them fails, Hole disconnects but
stays open and tells you why, and what else it had cancelled. A change that is waiting for your answer in an administrator
prompt is not saved. While the prompt is for a **Disconnect**, a change of **Lockdown** made after it is not carried out.
While the prompt is for **Unblock Network**, Hole stays open until you answer it.

Closing the dashboard does not stop a change you have just made. If it then fails, Hole tells you in a message.

## The tray

Hole puts an icon in the {term}`tray`: the notification area at the right of the Windows taskbar (it may be tucked under
the **^** arrow), or the menu bar on a Mac. Click the icon to open the dashboard. Right-click it for a menu.

The menu shows the status, a **Connect** or **Disconnect** item, **Start at Login**, **Lockdown**, **Dashboard...** and
**Exit**. When a new version is found, an **Install Update (v...)** item with the version appears too. While a block
is in force, so does an **Unblock Network** item, and with no connection running, **Disconnect (lifts the block)** beside
**Connect**. Unless Hole knows that Lockdown is off, **Unblock Network** is also there while a connect or disconnect is under way, including the
connection Hole makes by itself when the computer starts, and it works even if that never finishes. If **Unblock Network**
gets no answer within 10 seconds, a message says what to do.

**Unblock Network** also cancels a connect you started in the app that is still under way, also while an administrator
prompt for it is open. If you had already confirmed the prompt, choose **Disconnect**. The connection Hole makes when the computer starts is not cancelled: choose
**Disconnect** to end it, before or after it is up.

The status, also shown when you point at the icon, is **Connecting...**,
[**Reconnecting...**](troubleshooting.md#a-connection-that-hole-keeps-trying), **Connected**, **Disconnecting...**,
**Disconnected** or **Blocked — connect failed** while Hole can reach its {term}`bridge`. Right after the app has started, and right
after the bridge is back, it can be **Checking status...**. A connection that Hole was told of or asked for may still be running then, so the
menu offers **Disconnect** beside **Connect**. When Hole cannot reach the bridge, the status says why: **Bridge not installed**,
**Bridge stopped**, **Bridge disabled**, **Bridge needs repair**, **Bridge being changed**, **Bridge not responding**, or **No access to the bridge** when
[your account is not allowed to use it](#an-account-without-access-to-the-bridge) and the bridge does not say whether it is connected. **Connect** then offers what Hole can do about it: install, repair or enable the
bridge, or give your account access; each needs an administrator.

**Bridge not responding** also appears, in the menu and on the dashboard, when the bridge has left a request unanswered for
10 seconds. It goes away with the bridge's next answer. Until then the menu offers what fits the bridge's last answer:
**Disconnect** if it was connected, connecting or reconnecting, and both **Connect** and **Disconnect** if it was disconnecting.

While the bridge does not answer, and from a connect until the bridge has reported again, Hole cannot know whether the network is blocked, so the menu offers **Unblock Network**
unless the bridge has told that Lockdown is off and has told of no block. The menu also offers it while the bridge has not yet answered a click that turns **Lockdown** on. A request that never reached the bridge changes nothing of this. If the bridge has not answered since the app
started, or did not say whether it turned Lockdown on or off, the menu shows **Lockdown: Unknown**, which cannot be clicked. A stopped or disabled bridge cannot lift a block,
and a message then names the steps that lift the block, ending with commands to run as an administrator. After you have run them, the item stays until
the bridge answers again. If the bridge has not answered since the app started and the status is **No access to the
bridge** or **Bridge not installed**, and Hole has known of no block, the item is not there: choose **Connect**, or use the
commands. An account that may not use the bridge has the item whenever the bridge says that it blocks the network, or cannot
rule that out, and while a connect or disconnect is under way. After such a block, or after the bridge did not answer, it
keeps the item until Hole knows that the network is not blocked. The commands are in
[Restoring internet access](troubleshooting.md#restoring-internet-access).

### An account without access to the bridge

Each account of the computer sees whether Hole is connected, also one that is not allowed to use the {term}`bridge`. The
app in such an account shows **Connecting...**, **Connected**, **Disconnecting...** or **Disconnected**, whichever account
connected. A connection that Hole [keeps trying](troubleshooting.md#a-connection-that-hole-keeps-trying) reads
**Connecting...** there.

Such an account can connect, disconnect, and choose **Unblock Network** while Hole blocks the network or is connecting or
disconnecting, and after that until Hole knows that the network is not blocked. Windows or macOS asks
for an administrator each time, until the account has permanent access. Hole offers that access before the first of these
prompts. If nobody confirms the prompt, nothing changes. The 10 seconds after which **Unblock Network** shows a message
start once the prompt is confirmed.

The settings page stays empty, and the menu shows **Lockdown: Unknown**. The dashboard shows `--` for the traffic figures
and the uptime, a flat graph, and gray dots for what only the bridge knows. When a connection ends by itself, Hole does not say
why, and the status can stay at **Connected** until Hole is open in an account that has access.

### The Lockdown item

**Lockdown** is the {term}`kill switch`. Click it to turn it on or off; it is off by default. The
[settings page](settings.md#the-tray-menu) explains the menu item and how to lift a block.
