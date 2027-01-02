# The app process

The app is the `hole` binary run with no arguments: a Tauri program with a tray icon and a settings and dashboard
window. It runs with the user's rights and does nothing to the network itself; it asks the {term}`bridge` to. The
[architecture overview](overview.md#two-modes-one-binary) says how the two modes share a binary.

## Node is a build tool

The front end in `ui/` is HTML, CSS and TypeScript. **In a release build, Node.js runs only at build time**: Vite bundles the front end
and `tsc` checks it ({src}`package.json`). `crates/hole/tauri.conf.json` points `frontendDist` at `ui/dist`, so the bundle is
built before the Rust binary and embedded in it. A shipped app has no Node process: Tauri draws the window with the
operating system's web view (WebView2 on Windows), and the app's own code behind the window is Rust. A development run
is the exception: `beforeDevCommand` starts Vite's dev server and the window loads `devUrl` from it
([development](../development.md)).

## One app per session

Each login session runs one app ({src}`crates/hole/src/single_instance.rs`, whose module docs hold the algorithm).
The account's app folder, `hole/app` under the local data folder (`%LOCALAPPDATA%` on Windows,
`~/Library/Application Support` on macOS), holds three names per session:

- `instance.lock`, a [`file_lock::Exclusive`](file-lock.md#cross-process-locks) the running app holds for its whole life;
- `launch.lock`, the launch gate, which every launch holds while it decides;
- `instance.sock`, an AF_UNIX socket on which the running app takes later launches' argv.

On Windows each name carries the session id (`instance-2.lock`), so the console and a Remote Desktop session of one
account each run an app. macOS gives an account one GUI session, and the names carry nothing.

A launch that finds an app running forwards its argv to it, waits for a one-byte ack, and exits. The running app
reveals the dashboard, unless the forwarded argv asks for no dashboard, which is how a login-autostart entry that lands
on a running app stays quiet (`answer` in {src}`crates/hole/src/forwarded_launch.rs`). It declines a launch while it is
exiting, and when its event loop is gone.

One state, `LaunchIntake` ({src}`crates/hole/src/single_instance/intake.rs`), decides whether the app takes a launch.
Exit marks the app as leaving before it asks the bridge to stop, so a launch during the disconnect is declined. An exit
that comes from outside (Dock > Quit on macOS, the end of the Windows session) marks it when the event loop ends. A
launch made during a [version handoff](#the-bridge-and-the-app-agree-on-a-version) waits: until the handoff fails, or
until the old app's process ends.

A forward that fails or is declined means the running app is exiting, since it listens until its process ends. The
launch, still holding the gate, waits for the instance lock and becomes the app. It logs a failure, and not a decline,
once logging starts.

If the running app's socket is gone (someone deleted it), a later launch finds the lock held and no listener, takes
that for an app that is exiting, and waits until the running app exits; then it becomes the app. A self-heal relaunch
waits the same way, behind its predecessor's exit. The running app stops listening on an accept error that is not one
connection's own (anything but an aborted, reset or interrupted connection), and after a panic in its answer to a
launch. It logs either and keeps the lock: later launches then wait the same way.

Any error taking the locks or binding leaves the launch running without the guarantee, logged at warn.

Two things follow from where the claim runs.

- It runs **first in `launch_gui`**, before logging and before any plugin, so a duplicate launch exits before any
  startup work. Every command-line subcommand goes to `cli::dispatch` instead and never reaches it: `hole bridge status`
  runs beside a running app.
- A process that must take over from a running app cannot just start: it would find the lock held and
  forward-and-exit. [The version handoff](#the-bridge-and-the-app-agree-on-a-version) below does the take-over.

On macOS, opening the bundle again while the app runs (from Finder, Launchpad or Spotlight) launches no new process, so
no claim runs; the app handles the `Reopen` run event instead and reveals the dashboard.

## Connecting to the bridge

The app and the `hole` commands reach the bridge through one function, `Endpoint::open`
({src}`crates/hole/src/bridge_connection.rs`). A connection that fails says little by itself: the socket's file outlives the
service, and the file of a stopped bridge can refuse an account that a running one admits. On Windows `open` therefore
connects first, and asks the service manager what a failure means. Its caller says what to do about a service that does not
run (`Start`):

| The service, after a failed connect      | `Start::IfStopped`                                        | `Start::Never`                  |
| ---------------------------------------- | --------------------------------------------------------- | ------------------------------- |
| stopped                                  | starts it, and connects again                             | fails: the service does not run |
| stopping                                 | waits until it has stopped, starts it, and connects again | fails: the service does not run |
| starting                                 | waits for that start, asks for none, and connects again   | fails: the service does not run |
| running                                  | looks again (below)                                       | looks again (below)             |
| disabled, being changed or not installed | fails: the service does not run                           | fails: the service does not run |
| cannot be read                           | fails: that is not known                                  | fails: that is not known        |

A bridge settles its socket's access list before its service is running. So a refusal counts as "this account is not
admitted" once it fell between two looks that found the same process running. If the process changed in between, `open`
goes round again. Only such a refusal makes the app ask for an administrator. Every wait here ends with the service manager's
answer and has no time limit.

The app's `BridgeLink` takes the steps of `open` one by one (`Opening`). It lets go of the connection that its requests share
while the service manager is asked, and that time does not count as a silence of the bridge. A Connect or a change of
Lockdown that the person takes back meanwhile ends at once as taken back, however the start goes on, and asks for no start
after that.

Each start is claimed right before the service manager is asked for it (`Starts`, {src}`crates/hole/src/asked/starts.rs`),
in one step with the record of the clicks. A request that was taken back gets none. The Stop of a Disconnect or an Exit waits
until every start claimed before it has ended, and so reaches the bridge that comes up.

Once an Exit has begun, `DuringExit` in the same file says who still gets a start:

- **The Exit's own Stop** does. It starts a stopped service as the Stop of a Disconnect does, since that may have a block to
  release.
- **What [the Exit waits for](#what-an-exit-waits-for)** does too: an Unblock, a change of Lockdown or of the settings, and an
  update that was let out.
- **Every other request** gets none, and fails as for a service that does not run.

The Exit sends its Stop at once, because a change of Lockdown may be waiting in the bridge for a Connect that only the Stop
ends. It sends another after each start that a request it waits for has claimed meanwhile, because that bridge may connect by
itself. So the last Stop follows the last start.

Members of the `hole` group [may start the service](overview.md). For an account that may not, `open` fails with an error of its
own (`OpenError::StartRefused`).

- **`IfStopped`** goes with what a person waits for: a Connect, a Disconnect, an Exit, an Unblock, a change of Lockdown or of
  the settings, a server test, an update, the Status that the question about an update depends on, and each `hole` command that
  sends a request.
- **`Never`** goes with what the app sends by itself: the Status of its poll, the metrics, the diagnostics and the settings it
  reads, and with what the elevated helper sends. `hole bridge grant-access` starts no service either.

On macOS launchd holds the socket, and a connect to it starts the service. `IfStopped` only connects, and a refusal is the
bridge's. `Never` looks at the service first and does not connect if it is stopped. If the service's state cannot be read it
does not connect either, since that could bring back a bridge that somebody has ended, and the app shows **Bridge not
responding**. There the claim is for the connect: an `IfStopped` request that gets none looks first too, and connects only to a
bridge that runs.

A service whose state cannot be read is never taken for one that does not run: a Disconnect then does not end as done without
the bridge, and `grant-access` reports that the bridge did not read the group again.

A bridge named by `HOLE_BRIDGE_SOCKET` is no service: `open` connects to it once, and starts nothing.

## The tray menu has one commit point

Every tray menu update goes through `tray::rebuild_tray_menu` ({src}`crates/hole/src/tray.rs`), which dispatches the whole
rebuild to the main thread, **reading the state it renders there too**. `run_on_main_thread` runs inline when the caller
is already on the main thread. The reason is ordering: a worker thread that read the state early and committed the menu
later through the event-loop queue could overwrite a newer menu with a stale one. The tray *icon* is committed inside the
same closure for the same reason.

{src}`clippy.toml` enforces it. `TrayIcon::set_menu` is disallowed, and the one commit inside `rebuild_tray_menu` carries
a per-site `#[allow]`. The icon is set through `set_icon_with_as_template(icon, true)`, because on macOS plain `set_icon`
resets the template flag and the alpha-only icon renders solid black; `set_icon` and `set_icon_as_template` are
disallowed for that reason.

A corollary: `sync_autostart_state` must run on the main thread. The menu-item setters dispatch to the main thread and
block when called from any other, so calling it from a worker thread while holding a lock deadlocks the app.

### What the menu renders from

The menu renders the runtime truth, never persisted config:

- **Bridge state** comes from `ProxyStateCell`, the app's single view of the bridge
  ({src}`crates/hole/src/state.rs`). `BridgeLink` commits what an exchange with the bridge reveals into it before the
  exchange returns, so the cell cannot lag the exchange that produced it. It commits only what the bridge
  said: a request that was never sent changes nothing, and a reply the app cannot use says only that the bridge is
  there. The state is a `BridgeState` ({src}`crates/hole/src/bridge_state.rs`): the bridge answered with the
  [state of its connection](overview.md#what-status-answers-from); it refused this account's
  connection; what it does is for the next Status to tell (`NoAnswer::NotYet`), since the app has just started or what the bridge told of its connection [is old](#what-makes-a-report-old); or it could not be
  reached, and the service manager is asked what state the service is in. A service manager that cannot be
  read names nothing, and the bridge reads as not responding. That question is asked after the shared connection is released, so other requests do not wait for it, and its answer is committed only if
  no later exchange has sighted the bridge meanwhile: one it answered, one that showed something, or one during an
  update. Or the bridge is silent: the Status of the app's poll has waited `ANSWER_BOUND` (10 seconds) for the bridge,
  its wait for the shared connection included, no other exchange has sighted the bridge meanwhile, and no update is under way. The Status
  stays open, and its answer is committed when it comes. Any answer ends the silence, to whatever request and whether or not
  the app can use it, and what the bridge told of its connection holds again, unless it [is old](#what-makes-a-report-old). Silence says nothing about the connection or the block, so what the bridge
  told of last stands: the menu offers Disconnect for a connection, and a late answer that the connection has ended is told
  with its reason. The icon shows no connection meanwhile. The settings are fetched by a task of their own
  (`SettingsCell::follow`), one fetch at a time, when the last Status names a revision that the app does not hold, so a
  fetch that is never answered holds no Status up. A pooled connection the bridge closed while it sat idle does not
  say that the bridge is gone: a request it was never written to goes once over a fresh connection. So does a Status that was
  written to it and got no answer, since the bridge may have closed the connection as the Status went out. No other
  request is sent twice: Start and Stop may have been carried out. The shared
  connection carries one request at a time, so only what the bridge answers at once goes over it: a Status, the metrics
  and the diagnostics. Every other request has a connection of its own (`ConnectionKind`,
  {src}`crates/common/src/protocol.rs`), and a connect that hangs keeps none of them waiting. A Connect or a Disconnect
  can so overlap a
  server test and move its traffic into the tunnel or out of it. The bridge then drops the result and runs the test
  again once the Connect or Disconnect has ended (`Connection`, {src}`crates/bridge/src/connection.rs`). An answer can also
  arrive after that of a later request: see [what makes a report old](#what-makes-a-report-old). Until the bridge has told of Lockdown and its covers, the snapshot holds no value
  for them (`LockdownSetting::Untold`), and the Lockdown item reads **Lockdown: Unknown** and is greyed. Without a report a block is possible (`HostBlock::Untold`), and it brings Unblock Network and no Disconnect, which ends only what the
  bridge told of. Of a bridge that has told of nothing since the app started, its state decides (`may_keep_a_block`): a
  block is possible unless the service is not installed or refuses this account. A successful Unblock is committed all
  the same: Lockdown off and the block gone. The status line, the tooltip and the dashboard name each of these.
- **Direction**, Connecting or Disconnecting, comes from [what the person asked for](#the-order-of-the-clicks) for a
  click in this app: Connecting from the click on a Connect until its outcome is known, Disconnecting while a Disconnect
  is under way. The registry of the clicks writes it into the same cell. While the app connects, the menu item is
  **Disconnect**. A connect or disconnect of the bridge's own is named from the bridge state.
- **What came of a click** is settled and told before the Status that the app asks for after it, and nothing waits for that
  Status, which may never be answered. A Disconnect that may have left a block therefore commits by its own answer that one
  is possible, since its message sends the person to **Unblock Network**.
- **A failure** is written there too, in the step that ends the request: the last Connect or Disconnect of this app that
  ended without success and that nobody had taken back. It lasts until the next click, until an Unblock or a Disconnect of
  this app is carried out, or until the bridge tells of something that does not fit it. A Disconnect from the command
  line or from another account's app, over a failed Connect, changes nothing that the bridge tells and does not end it.
  Only the dashboards show it.
- **A dashboard** shows the app's snapshot as soon as it opens (`get_snapshot`), and from then on each change. Its own polls
  of the bridge are not awaited, and none is sent while the one before it is unanswered.
- Status and connect text are baked into the menu when it is built.

The dashboards draw one state, which one function makes of these three (`ShownConnection::of`,
{src}`crates/hole/src/state.rs`):

| The bridge           | This app connects | This app disconnects | Nothing under way  | and the last Connect failed | and the last Disconnect failed |
| -------------------- | ----------------- | -------------------- | ------------------ | --------------------------- | ------------------------------ |
| nothing runs         | Connecting...     | Disconnecting...     | Disconnected       | Connection failed           | Disconnected                   |
| connecting           | Connecting...     | Disconnecting...     | Connecting...      | Connecting...               | Connecting...                  |
| reconnecting         | Connecting...     | Disconnecting...     | Reconnecting...    | Reconnecting...             | Reconnecting...                |
| connected            | Connecting...     | Disconnecting...     | Connected          | Connected                   | Disconnect failed              |
| disconnecting        | Connecting...     | Disconnecting...     | Disconnecting...   | Disconnecting...            | Disconnecting...               |
| not heard from yet   | Connecting...     | Disconnecting...     | Checking status... | Checking status...          | Checking status...             |
| refused, unreachable | Connecting...     | Disconnecting...     | the reason         | the reason                  | the reason                     |
| silent               | Connecting...     | Disconnecting...     | the reason         | the reason                  | the reason                     |

Beside the state, the snapshot says why the connection ended, if it ended by itself. One function decides that too
(`ProxySnapshot::breakdown_at`): a connection was there, and this app was neither connecting nor disconnecting, or the
bridge gives a reason why its own connect at its start made none. An update that broke off is a reason only in the first
case. A Connect or a Disconnect tells its own failure instead. The reason carries the number of the snapshot it came with,
so a dashboard shows it once, and one opened later does not.

A dashboard keeps no state of its own ({src}`ui/snapshot.ts`). It gets numbered snapshots of the cell as events, with
each poll and as the answers to its clicks, and draws the one with the highest number. All of them go through one
function (`applySnapshot`). While the bridge does not answer this account (`ProxySnapshot::bridge_answers`), the traffic
figures and the dots show as unknown, and an answer to an earlier poll does not bring them back
({src}`ui/sidebar.ts`). That includes an account that the bridge refuses while the
[published connection](#what-an-account-that-the-bridge-refuses-is-shown) is shown. So every dashboard shows the same, also one
opened later. A click on the power button connects if what is shown is Disconnected, Connection failed or Checking
status..., and disconnects otherwise. A connection may still run while none is shown (`ProxySnapshot::may_still_run`): what
the bridge told of last was one, or a Connect may have made one. The tray and the dashboards then offer Disconnect beside
Connect. Over a silent bridge it disconnects if the bridge last told of a connection, or of
one that it was making or ending (`ShownConnection::Silent`), and connects if it told of none. Where it disconnects, the
tray offers Disconnect too, beside Connect if the bridge was ending the connection. While it shows Disconnecting, the
click joins the Disconnect of this app, and is one more Stop if the bridge disconnects for somebody else. The page also
says then that Hole is still disconnecting, because a Disconnect that hangs looks the same before and after the click.

### What makes a report old

What the bridge told is current until something happens after which it may no longer be so. The app counts these events, the
ones that change nothing it shows and the ones during an update included, in one place (`Sightings::happened`,
{src}`crates/hole/src/state.rs`):

| Event                                                                                        | Makes old                    |
| -------------------------------------------------------------------------------------------- | ---------------------------- |
| a request finds no bridge, breaks off or is refused, or a pooled connection turns out closed | the connection and the block |
| a Connect or a Disconnect is answered, usably or not, taken back or not                      | the connection and the block |
| an Unblock or a change of Lockdown is answered, usably or not, or breaks off                 | Lockdown and the block       |

Lockdown has a count of its own because a change of it leaves the connection alone, and a Connect leaves Lockdown alone:
with one count, **Connected** would give way to **Checking status...** at each click on Lockdown.

What is not an event leaves what the bridge told in force:

- **A request that the bridge never read, or refused to carry out.** One that finds no bridge is still an event, because
  the bridge may have restarted, whatever was asked.
- **A request that is on its way.** What it may bring is not shown as absent, but the report is kept: a report of no block
  is hidden while Lockdown is being turned on, and under Lockdown while the bridge may have a Connect of this app
  (`ProxySnapshot::current_cover`). A Connect that waits in the app, for the person or for an earlier request, a
  Disconnect alone and the turning off of Lockdown bring no block and hide nothing (`OwnRequest`).
- **An answer that says what is known already.** A Connect that was taken back is answered with "nothing runs" after its
  Disconnect was. The status stays **Disconnected**.
- **The answer to a request that was taken back by one that has been carried out**: to a turning on of Lockdown after the
  Unblock, and to a Connect after the Disconnect, if it says that nothing runs. The bridge carries out neither after that.

What follows for each part:

- **An answer on its way.** Each request remembers the counts at which it was sent. The bridge may have answered a Status
  before a later event, so one function decides for each of its fields what that still tells
  (`ProxySnapshot::once_overtaken`). The connection is not taken. The Lockdown setting is, if only the connection may have
  changed. That something blocks, or may, is taken, unless a Disconnect or an Unblock has released it since. That nothing
  blocks is not: a later event may have brought a block, or told of one. Nor does the app take the answer to a Connect that was taken
  back and that an event overtook. But that answer is an event of its own: a connection may be there, and only a Status sent
  after it can tell. The answer to a Connect that stands is newer than a break during it. That the bridge refuses this
  account, or that nobody is there, is news whatever came before.
  What a Disconnect, an Unblock or a change of Lockdown answers of its own effect is always taken.
- **The connection.** It is current while no event came after the one at which it was told (`Sightings::is_told_current`).
  If one did, the next answer that does not tell of the connection gives **Checking status...**, until a Status does. A
  connection that only an overtaken answer tells of, or that a Connect with an unclear answer may have made, is kept as the
  last one told (`ProxySnapshot::told`), so that it can be ended.
- **Lockdown** is one of four things (`LockdownSetting`, {src}`crates/hole/src/lockdown_setting.rs`): untold; told; asked,
  while a change is under way, with what was told before, which the menu goes on showing; or open, if a change or an
  Unblock ended without saying what became of it. An asked change that was not carried out goes back to what
  was told before.
- **The block.** A report of none is dropped at the event. While Lockdown is told to be off, there is no block without a
  report of one. A report that a block may be there stays until the next one, over an unreachable bridge too, or until a
  Disconnect or an Unblock is carried out. If it also said that Lockdown is not engaged, that part is dropped. The block of
  a connect that failed also ends with a connect that succeeds.
- **During an update** the end of a connection is not taken from a Status, since the bridge is being replaced. What it says
  of Lockdown and the block is.

A silence is no such event, since the answer that is still to come is newer than it. But the bridge may have connected
by itself meanwhile, so a silence drops a report of no block too.

### The order of the clicks

Connects, Disconnects, changes of Lockdown and Unblocks take effect in the order in which the app receives the clicks.
An Unblock takes back every Connect and every turning on of Lockdown asked for before it. A Disconnect takes back every
Connect asked for before it. Neither waits for anything, so both are a way out of a connect that hangs. Every other
request remembers, at the click, the earlier ones it has to wait for:

| A click on                                     | is sent once these earlier ones are over                                             |
| ---------------------------------------------- | ------------------------------------------------------------------------------------ |
| **Connect**                                    | Connects, Disconnects, Unblocks, changes of Lockdown and of the system-wide settings |
| **Lockdown**, on                               | Connects, Disconnects, Unblocks and changes of Lockdown                              |
| **Lockdown**, off                              | Connects, Disconnects and changes of Lockdown                                        |
| a setting, or an import                        | changes of the system-wide settings                                                  |
| the theme                                      | changes of the theme                                                                 |
| **Disconnect**, **Unblock Network**, an update | none                                                                                 |

The app keeps an entry for each Connect and each change of Lockdown from the click until the request is answered or can no longer
reach the bridge (`Asks`, {src}`crates/hole/src/asked.rs`). The entry has an attempt id. The tray makes the entry in its
menu handler. The dashboard makes it with `start_proxy`, and a Disconnect with `stop_proxy`. Neither is async, because
Tauri runs an async command in a task of its own, which a later click could overtake. Each answers at once with the
snapshot that the click made. The page sends a click once the one before it is answered, and decides then what the click
asks for, so the second click of a double click takes the Connect back. What there is to tell besides that is sent over a
channel when the request has ended.

A request is over when it has ended, or when it was taken back while the app still had it. A Connect waits for the
settings changes because the bridge connects to what its settings say. Its entry is made before that wait, so a
Disconnect or an Unblock during it takes the Connect back.

A Connect counts as sent once its connection is open. Until then, also while the service starts, the bridge has nothing of it,
and a Disconnect that takes it back is done even if its own Stop finds no bridge.

The Stop of a Disconnect or an Exit carries the ids of the Connects it took back that the bridge may have. The bridge
ends at a Stop what it is connecting, but would still carry out a Start that it reads after that, so it refuses each
Start that the Stop named. A Disconnect clicked while another is under way joins it, and ends as that one does.

If the bridge refuses this account, a Disconnect asks for an administrator. It starts a stopped service, which may have a block
to lift, and fails if the bridge cannot be reached.
There is one exception to both: it took back a Connect, all that it took back had not left the app, and the app knows of
nothing else that a Stop would end. Then the person has what they asked for, and the Disconnect ends without the bridge
(`OpenDisconnect::is_done_after`, {src}`crates/hole/src/asked.rs`). Before the first Status the app does not know whether
the bridge is connecting, as it does by itself at system startup. The Disconnect then ends so only if the service does not
run. For this the app keeps, over a refusal, the connection
and the block that the bridge last told of (`ProxySnapshot::told`). It does not show that connection, which may have ended
since. A tunnel that the app was never told of, another account's or one from before the app started, is not ended by such
a click, and Hole does not say that it is. What the service
[publishes for every account](#what-an-account-that-the-bridge-refuses-is-shown) is shown, and does not count as told.

A change of the settings has an entry too. The dashboard hands the change itself to the app at the click
(`change_settings`, and `set_theme` for the theme; neither is async), and the app carries it out after the changes made
before it, whether or not the page is still there. System-wide settings and imported files are one sequence, and the
theme, which is this account's own, is another. The page only shows how each change ended, which the app sends it later
over a channel. A change that the app cannot read is refused in the call and makes no entry.

A failure reaches the person through the page or through a message of the app. The app keeps it until the page confirms
that it has shown it (`failure_shown`). If the page goes before that, or cannot be sent the failure, the app shows the
message.

Once a change is stored, every open dashboard is told to read again: `settings-changed` for the system-wide settings,
`theme-changed` for the theme. A dashboard opened while the change was waiting so shows it too.

- **Still in the app.** An Unblock withdraws every Connect and every turning on of Lockdown, a Disconnect every Connect.
  An entry is checked before its request is sent, and again once a new connection is open. A withdrawn request is not sent.
- **On its way.** An Unblock travels on a connection of its own, so the bridge can read it before a request that was
  written first. The Unblock therefore carries the attempt ids of the entries it found. The bridge keeps them and refuses
  the requests when they come: a Start as cancelled, turning Lockdown on with a 409.
- **In the bridge already.** A Start under way is cancelled if the Unblock names it, and at any Stop. One that is past its
  last checkpoint has connected, and stays connected. Turning Lockdown on looks for its id under the cover lock, so it
  is refused even if it waited there for the proxy.
- **Waiting for an earlier request.** A Disconnect or an Unblock ends a Connect that still waits, without the bridge.

A withdrawn Connect ends as a cancelled one. A withdrawn Lockdown shows nothing: the menu goes back to off. The Unblock
names no Start of another account, of the command line or of the boot. Such a Start goes on, and `unblock_generation`
keeps it from recording its connection.

A request that needs an administrator's permission is sent by the elevated helper, which finds it in a file
({src}`crates/hole/src/handover.rs`). An Unblock, a Disconnect and an Exit can take it back while the prompt is open. Who has
the request is decided by a claim file beside it, which each side creates as new:

- **The helper** creates the claim just before it sends, and then reads the request. A request that is sent after
  permanent access was granted can therefore be taken back during the grant. If the claim is there already, or the
  request is gone, it sends nothing. `hole bridge ipc-send` run by hand then fails. Access the person has agreed to is granted all the same.
- **The app** creates the claim, deletes the request, then deletes the claim. If the claim is there already, the helper
  has the request. It is then one that the bridge may have, and the bridge is told its id.

Deleting the request alone would decide nothing: on Windows two deletions of one file can both succeed. The folder is the
person's and the helper is elevated, so the helper opens these files as
[privileged folders](privileged-folders.md) describes. A helper that does not send the request deletes its claim again.

The helper reports what became of the request in a file the app made ({src}`crates/hole/src/elevation/report.rs`): the
bridge's answer, or how far the request came without one. The app treats and words each as it does for a request of its
own, and shows the answer to a Start, a Stop or an Unblock at once, unless a later request has overtaken it. A helper that was started and left no readable report may have sent the request, or may still send it, so that is
never a success, and an Unblock or a Disconnect still names the request. Windows can start a helper and give the app no
handle to wait on. That one counts as started too.

The ids are optional on the wire. A bridge from before them ignores them, which leaves the entries and, for an Unblock,
`unblock_generation`. Such a bridge still carries out a Start that it reads after the Stop that names it. An app from
before them sends none.

An Unblock that the bridge refuses goes to the elevated helper as a Disconnect does. Nothing takes it back, since it is the
way out.

An Unblock that has no answer after `ANSWER_BOUND`, connecting included, shows a message. For one that an administrator
has to allow, that time starts when the helper runs, however long the prompt was open. The request stays open, and a late
answer still updates the menu. The message stays until the person closes it: the dialog plugin gives no handle to close it
by.

The message gives the same steps whatever state the bridge service is in, which can change while it is read. A change of
the service comes first, because a restart during it can leave the service disabled.

### What an account that the bridge refuses is shown

The service publishes one line for every account: the connection, the block, and an edition, which is new with each line
({src}`crates/bridge/src/public_status.rs`). When the bridge refuses a request for the Status, the app reads that line
(`BridgeLink::finish_unreached`, {src}`crates/hole/src/state.rs`) and keeps it as `NoAnswer::NoAccess`. An account that the
bridge admits never reads it, and neither does an app whose bridge is given by `HOLE_BRIDGE_SOCKET`.

| The line says                               | The app shows                                                                        |
| ------------------------------------------- | ------------------------------------------------------------------------------------ |
| a connection                                | that connection, with the actions that fit it                                        |
| `connecting`                                | **Connecting...**, also for a connection that the bridge tries again                 |
| a block, or that one could not be ruled out | **Unblock Network**, whatever this account was told of a block before                |
| nothing that is current                     | **No access to the bridge**, and the block that the bridge last told this account of |

The end of a published connection is not told as one that ended by itself: nothing published says why it ended.

A refusal also ends what the app knew of the Lockdown setting. The answer to an elevated Unblock does not bring it back:
another account may turn Lockdown on later, and this one would not be told.

The line can be older than an answer that the app has: one that an elevated helper brought back, or one to this account
from just before it lost its access. The bridge names, on the answer, the editions that may still be read and are from
before it (`SUPERSEDED_HEADER`, {src}`crates/common/src/protocol.rs`). The helper puts them in its report. The app
remembers them before it shows the answer, and keeps the answer for as long as it reads one of them. A reading that was
under way when the answer came is dropped. Any other line is newer than the answer and replaces it, and the app forgets
the editions. No current line replaces the answer too, but the app still remembers them: the service may be making one.

### One question at a time

One question to the person is on the screen at a time: the offer to install or repair the bridge, an administrator
prompt with its explanation, and the questions about an update, a withdrawn version or the removal of the helper on
macOS. Each has the turn in `Questions` ({src}`crates/hole/src/questions.rs`) for as long as it is on the screen. An Exit, a Disconnect or an Unblock
can end the request a question was for, and cannot close the question, so the turn belongs to the question and not to the
request.

No request to the bridge is made in a turn, because the bridge may take long or hang. A `QuestionTurn` can only be handed
to the call that shows a question, and is over when that returns. What the question depends on is read before the turn,
and what the person agreed to is carried out after it. An offer to install looks at the service again when its turn
comes. The next such offer waits until an installation under way has ended and the service answers, or the person has
closed the message that it failed. The removal of the helper on macOS waits in the same line, and an installation waits
for it: at once, each would undo half of the other.

An administrator prompt has left the screen when the elevated helper runs. Windows says so when it has started the
helper. macOS tells only that the helper has ended, so there the app passes every elevated `hole bridge` command the name
of a file (`--started-file`, {src}`crates/hole/src/started.rs`) and watches for it. The helper makes the file before it
runs the command. If the file cannot be made or watched for, that is logged and the turn lasts until the helper has
ended.

A settings change is marked as waiting for the person before its question opens, in one step with a look at the Exit, so
no question opens for a change that an Exit has taken back.

### What an Exit waits for

An Exit ({src}`crates/hole/src/exit.rs`) tells the bridge to stop, and ends the process once nothing that it waits for
is open. It goes by the same record of the clicks (`Asks`), which also holds the updates and the changes of the settings:

- **A Connect** is taken back, one under way and one clicked while the Exit runs. The Exit does not wait for it.
- **A Disconnect** is not waited for: the Exit sends a Stop of its own. If the Disconnect finds no bridge, it ends without an
  error and is left to the Exit. Should the Exit be given up and its Stop have failed, the person is told that the disconnect
  was not completed.
- **A change of Lockdown and an Unblock** are waited for, also when they were clicked while the Exit runs. So is an Unblock
  whose administrator prompt is open; if the person declines it, the Exit is given up as after any Unblock that failed. A change of
  Lockdown that waits for a Disconnect is taken back while that one waits for the person to let an administrator send it.
- **A change of the settings** is waited for as well, and so are an imported file and a change of the theme. A change that
  waits for the person, in the offer to install the bridge or in an administrator prompt, is taken back, unless the
  elevated helper has it.
- **An update** is taken back until the bridge has been asked to install it: while it is downloaded, and while Hole asks
  about it. After that the Exit waits for the bridge's answer.

An Exit never waits for a message to be closed. If a change of Lockdown, an Unblock or a change of the settings fails
while the Exit waits for it, the Exit is given up: the app stays, disconnected, shows the failure, and takes clicks and
launches as before. One more message then names what the Exit had taken back, and an update that failed meanwhile. When
the app goes, none of that is told.

The last request and the Exit end in one step, and nothing is taken after it. A click is therefore carried out, or comes
too late to be taken; it is never taken and lost. A launch made during the Exit gets an app of its own once this one has
gone.

The Exit sets no time limit. A request to the bridge ends when the bridge does, because its connection breaks then.

### Connecting at launch

The app keeps no record of whether it was connected, so a relaunch cannot show "Connected" over no tunnel. The decision
to connect at launch is not the app's: the bridge makes it at its own boot, when `target::resolve_startup_target`
({src}`crates/bridge/src/target.rs`), called from the reconciler, folds the **On system startup** setting into the
target the bridge reconciles toward. It does so [once per boot](crash-recovery.md#on-system-startup-applies-once-per-boot).

## The bridge and the app agree on a version

The app and the bridge must never *operate* as a pair of different versions. The two modes are one binary, and the IPC
contract has no version negotiation.

1. **The bridge stamps its build version on every response**, in the `X-Hole-Bridge-Version` header (`build_router` in
   {src}`crates/bridge/src/ipc.rs`), and serves it at `GET /v1/version`. The value is `hole::version::VERSION`, which the `hole` crate
   reads from the `HOLE_VERSION` build-time variable and passes into the bridge's entry point
   ({src}`crates/hole/src/cli.rs`), down to `IpcServer::bind_with_log_dir`.

1. **The client compares** that header with its own version on every exchange and returns `ClientError::VersionMismatch`.
   A missing header, from a bridge that predates the stamp, counts as a mismatch. The pooled connection is kept: a
   reconnect cannot fix a version skew.

1. **`BridgeLink` calls a self-heal hook** ({src}`crates/hole/src/selfheal.rs`). The pure policy `decide` compares the
   image the app started from with the file at the same path now, using file identity (`same_file`), not the path:

   | Observed                                          | Action                                               |
   | ------------------------------------------------- | ---------------------------------------------------- |
   | Versions match                                    | `Operate`                                            |
   | The file at the path changed since startup        | `Relaunch`: an update replaced the image             |
   | The file is the one running, bridge still differs | `Reinstall`: show a dialog that carries no path      |
   | The file is absent                                | `Transient`: the swap is mid-flight, try again later |

The relaunch ({src}`crates/hole/src/relaunch.rs`) is an exit-wait handoff: the old app spawns the new image with
`HOLE_AWAIT_EXIT_PID` set and blocks on a `READY` line. The successor reads the old process's identity while that
process is provably alive, prints `READY`, and waits for it to exit. Only then does it claim the app folder, which
finds the instance lock free, or forwards to a launch that won it. Reading the identity before `READY`, plus the start
token inside it, is what closes the window in which a process id could be reused. `relaunch.rs` has no platform
`#[cfg]` (only `#[cfg(test)]`), and the policy and wiring are table-tested.

The old app first waits until every request in `Asks` has ended and every failure message has been closed. From the step
in which it finds nothing open it takes no more, so no click is lost to the handoff. An Exit clicked meanwhile decides
instead whether the app goes. One that was given up has ended the successor, so that same step asks whether the app is
still to go (`LaunchIntake::may_end`) and otherwise goes on taking requests.

No launch is lost to the handoff. The old app first makes forwarded launches wait, then asks the main thread whether the
dashboard is open. A launch taken earlier has already queued its window there, so the answer counts it, and the
successor opens the dashboard again. When the successor is up, a waiting launch goes on waiting until the old app exits,
which closes its connection. It holds the gate, so it then gets the instance lock, and the successor forwards to it.
When the handoff fails, the old app takes the launch, and no successor is left.

A successor that inherited the launch's connection would keep it open after the old app has ended, and then wait for the
gate that the launch holds. So the old app starts the successor only while it is not accepting a connection
(`spawn_without_connections` in {src}`crates/bridge/src/socket.rs`).

An exit the person chooses during or after the handoff ends the successor, so Hole does not come back. The intake holds
the successor's process from its start until the old app's process ends, and starting it is one step against that exit.
The successor only waits until then, so ending it loses nothing. The handoff's own exit keeps it.

The old app tells the successor to open no dashboard through the `HOLE_NO_DASHBOARD` variable, which an older image
ignores where it would reject an unknown flag. The variable does not travel with a forwarded argv, so a launch that
it kept quiet forwards `--no-show-dashboard` (`forwarded_argv` in {src}`crates/hole/src/cli.rs`). Otherwise the app that
got the lock would open a dashboard nobody asked for.

The image's identity is read as the first step of `launch_gui`, before the launch waits for a predecessor or for the
lock. Read later, it could be that of an update installed during the wait, and the app would ask for a reinstall
instead of relaunching.

Self-heal is **inert** until an update produces a mismatch, and off for development and snapshot builds, which are built
in lockstep. The swap that produces the mismatch is [the update cutover](update-cutover.md).
