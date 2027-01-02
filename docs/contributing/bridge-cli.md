# Bridge and proxy commands

The `hole` binary has subcommands beyond the ones a user needs, for running the {term}`bridge` by hand, installing it,
and driving a running one from a shell. The commands a user needs (`upgrade`, `path`, `bridge unlock`) are on the
[command line reference](../reference/cli.md). `hole --help` and `hole <command> --help` list the options of every
command below; the definitions are in {src}`crates/hole/src/cli.rs`.

## `hole bridge`

| Command                                                      | What it does                                                                                                                                                                     |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `hole bridge run`                                            | Runs the bridge in the foreground, elevated. It serves IPC only; `hole proxy start` in full mode brings the TUN and routes. Each start applies the **On system startup** choice. |
| `hole bridge run --service`                                  | Runs the bridge as a service. The service installer passes this; the SCM or launchd starts it.                                                                                   |
| `hole bridge install`                                        | Installs and starts the bridge service.                                                                                                                                          |
| `hole bridge enable`                                         | Sets the service to start automatically and starts it. Needs elevation.                                                                                                          |
| `hole bridge uninstall`                                      | Stops and removes the service.                                                                                                                                                   |
| `hole bridge status`                                         | Prints whether the bridge is installed and running.                                                                                                                              |
| `hole bridge log [path \| watch [--tail N]]`                 | With no argument, prints the bridge log; `path` prints where it is; `watch` streams it, after `N` lines.                                                                         |
| `hole bridge grant-access`                                   | Creates the `hole` group and adds the current user to it, lets the group start the service (Windows), then asks a running bridge to read the group again. Needs elevation.       |
| `hole bridge ipc-send (--base64 B64 \| --request-file PATH)` | Sends one IPC request to the installed bridge. Needs elevation.                                                                                                                  |

Options of `bridge run`:

- `--socket-path`, `--log-dir`, `--state-dir` override the default locations. The folder of a `--socket-path` gets the
  same link walk as the default folder, and nothing more: Hole does not require the bridge to own it, and whoever passes
  it vouches for it. The safety work is on the default path of a production install. Do not point `--state-dir` at the
  service's own directory (`/var/db/hole/state` on macOS). While your bridge runs there, `hole bridge uninstall` removes
  the service but cannot lift the kill switch's block and fails: end your bridge and uninstall again. After a reinstall
  the new service does not answer until your bridge has ended. On macOS a bridge run this way refuses an update: an
  update needs the installed service. Where Hole is installed on a Mac, launchd holds the default socket, and a bridge
  run by hand there takes its name over: after it ends, nothing reaches the installed bridge until the job is loaded
  again. Take the job out first with `sudo launchctl bootout system/com.hole.bridge`, and load it again afterwards with
  `sudo launchctl bootstrap system /Library/LaunchDaemons/com.hole.bridge.plist`, or name another place with
  `--socket-path`. A bridge run without elevation cannot make its socket in the default location: on
  Windows once the folder of Hole's service exists, on macOS never. Run it elevated, or name another place with
  `--socket-path`. `hole proxy` and `ipc-send` use the default socket only; the app reaches another through
  `HOLE_BRIDGE_SOCKET`.
- `--chown-dirs`, `--no-chown-dirs`: what to do when the state or the log directory is not as Hole makes it. The last one
  given wins, and the default is `--no-chown-dirs`. See [The directories of a bridge run by
  hand](#the-directories-of-a-bridge-run-by-hand). With `--service` the default is
  `--chown-dirs`, for [the folders of the installed
  service](architecture/privileged-folders.md#the-folders-of-the-installed-service).
- `--plugin-dir DIR` runs the plugins found in `DIR` instead of the ones beside the executable. The bridge reads the
  folder and never writes it. It cannot be combined with `--service`. On macOS the folder must carry a current
  `layout.json` stamp, which says it is a Hole plugin folder but not who can write it, so name only a folder that only
  root can write, such as `/Library/Application Support/Hole`.
- `--ready-notify HOST:PORT/TOKEN` connects to that address and echoes the token once the IPC socket is bound and its
  permissions are applied. The dev supervisor uses it; it is not for the service.

`bridge install`, `enable` and `uninstall` take `--log-dir`, and so does `bridge log`. `bridge grant-access` can send an
IPC request afterwards (`--then-send`, `--then-send-file`). The GUI's elevated paths run these commands, and pass
`--result-file` to `grant-access` and `ipc-send` to read the outcome back across stripped stdio.

`ipc-send --request-file FILE` deletes `FILE` and, once it has sent the request, leaves an empty `FILE.claim`. Use a new
name for each request. If `FILE` is not there, or `FILE.claim` is, it sends nothing, prints which of the two it is, and
exits 1. With `--result-file` it exits 0 then, because the app has taken the request back.

`--result-file FILE` is for a start, a stop, an unblock or a change of the settings. `FILE` must exist and be empty. If the outcome
cannot be written there, the command exits 1, even if the request was sent.

`bridge status` prints one line and exits with a code a script can read: 0 running, 1 stopped, 2 not installed, 3
disabled (on macOS, installed with no job in launchd: installing again repairs it), 4 being changed by an uninstall,
repair or update. When it cannot read the service manager it prints why on stderr and exits 5: that says nothing about the bridge.

`bridge grant-access` exits 0 once the user is in the group and the running bridge, if there is one, has read the group
again; with a send, it exits with the send's code. If a running bridge did not read the group, it exits 1, or the
send's code when that is not 0, and it still runs the send first.

`ipc-send` and the `hole proxy` commands below connect to the installed bridge's default socket. Only the GUI reads
`HOLE_BRIDGE_SOCKET` to find another, which is how a dev app finds a dev bridge ([Development](development.md)), so a
bridge started with `--socket-path` cannot be driven from them. They start the service if it is stopped, which needs an
administrator or a member of the `hole` group on Windows. With `--result-file`, which the app uses, `ipc-send` does not, and
neither does `grant-access`.

```{dropdown} Internal subcommands
`hole bridge cutover --payload DIR --target-version V` swaps the staged binaries during an update and restarts the
service. On Windows the bridge starts it, detached, as LocalSystem, because a service cannot restart itself through the
SCM.

`hole bridge release-covers` is hidden. The MSI's uninstall runs it: it releases every fail-closed cover and records the
kill switch as off. Like `unlock` it refuses while a bridge is alive, and it also looks for a bridge started by hand. Where the service's state folder is wrong it saves nothing, says so and still exits with 0. `hole bridge uninstall --keep-covers` is hidden for the
MSI's major-upgrade path: it removes the service but leaves every cover engaged. `hole bridge unlock` is the command for
recovery.

`--started-file PATH` is hidden and goes with every `hole bridge` command. The app passes it on macOS: the command makes
that file first, which tells the app that [the administrator prompt was
answered](architecture/app-process.md#one-question-at-a-time).
```

### The directories of a bridge run by hand

Before `hole bridge run` writes a log or opens its socket, it looks at its state directory and its log directory,
wherever their paths come from. A missing directory is made, with the missing ones above it. One that exists is used
only if it is as Hole makes it:

| Directory | macOS                                                                                                                                                   | Windows                                                                                                                                                                      |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| State     | Yours (with `sudo`, the account that ran `sudo`), mode `rwx------`, and no access list entry that lets another account in                               | Owned by you, SYSTEM, TrustedInstaller, Administrators or a member of Administrators. One of them has full control, and no other account has any access.                     |
| Log       | Yours (with `sudo`, the account that ran `sudo`), mode `rwxr-xr-x` or stricter for others, and no access list entry that lets another account change it | Owned by you, SYSTEM, TrustedInstaller, Administrators or a member of Administrators. One of them has full control, and other accounts can read at most, new files included. |

Otherwise the command names each such directory, changes nothing and exits with 1:

```text
The following directories have the wrong permissions:
/var/db: alice:alice rwxr-x--- instead of bob:bob rwx------
The command has been aborted for safety reasons. Use `--chown-dirs` to take ownership of the directories automatically.
```

On Windows a line below the directory says so if the members of Administrators could not be listed. An account that may be
one of them then counts as another account.

With `--chown-dirs` the bridge gives each such directory the owner and the permissions in the message, prints what it
changed, and starts:

- Hole's own files in the directory, recognized by name, are given the same owner, and permissions no
  wider than those of the files Hole makes. In a log directory these are the logs and the lock file
  `bridge-liveness.lock`, which the bridge makes if it is missing. Backups of a file that could not be read
  (`<name>.unreadable.bak`) are among them.
- Anything else that has the name `bridge-liveness.lock` (a link, a directory, a file with a second name) is renamed to
  `bridge-liveness.lock.set-aside`, and a new lock file is made.
- Hole's crash records in it are renamed to `<name>.set-aside` and not used, so what the run that wrote them
  left on the computer is not undone. A restart of the computer removes it. Without a restart,
  `scripts/network-reset.py` removes the routes into the tunnel and, on Windows, the adapter. Remove the route to the
  server, which the set-aside route records (`bridge-routes*.json.set-aside*`) name, and end a plugin that still runs by hand. In a log directory these
  records are the crash markers and the update marker.
- Nothing else in the directory is changed: no other file, no folder, no link, and no file that has a second name.
- A directory that a running bridge uses as its state directory is refused, also when it is named as the log directory.
  If its owner and permissions were changed before the bridge was found, they stay changed, and the bridge may have no
  access to its files. The message says what they were and what they are. End that bridge and run the command again.
- If a directory or a file cannot be taken, the command names it, prints what it had changed by then, a lock file it made
  included, and exits with 1. The directory still counts as wrong, and the next run with `--chown-dirs` takes it from
  there.

Do not run two commands with `--chown-dirs` on one directory at the same time: the second can rename the crash records
of a bridge that the first one started.

A path that is a link or not a directory, or that cannot be read, is refused with or without the flag.

## `hole proxy`

These wrap the IPC requests the app sends, and read a `ServerEntry` (`server`, `server_port`, `method`, `password`, and
optionally `plugin` and `plugin_opts`) from a JSON file. They are for reproducing a bug: write a config by hand and drive
the installed bridge from a shell without the GUI.

| Command                                     | What it does                                               |
| ------------------------------------------- | ---------------------------------------------------------- |
| `hole proxy start --config-file PATH`       | Starts the proxy with the server in the file.              |
| `hole proxy stop`                           | Stops the proxy.                                           |
| `hole proxy test-server --config-file PATH` | Runs one connectivity test against the server in the file. |

While Hole is [reconnecting](architecture/crash-recovery.md#trying-a-failed-connection-again), `hole proxy start` says "Hole
is reconnecting. Disconnect first." and exits with status 1. `hole proxy stop` is that Disconnect.

Ctrl+C on `hole proxy start` ends only the command. The bridge goes on with the start, and `hole proxy stop` ends it.

When `hole proxy stop` ends the proxy and cannot undo everything, it prints what is left (routes, a block, or a target that
was not saved) and exits with code 1.

Options of `proxy start`:

- `--tunnel-mode full` (the default) installs the TUN device and the split routes, and needs elevation.
  `--tunnel-mode socks-only` binds only the SOCKS5 listener and does no routing work, so it needs no elevation, and
  clients must be configured to use it. On macOS a bridge run without `sudo` cannot see or lift a block that the
  installed service left, and its Disconnect does not mention it: use the installed Hole's Disconnect, or
  `sudo hole bridge unlock` with the service stopped.
- `--local-port` and `--local-port-http` set the listener ports. They must differ when both listeners are enabled.
- `--http` enables the HTTP CONNECT listener, which is off by default and TCP-only.
- `--no-socks5` disables the SOCKS5 listener. With `--tunnel-mode full` it requires `--http` to be off too: that is a
  pure-VPN start, where the TUN data path uses an internal SOCKS5 listener on a port the OS picks, and nothing listens on
  `--local-port`.
