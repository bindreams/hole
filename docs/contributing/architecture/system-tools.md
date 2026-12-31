# System tools and absolute paths

The {term}`bridge` runs as root or SYSTEM and starts operating-system tools: `route`, `netsh`, `pfctl` and others. It
never names one by a bare program name, and the same rule reaches plugins.

## Why a bare name is not allowed

A program named without a directory is looked up by something an unprivileged user can influence. On macOS that is `PATH`.
On Windows, `CreateProcess` searches the application's directory and the *current directory* before System32 (see the
`lpApplicationName` section of [`CreateProcessW`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)).
A bare name run as root would run whatever a lower-privileged user put at the front of that search.

## `SystemTool`

Every OS tool is a variant of `util::system_tool::SystemTool` ({src}`crates/util/src/system_tool.rs`), with one enum per
platform: the macOS tools (`route`, `ifconfig`, `pfctl`, `networksetup` and the rest of that enum) at fixed absolute paths in
SIP-protected locations, and the Windows tools (`route`, `netsh`, `net`, `reg`) under the directory
`GetSystemDirectoryW` reports, never an assumed `C:\Windows`. `SystemTool::command()` is the only way to build a `Command` for
one, and its program is always an absolute path.

If the system directory cannot be read, `path()` and `command()` return the error rather than falling back to a bare
name, and the caller carries it as its spawn error (`CommandFailure::Spawn`, or the `io::Error` it already returns). A
best-effort teardown logs it and goes on. A `RouteOp` that runs a program holds a `SystemTool` plus arguments, not
an argv whose first element is a program name. On Windows only the deletes of [a route record an older release
left](route-ownership.md#what-counts-as-gone) run one, `netsh`; every other route operation there is a [system
call](route-failure-policy.md).

On Windows `command()` also sets `CREATE_NO_WINDOW`. The release app and its elevated children have no console, so a console
tool started without the flag would open a visible console window.

### PowerShell

PowerShell is not a `SystemTool`, and no production code starts it. A root PowerShell autoloads cmdlets from
`PSModulePath`, whose default begins with the invoking user's writable `Documents\WindowsPowerShell\Modules`, so it
would run a module planted there as SYSTEM or an administrator. With no sanctioned constructor, the process bans below
refuse one in production code.

## What the compiler refuses

{src}`clippy.toml` bans the ways to start a process by a bare name: `std::process::Command::new`,
`tokio::process::Command::new`, and every `cosca` command constructor (`Command::new`, `run`, `run_line`, sync and `tokio`).
It also bans the `cosca::Command` methods that name its program (`executable`, `raw_executable`, `arg`, `args`,
`commandline`), because `Command` implements `Default` and a constructor reached that way is one no path can ban.

A spawn that is not an OS tool (Hole's own executable, the unprivileged app's `osascript`, a developer's `sudo`, `xtask`
and `dev-console`, test harnesses) takes an `#[allow(clippy::disallowed_methods)]` with its reason. Test files and tooling
files take a module-level one. Bridge production code never does: an inner `#![allow(clippy::disallowed_methods)]` switches the
process ban off for the whole module, so a spawn there takes an item-level allow. A library the privileged binary must not
call is a `[dev-dependencies]` entry of the bridge and not a `[dependencies]` one; `handle-holders` is one, because it runs
`lsof` by `PATH` on macOS ({src}`crates/bridge/Cargo.toml`). Test and tooling code that runs under `sudo` or an admin shell in
CI is attended and keeps bare names.

## Plugins

The same aim reaches the plugins the bridge starts, by a different mechanism: a plugin runs only from an absolute path
that `PluginSource::resolve` ({src}`crates/bridge/src/proxy/plugin_source.rs`) built, never from a name looked up on `PATH`.
`resolve` is the one gate for "may this plugin run", and it is asked first in `start_cancellable` and `run_server_test`,
before any DoH bootstrap, cover or dial. [Plugin binaries](plugin-binaries.md) has the rest: where each platform keeps the
plugins, and how the macOS service repairs its folder.
