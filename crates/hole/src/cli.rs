// CLI subcommand dispatch.
//
// The `cli_log!` macro is exported from `crate::cli_log` at the crate root
// (visible here via `#[macro_use]` in `main.rs` and `lib.rs`).

use clap::{Parser, Subcommand};
use hole_bridge::own_folders::service::{self, OuterFolders, ServiceFolders};
use hole_bridge::own_folders::{prepare, JudgedState};

use crate::bridge_connection::{Endpoint, Start};

// CLI structure =======================================================================================================

#[derive(Parser)]
#[command(name = "hole", about = "Shadowsocks GUI with transparent proxy", version = env!("HOLE_VERSION"))]
pub(crate) struct Cli {
    /// Open the dashboard window on launch (the default)
    #[arg(long, overrides_with = "no_show_dashboard")]
    show_dashboard: bool,

    /// Start in the tray without opening the dashboard
    #[arg(long, overrides_with = "show_dashboard")]
    no_show_dashboard: bool,

    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

impl Cli {
    /// Whether this launch should open the dashboard. Mutual `overrides_with`
    /// makes the last flag win, so the suppressing flag alone decides.
    pub(crate) fn show_dashboard(&self) -> bool {
        !self.no_show_dashboard
    }

    /// Whether either flag was given, for the subcommand rejection.
    /// `show_dashboard()` cannot serve there — it is true by default.
    pub(crate) fn show_dashboard_flag_present(&self) -> bool {
        self.show_dashboard || self.no_show_dashboard
    }
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Print version information
    Version,
    /// Check for updates and install the latest version
    Upgrade {
        /// Assume "yes" to the update consent prompt (for non-interactive use).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Manage the privileged bridge service
    Bridge {
        /// Internal, passed by the app on macOS: make this file before anything else. It tells the app that the
        /// administrator prompt has been answered.
        #[arg(long, hide = true, global = true)]
        started_file: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: BridgeAction,
    },
    /// Drive an installed bridge: start/stop the proxy and test servers
    Proxy {
        #[command(subcommand)]
        action: ProxyAction,
    },
    /// Manage PATH integration
    Path {
        #[command(subcommand)]
        action: PathAction,
    },
    /// Internal (the MSI's uninstall): end every other process running this
    /// executable, so none outlives the files it runs from.
    #[cfg(target_os = "windows")]
    #[command(hide = true)]
    EndProcesses {
        /// Override the log directory (the MSI passes the one directory every
        /// principal can read).
        #[arg(long)]
        log_dir: Option<std::path::PathBuf>,
    },
    /// Internal (the MSI's uninstall): delete the start-on-login entries in HKLM
    /// and in the user hives loaded under HKEY_USERS. It may miss one that is
    /// loaded or unloaded meanwhile.
    #[cfg(target_os = "windows")]
    #[command(hide = true)]
    RemoveAutostart {
        /// Override the log directory (the MSI passes the one directory every
        /// principal can read).
        #[arg(long)]
        log_dir: Option<std::path::PathBuf>,
    },
}

/// Proxy lifecycle subcommands. Thin wrappers over `BridgeRequest::Start` /
/// `Stop` / `TestServer` that read a `ServerEntry` from a JSON file. Designed
/// for the bug-repro workflow: hand-crafting a JSON config and driving the
/// running bridge from a shell without round-tripping through the GUI.
#[derive(Subcommand)]
pub(crate) enum ProxyAction {
    /// Start the proxy with a server config from a JSON file
    Start {
        /// Path to a JSON file containing a `ServerEntry` (server, server_port,
        /// method, password, optional plugin/plugin_opts).
        #[arg(long)]
        config_file: std::path::PathBuf,
        /// Local SOCKS5 port the bridge should bind.
        #[arg(long, default_value_t = 4073)]
        local_port: u16,
        /// Local HTTP CONNECT port the bridge should bind when
        /// `--http` is used. Must differ from `--local-port` when both
        /// listeners are enabled.
        #[arg(long, default_value_t = 4074)]
        local_port_http: u16,
        /// Disable the user-facing SOCKS5 listener (default: enabled).
        /// With `--tunnel-mode full` this requires `--http` to be off
        /// too (a pure-VPN start: the TUN data plane binds an internal
        /// SOCKS5 listener on an ephemeral port; nothing listens on
        /// `--local-port`).
        #[arg(long)]
        no_socks5: bool,
        /// Enable the HTTP CONNECT listener (default: disabled). HTTP
        /// CONNECT is TCP-only; UDP still requires SOCKS5.
        #[arg(long)]
        http: bool,
        /// Tunnel mode. `full` installs the TUN adapter + split routes
        /// (the production default, requires elevation). `socks-only`
        /// binds only the SOCKS5 listener and skips all routing work
        /// (no elevation required; client-side SOCKS5 config needed).
        #[arg(long, value_enum, default_value_t = CliTunnelMode::Full)]
        tunnel_mode: CliTunnelMode,
    },
    /// Stop the proxy
    Stop,
    /// Run a one-shot connectivity test against a server config
    TestServer {
        /// Path to a JSON file containing a `ServerEntry`
        #[arg(long)]
        config_file: std::path::PathBuf,
    },
}

/// CLI-facing mirror of [`hole_common::protocol::TunnelMode`]. Separate
/// type because `clap::ValueEnum` wants kebab-case by default and the
/// wire protocol uses snake_case — converting here keeps both happy.
#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub(crate) enum CliTunnelMode {
    Full,
    SocksOnly,
}

impl From<CliTunnelMode> for hole_common::protocol::TunnelMode {
    fn from(mode: CliTunnelMode) -> Self {
        match mode {
            CliTunnelMode::Full => hole_common::protocol::TunnelMode::Full,
            CliTunnelMode::SocksOnly => hole_common::protocol::TunnelMode::SocksOnly,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum BridgeAction {
    /// Run the bridge (foreground by default)
    Run {
        /// Override the IPC socket path. Its folder gets the default path's link walk and no further: whoever passes
        /// this vouches for the folder's owner. `hole proxy` and `hole bridge ipc-send` use the default path only; the app
        /// finds another one through the environment variable `HOLE_BRIDGE_SOCKET`
        #[arg(long)]
        socket_path: Option<std::path::PathBuf>,
        /// Run as a system service (invoked by SCM/launchd)
        #[arg(long)]
        service: bool,
        /// Override the log directory
        #[arg(long)]
        log_dir: Option<std::path::PathBuf>,
        /// Override the directory where the bridge writes its crash-recovery
        /// state files (`bridge-routes.<start>.json`, `bridge-dns.json`,
        /// `bridge-plugins.json`). Default: platform-specific user state dir.
        #[arg(long)]
        state_dir: Option<std::path::PathBuf>,
        /// Dev-supervisor readiness rendezvous: `<host:port>/<token>`. After
        /// the IPC socket is bound and its permissions applied, the bridge
        /// connects and echoes the token. Used by dev-console; not for
        /// service mode.
        #[arg(long)]
        ready_notify: Option<String>,
        /// Run the plugins found in this folder instead of the ones beside the executable. The bridge runs them with
        /// its own privileges and reads the folder, never writes it. On macOS it checks only that this is a Hole
        /// plugin folder (a current `layout.json`), not who can write it, so name only a folder that only root can
        /// write, such as `/Library/Application Support/Hole`. That file is read under the bridge's vouched-read
        /// rules: name the real folder, not a user's link to a folder somebody else owns. A plugin that unpacks itself (galoshes) uses the
        /// environment the bridge was started with. Not for the service, whose folder is fixed
        #[arg(long, conflicts_with = "service")]
        plugin_dir: Option<std::path::PathBuf>,
        /// Take a state or log directory whose owner or permissions are not the ones Hole makes. Each is given the owner
        /// and the permissions Hole makes one with, and so are Hole's own files in it, by name. Nothing else in it is
        /// changed. Crash records found there are renamed and not used. Without this, such a directory is named and the
        /// command ends. With `--service` this is the default, for the folders of the installed service
        #[arg(long, overrides_with = "no_chown_dirs")]
        chown_dirs: bool,
        /// Do not take such a directory: the default without `--service`
        #[arg(long, overrides_with = "chown_dirs")]
        no_chown_dirs: bool,
    },
    /// Install and start the bridge service
    Install {
        /// Override the log directory. The GUI's elevated-install path
        /// passes a per-invocation temp dir here so it can read this CLI's
        /// `gui-cli.log` back after the elevation completes (and surface it
        /// in the failure dialog).
        #[arg(long)]
        log_dir: Option<std::path::PathBuf>,
    },
    /// Set the bridge service to start automatically and start it (requires elevation)
    Enable {
        /// Override the log directory. The GUI's elevated path passes a
        /// per-invocation temp dir here, as `install` does.
        #[arg(long)]
        log_dir: Option<std::path::PathBuf>,
    },
    /// Stop and remove the bridge service
    Uninstall {
        /// Internal, passed by the MSI on every removal: tear the service down
        /// but leave every fail-closed cover engaged and the kill switch armed.
        /// On an uninstall the MSI's separate `bridge release-covers` action
        /// then releases them; a major upgrade skips that action, and the
        /// standing cover holds the update-cutover gap.
        ///
        /// Hidden because the MSI is its only sanctioned caller: a hand-run
        /// leaves an engaged cover in force until `hole bridge release-covers`
        /// releases it.
        #[arg(long, hide = true)]
        keep_covers: bool,
        /// Override the log directory (the MSI passes the one directory every
        /// principal can read).
        #[arg(long)]
        log_dir: Option<std::path::PathBuf>,
    },
    /// Print bridge install/running status
    Status,
    /// View bridge logs
    Log {
        /// Override the log directory. Global so it parses before or after the
        /// nested `watch`/`path` subcommand.
        #[arg(long, global = true)]
        log_dir: Option<std::path::PathBuf>,
        #[command(subcommand)]
        action: Option<LogAction>,
    },
    /// Add the current user to the hole group (requires elevation)
    GrantAccess {
        /// Also send this IPC command after granting access (base64-encoded JSON)
        #[arg(long)]
        then_send: Option<String>,
        /// Read the IPC command from this file instead of --then-send
        #[arg(long, conflicts_with = "then_send")]
        then_send_file: Option<std::path::PathBuf>,
        /// Write what became of the request here, over an empty file, for the app that started this elevated. Only for
        /// a start, a stop, an unblock or a change of the settings that comes from a file.
        #[arg(long, conflicts_with = "then_send")]
        result_file: Option<std::path::PathBuf>,
    },
    /// Send a single IPC command to the bridge (requires elevation)
    IpcSend {
        /// Base64-encoded JSON of the BridgeRequest
        #[arg(long, required_unless_present = "request_file")]
        base64: Option<String>,
        /// Read the JSON request from this file
        #[arg(long, conflicts_with = "base64")]
        request_file: Option<std::path::PathBuf>,
        /// Write what became of the request here, over an empty file, for the app that started this elevated. Only for
        /// a start, a stop, an unblock or a change of the settings that comes from a file.
        #[arg(long, conflicts_with = "base64")]
        result_file: Option<std::path::PathBuf>,
    },
    /// Internal: perform the update cutover. On Windows the bridge spawns this
    /// detached as LocalSystem (a service cannot SCM-restart itself); it swaps
    /// the staged binaries and restarts the bridge service.
    Cutover {
        /// Directory holding the staged binaries (the bridge's extraction output).
        #[arg(long)]
        payload: std::path::PathBuf,
        /// Version being installed (used for the `.old-<ver>` rename-away name).
        #[arg(long)]
        target_version: semver::Version,
    },
    /// Remove every block Hole left on the network and turn the kill switch off
    /// when no bridge is alive to do it (elevated recovery hatch;
    /// last-writer-wins, not a privilege gate).
    Unlock,
    /// Internal (the MSI's uninstall): release every fail-closed cover and
    /// record the target off.
    ///
    /// Hidden because `unlock` is the user-facing hatch; like `unlock`, this
    /// refuses against a live bridge.
    #[command(hide = true)]
    ReleaseCovers {
        /// Override the log directory (the MSI passes the one directory every
        /// principal can read).
        #[arg(long)]
        log_dir: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum LogAction {
    /// Print the log file path
    Path,
    /// Stream log output (like tail -f)
    Watch {
        /// Number of existing lines to print before streaming
        #[arg(long, default_value_t = 0)]
        tail: usize,
    },
}

#[derive(Subcommand)]
pub(crate) enum PathAction {
    /// Add hole to the system PATH
    Add,
    /// Remove hole from the system PATH
    Remove,
}

// Dispatch ============================================================================================================

/// Resolve whether to open the dashboard. An explicit flag is the user speaking
/// and wins; the env var is a relaunching predecessor's handoff and only
/// redirects the default.
pub(crate) fn resolve_show_dashboard(flag_present: bool, flag_value: bool, env_suppressed: bool) -> bool {
    if flag_present {
        return flag_value;
    }
    !env_suppressed
}

/// Resolve whether a duplicate launch asked for the dashboard, from the argv
/// [`hole::single_instance`] forwarded (including `argv[0]`).
///
/// Reuses the real parser so last-wins resolution lives in one place. A parse
/// failure should not happen — the forwarding process parsed the same argv
/// during its own startup — so it is logged and treated as a plain launch.
pub(crate) fn show_dashboard_from_argv(argv: &[String]) -> bool {
    match Cli::try_parse_from(argv) {
        Ok(cli) => cli.show_dashboard(),
        Err(e) => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not parse a duplicate launch's arguments; revealing the dashboard"
            );
            true
        }
    }
}

/// The argv this launch forwards if an app is already running. `show_dashboard` is what the launch resolved
/// ([`resolve_show_dashboard`]). The env var does not travel with the argv, so a suppression it caused becomes the flag.
/// The running app knows the flag: every build that takes forwards this way parses it.
pub(crate) fn forwarded_argv(mut argv: Vec<String>, show_dashboard: bool) -> Vec<String> {
    if !show_dashboard && show_dashboard_from_argv(&argv) {
        argv.push(hole::launch::NO_SHOW_DASHBOARD.to_owned());
    }
    argv
}

/// Whether this invocation writes to a console. A GUI launch must not attach:
/// the console sends `CTRL_CLOSE_EVENT` to every attached process when its
/// window closes, which would kill a tray-resident Hole along with the shell.
pub(crate) fn wants_console(command: &Option<Command>) -> bool {
    command.is_some()
}

/// Parse CLI arguments, attaching the parent console on Windows first for
/// console invocations so their output reaches the user's terminal.
///
/// `std` fetches its stdout handle lazily, so attaching before the first write
/// is what makes the output land.
pub(crate) fn parse_args() -> Cli {
    match Cli::try_parse() {
        Ok(cli) => {
            if wants_console(&cli.command) {
                attach_console();
            }
            cli
        }
        // `--help` and `--version` arrive here too, as DisplayHelp /
        // DisplayVersion, and print via `exit()`.
        Err(e) => {
            attach_console();
            e.exit()
        }
    }
}

/// Return `true` if dispatching `command` should install a `gui-cli.log`
/// subscriber. Exempt commands:
///
/// - `Version` — pure stdout, no audit trail needed.
/// - `Bridge::Run` — installs its own `bridge.log` guard via
///   `hole_bridge::logging::init`. Calling init() again here would clash
///   (second `try_init` returns Err) and leave bridge events pointing at
///   the wrong subscriber.
/// - `Bridge::Log` — read-only inspection. No need to write a log entry to
///   read one.
///
/// Everything else installs the guard — those commands use `cli_log!` on
/// failure paths and benefit from a persistent audit trail.
pub(crate) fn should_install_cli_log_guard(command: &Command) -> bool {
    !matches!(
        command,
        Command::Version
            | Command::Bridge {
                action: BridgeAction::Run { .. },
                ..
            }
            | Command::Bridge {
                action: BridgeAction::Log { .. },
                ..
            }
    )
}

/// What `hole bridge status` prints and exits with. Each status has its own
/// exit code, so a script can tell a stopped service from a disabled one.
pub(crate) fn status_report(status: crate::setup::BridgeInstallStatus) -> (&'static str, i32) {
    match status {
        crate::setup::BridgeInstallStatus::Running => ("installed (running)", 0),
        crate::setup::BridgeInstallStatus::Installed => ("installed (stopped)", 1),
        crate::setup::BridgeInstallStatus::NotInstalled => ("not installed", 2),
        crate::setup::BridgeInstallStatus::Disabled(_) => ("installed (disabled)", 3),
        crate::setup::BridgeInstallStatus::ChangeInProgress => ("installed (being changed)", 4),
    }
}

/// The exit code of `hole bridge status` when it cannot read the service manager: outside every status's code.
const STATUS_UNREADABLE_EXIT_CODE: i32 = 5;

/// `hole bridge status`: print `status` on `out`, or why it could not be read on `err`, and return the exit code.
pub(crate) fn bridge_status(
    status: std::io::Result<crate::setup::BridgeInstallStatus>,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> i32 {
    match status {
        Ok(status) => {
            let (line, code) = status_report(status);
            let _ = writeln!(out, "{line}");
            code
        }
        Err(e) => {
            let _ = writeln!(err, "could not read the service manager: {e}");
            STATUS_UNREADABLE_EXIT_CODE
        }
    }
}

/// Resolve the directory where `dispatch` should install the `gui-cli.log`
/// guard for `command`. `None` means "don't install a guard" — see
/// [`should_install_cli_log_guard`]. A `Some` result means "install in this
/// directory".
///
/// `Bridge::Install { log_dir: Some(d), .. }` overrides the default — the
/// GUI's elevated-install path uses this to redirect the subscriber into a
/// per-invocation temp dir it can read back after the elevation completes
/// (so the failure dialog can include the underlying error text). The MSI's
/// `bridge install`, `bridge uninstall` and `bridge release-covers` custom
/// actions pass one too, so their log lands where every principal can find it.
pub(crate) fn resolve_cli_log_dir(command: &Command) -> Option<std::path::PathBuf> {
    if !should_install_cli_log_guard(command) {
        return None;
    }
    match command {
        Command::Bridge {
            action:
                BridgeAction::Install { log_dir: Some(d), .. }
                | BridgeAction::Enable { log_dir: Some(d) }
                | BridgeAction::Uninstall { log_dir: Some(d), .. }
                | BridgeAction::ReleaseCovers { log_dir: Some(d) },
            ..
        } => Some(d.clone()),
        #[cfg(target_os = "windows")]
        Command::EndProcesses { log_dir: Some(d) } => Some(d.clone()),
        #[cfg(target_os = "windows")]
        Command::RemoveAutostart { log_dir: Some(d) } => Some(d.clone()),
        _ => Some(hole_common::logging::resolve_log_dir(None)),
    }
}

// Elevated-run owner resolution =======================================================================================

/// Resolve the real interactive user for an elevated, non-`--service` bridge
/// run. `Some` only when this process is privileged AND not the launchd/SCM
/// daemon; the daemon (`--service`) and the unprivileged GUI both get `None`,
/// keeping their logs/state root-owned (the daemon) or self-owned (the GUI).
///
/// A resolve failure is non-fatal: log a warning and fall back to `None`, so
/// the run proceeds with root-owned files rather than aborting.
#[cfg(target_os = "macos")]
fn resolved_owner(service: bool) -> Option<hole_bridge::group::RealUser> {
    if service || !stepstool::is_privileged() {
        return None;
    }
    match hole_bridge::group::resolve_real_user() {
        Ok(u) => Some(u),
        Err(e) => {
            cli_log!(
                warn,
                "could not resolve the real user for an elevated run; logs/state stay root-owned: {e}"
            );
            None
        }
    }
}

/// Non-macOS twin: the elevated-run owner concept is macOS-only (the
/// osascript-admin elevation is what leaves user-home files root-owned), so
/// every other platform always gets `None`. Returns `Option<()>` and is only
/// referenced inside `#[cfg(target_os = "macos")]` blocks.
#[cfg(not(target_os = "macos"))]
#[allow(dead_code)] // exercised by the cross-platform `service_never_gets_an_owner` test; its only lib call sites are macOS-gated
fn resolved_owner(_service: bool) -> Option<()> {
    None
}

/// Extract `(uid, gid)` from a resolved [`hole_bridge::group::RealUser`].
#[cfg(target_os = "macos")]
fn to_ids(u: &hole_bridge::group::RealUser) -> (u32, u32) {
    (u.uid, u.gid)
}

/// `dir` as an absolute path, so a service whose cwd is `C:\Windows\System32` or `/` does not read it relative
/// to that. Links are not resolved: the walk of `util::dir` judges every one in the path, and a path resolved here
/// would have none left for it to refuse. An error when there is no absolute form (an empty path, or a working
/// directory that cannot be read): the relative path is not a fallback, it is the thing this prevents.
fn absolute_dir(dir: std::path::PathBuf) -> std::io::Result<std::path::PathBuf> {
    std::path::absolute(dir)
}

/// The folders a bridge starts in.
enum StartFolders {
    /// The installed service's. Its state folder is judged by the service's own start.
    Service {
        outer: Box<OuterFolders>,
        state_dir: std::path::PathBuf,
    },
    /// Those of a bridge that a person runs.
    Own(JudgedState),
}

/// Makes sure that the two folders of a bridge run by hand are as Hole makes them, and says on stderr what
/// `--chown-dirs` changed. Returns the state folder and the log folder as an absolute path, or what to tell the person
/// instead of starting.
fn own_folders(
    state_dir: &std::io::Result<std::path::PathBuf>,
    log_dir: std::path::PathBuf,
    owner: Option<(u32, u32)>,
    chown_dirs: bool,
) -> Result<(JudgedState, std::path::PathBuf), String> {
    let state_dir = state_dir
        .as_ref()
        .map_err(|e| format!("bridge error: cannot resolve the state directory: {e}"))?;
    let log_dir = absolute_dir(log_dir).map_err(|e| format!("bridge error: cannot resolve the log directory: {e}"))?;
    let prepared = prepare(state_dir, &log_dir, owner, chown_dirs).map_err(|e| e.instructions())?;
    for taken in &prepared.taken {
        eprintln!("Warning: {}", taken.summary());
    }
    Ok((prepared.state, log_dir))
}

/// Where a foreground bridge finds its plugins: beside `exe`, its executable (a staged build directory), unless
/// `--plugin-dir` names a folder, which is read and never written. An error when the folder is not a directory.
fn foreground_source(
    plugin_dir: Option<std::path::PathBuf>,
    exe: hole_bridge::proxy::BridgeExe,
) -> std::io::Result<hole_bridge::proxy::PluginSource> {
    match plugin_dir {
        None => Ok(hole_bridge::proxy::PluginSource::build_dir(exe)),
        Some(dir) => hole_bridge::platform::os::explicit_plugin_source(dir),
    }
}

/// Per-user log directory under the resolved user's home, derived from `home`
/// (never `$HOME`/`dirs`, which under osascript-admin still point at the
/// invoking user but are easy to get wrong for an elevated process).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // non-test lib callers are macOS-gated; the path test uses it on all platforms
fn user_log_dir(home: &std::path::Path) -> std::path::PathBuf {
    home.join("Library/Application Support/hole/logs")
}

/// Per-user state directory under the resolved user's home. See
/// [`user_log_dir`]. Delegates so `cutover::peer_state_dirs`, which has to find
/// this bridge's liveness lock afterwards, resolves the same path from the same
/// source.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn user_state_dir(home: &std::path::Path) -> std::path::PathBuf {
    hole_common::paths::user_state_dir(home)
}

/// The remedy to append to a failed privileged bridge command, or `""` when
/// this process is already elevated and elevation is therefore not the answer.
///
/// Every step of an uninstall needs elevation — launchd/SCM, the plist or the
/// service registration, the pf ruleset and the WFP filters — so an
/// unprivileged run surfaces only whichever bare `Permission denied (os error
/// 13)` it reached first, with no path and no hint that the fix is to re-run
/// elevated. A hint rather than an up-front refusal on purpose: the MSI's
/// uninstall custom actions run these same commands as SYSTEM under
/// `Return="check"`, and a privilege probe that answered wrong there would make
/// the product unremovable — the exact failure this whole path exists to
/// prevent.
fn elevation_hint() -> &'static str {
    if stepstool::is_privileged() {
        return "";
    }
    #[cfg(target_os = "windows")]
    {
        " — this command needs elevated privileges; re-run it from an Administrator console"
    }
    #[cfg(not(target_os = "windows"))]
    {
        " — this command needs elevated privileges; re-run it with sudo"
    }
}

/// Dispatch a parsed subcommand to its handler. Exits the process when done.
///
/// For write-action subcommands, install a CLI log guard so that
/// `cli_log!(...)` calls are recorded in `gui-cli.log` in addition to the
/// user-facing terminal output. See [`should_install_cli_log_guard`] for
/// exactly which subcommands are exempted and [`resolve_cli_log_dir`] for
/// how the directory is chosen.
pub(crate) fn dispatch(command: Command) -> ! {
    // Before the first file is made, the log's included.
    let file_owner = match &command {
        Command::Bridge { .. } => FileOwner::set(),
        _ => FileOwner(Ok(())),
    };
    // Owner for the gui-cli.log guard: only for guard-eligible commands
    // (`should_install_cli_log_guard` excludes `Bridge::Run`, so the daemon
    // is never touched) and only when this process is privileged.
    #[cfg(target_os = "macos")]
    let cli_owner: Option<(u32, u32)> = if should_install_cli_log_guard(&command) && stepstool::is_privileged() {
        hole_bridge::group::resolve_real_user().ok().map(|u| (u.uid, u.gid))
    } else {
        None
    };
    #[cfg(not(target_os = "macos"))]
    let cli_owner: Option<(u32, u32)> = None;
    // `process::exit` skips destructors: the guard is dropped at the end of this block so its drain runs first.
    let code = {
        let log_dir = resolve_cli_log_dir(&command);
        let mut outer = log_dir
            .as_deref()
            .and_then(|dir| OuterFolders::of_a_log(ServiceFolders::installed(), dir, stepstool::is_privileged()));
        let log_dir = log_dir.as_deref().and_then(|dir| usable_log_dir(outer.as_mut(), dir));
        let _cli_log_guard = log_dir.map(|dir| {
            hole_common::logging::init(
                dir,
                hole_common::logging::ProcessKind::Command,
                hole_common::logging::ProcessKind::Command.log_file(),
                "hole=info",
                cli_owner,
            )
        });
        if let Some(outer) = &outer {
            outer.log();
        }
        match command {
            Command::Version => {
                println!("hole {}", hole::version::VERSION);
                0
            }
            Command::Upgrade { yes } => handle_upgrade(yes),
            Command::Bridge { started_file, action } => handle_bridge(started_file.as_deref(), action, file_owner),
            Command::Proxy { action } => handle_proxy(action),
            Command::Path { action } => handle_path(action),
            #[cfg(target_os = "windows")]
            Command::EndProcesses {
                log_dir: _, // consumed by `resolve_cli_log_dir` already
            } => handle_end_processes(),
            #[cfg(target_os = "windows")]
            Command::RemoveAutostart {
                log_dir: _, // consumed by `resolve_cli_log_dir` already
            } => handle_remove_autostart(),
        }
    };

    std::process::exit(code)
}

/// Whose files this process makes.
struct FileOwner(std::io::Result<()>);

impl FileOwner {
    /// On Windows, what an elevated process makes belongs to Administrators from now on. On a Mac it is root's already.
    fn set() -> Self {
        #[cfg(windows)]
        return Self(util::account::make_files_as_administrators());
        #[cfg(not(windows))]
        Self(Ok(()))
    }

    /// Reports a failure, once this process's log is open.
    fn log(&self) {
        if let Err(e) = &self.0 {
            cli_log!(
                error,
                "the files this command makes may belong to this account, and Hole's service then does not read them: {e}"
            );
        }
    }
}

/// Where the log is opened that was to be in `log_dir`. If nowhere, the reason goes to the terminal.
fn usable_log_dir<'a>(
    outer: Option<&mut OuterFolders>,
    log_dir: &'a std::path::Path,
) -> Option<hole_common::logging::LogDir<'a>> {
    match outer.map(|outer| outer.log_dir(log_dir)) {
        None => Some(hole_common::logging::LogDir::Path(log_dir)),
        Some(Ok(log_dir)) => Some(log_dir),
        Some(Err(why)) => {
            eprintln!("hole: the log file is disabled: {}", why.text());
            None
        }
    }
}

/// Tells the terminal and the log of the error that ended a bridge.
fn report_run_failure(service: bool, e: &(dyn std::error::Error + 'static)) {
    eprintln!("bridge error: {}", run_failure_text(service, e));
    match service {
        true => service::log_failure("bridge error", e),
        false => tracing::error!(error = e, "bridge error"),
    }
}

/// The text of the error that ended a bridge, for the terminal, whose lines are copied to the log. A bridge that a person
/// runs has its state folder in their profile, so the path of its lock file is not told.
pub(crate) fn run_failure_text(service: bool, e: &(dyn std::error::Error + 'static)) -> String {
    match service {
        true => service::text_of(e).unwrap_or_else(|| e.to_string()),
        false if util::error::find::<hole_bridge::socket::NotBound>(e).is_some() => {
            format!("{e}{}, or choose another place with --socket-path", elevation_hint())
        }
        false => e.to_string(),
    }
}

#[cfg(target_os = "windows")]
fn handle_end_processes() -> i32 {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            cli_log!(error, "could not find this executable: {e}");
            return 1;
        }
    };
    log_end_processes(hole_bridge::platform::os::end_processes_running(
        &exe,
        hole_bridge::platform::os::EXIT_LIMIT,
    ))
}

/// Logs what the pass of `hole end-processes` did, and returns the exit code for it.
#[cfg(target_os = "windows")]
fn log_end_processes(
    ended: Result<hole_bridge::platform::os::EndReport, hole_bridge::platform::os::EndProcessesError>,
) -> i32 {
    let report = match ended {
        Ok(report) => report,
        Err(e) => {
            cli_log!(error, "{}{}", end_processes_failure(&e), elevation_hint());
            return 1;
        }
    };
    let exited = match report.exited {
        1 => "1 other process running this executable has exited".to_string(),
        n => format!("{n} other processes running this executable have exited"),
    };
    let services = services_left(&report);
    match report.services_left.is_empty() {
        true => cli_log!(info, "{exited}; {services}"),
        // The uninstall should have stopped the service before this.
        false => cli_log!(warn, "{exited}; {services}"),
    }
    0
}

#[cfg(target_os = "windows")]
fn services_left(report: &hole_bridge::platform::os::EndReport) -> String {
    let pids = match report.services_left.as_slice() {
        [] => "none".to_string(),
        pids => pids.iter().map(u32::to_string).collect::<Vec<_>>().join(", "),
    };
    format!("process ids of the service, not ended: {pids}")
}

/// The line `hole end-processes` logs when it fails with `e`.
#[cfg(target_os = "windows")]
fn end_processes_failure(e: &hole_bridge::platform::os::EndProcessesError) -> String {
    use hole_bridge::platform::os::EndProcessesError;
    match e {
        EndProcessesError::Image(_) => format!("could not end the processes running this executable: {e}"),
        EndProcessesError::Unfinished { report, .. } => format!(
            "ended what it could of the processes running this executable; {e}; {}",
            services_left(report)
        ),
    }
}

#[cfg(target_os = "windows")]
fn handle_remove_autostart() -> i32 {
    match hole_bridge::platform::os::remove_autostart_entries(hole::launch::AUTOSTART_NAME) {
        Ok(summary) => {
            cli_log!(info, "{summary}");
            0
        }
        Err(e) => {
            cli_log!(error, "{e}{}", elevation_hint());
            1
        }
    }
}

fn handle_upgrade(yes: bool) -> i32 {
    cli_log!(info, "checking for updates...");
    let check = match hole::update::check_for_update() {
        Ok(check) => check,
        Err(e) => {
            cli_log!(error, "update check failed: {e}");
            return 1;
        }
    };
    if let Some(withdrawal) = &check.running_withdrawn {
        cli_log!(warn, "{}", hole::update::cli_withdrawn_warning(withdrawal));
    }
    match check.offer {
        Some(info) => {
            cli_log!(info, "update available: v{}", info.version());
            if let Some(page) = &info.html_url {
                cli_log!(info, "release notes: {page}");
            }

            let download_dir = match tempfile::TempDir::with_prefix("hole-update-") {
                Ok(d) => d,
                Err(e) => {
                    cli_log!(error, "failed to create temp dir: {e}");
                    return 1;
                }
            };
            let asset_name = info.asset.to_string();
            let dest = download_dir.path().join(&asset_name);

            cli_log!(info, "downloading {asset_name}...");
            if let Err(e) = hole::update::download_asset(&info.asset_url, &dest) {
                cli_log!(error, "download failed: {e}");
                return 1;
            }

            cli_log!(info, "verifying...");
            // Fetch the manifest + signature once; they feed BOTH the local
            // verify and the bridge's offline re-verify (the bridge must not
            // re-fetch).
            let (sha256sums, sha256sums_minisig) =
                match hole::update::fetch_manifest(&info.sha256sums_url, &info.sha256sums_minisig_url) {
                    Ok(m) => m,
                    Err(e) => {
                        cli_log!(error, "manifest fetch failed: {e}");
                        return 1;
                    }
                };
            if let Err(e) =
                hole_common::verify::verify_payload_offline(&dest, &asset_name, &sha256sums, &sha256sums_minisig)
            {
                cli_log!(error, "verification failed: {e}");
                return 1;
            }

            use std::io::{IsTerminal, Write};
            let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
            let consent = match upgrade_consent_decision(&Endpoint::installed(), yes, interactive) {
                hole::update::CliConsent::Proceed { consent } => {
                    if consent {
                        cli_log!(info, "update consent granted");
                    }
                    consent
                }
                hole::update::CliConsent::Refuse => {
                    eprintln!("error: {}", hole::update::CONSENT_CLI_REFUSAL);
                    return 1;
                }
                hole::update::CliConsent::Prompt => {
                    print!("{}", hole::update::CONSENT_CLI_PROMPT);
                    if let Err(e) = std::io::stdout().flush() {
                        cli_log!(error, "failed to display consent prompt: {e}");
                        return 1;
                    }
                    let mut line = String::new();
                    match std::io::stdin().read_line(&mut line) {
                        Err(e) => {
                            cli_log!(warn, "consent prompt read failed: {e}");
                            return 1;
                        }
                        Ok(_) => {
                            if hole::update::cli_answer_confirms(&line) {
                                true
                            } else {
                                cli_log!(info, "update cancelled by user");
                                return 0;
                            }
                        }
                    }
                }
            };

            cli_log!(info, "installing...");
            // The privileged bridge owns the cutover (swap + service restart); the
            // GUI only hands it the verified payload + manifest.
            let apply = hole::update::build_apply_update(
                dest.clone(),
                info.version().to_string(),
                sha256sums,
                sha256sums_minisig,
                asset_name,
                hole::update::app_dest_hint(),
                consent,
            );
            match send_bridge_request_inner(apply.into()) {
                Ok(hole_common::protocol::BridgeResponse::Ack) => {}
                Ok(hole_common::protocol::BridgeResponse::Error { message }) => {
                    cli_log!(error, "bridge rejected update: {message}");
                    return 1;
                }
                Ok(other) => {
                    cli_log!(error, "unexpected response: {other:?}");
                    return 1;
                }
                Err(crate::bridge_client::ClientError::ConsentRequired { message }) => {
                    cli_log!(
                        error,
                        "lockdown changed during the update; re-run to confirm: {message}"
                    );
                    return 1;
                }
                Err(crate::bridge_client::ClientError::UpdateRefused(refusal)) => {
                    cli_log!(error, "{}", hole::update::update_refused_text(&refusal));
                    return 1;
                }
                Err(e) => {
                    cli_log!(error, "installation failed: {e}");
                    return 1;
                }
            }

            cli_log!(info, "cutover started for v{}", info.version());
            0
        }
        None if check.running_withdrawn.is_some() => {
            cli_log!(info, "no newer version is available yet");
            0
        }
        None => {
            cli_log!(info, "already up to date ({})", hole::version::VERSION);
            0
        }
    }
}

/// Whether `hole upgrade` goes on, asks or refuses, by what the `bridge` says now.
fn upgrade_consent_decision(bridge: &Endpoint, yes: bool, interactive: bool) -> hole::update::CliConsent {
    let status = send_bridge_request_inner_at(hole_common::protocol::BridgeRequest::Status, bridge, Start::IfStopped).0;
    hole::update::cli_consent_decision(crate::state::standing_cover(&status), yes, interactive)
}

/// Whether a start takes a folder that is not right: the service unless it was told not to, a bridge that a person runs
/// only if it was told to.
pub(crate) fn takes_folders(service: bool, chown_dirs: bool, no_chown_dirs: bool) -> bool {
    match service {
        true => !no_chown_dirs,
        false => chown_dirs,
    }
}

fn handle_bridge(started_file: Option<&std::path::Path>, action: BridgeAction, file_owner: FileOwner) -> i32 {
    if let Some(path) = started_file {
        // The app then waits for the end of this command.
        if let Err(e) = crate::started::create(path) {
            cli_log!(warn, "could not make the file {}: {e}", path.display());
        }
    }
    // `Run` opens its log itself.
    if !matches!(action, BridgeAction::Run { .. }) {
        file_owner.log();
    }
    match action {
        BridgeAction::Run {
            socket_path,
            service,
            log_dir,
            state_dir,
            ready_notify,
            plugin_dir,
            chown_dirs,
            no_chown_dirs,
        } => {
            // First of all, while this process has no other thread and no child.
            let own_group = hole_bridge::own_group::OwnGroup::take();

            // Resolve the elevated-run owner once: `Some` only for a
            // privileged, non-`--service` run (the daemon and the
            // unprivileged GUI both get `None`). The owner picks the
            // user-home log/state dirs and is given what we make in them.
            #[cfg(target_os = "macos")]
            let owner = resolved_owner(service);
            #[cfg(target_os = "macos")]
            let owner_ids: Option<(u32, u32)> = owner.as_ref().map(to_ids);
            #[cfg(not(target_os = "macos"))]
            let owner_ids: Option<(u32, u32)> = None;

            // Precedence: explicit `--log-dir` or the resolved-user home (for an
            // elevated user-scoped run) → `HOLE_LOG_DIR` env → default.
            #[cfg(target_os = "macos")]
            let log_dir = hole_common::logging::resolve_log_dir(
                log_dir.or_else(|| owner.as_ref().map(|u| user_log_dir(&u.home))),
            );
            #[cfg(not(target_os = "macos"))]
            let log_dir = hole_common::logging::resolve_log_dir(log_dir);

            #[cfg(target_os = "macos")]
            let state_dir = state_dir.or_else(|| owner.as_ref().map(|u| user_state_dir(&u.home)));
            let state_dir = absolute_dir(state_dir.unwrap_or_else(hole_common::paths::default_state_dir));

            // Before the log is opened in one of them, and before the socket is there for others to reach.
            let chown = takes_folders(service, chown_dirs, no_chown_dirs);
            // An error is reported below, once the log is open.
            let (mut folders, log_dir) = if service {
                let folders = state_dir.map(|state_dir| StartFolders::Service {
                    outer: Box::new(OuterFolders::of_a_start(
                        ServiceFolders::installed(),
                        &state_dir,
                        &log_dir,
                        chown,
                    )),
                    state_dir,
                });
                (folders, log_dir)
            } else {
                match own_folders(&state_dir, log_dir, owner_ids, chown) {
                    Ok((state, log_dir)) => (Ok(StartFolders::Own(state)), log_dir),
                    Err(refusal) => {
                        eprintln!("{refusal}");
                        return 1;
                    }
                }
            };

            let outer = match &mut folders {
                Ok(StartFolders::Service { outer, .. }) => Some(&mut **outer),
                Ok(StartFolders::Own(_)) => None,
                Err(_) => None,
            };
            let _guard = usable_log_dir(outer, &log_dir).map(|dir| hole_bridge::logging::init(dir, owner_ids));
            tracing::info!("hole bridge starting");
            own_group.log();
            file_owner.log();
            if let Ok(StartFolders::Service { outer, .. }) = &folders {
                outer.log();
            }
            // Before anything opens a socket or starts a plugin.
            hole_bridge::descriptor_limit::raise();

            if service && ready_notify.is_some() {
                cli_log!(error, "--ready-notify is not supported with --service");
                return 2;
            }

            let folders = match folders {
                Ok(folders) => folders,
                Err(e) => {
                    cli_log!(error, "bridge error: cannot resolve the state directory: {e}");
                    return 1;
                }
            };

            let socket_path = socket_path.unwrap_or_else(hole_common::protocol::default_bridge_socket_path);

            // The exit code of the end it came to.
            let result: Result<i32, Box<dyn std::error::Error>> = match folders {
                #[cfg(target_os = "macos")]
                StartFolders::Service { outer, state_dir } => hole_bridge::platform::os::run(
                    &socket_path,
                    &state_dir,
                    &log_dir,
                    hole::version::VERSION,
                    own_group,
                    crate::embedded_plugins::PLUGINS,
                    *outer,
                )
                .map(hole_bridge::supervision::ServiceEnd::exit_code),
                #[cfg(target_os = "windows")]
                StartFolders::Service { outer, state_dir } => {
                    hole_bridge::platform::os::run(&socket_path, &state_dir, &log_dir, hole::version::VERSION, *outer)
                        .map(|()| 0)
                        .map_err(|e| Box::new(e) as _)
                }
                StartFolders::Own(state) => match foreground_source(plugin_dir, hole_bridge::proxy::BridgeExe::Running)
                {
                    Ok(plugin_source) => hole_bridge::foreground::run(
                        &socket_path,
                        state,
                        &log_dir,
                        ready_notify.as_deref(),
                        hole::version::VERSION,
                        owner_ids,
                        own_group,
                        plugin_source,
                    )
                    .map(|()| 0),
                    Err(e) => Err(format!("cannot use the --plugin-dir folder: {e}").into()),
                },
            };

            match result {
                Ok(code) => code,
                Err(e) => {
                    report_run_failure(service, &*e);
                    1
                }
            }
        }
        BridgeAction::Install {
            log_dir: _, // consumed by `resolve_cli_log_dir` already
        } => {
            // Header line — guarantees the gui-cli.log identifies the build
            // and host even if the rest of the install fails immediately.
            cli_log!(
                info,
                "hole bridge install: hole={}, os={}, target={}",
                hole::version::VERSION,
                std::env::consts::OS,
                std::env::consts::ARCH,
            );
            if let Err(e) = crate::setup::install_bridge() {
                cli_log!(
                    error,
                    "bridge install failed: {}",
                    crate::setup::install_failure_text(e.as_ref())
                );
                return 1;
            }
            0
        }
        BridgeAction::Uninstall {
            keep_covers,
            log_dir: _, // consumed by `resolve_cli_log_dir` already
        } => {
            if let Err(e) = crate::setup::uninstall_bridge(keep_covers) {
                cli_log!(error, "bridge uninstall failed: {e}{}", elevation_hint());
                return 1;
            }
            0
        }
        BridgeAction::Enable {
            log_dir: _, // consumed by `resolve_cli_log_dir` already
        } => {
            if let Err(e) = crate::setup::enable_bridge() {
                cli_log!(error, "bridge enable failed: {e}{}", elevation_hint());
                return 1;
            }
            0
        }
        BridgeAction::Status => bridge_status(
            crate::setup::bridge_install_status(),
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        ),
        BridgeAction::Log { log_dir, action } => handle_bridge_log(log_dir, action),
        BridgeAction::GrantAccess {
            then_send,
            then_send_file,
            result_file,
        } => handle_grant_access(then_send, then_send_file, result_file),
        BridgeAction::IpcSend {
            base64,
            request_file,
            result_file,
        } => match (base64, request_file) {
            (Some(b64), _) => handle_ipc_send_b64(&b64),
            (_, Some(path)) => send_request_file_at(
                &path,
                result_file.as_deref(),
                &Endpoint::installed(),
                // With a result file the app runs this, and may have gone by now.
                match &result_file {
                    Some(_) => Start::Never,
                    None => Start::IfStopped,
                },
            ),
            (None, None) => unreachable!("clap ensures one is present"),
        },
        BridgeAction::Cutover {
            payload,
            target_version,
        } => {
            // The detached LocalSystem child the bridge spawned: swap the staged
            // binaries and SCM-restart the service.
            match hole_bridge::cutover::run_detached(&payload, &target_version) {
                Ok(()) => 0,
                Err(e) => {
                    cli_log!(error, "cutover failed: {e}");
                    1
                }
            }
        }
        BridgeAction::ReleaseCovers {
            log_dir: _, // consumed by `resolve_cli_log_dir` already
        } => match hole_bridge::cutover::release_covers(stepstool::is_privileged()) {
            Ok(released) => {
                for line in crate::setup::released_cli(&released) {
                    cli_log!(warn, "{line}");
                }
                0
            }
            Err(e) => {
                cli_log!(error, "cover release failed: {e}{}", elevation_hint());
                1
            }
        },
        // Same report `release-covers` prints, for the same reason: this is
        // the last thing that will ever address the boot-time keys, because
        // it writes the kill-switch intent off.
        BridgeAction::Unlock => {
            use hole_bridge::cutover::{release_clearance_report, unlock, UnlockError};
            let unlocked = unlock(stepstool::is_privileged());
            if let Err(e) = &unlocked {
                cli_log!(error, "unlock failed: {}", unlock_error_cli(e));
            }
            let clearance = unlocked.as_ref().map_or_else(UnlockError::clearance, Some);
            if let Some(report) = clearance.and_then(|c| release_clearance_report(c, hole::version::VERSION)) {
                cli_log!(warn, "{report}");
            }
            i32::from(unlocked.is_err())
        }
    }
}

/// Resolve where `hole bridge log` reads: explicit `--log-dir`, else
/// `HOLE_LOG_DIR`, else the installed service's log dir. The service is where
/// the bridge writes in production; the per-user default never matches it.
fn resolve_bridge_log_dir(log_dir: Option<std::path::PathBuf>) -> std::path::PathBuf {
    resolve_bridge_log_dir_from(log_dir, hole_common::logging::hole_log_dir_env())
}

/// Pure seam for [`resolve_bridge_log_dir`]: the service log dir is baked in as
/// the fallback so tests can pin it without reading the process environment.
fn resolve_bridge_log_dir_from(
    log_dir: Option<std::path::PathBuf>,
    env_dir: Option<std::path::PathBuf>,
) -> std::path::PathBuf {
    hole_common::logging::resolve_log_dir_from(log_dir, env_dir, hole_common::update_marker::service_log_dir)
}

fn handle_bridge_log(log_dir: Option<std::path::PathBuf>, action: Option<LogAction>) -> i32 {
    let log_dir = resolve_bridge_log_dir(log_dir);
    let log_path = log_dir.join("bridge.log");

    match action {
        None => {
            // Print entire log file to stdout
            match std::fs::read_to_string(&log_path) {
                Ok(contents) => {
                    print!("{contents}");
                    0
                }
                Err(e) => {
                    eprintln!("cannot read log file {}: {e}", log_path.display());
                    1
                }
            }
        }
        Some(LogAction::Path) => {
            println!("{}", log_path.display());
            0
        }
        Some(LogAction::Watch { tail }) => bridge_log_watch(&log_path, tail),
    }
}

/// Open `path` for tailing and capture a `same_file::Handle` tied to the
/// same underlying FD. The handle is built from `file.try_clone()` so there
/// is no TOCTOU race between opening the file and identifying it.
fn open_watch_reader(
    path: &std::path::Path,
) -> std::io::Result<(std::io::BufReader<std::fs::File>, same_file::Handle)> {
    let file = std::fs::File::open(path)?;
    let handle = same_file::Handle::from_file(file.try_clone()?)?;
    Ok((std::io::BufReader::new(file), handle))
}

/// Returns `Ok(true)` if the file currently at `path` is a different file
/// than the one identified by `current` (rename-rotation); `Ok(false)` if
/// it's the same file or if the path is transiently missing (rotation in
/// progress); `Err` for any other stat failure.
fn file_was_rotated(path: &std::path::Path, current: &same_file::Handle) -> std::io::Result<bool> {
    match same_file::Handle::from_path(path) {
        Ok(latest) => Ok(&latest != current),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Tail and follow a log file (like `tail -f`). Detects rename-rotation by
/// `DirRotate` and reopens `path` so the stream keeps flowing after
/// rollover.
fn bridge_log_watch(path: &std::path::Path, tail_lines: usize) -> i32 {
    use std::io::{BufRead, Seek, SeekFrom};

    let (mut reader, mut handle) = match open_watch_reader(path) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("cannot open log file {}: {e}", path.display());
            return 1;
        }
    };

    // If tail > 0, read and show the last N lines using the same reader.
    //
    // If rotation happens *during* the tail read, the tail lines come from
    // the old (pre-rotation) inode — that's the expected behavior. The
    // first Ok(0) after the tail completes will detect the swap and reopen.
    if tail_lines > 0 {
        let mut all_lines = Vec::new();
        let mut buf = String::new();
        while reader.read_line(&mut buf).unwrap_or(0) > 0 {
            all_lines.push(buf.clone());
            buf.clear();
        }
        let start = all_lines.len().saturating_sub(tail_lines);
        for line in &all_lines[start..] {
            print!("{line}");
        }
        // Reader is now at the end of the file; continue watching from here.
    } else {
        // Start from end
        let _ = reader.seek(SeekFrom::End(0));
    }

    // Poll for new content
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                match file_was_rotated(path, &handle) {
                    Ok(true) => {
                        // Drain any final bytes from the old (renamed) file
                        // before swapping. `DirRotate` may have flushed a
                        // line between our last Ok(0) and the rename.
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) => break,
                                Ok(_) => print!("{line}"),
                                Err(_) => break,
                            }
                        }
                        match open_watch_reader(path) {
                            Ok((r, h)) => {
                                reader = r;
                                handle = h;
                                continue; // read the rotated file without sleeping
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                // New file not yet created; retry next tick.
                            }
                            Err(e) => {
                                eprintln!("reopen error: {e}");
                                return 1;
                            }
                        }
                    }
                    Ok(false) => { /* not rotated */ }
                    Err(e) => {
                        eprintln!("stat error: {e}");
                        return 1;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Ok(_) => {
                print!("{line}");
            }
            Err(e) => {
                eprintln!("read error: {e}");
                return 1;
            }
        }
    }
}

/// Handle the `bridge grant-access` command.
///
/// Creates the `hole` group and adds the current user to it. If a bridge is
/// listening on the default socket, it then asks that bridge to rebuild the
/// socket's access list from the group and waits for the answer, so the user it
/// has just added is admitted when the command returns, without a bridge restart
/// and without signing out. The bridge is the only process that writes its
/// socket's access list. With no bridge listening there is nothing to ask: the
/// next one reads the group when it binds. Used by the elevation prompt
/// (`elevation.rs`, which explains why the group alone does not admit the user
/// yet) and by dev-console before it starts the foreground dev bridge.
///
/// Exit code: 1 if the group cannot be prepared; otherwise see [`RefreshBridgeAccessOutcome::exit_code`]. The send runs
/// even when the refresh failed, so the request and the result file the elevation prompt reads are not lost.
fn handle_grant_access(
    then_send: Option<String>,
    then_send_file: Option<std::path::PathBuf>,
    result_file: Option<std::path::PathBuf>,
) -> i32 {
    if let Err(e) = hole_bridge::ipc::prepare_ipc_access() {
        cli_log!(error, "failed to prepare IPC access: {e}");
        return 1;
    }
    // Here too, since no bridge may be running to do it. The request below is sent either way.
    if let Err(e) = hole_bridge::platform::os::let_the_group_start_the_service() {
        cli_log!(error, "could not let the hole group start the service: {e}");
    }

    grant_access_at(&Endpoint::installed(), then_send, then_send_file, result_file)
}

/// [`handle_grant_access`] after the group is prepared, against `bridge`. It starts no service: the app that runs it may
/// have gone by now.
fn grant_access_at(
    bridge: &Endpoint,
    then_send: Option<String>,
    then_send_file: Option<std::path::PathBuf>,
    result_file: Option<std::path::PathBuf>,
) -> i32 {
    let refresh = refresh_bridge_access(bridge);
    match &refresh {
        RefreshBridgeAccessOutcome::Refreshed => {
            cli_log!(info, "the bridge set its socket's access list from the hole group")
        }
        RefreshBridgeAccessOutcome::NoBridge => {}
        RefreshBridgeAccessOutcome::Failed(why) => {
            cli_log!(
                error,
                "the bridge did not set its socket's access list from the hole group: {why}"
            )
        }
    }

    // Optionally proxy a command to the bridge
    let send = match (then_send, then_send_file) {
        (Some(b64), _) => Some(ipc_send_b64_at(&b64, bridge, Start::Never)),
        (_, Some(path)) => Some(send_request_file_at(
            &path,
            result_file.as_deref(),
            bridge,
            Start::Never,
        )),
        (None, None) => None,
    };

    refresh.exit_code(send)
}

/// What asking a running bridge to refresh its socket's access list came to.
#[derive(Debug, PartialEq)]
enum RefreshBridgeAccessOutcome {
    /// The bridge answered: it has set its socket's access list from the group.
    Refreshed,
    /// No bridge runs.
    NoBridge,
    /// A bridge runs, or may, and the list was not set; the text says why.
    Failed(String),
}

impl RefreshBridgeAccessOutcome {
    /// The exit code of `grant-access` given what the refresh came to and the exit code of the send that followed, if
    /// one was asked for.
    fn exit_code(&self, send: Option<i32>) -> i32 {
        match self {
            RefreshBridgeAccessOutcome::Refreshed => send.unwrap_or(0),
            RefreshBridgeAccessOutcome::NoBridge => send.unwrap_or(0),
            // The user the command added is not admitted yet: never 0, even when the send worked.
            RefreshBridgeAccessOutcome::Failed(_) => match send {
                Some(code) if code != 0 => code,
                _ => 1,
            },
        }
    }
}

/// What an answer from the bridge (or its absence) means for a refresh request.
fn refresh_bridge_access_outcome(
    answer: Result<hole_common::protocol::BridgeResponse, crate::bridge_client::ClientError>,
) -> RefreshBridgeAccessOutcome {
    use crate::bridge_client::ClientError;
    use hole_common::protocol::BridgeResponse;

    match answer {
        Ok(BridgeResponse::Ack) => RefreshBridgeAccessOutcome::Refreshed,
        Ok(BridgeResponse::Error { message }) => RefreshBridgeAccessOutcome::Failed(format!("bridge error: {message}")),
        Ok(other) => unreachable!("the client answers a refresh request with Ack or Error, not {other:?}"),
        Err(e) if e.is_without_a_service() => RefreshBridgeAccessOutcome::NoBridge,
        // Refused: nothing listens, or the name was left by a dead bridge; the next start reads the group. A live bridge
        // with a full queue of unaccepted connections may refuse too; that takes 128 clients connecting at once, which
        // this command does not guard against.
        Err(ClientError::Connection(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            RefreshBridgeAccessOutcome::NoBridge
        }
        Err(e) => RefreshBridgeAccessOutcome::Failed(e.to_string()),
    }
}

/// Asks the `bridge`, if it runs, to rebuild its socket's access list from the `hole` group, and returns
/// once it has answered.
fn refresh_bridge_access(bridge: &Endpoint) -> RefreshBridgeAccessOutcome {
    let request = hole_common::protocol::BridgeRequest::RefreshAccess;
    refresh_bridge_access_outcome(send_bridge_request_inner_at(request, bridge, Start::Never).0)
}

/// Decode the `--base64` elevation payload, or return a message safe to log.
///
/// Split out of [`handle_ipc_send_b64`] to be testable: both failure arms are
/// leak-bearing and `cli_log!` returns nothing, so a test on the handler
/// itself could not see what they say.
///
/// Neither arm carries its error's `Display`. `base64::DecodeError` names an
/// offending byte and its offset into what is an encoded `BridgeRequest` — a
/// `Password` and a `ServerAddress` in transit — and `serde_json::Error`
/// echoes the bytes around a parse failure, which is that same payload. This
/// is also the window with no sink-level backstop: `arm_request_redaction`
/// runs only once decoding has succeeded.
fn decode_b64_request(base64_request: &str) -> Result<hole_common::protocol::BridgeRequest, String> {
    use base64::Engine;

    // Hole encodes this payload itself, so a base64 failure means corruption
    // and no byte-level detail would tell the operator anything a retry
    // doesn't. Nothing from the error is kept.
    let json_bytes = base64::engine::general_purpose::STANDARD
        .decode(base64_request)
        .map_err(|_| "request payload is not valid base64".to_string())?;

    serde_json::from_slice(&json_bytes).map_err(|e| {
        format!(
            "invalid request JSON: {}",
            hole_common::config::describe_parse_error(&e)
        )
    })
}

fn handle_ipc_send_b64(base64_request: &str) -> i32 {
    ipc_send_b64_at(base64_request, &Endpoint::installed(), Start::IfStopped)
}

fn ipc_send_b64_at(base64_request: &str, bridge: &Endpoint, start: Start) -> i32 {
    let request = match decode_b64_request(base64_request) {
        Ok(r) => r,
        Err(msg) => {
            cli_log!(error, "{msg}");
            return 1;
        }
    };

    send_bridge_request_at(request, bridge, start)
}

/// CLI disposition for a typed start error: process exit code + an optional line for
/// stderr. The code is 0 where the connection is up or the start was cancelled, else 1.
/// Shared by both CLI start paths so exit codes never diverge.
pub(crate) fn start_error_cli(e: &hole_common::protocol::StartError) -> (i32, Option<String>) {
    use hole_common::protocol::StartError;
    match e {
        StartError::Cancelled | StartError::AlreadyRunning => (0, None),
        StartError::Reconnecting => (1, Some(hole_common::protocol::RECONNECTING_MESSAGE.to_string())),
        StartError::NetworkBlocked => (1, Some(hole_common::protocol::NETWORK_BLOCKED_MESSAGE.to_string())),
        StartError::Exiting => (1, Some(hole_common::protocol::EXITING_MESSAGE.to_string())),
        StartError::NoServerSelected => (1, Some("no server is selected in Hole's settings".to_string())),
        StartError::SettingsUnreadable => (1, Some("Hole's settings file could not be read".to_string())),
        StartError::UpdateUnfinished(unfinished) => (1, Some(unfinished.message())),
        StartError::TargetNotRecorded => (0, Some(hole_common::protocol::TARGET_NOT_RECORDED_MESSAGE.to_string())),
        StartError::Failed { message } => (1, Some(format!("bridge rejected start: {message}"))),
    }
}

/// The error lines of a typed stop failure.
pub(crate) fn stop_error_cli(e: &hole_common::protocol::StopError) -> Vec<String> {
    use hole_common::protocol::StopError;
    match e {
        StopError::Incomplete { left } => left.iter().map(|&left| leftover_cli(left).to_owned()).collect(),
        StopError::Failed { message } => vec![format!("bridge rejected stop: {message}")],
    }
}

/// Why an unlock failed, for someone at a terminal.
pub(crate) fn unlock_error_cli(e: &hole_bridge::cutover::UnlockError) -> String {
    use hole_bridge::cutover::UnlockError;
    match e {
        UnlockError::BridgeRuns => {
            "a bridge instance is running; use the in-app \"Unblock Network\" action instead of `hole bridge unlock`"
                .to_owned()
        }
        UnlockError::NotElevated => format!("{e}{}", elevation_hint()),
        UnlockError::Release { error, unsaved } => {
            let kinds: Vec<_> = error.failed.iter().map(|&kind| unreleased_cli(kind)).collect();
            let unsaved = unsaved
                .as_ref()
                .map(|why| format!(". Nothing was saved: {}", crate::setup::not_saved_cli(why)));
            format!("{}: {}{}", kinds.join("; "), error.cause, unsaved.unwrap_or_default())
        }
        UnlockError::Unsaved {
            why, a_bridge_started, ..
        } => {
            let mut told = format!(
                "the network is no longer blocked, but Hole could not save that: {}. It may connect or block again when \
                 it next starts. If it blocks again, choose Unblock Network in its menu, or stop the service and then run \
                 `hole bridge unlock`",
                crate::setup::not_saved_cli(why)
            );
            if *a_bridge_started {
                told.push_str(&format!(". {}", crate::setup::A_BRIDGE_STARTED));
            }
            told
        }
    }
}

/// What a cover that could not be released means, for someone at a terminal.
fn unreleased_cli(kind: hole_bridge::cutover::CoverKind) -> &'static str {
    use hole_bridge::cutover::CoverKind;
    match kind {
        CoverKind::Lockdown => "the kill switch may still block the network",
        CoverKind::Transient => "the block of a failed connection may still be in force",
    }
}

/// What a Disconnect left, for someone at a terminal.
fn leftover_cli(left: hole_common::protocol::Leftover) -> &'static str {
    use hole_common::protocol::Leftover;
    match left {
        Leftover::Target => "Hole could not save that you disconnected. It may connect again when it next starts.",
        Leftover::Routes => "Some network settings could not be put back. Restart the computer to reset them.",
        Leftover::RoutesUnknown => {
            "Hole could not read its record of the network routes it added. Some of them may still be in place."
        }
        Leftover::Cover => {
            "The network is still blocked. Stop Hole's bridge service, then run \"hole bridge unlock\" as an \
             administrator (use sudo on macOS)."
        }
        Leftover::CoverUnknown => {
            "Hole could not check whether the network is still blocked. If you have no internet, stop Hole's bridge \
             service, then run \"hole bridge unlock\" as an administrator (use sudo on macOS)."
        }
    }
}

/// Take the request in the file at `path` and send it. With a `result_file` the app runs this: what became of the
/// request is written there, and a request that is not there any more is one the app has taken back, which is no failure.
/// A report that cannot be written is one, whatever became of the request.
fn send_request_file_at(
    path: &std::path::Path,
    result_file: Option<&std::path::Path>,
    bridge: &Endpoint,
    start: Start,
) -> i32 {
    use crate::bridge_client::SendFailureKind;
    use crate::elevation::report::{write_report, NoReply, Report, SendFailure};
    use crate::handover::TakeOutcome;
    let unsent = |report: Report<NoReply>, code| match result_file {
        Some(result_file) => exit_code_once_reported(write_report(result_file, &report), code),
        None => code,
    };
    let why = match crate::handover::take(path) {
        Ok(TakeOutcome::Request(request)) => {
            return match result_file {
                Some(result_file) => send_reported_request_at(request, result_file, bridge, start),
                None => send_bridge_request_at(request, bridge, start),
            }
        }
        Ok(TakeOutcome::Claimed) => format!(
            "{}.claim is there, so a request from a file of this name was sent before. Use another name.",
            path.display()
        ),
        Ok(TakeOutcome::NotThere) => format!("there is no file {}", path.display()),
        Err(e) => {
            let causes: Vec<String> = util::error::chain(&e).map(ToString::to_string).collect();
            cli_log!(error, "{}", causes.join(": "));
            let failure = SendFailure {
                kind: SendFailureKind::NotSent,
                detail: "the elevated helper could not read the request. See gui-cli.log for details.".into(),
            };
            return unsent(Report::Failed(failure), 1);
        }
    };
    if result_file.is_none() {
        cli_log!(error, "nothing was sent: {why}");
        return 1;
    }
    cli_log!(info, "nothing was sent, the app has taken the request back: {why}");
    unsent(Report::Withdrawn, 0)
}

/// Send `request` for the app, and write what became of it to `result_file`.
fn send_reported_request_at(
    request: hole_common::protocol::BridgeRequest,
    result_file: &std::path::Path,
    bridge: &Endpoint,
    start: Start,
) -> i32 {
    let Some(write) = crate::elevation::report::writer_for(&request) else {
        cli_log!(
            error,
            "nothing was sent: --result-file is for a start, a stop, an unblock and a change of the settings"
        );
        return 1;
    };
    let (answer, superseded) = send_bridge_request_inner_at(request, bridge, start);
    let written = write(result_file, &answer, superseded);
    exit_code_once_reported(written, exit_code_of(answer))
}

/// `code`, unless the app was not told what it stands for.
fn exit_code_once_reported(written: std::io::Result<()>, code: i32) -> i32 {
    match written {
        Ok(()) => code,
        Err(e) => {
            cli_log!(error, "failed to write result file: {e}");
            1
        }
    }
}

/// Send a `BridgeRequest` for someone at a terminal, who gets the exit code and, on an error, a line on stderr.
fn send_bridge_request_at(request: hole_common::protocol::BridgeRequest, bridge: &Endpoint, start: Start) -> i32 {
    exit_code_of(send_bridge_request_inner_at(request, bridge, start).0)
}

/// 0 on success, 1 on an error, which is logged.
fn exit_code_of(answer: crate::elevation::report::Answer) -> i32 {
    use hole_common::protocol::BridgeResponse;
    match answer {
        Ok(BridgeResponse::Ack) => 0,
        Ok(BridgeResponse::Status { .. }) => 0,
        Ok(BridgeResponse::Metrics { .. }) => 0,
        Ok(BridgeResponse::Diagnostics { .. }) => 0,
        Ok(BridgeResponse::TestServerResult { .. }) => 0,
        Ok(BridgeResponse::Settings(_)) => 0,
        Ok(BridgeResponse::Error { message }) => {
            cli_log!(error, "bridge error: {message}");
            1
        }
        Ok(BridgeResponse::StartFailed(e)) => {
            let (code, log) = start_error_cli(&e.error);
            if let Some(line) = log {
                cli_log!(error, "{line}");
            }
            code
        }
        Ok(BridgeResponse::StopFailed(e)) => {
            for line in stop_error_cli(&e) {
                cli_log!(error, "{line}");
            }
            1
        }
        Err(msg) => {
            cli_log!(error, "{msg}");
            1
        }
    }
}

/// Arm log redaction from a request the CLI is about to send.
///
/// The CLI writes its own log file (`gui-cli.log`) and executes none of the
/// GUI's arming sites, so without this its wrapped writers are inert for the
/// whole process lifetime. Covers the elevation flow, which re-enters this
/// binary as `hole bridge ipc-send --request-file` carrying the address and
/// the password.
///
/// Called from exactly one place, [`send_bridge_request_inner`] — the funnel
/// every payload path reaches. Test-enforced
/// (`redaction_is_armed_only_by_the_wire_funnel`).
///
/// Exhaustive, no `_` arm: a new variant states whether it carries a secret
/// instead of silently inheriting `{}` from its neighbours (mirrors
/// `impl Dump for BridgeRequest` in `crates/common/src/protocol.rs`, which
/// groups the same variants as secret-free for the same reason).
pub(crate) fn arm_request_redaction(request: &hole_common::protocol::BridgeRequest) {
    use hole_common::logging::redact_arm::{arm_server, arm_settings_change};
    use hole_common::protocol::{BridgeRequest, SessionSource, TestTarget};
    match request {
        BridgeRequest::Start { source, .. } => match source {
            SessionSource::Settings => {}
            SessionSource::Explicit(config) => arm_server(&config.server),
        },
        BridgeRequest::TestServer { target } => match target {
            TestTarget::Stored { .. } => {}
            TestTarget::Explicit { entry, .. } => arm_server(entry),
        },
        BridgeRequest::ChangeSettings(change) => arm_settings_change(change),
        BridgeRequest::Stop { .. }
        | BridgeRequest::Status
        | BridgeRequest::Metrics
        | BridgeRequest::Diagnostics
        | BridgeRequest::LockdownOn { .. }
        | BridgeRequest::LockdownOff
        | BridgeRequest::GetSettings
        | BridgeRequest::Unblock { .. }
        | BridgeRequest::RefreshAccess
        | BridgeRequest::ApplyUpdate { .. } => {}
    }
}

/// Underlying request driver. Returns the parsed `BridgeResponse` or the typed
/// `ClientError` (kept typed so the elevated classifier can distinguish a
/// control-plane `ConcurrentStart` from a transport failure).
///
/// Arms redaction itself: the one place a `BridgeRequest` reaches the wire, so
/// every send path is covered by construction. The `--base64`/`--request-file`
/// decode arms are the only windows left — they precede a parsed request
/// existing at all. Arming is last-wins and idempotent, so a repeat costs
/// nothing.
fn send_bridge_request_inner(
    request: hole_common::protocol::BridgeRequest,
) -> Result<hole_common::protocol::BridgeResponse, crate::bridge_client::ClientError> {
    send_bridge_request_inner_at(request, &Endpoint::installed(), Start::IfStopped).0
}

/// Pure seam for [`send_bridge_request_inner`]: the bridge is a
/// parameter so a test can point it at a controlled, unlistened path and
/// still exercise arming plus the real connect attempt, instead of ever
/// reaching the live production bridge or starting its service. Beside the answer, what
/// [it supersedes](crate::bridge_client::BridgeClient::superseded).
fn send_bridge_request_inner_at(
    request: hole_common::protocol::BridgeRequest,
    bridge: &Endpoint,
    start: Start,
) -> (crate::elevation::report::Answer, Vec<hole_common::edition::Edition>) {
    arm_request_redaction(&request);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        // No Exit begins in this process.
        let starts = crate::asked::Asks::default().starts(&request);
        let mut client = match bridge.open(start, starts).await {
            Ok(client) => client,
            Err(e) => return (Err(e.into()), Vec::new()),
        };
        let answer = client.send(request).await;
        (answer, client.superseded().to_vec())
    })
}

// Proxy subcommand ====================================================================================================

/// Read a `ServerEntry` from a JSON file. Returns Err with a user-facing
/// message on file IO or parse failure.
fn read_server_entry_file(path: &std::path::Path) -> Result<hole_common::config::ServerEntry, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    // Never `{e}`: `serde_json::Error`'s `Display` echoes the bytes around the
    // failure, and this file holds a password. Nothing is armed yet either —
    // `arm_server` runs only after a successful parse — so this line has no
    // sink-level backstop for the address either.
    serde_json::from_slice::<hole_common::config::ServerEntry>(&bytes).map_err(|e| {
        format!(
            "failed to parse {} as ServerEntry JSON: {}",
            path.display(),
            hole_common::config::describe_parse_error(&e)
        )
    })
}

fn handle_proxy(action: ProxyAction) -> i32 {
    use hole_common::protocol::{BridgeRequest, BridgeResponse, FailedStart, ProxyConfig, SessionSource};

    match action {
        ProxyAction::Start {
            config_file,
            local_port,
            local_port_http,
            no_socks5,
            http,
            tunnel_mode,
        } => {
            let entry = match read_server_entry_file(&config_file) {
                Ok(e) => e,
                Err(msg) => {
                    cli_log!(error, "{msg}");
                    return 1;
                }
            };
            let request = BridgeRequest::Start {
                source: SessionSource::Explicit(Box::new(ProxyConfig {
                    server: entry,
                    local_port,
                    tunnel_mode: tunnel_mode.into(),
                    filters: Vec::new(),
                    dns: hole_common::config::DnsConfig::default(),
                    proxy_socks5: !no_socks5,
                    proxy_http: http,
                    local_port_http,
                    diagnostic_plugin_tap: false,
                })),
                // CLI-initiated start has no paired cancel; a fresh id is fine.
                attempt_id: hole_common::attempt_id::AttemptId::mint(),
            };
            match send_bridge_request_inner(request) {
                Ok(BridgeResponse::Ack) => {
                    println!("proxy started on local_port {local_port}");
                    0
                }
                Ok(BridgeResponse::StartFailed(FailedStart { error: e, .. })) => {
                    use hole_common::protocol::StartError;
                    match &e {
                        StartError::AlreadyRunning => println!("proxy already running on local_port {local_port}"),
                        StartError::Cancelled => println!("proxy start cancelled"),
                        StartError::TargetNotRecorded => println!("proxy started on local_port {local_port}"),
                        _ => {}
                    }
                    let (code, log) = start_error_cli(&e);
                    if let Some(line) = log {
                        cli_log!(error, "{line}");
                    }
                    code
                }
                Ok(other) => {
                    cli_log!(error, "unexpected response: {other:?}");
                    1
                }
                Err(msg) => {
                    cli_log!(error, "{msg}");
                    1
                }
            }
        }
        ProxyAction::Stop => match send_bridge_request_inner(BridgeRequest::Stop { supersedes: Vec::new() }) {
            Ok(BridgeResponse::Ack) => {
                println!("proxy stopped");
                0
            }
            Ok(BridgeResponse::StopFailed(e)) => {
                if matches!(e, hole_common::protocol::StopError::Incomplete { .. }) {
                    println!("proxy stopped");
                }
                for line in stop_error_cli(&e) {
                    cli_log!(error, "{line}");
                }
                1
            }
            Ok(other) => {
                cli_log!(error, "unexpected response: {other:?}");
                1
            }
            Err(msg) => {
                cli_log!(error, "{msg}");
                1
            }
        },
        ProxyAction::TestServer { config_file } => {
            let entry = match read_server_entry_file(&config_file) {
                Ok(e) => e,
                Err(msg) => {
                    cli_log!(error, "{msg}");
                    return 1;
                }
            };
            // The file names no DNS resolver, so the default DoH resolver bootstraps the server.
            let target = hole_common::protocol::TestTarget::Explicit {
                entry: Box::new(entry),
                dns: hole_common::config::DnsConfig::default(),
            };
            match send_bridge_request_inner(BridgeRequest::TestServer { target }) {
                Ok(BridgeResponse::TestServerResult { outcome }) => {
                    println!("{outcome:#?}");
                    // Reachable is the only "success" outcome; everything else
                    // is some flavor of failure that the operator wants to see.
                    if matches!(outcome, hole_common::protocol::ServerTestOutcome::Reachable { .. }) {
                        0
                    } else {
                        2
                    }
                }
                Ok(BridgeResponse::Error { message }) => {
                    cli_log!(error, "bridge rejected test-server: {message}");
                    1
                }
                Ok(other) => {
                    cli_log!(error, "unexpected response: {other:?}");
                    1
                }
                Err(msg) => {
                    cli_log!(error, "{msg}");
                    1
                }
            }
        }
    }
}

fn handle_path(action: PathAction) -> i32 {
    match action {
        PathAction::Add => {
            if let Err(e) = crate::path_management::add() {
                cli_log!(error, "path add failed: {e}");
                return 1;
            }
            0
        }
        PathAction::Remove => {
            if let Err(e) = crate::path_management::remove() {
                cli_log!(error, "path remove failed: {e}");
                return 1;
            }
            0
        }
    }
}

// Platform helpers ====================================================================================================

#[cfg(target_os = "windows")]
fn attach_console() {
    use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    // Best-effort: if we're launched from a terminal, attach to it for stdout/stderr.
    // If not (e.g. launched from Explorer), this fails silently — that's fine.
    // SAFETY: AttachConsole has no preconditions beyond a valid PID constant.
    // ATTACH_PARENT_PROCESS is a well-known sentinel. The result is intentionally
    // ignored — failure simply means no console is available.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

/// No-op: only Windows detaches a GUI process from its parent console.
#[cfg(not(target_os = "windows"))]
fn attach_console() {}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod cli_tests;
