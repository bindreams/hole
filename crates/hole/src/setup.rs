// Bridge installation status detection and privilege elevation.

use std::path::{Path, PathBuf};
use thiserror::Error;

use hole_bridge::disable_record::{DisabledBy, DisabledState};
use hole_bridge::service_start::{InstallNotice, InstallOutcome, InstallStart, RepairStep};

use crate::questions::InstallOffer;
#[cfg(target_os = "macos")]
use crate::started::{self, HelperSign, StartedFile};

// Status detection ====================================================================================================

/// Installation state of the bridge service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeInstallStatus {
    /// Service is registered and currently running.
    Running,
    /// Service is registered but not currently running.
    Installed,
    /// Service is registered with its start type disabled, so it cannot start;
    /// who disabled it decides what the GUI offers.
    Disabled(DisabledBy),
    /// A retirement, repair or enable of the service is under way (Windows):
    /// its start type and record are being changed, so neither says whether
    /// the service is disabled yet.
    ChangeInProgress,
    /// Service is not registered.
    NotInstalled,
}

/// Query the current bridge installation status. Fails when the service manager cannot be read.
pub fn bridge_install_status() -> std::io::Result<BridgeInstallStatus> {
    bridge_install_status_with(
        hole_bridge::platform::os::is_installed,
        hole_bridge::platform::os::is_running,
        hole_bridge::platform::os::disabled_state,
    )
}

/// [`bridge_install_status`] over the probes, each asked only when the answer
/// before it leaves the question open. A running service is not "disabled": it
/// works, whatever its start type says.
pub fn bridge_install_status_with(
    installed: impl FnOnce() -> std::io::Result<bool>,
    running: impl FnOnce() -> std::io::Result<bool>,
    disabled: impl FnOnce() -> std::io::Result<DisabledState>,
) -> std::io::Result<BridgeInstallStatus> {
    if !installed()? {
        return Ok(BridgeInstallStatus::NotInstalled);
    }
    if running()? {
        return Ok(BridgeInstallStatus::Running);
    }
    Ok(match disabled()? {
        DisabledState::By(by) => BridgeInstallStatus::Disabled(by),
        DisabledState::InChange => BridgeInstallStatus::ChangeInProgress,
        DisabledState::NotDisabled => BridgeInstallStatus::Installed,
    })
}

/// What the GUI offers to do about the bridge before it connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallPrompt {
    /// Register the service.
    Install,
    /// Undo the disable an interrupted uninstall or update left.
    Repair,
    /// Enable a service an administrator disabled.
    Enable,
}

/// What the connect does about the service's state before it goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallGate {
    /// Nothing is in the way.
    Proceed,
    /// Offer to do this first.
    Prompt(InstallPrompt),
    /// The service's start type is being changed; offer nothing and say so.
    ChangeInProgress,
}

/// What the person is told when a change of the service's start type stands in the way of what they asked for.
pub const CHANGE_IN_PROGRESS_ERROR: &str =
    "The Hole service is being changed by an uninstall, a repair or an update that is in progress. Try again when it finishes.";

impl BridgeInstallStatus {
    /// What the connect does, from the status.
    pub fn install_gate(self) -> InstallGate {
        match self {
            BridgeInstallStatus::Running => InstallGate::Proceed,
            BridgeInstallStatus::Installed => InstallGate::Proceed,
            BridgeInstallStatus::Disabled(DisabledBy::InterruptedChange) => InstallGate::Prompt(InstallPrompt::Repair),
            BridgeInstallStatus::Disabled(DisabledBy::Elsewhere) => InstallGate::Prompt(InstallPrompt::Enable),
            BridgeInstallStatus::ChangeInProgress => InstallGate::ChangeInProgress,
            BridgeInstallStatus::NotInstalled => InstallGate::Prompt(InstallPrompt::Install),
        }
    }
}

impl InstallPrompt {
    /// The dialog's title.
    pub fn title(self) -> &'static str {
        match self {
            InstallPrompt::Install => "Hole — First-Time Setup",
            InstallPrompt::Repair => "Hole — Repair",
            InstallPrompt::Enable => "Hole — Service Disabled",
        }
    }

    /// The dialog's question.
    pub fn body(self) -> &'static str {
        match self {
            InstallPrompt::Install => "The Hole bridge is not installed. It is required for the transparent proxy to work.\n\nInstall it now? (requires administrator privileges)",
            InstallPrompt::Repair => "An interrupted uninstall or update left Hole's service disabled, so the bridge cannot start.\n\nRepair it now? (requires administrator privileges)",
            InstallPrompt::Enable => "The Hole service is disabled on this computer, so the bridge cannot start.\n\nEnable and start it now? (requires administrator privileges)",
        }
    }

    /// The label of the button that goes ahead.
    pub fn confirm_label(self) -> &'static str {
        match self {
            InstallPrompt::Install => "Install",
            InstallPrompt::Repair => "Repair",
            InstallPrompt::Enable => "Enable",
        }
    }

    /// The connect's failure when the user declines.
    pub fn declined_error(self) -> &'static str {
        match self {
            InstallPrompt::Install => "The Hole bridge must be installed to connect.",
            InstallPrompt::Repair => {
                "An interrupted uninstall or update left Hole's service disabled; it must be repaired to connect."
            }
            InstallPrompt::Enable => "The Hole service is disabled on this computer; it must be enabled to connect.",
        }
    }

    /// The failure of a settings change when the user declines.
    pub fn change_declined_error(self) -> &'static str {
        match self {
            InstallPrompt::Install => "The Hole bridge must be installed to save the change.",
            InstallPrompt::Repair => {
                "An interrupted uninstall or update left Hole's service disabled; it must be repaired to save the change."
            }
            InstallPrompt::Enable => {
                "The Hole service is disabled on this computer; it must be enabled to save the change."
            }
        }
    }

    /// The headline of the dialog that reports the elevated run failing.
    pub fn failure_headline(self) -> &'static str {
        match self {
            InstallPrompt::Install => "Failed to install the Hole bridge.",
            InstallPrompt::Repair => "Failed to repair the Hole bridge.",
            InstallPrompt::Enable => "Failed to enable the Hole bridge.",
        }
    }

    /// The connect's failure when it may not prompt (unattended).
    pub fn unattended_error(self) -> &'static str {
        match self {
            InstallPrompt::Install => "The Hole bridge is not installed.",
            InstallPrompt::Repair => "An interrupted uninstall or update left Hole's service disabled.",
            InstallPrompt::Enable => "The Hole service is disabled on this computer.",
        }
    }
}

// Elevation ===========================================================================================================

#[derive(Debug, Error)]
pub enum SetupError {
    #[error("user cancelled the elevation prompt")]
    Cancelled,
    #[error("{}", format_exit_code_error(*code, output, log_path.as_deref()))]
    ExitCode {
        code: i32,
        output: String,
        log_path: Option<PathBuf>,
    },
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[cfg(target_os = "windows")]
    #[error("windows error: {0}")]
    Windows(#[from] windows::core::Error),
}

fn format_exit_code_error(code: i32, output: &str, log_path: Option<&Path>) -> String {
    let mut s = format!("elevated process exited with code {code}");
    if !output.is_empty() {
        s.push_str("\n\n");
        s.push_str(output);
    }
    if let Some(p) = log_path {
        if output.is_empty() {
            s.push_str("\n\n");
        } else if !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str("Full log: ");
        s.push_str(&p.display().to_string());
    }
    s
}

/// Maximum number of bytes from the elevated child's log to embed in a
/// `SetupError::ExitCode` dialog. The full file is still detached on disk
/// (its path goes into the dialog as `Full log: <path>`), so support can
/// pull the rest if needed.
const DIALOG_OUTPUT_BUDGET: usize = 3 * 1024;
const ELLIPSIS_PREFIX: &str = "...\n";

/// Trim `s` to roughly `DIALOG_OUTPUT_BUDGET` bytes for inclusion in a
/// message dialog. Cuts on a line boundary when possible (so the truncated
/// view doesn't start mid-line), falls back to a char-boundary byte cut
/// when no newline is available within the budget, and prefixes `...\n` on
/// any truncation. Returns the input unchanged when already within budget.
pub(crate) fn truncate_for_dialog(s: &str) -> String {
    if s.len() <= DIALOG_OUTPUT_BUDGET {
        return s.to_string();
    }
    // Take last DIALOG_OUTPUT_BUDGET bytes, then advance to next char
    // boundary so we never split a UTF-8 sequence.
    let mut start = s.len() - DIALOG_OUTPUT_BUDGET;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    let tail = &s[start..];
    // Skip the (likely partial) first line if a newline exists in the
    // tail — gives the user complete lines only.
    let body = match tail.find('\n') {
        Some(nl) => &tail[nl + 1..],
        None => tail,
    };
    let mut out = String::with_capacity(ELLIPSIS_PREFIX.len() + body.len());
    out.push_str(ELLIPSIS_PREFIX);
    out.push_str(body);
    out
}

/// Resolve the path to the bridge binary (which is ourselves).
pub fn bridge_binary_path() -> std::io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    // Canonicalize to resolve symlinks and \\?\ prefixes
    std::fs::canonicalize(&exe)
}

/// Starts `program`, which is Hole, with administrator rights. `args` is a `bridge` command. Returns once the
/// administrator prompt has left the screen; the program may run on.
///
/// Windows shows the prompt inside `ShellExecuteExW` ("runas"), which returns with the answer.
#[cfg(target_os = "windows")]
pub fn start_elevated(program: &Path, args: &[&str]) -> Result<ElevatedChild, SetupError> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb = HSTRING::from("runas");
    let file = HSTRING::from(program.as_os_str());
    let params = HSTRING::from(build_cmdline(args));

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    // SAFETY: `info` is fully initialized with correct `cbSize`. The HSTRING
    // values (`verb`, `file`, `params`) remain alive for the duration of the call,
    // keeping the PCWSTR pointers valid. SEE_MASK_NOCLOSEPROCESS requests a process
    // handle in `info.hProcess`, which we check and own below.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok.is_err() {
        let err = windows::core::Error::from_thread();
        // ERROR_CANCELLED = 1223 → HRESULT 0x800704C7
        if err.code() == windows::core::HRESULT(0x800704C7_u32 as i32) {
            return Err(SetupError::Cancelled);
        }
        return Err(SetupError::Windows(err));
    }

    // SAFETY: SEE_MASK_NOCLOSEPROCESS makes a handle that is there ours to close.
    Ok(unsafe { ElevatedChild::owning(info.hProcess) })
}

/// A program that [`start_elevated`] has started.
#[cfg(target_os = "windows")]
pub struct ElevatedChild(
    /// `None` if Windows gave no handle to it. It runs all the same.
    Option<std::os::windows::io::OwnedHandle>,
);

#[cfg(target_os = "windows")]
impl ElevatedChild {
    /// The program behind `process`, which may be invalid.
    ///
    /// # Safety
    ///
    /// A valid `process` is open, and nobody else closes it.
    pub(crate) unsafe fn owning(process: windows::Win32::Foundation::HANDLE) -> Self {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        // SAFETY: the caller's promise.
        Self((!process.is_invalid()).then(|| unsafe { OwnedHandle::from_raw_handle(process.0) }))
    }

    /// Blocks until the program has ended. An [`ExitCode`](SetupError::ExitCode) has no output: UAC leaves the program no
    /// stdio to inherit. A caller that needs its diagnostics has it write them to a file, as
    /// [`prompt_bridge_install`] does.
    pub fn wait(self) -> Result<(), SetupError> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
        use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};

        let Some(process) = &self.0 else {
            let no_handle = "ShellExecuteEx did not return a process handle";
            return Err(SetupError::Io(std::io::Error::other(no_handle)));
        };
        let process = HANDLE(process.as_raw_handle());
        // SAFETY: `self` owns the handle, and lives until both calls have returned.
        let exit_code = unsafe {
            if WaitForSingleObject(process, INFINITE) != WAIT_OBJECT_0 {
                return Err(SetupError::Io(std::io::Error::other("wait failed")));
            }
            let mut exit_code: u32 = 1;
            GetExitCodeProcess(process, &mut exit_code)?;
            exit_code
        };
        if exit_code == 0 {
            return Ok(());
        }
        Err(SetupError::ExitCode {
            code: exit_code as i32,
            output: String::new(),
            log_path: None,
        })
    }
}

/// Quote a single argument per the MSDN `CommandLineToArgvW` specification.
#[cfg(target_os = "windows")]
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }

    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');

    let mut backslash_count: usize = 0;
    for ch in arg.chars() {
        match ch {
            '\\' => backslash_count += 1,
            '"' => {
                // Double the backslashes preceding this quote, then escape the quote itself.
                for _ in 0..(backslash_count * 2 + 1) {
                    quoted.push('\\');
                }
                quoted.push('"');
                backslash_count = 0;
            }
            _ => {
                for _ in 0..backslash_count {
                    quoted.push('\\');
                }
                quoted.push(ch);
                backslash_count = 0;
            }
        }
    }

    // Double trailing backslashes (they precede the closing quote).
    for _ in 0..(backslash_count * 2) {
        quoted.push('\\');
    }
    quoted.push('"');

    quoted
}

/// Join an argument slice into a single command line string with `CommandLineToArgvW`-compatible
/// quoting. In debug builds, every call roundtrips through the real `CommandLineToArgvW` API to
/// verify correctness.
#[cfg(target_os = "windows")]
#[contracts::debug_ensures(cmdline_roundtrips(ret.as_str(), args))]
fn build_cmdline(args: &[&str]) -> String {
    args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
}

/// Parse `cmdline` back through `CommandLineToArgvW` and check it matches `expected`.
#[cfg(target_os = "windows")]
fn cmdline_roundtrips(cmdline: &str, expected: &[&str]) -> bool {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::UI::Shell::CommandLineToArgvW;

    // CommandLineToArgvW expects a full command line with argv[0].
    let full = format!("cmd.exe {cmdline}");
    let wide = HSTRING::from(full.as_str());

    let mut argc: i32 = 0;
    let argv = unsafe { CommandLineToArgvW(&wide, &mut argc) };
    if argv.is_null() {
        return false;
    }

    let parsed: Vec<String> = (0..argc as isize)
        .map(|i| unsafe { (*argv.offset(i)).to_string().unwrap() })
        .collect();

    unsafe {
        let _ = LocalFree(Some(HLOCAL(argv as *mut _)));
    }

    let parsed_args = &parsed[1..]; // skip argv[0]
    parsed_args.len() == expected.len() && parsed_args.iter().zip(expected).all(|(got, exp)| got == *exp)
}

/// Starts `program`, which is Hole, with administrator rights. `args` is a `bridge` command. Returns once the
/// administrator prompt has left the screen; the program may run on.
///
/// `osascript` shows the prompt and tells nothing until the program has ended. What tells earlier is the
/// [file](crate::started) that the program makes. If that cannot be had, this returns when the program has ended.
#[cfg(target_os = "macos")]
pub fn start_elevated(program: &Path, args: &[&str]) -> Result<ElevatedChild, SetupError> {
    use std::process::Stdio;

    let started = StartedFile::new()
        .inspect_err(|e| {
            tracing::error!(
                error = e as &dyn std::error::Error,
                "no file for the start of the elevated helper: the next question waits until it has ended"
            )
        })
        .ok();
    let started_path = started
        .as_ref()
        .map(|started| started.path().to_string_lossy().into_owned());
    let mut args = args.to_vec();
    if let Some(path) = &started_path {
        args.extend([started::FLAG, path]);
    }
    let script = build_elevation_script(program, &args);
    #[allow(clippy::disallowed_methods)]
    // runs in the unprivileged GUI as the user (osascript is what elevates), so a PATH lookup gains nothing
    let osascript = std::process::Command::new("osascript")
        .args(["-e", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let (signs, sign) = std::sync::mpsc::channel();
    let ended = signs.clone();
    let output = std::thread::spawn(move || {
        let output = osascript.wait_with_output();
        let _ = ended.send(HelperSign::Ended);
        output
    });
    match started {
        Some(started) => started.wait(signs, &sign),
        None => drop(sign.recv()),
    }
    Ok(ElevatedChild(output))
}

/// A program that [`start_elevated`] has started.
#[cfg(target_os = "macos")]
pub struct ElevatedChild(std::thread::JoinHandle<std::io::Result<std::process::Output>>);

#[cfg(target_os = "macos")]
impl ElevatedChild {
    /// Blocks until the program has ended, or the person has declined. An [`ExitCode`](SetupError::ExitCode) holds what
    /// `osascript` wrote to stderr, the only diagnostics there are without the program's help. For more see
    /// [`prompt_bridge_install`].
    pub fn wait(self) -> Result<(), SetupError> {
        let output = self.0.join().expect("waiting for osascript does not panic")?;
        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("User canceled") {
            return Err(SetupError::Cancelled);
        }

        let code = output.status.code().unwrap_or(1);
        let captured = if stderr.trim().is_empty() {
            String::new()
        } else {
            truncate_for_dialog(stderr.trim())
        };
        Err(SetupError::ExitCode {
            code,
            output: captured,
            log_path: None,
        })
    }
}

/// Waits off the async threads for the end of an elevated run, if it has `started`.
pub async fn wait_elevated<C: Send + 'static>(
    started: Result<C, SetupError>,
    wait: impl FnOnce(C) -> Result<(), SetupError> + Send + 'static,
) -> Result<(), SetupError> {
    let child = started?;
    tokio::task::spawn_blocking(move || wait(child))
        .await
        .unwrap_or_else(|e| Err(SetupError::Io(std::io::Error::other(e))))
}

/// Build the AppleScript that runs `program args…` with administrator
/// privileges. Two escaping layers: each argv element is POSIX-shell-quoted
/// (the command line is executed by `/bin/sh` via `do shell script`), then
/// the whole line is wrapped as an AppleScript string literal.
#[cfg(target_os = "macos")]
fn build_elevation_script(program: &Path, args: &[&str]) -> String {
    let mut cmd_parts = vec![util::shell::quote(program.to_string_lossy().as_ref())];
    for arg in args {
        cmd_parts.push(util::shell::quote(arg));
    }
    let shell_cmd = cmd_parts.join(" ");

    format!(
        "do shell script {} with administrator privileges",
        applescript_quote(&shell_cmd)
    )
}

/// Quote a string as an AppleScript string literal. Distinct from
/// [`util::shell::quote`], which produces a POSIX **single**-quoted token for
/// `/bin/sh`. Using the latter for the AppleScript layer emits
/// `do shell script '…'`, which the AppleScript compiler rejects with `-2741`.
#[cfg(target_os = "macos")]
fn applescript_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

// Install/uninstall orchestration =====================================================================================

/// Run `bridge install` — idempotent, handles upgrades.
pub fn install_bridge() -> Result<(), Box<dyn std::error::Error>> {
    let binary_path = bridge_binary_path()?;

    install_bridge_with(
        hole_bridge::platform::os::hold_start_type,
        hole_bridge::platform::os::disabled_by,
        || {
            // Create the access group and add the installing user, before the service
            // starts: the bridge reads the group's members when it binds its socket.
            // Shared with `bridge grant-access`. Failing here is fatal: without the
            // hole group, the GUI cannot connect after install, so the installer must
            // not silently continue. Under the lock, since an uninstall deletes the group.
            hole_bridge::ipc::prepare_ipc_access()?;
            hole_bridge::platform::os::open_install_target(&binary_path)
        },
        hole_bridge::platform::os::is_installed,
        || {
            hole_bridge::platform::os::ensure_stopped()?;
            Ok(())
        },
        hole_bridge::platform::os::install_as,
        hole_bridge::platform::os::repair_interrupted_change,
        // On macOS the install has launchd load the job, which starts the bridge.
        // On Windows, we need to explicitly start the service.
        || {
            #[cfg(target_os = "windows")]
            hole_bridge::platform::os::start()?;
            Ok(())
        },
    )
}

/// Tells the person what an install that goes on has met.
fn tell_install_notice(notice: InstallNotice) {
    match notice {
        InstallNotice::NotDeregistered(e) => cli_log!(
            warn,
            "could not deregister the installed bridge before reinstalling: {e}"
        ),
        InstallNotice::NotStartedAgain(e) => cli_log!(
            warn,
            "could not start the installed bridge again; it starts when the computer next does: {e}"
        ),
    }
}

fn no_lock(e: std::io::Error) -> String {
    format!("could not take the lock that keeps changes of the service apart, so the service was not changed: {e}")
}

/// `install_bridge`'s ordering, with the effects injected so tests can drive it
/// without touching SCM/launchd.
///
/// **A Disabled start type an administrator chose survives a reinstall.** The
/// reinstall deletes and recreates the service, so the start type is read
/// first; a service found Disabled with no record of ours is registered
/// Disabled again and is not started, and the install still succeeds (the MSI's
/// custom action reads the exit code). `hole bridge enable` is what undoes it.
/// A start type the read cannot answer fails the install before anything
/// changes: guessing "not disabled" would re-enable it.
///
/// **Another bridge in the service's state folder is waited for without the
/// lock**, so an uninstall can go on beside the wait. Anything may have changed
/// by then, so the install begins again.
///
/// **The install holds the start-type lock from its first read to its last
/// step.** `hold` is taken before `disabled_by` and kept until this returns, so
/// no retirement, repair or enable runs between the read that decides the start
/// type and the registration and repair that act on it. The steps take the lock
/// themselves; the thread running them already owns it, so they proceed. A lock
/// that cannot be taken fails the install before anything changes.
///
/// **The install target is opened before the installed bridge is stopped**, and
/// `install` installs what `open_target` returned. A refusal there (on macOS a
/// system folder Hole cannot use, or a new binary that will not be read) fails
/// the install with the installed bridge untouched and running.
///
/// **`install` replaces the stopped bridge**, and records the install where the
/// platform needs it: the service's first start would otherwise apply "On system
/// startup". It is told whether a bridge is installed.
///
/// **The repair follows the registration.** A record an interrupted uninstall
/// left is cleared by the stop's restore, or, if the stop fails, dies with the
/// old service's key at the deregistration; the repair reads the new key and
/// says whether the service may be started.
#[allow(clippy::too_many_arguments)] // private seam: one injected closure per step, bundling them adds more noise than the warning.
fn install_bridge_with<Hold, Target>(
    mut hold: impl FnMut() -> std::io::Result<Hold>,
    mut disabled_by: impl FnMut() -> std::io::Result<Option<DisabledBy>>,
    mut open_target: impl FnMut() -> std::io::Result<Target>,
    mut is_installed: impl FnMut() -> std::io::Result<bool>,
    mut ensure_stopped: impl FnMut() -> Result<(), Box<dyn std::error::Error>>,
    mut install: impl FnMut(
        InstallStart,
        Target,
        bool,
        &'static dyn Fn(InstallNotice),
    ) -> std::io::Result<InstallOutcome<'static>>,
    repair: impl FnOnce() -> std::io::Result<RepairStep>,
    start: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let _hold = loop {
        let held = hold().map_err(no_lock)?;

        let start_type = match disabled_by() {
            Ok(disabled_by) => InstallStart::for_disabled_by(disabled_by),
            Err(e) => {
                return Err(format!(
                    "could not tell whether the service is disabled, so the service was not changed: {e}"
                )
                .into())
            }
        };

        let target = open_target()?;

        // Idempotent: if already installed, stop and uninstall first
        let installed = is_installed().map_err(|e| {
            format!("could not tell whether the service is installed, so the service was not changed: {e}")
        })?;
        if installed {
            cli_log!(info, "bridge already installed, reinstalling...");
            // Not fatal: a later step that needs the bridge stopped fails, and only this warning tells the cause.
            if let Err(e) = ensure_stopped() {
                cli_log!(warn, "could not stop the installed bridge before reinstalling: {e}");
            }
        }

        match install(start_type, target, installed, &tell_install_notice)? {
            InstallOutcome::Installed => break held,
            InstallOutcome::ABridgeRuns(until_it_has_ended) => {
                cli_log!(
                    warn,
                    "another Hole bridge still runs on this computer; the install goes on when it has ended"
                );
                drop(held);
                until_it_has_ended()?;
            }
        }
    };
    let repaired = repair().map_err(|e| format!("could not repair the service's start type: {e}"))?;
    if !repaired.starts_service() {
        cli_log!(
            warn,
            "bridge installed; the service is disabled on this computer and was left disabled, so it is not running. Run `hole bridge enable` to enable and start it"
        );
        return Ok(());
    }
    start()?;

    cli_log!(info, "bridge installed and started");
    Ok(())
}

/// What `bridge install` prints for its failure: for a folder Hole refuses to write in, what to do about it.
pub fn install_failure_text(e: &(dyn std::error::Error + 'static)) -> String {
    hole_bridge::unsafe_folders::UnsafeFolders::instructions_in(e).unwrap_or_else(|| e.to_string())
}

/// Removes the bridge's socket. It can be in a folder a standard user can add names to and this runs elevated, so it is
/// unlinked through a handle on the folder, not by path ([`hole_bridge::socket::remove`]). A failure is only logged.
fn remove_bridge_socket(path: &std::path::Path) {
    if let Err(e) = hole_bridge::socket::remove(path) {
        cli_log!(warn, "could not remove the bridge's socket: {e}");
    }
}

/// Deletes the `hole` group with `delete`. A failure leaves only the group behind, and is logged.
fn delete_hole_group(delete: impl FnOnce() -> std::io::Result<()>) {
    if let Err(e) = delete() {
        cli_log!(warn, "could not delete the hole group: {e}");
    }
}

/// Nothing kept a bridge from starting while the covers were released.
pub const A_BRIDGE_STARTED: &str =
    "A bridge started meanwhile, and its kill switch may not hold: disconnect and connect again";

/// Why a release could not be saved, for someone at a terminal.
pub fn not_saved_cli(why: &hole_bridge::cutover::NotSaved) -> String {
    use hole_bridge::cutover::NotSaved;
    match why {
        NotSaved::Record(e) => e.to_string(),
        NotSaved::Folder(e) => format!("{}. The service repairs the folder at its next start", e.text()),
        NotSaved::NoLock(e) => format!("{why}: {e}"),
    }
}

/// What the person who released the covers has to know.
pub fn released_cli(released: &hole_bridge::cutover::Released) -> Vec<String> {
    let unproven = hole_bridge::cutover::release_clearance_report(&released.clearance, hole::version::VERSION);
    let unsaved = unsaved_cli(released.unsaved.as_ref(), released.a_bridge_started);
    unsaved.into_iter().chain(unproven).collect()
}

fn unsaved_cli(unsaved: Option<&hole_bridge::cutover::NotSaved>, a_bridge_started: bool) -> Vec<String> {
    let unsaved = unsaved.map(|why| {
        format!(
            "covers released, but nothing was saved: {}. That you are disconnected and that the kill switch is off is not \
             recorded, and an installed Hole may connect or block again when it next starts",
            not_saved_cli(why)
        )
    });
    let started = a_bridge_started.then(|| A_BRIDGE_STARTED.to_owned());
    unsaved.into_iter().chain(started).collect()
}

/// Run `bridge uninstall`.
///
/// `keep_covers` leaves every fail-closed cover engaged and the target
/// untouched — see [`uninstall_bridge_with`] for who needs that.
pub fn uninstall_bridge(keep_covers: bool) -> Result<(), Box<dyn std::error::Error>> {
    uninstall_bridge_with(
        keep_covers,
        hole_bridge::platform::os::hold_start_type_to_uninstall,
        // Statement form, not `Ok(..?)`: the platforms return different error
        // types (macOS `io::Error`, Windows `Box<dyn Error>`), so on Windows
        // the `?` inside an `Ok` would convert nothing and trip
        // `clippy::needless_question_mark`.
        || {
            hole_bridge::platform::os::ensure_stopped()?;
            Ok(())
        },
        hole_bridge::platform::os::has_anything_to_uninstall,
        || {
            hole_bridge::platform::os::uninstall()?;

            // Cosmetic leftovers, not a block: neither can strand the host.
            remove_bridge_socket(&hole_common::protocol::default_bridge_socket_path());
            delete_hole_group(hole_bridge::group::delete_group);

            cli_log!(info, "bridge uninstalled");
            Ok(())
        },
        // `bridge uninstall` reaches the same release the MSI's own
        // `release-covers` action does, so it must tell the same story about
        // it — a clearance reported in one path and dropped in the other is
        // how the two drift.
        || {
            let released = hole_bridge::cutover::release_covers(stepstool::is_privileged())?;
            for line in released_cli(&released) {
                cli_log!(warn, "{line}");
            }
            Ok(())
        },
    )
}

/// `uninstall_bridge`'s ordering, with the five effects injected so tests can
/// drive it without touching SCM/launchd or the host firewall. The reasons for
/// the order are in `docs/contributing/architecture/kill-switch-uninstall.md`.
///
/// - **The start-type lock is held for the whole run.** `hold` is taken before
///   the stop and kept until this returns, so no repair or enable runs between
///   the stop's restore and the delete. The steps take the lock themselves; the
///   thread running them already owns it, so they proceed. An error of `hold`
///   skips the stop and the deregistration, leaving the service as it
///   is, and fails the uninstall; the release does not touch the start type and
///   still runs. Only Windows has such an error: macOS has no start type, and
///   its uninstall goes on without the lock.
/// - **The stop is gated on nothing.** `has_anything_to_uninstall` gates only
///   the deregistration.
/// - **Deregistration requires a confirmed stop.** An unconfirmed stop leaves
///   the registration alone and fails the uninstall. The platform
///   `uninstall()`s enforce the same rule at their own level.
/// - **The release is unconditional**: never gated on
///   `has_anything_to_uninstall`, never skipped because an earlier step failed.
///   The MSI does not reach this release: it passes `keep_covers` and releases
///   through its separate `bridge release-covers` action, which is
///   `Return="check"`, so a failed release aborts the uninstall before
///   `RemoveFiles` deletes the only binary that could remove a persistent WFP
///   filter. Releasing against a bridge this run failed to stop
///   is safe: that bridge holds its liveness lock, so `release_covers` cannot
///   take it and refuses rather than desyncing the bridge's posture.
/// - **Every failure surfaces.** The steps do not short-circuit each other and
///   the report names all of them.
/// - **`keep_covers` skips the release entirely.** Its one caller is the MSI,
///   on every removal. On an uninstall its `bridge release-covers` action
///   releases instead. On a major upgrade (`RemoveExistingProducts`) nothing
///   releases: the old service is torn down so its image can be replaced, the
///   standing cover holds the update-cutover gap, and the new bridge re-adopts
///   it.
fn uninstall_bridge_with<Hold>(
    keep_covers: bool,
    hold: impl FnOnce() -> std::io::Result<Hold>,
    ensure_stopped: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
    has_anything_to_uninstall: impl FnOnce() -> bool,
    deregister: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
    release: impl FnOnce() -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut failures: Vec<String> = Vec::new();

    let held = match hold() {
        Ok(held) => Some(held),
        Err(e) => {
            failures.push(no_lock(e));
            None
        }
    };

    if held.is_some() {
        let stopped = ensure_stopped();
        if let Err(e) = &stopped {
            failures.push(format!("could not stop the bridge: {e}"));
        }

        if stopped.is_ok() {
            if has_anything_to_uninstall() {
                if let Err(e) = deregister() {
                    failures.push(format!("could not deregister the bridge service: {e}"));
                }
            } else {
                cli_log!(warn, "bridge is not installed");
            }
        }
    }

    if !keep_covers {
        if let Err(e) = release() {
            failures.push(format!("could not release the fail-closed covers: {e}"));
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; ").into())
    }
}

/// The arguments of the elevated `hole bridge` run that does what `prompt`
/// offers.
pub(crate) fn elevated_bridge_args(prompt: InstallPrompt, log_dir: &str) -> [&str; 4] {
    let verb = match prompt {
        InstallPrompt::Install => "install",
        InstallPrompt::Repair => "install",
        InstallPrompt::Enable => "enable",
    };
    ["bridge", verb, "--log-dir", log_dir]
}

/// Run `bridge enable`: set the service to start automatically and start it.
pub fn enable_bridge() -> Result<(), Box<dyn std::error::Error>> {
    hole_bridge::platform::os::enable()?;
    cli_log!(info, "bridge enabled and started");
    Ok(())
}

// GUI install prompt ==================================================================================================

/// Prompt the user to install the bridge, run the elevated install, and
/// return whether the bridge is now reachable. Returns `false` on cancel,
/// elevation failure, or post-install IPC unreachability.
pub async fn prompt_bridge_install(app: tauri::AppHandle, offer: InstallOffer, prompt: InstallPrompt) -> bool {
    let asker = app.clone();
    let question = move || {
        let confirmed = confirm_install(&asker, prompt);
        confirmed.then(|| InstallRun::start(&bridge_binary_path()?, prompt))
    };
    let tell = async move |text: String| {
        use tauri_plugin_dialog::DialogExt;
        let show = move || app.dialog().message(text).title("Setup Error").blocking_show();
        if let Err(e) = tokio::task::spawn_blocking(show).await {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "the message about a failed setup panicked"
            );
        }
    };
    install_offered(offer, prompt, question, InstallRun::wait, poll_bridge_ipc(), tell).await
}

/// [`prompt_bridge_install`] with what it does outside the app handed in. `question` starts the installation if the person
/// agrees, and `wait` waits for its end. `answers` says whether the service answers then. `tell` returns once the person
/// has closed the message. The offer lasts until the service answers, or the person knows that it does not.
async fn install_offered<C: Send + 'static>(
    offer: InstallOffer,
    prompt: InstallPrompt,
    question: impl FnOnce() -> Option<Result<C, SetupError>> + Send + 'static,
    wait: impl FnOnce(C) -> Result<(), SetupError> + Send + 'static,
    answers: impl std::future::Future<Output = bool>,
    tell: impl AsyncFnOnce(String),
) -> bool {
    let install = async |started: Option<Result<C, SetupError>>| {
        let Some(started) = started else {
            tracing::info!(?prompt, "user declined the bridge prompt");
            return false;
        };
        let failure = match wait_elevated(started, wait).await {
            Ok(()) => {
                tracing::info!(?prompt, "bridge prompt succeeded via elevation");
                if answers.await {
                    return true;
                }
                tracing::warn!("bridge installed but not yet reachable via IPC");
                "The bridge installed, but is not yet reachable. Try again in a moment.".to_owned()
            }
            Err(SetupError::Cancelled) => {
                tracing::info!("user cancelled elevation prompt");
                return false;
            }
            Err(e) => {
                tracing::error!(error = &e as &dyn std::error::Error, "elevation failed");
                format!("{}\n\n{e}", prompt.failure_headline())
            }
        };
        tell(failure).await;
        false
    };
    offer.show(question, install).await.unwrap_or(false)
}

/// Whether the person agrees to `prompt`. Blocking: not for the main thread.
fn confirm_install(app: &tauri::AppHandle, prompt: InstallPrompt) -> bool {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

    app.dialog()
        .message(prompt.body())
        .title(prompt.title())
        .buttons(MessageDialogButtons::OkCancelCustom(
            prompt.confirm_label().into(),
            "Later".into(),
        ))
        .blocking_show()
}

/// An elevated `hole bridge install`, capturing the elevated child's
/// `gui-cli.log` into a per-invocation temp directory so a failed install
/// can surface the underlying cause (`dseditgroup` errors, missing
/// permissions, etc.) instead of just an exit code.
///
/// On success: the temp dir is dropped (auto-deleted).
/// On failure: the temp dir is detached from auto-cleanup and its path
/// becomes the `log_path` of `SetupError::ExitCode`, so the user can
/// attach the full file to support if the truncated copy in the dialog
/// isn't sufficient.
struct InstallRun {
    child: ElevatedChild,
    log_dir: tempfile::TempDir,
}

impl InstallRun {
    /// Returns as [`start_elevated`] does.
    fn start(exe: &Path, prompt: InstallPrompt) -> Result<Self, SetupError> {
        let log_dir = tempfile::TempDir::with_prefix("hole-install-")?;
        let log_dir_arg = log_dir.path().to_string_lossy().into_owned();
        let child = start_elevated(exe, &elevated_bridge_args(prompt, &log_dir_arg))?;
        Ok(Self { child, log_dir })
    }

    /// Blocks until it has ended.
    fn wait(self) -> Result<(), SetupError> {
        match self.child.wait() {
            Ok(()) => Ok(()),
            Err(SetupError::ExitCode {
                code,
                output: native_output,
                log_path: _,
            }) => {
                let log_path = self.log_dir.path().join("gui-cli.log");
                let raw_log = std::fs::read_to_string(&log_path).unwrap_or_default();
                let display_output = if !raw_log.is_empty() {
                    truncate_for_dialog(&raw_log)
                } else if !native_output.is_empty() {
                    // Elevated child exited before tracing init — fall back to
                    // whatever stderr the OS gave us at the elevation layer.
                    native_output
                } else {
                    "(no further detail available — elevated process exited before logging began)".to_string()
                };
                // Detach the tempdir so the user can attach the full file.
                let kept = self.log_dir.keep();
                Err(SetupError::ExitCode {
                    code,
                    output: display_output,
                    log_path: Some(kept.join("gui-cli.log")),
                })
            }
            Err(other) => Err(other),
        }
    }
}

/// Poll the bridge IPC socket to check if it's reachable after install.
async fn poll_bridge_ipc() -> bool {
    use crate::bridge_client::BridgeClient;
    use hole_common::protocol::BridgeRequest;

    let socket_path = hole_common::protocol::default_bridge_socket_path();
    for _ in 0..10 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        if let Ok(mut client) = BridgeClient::connect(&socket_path).await {
            if client.send(BridgeRequest::Status).await.is_ok() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
#[path = "setup_tests.rs"]
pub(crate) mod setup_tests;
