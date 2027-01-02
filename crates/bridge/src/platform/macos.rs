// macOS: launchd bridge management.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use tracing::info;

use crate::app_processes;
use crate::boot_session::macos::{record_for_the_service, RecordOutcome};
use crate::dir_ops::{read_vouched_file, OwnedFile};
use crate::disable_record::{DisabledBy, DisabledState};
use crate::group::{group_gid, GROUP_NAME};
use crate::own_folders::service::{wait_for_the_end_in, OuterFolders, ServiceFolders};
use crate::plugin_repair::{EmbeddedPlugin, PluginDirLayout, Prepared, RepairOutcome, RepairVerdict};
use crate::proxy::PluginSource;
use crate::public_status::StatusWriter;
use crate::service_start::{InstallNotice, InstallOutcome, InstallStart};
use crate::supervision::ServiceEnd;
use crate::unserved::{no_bridge_serves, Bridges, Unserved};

#[path = "macos/launchd_socket.rs"]
mod launchd_socket;

// Constants ===========================================================================================================

pub const LAUNCHD_LABEL: &str = "com.hole.bridge";
pub const PLIST_PATH: &str = "/Library/LaunchDaemons/com.hole.bridge.plist";
pub const HELPER_PATH: &str = "/Library/PrivilegedHelperTools/com.hole.bridge";
/// Where an update stages the next helper: beside [`HELPER_PATH`], so the swap is a rename inside a folder only root
/// can write.
pub const STAGED_HELPER_PATH: &str = "/Library/PrivilegedHelperTools/com.hole.bridge.staged";
pub const SERVICE_LOG_DIR: &str = "/var/log/hole";
/// System state directory for the launchd daemon (Apple convention:
/// `/var/db/<daemon>`). Holds the bridge crash-recovery state files
/// (DNS, routes, plugins).
pub const SERVICE_STATE_DIR: &str = "/var/db/hole/state";
/// The folder only root can write, holding the plugins `hole` carries. The service makes it hold exactly those at
/// every start; `hole` itself stays at [`HELPER_PATH`].
pub const PLUGIN_DIR: &str = "/Library/Application Support/Hole";
/// A folder only root can write, where a plugin that extracts itself at run time puts what it extracts. Outside
/// [`PLUGIN_DIR`] on purpose: repair removes what it does not recognize there.
pub const SERVICE_RUNTIME_DIR: &str = "/var/run/hole";
/// The exit code of a service that an update restarts: `EX_TEMPFAIL`, for [`generate_plist`]'s `KeepAlive`.
pub const CUTOVER_EXIT_CODE: i32 = 75;

/// The service's plugin folder and its owner, root.
fn plugin_dir_layout() -> PluginDirLayout {
    PluginDirLayout::new(PathBuf::from(PLUGIN_DIR), PathBuf::from("/Library"), (0, 0))
        .expect("the plugin folder is below /Library")
}

/// Where the service finds its plugins: [`PLUGIN_DIR`], not derived from the executable, once `verdict` says the
/// repair of this start made it hold what `hole` carries.
pub fn service_plugin_source(verdict: RepairVerdict) -> PluginSource {
    PluginSource::Managed {
        layout: plugin_dir_layout(),
        runtime_dir: PathBuf::from(SERVICE_RUNTIME_DIR),
        verdict,
    }
}

/// Where a foreground bridge started with `--plugin-dir DIR` finds its plugins: `DIR`, read and never written, and
/// only if its layout stamp is current. An error unless `DIR` names a directory.
pub fn explicit_plugin_source(dir: PathBuf) -> std::io::Result<PluginSource> {
    Ok(PluginSource::ExplicitStamped {
        dir: crate::proxy::plugin_source::absolute_plugin_dir(dir)?,
    })
}

// Plist generation ====================================================================================================

/// Generate the launchd plist XML for the bridge. `hole_gid` is the group whose members may connect: without one only
/// root may, until the bridge sets the socket's permissions itself ([`crate::ipc`]).
///
/// launchd starts the job at boot, on a connection to its socket, and again after any end but exit code 0
/// ([`ServiceEnd::exit_code`]). It sends SIGKILL `ExitTimeOut` seconds after it told a bridge to stop, which must cover
/// the teardown with its wait of up to 30 s for the plugins.
///
/// Note: we deliberately do NOT set `StandardOutPath` / `StandardErrorPath`.
/// The bridge installs an FD-level stdio redirect in
/// [`hole_common::logging::init`] that captures FD 1 and FD 2 into the
/// `tracing` pipeline and writes them to the rolling daily file under
/// `{log_dir}/bridge.log`. A launchd-side capture would only produce
/// duplicate files.
pub fn generate_plist(binary_path: &str, hole_gid: Option<u32>) -> String {
    // A plist has no octal numbers.
    let (mode, group) = match hole_gid {
        Some(gid) => (
            0o660,
            format!("\n            <key>SockPathGroup</key>\n            <integer>{gid}</integer>"),
        ),
        None => (0o600, String::new()),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{binary_path}</string>
        <string>bridge</string>
        <string>run</string>
        <string>--service</string>
        <string>--log-dir</string>
        <string>{log_dir}</string>
        <string>--state-dir</string>
        <string>{state_dir}</string>
        <string>--chown-dirs</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ExitTimeOut</key>
    <integer>60</integer>
    <key>Sockets</key>
    <dict>
        <key>{socket_key}</key>
        <dict>
            <key>SockPathName</key>
            <string>{socket_path}</string>
            <key>SockPathMode</key>
            <integer>{mode}</integer>
            <key>SockPathOwner</key>
            <integer>0</integer>{group}
        </dict>
    </dict>
</dict>
</plist>
"#,
        label = LAUNCHD_LABEL,
        binary_path = binary_path,
        log_dir = SERVICE_LOG_DIR,
        state_dir = SERVICE_STATE_DIR,
        socket_key = launchd_socket::SOCKET_KEY.to_str().expect("an ASCII constant"),
        socket_path = hole_common::protocol::default_bridge_socket_path().display(),
    )
}

const PLIST_MODE: u32 = 0o644;

// launchctl helper ====================================================================================================

/// Run `launchctl` with captured stdout/stderr. Logs captured output via
/// tracing on both success (debug level) and failure (level chosen by
/// caller). Returns Ok iff the exit status was success; the caller gets a
/// structured `io::Error::other(...)` with the operation label baked in.
///
/// Output is captured (not inherited) so launchctl errors (bad plist,
/// permissions, missing service) land in bridge.log instead of a terminal
/// nobody sees in service mode.
///
/// Every call site is fail-loud, because at every one of them a non-zero exit
/// IS the failure. `ensure_stopped`'s bootout is the caller that is not —
/// launchd exits non-zero there both for a refusal and for a job it does not
/// have — so it does not come through here; it runs
/// [`bootout`] and classifies what launchd has afterwards.
fn run_launchctl(label: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    let output = util::system_tool::SystemTool::Launchctl
        .command()?
        .args(args)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        tracing::error!(
            %stdout,
            %stderr,
            status = ?output.status,
            "launchctl {label} failed",
        );
        return Err(std::io::Error::other(format!("launchctl {label} failed: {stderr}")));
    }
    tracing::debug!(%stdout, "launchctl {label} ok");
    Ok(output)
}

/// Run `launchctl bootout` with captured output and hand back its exit status
/// WITHOUT judging it: a non-zero status is not yet a failure here.
/// `Ok(None)` is launchctl killed by a signal; `Err` is a spawn failure.
///
/// The output is logged unless it is the one in `logged`, the last a repeated
/// bootout gave: the app shows a person the end of this log. It is at `info`, which the bridge's default global `info`
/// filter lets through: on the path that fails an uninstall,
/// [`ensure_stopped_verdict`] over [`Registration::Loaded`], launchd's own words
/// are the only account of why the stop was refused. The level is the same for
/// every outcome, because a non-zero bootout is a refusal or an absent job and
/// the code does not say which; severity is [`ensure_stopped_verdict`]'s, which
/// knows the cause.
fn bootout(label: &str, logged: &mut Option<std::process::Output>) -> std::io::Result<Option<i32>> {
    let output = util::system_tool::SystemTool::Launchctl
        .command()?
        .args(["bootout", label])
        .output()?;
    let code = output.status.code();
    if logged.as_ref() != Some(&output) {
        info!(
            stdout = %String::from_utf8_lossy(&output.stdout),
            stderr = %String::from_utf8_lossy(&output.stderr),
            status = ?output.status,
            "launchctl bootout finished",
        );
        *logged = Some(output);
    }
    Ok(code)
}

// Install/uninstall ===================================================================================================

/// What [`install_as`] writes: the new binary and the id of the `hole` group, already read, and the helper's and the
/// plist's places, in folders only root can change, held open since the check.
pub struct InstallTarget {
    binary: Vec<u8>,
    hole_gid: Option<u32>,
    helper: OwnedFile,
    plist: OwnedFile,
}

/// The [`InstallTarget`] for `source_binary`, made before a reinstall stops the installed bridge. The error for a
/// system folder Hole cannot use is an [`UnsafeFolders`](crate::unsafe_folders::UnsafeFolders), and comes before any
/// about `source_binary`.
pub fn open_install_target(source_binary: &Path) -> std::io::Result<InstallTarget> {
    ServiceFiles::system().open_target(source_binary)
}

/// Install the bridge: write the helper and its plist to `target` as root, then register with launchd, which starts it.
/// `reinstall`: a bridge is installed, which was stopped, and is replaced.
pub fn install_as(
    start: InstallStart,
    target: InstallTarget,
    reinstall: bool,
    tell: &dyn Fn(InstallNotice),
) -> std::io::Result<InstallOutcome<'_>> {
    match start {
        InstallStart::Automatic => {}
        InstallStart::LeaveDisabled => unreachable!("only the Windows bridge reports a disabled service"),
    }
    install_in(
        &ServiceFiles::system(),
        &InstalledFiles::system(),
        &ServiceFolders::installed(),
        &target,
        reinstall,
        tell,
    )
}

/// [`install_as`] for the service whose files and folders these are. `installed`: what a reinstall removes first.
pub(crate) fn install_in<'a>(
    files: &ServiceFiles,
    installed: &InstalledFiles,
    own: &ServiceFolders,
    target: &InstallTarget,
    reinstall: bool,
    tell: &'a dyn Fn(InstallNotice),
) -> std::io::Result<InstallOutcome<'a>> {
    let plist = files.plist.clone();
    install_with(
        reinstall,
        tell,
        || {
            // Once more: a bridge that launchd would not stop never ends by itself, and the install waits for its end.
            ensure_stopped()?;
            Ok(match record_for_the_service(own)? {
                RecordOutcome::Recorded => None,
                RecordOutcome::ABridgeRuns(folder) => Some(Box::new(move || wait_for_the_end_in(&folder))),
            })
        },
        hold_start_type,
        move || load(&plist),
        || uninstall_files(installed),
        || register(files, target),
    )
}

/// Returns once the bridge that is in the way of an install has ended.
type UntilEnded<'a> = Box<dyn FnOnce() -> std::io::Result<()> + 'a>;

/// The order of an install, with its steps injected.
///
/// `record` records the install as a command of this boot, or the service that `register` has launchd start would apply
/// the startup choice over it. It can fail, and it returns a wait while a bridge runs in the state folder. So it comes
/// before the installed bridge's files are replaced: an install that is ended in the wait leaves a service that starts with
/// the computer, and one whose record or wait fails has `put_back` start it at once. The wait is made without the lock that
/// the caller holds, so a `put_back` after it takes that again with `hold`.
fn install_with<'a, Hold>(
    reinstall: bool,
    tell: &'a dyn Fn(InstallNotice),
    record: impl FnOnce() -> std::io::Result<Option<UntilEnded<'a>>>,
    hold: impl FnOnce() -> std::io::Result<Hold> + 'a,
    put_back: impl FnOnce() -> std::io::Result<()> + 'a,
    deregister: impl FnOnce() -> std::io::Result<()>,
    register: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<InstallOutcome<'a>> {
    let tell_if_failed = move |put_back: std::io::Result<()>| {
        if let Err(e) = put_back {
            tell(InstallNotice::NotStartedAgain(e));
        }
    };
    match record() {
        Ok(None) => {}
        Ok(Some(until_ended)) => {
            return Ok(InstallOutcome::ABridgeRuns(Box::new(move || {
                let ended = until_ended();
                if ended.is_err() && reinstall {
                    tell_if_failed(hold().and_then(|_held| put_back()));
                }
                ended
            })))
        }
        Err(not_recorded) => {
            if reinstall {
                tell_if_failed(put_back());
            }
            return Err(not_recorded);
        }
    }
    if reinstall {
        if let Err(e) = deregister() {
            tell(InstallNotice::NotDeregistered(e.into()));
        }
    }
    register()?;
    Ok(InstallOutcome::Installed)
}

/// Writes `files`, then has launchd load the job, which starts it.
fn register(files: &ServiceFiles, target: &InstallTarget) -> std::io::Result<()> {
    write_service_files(files, target)?;

    load(&files.plist)?;
    info!("launchd bridge installed and loaded");
    Ok(())
}

/// Has launchd load the job of `plist`, which starts it.
fn load(plist: &Path) -> std::io::Result<()> {
    let plist = plist
        .to_str()
        .expect("the plist path is UTF-8: a constant outside tests");
    run_launchctl("bootstrap", &["bootstrap", "system", plist])?;
    Ok(())
}

/// What `install_as` writes, and whom it all belongs to.
pub(crate) struct ServiceFiles {
    /// The program launchd runs as root.
    pub helper: PathBuf,
    /// The job's plist, naming [`Self::helper`].
    pub plist: PathBuf,
    /// `(uid, gid)` of the files above, and of a folder made to hold one.
    pub owner: (u32, u32),
}

impl ServiceFiles {
    fn system() -> ServiceFiles {
        ServiceFiles {
            helper: PathBuf::from(HELPER_PATH),
            plist: PathBuf::from(PLIST_PATH),
            owner: (0, 0),
        }
    }

    /// The source is in the installing person's app, so only its bytes are taken ([`read_vouched_file`]), and
    /// [`write_service_files`] writes them to a fresh file: its owner and extended attributes never reach what root
    /// runs.
    pub(crate) fn open_target(&self, source_binary: &Path) -> std::io::Result<InstallTarget> {
        let [helper, plist] = OwnedFile::open([&self.helper, &self.plist], self.owner)?;
        let binary = read_vouched_file(source_binary)?;
        let hole_gid = group_gid(GROUP_NAME)?;
        Ok(InstallTarget {
            binary,
            hole_gid,
            helper,
            plist,
        })
    }

    /// The text of the plist of these files.
    fn plist_text(&self, hole_gid: Option<u32>) -> String {
        let helper = self
            .helper
            .to_str()
            .expect("the helper path is UTF-8: a constant outside tests");
        generate_plist(helper, hole_gid)
    }
}

/// Writes the helper and the plist to `target` ([`ServiceFiles::open_target`]) as new files given to `files.owner`
/// before they take their names.
pub(crate) fn write_service_files(files: &ServiceFiles, target: &InstallTarget) -> std::io::Result<()> {
    target.helper.write(&target.binary, 0o755)?;
    target
        .plist
        .write(files.plist_text(target.hole_gid).as_bytes(), PLIST_MODE)
}

/// What [`refresh_plist`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshPlistOutcome {
    /// It is the one this version installs.
    Kept,
    Written,
    /// None is there: the registration was taken away, and a bridge that still runs does not bring it back.
    Absent,
}

/// Writes the plist of `files` anew if it is not the one this version installs: an update replaces the helper alone.
/// launchd reads it at the next start of the computer, and the job it has goes on as it is.
fn refresh_plist(files: &ServiceFiles, hole_gid: Option<u32>) -> std::io::Result<RefreshPlistOutcome> {
    let text = files.plist_text(hole_gid);
    match read_vouched_file(&files.plist) {
        Ok(found) if found == text.as_bytes() => return Ok(RefreshPlistOutcome::Kept),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RefreshPlistOutcome::Absent),
        Err(e) => return Err(e),
    }
    let [plist] = OwnedFile::open([&files.plist], files.owner)?;
    plist.write(text.as_bytes(), PLIST_MODE)?;
    Ok(RefreshPlistOutcome::Written)
}

/// [`refresh_plist`] for the installed service, on a blocking thread. A failure is logged and ends no start: the job that
/// runs needs no new plist.
async fn refresh_installed_plist() {
    let refreshed =
        tokio::task::spawn_blocking(|| refresh_plist(&ServiceFiles::system(), group_gid(GROUP_NAME)?)).await;
    match refreshed.map_err(std::io::Error::from).flatten() {
        Ok(outcome) => info!(?outcome, "launchd plist compared with this version's"),
        Err(e) => tracing::warn!(
            error = &e as &dyn std::error::Error,
            "could not bring the launchd plist up to date"
        ),
    }
}

/// launchd's "could not find the specified service" status, as `launchctl`
/// exits with it. Measured against the running OS by
/// `launchd_answers_no_such_service_for_a_label_it_does_not_know` rather than
/// taken on trust — it is the one code that means "there is no job here",
/// and the whole absent-vs-failed classification hangs on it.
const LAUNCHD_NO_SUCH_SERVICE: i32 = 113;

/// `launchctl bootout`'s exit for a job launchd does not have: `ESRCH`.
const LAUNCHD_NOTHING_TO_STOP: i32 = 3;

/// `launchctl bootout`'s exit for a stop that launchd is still carrying out: `EINPROGRESS`.
const LAUNCHD_STOP_IN_PROGRESS: i32 = 36;

/// How long [`ensure_stopped`] leaves before it asks launchd again to drop a job it still has. Nothing is concluded
/// from it.
const LAUNCHD_REQUERY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// What launchd says about the bridge's job, keyed on the cause it reported.
///
/// The macOS counterpart of `windows::open_error_is_absent`: there are three
/// answers, not two, and the third must never be folded into either of the
/// others. See [`ensure_stopped_verdict`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Registration {
    /// launchd has the job loaded.
    Loaded,
    /// launchd does not know this label: there is nothing to stop.
    Absent,
    /// launchd could not be asked, or answered something neither of the above.
    /// Says nothing about the job either way.
    Unknown(String),
}

/// Classify `launchctl print system/<label>`'s result. Pure, so the rule is
/// table-tested without spawning anything.
///
/// `Ok(None)` is launchctl killed by a signal — an answer about launchctl, not
/// about the job — and `Err` is a spawn failure. Both are [`Registration::Unknown`].
fn classify_registration(status: std::io::Result<Option<i32>>) -> Registration {
    match status {
        Ok(Some(0)) => Registration::Loaded,
        Ok(Some(LAUNCHD_NO_SUCH_SERVICE)) => Registration::Absent,
        Ok(Some(code)) => Registration::Unknown(format!("launchctl print exited {code}")),
        Ok(None) => Registration::Unknown("launchctl print was terminated by a signal".to_string()),
        Err(e) => Registration::Unknown(format!("could not run launchctl print: {e}")),
    }
}

/// Ask launchd whether it still has the bridge's job.
fn probe_registration() -> Registration {
    classify_registration(
        util::system_tool::SystemTool::Launchctl
            .command()
            .and_then(|mut c| {
                c.args(["print", &format!("system/{LAUNCHD_LABEL}")])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
            })
            .map(|s| s.code()),
    )
}

/// Stop the bridge *without* removing its plist, tolerating a host where
/// launchd has no job to stop. After a bootout launchd accepted, returns once
/// launchd no longer has the job.
///
/// The uninstall orchestration calls this unconditionally, before it consults
/// any registration record — see `setup::uninstall_bridge_with` for why the
/// two are independent.
///
/// Issue the stop, then classify by cause what it left behind, as the Windows
/// arm does. No probe first, and the bootout's exit code is not read as the
/// answer; why is in the stop step of "The order of an uninstall" in
/// `docs/contributing/architecture/kill-switch-uninstall.md`.
///
/// `bootout`, not [`stop`]'s SIGTERM: launchd starts a job it still has again,
/// on the next connection to its socket if not at once.
pub fn ensure_stopped() -> std::io::Result<()> {
    let system_label = format!("system/{LAUNCHD_LABEL}");
    let mut logged = None;
    ensure_stopped_with(
        || bootout(&system_label, &mut logged),
        probe_registration,
        || std::thread::sleep(LAUNCHD_REQUERY_INTERVAL),
    )
}

/// [`ensure_stopped`]'s ordering, with the act, the post-act probe and the pace
/// injected so the sequence is testable without launchd.
///
/// `bootout` returns while the bridge is still tearing down. launchd keeps the
/// job until the process has ended, which is later than the bridge freeing its
/// liveness lock, and refuses a `bootstrap` for a job it still has.
///
/// Every pass issues the `bootout` again: on a job that is ending it changes nothing, and it stops one that somebody
/// loaded under the label meanwhile, which a read cannot tell from the old one.
fn ensure_stopped_with(
    mut bootout: impl FnMut() -> std::io::Result<Option<i32>>,
    mut registration: impl FnMut() -> Registration,
    mut pace: impl FnMut(),
) -> std::io::Result<()> {
    // Paced re-check (testing.md class 3): no event says launchd dropped the job, so every wake reads it again, with no
    // cap. launchd kills a job that does not end in time.
    loop {
        // A job found after "nothing to stop" was loaded in between.
        let refused = !matches!(
            bootout(),
            Ok(Some(0 | LAUNCHD_NOTHING_TO_STOP | LAUNCHD_STOP_IN_PROGRESS))
        );
        match registration() {
            Registration::Loaded if !refused => pace(),
            verdict => return ensure_stopped_verdict(verdict),
        }
    }
}

/// Whether a [`Registration`] lets the stop report success. Pure, so the arm
/// that must never report it is testable without launchd.
///
/// `Unknown` is an error, not a success: `setup::uninstall_bridge_with` gates
/// deregistration on this call. Deleting the plist over a still-loaded job
/// leaves a running bridge with no registration naming it, and a bridge left
/// running holds the liveness lock, so the cover release refuses against it. The
/// registration is the only handle a later attempt has on a job it could not
/// confirm stopped.
///
/// `Loaded` is reached whenever the bootout did not succeed and launchd still
/// has the job — the real refusal, as opposed to the bootout that failed
/// because there was nothing left to boot out.
fn ensure_stopped_verdict(registration: Registration) -> std::io::Result<()> {
    match registration {
        Registration::Absent => {
            info!("launchd has no bridge job");
            Ok(())
        }
        Registration::Loaded => Err(std::io::Error::other(format!(
            "launchd still has {LAUNCHD_LABEL} loaded after the stop"
        ))),
        Registration::Unknown(why) => Err(std::io::Error::other(format!(
            "could not ask launchd whether {LAUNCHD_LABEL} is loaded ({why}); refusing to report the bridge stopped"
        ))),
    }
}

/// What `uninstall` removes, and so what a retry looks for: one list drives both.
pub(crate) struct InstalledFiles {
    /// Folders removed with everything in them, each with what to say when it cannot go.
    pub folders: Vec<(&'static str, PathBuf)>,
    /// Files removed with the temp files a write of them cut short left, each with what to say when it cannot go.
    pub files: Vec<(&'static str, PathBuf)>,
    /// `(uid, gid)` of the folders [`Self::folders`] are in.
    pub owner: (u32, u32),
}

impl InstalledFiles {
    fn system() -> InstalledFiles {
        let plugins = plugin_dir_layout();
        InstalledFiles {
            folders: vec![
                ("remove the plugin folder", plugins.dir().to_path_buf()),
                ("remove the plugin runtime folder", PathBuf::from(SERVICE_RUNTIME_DIR)),
            ],
            files: vec![
                ("remove the launchd plist", PathBuf::from(PLIST_PATH)),
                ("remove the helper", PathBuf::from(HELPER_PATH)),
                ("remove an update's staged helper", PathBuf::from(STAGED_HELPER_PATH)),
                (
                    "remove the public status",
                    ServiceFolders::installed().root.join(crate::public_status::FILE_NAME),
                ),
            ],
            owner: plugins.owner(),
        }
    }

    /// Attempts every removal: one that always fails (an immutable folder, a mount point) must not keep the others,
    /// the registration among them, from going, or the uninstall could never finish.
    pub(crate) fn remove(&self) -> std::io::Result<()> {
        let folders = self
            .folders
            .iter()
            .map(|(what, dir)| (*what, crate::plugin_repair::apply::remove_folder(dir, self.owner)));
        let files = self
            .files
            .iter()
            .map(|(what, path)| (*what, crate::dir_ops::remove_owned_file(path)));
        remove_all(folders.chain(files))
    }

    /// Whether anything [`Self::remove`] removes is still there.
    pub(crate) fn any_present(&self) -> bool {
        let folders: Vec<&Path> = self.folders.iter().map(|(_, dir)| dir.as_path()).collect();
        any_present(&folders)
            || self
                .files
                .iter()
                .any(|(_, path)| crate::dir_ops::owned_file_present(path))
    }
}

/// Stop, unload, and remove the bridge.
///
/// The stop is FATAL here, not best-effort. The removals below delete the plist, the registration, over whatever
/// launchd still holds; a bridge not confirmed stopped keeps its liveness lock, so the cover release refuses against it.
/// `has_anything_to_uninstall()` gates only those removals, never the stop.
pub fn uninstall() -> std::io::Result<()> {
    uninstall_files(&InstalledFiles::system())
}

/// [`uninstall`] of a bridge with these files.
fn uninstall_files(installed: &InstalledFiles) -> std::io::Result<()> {
    ensure_stopped()?;
    installed.remove()?;
    info!("launchd bridge uninstalled");
    Ok(())
}

/// Ok if every removal went, else one error naming each that did not.
fn remove_all(removals: impl IntoIterator<Item = (&'static str, std::io::Result<()>)>) -> std::io::Result<()> {
    let failures: Vec<String> = removals
        .into_iter()
        .filter_map(|(what, result)| result.err().map(|e| format!("{what}: {e}")))
        .collect();
    if failures.is_empty() {
        return Ok(());
    }
    Err(std::io::Error::other(failures.join("; ")))
}

// Start/stop ==========================================================================================================

/// Start the bridge (bootstrap the plist if not already loaded).
pub fn start() -> std::io::Result<()> {
    load(Path::new(PLIST_PATH))?;
    info!("launchd bridge started");
    Ok(())
}

/// Stop the bridge without unregistering it.
pub fn stop() -> std::io::Result<()> {
    let system_label = format!("system/{LAUNCHD_LABEL}");
    run_launchctl("kill", &["kill", "SIGTERM", &system_label])?;
    info!("launchd bridge stopped");
    Ok(())
}

// Query ===============================================================================================================

/// Whether the bridge plist is installed.
pub fn is_installed() -> std::io::Result<bool> {
    Path::new(PLIST_PATH).try_exists()
}

/// Whether anything Hole installed is still on this machine: the registration, or a file or folder an uninstall that
/// failed part-way left. Gates the uninstall's removals, so one that failed after the plist went can be retried; a
/// status readout asks [`is_installed`], which a leftover folder must not turn into "installed".
pub fn has_anything_to_uninstall() -> bool {
    InstalledFiles::system().any_present()
}

/// Whether something is at any of `paths`, a link as itself. A path that cannot be looked at counts: the removal is
/// attempted and says why it cannot.
fn any_present(paths: &[&Path]) -> bool {
    paths.iter().any(|path| match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    })
}

/// The lock file that an install and an uninstall hold from their first step to their last, so that they take turns. Every
/// Mac has the folder, which root and the system's `daemon` group alone can change, and no folder of Hole's is needed.
const REGISTRATION_LOCK: &str = "/var/run/hole-registration.lock";

/// Keeps every other install and uninstall out until it is dropped, waiting for one that is under way.
pub fn hold_start_type() -> std::io::Result<file_lock::Exclusive> {
    hold_registration(Path::new(REGISTRATION_LOCK), (0, 0), &|| {
        info!("another install or uninstall of the bridge is under way; waiting for it to end");
    })
}

/// [`hold_start_type`] for an uninstall. `None` if there is no lock to be had: an uninstall goes on, or the service and its
/// kill switch could not be removed.
pub fn hold_start_type_to_uninstall() -> std::io::Result<Option<file_lock::Exclusive>> {
    Ok(or_go_on(hold_start_type()))
}

fn or_go_on(held: std::io::Result<file_lock::Exclusive>) -> Option<file_lock::Exclusive> {
    held.inspect_err(|e| {
        tracing::warn!(
            error = e as &dyn std::error::Error,
            "an install at the same time is not kept apart from this uninstall: no lock"
        );
    })
    .ok()
}

/// [`hold_start_type`] with the file `lock`, which belongs to `owner`. Calls `waits` before it waits.
fn hold_registration(lock: &Path, owner: (u32, u32), waits: &dyn Fn()) -> std::io::Result<file_lock::Exclusive> {
    if let Some(held) = file_lock::Exclusive::try_acquire(lock, Some(owner))? {
        return Ok(held);
    }
    waits();
    file_lock::Exclusive::acquire(lock, Some(owner))
}

/// launchd has no start type to disable: there is nothing to repair.
pub fn repair_interrupted_change() -> std::io::Result<crate::service_start::RepairStep> {
    Ok(crate::service_start::RepairStep::Nothing)
}

/// launchd has no start type to disable, so the bridge is never disabled.
pub fn disabled_by() -> std::io::Result<Option<DisabledBy>> {
    Ok(None)
}

/// What keeps a bridge that is installed and not running from being started, for the GUI's status. launchd starts one
/// whose job it has on a connect. A plist without a job is what a cut-short install or uninstall leaves until the
/// computer restarts, and installing again repairs it.
pub fn disabled_state() -> std::io::Result<DisabledState> {
    is_loaded().map(startable)
}

/// [`disabled_state`]'s answer from [`is_loaded`]'s.
fn startable(loaded: bool) -> DisabledState {
    match loaded {
        true => DisabledState::NotDisabled,
        false => DisabledState::By(DisabledBy::InterruptedChange),
    }
}

/// launchd has no disabled start type to undo, so `hole bridge enable` has no
/// macOS meaning.
pub fn enable() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the macOS bridge has no start type to enable",
    ))
}

/// Whether a process of the installed bridge runs. It asks the kernel and never connects, which would start one.
pub fn is_running() -> std::io::Result<bool> {
    app_processes::helper_runs()
}

/// The watch for a request on a new connection to `socket`, if that is the one launchd holds for the service.
pub fn unserved(socket: &Path) -> Option<Unserved> {
    let is_the_services = socket == hole_common::protocol::default_bridge_socket_path();
    is_the_services.then(|| Box::pin(no_bridge_serves(InstalledBridge)) as Unserved)
}

/// The bridge that launchd runs.
pub(crate) struct InstalledBridge;

impl Bridges for InstalledBridge {
    type Id = cosca::identity::ProcessId;
    type End = Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>;

    async fn running(&mut self) -> std::io::Result<Option<(Self::Id, Self::End)>> {
        let found = tokio::task::spawn_blocking(app_processes::running_helper).await??;
        Ok(found.map(|bridge| {
            let bridge = cosca::tokio::Process::from(bridge);
            let id = bridge.id();
            let end = async move { bridge.wait().await.map_err(std::io::Error::other) };
            (id, Box::pin(end) as Self::End)
        }))
    }
}

/// Whether launchd has the bridge's job, and so starts a bridge on a connect. It does not say that one runs.
pub fn is_loaded() -> std::io::Result<bool> {
    loaded_verdict(probe_registration())
}

/// [`is_loaded`]'s answer from a [`Registration`]. Pure, so the arm that must not answer is testable without launchd.
fn loaded_verdict(registration: Registration) -> std::io::Result<bool> {
    match registration {
        Registration::Loaded => Ok(true),
        Registration::Absent => Ok(false),
        Registration::Unknown(why) => Err(std::io::Error::other(format!(
            "could not ask launchd whether {LAUNCHD_LABEL} is loaded ({why})"
        ))),
    }
}

/// Run the bridge directly (called by launchd). Returns why it ended, which is the process's exit code.
///
/// `log_dir` is the directory the crash-marker sweep reads (markers land
/// next to `bridge.log`).
///
/// `plugins` are the plugin binaries `hole` carries; the service makes [`PLUGIN_DIR`] hold exactly those before it
/// serves anything. `folders` is what is known of the service's own folders by now.
pub fn run(
    socket_path: &std::path::Path,
    state_dir: &std::path::Path,
    log_dir: &std::path::Path,
    version: &str,
    own_group: crate::own_group::OwnGroup,
    plugins: &'static [EmbeddedPlugin],
    folders: OuterFolders,
) -> Result<ServiceEnd, Box<dyn std::error::Error>> {
    let folders = folders.root_usable()?;
    let rt = crate::boot::runtime()?;
    rt.block_on(async {
        // First: no child may inherit the socket, and the bridge starts some below.
        let activated = launchd_socket::activated_listener()?;
        // The repair of this start writes it; the plugin source reads it.
        let verdict = RepairVerdict::default();
        let proxy = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::proxy_manager::ProxyManager::new(
                crate::proxy::ShadowsocksProxy::new(),
                // No owner: the launchd daemon runs as root and its dirs are root-owned by design.
                tun_engine::routing::SystemRouting::new(
                    state_dir.to_path_buf(),
                    None,
                    crate::boot_session::this_boot(),
                ),
                crate::dispatcher::SystemTun,
                own_group,
            )
            .with_plugin_source(service_plugin_source(verdict.clone())),
        ));
        let proxy_shutdown = std::sync::Arc::clone(&proxy);

        // Root cancellation token for the launchd service; the server's starts
        // descend from it through the lifecycle.
        #[allow(clippy::disallowed_methods)]
        // Service entry point — see clippy.toml's CancellationToken::new list.
        let shutdown = tokio_util::sync::CancellationToken::new();
        let boot = crate::boot_session::macos::ServiceBootSession::in_folder(state_dir);
        let lifecycle = crate::lifecycle::Lifecycle::new(shutdown.clone(), std::sync::Arc::new(boot));

        // A bind keeps no second bridge out: it takes the path over. The
        // liveness lock below does, before any recovery.
        // Recovery that runs external commands is offloaded via
        // spawn_blocking so a hung command cannot wedge the runtime while the IPC
        // socket is bound but not yet serving.
        let (listener, supervision) = launchd_socket::listener_at(activated, socket_path)?;
        info!(?supervision, "the service listens");
        let server = crate::ipc::IpcServer::of_the_service(
            listener,
            socket_path,
            proxy,
            version,
            log_dir.to_path_buf(),
            lifecycle,
            crate::cutover::extract::ServiceFolder::system(),
        );

        // Held for this bridge's entire run — see crate::liveness's module
        // doc and foreground.rs's identical acquisition.
        let (lock, status_folder) = folders
            .enter_state(state_dir, &server)
            .await
            .map_err(|e| e as Box<dyn std::error::Error>)?;
        let state_folder = crate::boot::open_state_folder(&proxy_shutdown, lock).await?;
        let status =
            status_folder.map(|folder| server.publish_status(&state_folder, StatusWriter::of_the_service(folder)));
        // Repairs come first: a bridge wedged or stopped in any later step never reaches a repair placed after it
        // (Windows does the same, `registration::run_startup_steps`). Nothing is served yet, and the one bridge that
        // holds the liveness lock is the only repairer. The reap of an earlier bridge's plugins comes first, since one
        // may still be working in the runtime folder.
        let left_plugins = crate::boot::end_left_plugins(state_dir).await;
        prepare_plugins(
            &left_plugins,
            plugin_dir_layout(),
            PathBuf::from(SERVICE_RUNTIME_DIR),
            plugins,
            &verdict,
        )
        .await;
        refresh_installed_plist().await;
        // DNS recovery runs next; see crate::dns::recovery docs for ordering.
        let state_dir_dns = state_dir.to_path_buf();
        if let Err(e) =
            tokio::task::spawn_blocking(move || crate::dns::recovery::recover_dns_config(&state_dir_dns)).await
        {
            tracing::warn!(error = &e as &dyn std::error::Error, "recover_dns_config task panicked");
        }
        // The root token is wired to the SIGINT/SIGTERM source
        // before reconciliation, so a stop
        // arriving mid-boot abandons the auto-connect rather than racing it.
        {
            // Called on the current task, not inside the spawn: registration is
            // eager in `shutdown_signal()` itself, and `tokio::spawn` only
            // queues. See the same comment in `foreground::run_inner`.
            let signal = crate::foreground::shutdown_signal();
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                signal.await;
                shutdown.cancel();
            });
        }

        // Sweep crash markers left by a previously-crashed bridge. Offloaded to a
        // blocking thread to match the sibling recover_* calls.
        let log_dir_sweep = log_dir.to_path_buf();
        if let Err(e) = tokio::task::spawn_blocking(move || tombstone::sweep(&log_dir_sweep)).await {
            tracing::warn!(error = &e as &dyn std::error::Error, "crash sweep task panicked");
        }
        // The new bridge is authoritative once it has bound: any update marker is
        // a completed cutover, so clear it unconditionally (remove-by-path). Before
        // the serving, since a later sweep could remove the claim of a new update.
        let log_dir_marker = log_dir.to_path_buf();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            sweep_cutover_leftovers(&log_dir_marker, &crate::cutover::extract::HelperStage::system())
        })
        .await
        {
            tracing::warn!(error = &e as &dyn std::error::Error, "marker sweep task panicked");
        }

        // launchd stops the daemon with SIGTERM; awaiting only ctrl_c (SIGINT)
        // here would skip the pm.stop_with() teardown below and leak routes/DNS.
        // `shutdown_signal()` handles SIGINT *and* SIGTERM (foreground.rs).
        let lifecycle = server.lifecycle.clone();
        let serve = crate::foreground::serve_until_shutdown(server, &shutdown, &proxy_shutdown, log_dir, |_| {});
        let end = crate::boot::recover_then_reconcile(&proxy_shutdown, &lifecycle, left_plugins, serve).await;
        crate::status_publisher::end(status).await;
        // The lock last: the proxy manager uses files in the state folder.
        crate::service_stop::drop_last_handle(proxy_shutdown);
        drop(state_folder);

        info!(?end, "the service ends");
        Ok(end)
    })
}

/// Makes the plugin folder hold what `hole` carries and the runtime folder exist, on a blocking thread, and records
/// how the repair went in `verdict`. Never stops the start: a bridge whose plugins cannot be repaired still serves,
/// and a connect that needs them says why.
async fn prepare_plugins(
    _left_plugins: &crate::boot::LeftPluginsEnded,
    layout: PluginDirLayout,
    runtime_dir: PathBuf,
    plugins: &'static [EmbeddedPlugin],
    verdict: &RepairVerdict,
) {
    let started = std::time::Instant::now();
    let joined = tokio::task::spawn_blocking(move || {
        let outcome = crate::plugin_repair::apply::repair(&layout, plugins);
        let runtime = crate::plugin_repair::apply::make_runtime_dir(&runtime_dir, layout.owner());
        (outcome, runtime)
    })
    .await;
    match joined {
        Ok((outcome, runtime)) => {
            // The runtime folder is part of what a plugin may run with, so its failure is part of the verdict.
            let prepared = Prepared::new(outcome, runtime);
            prepared.log();
            verdict.record(prepared);
            // A measurement of what the repair costs on a start: hashing the plugins on every start, writing them on
            // the first start after an install or an update.
            info!(
                elapsed_ms = started.elapsed().as_millis() as u64,
                "plugin folder prepared"
            );
        }
        Err(e) => {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "plugin folder repair task panicked"
            );
            verdict.record(Prepared::new(
                RepairOutcome::Degraded {
                    notes: Vec::new(),
                    failures: vec!["the repair task panicked".to_owned()],
                },
                Ok(()),
            ));
        }
    }
}

/// Clear a stale update-in-progress marker on the new bridge's post-bind sweep.
/// The marker's presence is co-extensive with "a cutover during which no bridge
/// answered"; once this bridge binds, the cutover is done. Remove-by-path so a
/// from->to schema bump across the cutover cannot strand it.
pub(crate) fn sweep_marker(log_dir: &std::path::Path) {
    if let Err(e) = hole_common::update_marker::clear(log_dir) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "failed to clear update-in-progress marker"
        );
    }
}

/// Clears what an earlier bridge's cutover left: the update marker ([`sweep_marker`]) and a helper it staged at
/// `stage` and never swapped in, which a bridge killed between the extract and the swap leaves.
pub(crate) fn sweep_cutover_leftovers(log_dir: &std::path::Path, stage: &crate::cutover::extract::HelperStage) {
    sweep_marker(log_dir);
    crate::cutover::extract::discard_staged_helper(stage);
}

/// A valid marker for the post-bind-sweep test.
#[cfg(test)]
fn test_marker() -> hole_common::update_marker::MarkerInfo {
    hole_common::update_marker::MarkerInfo {
        driver: cosca::identity::ProcessId::current()
            .to_record()
            .expect("persist this process's identity"),
    }
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod macos_tests;

#[cfg(test)]
#[path = "macos/launchd_job_tests.rs"]
pub(crate) mod launchd_job_tests;
