// Windows: service management via windows-service crate.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tracing::{error, info, warn};
use windows::Win32::Foundation::STATUS_CANNOT_DELETE;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::boot_session::windows::ServiceBootSession;
use crate::boot_session::BootSession;
use crate::disable_record::{DisabledBy, DisabledState};
use crate::own_folders::service::{self, OuterFolders, ServiceFolderError};
use crate::public_status::StatusWriter;
use crate::service_ctrl::{self, Control, ControlResult, StatusHandle};
use crate::service_scm::call_error::{ScmCall, ServiceGone};
use crate::service_scm::repair;
use crate::service_scm::retire::{retire_over, Disposition};
use crate::service_scm::{run_via_notify, Observed, OnStopped, ReportedPid, SystemScmActor};
use crate::service_start::{InstallNotice, InstallStart, RepairStep};
use crate::service_stop::{self, StopPhase, StopProgress};

#[path = "windows/retire_session.rs"]
mod retire_session;
pub use crate::service_scm::retire::Opening;
pub use retire_session::{GoneSession, RetireSession};
#[path = "windows/stop_session.rs"]
mod stop_session;
pub use stop_session::StopSession;
#[path = "windows/start_type_lock.rs"]
mod start_type_lock;
pub use start_type_lock::{Held, StartTypeLock, BOUNDARY_NAME, MUTEX_LEAF, REQUIRED_SID};
#[path = "windows/repair_session.rs"]
mod repair_session;
use repair_session::{RepairSession, ENABLE_ACCESS, READ_ACCESS, REPAIR_ACCESS};
#[path = "windows/status_session.rs"]
mod status_session;
use status_session::StatusSession;
#[path = "windows/autostart_entries.rs"]
mod autostart_entries;
pub use autostart_entries::{
    remove_autostart_entries, ListCut, Missed, RemoveError, Summary, RUN_KEY, STARTUP_APPROVED_RUN_KEY,
};
#[path = "windows/image_processes.rs"]
mod image_processes;
#[path = "windows/leftovers.rs"]
mod leftovers;
pub use crate::exit_limit::EXIT_LIMIT;
pub use image_processes::{end_processes_running, EndFailure, EndProcessesError, EndReport, ProcessFailure};
pub use leftovers::LeftoverFailure;
#[path = "windows/process_access.rs"]
pub mod process_access;
#[path = "windows/process_exit.rs"]
mod process_exit;
#[path = "windows/registration.rs"]
pub mod registration;
#[path = "windows/service_access.rs"]
mod service_access;
pub use service_access::let_the_group_start_the_service;
#[path = "windows/service_processes.rs"]
mod service_processes;
pub use service_processes::scan_service_processes;
#[path = "windows/service_sid.rs"]
mod service_sid;
#[path = "windows/token.rs"]
pub mod token;
pub use service_sid::{ServiceSid, SidRepair, SidRepairOutcome};

// Constants ===========================================================================================================

pub const SERVICE_NAME: &str = "HoleBridge";
pub const SERVICE_DISPLAY_NAME: &str = "Hole Bridge";
pub const SERVICE_DESCRIPTION: &str = "Transparent proxy bridge for the Hole application";
/// The exit code of a service that an update restarts. The update's own process starts it again, whatever the code.
pub const CUTOVER_EXIT_CODE: i32 = 0;

// Service entry =======================================================================================================

/// Socket path override set by the CLI before service dispatch.
static SOCKET_PATH_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();
/// State directory override set by the CLI before service dispatch.
static STATE_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();
/// Log directory override set by the CLI before service dispatch.
/// Used by diagnostic artefacts to land alongside `bridge.log` in the
/// same directory.
static LOG_DIR_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();
/// The build's version, set by [`run`] before service dispatch. The
/// `bind` runs inside `service_main` (a SCM callback with no access to
/// `run`'s args), so the version is threaded through this static.
static VERSION: OnceLock<String> = OnceLock::new();
/// What [`run`] was told of the service's folders, for `service_main` to take.
static FOLDERS: Mutex<Option<OuterFolders>> = Mutex::new(None);

/// Where the service finds its plugins: beside the installed bridge executable, where the installer put them.
pub fn service_plugin_source() -> crate::proxy::PluginSource {
    crate::proxy::PluginSource::InstallDir {
        exe: crate::proxy::BridgeExe::Running,
    }
}

/// Where a foreground bridge started with `--plugin-dir DIR` finds its plugins: `DIR`, read and never written. An
/// error unless `DIR` names a directory.
pub fn explicit_plugin_source(dir: std::path::PathBuf) -> std::io::Result<crate::proxy::PluginSource> {
    Ok(crate::proxy::PluginSource::Explicit {
        dir: crate::proxy::plugin_source::absolute_plugin_dir(dir)?,
    })
}

/// Opens this service process and its children to administrators for a
/// retirement. A failure is logged and never stops the start: a bridge that will
/// not start for it locks the user out.
pub fn open_service_process_to_administrators() {
    report_administrators_grant(process_access::grant_administrators_retirement_access());
}

fn report_administrators_grant(grant: std::io::Result<()>) {
    if let Err(e) = grant {
        error!(
            error = &e as &dyn std::error::Error,
            "could not open the service process to administrators; a caller without SeDebugPrivilege cannot retire it"
        );
    }
}

/// Lets every account see whether this process runs. A failure is logged and never stops the start: without the grant,
/// an account without access to Hole sees no state of it.
fn show_service_process_to_users() {
    if let Err(e) = process_access::grant_users_liveness_access() {
        error!(
            error = &e as &dyn std::error::Error,
            "could not let other accounts see whether the service runs; they cannot tell that its public status is current"
        );
    }
}

/// Run as a Windows Service (called by the service control manager).
///
/// `folders` is what is known of the service's own folders by now. A failure there ends the service as any failed start
/// does, once the service control manager has it.
pub fn run(
    socket_path: &Path,
    state_dir: &Path,
    log_dir: &Path,
    version: &str,
    folders: OuterFolders,
) -> std::io::Result<()> {
    open_service_process_to_administrators();
    show_service_process_to_users();
    let default = hole_common::protocol::default_bridge_socket_path();
    if socket_path != default {
        SOCKET_PATH_OVERRIDE.set(socket_path.to_owned()).ok();
    }
    STATE_DIR_OVERRIDE.set(state_dir.to_owned()).ok();
    LOG_DIR_OVERRIDE.set(log_dir.to_owned()).ok();
    VERSION.set(version.to_owned()).ok();
    *FOLDERS.lock().unwrap() = Some(folders);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| scm_failure(ScmCall::StartServiceCtrlDispatcher, e))
}

/// `error`, which a `windows_service` call returned, as `call`'s typed failure.
/// `windows_service::Error::Winapi` displays only as "IO error in winapi call",
/// keeping the OS error as its source, so a failure that reaches a log through
/// `{e}` loses both the call and the Win32 code unless it is re-typed here.
fn scm_failure(call: ScmCall, error: windows_service::Error) -> std::io::Error {
    match error {
        windows_service::Error::Winapi(os) => call.failed_with(&os),
        other => std::io::Error::other(format!("{} failed: {other}", call.name())),
    }
}

windows_service::define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        service::log_failure("service failed", &*e);
    }
}

/// What [`register_stop_handler`] registered.
pub struct RegisteredStop<F> {
    pub status_handle: StatusHandle,
    pub progress: std::sync::Arc<StopProgress<F>>,
}

/// Register the control handler of a `HoleBridge` service process and return
/// its status handle with the shared stop progress. A Stop or Shutdown reports
/// StopPending through `send` first, so the SCM stops seeing `Running` the
/// moment the Stop lands whatever the main task is still awaiting, then
/// signals `shutdown_tx`. `observe` sees every control before it is handled;
/// it runs on the SCM's handler thread outside the panic catch, so it must
/// return promptly and must not panic. A second call in one process is an
/// `AlreadyExists` error (see `service_ctrl::register`).
///
/// `StopPending` is reported from the handler (an SCM thread) as well as from
/// the main task, so the progress is shared and the status handle, which only
/// exists once `register` returns, is filled in afterwards. The SCM delivers no
/// Stop before `Running`, which the caller reports after this returns.
///
/// Shared with the `test_service` helper, so the privileged tests run this
/// wiring.
pub fn register_stop_handler<S>(
    shutdown_tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    send: S,
    observe: impl Fn(Control) + Send + Sync + 'static,
) -> std::io::Result<RegisteredStop<impl Fn(StopPhase) -> std::io::Result<()>>>
where
    S: Fn(&StatusHandle, StopPhase) -> std::io::Result<()> + Send + Sync + 'static,
{
    let status_cell: std::sync::Arc<OnceLock<StatusHandle>> = std::sync::Arc::new(OnceLock::new());
    let stop = std::sync::Arc::new(StopProgress::new(service_stop::scm_reporter(
        std::sync::Arc::clone(&status_cell),
        send,
    )));

    let handler_stop = std::sync::Arc::clone(&stop);
    let event_handler = move |control: Control| -> ControlResult {
        observe(control);
        control.handle(|| service_stop::stop_control(&handler_stop, &shutdown_tx))
    };

    let status_handle = service_ctrl::register(SERVICE_NAME, event_handler)?;
    let _ = status_cell.set(status_handle);
    Ok(RegisteredStop {
        status_handle,
        progress: stop,
    })
}

/// Report `phase` to the SCM as StopPending: the bridge's `send` for
/// [`register_stop_handler`].
pub fn report_stop_pending(handle: &StatusHandle, phase: StopPhase) -> std::io::Result<()> {
    handle.set_service_status(&stop_pending_status(phase))
}

fn run_service() -> Result<(), Box<dyn std::error::Error>> {
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown_tx = std::sync::Mutex::new(Some(shutdown_tx));

    let RegisteredStop {
        status_handle,
        progress: stop,
    } = register_stop_handler(shutdown_tx, report_stop_pending, |_| {})?;

    // Report StartPending, NOT Running: the cutover child exits on the SCM
    // `Running` edge, so `Running` is deferred until after the socket binds AND
    // the marker is swept (`sweep_marker_then_ready`) — so a healthy update never
    // presents "marker present + dead driver". No controls accepted while starting.
    status_handle.set_service_status(&ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    })?;

    info!("Windows service starting");

    let folders = FOLDERS
        .lock()
        .unwrap()
        .take()
        .expect("`run` sets it before the service starts");
    // Build and run the tokio runtime
    let rt = crate::boot::runtime()?;
    // `StatusHandle` is Copy (a raw SCM handle wrapper); capture it for the
    // deferred `Running` report inside the async block.
    let status_handle_ready = status_handle;
    let stop_progress = std::sync::Arc::clone(&stop);
    let run_result: Result<(), Box<dyn std::error::Error>> = rt.block_on(async move {
        // Nothing is opened in a folder that is not right, so the exit code is all that is said.
        let folders = folders.root_usable()?;
        let state_dir = STATE_DIR_OVERRIDE
            .get()
            .cloned()
            .unwrap_or_else(hole_common::paths::default_state_dir);
        let log_dir = LOG_DIR_OVERRIDE.get().cloned().unwrap_or_else(service_log_dir);

        let proxy = std::sync::Arc::new(tokio::sync::Mutex::new(
            crate::proxy_manager::ProxyManager::new(
                crate::proxy::ShadowsocksProxy::new(),
                // No owner: the service daemon runs as SYSTEM and its dirs are SYSTEM-owned by design.
                tun_engine::routing::SystemRouting::new(state_dir.clone(), None, crate::boot_session::this_boot()),
                crate::dispatcher::SystemTun,
                crate::own_group::OwnGroup::unneeded(),
            )
            .with_plugin_source(service_plugin_source()),
        ));
        let proxy_shutdown = std::sync::Arc::clone(&proxy);

        let socket_path = SOCKET_PATH_OVERRIDE
            .get()
            .cloned()
            .unwrap_or_else(hole_common::protocol::default_bridge_socket_path);
        // Root cancellation token for the SCM service; the server's starts
        // descend from it through the lifecycle. The `shutdown_rx` oneshot the
        // control handler signals feeds it: the startup forwards the Stop to it
        // before reconciling, so an SCM Stop arriving mid-boot abandons the
        // auto-connect rather than racing it.
        #[allow(clippy::disallowed_methods)]
        // Service entry point — see clippy.toml's CancellationToken::new list.
        let shutdown = tokio_util::sync::CancellationToken::new();
        let boot = std::sync::Arc::new(ServiceBootSession::installed());
        let lifecycle = crate::lifecycle::Lifecycle::new(shutdown.clone(), boot);

        // The bind keeps no second bridge out: it takes the path over. The
        // liveness lock below does, before any recovery.
        // Route recovery is offloaded via spawn_blocking so a hung system
        // call cannot wedge the runtime while the IPC socket is bound but
        // not yet serving.
        // Only the dispatcher `run` starts gets here.
        let version = VERSION
            .get()
            .expect("`run` sets the version before it starts the dispatcher");
        let server = crate::ipc::IpcServer::bind_with_log_dir(
            &socket_path,
            proxy,
            version,
            log_dir.clone(),
            lifecycle,
            Some(crate::cutover::extract::ServiceFolder::system()),
        )?;

        // Held for this bridge's entire run — see crate::liveness's module
        // doc and foreground.rs's identical acquisition.
        let (lock, status_folder) = folders
            .enter_state(&state_dir, &server)
            .await
            .map_err(|e| e as Box<dyn std::error::Error>)?;
        let state_folder = crate::boot::open_state_folder(&proxy_shutdown, lock).await?;
        let status =
            status_folder.map(|folder| server.publish_status(&state_folder, StatusWriter::of_the_service(folder)));
        // Socket is bound: sweep the marker, then report Running (see sweep_marker_then_ready).
        //
        // Running says that the socket's access list is final: the bind above has set it. Whoever is refused by a bridge
        // that the SCM calls RUNNING is not admitted, and a client relies on that.
        sweep_marker_then_ready(&log_dir, || {
            status_handle_ready.set_service_status(&ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Running,
                controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::ZERO,
                process_id: None,
            })
        })?;
        info!("Windows service started");
        let mut startup = ServiceStartup {
            log_dir,
            proxy: std::sync::Arc::clone(&proxy_shutdown),
            shutdown: shutdown.clone(),
            stop_progress: std::sync::Arc::clone(&stop_progress),
            shutdown_rx: Some(shutdown_rx),
            etw_guard: None,
            server: Some(server),
        };
        // Returns once the connection tasks and the detached work are gone. The startup's own handle on the proxy
        // manager goes with it here, so the last one is dropped in `DropResources`.
        registration::run_startup_steps(&mut startup).await;
        let etw_guard = startup.etw_guard.take();
        drop(startup);
        service_stop::tear_down_service(
            &stop_progress,
            proxy_shutdown,
            etw_guard,
            crate::status_publisher::end(status),
            (state_folder, shutdown),
        )
        .await;

        Ok(())
    });

    if let Err(e) = &run_result {
        service::log_failure("bridge runtime error", &**e);
    }

    // Dropping the runtime joins blocking tasks, so `Stopped` follows it. Report
    // stopped even on error; non-zero exit code if the runtime failed.
    let exit_code = match &run_result {
        Ok(()) => 0,
        Err(e) => exit_code_of(&**e),
    };
    service_stop::finish_stop(
        &stop,
        || drop(rt),
        || status_handle.set_service_status(&stopped_status(exit_code)),
    );

    run_result
}

/// The startup steps of the real service, its serving among them, taken in the order
/// [`registration::run_startup_steps`] gives.
struct ServiceStartup<F> {
    log_dir: PathBuf,
    proxy: std::sync::Arc<tokio::sync::Mutex<crate::proxy_manager::ProxyManager>>,
    shutdown: tokio_util::sync::CancellationToken,
    stop_progress: std::sync::Arc<StopProgress<F>>,
    /// Taken by [`forward_shutdown`](registration::StartupSteps::forward_shutdown),
    /// which runs once.
    shutdown_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    /// Set by [`start_etw`](registration::StartupSteps::start_etw), and held for the service's run lifetime. Its Drop may
    /// abandon rather than join its processing thread if reclaim can't be confirmed (see `EtwGuard`'s "Drain on Drop").
    etw_guard: Option<crate::diagnostics::etw::EtwGuard>,
    /// Taken by [`boot_and_serve`](registration::StartupSteps::boot_and_serve), which runs once.
    server: Option<crate::ipc::IpcServer>,
}

impl<F> registration::StartupSteps for ServiceStartup<F>
where
    F: Fn(StopPhase) -> std::io::Result<()> + Send + Sync + 'static,
{
    async fn repairs(&mut self) {
        // A failure never stops this start (see `run_startup_repairs`).
        if let Err(e) = tokio::task::spawn_blocking(registration::run_startup_repairs).await {
            warn!(error = &e as &dyn std::error::Error, "startup repairs task panicked");
        }
    }

    async fn recover_dns(&mut self) {
        // DNS recovery runs first of the state recoveries; see crate::dns::recovery
        // docs for ordering.
        use tun_engine::routing::Routing;
        let state_dir = self.proxy.lock().await.routing_handle().state_dir().to_path_buf();
        if let Err(e) = tokio::task::spawn_blocking(move || crate::dns::recovery::recover_dns_config(&state_dir)).await
        {
            tracing::warn!(error = &e as &dyn std::error::Error, "recover_dns_config task panicked");
        }
    }

    fn forward_shutdown(&mut self) {
        let shutdown_rx = self
            .shutdown_rx
            .take()
            .expect("the startup forwards the Stop once, so the receiver is still here");
        let shutdown = self.shutdown.clone();
        let stop_progress = std::sync::Arc::clone(&self.stop_progress);
        tokio::spawn(async move {
            service_stop::forward_stop(&stop_progress, shutdown_rx, || shutdown.cancel()).await;
        });
    }

    async fn sweep_crash_markers(&mut self) {
        // Native-crash observability: sweep crash markers left by a
        // previously-crashed service bridge. Markers land in the service log dir
        // (C:\ProgramData\hole\logs), NOT state_dir.
        let log_dir = self.log_dir.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || tombstone::sweep(&log_dir)).await {
            tracing::warn!(error = &e as &dyn std::error::Error, "crash sweep task panicked");
        }
    }

    async fn sweep_old_binaries(&mut self) {
        // Sweep `hole.exe.old-*` left by a prior cutover swap's best-effort delete
        // (it fails while an old process still maps the renamed inode).
        if let Err(e) = tokio::task::spawn_blocking(sweep_old_binaries_in_install_dir).await {
            tracing::warn!(error = &e as &dyn std::error::Error, "old-binary sweep task panicked");
        }
    }

    fn start_etw(&mut self) {
        match crate::diagnostics::etw::start_consumer() {
            Ok(guard) => self.etw_guard = Some(guard),
            Err(e) => {
                tracing::error!(error = &e as &dyn std::error::Error, "etw consumer failed to start");
            }
        }
    }

    async fn boot_and_serve(&mut self) {
        use tun_engine::routing::Routing;
        let server = self
            .server
            .take()
            .expect("the startup serves once, so the server is still here");
        let state_dir = self.proxy.lock().await.routing_handle().state_dir().to_path_buf();
        let left_plugins = crate::boot::end_left_plugins(&state_dir).await;
        let lifecycle = server.lifecycle.clone();
        let serve =
            crate::foreground::serve_until_shutdown(server, &self.shutdown, &self.proxy, &self.log_dir, |phase| {
                self.stop_progress.enter(phase)
            });
        crate::boot::recover_then_reconcile(&self.proxy, &lifecycle, left_plugins, serve).await;
    }
}

/// The `StopPending` status reported while `phase` is in progress.
fn stop_pending_status(phase: StopPhase) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: phase.checkpoint(),
        wait_hint: phase.wait_hint(),
        process_id: None,
    }
}

/// The exit code of a service that `error` ended: the system's error, where a folder of the service's could not be
/// repaired and the system said why; 1 for everything else.
fn exit_code_of(error: &(dyn std::error::Error + 'static)) -> u32 {
    util::error::find::<ServiceFolderError>(error)
        .and_then(ServiceFolderError::os_error)
        .filter(|code| *code != 0)
        .unwrap_or(1)
}

/// The terminal `Stopped` status.
fn stopped_status(exit_code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    }
}

/// Clear a stale update-in-progress marker on the new bridge's post-bind sweep.
/// The marker's presence is co-extensive with "a cutover during which no bridge
/// answered"; once this bridge binds, the cutover is done. Remove-by-path so a
/// from->to schema bump across the cutover cannot strand it.
pub(crate) fn sweep_marker(log_dir: &Path) {
    if let Err(e) = hole_common::update_marker::clear(log_dir) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "failed to clear update-in-progress marker"
        );
    }
}

/// Sweep the completed cutover's marker, verify it is gone, THEN report `Running`
/// so the cutover child (which exits on the `Running` edge) exits only after the
/// marker is gone. A healthy update therefore never presents "marker present plus
/// driver dead": before this the child is alive (the GUI's
/// `CutoverDecision::Mask`, in `crates/hole/src/state.rs`), after it the marker
/// is already swept (`CutoverDecision::PassThrough`).
///
/// The `read().is_some()` re-check guards the reachable case of an external
/// process holding the marker open without `FILE_SHARE_DELETE`: reporting
/// `Running` with a stale marker would false-fail the healthy update, so the start
/// fails instead (SCM restarts and retries the sweep).
fn sweep_marker_then_ready<R: FnOnce() -> std::io::Result<()>>(
    log_dir: &Path,
    report_running: R,
) -> std::io::Result<()> {
    sweep_marker_then_ready_with(|| sweep_marker(log_dir), log_dir, report_running)
}

/// [`sweep_marker_then_ready`] with the sweep injected so the marker-survives-sweep
/// branch is unit-testable (a no-op sweep leaves the marker present).
fn sweep_marker_then_ready_with<S: FnOnce(), R: FnOnce() -> std::io::Result<()>>(
    sweep: S,
    log_dir: &Path,
    report_running: R,
) -> std::io::Result<()> {
    sweep();
    if hole_common::update_marker::is_present(log_dir) {
        return Err(std::io::Error::other(
            "cutover marker still present after sweep; refusing to report Running",
        ));
    }
    report_running()
}

/// The live binary: the sweep removes its rename-away leftovers, and the uninstall ends the processes named after it.
pub(crate) const LIVE_BINARY: &str = "hole.exe";

/// Sweep `hole.exe.old-*` leftovers from the install dir. The cutover swap renames
/// the live binary aside and tries a best-effort delete, which fails while an old
/// GUI/bridge still maps the inode; the next bridge start (once nothing maps it)
/// removes the survivors. No delete cap — the set is bounded by the number of
/// past updates. Returns what could not be read or removed, other than a leftover a
/// process still runs, or the failure to open the folder.
pub(crate) fn sweep_old_binaries(install_dir: &Path) -> std::io::Result<Vec<LeftoverFailure>> {
    Ok(sweep_old_binaries_in(&util::dir::Dir::open(install_dir, false, None)?))
}

/// [`sweep_old_binaries`] in `folder`, listed and removed from through its one handle.
fn sweep_old_binaries_in(folder: &util::dir::Dir) -> Vec<LeftoverFailure> {
    let old = match folder.reader() {
        Ok(reader) => leftovers::leftovers_in(&reader, std::ffi::OsStr::new(LIVE_BINARY)),
        Err(error) => leftovers::Leftovers::unlisted(error),
    };
    let mut failures = old.failures;
    for file in old.names {
        if let Err(error) = folder.unlink(&file) {
            failures.extend(removal_failure(file, error));
        }
    }
    failures
}

/// The failure that `error` is, the answer to the removal of the leftover `file`. None if the leftover is gone or going, or
/// if a process still runs it: a later start sweeps it then.
fn removal_failure(file: std::ffi::OsString, error: std::io::Error) -> Option<LeftoverFailure> {
    if error.kind() == std::io::ErrorKind::NotFound || util::dir::is_deleted(&error) {
        tracing::debug!(
            error = &error as &dyn std::error::Error,
            ?file,
            "old-binary sweep: already gone"
        );
        return None;
    }
    // The Win32 code of this status is a denied delete's too.
    if util::dir::nt_status(&error) == Some(STATUS_CANNOT_DELETE) {
        tracing::debug!(
            error = &error as &dyn std::error::Error,
            ?file,
            "old-binary sweep: still mapped, deferring"
        );
        return None;
    }
    Some(LeftoverFailure::Remove { file, error })
}

/// Resolve the install dir from `current_exe`, sweep its `hole.exe.old-*`
/// leftovers and log what the sweep could not do.
fn sweep_old_binaries_in_install_dir() {
    let Some(install_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    else {
        tracing::warn!("old-binary sweep: could not resolve install dir from current_exe");
        return;
    };
    match sweep_old_binaries(&install_dir) {
        Ok(failures) => {
            for failure in &failures {
                tracing::warn!(error = failure as &dyn std::error::Error, dir = %install_dir.display(), "old-binary sweep: skipped what could not be read or removed");
            }
        }
        Err(error) => {
            tracing::warn!(error = &error as &dyn std::error::Error, dir = %install_dir.display(), "old-binary sweep: the install dir could not be opened")
        }
    }
}

// Install/uninstall ===================================================================================================

/// System log directory for the Windows service (`C:\ProgramData\hole\logs`),
/// from the one cross-privilege resolver the GUI also reads.
fn service_log_dir() -> PathBuf {
    hole_common::update_marker::service_log_dir()
}

/// Install the bridge as a Windows Service.
///
/// The service is registered to run
/// `<binary_path> bridge run --service --log-dir <log> --state-dir <state>`
/// with auto-start, then `apply_failure_actions` writes the restart-on-failure
/// SCM config directly on the just-created handle. That write is best-effort
/// (warn-and-continue): a SCM hiccup must not fail the install itself.
/// [`ensure_failure_actions`] is the path that re-opens the service and
/// propagates errors; the cutover child uses it, which also brings an install
/// base that predates this config up to date. `install` does not call it: its
/// errors would fail the install.
pub fn install(binary_path: &Path) -> std::io::Result<()> {
    let target = open_install_target(binary_path)?;
    install_as(InstallStart::Automatic, target, false, &|notice| {
        unreachable!("only a reinstall tells anything: {notice:?}")
    })
}

/// What [`install_as`] registers.
pub struct InstallTarget {
    binary: PathBuf,
}

/// The service runs the installed program where it is, so there is nothing to read or check.
pub fn open_install_target(source_binary: &Path) -> std::io::Result<InstallTarget> {
    Ok(InstallTarget {
        binary: source_binary.to_path_buf(),
    })
}

/// [`install`] with the start type the service is registered with. `reinstall`: a service is there, which was stopped, and
/// is replaced. The install is recorded as a command in the new service's key.
pub fn install_as(
    start: InstallStart,
    target: InstallTarget,
    reinstall: bool,
    tell: &dyn Fn(InstallNotice),
) -> std::io::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| scm_failure(ScmCall::OpenScManager, e))?;

    let log_dir = service_log_dir();
    let state_dir = crate::cutover::service_state_dir();

    let service_info = service_info(&target.binary, start, log_dir, state_dir);

    // Re-entrant: the elevated install holds it already, and this hold then
    // ends nothing. Held here too, a lone `install` marks and ends its change.
    let held = hold_start_type()?;
    let mut steps = NewService {
        manager: &manager,
        info: &service_info,
        held: &held,
    };
    registration::install_service(&mut steps, reinstall, tell)?;
    info!("Windows service installed");
    Ok(())
}

/// What `install` registers: the bridge as `LocalSystem`, running
/// `<binary_path> bridge run --service --log-dir <log> --state-dir <state>`.
fn service_info(binary_path: &Path, start: InstallStart, log_dir: PathBuf, state_dir: PathBuf) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: match start {
            InstallStart::Automatic => ServiceStartType::AutoStart,
            InstallStart::LeaveDisabled => ServiceStartType::Disabled,
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: binary_path.to_path_buf(),
        launch_arguments: vec![
            "bridge".into(),
            "run".into(),
            "--service".into(),
            "--log-dir".into(),
            log_dir.into_os_string(),
            "--state-dir".into(),
            state_dir.into_os_string(),
            "--chown-dirs".into(),
        ],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    }
}

/// The steps of [`install`] against the SCM.
struct NewService<'a> {
    manager: &'a ServiceManager,
    info: &'a ServiceInfo,
    /// The hold of the change this install is part of.
    held: &'a Held,
}

impl registration::NewServiceSteps for NewService<'_> {
    type Service = windows_service::service::Service;

    fn deregister(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        uninstall()
    }

    fn create(&mut self) -> std::io::Result<Self::Service> {
        self.manager
            .create_service(self.info, registration::CONFIGURE_ACCESS | FAILURE_ACTIONS_ACCESS)
            .map_err(|e| scm_failure(ScmCall::CreateService, e))
    }

    /// The registration made a key with no change mark: it is marked before any
    /// other step, so a status read between here and the end of the change sees
    /// one in progress.
    fn registered(&mut self) {
        self.held.mark_again();
    }

    /// The description and the service SID type (what lets an uninstall tell the
    /// service's process from a stranger that reuses its id) are required: their
    /// failure fails the install.
    fn configure(&mut self, service: &Self::Service) -> std::io::Result<()> {
        registration::configure_new_service(service)
    }

    fn note_command(&mut self) -> std::io::Result<()> {
        let boot = ServiceBootSession::installed();
        boot.note_command();
        boot.record_command()
    }

    fn failure_actions(&mut self, service: &Self::Service) -> std::io::Result<()> {
        apply_failure_actions(service)
    }
}

/// Restart-on-failure SCM actions. Fires on a crash / non-zero exit, not a
/// graceful `Stopped(0)`. `reset_period` is finite so a run of crashes keeps
/// restarting: the failure counter resets after that period without a failure.
fn restart_failure_actions() -> ServiceFailureActions {
    ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(std::time::Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: std::time::Duration::from_secs(1),
        }]),
    }
}

/// The rights a handle needs for [`apply_failure_actions`]: `CHANGE_CONFIG` for
/// `ChangeServiceConfig2W`, and `START` because the actions include a restart
/// ([`ChangeServiceConfig2W`, `SERVICE_CONFIG_FAILURE_ACTIONS`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfig2w)):
/// "If the service controller handles the SC_ACTION_RESTART action, hService
/// must have the SERVICE_START access right."
const FAILURE_ACTIONS_ACCESS: ServiceAccess = ServiceAccess::CHANGE_CONFIG.union(ServiceAccess::START);

/// Write the restart-on-failure SCM config to an open `HoleBridge` handle (needs
/// [`FAILURE_ACTIONS_ACCESS`]): the `Restart` action plus the non-crash-failures flag (so a
/// graceful `Stopped(1)` from a failed bind is restarted too, while a clean
/// `Stopped(0)` user/cutover stop is not).
fn apply_failure_actions(service: &windows_service::service::Service) -> std::io::Result<()> {
    service
        .update_failure_actions(restart_failure_actions())
        .and_then(|()| service.set_failure_actions_on_non_crash_failures(true))
        .map_err(|e| scm_failure(ScmCall::ChangeServiceConfig2, e))
}

/// Open the installed `HoleBridge` service and apply the restart-on-failure
/// config. Idempotent (a re-apply re-writes the same config). Called by the
/// cutover child so an install base predating this config is brought up to date
/// as part of the update itself. Under the start-type lock: a retirement in
/// progress has turned them off, and this would turn them back on under it.
pub fn ensure_failure_actions() -> std::io::Result<()> {
    let _held = StartTypeLock::machine_wide().acquire()?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_failure(ScmCall::OpenScManager, e))?;
    let service = manager
        .open_service(SERVICE_NAME, FAILURE_ACTIONS_ACCESS)
        .map_err(|e| scm_failure(ScmCall::OpenService, e))?;
    apply_failure_actions(&service)
}

/// Takes the start-type lock for a change that spans several of this module's
/// calls (the elevated install: it reads the start type, retires, registers,
/// repairs and starts). The calls each take the lock themselves; this thread
/// already owns it, so they proceed, and no other thread's retirement, repair
/// or enable runs between them. Hold it on the thread that runs the calls: a
/// mutex belongs to its thread, and a call from another one would wait on this
/// one for good.
pub fn hold_start_type() -> std::io::Result<Held> {
    hold_start_type_noting(&StartTypeLock::machine_wide(), start_type_lock::log_wait)
}

/// [`hold_start_type`] for the process that must never wait: the cutover child
/// carries the service's SID, and a change holding the lock waits for it.
/// `None`: another thread holds the lock.
pub fn try_hold_start_type() -> std::io::Result<Option<Held>> {
    StartTypeLock::machine_wide().try_acquire()
}

/// [`hold_start_type`] over `lock`, calling `on_busy` if another holds it.
fn hold_start_type_noting(lock: &StartTypeLock, on_busy: impl FnOnce()) -> std::io::Result<Held> {
    lock.acquire_noting_wait(on_busy)
}

/// Stop and uninstall the bridge Windows Service.
///
/// The stop is FATAL here, not best-effort. `DeleteService` against a
/// still-running service *succeeds*: it only marks the entry for deletion, and
/// the service keeps running until stopped. The registration is the handle a
/// later attempt has, so keeping it over a failed stop is what makes the
/// uninstall retryable instead of terminal.
///
/// The stop, the delete and the check after it are one SCM session
/// ([`retire`](crate::service_scm::retire::retire)) under the start-type lock
/// ([`StartTypeLock`]), because the service carries restart-on-failure: a
/// service the SCM is about to restart reads STOPPED, so a decision from a state
/// read before an act can be overtaken by the SCM. A service already marked for
/// deletion still opens, and is stopped through its handle.
pub fn uninstall() -> Result<(), Box<dyn std::error::Error>> {
    if retire_service(Disposition::Deregister)? {
        info!("Windows service uninstalled");
    }
    // A killed service leaves its public status key, which otherwise stays until the computer restarts.
    if let Err(e) = crate::public_status::remove_installed() {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "the key of the public status could not be removed"
        );
    }
    Ok(())
}

/// Stop the bridge service *without* deregistering it, tolerating a host where
/// SCM has nothing to stop.
///
/// The uninstall orchestration calls this unconditionally, before it consults
/// any registration record: whether a bridge is running and whether SCM still
/// has a row for it are independent facts, and the fail-closed covers are held
/// by the live process, not by the row. See `setup::uninstall_bridge_with`.
///
/// An absent entry (never registered) is `Ok`: there is nothing here to fail
/// over. A service marked for deletion by a prior `DeleteService` still opens,
/// so it is stopped like any other; with nothing to wait on it is looked at
/// again, paced, until a look reads STOPPED or every process it showed has
/// exited. The cover release that follows carries the real guarantee: it holds
/// the bridge's own liveness lock and refuses outright if a bridge is still
/// alive.
pub fn ensure_stopped() -> Result<(), Box<dyn std::error::Error>> {
    retire_service(Disposition::StopOnly).map(|_| ())
}

/// [`retire_over`] on a fresh session. `Ok(false)` when the SCM has no entry to
/// act on, after waiting out any process of it that outlived the entry;
/// `Ok(true)` when the retirement ran.
fn retire_service(disposition: Disposition) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(retire_over(RetireSession::open()?, disposition)?)
}

/// Whether an `open_service` failure means the entry does not exist.
fn open_error_is_absent(e: &windows_service::Error) -> bool {
    let windows_service::Error::Winapi(io) = e else {
        return false;
    };
    io.raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .and_then(ServiceGone::of_code)
        .is_some_and(ServiceGone::is_absent_at_open)
}

/// Puts the service's start type right before an elevated path starts it, and
/// says what it found ([`repair::repair`]): the Disabled start type an
/// interrupted uninstall left is reset to automatic and the record cleared; a
/// Disabled start type with no record is an administrator's and is left, and
/// the caller does not start the service. With no service registered there is
/// nothing to repair: the record lived in the service's key. Waits for the
/// start-type lock, so it never repairs a retirement that is still running.
pub fn repair_interrupted_change() -> std::io::Result<RepairStep> {
    let Some(mut session) = RepairSession::open(REPAIR_ACCESS)? else {
        return Ok(RepairStep::Nothing);
    };
    let step = repair::repair(&mut session).map_err(std::io::Error::other)?;
    match step {
        RepairStep::Nothing => {}
        RepairStep::ClearRecordOnly => {
            info!("swept a record that an uninstall disabled a service that is not disabled")
        }
        RepairStep::ResetThenClear => {
            info!("an interrupted uninstall had left the service disabled; set it to automatic")
        }
        RepairStep::LeaveDisabled => info!("the service is disabled on this computer, and is left disabled"),
    }
    Ok(step)
}

/// Who disabled the service, if it is disabled, for an elevated caller: an
/// unreadable start type is its error, because the caller acts on it.
/// A record that cannot be read counts as present. Waits for the start-type
/// lock, so the answer is never a retirement's half-done state.
pub fn disabled_by() -> std::io::Result<Option<DisabledBy>> {
    let Some(mut session) = RepairSession::open(READ_ACCESS)? else {
        return Ok(None);
    };
    let step = repair::observe(&mut session).map_err(|e| std::io::Error::other(repair::RepairError::StartType(e)))?;
    Ok(step.disabled_by())
}

/// [`disabled_by`] for the GUI's status, which runs unprivileged. It never
/// touches the start-type lock: a record whose writer is still running, or a
/// change mark whose holder is, means a retirement, repair, enable or install
/// is changing the start type, and the answer is [`DisabledState::InChange`],
/// neither of the two it would give. A service the SCM has no entry for is not
/// disabled; one it cannot open or read is an error.
pub fn disabled_state() -> std::io::Result<DisabledState> {
    match StatusSession::open()? {
        Some(mut session) => repair::display(&mut session),
        None => Ok(DisabledState::NotDisabled),
    }
}

/// Sets the service's start type to automatic, clears the record, and starts
/// it: the administrator's explicit request to undo a disable, whoever made
/// it. A service already running is success. Holds the start-type lock from
/// the first write to the start.
pub fn enable() -> std::io::Result<()> {
    let Some(mut session) = RepairSession::open(ENABLE_ACCESS)? else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the Hole service is not installed",
        ));
    };
    repair::enable(&mut session).map_err(std::io::Error::other)?;
    session.start()?;
    info!("Windows service enabled and started");
    Ok(())
}

// Start/stop ==========================================================================================================

/// Start the Windows Service via SCM.
pub fn start() -> std::io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_failure(ScmCall::OpenScManager, e))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::START)
        .map_err(|e| scm_failure(ScmCall::OpenService, e))?;
    service
        .start::<&str>(&[])
        .map_err(|e| scm_failure(ScmCall::StartService, e))?;
    info!("Windows service started");
    Ok(())
}

// Query ===============================================================================================================

/// Whether the SCM has the service registered.
pub fn is_installed() -> std::io::Result<bool> {
    Ok(open_for_query()?.is_some())
}

/// Whether anything is left for an uninstall to remove: the registration is all that is (the MSI owns the files). A
/// registration that cannot be looked up counts: the removal is attempted and says why it cannot.
pub fn has_anything_to_uninstall() -> bool {
    is_installed().unwrap_or(true)
}

/// Whether the service is registered and the SCM reports it running.
pub fn is_running() -> std::io::Result<bool> {
    Ok(service_activity()?.is_some_and(|(observed, _)| observed == Observed::Running))
}

/// What the service does, and its process if the SCM names one for certain. `None` when the SCM has no entry for it.
pub fn service_activity() -> std::io::Result<Option<(Observed, Option<u32>)>> {
    let Some(service) = open_for_query()? else {
        return Ok(None);
    };
    let status = service
        .query_status()
        .map_err(|e| scm_failure(ScmCall::QueryServiceStatusEx, e))?;
    let observed = match status.current_state {
        ServiceState::Running => Observed::Running,
        ServiceState::Stopped => Observed::Stopped,
        ServiceState::StartPending => Observed::StartPending,
        ServiceState::StopPending => Observed::StopPending,
        paused @ (ServiceState::ContinuePending | ServiceState::PausePending | ServiceState::Paused) => {
            return Err(std::io::Error::other(format!(
                "the SCM reports the state {paused:?}, and the service takes no pause"
            )));
        }
    };
    let pid = match observed.reported_pid() {
        ReportedPid::Valid => status.process_id,
        ReportedPid::MayBeInvalid => None,
        ReportedPid::Never => None,
    };
    Ok(Some((observed, pid)))
}

/// Whether a connect to the bridge's socket starts the service.
pub const A_CONNECT_STARTS_THE_SERVICE: bool = false;

/// Returns once the service is RUNNING, or STOPPED if it is not to be started: see [`run_via_notify`].
pub fn await_running(on_stopped: OnStopped) -> std::io::Result<()> {
    let mut scm = match on_stopped {
        OnStopped::Start => SystemScmActor::open(SERVICE_NAME),
        OnStopped::Return => SystemScmActor::open_to_wait(SERVICE_NAME),
    }?;
    run_via_notify(&mut scm, on_stopped)
}

/// The service opened to query its status, or `None` when the SCM has no entry for it.
fn open_for_query() -> std::io::Result<Option<windows_service::service::Service>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_failure(ScmCall::OpenScManager, e))?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(service) => Ok(Some(service)),
        Err(e) if open_error_is_absent(&e) => Ok(None),
        Err(e) => Err(scm_failure(ScmCall::OpenService, e)),
    }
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
#[path = "windows_tests.rs"]
mod windows_tests;
