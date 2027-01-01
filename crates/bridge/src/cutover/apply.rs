//! `POST /v1/update-apply` cutover orchestration helpers: the consent gate, the
//! single-occupancy guard, the macOS destination pre-flight, and the OS-specific
//! actor spawn. The handler in `ipc.rs` sequences them (409 guard → archive
//! name → consent → app_dest+volume pre-flight (macOS) → marker → stage_payload
//! → re-verify → extract → spawn) and owns the HTTP status mapping. The marker is claimed
//! before staging so only the marker-winner touches the shared private staging
//! dir; verify+extract then run against that private copy.

use std::path::{Path, PathBuf};

use hole_common::protocol::UpdateApplyRequest;
use hole_common::update_asset::UpdateAsset;

use crate::cutover::extract::ExtractedImages;
use crate::detached::DetachedWork;

/// What the bridge takes from an update request it accepts: the archive it installs, named by the request's
/// `asset_name`, and what it verifies and extracts that from. The request's `target_version` is not carried over.
pub(crate) struct AcceptedUpdate {
    pub asset: UpdateAsset,
    pub payload_path: PathBuf,
    pub sha256sums: String,
    pub sha256sums_minisig: String,
}

impl AcceptedUpdate {
    pub fn new(request: UpdateApplyRequest, asset: UpdateAsset) -> Self {
        Self {
            asset,
            payload_path: request.payload_path.into(),
            sha256sums: request.sha256sums,
            sha256sums_minisig: request.sha256sums_minisig,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConsentError {
    Required,
}

/// Lockdown-off updates require explicit consent (a brief leak is accepted only
/// with informed consent); lockdown-on does not (the standing cover holds the
/// gap). Fails closed: no consent under lockdown-off is refused.
pub fn consent_gate(lockdown_on: bool, consent: bool) -> Result<(), ConsentError> {
    if !lockdown_on && !consent {
        return Err(ConsentError::Required);
    }
    Ok(())
}

/// Single-occupancy: a present marker means a cutover is already in flight, so a
/// second apply is a 409.
pub fn cutover_in_progress(log_dir: &Path) -> bool {
    hole_common::update_marker::is_present(log_dir)
}

/// macOS pre-flight: validate the GUI-supplied `.app` swap target is a genuine
/// `com.hole.app` bundle AND its volume can atomically swap. Runs BEFORE the
/// marker so a bad target is a clean 400, never a claimed cutover. The validated
/// bundle path is returned for the actor. An absent `app_dest` on macOS is itself
/// a rejection (the GUI must supply its bundle hint).
#[cfg(target_os = "macos")]
pub fn preflight_app_dest(app_dest: Option<&Path>) -> std::io::Result<std::path::PathBuf> {
    use crate::platform::swap::{rename_swap_gate, volume_supports_rename_swap, RenameSwapSupport};

    let dest = app_dest.ok_or_else(|| {
        tracing::warn!("the update names no destination");
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "macOS update requires an app_dest swap target",
        )
    })?;
    crate::cutover::app_dest::validate_app_dest(dest)?;

    // Gate on the destination volume's atomic-swap capability. A probe ERROR is
    // not unsupport — proceed with a warning rather than brick a legit APFS
    // update (the swap itself fail-closes via rollback if truly unsupported).
    let probe = volume_supports_rename_swap(dest).unwrap_or(RenameSwapSupport::ProbeFailed);
    if matches!(probe, RenameSwapSupport::ProbeFailed) {
        tracing::warn!("RENAME_SWAP volume probe failed; proceeding (swap fail-closes on rollback)");
    }
    rename_swap_gate(probe).inspect_err(|e| {
        tracing::warn!(
            error = e as &dyn std::error::Error,
            "the update's destination cannot be swapped"
        );
    })?;
    Ok(dest.to_path_buf())
}

/// Kick off the cutover actor and return immediately, BEFORE any self-restart.
///
/// - Windows: spawn the DETACHED LocalSystem `hole bridge cutover` child SUSPENDED
///   (a service cannot SCM-restart itself), stamp its identity into `log_dir`'s
///   marker, then resume it; it outlives this process and drives stop → swap →
///   start. Returns once the child is running. `app_dest` is unused (the SCM
///   install dir is canonical); the marker is left for the next bridge's post-bind
///   sweep.
/// - macOS: build the inline actor and run it as a task of `detached`, so the
///   200 can flush before the actor SIGTERMs this very process. The shutdown that
///   follows waits for the task, as does one that comes first: the swap is made
///   whole before the process ends and the new bridge takes over.
///   `app_dest` is the bundle path already validated by `preflight_app_dest`;
///   `log_dir` is where the actor clears the marker on a pre-SIGTERM failure.
pub(crate) fn spawn_actor(
    staged: ExtractedImages,
    update: &AcceptedUpdate,
    app_dest: Option<&Path>,
    log_dir: &Path,
    detached: &DetachedWork,
) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        let _ = (app_dest, detached);
        // Spawn the detached child SUSPENDED, stamp the frozen child's identity
        // into the marker, then resume it — the marker names the driver before the
        // child can act. Any pre-resume failure kills the child (logged) and
        // returns Err so the caller clears the marker and returns 500; the child
        // never ran.
        let program = std::env::current_exe()?;
        let command = windows::cutover_command(&program, &staged.staging_dir, update);
        let mut child = windows::spawn_suspended(command)?;
        let pid = child.id();
        let record = windows::record_spawned_driver(log_dir, cosca::identity::ProcessId::of(pid));
        windows::record_resume_or_kill(&mut child, record, || windows::resume_main_thread(pid))?;
        // Dropping `child` closes our handle without killing the now-running process.
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        // Dropping `staged` removes the helper it staged.
        let Some(dest) = app_dest else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "macOS cutover requires a validated app_dest",
            ));
        };
        let _ = update;
        let os = macos::cutover_os(&staged, dest);
        macos::spawn_inline_task(os, staged.helper, log_dir.to_path_buf(), detached);
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (staged, update, app_dest, log_dir, detached);
        Err(std::io::Error::other("cutover unsupported on this platform"))
    }
}

/// Whether the detached child should request `CREATE_BREAKAWAY_FROM_JOB`. Only
/// when this process is in a job AND that job permits breakaway — requesting it
/// unconditionally fails the spawn (`ACCESS_DENIED`) when the job forbids it.
#[cfg(target_os = "windows")]
pub fn breakaway_decision(in_job: bool, job_permits_breakaway: bool) -> bool {
    in_job && job_permits_breakaway
}

#[cfg(target_os = "windows")]
mod windows {
    //! Suspended-child spawn (so the initiator can stamp the frozen child's
    //! identity into the marker before it can act), the conditional job-breakaway
    //! probe, and the ToolHelp thread-resume. Raw JobObject/ToolHelp FFI is
    //! sanctioned here by the bridge's OS-isolation contract.

    use std::os::windows::process::CommandExt;
    use std::path::Path;

    use windows::core::BOOL;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::{
        IsProcessInJob, JobObjectExtendedLimitInformation, QueryInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, CREATE_SUSPENDED, DETACHED_PROCESS,
    };

    use super::{breakaway_decision, AcceptedUpdate};

    /// Overwrite the marker's driver identity with the freshly-spawned child's.
    /// A child that does not resolve — gone, or a query the OS refused — cannot
    /// be named at all, so this fails and the caller kills the still-suspended
    /// child and clears the marker rather than claiming an identity nothing can
    /// verify.
    pub(super) fn record_spawned_driver(
        log_dir: &std::path::Path,
        child: cosca::identity::Resolved<cosca::identity::ProcessId>,
    ) -> std::io::Result<()> {
        let cosca::identity::Resolved::Found(child) = child else {
            return Err(std::io::Error::other("could not resolve the cutover child's identity"));
        };
        let record = child.to_record().map_err(std::io::Error::other)?;
        hole_common::update_marker::stamp_driver(log_dir, &record)
    }

    /// Post-spawn composition for the suspended cutover child: apply `record`
    /// (stamp the marker), then `resume`. On ANY failure kill the still-suspended
    /// child (logged) and return the Err — the child never ran. Extracted so the
    /// spawn->stamp->resume->kill-on-failure sequence is testable with an injected
    /// record/resume.
    pub(super) fn record_resume_or_kill(
        child: &mut std::process::Child,
        record: std::io::Result<()>,
        resume: impl FnOnce() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let outcome = record.and_then(|()| resume());
        if let Err(e) = &outcome {
            let pid = child.id();
            if let Err(ke) = child.kill() {
                tracing::warn!(
                    pid,
                    error = &ke as &dyn std::error::Error,
                    "failed to kill the suspended cutover child after a pre-resume failure"
                );
            }
            tracing::warn!(
                pid,
                error = e as &dyn std::error::Error,
                "cutover child pre-resume failure; child killed"
            );
        }
        outcome
    }

    /// The suspended-spawn creation flags: DETACHED + NO_WINDOW + SUSPENDED, plus
    /// CREATE_BREAKAWAY_FROM_JOB only when this process's job permits it.
    fn suspended_creation_flags() -> u32 {
        let mut flags = DETACHED_PROCESS.0 | CREATE_NO_WINDOW.0 | CREATE_SUSPENDED.0;
        if breakaway_decision(process_in_job(), job_permits_breakaway()) {
            flags |= CREATE_BREAKAWAY_FROM_JOB.0;
        }
        flags
    }

    /// Apply the suspended creation flags to `cmd` and spawn it. The single main
    /// thread is left suspended; the caller stamps the marker, then resumes it via
    /// [`resume_main_thread`].
    pub(super) fn spawn_suspended(mut cmd: std::process::Command) -> std::io::Result<std::process::Child> {
        cmd.creation_flags(suspended_creation_flags()).spawn()
    }

    /// The `hole bridge cutover` child of `update`, which swaps the images in `payload` into place. `program` is this
    /// bridge's own executable. The child outlives this process and drives stop -> swap -> start once resumed.
    pub(super) fn cutover_command(program: &Path, payload: &Path, update: &AcceptedUpdate) -> std::process::Command {
        #[allow(clippy::disallowed_methods)]
        // Hole's own executable by absolute path, not an OS tool
        let mut cmd = std::process::Command::new(program);
        cmd.args([
            "bridge",
            "cutover",
            "--payload",
            &payload.to_string_lossy(),
            "--target-version",
            &update.asset.version().to_string(),
        ]);
        cmd
    }

    /// Spawn an arbitrary command line SUSPENDED. The first whitespace-delimited
    /// token is the program; the remainder is appended verbatim (`raw_arg`, no
    /// re-quoting). A test seam so the suspend->resume ordering can be driven with
    /// an observable command; the real cutover passes [`cutover_command`] to
    /// [`spawn_suspended`].
    #[cfg(test)]
    pub(super) fn spawn_suspended_command(cmdline: &str) -> std::io::Result<std::process::Child> {
        let (program, rest) = match cmdline.split_once(char::is_whitespace) {
            Some((p, r)) => (p, r.trim_start()),
            None => (cmdline, ""),
        };
        #[allow(clippy::disallowed_methods)]
        // test seam: spawns the test's own observable command (attended)
        let mut cmd = std::process::Command::new(program);
        if !rest.is_empty() {
            cmd.raw_arg(rest);
        }
        spawn_suspended(cmd)
    }

    /// Resume the (single) suspended main thread of `pid`. A `CREATE_SUSPENDED`
    /// process has exactly one thread, itself suspended; find it by owner PID via
    /// a ToolHelp thread snapshot, open it with `THREAD_SUSPEND_RESUME`, and
    /// `ResumeThread` (which returns `u32::MAX` on failure). `OpenThread` errors
    /// are surfaced too, so a resume that could not fire returns `Err` (the caller
    /// kills the still-suspended child rather than leaking it).
    pub(super) fn resume_main_thread(pid: u32) -> std::io::Result<()> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
        };
        use windows::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

        // SAFETY: the snapshot handle is checked and closed below.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
            .map_err(|e| std::io::Error::other(format!("thread snapshot: {e}")))?;
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut outcome: std::io::Result<()> = Err(std::io::Error::other("cutover child's main thread not found"));
        // SAFETY: `snap` is a live snapshot; `entry.dwSize` is set per contract.
        if unsafe { Thread32First(snap, &mut entry) }.is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid {
                    // SAFETY: a valid thread id from the snapshot.
                    match unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, entry.th32ThreadID) } {
                        Ok(h) => {
                            // SAFETY: `h` is a live thread handle; closed right after.
                            let prev = unsafe { ResumeThread(h) };
                            unsafe {
                                let _ = CloseHandle(h);
                            }
                            outcome = if prev == u32::MAX {
                                Err(std::io::Error::last_os_error())
                            } else {
                                Ok(())
                            };
                        }
                        Err(e) => outcome = Err(std::io::Error::other(format!("OpenThread: {e}"))),
                    }
                    break;
                }
                // SAFETY: `snap`/`entry` stay valid across the enumeration.
                if unsafe { Thread32Next(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        // SAFETY: `snap` is a live handle opened above.
        unsafe {
            let _ = CloseHandle(snap);
        }
        outcome
    }

    fn current_process() -> HANDLE {
        // SAFETY: returns the current-process pseudo-handle; nothing to free.
        unsafe { GetCurrentProcess() }
    }

    /// `IsProcessInJob` for the current process (jobhandle=None tests membership
    /// in the process's own job). A failed query => not in a job (no breakaway).
    fn process_in_job() -> bool {
        let mut in_job = BOOL(0);
        // SAFETY: a valid pseudo-handle + a live BOOL out-param.
        let ok = unsafe { IsProcessInJob(current_process(), None, &mut in_job) };
        ok.is_ok() && in_job.as_bool()
    }

    /// Whether the current process's job sets `JOB_OBJECT_LIMIT_BREAKAWAY_OK`. A
    /// failed query => assume it does not (no breakaway).
    fn job_permits_breakaway() -> bool {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let len = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        // SAFETY: hjob=None queries the current process's job; the buffer is a
        // live, correctly-sized struct; lpreturnlength=None is permitted.
        let ok = unsafe {
            QueryInformationJobObject(
                None,
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *mut core::ffi::c_void,
                len,
                None,
            )
        };
        ok.is_ok()
            && info
                .BasicLimitInformation
                .LimitFlags
                .contains(JOB_OBJECT_LIMIT_BREAKAWAY_OK)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::path::{Path, PathBuf};

    use crate::cutover::extract::{ExtractedImages, StagedHelper};
    use crate::cutover::os::macos::MacosCutoverOs;
    use crate::cutover::os::{run_cutover, CutoverOs};
    use crate::detached::DetachedWork;
    use crate::platform::os::HELPER_PATH;
    use crate::platform::swap::plan_swap;

    /// The steps that put `staged` in place. `app_dest` is the bundle the handler already validated as a genuine
    /// `com.hole.app` (`preflight_app_dest`) — never trusted raw here.
    pub(super) fn cutover_os(staged: &ExtractedImages, app_dest: &Path) -> MacosCutoverOs {
        MacosCutoverOs {
            plan: plan_swap(&staged.app, app_dest, staged.helper.path(), Path::new(HELPER_PATH)),
        }
    }

    /// Runs the cutover on `os`, as an update that is part of `detached`. `log_dir`
    /// is the handler's marker dir, threaded in so the failure path clears the
    /// marker the handler wrote rather than re-resolving `service_log_dir()`.
    /// [`StagedHelper`]'s drop removes the helper if the cutover fails or panics.
    pub(super) fn spawn_inline_task<O: CutoverOs + Send + 'static>(
        mut os: O,
        staged_helper: StagedHelper,
        log_dir: PathBuf,
        detached: &DetachedWork,
    ) -> tokio::task::JoinHandle<()> {
        // The handler already wrote the cutover marker before the 200 — that
        // marker, not flush ordering, is the GUI's source of truth: it masks the
        // restart gap (`HoleAppState::update_in_progress`, state.rs) and the
        // version flip drives self-heal (`note_mismatch`). The task of
        // its own only lets the 200 flush for a clean UX; correctness does
        // NOT depend on the actor running after the response.
        // On success the actor SIGTERMs this process, whose shutdown waits for
        // this task. A failure is a swap that failed BEFORE the SIGTERM; clear the
        // marker so the GUI stops masking Disconnected (no new bridge will start
        // to clear it).
        detached.spawn_update(async move {
            // The staged helper is the blocking thread's, and settled on it: a runtime that is dropped drops this task
            // but not a running thread, and the helper must not go while the swap takes it. It is settled before the
            // marker is cleared, after which another update may stage one.
            let outcome = tokio::task::spawn_blocking(move || {
                run_cutover(&mut os)?;
                staged_helper.swapped_in();
                Ok(())
            })
            .await;
            let result = match outcome {
                Ok(r) => r,
                Err(e) => Err(std::io::Error::other(format!("cutover actor panicked: {e}"))),
            };
            if let Err(e) = result {
                clear_marker_after_failure(&e, &log_dir);
            }
        })
    }

    fn clear_marker_after_failure(e: &std::io::Error, log_dir: &Path) {
        tracing::error!(
            error = e as &dyn std::error::Error,
            "macOS cutover failed before restart; clearing marker"
        );
        if let Err(ce) = hole_common::update_marker::clear(log_dir) {
            tracing::warn!(
                error = &ce as &dyn std::error::Error,
                "failed to clear cutover marker on error path"
            );
        }
    }
}

#[cfg(test)]
#[path = "apply_tests.rs"]
mod apply_tests;
