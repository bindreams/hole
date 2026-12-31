//! Service-manager update cutover. The privileged bridge swaps its own running
//! binary by rename and restarts the bridge service; the standing lockdown cover
//! holds the gap and every GUI self-heals onto the new image. The OS effects seam
//! lives in `os`; the apply handler logic in `apply`; binary extraction in
//! `extract`; the macOS destination anchor in `app_dest`. The no-transient-cover
//! property is structural — the `os::CutoverOs` trait exposes no cover method.

pub mod app_dest;
pub mod apply;
pub(crate) mod claimed;
pub mod extract;
pub mod os;

#[cfg(any(target_os = "windows", test))]
mod windows_profiles;

use std::path::{Path, PathBuf};

use semver::Version;
use tun_engine::routing::failclosed::{Clearance, CoverLock, UnprovenKey};
pub use tun_engine::routing::failclosed::{CoverKind, ReleaseError};
pub use tun_engine::RoutingError;
use util::versioned_file::StoreError;

use crate::liveness::BridgeLiveness;
use crate::own_folders::service::{self, OuterFolders, Repair, RepairError};
use crate::own_folders::FolderKind;

/// The privileged service's state dir (Windows: `C:\ProgramData\hole\state`),
/// where the crash-recovery state and the lockdown intent and cover state live.
/// `unlock` needs it without a running bridge, so it resolves the same
/// per-platform location `install()` provisions.
pub fn service_state_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
            .join("hole")
            .join("state")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/var/db/hole/state")
    }
}

/// Run the cutover from the detached `hole bridge cutover` child (Windows: the
/// bridge cannot SCM-restart itself, so it spawns this LocalSystem child). Swaps
/// the staged binaries into the install dir and SCM-restarts the service. The
/// marker is left for the new bridge's post-bind sweep to clear (it is the
/// authoritative, always-runs clear once any new bridge binds), except where no
/// bridge will bind: a failure, or a service an administrator disabled, which
/// is left stopped and reported as success.
///
/// `payload` is the staging dir holding the extracted binaries; `target_version`
/// names the `.old-<ver>` rename-away path.
///
/// The child carries the service's SID, so a retirement or install that holds
/// the start-type lock waits for the child to exit (it scans for the service's
/// processes). The child therefore never waits for the lock: it tries it once,
/// and if a change holds it the update is abandoned. A child that took it first
/// holds it for the whole cutover, and the other change waits for the child. No
/// other process that carries the service's SID takes the lock: the service
/// itself and the plugins it starts never do.
///
/// The update marker is settled by how the whole run ended (see
/// [`run_while_holding`]).
#[cfg(target_os = "windows")]
pub fn run_detached(payload: &Path, target_version: &Version) -> std::io::Result<()> {
    run_while_holding(
        crate::platform::os::try_hold_start_type,
        &hole_common::update_marker::service_log_dir(),
        || run_held(payload, target_version),
    )
    .map(|_| ())
}

/// Runs `run` while holding the start-type lock `try_hold` takes, and settles
/// the update marker in `log_dir` by how the whole run ended: it stays only for
/// a cutover that started a new bridge to sweep it, and any other ending
/// (a failed `try_hold`, a lock another change holds, an error out of `run`, a
/// service left disabled) clears it, since the old bridge may keep serving and
/// no new one would bind. A lock another change holds is not waited for: `run`
/// does not run and this fails with `WouldBlock`. The lock belongs to this
/// thread, so every step of `run` takes it again on this thread without waiting.
#[cfg(target_os = "windows")]
fn run_while_holding<H>(
    try_hold: impl FnOnce() -> std::io::Result<Option<H>>,
    log_dir: &Path,
    run: impl FnOnce() -> std::io::Result<crate::cutover::os::CutoverOutcome>,
) -> std::io::Result<crate::cutover::os::CutoverOutcome> {
    let _held = match try_hold() {
        Ok(Some(held)) => held,
        Ok(None) => {
            clear_marker(log_dir);
            tracing::warn!(
                "cutover: an uninstall, install, repair or enable holds the service's start type, so this update is abandoned"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "a change to the service holds its start type, so the update was abandoned",
            ));
        }
        Err(e) => {
            clear_marker(log_dir);
            return Err(e);
        }
    };
    let result = run();
    settle_marker(&result, log_dir);
    result
}

#[cfg(target_os = "windows")]
fn run_held(payload: &Path, target_version: &Version) -> std::io::Result<crate::cutover::os::CutoverOutcome> {
    use crate::cutover::os::CutoverOutcome;

    // Bring an install base predating the restart-on-failure SCM config up to date
    // as part of the update itself. Best-effort: a failure here must not abort the
    // cutover (the swap + restart still proceed), so log and continue.
    if let Err(e) = crate::platform::os::ensure_failure_actions() {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "cutover: could not ensure SCM restart-on-failure config"
        );
    }

    let install_dir = std::env::current_exe()?
        .parent()
        .ok_or_else(|| std::io::Error::other("current_exe has no parent dir"))?
        .to_path_buf();
    let outcome = run_in(&install_dir, payload, target_version)?;
    if outcome == CutoverOutcome::LeftDisabled {
        tracing::info!(
            "cutover: the new files are installed, but the Hole service is disabled on this computer, so it was not started; enable it to run the new version"
        );
    }
    Ok(outcome)
}

/// Plans the swap of every bundled binary from `payload` into `install_dir`,
/// then runs it.
#[cfg(target_os = "windows")]
fn run_in(
    install_dir: &Path,
    payload: &Path,
    target_version: &Version,
) -> std::io::Result<crate::cutover::os::CutoverOutcome> {
    use crate::cutover::os::run_cutover;
    use crate::cutover::os::windows::WindowsCutoverOs;

    let names = xtask_lib::bindir::bindir_dest_names(xtask_lib::bindir::Os::Windows);
    let images = plan_windows_images(install_dir, payload, &names)?;
    let mut os = WindowsCutoverOs {
        images,
        target_version: target_version.clone(),
    };
    run_cutover(&mut os)
}

/// Clear the marker unless a new bridge will bind and sweep it. A graceful
/// failure clears it so a retry is not blocked by the single-occupancy claim
/// (load-bearing for the stop/swap sub-case; an idempotent second clear for the
/// start-failure sub-case, which the SCM's restart-on-failure also sweeps
/// post-bind). A service left disabled starts no bridge, so its outcome clears
/// it too. A crash is covered by the GUI liveness net.
#[cfg(target_os = "windows")]
fn settle_marker(result: &std::io::Result<crate::cutover::os::CutoverOutcome>, log_dir: &Path) {
    let leaves_marker = match result {
        Ok(outcome) => outcome.leaves_marker_for_new_bridge(),
        Err(_) => false,
    };
    if leaves_marker {
        return;
    }
    clear_marker(log_dir);
}

/// Clear the marker no new bridge will sweep; a failure is logged, not fatal.
#[cfg(target_os = "windows")]
fn clear_marker(log_dir: &Path) {
    if let Err(e) = hole_common::update_marker::clear(log_dir) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "cutover child: failed to clear the marker no new bridge will sweep"
        );
    }
}

/// Build the rename-swap plan for every bundled binary: each `name` maps from
/// its staged copy under `payload` to its canonical path in `install_dir`.
/// `names` is the single source of truth (`bindir_dest_names`), so a release
/// that updates the plugin/driver swaps them too — not just `hole.exe`. Loaded
/// DLLs (wintun.dll) and the running plugin exe rename-swap fine via the same
/// FILE_SHARE_DELETE POSIX-rename path as `hole.exe`; no special handling.
#[cfg(target_os = "windows")]
fn plan_windows_images(
    install_dir: &Path,
    payload: &Path,
    names: &[String],
) -> std::io::Result<Vec<crate::cutover::os::windows::ImageMove>> {
    use crate::cutover::os::windows::ImageMove;

    let mut images = Vec::with_capacity(names.len());
    for name in names {
        images.push(ImageMove {
            installed: install_dir.join(name),
            staged: extract::find_staged(payload, name)?,
        });
    }
    Ok(images)
}

#[cfg(not(target_os = "windows"))]
pub fn run_detached(_payload: &Path, _target_version: &Version) -> std::io::Result<()> {
    // macOS runs the cutover inline (no detached child); the subcommand exists
    // only for the Windows path.
    Err(std::io::Error::other(
        "`bridge cutover` is a Windows-only detached entrypoint",
    ))
}

/// Release every fail-closed cover and turn the kill switch off, with no
/// running bridge required.
///
/// The way out when nothing else works, so it takes both cover kinds, as the
/// tray's Unblock does. It must release or FAIL LOUD: a swallowed failure (e.g.
/// run unprivileged) would leave egress blocked while the intent reads "off".
///
/// Refuses while a bridge is running on the service state dir
/// ([`service_state_dir`]): a running bridge reconciles the target itself, and the
/// state files' own locks are in-process only, so racing it from a CLI invocation
/// would be a two-writer hazard. A foreground `hole bridge run` on another
/// state dir (its default is the per-user one) is not seen:
/// bindreams/hole#1214.
///
/// **`Ok` is qualified, and the caller must surface it.** The returned
/// [`Clearance`] is what the release could not prove (on Windows, the two
/// boot-time twins on any boot where no bridge engaged). `hole bridge unlock`
/// prints it with [`release_clearance_report`].
///
/// `outer` are the folders around the state folder, looked at with
/// [`Treatment::RepairUnlessInUse`](service::Treatment::RepairUnlessInUse).
pub fn unlock(outer: OuterFolders) -> Result<Released, NotReleased<UnlockError>> {
    unlock_in(
        &service_state_dir(),
        |state_dir| outer.repair_state(state_dir),
        // The free function for the reason `release_covers` gives.
        tun_engine::routing::failclosed::release_all,
    )
}

/// What [`unlock`] and [`release_covers`] did when every cover is gone.
#[derive(Debug)]
pub struct Released {
    pub clearance: Clearance,
    /// What was repaired of the service's folders. An error: they could not be repaired, so their records were not used
    /// and nothing was saved in them.
    pub folders: Result<Vec<Repair>, RepairError>,
    /// Whether the state folder that could not be repaired holds the record of a block that only that record leads to
    /// (macOS): the block of an older version may still be there.
    pub a_block_may_remain: bool,
}

impl Released {
    /// What the person who released the covers has to know, for the build `running_version`.
    pub fn report(&self, running_version: &str) -> Vec<String> {
        let mut report = match &self.folders {
            Ok(repairs) => service::told(repairs),
            Err(e) => {
                let mut report = service::told(&e.repairs);
                report.push(format!(
                    "covers released, but {e}. Nothing was saved there: that you are disconnected and that the kill \
                     switch is off is not recorded, and an installed Hole may connect or block again when it next starts"
                ));
                report
            }
        };
        if self.a_block_may_remain {
            report.push(
                "an older version of Hole may have left a block that could not be removed. If this computer has no \
                 internet now, restart it: that removes the block"
                    .to_owned(),
            );
        }
        report.extend(release_clearance_report(&self.clearance, running_version));
        report
    }
}

/// Why the covers were not released, or that was not recorded.
#[derive(Debug)]
pub struct NotReleased<E> {
    /// What was repaired of the service's folders before that.
    repairs: Vec<Repair>,
    pub reason: E,
}

impl<E> NotReleased<E> {
    /// What the person has to know besides the reason.
    pub fn report(&self) -> Vec<String> {
        service::told(&self.repairs)
    }

    fn map<F>(self, f: impl FnOnce(E) -> F) -> NotReleased<F> {
        NotReleased {
            repairs: self.repairs,
            reason: f(self.reason),
        }
    }
}

/// The state folder of a release. No bridge starts in the service's own while this lives.
struct Records<'a> {
    state_dir: &'a Path,
    folders: Result<Vec<Repair>, RepairError>,
    /// The empty folder that is used in place of one that could not be repaired.
    stand_in: Option<tempfile::TempDir>,
    /// `None` where nothing says whether a bridge runs: there is no lock file and none can be made.
    _no_bridge_starts: Option<BridgeLiveness>,
    a_block_may_remain: bool,
}

/// Why there is no [`Records`]. No cover and no record was changed.
enum NoRecords {
    BridgeRuns,
    NotLocked(std::io::Error),
}

impl<'a> Records<'a> {
    /// In the state folder that `repair` repairs, or in an empty one if it cannot.
    fn open(
        state_dir: &'a Path,
        repair: impl FnOnce(&Path) -> Result<Vec<Repair>, RepairError>,
    ) -> Result<Records<'a>, NotReleased<NoRecords>> {
        let not_opened = |repairs, reason| Err(NotReleased { repairs, reason });
        match repair(state_dir) {
            Ok(repairs) => match BridgeLiveness::try_acquire(state_dir, None) {
                Ok(Some(lock)) => Ok(Records {
                    state_dir,
                    folders: Ok(repairs),
                    stand_in: None,
                    _no_bridge_starts: Some(lock),
                    a_block_may_remain: false,
                }),
                Ok(None) => not_opened(repairs, NoRecords::BridgeRuns),
                Err(e) => not_opened(repairs, NoRecords::NotLocked(e)),
            },
            Err(e) if e.is_in_use() => not_opened(e.repairs, NoRecords::BridgeRuns),
            Err(e) => {
                tracing::warn!("releasing without the service's records: {e}");
                let Some(found) = service::lock_unrepaired(state_dir) else {
                    return not_opened(e.repairs, NoRecords::BridgeRuns);
                };
                match tempfile::tempdir() {
                    Ok(stand_in) => Ok(Records {
                        state_dir,
                        folders: Err(e),
                        stand_in: Some(stand_in),
                        _no_bridge_starts: found.lock,
                        a_block_may_remain: found.names_a_block,
                    }),
                    Err(not_made) => not_opened(e.repairs, NoRecords::NotLocked(not_made)),
                }
            }
        }
    }

    fn dir(&self) -> &Path {
        self.stand_in
            .as_ref()
            .map_or(self.state_dir, |stand_in| stand_in.path())
    }

    /// Gives the state folder back to the service, whose files the release wrote, before a bridge can start in it.
    fn close<E>(self, released: Result<Clearance, E>) -> Result<Released, NotReleased<E>> {
        if self.stand_in.is_none() {
            service::give_to_the_service(self.state_dir, FolderKind::ServiceState);
        }
        match released {
            Ok(clearance) => Ok(Released {
                clearance,
                folders: self.folders,
                a_block_may_remain: self.a_block_may_remain,
            }),
            Err(reason) => Err(NotReleased {
                repairs: self.folders.unwrap_or_else(|e| e.repairs),
                reason,
            }),
        }
    }
}

/// [`release_and_record`] in the state folder that `repair` repairs, or in an empty one if it cannot.
///
/// The liveness lock is held across the whole sequence rather than released after the check. A point-in-time probe
/// could go stale before the first mutation, letting a bridge that starts
/// mid-unlock have its live cover restored away and its intent flipped off
/// underneath it. A bridge starting during the sequence contends on the same lock,
/// so it never reads a `Connected` that is about to become `Off`.
fn unlock_in(
    state_dir: &Path,
    repair: impl FnOnce(&Path) -> Result<Vec<Repair>, RepairError>,
    release: impl FnOnce(&CoverLock) -> Result<Clearance, ReleaseError>,
) -> Result<Released, NotReleased<UnlockError>> {
    let records = Records::open(state_dir, repair).map_err(|e| {
        e.map(|reason| match reason {
            NoRecords::BridgeRuns => UnlockError::BridgeRuns,
            NoRecords::NotLocked(e) => UnlockError::Liveness(e),
        })
    })?;
    let released = release_and_record(records.dir(), release);
    records.close(released)
}

/// Why [`unlock`] did not finish.
#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    /// No cover and no record was changed.
    #[error("a bridge is running")]
    BridgeRuns,
    /// No cover and no record was changed.
    #[error("could not find out whether a bridge is running")]
    Liveness(#[source] std::io::Error),
    /// The covers of the kinds it names may still block. Lockdown is still recorded as it was.
    #[error("not every cover could be released")]
    Release(#[source] ReleaseError),
    /// Every cover is released. Holds the first record that could not be saved.
    #[error("the covers are released, but a record could not be saved")]
    Unsaved(#[source] StoreError),
}

/// `unlock`'s ordering, with the release injected so tests can drive a failure
/// without touching the host firewall.
///
/// The release comes before every write: on a full disk nothing can be saved, and
/// the block must go all the same. Then each record is written whatever became of
/// the others; every failure is logged and the first one returns. After a failed
/// release only the target is recorded off, so that the next bridge start lifts
/// the cover, unless its startup preference makes it connect; the intent stays, as
/// the kill switch is still up.
///
/// The caller holds the liveness lock of the service's state folder.
fn release_and_record(
    state_dir: &Path,
    release: impl FnOnce(&CoverLock) -> Result<Clearance, ReleaseError>,
) -> Result<Clearance, UnlockError> {
    let lock = CoverLock::acquire(state_dir);
    let released = release(&lock);
    let mut saved = vec![crate::target::apply(state_dir, None, |_| crate::target::Target::Off).map(drop)];
    if released.is_ok() {
        // Same reason `handle_unblock` clears it: `resolve_startup_target` feeds
        // the candidate to `AlwaysConnect` over an `Off` target, so leaving it
        // would let the next boot reconnect to the server this escape just freed
        // the host from.
        saved.push(crate::target::apply_startup_preference(state_dir, None, |pref| pref.candidate = None).map(drop));
        saved.push(tun_engine::routing::failclosed::lockdown_state::set_enabled(
            &lock, false, None,
        ));
    }
    let mut unsaved = None;
    for e in saved.into_iter().filter_map(Result::err) {
        tracing::error!(
            error = &e as &dyn std::error::Error,
            "unlock: a record could not be saved"
        );
        unsaved.get_or_insert(e);
    }
    match (released, unsaved) {
        (Err(e), _) => Err(UnlockError::Release(e)),
        // The clearance is lost with the error: bindreams/hole#1325.
        (Ok(_), Some(e)) => Err(UnlockError::Unsaved(e)),
        (Ok(clearance), None) => Ok(clearance),
    }
}

/// The uninstaller's escape: clear EVERY fail-closed cover and record the target
/// off, with no running bridge.
///
/// Like [`unlock`] it REFUSES against a live bridge instance, so no in-process posture
/// is left claiming a cover that no longer exists (`release_past_peers` names
/// which state dirs it probes). The refusal is best-effort: a peer state dir whose
/// lock cannot be probed is warned about and skipped, and other accounts' dirs
/// are not probed when enumerating profiles or looking up the real user fails
/// (bindreams/hole#1326). A caller therefore stops the service first: the MSI
/// runs `bridge uninstall --keep-covers` before its separate
/// `bridge release-covers` action.
///
/// Only the target write and the release itself abort the call: the MSI runs it
/// `Return="check"`, and failing on the trailing bookkeeping would roll back an
/// uninstall over a host that is already open. The target is recorded off BEFORE
/// the release, so whatever fails after, a later start reconciles toward `Off`
/// and sweeps.
///
/// **`Ok` means "nothing failed", not "the host is clear."** The returned
/// [`Clearance`] carries the difference and the caller must not collapse it: a
/// boot-time key answers not-found on any boot where its object is not live. That
/// is not an error ([`Clearance`] bounds the harm), but the caller prints
/// [`release_clearance_report`]. A filter the OS REFUSED to delete
/// ([`Clearance::refused_strangers`]) does not fail the call either; it is
/// reported with its GUID and code, and arms the boot-time witness
/// (`bridge-boottime.json`).
///
/// The reasoning is in `docs/contributing/architecture/kill-switch-uninstall.md`.
///
/// `outer` are the folders around the state folder, looked at with [`Treatment::Repair`](service::Treatment::Repair).
pub fn release_covers(outer: OuterFolders) -> Result<Released, NotReleased<std::io::Error>> {
    release_covers_in(
        &service_state_dir(),
        &peer_state_dirs(),
        |state_dir| outer.repair_state(state_dir),
        // The free function, not `Routing::release_all_covers`: there is no
        // bridge here, so no `Routing` handle to reach the trait method
        // through. `reconciler_tests.rs`'s sanctioned-caller guard matches both
        // forms so this site is visible to it.
        |lock| tun_engine::routing::failclosed::release_all(lock).map_err(|e| std::io::Error::other(e.cause)),
    )
}

/// [`release_past_peers`] in the state folder that `repair` repairs, or in an empty one if it cannot.
fn release_covers_in(
    state_dir: &Path,
    peers: &[PathBuf],
    repair: impl FnOnce(&Path) -> Result<Vec<Repair>, RepairError>,
    release: impl FnOnce(&CoverLock) -> std::io::Result<Clearance>,
) -> Result<Released, NotReleased<std::io::Error>> {
    let records = Records::open(state_dir, repair).map_err(|e| {
        e.map(|reason| match reason {
            NoRecords::BridgeRuns => bridge_runs_in(state_dir),
            NoRecords::NotLocked(e) => e,
        })
    })?;
    // The lock contends per open handle, not per owning process (`file_lock::Exclusive`'s module doc), so probing a path
    // twice would answer "a bridge is running" against this call's own guard, and duplicates are ordinary: an un-elevated
    // run resolves `default_state_dir` and the real user's dir to the same path.
    let mut others: Vec<&Path> = Vec::new();
    for peer in peers {
        if peer != state_dir && !others.contains(&peer.as_path()) {
            others.push(peer);
        }
    }
    let released = release_past_peers(records.dir(), &others, release);
    records.close(released)
}

fn bridge_runs_in(state_dir: &Path) -> std::io::Error {
    std::io::Error::other(format!(
        "a bridge is still running on {}; end it, then uninstall again",
        state_dir.display()
    ))
}

/// The operator's last word on a cover release, or `None` when the sweep proved
/// every key it touched empty.
///
/// Pure, so the wording is testable, and shared by `bridge release-covers` and
/// `bridge uninstall` so they cannot tell two stories about one clearance. The
/// exit code is 0 either way (see [`release_covers`]), so at the one moment
/// `hole.exe` still exists on an uninstalling host this message IS the
/// qualification.
///
/// Leftover boot-time filters are gated by [`Clearance::leftover_keys`], not
/// [`Clearance::unproven_keys`]: the twins go unproven on every boot where no
/// bridge engaged, so the unproven set would fire on essentially every Windows
/// uninstall and carry no information.
/// `leftover_keys` reports when EITHER the standing cover's `PERSISTENT` siblings
/// in this sweep (`failclosed::KeyRole`) or the persisted
/// `failclosed::boottime_witness` says a twin could be outstanding. The union is
/// load-bearing: the sibling is consumed by the first sweep that removes it, and
/// the record is lost with a wiped `state_dir`; silence requires losing both.
///
/// It does NOT assert that a cover is present, since an unproven key is equally
/// consistent with never having been installed. Only the filters are gated. A
/// view that could not be enumerated is always reported, and a refused filter
/// ([`Clearance::refused_strangers`]) is read off the unproven set, so no sibling
/// or witness evidence can suppress either.
///
/// `running_version` is the build making the report, and the remedy names it: a
/// key that answered not-found is not live, so no enumeration sees it and only a
/// build whose list names the key can address it. The running build's list names
/// every key it installs, so a key a later release adds needs no edit here.
pub fn release_clearance_report(clearance: &Clearance, running_version: &str) -> Option<String> {
    let mut parts = Vec::new();
    parts.extend(refused_strangers_line(clearance));
    parts.extend(boot_time_filters_line(clearance, running_version));
    parts.extend(unenumerated_views_line(clearance, running_version));
    if parts.is_empty() {
        return None;
    }
    Some(format!("covers released, but {}", parts.join(" Also, ")))
}

/// The line for the filters the OS refused to delete ([`Clearance::refused_strangers`]), or `None` when there are
/// none.
///
/// Each names its label (it carries the filter's GUID), and its code when the OS gave one. The line always ends in
/// an operator remedy: a refusal may be transient, so a later sweep may succeed; failing that, an external tool,
/// since `netsh wfp` has no delete verb. A refusal does not fail any sweep and is worded apart from
/// [`boot_time_filters_line`] because the filter is known to exist.
fn refused_strangers_line(clearance: &Clearance) -> Option<String> {
    let refusals: Vec<String> = clearance
        .refused_strangers()
        .map(|(label, code)| match code {
            Some(code) => format!("the OS refused to delete {label} (code 0x{code:08x})"),
            None => format!("the OS refused to delete {label}"),
        })
        .collect();
    if refusals.is_empty() {
        return None;
    }
    Some(format!(
        "{}. Boot-time filters are live only between kernel start and Base Filtering Engine \
         start, so they block nothing now, but one that survives can block egress early in the next boot. A refusal may \
         be transient: after a reboot, or on a later `hole bridge unlock`, the sweep may delete what it refused. Failing \
         that, remove each by its key with an elevated tool that calls `FwpmFilterDeleteByKey0` (`netsh wfp` has no \
         delete verb).",
        refusals.join("; "),
    ))
}

/// The line for the leftover filter keys ([`Clearance::leftover_filters`]), or `None` when there are none.
///
/// Every such key is a boot-time twin or stranger, never a `Persistent` key: an unproven `Persistent` key fails the
/// sweep, so it never reaches the report as `Ok`. The line states what the keys are instead of hedging
/// (`an_unproven_release_calls_its_keys_boot_time_ones_because_that_is_all_it_can_name`).
///
/// The remedy has to exist. `netsh wfp` is diagnostics-only, with no `delete` verb
/// (<https://learn.microsoft.com/windows-server/administration/windows-commands/netsh-wfp>), and removing a WFP
/// filter takes an FWPM call that `RemoveFiles` has just deleted the only caller of, so the remedy is to put one
/// back. The diagnostic it names is `show boottimepolicy`; `show filters` excludes a boot-time filter once BFE has
/// started, i.e. at every moment this message is read.
fn boot_time_filters_line(clearance: &Clearance, running_version: &str) -> Option<String> {
    let filters: Vec<&str> = clearance.leftover_filters().map(UnprovenKey::label).collect();
    if filters.is_empty() {
        return None;
    }
    Some(format!(
        "{} boot-time filter key(s) could not be proven empty: {}. \
         A boot-time filter is live only between kernel start and Base Filtering Engine start, \
         so a delete-by-key finds nothing on any later boot whether or not a policy record \
         survives behind it. To check after this uninstall, run `netsh wfp show boottimepolicy` \
         elevated and look for these keys; if egress is blocked early in boot, that is where it \
         would show. `netsh wfp` cannot remove one — it has no delete verb, only capture/dump/\
         help/set/show — and removing a WFP filter takes an FWPM call, which no binary left on this \
         host can make. Reinstalling this release, {running_version}, or later (a build can delete a boot-time \
         key only if its own list names it) and running `hole bridge release-covers` elevated puts back the \
         only tool that addresses these keys.",
        filters.len(),
        filters.join(", "),
    ))
}

/// The line for the views the sweep could not enumerate ([`Clearance::unenumerated_views`]), or `None` when there
/// are none.
///
/// A view is no filter at all: the line words a look that did not happen and names no `netsh` lookup.
fn unenumerated_views_line(clearance: &Clearance, running_version: &str) -> Option<String> {
    let views: Vec<&str> = clearance.unenumerated_views().map(UnprovenKey::label).collect();
    if views.is_empty() {
        return None;
    }
    Some(format!(
        "the sweep could not enumerate {}, so a filter another build left there was not looked for. \
         Running `hole bridge release-covers` elevated again repeats the sweep \
         (reinstall this release, {running_version}, or later first if `hole` is gone).",
        views.join(", "),
    ))
}

/// Every state dir OTHER than the service's that a bridge on this host could be
/// holding its liveness lock in.
///
/// The lock is per-state-dir, but the covers `release_all` sweeps are not:
/// Windows finds them by compile-time GUIDs and macOS finds the standing one by
/// its pf label, so a release that only consulted the service's dir would clear
/// the cover of a bridge started with a different `--state-dir` while that
/// bridge's posture still claims it — and its next covered start would skip
/// re-engagement and run uncovered. `cli.rs` defaults foreground and elevated non-`--service`
/// runs to a per-user dir, which is that bridge in practice.
///
/// Disclosed residual: a bridge given an explicit `--state-dir` outside this
/// set is still undetectable here. `bridge release-covers` is hidden and
/// uninstall-only for that reason.
fn peer_state_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![hole_common::paths::default_state_dir()];
    dirs.extend(other_account_state_dirs());
    dirs
}

/// The per-user state dirs belonging to accounts other than this process's
/// own, which `default_state_dir` cannot reach.
///
/// Both platforms have the indirection; they just have different shapes of it,
/// and NEITHER may answer with a silent empty set on a failure — an empty peer
/// list is indistinguishable from "no other bridges", which is exactly the
/// unconditional pass this probe exists to prevent. So a failure to enumerate
/// warns, at the level an operator reading an uninstall's output will see.
///
/// - **macOS**: one indirection, `sudo`. The effective user is root while the
///   bridge's own state dir is the invoking user's, so the real user behind
///   the elevation is resolved and mapped.
/// - **Windows**: elevation does NOT switch profiles, so an elevated
///   non-`--service` bridge uses the interactive user's own `%LOCALAPPDATA%`
///   — while the MSI's custom actions run as SYSTEM, which has a profile of
///   its own. There is no "real user behind the elevation" to resolve; the
///   answer is every profile on the host (see the `windows_profiles`
///   submodule).
fn other_account_state_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        match crate::group::resolve_real_user() {
            Ok(u) => vec![hole_common::paths::user_state_dir(&u.home)],
            Err(e) => {
                tracing::warn!(
                    error = &e as &dyn std::error::Error,
                    "could not resolve the real user behind this elevation; a bridge running under \
                     that account would not be seen by the liveness probe"
                );
                Vec::new()
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        match windows_profiles::profile_dirs() {
            Ok(profiles) => profiles
                .iter()
                .map(|p| hole_common::paths::windows_profile_state_dir(p))
                .collect(),
            Err(e) => {
                tracing::warn!(
                    error = &e as &dyn std::error::Error,
                    "could not enumerate this host's user profiles; a bridge running under another \
                     account would not be seen by the liveness probe"
                );
                Vec::new()
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// `release_covers`' ordering, with the release injected so tests can drive the
/// cannot-release path without touching the host firewall.
///
/// The caller holds the liveness lock of the service's state folder.
///
/// `peers` are the other state dirs a bridge could be alive in, each once; a lock held in
/// any of them refuses the release just as the service's own does. Every peer is
/// locked, including one whose dir does not exist yet: the exclusion IS this
/// function, and `release_all` finds the standing cover machine-wide, so a bridge
/// starting under that account mid-release would engage a cover, record the
/// posture, lose the filters to this sweep, and skip re-engagement on its next
/// covered start.
///
/// **The litter stays.** `try_acquire` creates what it locks, leaving an empty
/// state dir holding a lock file on every account that never ran a bridge.
/// Removing it would have to follow the release of the peer locks, which wakes the
/// bridge the exclusion exists to keep out: it would engage a standing cover and
/// have its record deleted from under it, and a persistent WFP cover with no
/// record has no in-band recovery.
///
/// Likewise it deletes no record in the service's own state dir.
/// `bridge-routes.json` and `bridge-dns{,.superseded}.json` are what
/// `scripts/network-reset.py` reads to undo a leaked bypass route or a rewritten
/// adapter's DNS, and `bridge-plugins.json` may be deleted only by something that
/// has accounted for every plugin in it; an uninstall is when those become the
/// only escape. The directory itself is `install()`'s.
fn release_past_peers(
    state_dir: &Path,
    peers: &[&Path],
    release: impl FnOnce(&CoverLock) -> std::io::Result<Clearance>,
) -> std::io::Result<Clearance> {
    let mut held = Vec::new();
    for peer in peers {
        match BridgeLiveness::try_acquire(peer, None) {
            Ok(Some(guard)) => held.push(guard),
            Ok(None) => {
                return Err(std::io::Error::other(
                    "a bridge instance is running; stop the bridge before releasing its fail-closed covers",
                ))
            }
            // Not evidence of a bridge — an unreadable peer dir (another
            // account's home) says nothing either way, and refusing on it would
            // make the uninstall unrunnable on a multi-user host.
            Err(e) => {
                tracing::warn!(
                    error = &e as &dyn std::error::Error,
                    "could not probe a peer state dir for a live bridge"
                )
            }
        }
    }

    let lock = CoverLock::acquire(state_dir);
    crate::target::apply(state_dir, None, |_| crate::target::Target::Off)
        .map_err(|e| std::io::Error::other(format!("could not record target off: {e}")))?;
    let mut clearance = release(&lock)?;
    // The boot-time record is per-state-dir; the WFP filters it describes are
    // machine-wide. An elevated non-`--service` bridge keeps its state in the
    // interactive user's profile, so a twin IT armed is recorded where this
    // SYSTEM-context call would never look. Fold in every peer already probed
    // above — the same set, so a dir outside it is invisible to the record for
    // exactly the reason it is invisible to the liveness probe, and
    // `peer_state_dirs` discloses it once for both.
    for peer in [&state_dir].into_iter().chain(peers) {
        clearance = clearance.corroborate(tun_engine::routing::failclosed::boottime_witness::load(peer));
    }

    // Best-effort from here — see the fatality note on `release_covers`.
    if let Err(e) = crate::target::apply_startup_preference(state_dir, None, |pref| pref.candidate = None) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "covers released, but the auto-connect candidate could not be cleared"
        );
    }
    if let Err(e) = tun_engine::routing::failclosed::lockdown_state::set_enabled(&lock, false, None) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "covers released, but the legacy lockdown intent could not be recorded off"
        );
    }

    drop(held);
    Ok(clearance)
}

#[cfg(test)]
#[path = "cutover_tests.rs"]
mod cutover_tests;
