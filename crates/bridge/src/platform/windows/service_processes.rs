//! Processes held so their exit can be awaited ([`HeldProcesses`]): a service's, or those running an image.
//!
//! The SCM reports a service STOPPED before its process has exited, and the
//! image the process maps cannot be removed until it has. Nothing the SCM
//! offers names that exit once the state is STOPPED (`dwProcessId` is 0 there),
//! so the process is opened while the service still names it, proven to be the
//! service's by its token's service SID, and confirmed by
//! [`ProcessHolds::look`]. A process the SCM no longer names is found by its
//! token alone, by [`scan_service_processes`].
//!
//! The opens ask only for rights in
//! [`RETIREMENT_ACCESS`](super::process_access::RETIREMENT_ACCESS), which the
//! service grants Administrators on its own process and its children
//! ([`super::process_access`]): the caller needs no `SeDebugPrivilege`.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use tracing::{info, warn};
use windows::Wdk::System::Threading::NtTerminateProcess;
use windows::Win32::Foundation::{
    RtlNtStatusToDosError, HANDLE, NTSTATUS, STATUS_PROCESS_IS_TERMINATING, STATUS_SUCCESS, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, WaitForSingleObject, INFINITE, PROCESS_ACCESS_RIGHTS,
};

use crate::disable_record::{creation_time_of, has_exited, Stamp};
use crate::service_scm::call_error::{win32_code_of_hresult, Win32Call, Win32CallError};
use crate::service_scm::hold::{Basis, Look, Opened, ProcessHolds, ProcessSource, Refusal, Scanned};
use crate::service_scm::scan::{scan, ListedProcess, ProcessEnumerator, ScanFinding, ScanResult};
use crate::service_scm::settle::{ExitWait, SCM_REQUERY_MILLIS};

use super::process_access::{RETIREMENT_HOLD_ACCESS, RETIREMENT_TERMINATE_ACCESS};
use super::service_sid::ServiceSid;

/// What a read of a process found it to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Membership {
    /// One of those wanted.
    Wanted,
    /// A live process that is not.
    NotWanted,
    /// A process whose exit has begun, which the read can no longer tell.
    Exiting,
    /// A process that has exited, which the read could not tell: it is gone.
    Exited,
}

impl Membership {
    /// [`Membership::Wanted`] if `wanted`, else [`Membership::NotWanted`].
    fn wanted_if(wanted: bool) -> Self {
        if wanted {
            Membership::Wanted
        } else {
            Membership::NotWanted
        }
    }
}

/// Open process `pid` for waiting and for reading its token, and keep it only
/// if the token carries the service SID. A failure is resolved by `basis`
/// ([`Opened::of_failure`]): what an id the SCM named in a state that makes it
/// valid, one that may not be valid, and one found by scanning the host each
/// mean is one table, `Basis::verdict`.
pub(super) fn open_process(pid: u32, service: &ServiceSid, basis: Basis) -> io::Result<Opened<OwnedHandle>> {
    open_process_where(
        pid,
        basis,
        RETIREMENT_HOLD_ACCESS,
        |_| Ok(true),
        |process| service.is_in_token_of(process).map(Membership::wanted_if),
    )
}

/// [`open_process`] for the process a listing named: the id held by a process
/// with another creation time is the OS's reuse of it, and the listed process
/// is gone ([`Opened::NoSuchProcess`]) whatever the stranger's token carries.
pub(super) fn open_listed_process(listed: ListedProcess, service: &ServiceSid) -> io::Result<Opened<OwnedHandle>> {
    open_listed_process_where(listed, Basis::Scanned, RETIREMENT_HOLD_ACCESS, |process| {
        service.is_in_token_of(process).map(Membership::wanted_if)
    })
}

/// [`open_listed_process`] with `access`, that keeps the process if
/// `is_member` reads it as one of those wanted, in place of the service SID in
/// its token, and resolves a failure by `basis`, the listing's.
pub(super) fn open_listed_process_where(
    listed: ListedProcess,
    basis: Basis,
    access: PROCESS_ACCESS_RIGHTS,
    is_member: impl FnOnce(&OwnedHandle) -> io::Result<Membership>,
) -> io::Result<Opened<OwnedHandle>> {
    let is_the_listed_one = |process: &OwnedHandle| {
        // SAFETY: `process` is the live handle opened with the query right.
        let created = unsafe { creation_time_of(HANDLE(process.as_raw_handle())) }
            .map_err(|error| Win32Call::GetProcessTimes.failed_with(&error))?;
        Ok(created == listed.created)
    };
    open_process_where(listed.pid, basis, access, is_the_listed_one, is_member)
}

/// Opens process `pid` with `access` and keeps it only if `is_the_one` says it
/// is the one wanted, read first, and `is_member` then reads it as one of those
/// wanted. A failed read is resolved by `basis` like a failed open.
fn open_process_where(
    pid: u32,
    basis: Basis,
    access: PROCESS_ACCESS_RIGHTS,
    is_the_one: impl FnOnce(&OwnedHandle) -> io::Result<bool>,
    is_member: impl FnOnce(&OwnedHandle) -> io::Result<Membership>,
) -> io::Result<Opened<OwnedHandle>> {
    // SAFETY: plain FFI call; no pointer is passed.
    match unsafe { OpenProcess(access, false, pid) } {
        Ok(handle) => {
            // SAFETY: `OpenProcess` returned a new handle this value now owns.
            let process = unsafe { OwnedHandle::from_raw_handle(handle.0) };
            match is_the_one(&process) {
                Ok(true) => {}
                Ok(false) => return Ok(Opened::NoSuchProcess),
                Err(error) => return Opened::of_failure(basis, error),
            }
            let read = is_member(&process);
            opened_from_token_read(process, basis, read, has_exited)
        }
        Err(e) => Opened::of_failure(
            basis,
            Win32CallError {
                call: Win32Call::OpenProcess,
                code: win32_code_of_hresult(e.code().0),
            }
            .into_io_unlogged(),
        ),
    }
}

/// `process`, classified by `read`, the answer to whether it is wanted. A read
/// that failed is resolved by `basis`, unless the process has exited: a
/// process that ends under the read explains the failure and is simply gone.
/// Where that cannot be read, the failed read is resolved by `basis`.
fn opened_from_token_read<P>(
    process: P,
    basis: Basis,
    read: io::Result<Membership>,
    has_exited: impl FnOnce(&P) -> io::Result<bool>,
) -> io::Result<Opened<P>> {
    let error = match read {
        Ok(Membership::Wanted) => return Ok(Opened::Wanted(process)),
        Ok(Membership::NotWanted) => return Ok(Opened::NotWanted),
        Ok(Membership::Exiting) => return Ok(Opened::Exiting(process)),
        Ok(Membership::Exited) => return Ok(Opened::NoSuchProcess),
        Err(error) => error,
    };
    match has_exited(&process) {
        Ok(true) => {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "a process that has exited cannot be read"
            );
            Ok(Opened::NoSuchProcess)
        }
        Ok(false) => Opened::of_failure(basis, error),
        Err(read) => {
            warn!(
                error = &read as &dyn std::error::Error,
                "whether a process that could not be read has exited could not be read"
            );
            Opened::of_failure(basis, error)
        }
    }
}

/// The System Idle Process's id.
const IDLE_PROCESS: u32 = 0;

/// Every process on the host, for [`scan_service_processes`].
struct HostProcesses<'a> {
    service: &'a ServiceSid,
}

impl ProcessEnumerator for HostProcesses<'_> {
    type Process = OwnedHandle;

    /// Every process the system process list names but the System Idle
    /// Process, which is listed and never opens (`ERROR_INVALID_PARAMETER`), so
    /// the scan would find it vanished on every pass. The creation time is the
    /// list's, taken in the same read as the id.
    fn list(&mut self) -> io::Result<Vec<ListedProcess>> {
        Ok(Stamp::listed_processes()?
            .into_iter()
            .filter(|stamp| stamp.pid != IDLE_PROCESS)
            .map(|stamp| ListedProcess {
                pid: stamp.pid,
                created: stamp.created,
            })
            .collect())
    }

    fn this_process(&self) -> u32 {
        // SAFETY: plain FFI call.
        unsafe { GetCurrentProcessId() }
    }

    fn open(&mut self, listed: ListedProcess) -> io::Result<Opened<OwnedHandle>> {
        open_listed_process(listed, self.service)
    }

    fn has_exited(&mut self, process: &OwnedHandle) -> io::Result<bool> {
        has_exited(process)
    }
}

/// Every live process on the host whose token carries `service`, other than
/// the calling one, descendants included. The SCM's state does not say that no
/// such process is left (its id is never valid once STOPPED); this does.
///
/// A process that cannot be probed never fails the scan: see
/// [`Basis::verdict`] for `Basis::Scanned`. A listed process gone by its probe
/// is in `vanished`: only [`ScanResult::finding`] says whether the scan found
/// nothing. One scan, with no scan before it; a wait goes through
/// [`HeldProcesses::hold_scanned`], which remembers the last.
pub fn scan_service_processes(service: &ServiceSid) -> io::Result<ScanResult<OwnedHandle>> {
    scan(&mut HostProcesses { service }, &[])
}

/// Why ending a process failed, by the call that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndFailure {
    /// `OpenProcess` for the terminate right failed with this Win32 code.
    Open(u32),
    /// `NtTerminateProcess` answered this status.
    Terminate(NTSTATUS),
}

impl EndFailure {
    /// Whether the process is already going away, so its exit is waited on like an ended one's. The kernel answers an
    /// end of a process whose end has begun, or that has exited, with `STATUS_PROCESS_IS_TERMINATING` (measured on
    /// Windows 11 26100); `TerminateProcess` folds that and a real denial into one `ERROR_ACCESS_DENIED`.
    fn is_going_away(self) -> bool {
        match self {
            EndFailure::Open(_) => false,
            EndFailure::Terminate(STATUS_PROCESS_IS_TERMINATING) => true,
            EndFailure::Terminate(_) => false,
        }
    }

    /// The failure as its call's typed failure, with the Win32 code a status maps to.
    fn into_typed(self) -> Win32CallError {
        match self {
            EndFailure::Open(code) => Win32CallError {
                call: Win32Call::OpenProcess,
                code,
            },
            EndFailure::Terminate(status) => Win32CallError {
                call: Win32Call::NtTerminateProcess,
                // SAFETY: plain FFI call.
                code: unsafe { RtlNtStatusToDosError(status) },
            },
        }
    }
}

/// Opens process `pid` to end it and ends it.
fn end_process(pid: u32) -> Result<(), EndFailure> {
    // The held handle has no terminate right; asking for it there would turn a refusal into "not the service's".
    // SAFETY: plain FFI call; no pointer is passed.
    let handle = unsafe { OpenProcess(RETIREMENT_TERMINATE_ACCESS, false, pid) }
        .map_err(|e| EndFailure::Open(win32_code_of_hresult(e.code().0)))?;
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    // SAFETY: `handle` is the live handle just opened with the terminate right.
    match unsafe { NtTerminateProcess(Some(HANDLE(handle.as_raw_handle())), NTSTATUS(1)) } {
        STATUS_SUCCESS => Ok(()),
        status => Err(EndFailure::Terminate(status)),
    }
}

/// `ended`, the outcome of ending process `pid`, held as `process`: whether the
/// process refused its end. One that had exited by then did not, nor did one
/// already going away ([`EndFailure::is_going_away`]). Where the exit cannot be
/// read, the failed end is the refusal.
fn terminated_or_gone<P>(
    pid: u32,
    process: &P,
    ended: Result<(), EndFailure>,
    has_exited: impl FnOnce(&P) -> io::Result<bool>,
) -> io::Result<()> {
    let Err(failure) = ended else { return Ok(()) };
    let error = failure.into_typed();
    if failure.is_going_away() {
        info!(
            pid,
            error = &error as &dyn std::error::Error,
            "a process already going away could not be ended: waiting on its exit"
        );
        return Ok(());
    }
    match has_exited(process) {
        Ok(true) => {
            tracing::debug!(
                pid,
                error = &error as &dyn std::error::Error,
                "a process that has exited could not be ended"
            );
            Ok(())
        }
        Ok(false) => Err(error.into_io()),
        Err(read) => {
            warn!(
                pid,
                error = &read as &dyn std::error::Error,
                "whether a process that could not be ended has exited could not be read"
            );
            Err(error.into_io())
        }
    }
}

/// [`HeldProcesses::terminate_live`] of `orphans`, ending each through `end`: the processes that refused their end.
/// A process whose exit cannot be read is ended all the same, and one that refuses spares no other.
fn terminate_each<'a, P: 'a>(
    orphans: impl IntoIterator<Item = (u32, &'a P)>,
    has_exited: impl Fn(&P) -> io::Result<bool>,
    end: impl Fn(u32) -> Result<(), EndFailure>,
) -> Vec<Refusal> {
    let mut refusals = Vec::new();
    for (pid, process) in orphans {
        match has_exited(process) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => warn!(
                pid,
                error = &error as &dyn std::error::Error,
                "whether a process has exited could not be read: ending it"
            ),
        }
        info!(pid, "terminating a process that nothing has proven was told to stop");
        if let Err(error) = terminated_or_gone(pid, process, end(pid), &has_exited) {
            warn!(
                pid,
                error = &error as &dyn std::error::Error,
                "a process could not be ended: it is not waited on, and is reported once the wait is over"
            );
            refusals.push(Refusal { pid, error });
        }
    }
    refusals
}

/// The processes a wait holds: those a retirement has seen its service run, or those running an image.
#[derive(Default)]
pub(super) struct HeldProcesses {
    holds: ProcessHolds<OwnedHandle>,
}

impl HeldProcesses {
    /// Reads the service through `source`, holds the process it names, and
    /// says whether that process is still alive.
    pub(super) fn look<S: ProcessSource<Process = OwnedHandle>>(&mut self, source: &mut S) -> io::Result<Look> {
        self.holds.look(source)
    }

    /// Holds every live process on the host that carries `service`'s token, so
    /// the next [`look`](Self::look) shows it alive, and says what the scan
    /// found. A process the scan cannot tell is warned about by the scan and
    /// never fails it.
    pub(super) fn hold_scanned(&mut self, service: &ServiceSid) -> io::Result<ScanFinding> {
        self.hold_scanned_by(&mut HostProcesses { service })
            .map(|scanned| scanned.finding)
    }

    /// [`hold_scanned`](Self::hold_scanned) of the processes `enumerator` lists
    /// and opens, in place of those that carry a service's token, with the
    /// processes the scan could not decide.
    pub(super) fn hold_scanned_by<E: ProcessEnumerator<Process = OwnedHandle>>(
        &mut self,
        enumerator: &mut E,
    ) -> io::Result<Scanned> {
        self.holds.hold_scanned(enumerator)
    }

    /// How many processes are held, exited or not.
    pub(super) fn held(&self) -> usize {
        self.holds.processes().count()
    }

    /// How many of the held processes were proven wanted ([`ProcessHolds::proven`]).
    pub(super) fn proven(&self) -> usize {
        self.holds.proven()
    }

    /// Terminates every held orphan that has not exited ([`ProcessHolds::orphans`]):
    /// a process only a scan found, or held only on an id the SCM named in a
    /// pending state. A process named in a valid state is not one. Each is proven
    /// wanted by the probe that held it (the service's token, or what a
    /// [`hold_scanned_by`](Self::hold_scanned_by) enumerator reads), and the held
    /// handle keeps its id from being reused, so the id names the same process at
    /// the second open. Each one that refuses its end is logged with its id and
    /// recorded ([`ProcessHolds::refuse`]).
    fn terminate_live(&mut self) {
        for refusal in terminate_each(self.holds.orphans(), has_exited, end_process) {
            self.holds.refuse(refusal.pid, refusal.error);
        }
    }

    /// Waits on every held process as `wait` says, after ending the orphans if
    /// it says so. Without an interval ([`ExitWait::requery_millis`]) it blocks
    /// until every process has exited: an external event with no bound of its
    /// own to choose (the exit of the service's own process, which the SCM has
    /// told to stop, of an orphan [`terminate_live`](Self::terminate_live) just
    /// ended or found going away, or of a process that was already exiting when
    /// a scan held it). A process that refused its end is not waited
    /// on. With an interval it returns once a process is still alive after it,
    /// and the caller looks at the SCM again.
    pub(super) fn await_exits(&mut self, wait: ExitWait) -> io::Result<()> {
        if wait.terminates_orphans() {
            self.terminate_live();
        }
        self.wait_on_each(wait.requery_millis())
    }

    /// The processes the waits could not end that the last scan did not see exit, taken once the wait is over.
    pub(super) fn take_refusals(&mut self) -> Vec<Refusal> {
        self.holds.take_refusals()
    }

    /// Waits on each held process in turn, for `millis` each, or until it exits
    /// with `None`. The one place a held process is blocked on. With nothing
    /// held an interval is slept whole and `None` returns at once.
    fn wait_on_each(&self, millis: Option<u32>) -> io::Result<()> {
        if let (Some(millis), 0) = (millis, self.held()) {
            // Paced re-check (testing.md class 3): no event to block on, and the SCM sends none;
            // each wake re-checks the SCM's real state.
            std::thread::sleep(std::time::Duration::from_millis(millis.into()));
            return Ok(());
        }
        let timeout = millis.unwrap_or(INFINITE);
        for process in self.holds.processes() {
            let handle = HANDLE(process.as_raw_handle());
            // SAFETY: `handle` is the live handle `process` owns.
            let waited = unsafe { WaitForSingleObject(handle, timeout) };
            if waited == WAIT_OBJECT_0 {
                continue;
            }
            if waited == WAIT_TIMEOUT && millis.is_some() {
                return Ok(());
            }
            return Err(Win32Call::WaitForSingleObject.failed_with(&io::Error::last_os_error()));
        }
        Ok(())
    }
}

// A wake interval equal to `INFINITE` would block for ever.
const _: () = assert!(SCM_REQUERY_MILLIS != INFINITE);

#[cfg(test)]
#[path = "service_processes_tests.rs"]
mod service_processes_tests;
