//! The processes running the installed `hole.exe`, which the MSI's uninstall ends before it removes the file.
//!
//! Windows Installer moves a file in use aside and leaves its process running from a folder that no longer exists. The
//! MSI therefore runs `hole end-processes` from the installed `hole.exe`, as LocalSystem, to end every other process
//! running that file: the app of each signed-in person, elevated or not, and any `hole` command still running.
//!
//! The pass lists the processes whose name starts with `hole.exe`, and asks each which file it runs. A program that only
//! has the same name is left alone. An in-place update renames the running file aside ([`old_name`]), so the files asked
//! about are the image and every leftover beside it ([`leftovers_in`]).
//!
//! A process of the `HoleBridge` service is found and not ended, nor waited for: stopping it is `hole bridge uninstall`'s
//! job. If that failed, it left the service's restart on, and the SCM would start the service again. The MSI that runs this
//! pass registered the service with its SID, so the token alone identifies it. An exiting process keeps its token (measured
//! on Windows 11 26100).
//!
//! [`processes_running_image`] lists the same processes and ends none: an Exit waits for them. It also runs right after an
//! update from a release that never set the service's SID, when the service's token has none until its next start, so it
//! asks the service manager too.
//!
//! [`old_name`]: crate::cutover::os::windows::old_name

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::time::{Duration, Instant};

use util::dir::ReadDir;
use windows::Wdk::System::SystemServices::PROCESS_EXTENDED_BASIC_INFORMATION;
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation, ProcessImageFileMapping};
use windows::Win32::Foundation::{
    RtlNtStatusToDosError, HANDLE, NTSTATUS, STATUS_SUCCESS, STATUS_UNSUCCESSFUL, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::System::Threading::{
    OpenProcess, WaitForSingleObject, INFINITE, PROCESS_ACCESS_RIGHTS, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use super::leftovers::{leftovers_in, starts_with, LeftoverFailure, Leftovers};
use super::service_processes::end_process;
use super::service_sid::ServiceSid;
use super::{LIVE_BINARY, SERVICE_NAME};
use crate::disable_record::{creation_time_of, has_exited, ProcessListEntry, Stamp};
use crate::service_scm::call_error::{ScmCall, ScmCallError};
use crate::service_scm::hold::Reading;
use crate::service_scm::ReportedPid;

/// The failure limit on all the waits of one pass together.
pub const EXIT_LIMIT: Duration = Duration::from_secs(30);

/// To wait for a process's exit, and to read its creation time, its token and whether it is exiting.
const HOLD_ACCESS: PROCESS_ACCESS_RIGHTS =
    PROCESS_ACCESS_RIGHTS(PROCESS_SYNCHRONIZE.0 | PROCESS_QUERY_LIMITED_INFORMATION.0);

/// To ask a process which file it runs. Asked for apart from [`HOLD_ACCESS`], the access the service grants on itself, so
/// a process that refuses only this can still be told to be the service's.
const IMAGE_QUERY_ACCESS: PROCESS_ACCESS_RIGHTS = PROCESS_QUERY_INFORMATION;

/// Why [`end_processes_running`] failed.
#[derive(Debug, thiserror::Error)]
pub enum EndProcessesError {
    /// Nothing was ended.
    #[error("the image could not be opened: {0}")]
    Image(io::Error),
    /// The pass ended what it could, as `report` says. Each failure is something it could not do.
    #[error("{}", described(.failures))]
    Unfinished {
        report: EndReport,
        failures: Vec<EndFailure>,
    },
}

fn described(failures: &[EndFailure]) -> String {
    let each: Vec<String> = failures.iter().map(ToString::to_string).collect();
    each.join("; ")
}

/// One thing a pass could not do.
#[derive(Debug, thiserror::Error)]
pub enum EndFailure {
    #[error("{0}")]
    Leftover(LeftoverFailure),
    #[error("the processes could not be listed: {0}")]
    List(io::Error),
    #[error("process {pid} {failure}")]
    Process { pid: u32, failure: ProcessFailure },
    #[error("the time limit passed before a list showed nothing new")]
    NotSettled,
}

/// Why a process may still be running the image.
#[derive(Debug, thiserror::Error)]
pub enum ProcessFailure {
    #[error("could not be asked which file it runs: {0}")]
    Ask(io::Error),
    #[error("could not be asked when it started: {0}")]
    AskStart(io::Error),
    #[error("could not be asked whether it is the service's: {0}")]
    AskService(io::Error),
    #[error("could not be asked whether it is exiting: {0}")]
    AskExiting(io::Error),
    #[error("could not be ended: {0}")]
    End(io::Error),
    #[error("could not be waited for: {0}")]
    Wait(io::Error),
    #[error("had not exited when the time limit passed")]
    StillRunning,
    #[error("was first listed after the time limit, and was not ended")]
    FirstListedAfterLimit,
}

/// What [`end_processes_running`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EndReport {
    /// How many processes running the image have exited: ended here, or already exiting.
    pub exited: usize,
    /// The ids of the `HoleBridge` processes found and not ended. One may be exiting, but had not exited, unless the log
    /// says that this could not be read.
    pub services_left: Vec<u32>,
}

/// Ends every process that runs `image`, or an image an update renamed aside from it, and whose name starts with
/// `hole.exe`, other than the calling one. Waits until each has exited and lists again, until a list shows nothing new.
/// All waits together take `limit` at most, and a process still there then is a failure. One last list is read after
/// that, and nothing in it is ended: each new process in it that runs one of the images is a failure, unless it is the
/// service's or has exited by then, and anything new in it is one ([`EndFailure::NotSettled`]). A list that cannot be
/// read is a failure and ends the pass.
pub fn end_processes_running(image: &Path, limit: Duration) -> Result<EndReport, EndProcessesError> {
    let (files, failures) = image_files(image).map_err(EndProcessesError::Image)?;
    let service = ServiceSid::of(SERVICE_NAME);
    end_listed(&files, &service, failures, limit, Stamp::listed_processes)
}

/// Opens each process `list` names `hole.exe` that runs `image`, or an image an update renamed aside from it, other
/// than the calling one and those of `service`. An exiting namesake is among them: it has not gone, and may no longer say
/// which file it ran. A leftover, or a process still there, that cannot be told fails the whole listing.
///
/// A process is `service`'s if its token has that SID, or if it is the process `service_reading` names or a child of it.
/// The child of a service process that has exited is known by the SID alone.
pub fn processes_running_image(
    image: &Path,
    service: &ServiceSid,
    list: impl FnOnce() -> io::Result<Vec<ProcessListEntry>>,
    service_reading: impl FnOnce() -> io::Result<Reading>,
) -> io::Result<Vec<cosca::Process>> {
    // Before the files are opened: whatever image a listed process runs is then in place already, or renamed aside.
    let listed = list()?;
    // After the list: a service that started before it is named now.
    let named = NamedService::of(service_reading()?)?;
    let (files, failures) = image_files(image)?;
    if let Some(failure) = failures.into_iter().next() {
        return Err(io::Error::other(failure));
    }
    let mut running = Vec::new();
    for stamp in namesakes(&listed, &[Stamp::current()]) {
        let failed = |failure| {
            io::Error::other(EndFailure::Process {
                pid: stamp.pid,
                failure,
            })
        };
        let looked = look(stamp, &files, service).map_err(failed)?;
        let handle = match looked {
            Looked::Settled(Found::NotRunning) => continue,
            Looked::Settled(Found::Service) => continue,
            Looked::Settled(Found::Exiting { process, .. }) => process,
            Looked::RunsImage(process) => process,
        };
        if let Some(named) = &named {
            if named.has(stamp, &handle).map_err(failed)? {
                continue;
            }
        }
        // `handle` keeps the id from being given to another process while it is opened again.
        running.extend(cosca::Process::open_pid(stamp.pid).map_err(io::Error::other)?);
        drop(handle);
    }
    Ok(running)
}

/// The process the service manager names as the service's.
struct NamedService {
    process: Stamp,
    /// How far the service manager's word for it goes.
    trust: ReportedPid,
}

impl NamedService {
    /// The process `reading` names, if it names one that is still there.
    fn of(reading: Reading) -> io::Result<Option<Self>> {
        let Some(pid) = reading.process_to_hold() else {
            return Ok(None);
        };
        let trust = reading.observed.reported_pid();
        Ok(Stamp::of_listed_process(pid)?.map(|process| Self { process, trust }))
    }

    /// Whether the process `stamp`, held open as `process`, is the service's process or a child of it. A failure if the
    /// service manager may have named another program's process.
    fn has(&self, stamp: Stamp, process: &OwnedHandle) -> Result<bool, ProcessFailure> {
        let info = extended_basic_information(process).map_err(ProcessFailure::AskService)?;
        if !self.is_or_started(stamp, info.BasicInfo.InheritedFromUniqueProcessId) {
            return Ok(false);
        }
        if self.trust.is_a_claim_about_the_service() {
            return Ok(true);
        }
        Err(ProcessFailure::AskService(io::Error::other(
            "the service is starting or stopping, and the id reported for it may be another process's",
        )))
    }

    /// Whether `stamp` is the named process, or its child by `parent`, the id of the process that started it. The id may
    /// have passed to the named process since, which then started after `stamp`.
    fn is_or_started(&self, stamp: Stamp, parent: usize) -> bool {
        stamp == self.process || (parent == self.process.pid as usize && self.process.created <= stamp.created)
    }
}

/// The processes in `listed` whose name starts with `hole.exe`, other than those in `seen`.
fn namesakes(listed: &[ProcessListEntry], seen: &[Stamp]) -> Vec<Stamp> {
    let name: Vec<u16> = LIVE_BINARY.encode_utf16().collect();
    listed
        .iter()
        .filter(|process| starts_with(&process.name, &name))
        .map(ProcessListEntry::stamp)
        .filter(|stamp| !seen.contains(stamp))
        .collect()
}

/// `image` and its leftovers, opened through one handle on their folder, with each failure to tell or
/// open a leftover.
fn image_files(image: &Path) -> io::Result<(Vec<OwnedHandle>, Vec<EndFailure>)> {
    let (Some(folder), Some(name)) = (image.parent(), image.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the image path names no file in a folder",
        ));
    };
    let folder = ReadDir::open(folder)?;
    let mut files = vec![folder.open_for_execute(name)?.into()];
    let Leftovers { names, mut failures } = leftovers_in(&folder, name);
    for file in names {
        match folder.open_for_execute(&file) {
            Ok(opened) => files.push(opened.into()),
            // Deleted since the listing: nothing runs it.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => failures.push(LeftoverFailure::Open { file, error }),
        }
    }
    Ok((files, failures.into_iter().map(EndFailure::Leftover).collect()))
}

/// [`end_processes_running`] of the processes `list` lists that run one of `files`, where `service` is the service's SID,
/// adding to `failures`.
fn end_listed(
    files: &[OwnedHandle],
    service: &ServiceSid,
    mut failures: Vec<EndFailure>,
    limit: Duration,
    mut list: impl FnMut() -> io::Result<Vec<ProcessListEntry>>,
) -> Result<EndReport, EndProcessesError> {
    let deadline = Instant::now() + limit;
    let mut seen = vec![Stamp::current()];
    let mut report = EndReport::default();
    let mut expired = false;
    let mut last_list = false;
    loop {
        let listed = match list() {
            Ok(listed) => listed,
            Err(error) => {
                failures.push(EndFailure::List(error));
                break;
            }
        };
        let new = namesakes(&listed, &seen);
        if new.is_empty() {
            break;
        }
        seen.extend(&new);

        let mut exiting = Vec::new();
        for stamp in new {
            match end_if_running(stamp, files, service, last_list) {
                Ok(Found::NotRunning) => {}
                Ok(Found::Service) => {
                    tracing::warn!(pid = stamp.pid, "found a process of the service, and did not end it");
                    report.services_left.push(stamp.pid);
                }
                Ok(Found::Exiting { process, ran_image }) => exiting.push((stamp, process, ran_image)),
                Err(failure) => failures.push(EndFailure::Process {
                    pid: stamp.pid,
                    failure,
                }),
            }
        }
        for (stamp, process, ran_image) in exiting {
            let until = if last_list { Instant::now() } else { deadline };
            match exits_by(&process, until) {
                Ok(true) => report.exited += usize::from(ran_image),
                Ok(false) => {
                    failures.push(still_running(&stamp));
                    expired = true;
                }
                Err(error) => failures.push(EndFailure::Process {
                    pid: stamp.pid,
                    failure: ProcessFailure::Wait(error),
                }),
            }
        }
        if last_list {
            failures.push(EndFailure::NotSettled);
            break;
        }
        // A program that keeps starting new processes would otherwise keep the pass going for ever.
        last_list = expired || Instant::now() >= deadline;
    }
    if failures.is_empty() {
        Ok(report)
    } else {
        Err(EndProcessesError::Unfinished { report, failures })
    }
}

fn still_running(stamp: &Stamp) -> EndFailure {
    EndFailure::Process {
        pid: stamp.pid,
        failure: ProcessFailure::StillRunning,
    }
}

/// A listed process, once the pass has dealt with it.
enum Found {
    /// It runs none of the files, or has exited.
    NotRunning,
    /// It is the service's, and is not ended. It has not exited, though it may be exiting, or cannot be asked whether it
    /// has.
    Service,
    /// Its exit has begun: ended here, or already under way. `ran_image` is whether it said that it ran one of the files.
    Exiting { process: OwnedHandle, ran_image: bool },
}

/// What [`look`] found a listed process to be.
enum Looked {
    /// There is nothing to do to it.
    Settled(Found),
    /// It runs one of the files, is not the service's, and was not found to be exiting.
    RunsImage(OwnedHandle),
}

/// Ends the process `stamp` if it runs one of `files` and is not `service`'s. With `only_report`, that is a failure
/// instead, unless its exit has begun, and nothing is ended.
fn end_if_running(
    stamp: Stamp,
    files: &[OwnedHandle],
    service: &ServiceSid,
    only_report: bool,
) -> Result<Found, ProcessFailure> {
    let process = match look(stamp, files, service)? {
        Looked::Settled(found) => return Ok(found),
        Looked::RunsImage(process) => process,
    };
    if only_report {
        return unless_exiting(stamp.pid, process, true, ProcessFailure::FirstListedAfterLimit);
    }
    match end_process(stamp.pid).map_err(ScmCallError::into_io_unlogged) {
        Ok(()) => Ok(Found::Exiting {
            process,
            ran_image: true,
        }),
        // A process that is already exiting refuses to be ended.
        Err(error) => unless_exiting(stamp.pid, process, true, ProcessFailure::End(error)),
    }
}

/// What the process `stamp` is: whether it runs one of `files`, and whether it is `service`'s. Ends nothing.
fn look(stamp: Stamp, files: &[OwnedHandle], service: &ServiceSid) -> Result<Looked, ProcessFailure> {
    let process = match open(stamp.pid, HOLD_ACCESS) {
        Ok(process) => process,
        Err(error) => {
            return match stamp.is_running() {
                // It has exited, so there is nothing to ask.
                Ok(false) => Ok(Looked::Settled(Found::NotRunning)),
                Ok(true) => Err(ProcessFailure::Ask(error)),
                Err(unread) => {
                    tracing::info!(
                        pid = stamp.pid,
                        error = &unread as &dyn std::error::Error,
                        "whether the process is running could not be read"
                    );
                    Err(ProcessFailure::Ask(error))
                }
            };
        }
    };
    // SAFETY: `process` is a live handle with the limited query right.
    let created = unsafe { creation_time_of(HANDLE(process.as_raw_handle())) }.map_err(ProcessFailure::AskStart)?;
    if created != stamp.created {
        // The listed process has exited, and its id is another's now.
        return Ok(Looked::Settled(Found::NotRunning));
    }
    let unread_token = match service.is_in_token_of(&process) {
        Ok(true) => return Ok(Looked::Settled(service_unless_exited(stamp.pid, &process))),
        Ok(false) => None,
        Err(error) => Some(error),
    };
    // The handle keeps the id from being given to another process from here on.
    match runs_any(stamp.pid, files) {
        Ok(true) => {}
        // An exiting process runs no file any more, so it may have run one of these.
        Ok(false) => return not_running_or_exiting(stamp.pid, process, unread_token).map(Looked::Settled),
        Err(error) => {
            // The failure does not carry this one.
            log_unread_token(stamp.pid, unread_token);
            return unless_exiting(stamp.pid, process, false, ProcessFailure::Ask(error)).map(Looked::Settled);
        }
    }
    // It may be the service's.
    if let Some(unread) = unread_token {
        let failure = ProcessFailure::AskService(unread.into_io_unlogged());
        let exiting = unless_exiting(stamp.pid, process, true, failure)?;
        // No failure carries it.
        log_unread_token(stamp.pid, unread_token);
        return Ok(Looked::Settled(exiting));
    }
    Ok(Looked::RunsImage(process))
}

/// What `process`, whose id is `pid` and whose token is the service's, is: a process that has exited keeps its token. One
/// that cannot be asked whether it has exited counts as running.
fn service_unless_exited(pid: u32, process: &OwnedHandle) -> Found {
    match has_exited(process) {
        Ok(true) => Found::NotRunning,
        Ok(false) => Found::Service,
        Err(unread) => {
            tracing::warn!(
                pid,
                error = &unread as &dyn std::error::Error,
                "whether the process of the service has exited could not be read"
            );
            Found::Service
        }
    }
}

/// Logs why the token of process `pid` could not be read, if it could not. The line does not say whose token: the span
/// adds the id.
fn log_unread_token(pid: u32, unread: Option<ScmCallError>) {
    if let Some(unread) = unread {
        let _ = tracing::info_span!("service_check", pid).in_scope(|| unread.into_io());
    }
}

/// What `process`, whose id is `pid` and which says that it runs none of the files, is: partway through its exit it no
/// longer says which file it ran. If it cannot be told whether its exit has begun, that is a failure. `unread_token`: why
/// its token could not be read, if it could not.
fn not_running_or_exiting(
    pid: u32,
    process: OwnedHandle,
    unread_token: Option<ScmCallError>,
) -> Result<Found, ProcessFailure> {
    match exit_has_begun(&process) {
        Ok(true) => {
            log_unread_token(pid, unread_token);
            Ok(Found::Exiting {
                process,
                ran_image: false,
            })
        }
        // A program that only shares the name: its token does not matter, and it would be logged at each uninstall.
        Ok(false) => Ok(Found::NotRunning),
        Err(unread) => {
            log_unread_token(pid, unread_token);
            Err(ProcessFailure::AskExiting(unread))
        }
    }
}

/// `failure`, what is wrong with `process`, whose id is `pid`, unless its exit has begun, which explains the failure.
fn unless_exiting(
    pid: u32,
    process: OwnedHandle,
    ran_image: bool,
    failure: ProcessFailure,
) -> Result<Found, ProcessFailure> {
    match exit_has_begun(&process) {
        Ok(true) => Ok(Found::Exiting { process, ran_image }),
        Ok(false) => Err(failure),
        Err(unread) => {
            tracing::info!(
                pid,
                error = &unread as &dyn std::error::Error,
                "whether the process is exiting could not be read"
            );
            Err(failure)
        }
    }
}

fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> io::Result<OwnedHandle> {
    // SAFETY: plain FFI call; no pointer is passed.
    let handle = unsafe { OpenProcess(access, false, pid) }
        .map_err(|e| ScmCall::OpenProcess.failed_with_windows(&e).into_io_unlogged())?;
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

/// Whether `process` exits before `deadline`.
fn exits_by(process: &OwnedHandle, deadline: Instant) -> io::Result<bool> {
    let left = deadline.saturating_duration_since(Instant::now()).as_millis();
    let millis = u32::try_from(left).unwrap_or(INFINITE).min(INFINITE - 1);
    // A failure bound on an exit that may never come: no exit is read from its expiry.
    // SAFETY: `process` is a live handle with the right to wait for it.
    let waited = unsafe { WaitForSingleObject(HANDLE(process.as_raw_handle()), millis) };
    if waited == WAIT_OBJECT_0 {
        Ok(true)
    } else if waited == WAIT_TIMEOUT {
        Ok(false)
    } else {
        Err(ScmCall::WaitForSingleObject.failed_with(&io::Error::last_os_error()))
    }
}

/// Whether process `pid` runs any of `files`.
fn runs_any(pid: u32, files: &[OwnedHandle]) -> io::Result<bool> {
    let process = open(pid, IMAGE_QUERY_ACCESS)?;
    for file in files {
        if runs(&process, file)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `process`, opened with [`IMAGE_QUERY_ACCESS`], runs `file`, opened by [`ReadDir::open_for_execute`], whatever
/// name either was opened or started by. Partway through its exit a process answers no for its own file too (measured on
/// Windows 11 26100).
fn runs(process: &OwnedHandle, file: &OwnedHandle) -> io::Result<bool> {
    let mut file = HANDLE(file.as_raw_handle());
    // SAFETY: `process` is live with the query right; the buffer is the one `HANDLE` the class reads.
    let status = unsafe {
        NtQueryInformationProcess(
            HANDLE(process.as_raw_handle()),
            ProcessImageFileMapping,
            (&raw mut file).cast(),
            size_of::<HANDLE>() as u32,
            std::ptr::null_mut(),
        )
    };
    match status {
        STATUS_SUCCESS => Ok(true),
        STATUS_UNSUCCESSFUL => Ok(false),
        failed => Err(query_failed(failed)),
    }
}

/// `IsProcessDeleting` in the flags of `PROCESS_EXTENDED_BASIC_INFORMATION`, its third bit in `ntddk.h`.
const IS_PROCESS_DELETING: u32 = 1 << 2;

/// Whether the exit of `process`, opened with [`HOLD_ACCESS`], has begun. The flag is set before the process stops
/// answering for its file, and stays set (measured on Windows 11 26100).
fn exit_has_begun(process: &OwnedHandle) -> io::Result<bool> {
    let info = extended_basic_information(process)?;
    // SAFETY: the kernel wrote the flags, and every bit pattern is a `u32`.
    Ok(unsafe { info.Anonymous.Flags } & IS_PROCESS_DELETING != 0)
}

/// What the kernel says of `process`, opened with [`HOLD_ACCESS`].
fn extended_basic_information(process: &OwnedHandle) -> io::Result<PROCESS_EXTENDED_BASIC_INFORMATION> {
    let mut info = PROCESS_EXTENDED_BASIC_INFORMATION {
        Size: size_of::<PROCESS_EXTENDED_BASIC_INFORMATION>(),
        ..Default::default()
    };
    // SAFETY: `process` is live with the limited query right; `info` is the struct of the size passed.
    let status = unsafe {
        NtQueryInformationProcess(
            HANDLE(process.as_raw_handle()),
            ProcessBasicInformation,
            (&raw mut info).cast(),
            size_of::<PROCESS_EXTENDED_BASIC_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status != STATUS_SUCCESS {
        return Err(query_failed(status));
    }
    Ok(info)
}

fn query_failed(status: NTSTATUS) -> io::Error {
    // SAFETY: plain FFI call.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}

#[cfg(test)]
#[path = "image_processes_tests.rs"]
pub(crate) mod image_processes_tests;
