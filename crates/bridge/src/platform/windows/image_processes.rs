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
//! A process of the `HoleBridge` service is left running: stopping it is `hole bridge uninstall`'s job. If that failed, it
//! left the service's restart on, and the SCM would start the service again. Its token says that it is the service's, or
//! the SCM does, for one started before the service had its SID.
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
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::leftovers::{leftovers_in, starts_with, LeftoverFailure, Leftovers};
use super::service_processes::end_process;
use super::service_sid::ServiceSid;
use super::stop_session::ServiceProbe;
use super::{open_error_is_absent, scm_failure, LIVE_BINARY, SERVICE_NAME};
use crate::disable_record::{creation_time_of, ProcessListEntry, Stamp};
use crate::service_scm::call_error::{ScmCall, ScmCallError};
use crate::service_scm::hold::ProcessSource;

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
    /// The pass ended what it could. Each failure is something it could not do.
    #[error("{}", described(.0))]
    Unfinished(Vec<EndFailure>),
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
}

/// Why a process may still be running the image.
#[derive(Debug, thiserror::Error)]
pub enum ProcessFailure {
    #[error("could not be asked which file it runs: {0}")]
    Ask(io::Error),
    #[error("could not be ended: {0}")]
    End(io::Error),
    #[error("could not be waited for: {0}")]
    Wait(io::Error),
    #[error("was still running when the time limit passed")]
    StillRunning,
}

/// What [`end_processes_running`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EndReport {
    /// How many processes running the image have exited: ended here, or already exiting.
    pub exited: usize,
    /// The ids of the `HoleBridge` processes running the image, which are left running.
    pub services_left: Vec<u32>,
}

/// Ends every process that runs `image`, or an image an update renamed aside from it, and whose name starts with
/// `hole.exe`, other than the calling one. Waits until each has exited and lists again, until a list shows nothing new.
/// All waits together take `limit` at most. A process first listed after that is ended too, but not waited for. One that
/// is still running then is a failure.
pub fn end_processes_running(image: &Path, limit: Duration) -> Result<EndReport, EndProcessesError> {
    let (files, failures) = image_files(image).map_err(EndProcessesError::Image)?;
    end_listed(&files, failures, limit, Stamp::listed_processes, reported_service_pid)
}

/// `image` and its leftovers, opened through one handle on their folder, with each failure to tell or open a leftover.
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

/// [`end_processes_running`] of the processes `list` lists that run one of `files`, adding to `failures`. `service_pid`
/// reads the id of the process the SCM reports for the service, `None` if it reports none.
fn end_listed(
    files: &[OwnedHandle],
    mut failures: Vec<EndFailure>,
    limit: Duration,
    mut list: impl FnMut() -> io::Result<Vec<ProcessListEntry>>,
    service_pid: impl Fn() -> io::Result<Option<u32>>,
) -> Result<EndReport, EndProcessesError> {
    let deadline = Instant::now() + limit;
    let sid = ServiceSid::of(SERVICE_NAME);
    let is_the_service = |pid, process: &OwnedHandle| is_the_service(pid, process, &sid, &service_pid);
    let name: Vec<u16> = LIVE_BINARY.encode_utf16().collect();
    let mut seen = vec![Stamp::current()];
    let mut report = EndReport::default();
    let mut expired = false;
    loop {
        let listed = match list() {
            Ok(listed) => listed,
            Err(error) => {
                failures.push(EndFailure::List(error));
                break;
            }
        };
        let new: Vec<Stamp> = listed
            .iter()
            .filter(|process| starts_with(&process.name, &name))
            .map(ProcessListEntry::stamp)
            .filter(|stamp| !seen.contains(stamp))
            .collect();
        if new.is_empty() {
            break;
        }
        let first_list = seen.len() == 1;
        // A program that keeps starting new processes would otherwise keep the pass going for ever.
        let last_list = !first_list && (expired || Instant::now() >= deadline);
        seen.extend(&new);

        let mut exiting = Vec::new();
        for stamp in new {
            match end_if_running(stamp, files, is_the_service) {
                Ok(Found::NotRunning) => {}
                Ok(Found::Service) => {
                    tracing::info!(pid = stamp.pid, "left a process of the service running");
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
            match exits_by(&process, deadline) {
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
            break;
        }
    }
    if failures.is_empty() {
        Ok(report)
    } else {
        Err(EndProcessesError::Unfinished(failures))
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
    /// It is the service's, and left running.
    Service,
    /// Its exit has begun: ended here, or already under way. `ran_image` is whether it said that it ran one of the files.
    Exiting { process: OwnedHandle, ran_image: bool },
}

/// Ends the process `stamp` if it runs one of `files` and is not the service's.
fn end_if_running(
    stamp: Stamp,
    files: &[OwnedHandle],
    is_the_service: impl Fn(u32, &OwnedHandle) -> io::Result<bool>,
) -> Result<Found, ProcessFailure> {
    let process = match open(stamp.pid, HOLD_ACCESS) {
        Ok(process) => process,
        // It has exited, so there is nothing to ask.
        Err(_) if matches!(stamp.is_running(), Ok(false)) => return Ok(Found::NotRunning),
        Err(error) => return Err(ProcessFailure::Ask(error)),
    };
    // SAFETY: `process` is a live handle with the limited query right.
    let created = unsafe { creation_time_of(HANDLE(process.as_raw_handle())) }.map_err(ProcessFailure::Ask)?;
    if created != stamp.created {
        // The listed process has exited, and its id is another's now.
        return Ok(Found::NotRunning);
    }
    // The handle keeps the id from being given to another process from here on.
    match runs_any(stamp.pid, files) {
        Ok(true) => {}
        // An exiting process runs no file any more, so it may have run one of these.
        Ok(false) => {
            return Ok(match exit_has_begun(&process).map_err(ProcessFailure::Ask)? {
                true => Found::Exiting {
                    process,
                    ran_image: false,
                },
                false => Found::NotRunning,
            })
        }
        Err(_) if matches!(is_the_service(stamp.pid, &process), Ok(true)) => return Ok(Found::Service),
        Err(error) => return unless_exiting(process, false, ProcessFailure::Ask(error)),
    }
    match is_the_service(stamp.pid, &process) {
        Ok(true) => Ok(Found::Service),
        Err(error) => unless_exiting(process, true, ProcessFailure::Ask(error)),
        Ok(false) => match end_process(stamp.pid).map_err(ScmCallError::into_io_unlogged) {
            Ok(()) => Ok(Found::Exiting {
                process,
                ran_image: true,
            }),
            // A process that is already exiting refuses to be ended.
            Err(error) => unless_exiting(process, true, ProcessFailure::End(error)),
        },
    }
}

/// `failure` to ask or end `process`, unless its exit has begun, which explains the failure.
fn unless_exiting(process: OwnedHandle, ran_image: bool, failure: ProcessFailure) -> Result<Found, ProcessFailure> {
    match exit_has_begun(&process) {
        Ok(true) => Ok(Found::Exiting { process, ran_image }),
        Ok(false) | Err(_) => Err(failure),
    }
}

/// Whether `process`, whose id is `pid`, is the service's: its token carries `sid`, or `service_pid` reads its id. The
/// handle keeps that id from being given to another process, and the caller has checked its creation time.
fn is_the_service(
    pid: u32,
    process: &OwnedHandle,
    sid: &ServiceSid,
    service_pid: impl Fn() -> io::Result<Option<u32>>,
) -> io::Result<bool> {
    let carries_sid = sid.is_in_token_of(process);
    if matches!(carries_sid, Ok(true)) || service_pid()? == Some(pid) {
        return Ok(true);
    }
    carries_sid
}

/// The id of the process the SCM reports for the service, `None` if it reports none or there is no service.
fn reported_service_pid() -> io::Result<Option<u32>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_failure(ScmCall::OpenScManager, e))?;
    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(service) => service,
        Err(e) if open_error_is_absent(&e) => return Ok(None),
        Err(e) => return Err(scm_failure(ScmCall::OpenService, e)),
    };
    let reading = ServiceProbe {
        service: &service,
        sid: &ServiceSid::of(SERVICE_NAME),
    }
    .read()?;
    Ok(reading.process_to_hold())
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
    // SAFETY: the kernel wrote the flags, and every bit pattern is a `u32`.
    Ok(unsafe { info.Anonymous.Flags } & IS_PROCESS_DELETING != 0)
}

fn query_failed(status: NTSTATUS) -> io::Error {
    // SAFETY: plain FFI call.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}

#[cfg(test)]
#[path = "image_processes_tests.rs"]
mod image_processes_tests;
