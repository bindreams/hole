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
//! left the service's restart on, and the SCM would start the service again. The MSI that runs this pass registered the
//! service with its SID, so the token alone identifies it.
//!
//! [`old_name`]: crate::cutover::os::windows::old_name

use std::ffi::OsString;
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
use crate::disable_record::{creation_time_of, ProcessListEntry, Stamp};
use crate::service_scm::call_error::{ScmCall, ScmCallError};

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
    /// Before the first list: nothing was ended.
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
    /// After a list was read: the processes of the files opened by then are ended.
    #[error("the image could not be opened: {0}")]
    Image(io::Error),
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
    /// The ids of the `HoleBridge` processes running the image, which are left running.
    pub services_left: Vec<u32>,
}

/// Ends every process that runs `image`, or an image an update renamed aside from it, and whose name starts with
/// `hole.exe`, other than the calling one. Waits until each has exited and lists again, until a list shows nothing new.
/// All waits together take `limit` at most, and a process still there then is a failure. One last list is read after
/// that, and nothing in it is ended: each new process in it that runs one of the images is a failure, unless it is the
/// service's or has exited by then, and anything new in it is one ([`EndFailure::NotSettled`]). A list that cannot be
/// read is a failure and ends the pass.
pub fn end_processes_running(image: &Path, limit: Duration) -> Result<EndReport, EndProcessesError> {
    let (files, failures) = ImageFiles::open(image).map_err(EndProcessesError::Image)?;
    end_listed(files, failures, limit, Stamp::listed_processes)
}

/// An image and its leftovers, as files opened by their names in one folder.
///
/// An update may change what a name leads to at any time, so the names are read again for each list, and what they led to
/// before stays open: a process may still run it.
struct ImageFiles {
    folder: ReadDir,
    name: OsString,
    opened: Vec<OwnedHandle>,
}

impl ImageFiles {
    /// Those of `image`, with each failure to tell or open a leftover.
    fn open(image: &Path) -> io::Result<(Self, Vec<EndFailure>)> {
        let (Some(folder), Some(name)) = (image.parent(), image.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the image path names no file in a folder",
            ));
        };
        let mut files = ImageFiles {
            folder: ReadDir::open(folder)?,
            name: name.to_owned(),
            opened: Vec::new(),
        };
        let mut failures = Vec::new();
        files.add(&mut failures)?;
        Ok((files, failures))
    }

    /// Opens what the names lead to now, and keeps it with the rest. No file at the image's name is no failure. A failure
    /// to open the image is returned, once the leftovers are opened; theirs are added to `failures`, unless they are in
    /// it already.
    fn add(&mut self, failures: &mut Vec<EndFailure>) -> io::Result<()> {
        // The image first: an update renames it aside, so a leftover then has the file this did not find.
        let image = self.folder.open_for_execute(&self.name);
        let Leftovers {
            names,
            failures: mut failed,
        } = leftovers_in(&self.folder, &self.name);
        for file in names {
            match self.folder.open_for_execute(&file) {
                Ok(opened) => self.opened.push(opened.into()),
                // Deleted or renamed back since the listing.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => failed.push(LeftoverFailure::Open { file, error }),
            }
        }
        for failure in failed {
            let known = failures
                .iter()
                .any(|known| matches!(known, EndFailure::Leftover(known) if failure.repeats(known)));
            if !known {
                failures.push(EndFailure::Leftover(failure));
            }
        }
        match image {
            Ok(opened) => self.opened.push(opened.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

/// [`end_processes_running`] of the processes `list` lists that run one of `files`, adding to `failures`. `files` were
/// opened before the first list is read, because an update that fails moves its new image out of the folder again.
fn end_listed(
    mut files: ImageFiles,
    mut failures: Vec<EndFailure>,
    limit: Duration,
    mut list: impl FnMut() -> io::Result<Vec<ProcessListEntry>>,
) -> Result<EndReport, EndProcessesError> {
    let deadline = Instant::now() + limit;
    let service = ServiceSid::of(SERVICE_NAME);
    let name: Vec<u16> = LIVE_BINARY.encode_utf16().collect();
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
        let new: Vec<Stamp> = listed
            .iter()
            .filter(|process| starts_with(&process.name, &name))
            .map(ProcessListEntry::stamp)
            .filter(|stamp| !seen.contains(stamp))
            .collect();
        if new.is_empty() {
            break;
        }
        seen.extend(&new);

        // After the list, so that a process in it runs a file that had one of the names by now.
        if let Err(error) = files.add(&mut failures) {
            if !failures.iter().any(|known| matches!(known, EndFailure::Image(_))) {
                failures.push(EndFailure::Image(error));
            }
        }

        let mut exiting = Vec::new();
        for stamp in new {
            match end_if_running(stamp, &files.opened, &service, last_list) {
                Ok(Found::NotRunning) => {}
                Ok(Found::Service) => {
                    tracing::warn!(pid = stamp.pid, "left a process of the service running");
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
    /// It is the service's, and left running.
    Service,
    /// Its exit has begun: ended here, or already under way. `ran_image` is whether it said that it ran one of the files.
    Exiting { process: OwnedHandle, ran_image: bool },
}

/// Ends the process `stamp` if it runs one of `files` and is not `service`'s. With `only_report`, that is a failure
/// instead, unless its exit has begun, and nothing is ended.
fn end_if_running(
    stamp: Stamp,
    files: &[OwnedHandle],
    service: &ServiceSid,
    only_report: bool,
) -> Result<Found, ProcessFailure> {
    let process = match open(stamp.pid, HOLD_ACCESS) {
        Ok(process) => process,
        Err(error) => {
            return match stamp.is_running() {
                // It has exited, so there is nothing to ask.
                Ok(false) => Ok(Found::NotRunning),
                Ok(true) => Err(ProcessFailure::Ask(error)),
                Err(unread) => {
                    tracing::debug!(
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
    let created = unsafe { creation_time_of(HANDLE(process.as_raw_handle())) }.map_err(ProcessFailure::Ask)?;
    if created != stamp.created {
        // The listed process has exited, and its id is another's now.
        return Ok(Found::NotRunning);
    }
    // The handle keeps the id from being given to another process from here on.
    match runs_any(stamp.pid, files) {
        Ok(true) => {}
        // An exiting process runs no file any more, so it may have run one of these.
        Ok(false) => return unless_exiting(stamp.pid, process, false, Ok(Found::NotRunning)),
        Err(error) if matches!(service.is_in_token_of(&process), Ok(true)) => {
            tracing::debug!(
                pid = stamp.pid,
                error = &error as &dyn std::error::Error,
                "the service's process could not be asked which file it runs"
            );
            return unless_exiting(stamp.pid, process, false, Ok(Found::Service));
        }
        Err(error) => return unless_exiting(stamp.pid, process, false, Err(ProcessFailure::Ask(error))),
    }
    match service.is_in_token_of(&process) {
        Ok(true) => unless_exiting(stamp.pid, process, true, Ok(Found::Service)),
        Err(error) => unless_exiting(stamp.pid, process, true, Err(ProcessFailure::Ask(error))),
        Ok(false) if only_report => {
            unless_exiting(stamp.pid, process, true, Err(ProcessFailure::FirstListedAfterLimit))
        }
        Ok(false) => match end_process(stamp.pid).map_err(ScmCallError::into_io_unlogged) {
            Ok(()) => Ok(Found::Exiting {
                process,
                ran_image: true,
            }),
            // A process that is already exiting refuses to be ended.
            Err(error) => unless_exiting(stamp.pid, process, true, Err(ProcessFailure::End(error))),
        },
    }
}

/// `otherwise`, the answer for `process`, whose id is `pid`, unless its exit has begun. If that cannot be read, a failure
/// stands and so does a process of the service, but one that is said to run none of the files may be exiting.
fn unless_exiting(
    pid: u32,
    process: OwnedHandle,
    ran_image: bool,
    otherwise: Result<Found, ProcessFailure>,
) -> Result<Found, ProcessFailure> {
    match exit_has_begun(&process) {
        Ok(true) => Ok(Found::Exiting { process, ran_image }),
        Ok(false) => otherwise,
        Err(unread) if matches!(otherwise, Ok(Found::NotRunning)) => Err(ProcessFailure::AskExiting(unread)),
        Err(unread) => {
            tracing::debug!(
                pid,
                error = &unread as &dyn std::error::Error,
                "whether the process is exiting could not be read"
            );
            otherwise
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
