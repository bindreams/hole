//! The processes running one executable image, which the MSI's uninstall ends before it removes the image.
//!
//! Windows Installer moves an image in use aside and leaves its process running from a folder that no longer exists:
//! with Restart Manager off, or when the person declines to close the app, nothing it does ends the dashboard. The MSI
//! runs `hole end-processes` from the installed `hole.exe`, as LocalSystem, to end every other process running that
//! file: the app of each signed-in person, elevated or not, and any `hole` command still running.
//!
//! The Restart Manager names the processes using the file (`RmGetList`), by the file and not by a spelling of its
//! path. It also names processes that only hold the file open (Explorer reading its icon, a scanner), so one is ended
//! only if the file is its image ([`runs`]): asked of the file itself, so the name, 8.3 alias or hard link it was
//! started by makes no difference. A service is never ended, and the kernel's System process is passed over
//! ([`FileUser::fate`]).
//!
//! An in-place update renames the running image aside ([`old_name`]) and moves the new one onto its path; an app
//! started before it runs on from the old file. So the files asked about are the image and every such leftover beside
//! it ([`leftovers_in`]), named from the image file's long name however the image's path spells it.
//!
//! The image and its leftovers are opened, and the leftovers listed, through one handle on the image's folder
//! ([`ReadDir`]).
//!
//! A protected process is never Hole's, so one that may not be asked which file it runs is passed over.
//!
//! [`old_name`]: crate::cutover::os::windows::old_name

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use util::dir::ReadDir;

use windows::core::{PCWSTR, PWSTR};
use windows::Wdk::System::SystemServices::PROCESS_EXTENDED_BASIC_INFORMATION;
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation, ProcessImageFileMapping};
use windows::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, NTSTATUS, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
    WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, VOLUME_NAME_NONE,
};
use windows::Win32::System::RestartManager::{
    self as rm, RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY, RM_APP_TYPE,
    RM_PROCESS_INFO,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessInformation, OpenProcess, ProcessProtectionLevelInfo,
    PROCESS_PROTECTION_LEVEL_INFORMATION, PROTECTION_LEVEL_NONE,
};

use super::leftovers::{leftovers_in, LeftoverFailure, Leftovers};
use super::process_access::{IMAGE_HOLD_ACCESS, IMAGE_QUERY_ACCESS};
use super::service_processes::{open_listed_process_where, HeldProcesses, Membership};
use crate::disable_record::has_exited;
use crate::service_scm::call_error::{Win32Call, Win32CallError};
use crate::service_scm::hold::{Basis, Opened, Refusal};
use crate::service_scm::retire::{wait_out_survivors_with, Survivors};
use crate::service_scm::scan::{ListedProcess, ProcessEnumerator, ScanFinding, Undetermined};
use crate::service_scm::settle::ExitWait;

/// Why [`end_processes_running`] failed, by the step that failed. Only opening the image and asking the Restart Manager
/// about it fail before a process is ended; what the pass could not tell or ask about is reported after it
/// ([`Unfinished`]).
#[derive(Debug, thiserror::Error)]
pub enum EndProcessesError {
    #[error("the image could not be opened: {0}")]
    Image(io::Error),
    #[error("the Restart Manager could not be asked which processes use the image: {0}")]
    Session(io::Error),
    /// A scan failed; `left` is what the pass left before it.
    #[error("the processes running the image could not be found: {error}{}", also(.left))]
    Scan { error: io::Error, left: Unfinished },
    /// The wait on a process it ended failed; `left` is what the pass left besides.
    #[error("the exit of a process running the image could not be awaited: {error}{}", also(.left))]
    Wait { error: io::Error, left: Unfinished },
    /// The pass ended every process it could tell and end, waited until each had exited, and left these.
    #[error("{0}")]
    Unfinished(Unfinished),
}

/// What a pass could not tell, end or ask about. Each process it names may still run the image.
#[derive(Debug, Default)]
pub struct Unfinished {
    /// The processes the Restart Manager lists as using the image that could not be opened or read.
    pub unprobed: Vec<Undetermined>,
    /// The processes running the image that refused their end and that the last scan did not see exit.
    pub refused: Vec<Refusal>,
    /// Each failure to tell the image's leftovers or ask about one.
    pub leftovers: Vec<LeftoverFailure>,
}

impl Unfinished {
    fn is_empty(&self) -> bool {
        self.unprobed.is_empty() && self.refused.is_empty() && self.leftovers.is_empty()
    }
}

impl std::fmt::Display for Unfinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut clauses = Vec::new();
        if !self.unprobed.is_empty() {
            clauses.push(format!(
                "processes using the image could not be told from the others and may still run it: {}",
                described(&self.unprobed)
            ));
        }
        if !self.refused.is_empty() {
            let each: Vec<String> = self.refused.iter().map(ToString::to_string).collect();
            clauses.push(format!(
                "processes running the image could not be ended: {}",
                each.join(", ")
            ));
        }
        if !self.leftovers.is_empty() {
            let each: Vec<String> = self.leftovers.iter().map(ToString::to_string).collect();
            clauses.push(format!(
                "the leftovers of the image could not all be asked about: {}",
                each.join("; ")
            ));
        }
        f.write_str(&clauses.join("; and "))
    }
}

fn also(left: &Unfinished) -> String {
    if left.is_empty() {
        return String::new();
    }
    format!("; and {left}")
}

fn described(processes: &[Undetermined]) -> String {
    let each: Vec<String> = processes
        .iter()
        .map(|process| match process.code {
            Some(code) => format!("{} (Win32 code {code})", process.pid),
            None => process.pid.to_string(),
        })
        .collect();
    each.join(", ")
}

/// What [`end_processes_running`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndReport {
    /// How many processes running the image the pass held and waited out, ended here or exited on their own first. Two
    /// kinds are not counted: one that refused its end, even once it has exited, and one that was already exiting when
    /// it was asked which file it runs and could no longer say.
    pub exited: usize,
    /// The ids of the services the last listing named as using the image, which are left running ([`FileUser::fate`]).
    pub services_left: Vec<u32>,
}

/// Ends every process running `image`, or an image an update renamed aside from it, other than the calling one, and
/// returns once each has exited and a scan of its own finds none left ([`wait_out_survivors_with`]).
pub fn end_processes_running(image: &Path) -> Result<EndReport, EndProcessesError> {
    let (folder, file) = open_image(image).map_err(EndProcessesError::Image)?;
    // `image` may name the file by its 8.3 alias; an update names its leftovers from the file's long name.
    let named = long_name(&file).map_err(EndProcessesError::Image)?;
    let leftovers = leftovers_in(&folder, &named);
    end_processes_using(image, &folder, file, leftovers)
}

/// The folder of `image`, and the image opened through it ([`ReadDir::open_for_execute`]).
fn open_image(image: &Path) -> io::Result<(ReadDir, OwnedHandle)> {
    let (Some(folder), Some(name)) = (image.parent(), image.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the image path names no file in a folder",
        ));
    };
    let folder = ReadDir::open(folder)?;
    let file = folder.open_for_execute(name)?;
    Ok((folder, file.into()))
}

/// [`end_processes_running`] once `image` is opened as `image_file` through `folder`, its folder, and the leftovers in
/// it are listed.
fn end_processes_using(
    image: &Path,
    folder: &ReadDir,
    image_file: OwnedHandle,
    leftovers: Leftovers,
) -> Result<EndReport, EndProcessesError> {
    let session = RmSession::start().map_err(EndProcessesError::Session)?;
    end_processes_asking(session, image, folder, image_file, leftovers)
}

/// [`end_processes_using`] in `session`, which has been asked about no file yet.
fn end_processes_asking<S: FileSession>(
    session: S,
    image: &Path,
    folder: &ReadDir,
    image_file: OwnedHandle,
    leftovers: Leftovers,
) -> Result<EndReport, EndProcessesError> {
    session.register(image).map_err(EndProcessesError::Session)?;
    let (mut files, failures) = ask_about_leftovers(&session, image, folder, leftovers);
    files.insert(0, image_file);
    end_processes_listed_by(
        &mut ImageUsers {
            listing: session,
            files,
            services: Vec::new(),
            gone: Vec::new(),
        },
        failures,
    )
}

/// Opens each of `leftovers` through `folder`, the folder of `image`, and asks `session` about it by its path beside
/// `image`: the files a process may run, with every failure to tell or ask about one. A leftover deleted since it was
/// listed is no failure: nothing runs it. One that cannot be opened is not asked about; one the session cannot be asked
/// about may still be what a process listed for another file runs.
fn ask_about_leftovers<S: FileSession>(
    session: &S,
    image: &Path,
    folder: &ReadDir,
    leftovers: Leftovers,
) -> (Vec<OwnedHandle>, Vec<LeftoverFailure>) {
    let Leftovers { names, mut failures } = leftovers;
    let mut files = Vec::new();
    for file in names {
        match folder.open_for_execute(&file) {
            Ok(opened) => files.push(opened.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                failures.push(LeftoverFailure::Open { file, error });
                continue;
            }
        }
        if let Err(error) = session.register(&image.with_file_name(&file)) {
            failures.push(LeftoverFailure::Register { file, error });
        }
    }
    (files, failures)
}

/// [`end_processes_running`] of the processes `users` lists, reporting `leftovers` after it.
fn end_processes_listed_by<L: FileSession>(
    users: &mut ImageUsers<L>,
    leftovers: Vec<LeftoverFailure>,
) -> Result<EndReport, EndProcessesError> {
    let mut survivors = ImageSurvivors {
        users,
        processes: HeldProcesses::default(),
        undetermined: Vec::new(),
    };
    let waited = wait_out_survivors_with(&mut survivors, WaitFailure::Scan, WaitFailure::Wait);
    // What the last scan could not tell, and each refusal of a process it did not see exit, is left, whether the wait
    // ended or failed after it.
    let left = Unfinished {
        unprobed: std::mem::take(&mut survivors.undetermined),
        refused: survivors.take_refusals(),
        leftovers,
    };
    match waited {
        Err(WaitFailure::Scan(error)) => Err(EndProcessesError::Scan { error, left }),
        Err(WaitFailure::Wait(error)) => Err(EndProcessesError::Wait { error, left }),
        Ok(()) if !left.is_empty() => Err(EndProcessesError::Unfinished(left)),
        Ok(()) => Ok(EndReport {
            exited: survivors.processes.proven(),
            services_left: std::mem::take(&mut survivors.users.services),
        }),
    }
}

/// Which step of the wait failed.
enum WaitFailure {
    Scan(io::Error),
    Wait(io::Error),
}

/// The id Windows gives the kernel's System process, always: "The PID for System process is always 4"
/// (<https://learn.microsoft.com/en-us/archive/blogs/yongrhee/how-to-troubleshoot-high-cpu-in-the-system-process>).
const SYSTEM_PROCESS_ID: u32 = 4;

/// The bits of `RM_PROCESS_INFO::AppStatus` that mark a process as stopped.
const STOPPED: u32 = (rm::RmStatusStopped.0 | rm::RmStatusStoppedOther.0) as u32;

/// A process the Restart Manager lists as using one of the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileUser {
    /// The kernel's System process ([`SYSTEM_PROCESS_ID`]), listed for a file the kernel or a driver holds, as one
    /// being copied or renamed.
    System,
    /// A process that has stopped: the Restart Manager keeps listing it as long as the session lasts, marked so.
    Stopped,
    /// A service: one the Restart Manager gives a service name, whatever kind it gives it.
    Service,
    /// Any other process, of the kind the Restart Manager gives it.
    Process(RM_APP_TYPE),
}

/// What the pass does with a [`FileUser`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// End it, if it runs one of the files.
    End,
    /// Leave it running and name it in the report ([`EndReport::services_left`]).
    LeaveRunning,
    /// Leave it out: it is never Hole's.
    PassOver,
    /// Count it as gone, without opening it.
    Gone,
}

impl FileUser {
    fn of(user: &RM_PROCESS_INFO) -> FileUser {
        if user.Process.dwProcessId == SYSTEM_PROCESS_ID {
            return FileUser::System;
        }
        if user.AppStatus & STOPPED != 0 {
            return FileUser::Stopped;
        }
        // Defender's `MsMpEng.exe` is listed with its service name and the kind `RmCritical`.
        if user.strServiceShortName[0] != 0 {
            return FileUser::Service;
        }
        FileUser::Process(user.ApplicationType)
    }

    fn fate(self) -> Fate {
        match self {
            // It runs no image, and is never Hole's.
            FileUser::System => Fate::PassOver,
            FileUser::Stopped => Fate::Gone,
            // The bridge is `hole bridge uninstall`'s to stop. A retirement that fails leaves the install's
            // restart-on-failure in place, which the SCM fires on a process ended here: whether the bridge then runs
            // again would be a race between that restart, a second later, and `RemoveFiles`.
            FileUser::Service => Fate::LeaveRunning,
            // Listed as a service with no service name: left running all the same.
            FileUser::Process(rm::RmService) => Fate::LeaveRunning,
            FileUser::Process(rm::RmMainWindow) => Fate::End,
            FileUser::Process(rm::RmOtherWindow) => Fate::End,
            FileUser::Process(rm::RmConsole) => Fate::End,
            FileUser::Process(rm::RmExplorer) => Fate::End,
            // Restart Manager cannot shut it down: it is critical, or this caller lacks the right.
            FileUser::Process(rm::RmCritical) => Fate::End,
            FileUser::Process(rm::RmUnknownApp) => Fate::End,
            // A kind newer than these bindings: a process all the same.
            FileUser::Process(_) => Fate::End,
        }
    }
}

// The process's image =================================================================================================

/// The long name of `file`, whatever name it was opened by.
fn long_name(file: &OwnedHandle) -> io::Result<OsString> {
    let mut buffer = vec![0u16; 260];
    loop {
        // SAFETY: `file` is a live handle and `buffer` is writable for its length.
        // Only the last component is used, so no volume name is asked for: a volume with no drive letter has none.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(file.as_raw_handle()),
                &mut buffer,
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_NONE.0),
            )
        } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        // Too small: `len` is the size needed, its NUL included.
        if len >= buffer.len() {
            buffer.resize(len, 0);
            continue;
        }
        let path = PathBuf::from(OsString::from_wide(&buffer[..len]));
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the image's final path names no file"))?;
        return Ok(name.to_os_string());
    }
}

/// Whether `process`, opened with [`IMAGE_QUERY_ACCESS`], runs `file`, opened by [`ReadDir::open_for_execute`]: whether `file` is the
/// file its image was mapped from, however either was named. That holds through a hard link and after the file was
/// renamed. Partway through its exit, a process stops running any: the class then answers `STATUS_UNSUCCESSFUL` for its
/// own image too (measured on Windows 11 26100), so a "no" is only final for a process that is still alive
/// ([`ExitState`]).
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

/// What a process answered when asked whether it runs one of the files.
#[derive(Debug)]
enum ImageAnswer {
    /// It runs one of them.
    Runs,
    /// It runs none of them now ([`runs`]).
    RunsNone,
    /// It may not be asked, and is protected.
    Protected,
    /// It could not be asked.
    Unasked(io::Error),
}

impl ImageAnswer {
    /// What `process`, opened with [`IMAGE_QUERY_ACCESS`], answers about `files`.
    fn of(process: &OwnedHandle, files: &[OwnedHandle]) -> ImageAnswer {
        for file in files {
            match runs(process, file) {
                Ok(true) => return ImageAnswer::Runs,
                Ok(false) => {}
                Err(error) => return ImageAnswer::Unasked(error),
            }
        }
        ImageAnswer::RunsNone
    }

    /// What the answer makes of the process, whose exit `exit` reads after the answer was given.
    fn membership(self, exit: impl FnOnce() -> io::Result<ExitState>) -> io::Result<Membership> {
        match self {
            ImageAnswer::Runs => Ok(Membership::Wanted),
            ImageAnswer::RunsNone => Ok(match exit()? {
                // Still alive after the answer, so alive when it gave it: it runs another file.
                ExitState::Alive => Membership::NotWanted,
                ExitState::Exiting => Membership::Exiting,
                ExitState::Exited => Membership::Exited,
            }),
            // No Hole process is protected.
            ImageAnswer::Protected => Ok(Membership::NotWanted),
            ImageAnswer::Unasked(error) => match exit() {
                Ok(ExitState::Alive) => Err(error),
                Ok(ExitState::Exiting) => Ok(Membership::Exiting),
                Ok(ExitState::Exited) => Ok(Membership::Exited),
                Err(read) => {
                    tracing::warn!(
                        error = &read as &dyn std::error::Error,
                        "whether a process that could not be asked which file it runs is exiting could not be read"
                    );
                    Err(error)
                }
            },
        }
    }
}

/// How far a process's exit has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitState {
    /// It has not begun.
    Alive,
    /// It has begun and is not complete.
    Exiting,
    /// It is complete.
    Exited,
}

impl ExitState {
    /// The state of `process`, opened with [`IMAGE_HOLD_ACCESS`].
    fn of(process: &OwnedHandle) -> io::Result<ExitState> {
        if !is_deleting(process)? {
            return Ok(ExitState::Alive);
        }
        if has_exited(process)? {
            return Ok(ExitState::Exited);
        }
        Ok(ExitState::Exiting)
    }
}

/// `IsProcessDeleting` in the flags of `PROCESS_EXTENDED_BASIC_INFORMATION`, its third bit in `ntddk.h`.
const IS_PROCESS_DELETING: u32 = 1 << 2;

/// Whether the exit of `process`, opened with [`IMAGE_HOLD_ACCESS`], has begun. The flag is set before the process drops
/// its image, and stays set (measured on Windows 11 26100).
fn is_deleting(process: &OwnedHandle) -> io::Result<bool> {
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

/// The failure of an `NtQueryInformationProcess` that answered `status`.
fn query_failed(status: NTSTATUS) -> io::Error {
    Win32CallError {
        call: Win32Call::NtQueryInformationProcess,
        // SAFETY: plain FFI call.
        code: unsafe { RtlNtStatusToDosError(status) },
    }
    .into_io_unlogged()
}

/// Whether `process`, held as process `pid` with [`IMAGE_HOLD_ACCESS`], runs any of `files`, asked through a second
/// handle with [`IMAGE_QUERY_ACCESS`]; the held one keeps the id from being reused meanwhile.
fn membership_of(pid: u32, process: &OwnedHandle, files: &[OwnedHandle]) -> io::Result<Membership> {
    // SAFETY: plain FFI call; no pointer is passed.
    let answer = match unsafe { OpenProcess(IMAGE_QUERY_ACCESS, false, pid) } {
        Ok(handle) => {
            // SAFETY: `OpenProcess` returned a new handle this value now owns.
            let query = unsafe { OwnedHandle::from_raw_handle(handle.0) };
            ImageAnswer::of(&query, files)
        }
        Err(e) => {
            let refused = Win32Call::OpenProcess.failed_with_windows(&e).into_io_unlogged();
            answer_when_refused(pid, refused, is_protected(process))
        }
    };
    answer.membership(|| ExitState::of(process))
}

/// The answer of held process `pid`, which may not be asked which file it runs (`refused`), by `protected`, whether it
/// is protected.
fn answer_when_refused(pid: u32, refused: io::Error, protected: io::Result<bool>) -> ImageAnswer {
    match protected {
        Ok(true) => ImageAnswer::Protected,
        Ok(false) => ImageAnswer::Unasked(refused),
        Err(read) => {
            tracing::warn!(
                pid,
                error = &read as &dyn std::error::Error,
                "whether a process that may not be asked which file it runs is protected could not be read"
            );
            ImageAnswer::Unasked(refused)
        }
    }
}

/// Whether `process`, opened with [`IMAGE_HOLD_ACCESS`], is protected (a PP or PPL process).
fn is_protected(process: &OwnedHandle) -> io::Result<bool> {
    let mut level = PROCESS_PROTECTION_LEVEL_INFORMATION::default();
    // SAFETY: `process` is live with the limited query right; `level` is the struct of the size passed.
    unsafe {
        GetProcessInformation(
            HANDLE(process.as_raw_handle()),
            ProcessProtectionLevelInfo,
            (&raw mut level).cast(),
            size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
        )
    }
    .map_err(|e| {
        Win32Call::GetProcessInformation
            .failed_with_windows(&e)
            .into_io_unlogged()
    })?;
    Ok(level.ProtectionLevel != PROTECTION_LEVEL_NONE)
}

// The Restart Manager =================================================================================================

/// A Restart Manager session: the files it is asked about, and the processes using them.
trait FileSession {
    /// Asks the session about `file`.
    fn register(&self, file: &Path) -> io::Result<()>;

    /// The processes using the files asked about, now.
    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>>;
}

/// A Restart Manager session, ended when dropped.
struct RmSession(u32);

impl RmSession {
    fn start() -> io::Result<Self> {
        let mut handle = 0u32;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        // SAFETY: `handle` and `key` (`CCH_RM_SESSION_KEY` characters and a NUL) are writable locals.
        let code = unsafe { RmStartSession(&mut handle, None, PWSTR(key.as_mut_ptr())) };
        rm_result(Win32Call::RmStartSession, code)?;
        Ok(Self(handle))
    }
}

impl FileSession for RmSession {
    fn register(&self, file: &Path) -> io::Result<()> {
        let wide: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
        let names = [PCWSTR(wide.as_ptr())];
        // SAFETY: the name is NUL-terminated, and `wide` keeps it live for the call.
        let code = unsafe { RmRegisterResources(self.0, Some(&names), None, None) };
        rm_result(Win32Call::RmRegisterResources, code)
    }

    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>> {
        let mut users: Vec<RM_PROCESS_INFO> = Vec::new();
        loop {
            let (mut needed, mut count, mut reasons) = (0u32, users.len() as u32, 0u32);
            let buffer = (!users.is_empty()).then_some(users.as_mut_ptr());
            // SAFETY: `buffer` is writable for `count` entries, or absent with `count` 0.
            let code = unsafe { RmGetList(self.0, &mut needed, &mut count, buffer, &mut reasons) };
            // The list grew since the size was read: read it again into one that fits.
            if code == ERROR_MORE_DATA {
                users.resize(needed as usize, RM_PROCESS_INFO::default());
                continue;
            }
            rm_result(Win32Call::RmGetList, code)?;
            users.truncate(count as usize);
            return Ok(users);
        }
    }
}

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: the handle `start` returned, ended once.
        let code = unsafe { RmEndSession(self.0) };
        if code != ERROR_SUCCESS {
            tracing::warn!(win32_code = code.0, "RmEndSession failed");
        }
    }
}

fn rm_result(call: Win32Call, code: WIN32_ERROR) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Win32CallError { call, code: code.0 }.into_io())
    }
}

// The scan ============================================================================================================

/// The processes using the image, for the scan: those `listing` names, held if they run one of `files`.
struct ImageUsers<L> {
    listing: L,
    /// The image and its leftovers ([`ReadDir::open_for_execute`]).
    files: Vec<OwnedHandle>,
    /// The services the last listing named ([`FileUser::fate`]), each once.
    services: Vec<u32>,
    /// The processes the last listing named that were gone ([`FileUser::fate`]).
    gone: Vec<ListedProcess>,
}

impl<L: FileSession> ProcessEnumerator for ImageUsers<L> {
    type Process = OwnedHandle;

    fn list(&mut self) -> io::Result<Vec<ListedProcess>> {
        let users = self.listing.users()?;
        let mut listing = Vec::new();
        self.services.clear();
        self.gone.clear();
        for user in users {
            let started = user.Process.ProcessStartTime;
            let listed = ListedProcess {
                pid: user.Process.dwProcessId,
                created: (u64::from(started.dwHighDateTime) << 32) | u64::from(started.dwLowDateTime),
            };
            match FileUser::of(&user).fate() {
                Fate::End => listing.push(listed),
                // A process is listed once for each service it runs.
                Fate::LeaveRunning if self.services.contains(&listed.pid) => {}
                Fate::LeaveRunning => self.services.push(listed.pid),
                Fate::PassOver => {}
                // It may have started another, so the scan has to see it as gone.
                Fate::Gone => {
                    self.gone.push(listed);
                    listing.push(listed);
                }
            }
        }
        Ok(listing)
    }

    fn this_process(&self) -> u32 {
        // SAFETY: plain FFI call.
        unsafe { GetCurrentProcessId() }
    }

    fn open(&mut self, listed: ListedProcess) -> io::Result<Opened<OwnedHandle>> {
        if self.gone.contains(&listed) {
            return Ok(Opened::NoSuchProcess);
        }
        open_listed_process_where(listed, Basis::FileUser, IMAGE_HOLD_ACCESS, |process| {
            membership_of(listed.pid, process, &self.files)
        })
    }

    fn has_exited(&mut self, process: &OwnedHandle) -> io::Result<bool> {
        has_exited(process)
    }
}

/// The processes running the image, ended and waited out.
struct ImageSurvivors<'a, L> {
    users: &'a mut ImageUsers<L>,
    processes: HeldProcesses,
    /// What the last scan could not tell.
    undetermined: Vec<Undetermined>,
}

impl<L: FileSession> Survivors for ImageSurvivors<'_, L> {
    fn hold_scanned(&mut self) -> io::Result<ScanFinding> {
        let scanned = self.processes.hold_scanned_by(self.users)?;
        self.undetermined = scanned.undetermined;
        Ok(scanned.finding)
    }

    fn await_exits(&mut self) -> io::Result<()> {
        // Every process a scan holds is ended here, and the wait is on each one's exit.
        self.processes.await_exits(ExitWait::TerminateOrphansThenWait)
    }

    fn take_refusals(&mut self) -> Vec<Refusal> {
        self.processes.take_refusals()
    }
}

#[cfg(test)]
#[path = "image_processes_tests.rs"]
mod image_processes_tests;
