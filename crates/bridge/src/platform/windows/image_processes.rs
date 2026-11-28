//! The processes running one executable image, which the MSI's uninstall ends before it removes the image.
//!
//! Windows Installer moves an image in use aside and leaves its process running from a folder that no longer exists:
//! with Restart Manager off, or when the person declines to close the app, nothing it does ends the dashboard. The MSI
//! runs `hole end-processes` from the installed `hole.exe`, as LocalSystem, to end every other process running that
//! file: the app of each signed-in person, elevated or not, and any `hole` command still running.
//!
//! The Restart Manager names the processes using the file (`RmGetList`), by the file and not by a spelling of its
//! path: a process keeps the path it was started by (an 8.3 alias, a `..`), which no comparison of paths can match.
//! It also names processes that only hold the file open (Explorer reading its icon, a scanner), so one is ended only
//! if its own image has the file's name. A service is never ended ([`is_ended`]).

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, WIN32_ERROR};
use windows::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
use windows::Win32::Storage::FileSystem::GetShortPathNameW;
use windows::Win32::System::RestartManager::{
    self as rm, RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY, RM_APP_TYPE,
    RM_PROCESS_INFO,
};
use windows::Win32::System::Threading::{GetCurrentProcessId, QueryFullProcessImageNameW, PROCESS_NAME_WIN32};

use super::service_processes::{open_listed_process_where, HeldProcesses};
use crate::disable_record::has_exited;
use crate::service_scm::call_error::{Win32Call, Win32CallError};
use crate::service_scm::hold::Opened;
use crate::service_scm::retire::{wait_out_survivors_with, Survivors};
use crate::service_scm::scan::{ListedProcess, ProcessEnumerator, ScanFinding};
use crate::service_scm::settle::ExitWait;

/// Why [`end_processes_running`] failed, by the step that failed.
#[derive(Debug, thiserror::Error)]
pub enum EndProcessesError {
    #[error("the image's names could not be read: {0}")]
    Names(io::Error),
    #[error("the Restart Manager could not be asked which processes use the image: {0}")]
    Session(io::Error),
    #[error("the processes running the image could not be found: {0}")]
    Scan(io::Error),
    #[error("a process running the image could not be ended: {0}")]
    Exit(io::Error),
}

/// Ends every process running `image` other than the calling one, and returns once each has exited and a scan of
/// its own finds none left ([`wait_out_survivors_with`]).
pub fn end_processes_running(image: &Path) -> Result<(), EndProcessesError> {
    let names = ImageNames::of(image).map_err(EndProcessesError::Names)?;
    let session = RmSession::start().map_err(EndProcessesError::Session)?;
    session.register(image).map_err(EndProcessesError::Session)?;
    let mut survivors = ImageSurvivors {
        users: ImageUsers { session, names },
        processes: HeldProcesses::default(),
    };
    wait_out_survivors_with(&mut survivors, EndProcessesError::Scan, EndProcessesError::Exit)
}

/// Whether a process the Restart Manager lists as `kind` is ended when its image has the file's name.
fn is_ended(kind: RM_APP_TYPE) -> bool {
    match kind {
        // The bridge is `hole bridge uninstall`'s to stop. A retirement that fails leaves the install's
        // restart-on-failure in place, which the SCM fires on a process ended here: whether the bridge then runs again
        // would be a race between that restart, a second later, and `RemoveFiles`.
        rm::RmService => false,
        rm::RmMainWindow => true,
        rm::RmOtherWindow => true,
        rm::RmConsole => true,
        rm::RmExplorer => true,
        rm::RmCritical => true,
        rm::RmUnknownApp => true,
        // A kind newer than these bindings: a process all the same.
        _ => true,
    }
}

// The image's names ===================================================================================================

/// The names a process running the image can show as its image's last component: the file's own name, and its 8.3
/// alias where the volume keeps one.
#[derive(Debug)]
struct ImageNames(Vec<OsString>);

impl ImageNames {
    fn of(image: &Path) -> io::Result<Self> {
        let name = |path: &Path| {
            path.file_name()
                .map(OsStr::to_os_string)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the image path names no file"))
        };
        let mut names = vec![name(image)?];
        let alias = name(&short_path(image)?)?;
        if !names.iter().any(|known| same_name(known, &alias)) {
            names.push(alias);
        }
        Ok(Self(names))
    }

    /// Whether `process_image`, a process's image path, ends in one of these names.
    fn name_the_image(&self, process_image: &Path) -> bool {
        process_image
            .file_name()
            .is_some_and(|name| self.0.iter().any(|known| same_name(known, name)))
    }
}

/// Whether `a` and `b` are one file name, compared as the file system compares names: ordinal, ignoring case.
fn same_name(a: &OsStr, b: &OsStr) -> bool {
    let (a, b): (Vec<u16>, Vec<u16>) = (a.encode_wide().collect(), b.encode_wide().collect());
    // SAFETY: both slices are live for the call.
    let compared = unsafe { CompareStringOrdinal(&a, &b, true) };
    compared == CSTR_EQUAL
}

/// `path` with its 8.3 aliases, as `GetShortPathNameW` gives it.
fn short_path(path: &Path) -> io::Result<PathBuf> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut buffer = vec![0u16; 260];
    loop {
        // SAFETY: `wide` is NUL-terminated and `buffer` is writable for its length.
        let len = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) } as usize;
        if len == 0 {
            return Err(Win32Call::GetShortPathName.failed_with(&io::Error::last_os_error()));
        }
        // Too small: `len` is the size needed, NUL included.
        if len >= buffer.len() {
            buffer.resize(len, 0);
            continue;
        }
        return Ok(PathBuf::from(OsString::from_wide(&buffer[..len])));
    }
}

/// The path of `process`'s image, as it was started.
fn image_path(process: &OwnedHandle) -> io::Result<PathBuf> {
    // The longest Win32 path, NUL included.
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    // SAFETY: `process` is live with the query right; `buffer` is writable for `len` characters.
    unsafe {
        QueryFullProcessImageNameW(
            HANDLE(process.as_raw_handle()),
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(|e| {
        Win32Call::QueryFullProcessImageName
            .failed_with_windows(&e)
            .into_io_unlogged()
    })?;
    Ok(PathBuf::from(OsString::from_wide(&buffer[..len as usize])))
}

// The Restart Manager =================================================================================================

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

    /// Asks the session about `file`.
    fn register(&self, file: &Path) -> io::Result<()> {
        let wide: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `wide` is NUL-terminated and live for the call.
        let code = unsafe { RmRegisterResources(self.0, Some(&[PCWSTR(wide.as_ptr())]), None, None) };
        rm_result(Win32Call::RmRegisterResources, code)
    }

    /// Every process using the registered file now.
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

/// The processes using the image, for the scan: those the Restart Manager lists, held if their image has its name.
struct ImageUsers {
    session: RmSession,
    names: ImageNames,
}

impl ProcessEnumerator for ImageUsers {
    type Process = OwnedHandle;

    fn list(&mut self) -> io::Result<Vec<ListedProcess>> {
        Ok(self
            .session
            .users()?
            .into_iter()
            .filter(|user| is_ended(user.ApplicationType))
            .map(|user| {
                let started = user.Process.ProcessStartTime;
                ListedProcess {
                    pid: user.Process.dwProcessId,
                    created: (u64::from(started.dwHighDateTime) << 32) | u64::from(started.dwLowDateTime),
                }
            })
            .collect())
    }

    fn this_process(&self) -> u32 {
        // SAFETY: plain FFI call.
        unsafe { GetCurrentProcessId() }
    }

    fn open(&mut self, listed: ListedProcess) -> io::Result<Opened<OwnedHandle>> {
        open_listed_process_where(listed, |process| Ok(self.names.name_the_image(&image_path(process)?)))
    }

    fn has_exited(&mut self, process: &OwnedHandle) -> io::Result<bool> {
        has_exited(process)
    }
}

/// The processes running the image, ended and waited out.
struct ImageSurvivors {
    users: ImageUsers,
    processes: HeldProcesses,
}

impl Survivors for ImageSurvivors {
    fn hold_scanned(&mut self) -> io::Result<ScanFinding> {
        self.processes.hold_scanned_by(&mut self.users)
    }

    fn await_exits(&mut self) -> io::Result<()> {
        // Every process a scan holds is ended here, and the wait is on each one's exit.
        self.processes.await_exits(ExitWait::TerminateOrphansThenWait)
    }
}

#[cfg(test)]
#[path = "image_processes_tests.rs"]
mod image_processes_tests;
