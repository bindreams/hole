//! The processes running one executable image, which the MSI's uninstall ends before it removes the image.
//!
//! Windows Installer moves an image in use aside and leaves its process running from a folder that no longer exists:
//! with Restart Manager off, or when the person declines to close the app, nothing it does ends the dashboard. The MSI
//! runs `hole end-processes` from the installed `hole.exe`, as LocalSystem, to end every other process running that
//! file: the app of each signed-in person, elevated or not, and any `hole` command still running.
//!
//! The Restart Manager names the processes using the file (`RmGetList`), by the file and not by a spelling of its
//! path: a process's image path keeps the 8.3 aliases it was started by, which no comparison of paths can match.
//! It also names processes that only hold the file open (Explorer reading its icon, a scanner), so one is ended only
//! if its own image has one of the file's names ([`ImageNames`]). A service is never ended ([`is_ended`]).
//!
//! An in-place update renames the running image aside ([`old_name`]) and moves the new one onto its path; an app
//! started before it runs on from the old file, whose name its image path then shows, or the 8.3 alias the volume
//! gave it where the app was started by the image's alias. So the files asked about are the image and every such
//! leftover beside it. Only the image's own names fail the pass before it ends a process; a leftover that cannot be
//! listed, named or asked about is reported once the pass is over.
//!
//! [`old_name`]: crate::cutover::os::windows::old_name

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, WIN32_ERROR};
use windows::Win32::System::RestartManager::{
    self as rm, RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY, RM_APP_TYPE,
    RM_PROCESS_INFO,
};
use windows::Win32::System::Threading::{GetCurrentProcessId, QueryFullProcessImageNameW, PROCESS_NAME_WIN32};

use super::image_names::{ImageNames, LeftoverFailure, Leftovers};
use super::service_processes::{open_listed_process_where, HeldProcesses};
use crate::disable_record::has_exited;
use crate::service_scm::call_error::{Win32Call, Win32CallError};
use crate::service_scm::hold::{Basis, Opened};
use crate::service_scm::retire::{wait_out_survivors_with, Survivors};
use crate::service_scm::scan::{ListedProcess, ProcessEnumerator, ScanFinding, Undetermined};
use crate::service_scm::settle::ExitWait;

/// Why [`end_processes_running`] failed, by the step that failed. Only the image's own names and the Restart
/// Manager's session fail before a process is ended; what the pass could not tell or ask about is reported after it
/// ([`Unfinished`]).
#[derive(Debug, thiserror::Error)]
pub enum EndProcessesError {
    #[error("the names of the image could not be read: {0}")]
    Names(io::Error),
    #[error("the Restart Manager could not be asked which processes use the image: {0}")]
    Session(io::Error),
    /// A scan failed; `left` is what the pass left before it.
    #[error("the processes running the image could not be found: {error}{}", also(.left))]
    Scan { error: io::Error, left: Unfinished },
    /// A process could not be ended; `left` is what the pass left besides.
    #[error("a process running the image could not be ended: {error}{}", also(.left))]
    Exit { error: io::Error, left: Unfinished },
    /// The pass ended every process it could tell, and left these.
    #[error("{0}")]
    Unfinished(Unfinished),
}

/// What a pass could not tell or ask about. Each process it names may still run the image.
#[derive(Debug, Default)]
pub struct Unfinished {
    /// The processes the Restart Manager lists as using the image that could not be opened or read.
    pub unprobed: Vec<Undetermined>,
    /// Each failure to tell the image's leftovers or ask about one.
    pub leftovers: Vec<LeftoverFailure>,
}

impl Unfinished {
    fn is_empty(&self) -> bool {
        self.unprobed.is_empty() && self.leftovers.is_empty()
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
    /// How many processes running the image have exited, ended here or on their own.
    pub exited: usize,
    /// The ids of the services the last listing named as using the image, which are left running ([`is_ended`]).
    pub services_left: Vec<u32>,
}

/// Ends every process running `image`, or an image an update renamed aside from it, other than the calling one, and
/// returns once each has exited and a scan of its own finds none left ([`wait_out_survivors_with`]).
pub fn end_processes_running(image: &Path) -> Result<EndReport, EndProcessesError> {
    let names = ImageNames::of(image).map_err(EndProcessesError::Names)?;
    let leftovers = names.leftovers_beside(image);
    end_processes_using(image, names, leftovers)
}

/// [`end_processes_running`] once the leftovers beside `image` are listed.
fn end_processes_using(image: &Path, names: ImageNames, leftovers: Leftovers) -> Result<EndReport, EndProcessesError> {
    let session = RmSession::start().map_err(EndProcessesError::Session)?;
    end_processes_asking(session, image, names, leftovers)
}

/// [`end_processes_using`] in `session`, which has been asked about no file yet. A leftover deleted since it was
/// listed is no failure: it has no alias to read ([`ImageNames::with_aliases_of`]), and the Restart Manager takes a
/// missing file and names no process using it. Any other failure to ask about a leftover is reported after the pass
/// ([`Unfinished`]).
fn end_processes_asking<S: FileSession>(
    session: S,
    image: &Path,
    names: ImageNames,
    mut leftovers: Leftovers,
) -> Result<EndReport, EndProcessesError> {
    let names = names.with_aliases_of(&mut leftovers);
    session.register(image).map_err(EndProcessesError::Session)?;
    session.register_leftovers(&mut leftovers);
    end_processes_listed_by(
        &mut ImageUsers {
            listing: session,
            names,
            services: Vec::new(),
        },
        leftovers.failures,
    )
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
    let waited = wait_out_survivors_with(&mut survivors, WaitFailure::Scan, WaitFailure::Exit);
    // What the last scan could not tell is left, whether the wait ended or failed after it.
    let left = Unfinished {
        unprobed: std::mem::take(&mut survivors.undetermined),
        leftovers,
    };
    match waited {
        Err(WaitFailure::Scan(error)) => Err(EndProcessesError::Scan { error, left }),
        Err(WaitFailure::Exit(error)) => Err(EndProcessesError::Exit { error, left }),
        Ok(()) if !left.is_empty() => Err(EndProcessesError::Unfinished(left)),
        Ok(()) => Ok(EndReport {
            exited: survivors.processes.held(),
            services_left: std::mem::take(&mut survivors.users.services),
        }),
    }
}

/// Which step of the wait failed.
enum WaitFailure {
    Scan(io::Error),
    Exit(io::Error),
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

// The process's image =================================================================================================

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

/// A Restart Manager session: the files it is asked about, and the processes using them.
trait FileSession {
    /// Asks the session about `file`.
    fn register(&self, file: &Path) -> io::Result<()>;

    /// The processes using the files asked about, now.
    fn users(&self) -> io::Result<Vec<RM_PROCESS_INFO>>;

    /// Asks the session about each of `leftovers`. One it cannot be asked about is a failure `leftovers` carries,
    /// and the rest are still asked about.
    fn register_leftovers(&self, leftovers: &mut Leftovers) {
        for leftover in &leftovers.paths {
            if let Err(error) = self.register(leftover) {
                leftovers.failures.push(LeftoverFailure::Register {
                    file: leftover.file_name().unwrap_or_default().to_os_string(),
                    error,
                });
            }
        }
    }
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

/// The processes using the image, for the scan: those `listing` names, held if their image has one of its names.
struct ImageUsers<L> {
    listing: L,
    names: ImageNames,
    /// The services the last listing named ([`is_ended`]).
    services: Vec<u32>,
}

impl<L: FileSession> ProcessEnumerator for ImageUsers<L> {
    type Process = OwnedHandle;

    fn list(&mut self) -> io::Result<Vec<ListedProcess>> {
        let (ended, services): (Vec<_>, Vec<_>) = self
            .listing
            .users()?
            .into_iter()
            .partition(|user| is_ended(user.ApplicationType));
        self.services = services.iter().map(|service| service.Process.dwProcessId).collect();
        Ok(ended
            .into_iter()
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
        open_listed_process_where(listed, Basis::FileUser, |process| {
            let image = image_path(process)?;
            Ok(image.file_name().is_some_and(|name| self.names.kind_of(name).is_some()))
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
}

#[cfg(test)]
#[path = "image_processes_tests.rs"]
mod image_processes_tests;
