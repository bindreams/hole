//! Hole's running processes.

use std::io;

/// Every process on the machine that runs Hole's app or a `hole` command, in any account, each held open. Never the
/// calling process. One whose exit has begun needs no telling to quit, and may be missing. An error if a process that may
/// be one of them cannot be told, or cannot be opened to wait for it.
///
/// Called by the bridge that runs as the service, and only while no update is under way: the update's own process is
/// listed too, and may itself be waiting for the calling bridge to end.
///
/// Being on the list proves nothing about a program, and earns it nothing but to be waited for:
///
/// - On Windows these are the processes named `hole.exe`, so another product's program of that name is listed too.
/// - On macOS these are the programs signed as Hole, and any program can be. A process named `hole` with no valid
///   signature is listed too, since it may be Hole. A development build on Apple silicon carries the linker's identity
///   and is not listed.
pub fn running_apps() -> io::Result<Vec<cosca::Process>> {
    os::running_apps()
}

/// Whether the installed bridge's process runs. Only the kernel is asked: nothing is opened, and no connection is made. An
/// error if a process that may be it cannot be told.
#[cfg(target_os = "macos")]
pub fn helper_runs() -> io::Result<bool> {
    os::processes_of(os::Program::Helper).map(|found| !found.is_empty())
}

/// The installed bridge's process, held open to wait for its end. `None` if none runs. Any account may ask.
#[cfg(target_os = "macos")]
pub fn running_helper() -> io::Result<Option<cosca::Process>> {
    // The installed bridge is one process: launchd runs one of a job.
    os::opened(os::processes_of(os::Program::Helper)?).map(|helpers| helpers.into_iter().next())
}

/// Why the processes could not be listed: one that is wanted, or may be.
#[cfg(any(target_os = "windows", target_os = "macos"))]
#[derive(Debug, thiserror::Error)]
enum AppError {
    #[error("whether process {pid} is a running Hole could not be told")]
    Untold { pid: u32, source: io::Error },
    #[error("process {pid} runs Hole but could not be opened")]
    Unopened { pid: u32, source: io::Error },
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
impl From<AppError> for io::Error {
    fn from(error: AppError) -> Self {
        io::Error::other(error)
    }
}

#[cfg(target_os = "windows")]
mod os {
    use std::io;

    use cosca::identity::Liveness;

    use super::AppError;
    use crate::disable_record::{ProcessListEntry, Stamp};
    use crate::platform::os::LIVE_BINARY;

    pub(super) fn running_apps() -> io::Result<Vec<cosca::Process>> {
        apps_among(&Stamp::listed_processes()?)
    }

    /// The processes in `listed` that are named `hole.exe` and have not exited, without the calling one. A process keeps
    /// the name it was started by, wherever an installer or an update moves its file. No file is opened: a person owns
    /// their copy of the app and can put anything there.
    pub(super) fn apps_among(listed: &[ProcessListEntry]) -> io::Result<Vec<cosca::Process>> {
        let mut apps = Vec::new();
        for process in listed {
            let pid = process.pid;
            if pid == std::process::id() || !process.name.eq_ignore_ascii_case(LIVE_BINARY) {
                continue;
            }
            let opened = cosca::Process::open_pid(pid);
            // Asked after the open, which keeps the id from being given to another process.
            let running = process.stamp().is_running();
            if !running.map_err(|source| AppError::Untold { pid, source })? {
                continue;
            }
            let opened = opened.map_err(|error| AppError::Unopened {
                pid,
                source: io::Error::other(error),
            })?;
            // `open_pid` succeeds without the right to wait if the process refuses only that.
            if opened.as_ref().is_some_and(|app| app.is_alive() == Liveness::Unknown) {
                let source = io::Error::other("it does not let this process wait for it");
                return Err(AppError::Unopened { pid, source }.into());
            }
            apps.extend(opened);
        }
        Ok(apps)
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::ffi::{c_int, c_uint, c_void};
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use cosca::identity::{ProcessId, Resolved};

    use super::AppError;
    use crate::cutover::app_dest::HOLE_BUNDLE_ID;
    use crate::platform::os::HELPER_PATH;

    /// A program of Hole's. Both are the same binary with the same signature, so only the name it was started by tells
    /// them apart.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Program {
        /// The app, or a `hole` command.
        App,
        /// The installed bridge.
        Helper,
    }

    impl Program {
        /// The file name it is installed under.
        fn file_name(self) -> &'static [u8] {
            match self {
                Program::App => b"hole",
                Program::Helper => helper_name(),
            }
        }

        /// Whether a process signed as Hole that was started as `name` is it. The app may have been renamed.
        fn is_signed_one_named(self, name: &[u8]) -> bool {
            match self {
                Program::App => name != helper_name(),
                Program::Helper => name == helper_name(),
            }
        }
    }

    fn helper_name() -> &'static [u8] {
        let name = Path::new(HELPER_PATH).file_name().expect("the helper is a file");
        name.as_bytes()
    }

    /// How many ids the first try to list the processes has room for.
    const FIRST_LIST: usize = 1024;

    pub(super) fn running_apps() -> io::Result<Vec<cosca::Process>> {
        opened(processes_of(Program::App)?)
    }

    /// The processes that run `program`, but the calling one, each with its identity as it was before it was asked what it
    /// runs.
    ///
    /// The kernel is asked and no file is opened: a person owns their copy of the app and can put anything there. It
    /// answers for any account, and after the file is moved or deleted.
    pub(super) fn processes_of(program: Program) -> io::Result<Vec<(u32, Resolved<ProcessId>)>> {
        let mut found = Vec::new();
        for pid in listed_pids(FIRST_LIST)? {
            // Asked about process 0, the kernel's own, `csops` answers for the caller.
            if pid == 0 || pid == std::process::id() {
                continue;
            }
            // Read before the questions, and checked again by the open: a pid that changes hands in between is not opened.
            let id = ProcessId::of(pid);
            let runs_it = runs(program, pid, signing_identity(pid), || start_name(pid));
            if runs_it.map_err(|source| AppError::Untold { pid, source })? {
                found.push((pid, id));
            }
        }
        Ok(found)
    }

    /// The `found` processes that still run, each held open.
    pub(super) fn opened(found: Vec<(u32, Resolved<ProcessId>)>) -> io::Result<Vec<cosca::Process>> {
        let mut processes = Vec::new();
        for (pid, id) in found {
            let id = match id {
                Resolved::Found(id) => id,
                // No process had the pid then, so this one started after the listing.
                Resolved::Gone => continue,
                Resolved::Unknown => {
                    let source = io::Error::other("its identity could not be read");
                    return Err(AppError::Unopened { pid, source }.into());
                }
            };
            processes.extend(cosca::Process::open(id).map_err(|error| AppError::Unopened {
                pid,
                source: io::Error::other(error),
            })?);
        }
        Ok(processes)
    }

    /// Whether process `pid` runs `program`, by the answers of [`signing_identity`] and [`start_name`]. An error only if
    /// it may and that cannot be told.
    pub(super) fn runs(
        program: Program,
        pid: u32,
        identity: io::Result<Vec<u8>>,
        name: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<bool> {
        match &identity {
            Ok(identity) if identity != HOLE_BUNDLE_ID.as_bytes() => return Ok(false),
            // It has exited.
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(false),
            // An identity longer than the buffer, so not Hole's.
            Err(error) if error.raw_os_error() == Some(libc::ERANGE) => return Ok(false),
            _ => {}
        }
        let name = match name() {
            Ok(name) => name,
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(false),
            Err(error) => return Err(error),
        };
        let unread = match identity {
            Ok(_) => return Ok(program.is_signed_one_named(&name)),
            Err(error) => error,
        };
        match unread.raw_os_error() {
            // It has no valid signature: its file was written over, or its volume is gone. Only the name is left to go by.
            Some(libc::ENOENT | libc::EINVAL) => Ok(name == program.file_name()),
            _ if name == program.file_name() => Err(unread),
            _ => {
                tracing::debug!(
                    pid,
                    error = &unread as &dyn std::error::Error,
                    ?program,
                    "the signature of a process not named as the program could not be read"
                );
                Ok(false)
            }
        }
    }

    /// The id of every process on the machine whose exit had not begun, and of some whose exit had. `room` is how many
    /// ids the first try has room for.
    pub(super) fn listed_pids(room: usize) -> io::Result<Vec<u32>> {
        let pids = pids_listed_by(room, |pids| {
            let bytes = c_int::try_from(size_of_val(pids)).map_err(io::Error::other)?;
            // SAFETY: `pids` is writable for the `bytes` passed.
            let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
            match usize::try_from(count) {
                Ok(count @ 1..) => Ok(count),
                _ => Err(io::Error::last_os_error()),
            }
        })?;
        Ok(pids.into_iter().map(libc::pid_t::unsigned_abs).collect())
    }

    /// The ids `list` writes, taken again until process 0 is among them, with more room each time they fill it all.
    /// `list` returns how many it wrote.
    ///
    /// The kernel does not say when it cuts its answer short: for want of room, or because many processes started during
    /// the call. It lists the processes whose exit has not begun first, newest first. Its own, process 0, is the last of
    /// them, so an answer that has it has them all. That order is not documented; a test in `cosca` pins it.
    pub(super) fn pids_listed_by(
        room: usize,
        mut list: impl FnMut(&mut [libc::pid_t]) -> io::Result<usize>,
    ) -> io::Result<Vec<libc::pid_t>> {
        debug_assert!(room > 0, "a list with no room never grows");
        let mut pids = vec![0; room];
        loop {
            let count = list(&mut pids)?;
            if pids[..count].contains(&0) {
                pids.truncate(count);
                return Ok(pids);
            }
            if count == pids.len() {
                pids.resize(count * 2, 0);
            }
        }
    }

    // `libc` does not have it. From XNU's `bsd/sys/codesign.h`.
    unsafe extern "C" {
        fn csops(pid: libc::pid_t, ops: c_uint, useraddr: *mut c_void, usersize: usize) -> c_int;
    }

    /// The operation of [`csops`] that writes the signing identity: 4 zero bytes, the length of the whole answer as a
    /// big-endian `u32`, and the identifier with its NUL.
    const CS_OPS_IDENTITY: c_uint = 11;
    const IDENTITY_HEADER: usize = 8;

    /// The identifier the program of `pid` was signed with. The signer chose it, so any program can carry any.
    pub(super) fn signing_identity(pid: u32) -> io::Result<Vec<u8>> {
        let mut answer = [0u8; 1024];
        // SAFETY: `answer` is writable for the length passed.
        if unsafe {
            csops(
                pid as libc::pid_t,
                CS_OPS_IDENTITY,
                answer.as_mut_ptr().cast(),
                answer.len(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let length = u32::from_be_bytes([answer[4], answer[5], answer[6], answer[7]]) as usize;
        let identifier = answer
            .get(IDENTITY_HEADER..length)
            .and_then(|text| text.strip_suffix(b"\0"));
        identifier
            .map(<[u8]>::to_vec)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    /// The name of the file `pid` was started from, cut to 15 bytes. It stays when the file is renamed or deleted.
    pub(super) fn start_name(pid: u32) -> io::Result<Vec<u8>> {
        // SAFETY: all-zero is a valid `proc_bsdshortinfo`.
        let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
        let size = size_of_val(&info) as c_int;
        // SAFETY: `info` is writable for the `size` passed.
        let written = unsafe {
            libc::proc_pidinfo(
                pid as c_int,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        if written != size {
            return Err(io::Error::last_os_error());
        }
        let name = info.pbsi_comm.iter().map(|byte| *byte as u8);
        Ok(name.take_while(|byte| *byte != 0).collect())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod os {
    use std::io;

    pub(super) fn running_apps() -> io::Result<Vec<cosca::Process>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(all(test, any(target_os = "windows", target_os = "macos")))]
#[path = "app_processes_tests.rs"]
pub(crate) mod app_processes_tests;
