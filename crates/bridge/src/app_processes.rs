//! Which processes run Hole's app or a `hole` command, in any account.

use std::io;

/// Every process on the machine that runs Hole's app or a `hole` command, in any account, each held open. Never the
/// calling process, and never the bridge service. An error if a process that may be one of them cannot be told.
pub fn running_apps() -> io::Result<Vec<cosca::Process>> {
    os::running_apps()
}

#[cfg(target_os = "windows")]
mod os {
    use std::io;

    use crate::disable_record::Stamp;
    use crate::platform::os::{processes_running_image, ServiceSid, SERVICE_NAME};

    /// Hole is one binary, so these are the processes that run this process's own image.
    pub(super) fn running_apps() -> io::Result<Vec<cosca::Process>> {
        processes_running_image(
            &std::env::current_exe()?,
            &ServiceSid::of(SERVICE_NAME),
            Stamp::listed_processes,
        )
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::ffi::{c_int, OsStr};
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::PathBuf;

    use cosca::identity::{Liveness, ProcessId, Resolved};

    use crate::cutover::app_dest::{bundle_identifier, resolve_app_dest_from_exe, HOLE_BUNDLE_ID};

    #[derive(Debug, thiserror::Error)]
    #[error("whether process {pid} runs Hole could not be told")]
    struct Untold {
        pid: u32,
        source: io::Error,
    }

    fn untold(pid: u32, source: io::Error) -> io::Error {
        io::Error::other(Untold { pid, source })
    }

    /// The processes whose executable is `<bundle>.app/Contents/MacOS/hole`, in a bundle with Hole's identifier,
    /// wherever it is: App Translocation runs a downloaded app from a folder of its own. The service runs the helper,
    /// which is in no bundle.
    pub(super) fn running_apps() -> io::Result<Vec<cosca::Process>> {
        let mut apps = Vec::new();
        for pid in listed_pids()? {
            if pid == std::process::id() {
                continue;
            }
            // Read before the path, and checked again by the open: a pid that changes hands in between is not opened.
            let id = ProcessId::of(pid);
            let Some(executable) = executable_of(pid)? else {
                continue;
            };
            let Some(bundle) =
                resolve_app_dest_from_exe(&executable).filter(|_| executable.file_name() == Some(OsStr::new("hole")))
            else {
                continue;
            };
            let id = match id {
                Resolved::Found(id) => id,
                // No process had the pid then, so this one started after the listing.
                Resolved::Gone => continue,
                Resolved::Unknown => return Err(untold(pid, io::Error::other("its identity could not be read"))),
            };
            let Some(process) = cosca::Process::open(id).map_err(|e| untold(pid, io::Error::other(e)))? else {
                continue;
            };
            match bundle_identifier(&bundle) {
                Ok(identifier) if identifier == HOLE_BUNDLE_ID => apps.push(process),
                Ok(_) => {}
                // It has exited, so nothing runs that could not be told.
                Err(_) if process.is_alive() == Liveness::Dead => {}
                Err(error) => return Err(untold(pid, error)),
            }
        }
        Ok(apps)
    }

    /// The id of every process on the machine.
    fn listed_pids() -> io::Result<Vec<u32>> {
        let mut pids: Vec<libc::pid_t> = vec![0; 1024];
        loop {
            let bytes = size_of_val(pids.as_slice()) as c_int;
            // SAFETY: `pids` is writable for the `bytes` passed.
            let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
            let Ok(count @ 1..) = usize::try_from(count) else {
                return Err(io::Error::last_os_error());
            };
            // A full buffer may have been too small for the list.
            if count < pids.len() {
                return Ok(pids[..count].iter().map(|pid| pid.unsigned_abs()).collect());
            }
            pids.resize(pids.len() * 2, 0);
        }
    }

    /// The path of `pid`'s executable. `None` if there is none to read: the process has exited, or its file was removed.
    fn executable_of(pid: u32) -> io::Result<Option<PathBuf>> {
        let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: `path` is writable for the length passed.
        let length = unsafe { libc::proc_pidpath(pid as c_int, path.as_mut_ptr().cast(), path.len() as u32) };
        if length > 0 {
            return Ok(Some(OsStr::from_bytes(&path[..length as usize]).into()));
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ESRCH) => Ok(None),
            // A removed file. Any program that was updated while it ran answers this.
            Some(libc::ENOENT) => Ok(None),
            _ => Err(untold(pid, error)),
        }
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
