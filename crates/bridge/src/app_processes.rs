//! Which processes run Hole's app or a `hole` command, in any account.

use std::io;

/// Every process on the machine that runs Hole's app or a `hole` command, in any account, each held open. Never the
/// calling process, and never the bridge service. An error if a process that may be one of them cannot be told.
///
/// On macOS a program is Hole if it is signed as Hole, and any program can be: being on the list proves nothing about it,
/// and earns it nothing but to be waited for. A process named `hole` with no valid signature is listed too, since it may
/// be Hole. A development build on Apple silicon carries the linker's identity and is not listed; a bridge started by hand
/// does not ask.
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
    use std::ffi::{c_int, c_uint, c_void, OsStr};
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use cosca::identity::{ProcessId, Resolved};

    use crate::cutover::app_dest::HOLE_BUNDLE_ID;
    use crate::platform::os::HELPER_PATH;

    /// The file name of the app and of a `hole` command.
    const HOLE_NAME: &[u8] = b"hole";

    #[derive(Debug, thiserror::Error)]
    #[error("whether process {pid} runs Hole could not be told")]
    struct Untold {
        pid: u32,
        source: io::Error,
    }

    fn untold(pid: u32, source: io::Error) -> io::Error {
        io::Error::other(Untold { pid, source })
    }

    /// The processes the kernel says are signed as Hole, without the helper, which the service runs. The kernel answers
    /// for a process of any account, wherever its file was moved to, and after the file was deleted. No file is opened:
    /// a person owns their copy of the app and can put anything there.
    pub(super) fn running_apps() -> io::Result<Vec<cosca::Process>> {
        let mut apps = Vec::new();
        for pid in listed_pids()? {
            // Asked about process 0, the kernel's own, `csops` answers for the caller.
            if pid == 0 || pid == std::process::id() {
                continue;
            }
            // Read before the questions, and checked again by the open: a pid that changes hands in between is not opened.
            let id = ProcessId::of(pid);
            if !is_app(signing_identity(pid), || start_name(pid)).map_err(|e| untold(pid, e))? {
                continue;
            }
            let id = match id {
                Resolved::Found(id) => id,
                // No process had the pid then, so this one started after the listing.
                Resolved::Gone => continue,
                Resolved::Unknown => return Err(untold(pid, io::Error::other("its identity could not be read"))),
            };
            apps.extend(cosca::Process::open(id).map_err(|e| untold(pid, io::Error::other(e)))?);
        }
        Ok(apps)
    }

    /// Whether a process is Hole's app or a `hole` command, by the answers of [`signing_identity`] and [`start_name`]. One
    /// named `hole` with no valid signature counts as one. An error only if it may be one and that cannot be told.
    pub(super) fn is_app(
        identity: io::Result<Vec<u8>>,
        name: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<bool> {
        let unread = match identity {
            Ok(identity) if identity != HOLE_BUNDLE_ID.as_bytes() => return Ok(false),
            Ok(_) => {
                return match name() {
                    Ok(name) => Ok(Some(OsStr::from_bytes(&name)) != Path::new(HELPER_PATH).file_name()),
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(false),
                    Err(error) => Err(error),
                };
            }
            Err(error) => error,
        };
        match unread.raw_os_error() {
            // It has exited.
            Some(libc::ESRCH) => Ok(false),
            // An identity longer than the buffer, so not Hole's.
            Some(libc::ERANGE) => Ok(false),
            // It has no valid signature: its file was written over, or its volume is gone. Only the name is left to go by.
            Some(libc::ENOENT | libc::EINVAL) => Ok(name().is_ok_and(|name| name == HOLE_NAME)),
            _ if name().is_ok_and(|name| name == HOLE_NAME) => Err(unread),
            _ => Ok(false),
        }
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

    // `libc` does not have it. From XNU's `bsd/sys/codesign.h`.
    unsafe extern "C" {
        fn csops(pid: libc::pid_t, ops: c_uint, useraddr: *mut c_void, usersize: usize) -> c_int;
    }

    /// The operation of [`csops`] that writes the signing identity: 4 zero bytes, the length of the whole answer as a
    /// big-endian `u32`, and the identifier with its NUL.
    const CS_OPS_IDENTITY: c_uint = 11;
    const IDENTITY_HEADER: usize = 8;

    /// The identifier the program of `pid` was signed with. The signer chose it, so any program can carry any.
    fn signing_identity(pid: u32) -> io::Result<Vec<u8>> {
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
    fn start_name(pid: u32) -> io::Result<Vec<u8>> {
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
