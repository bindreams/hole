//! Wintun.dll resolution and loading, and wintun's own calls.
//!
//! Hole resolves wintun.dll itself and loads it from an explicit path, then opens
//! and creates its adapters through that handle.
//!
//! This gives us:
//!
//! 1. A descriptive error message when wintun.dll is missing (we know
//!    exactly which paths we tried).
//! 2. Independence from the Windows DLL search order — wintun no longer
//!    has to live in the executable directory if our resolution finds it
//!    somewhere else.
//! 3. Defense in depth: the staging done by packaging tooling is still the
//!    primary mechanism that puts wintun.dll where it can be found, but if
//!    that ever drifts the user gets a clear error instead of the cryptic
//!    "LoadLibraryExW failed".

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tracing::{info, warn};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_NO_SUCH_DEVICE, WIN32_ERROR};
use wintun_bindings::{Adapter, Session, Wintun, MAX_RING_CAPACITY};

use crate::error::DeviceError;

/// Cached successful load. Holds the wintun handle for the process lifetime
/// so the OS doesn't unload the DLL after callers' `Wintun` (Arc) goes out
/// of scope.
///
/// We deliberately do **not** cache the failure case: if `ensure_loaded`
/// fails once, the user might fix the problem (e.g. install wintun, re-run
/// staging) and retry. A cached error would prevent retry forever within
/// the same process. Caching only success means a successful pre-load is
/// paid once; failure paths are retried on every call (cheap — just a few
/// path probes).
static WINTUN: OnceLock<Wintun> = OnceLock::new();

/// Pre-load wintun.dll. Idempotent (safe to call from multiple starts).
/// Returns immediately on cached success; retries from scratch on failure.
pub fn ensure_loaded() -> Result<(), DeviceError> {
    if WINTUN.get().is_some() {
        return Ok(());
    }
    let path = resolve_wintun_path()?;
    info!(path = %path.display(), "pre-loading wintun.dll");
    // SAFETY: `wintun_bindings::load_from_path` is `unsafe` because
    // `libloading::Library::new` calls `LoadLibraryExW`, which executes the
    // DLL's `DllMain` (arbitrary code from the DLL). wintun.dll is the
    // WireGuard LLC userspace TUN driver, downloaded by `cargo xtask deps`
    // from www.wintun.net with SHA-256 verification against a hash pinned at
    // compile time.
    let dll = unsafe { wintun_bindings::load_from_path(&path) }.map_err(|e| DeviceError::WintunLoad {
        path: path.clone(),
        message: e.to_string(),
    })?;
    // `Err` when a concurrent caller has set it: either handle will do.
    let _ = WINTUN.set(dll);
    Ok(())
}

// Each of wintun's functions leaves its code in the thread's last error. `wintun_bindings` drops it, and makes no call of
// its own between the failure and its return.

/// The adapter that wintun opens for `name`; `None` when it opens none. wintun looks for the name an adapter was created
/// with, which a rename does not change. One that it finds and cannot open is disabled or going away. Needs elevation.
pub(super) fn open(name: &str) -> Result<Option<Arc<Adapter>>, DeviceError> {
    if let Ok(adapter) = Adapter::open(loaded()?, name) {
        return Ok(Some(adapter));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NOT_FOUND.0 as i32) {
        warn!(
            error = &error as &dyn std::error::Error,
            name, "wintun cannot open the adapter that was created with this name"
        );
    }
    Ok(None)
}

/// Creates an adapter, with a GUID of Windows' choice when none is given. The close of the returned handle removes it.
/// Needs elevation.
pub(super) fn create(name: &str, guid: Option<u128>) -> Result<Arc<Adapter>, DeviceError> {
    Adapter::create(loaded()?, name, name, guid).map_err(|_| {
        let error = io::Error::last_os_error();
        // Which code a removal during the creation leaves is not known.
        warn!(
            error = &error as &dyn std::error::Error,
            code = error.raw_os_error(),
            name,
            "wintun cannot create the adapter"
        );
        DeviceError::TunOpen(error)
    })
}

/// Starts the packet session of `adapter`.
pub(super) fn start_session(adapter: &Arc<Adapter>) -> Result<Arc<Session>, DeviceError> {
    adapter
        .start_session(MAX_RING_CAPACITY)
        .map_err(|_| session_error(io::Error::last_os_error()))
}

/// The failure of a session's start. Windows has two codes for an adapter that is no longer there: it finds no device by
/// its name, or the device has gone since it was found.
fn session_error(e: io::Error) -> DeviceError {
    let code = e.raw_os_error().map(|code| WIN32_ERROR(code as u32));
    let e = DeviceError::TunOpen(e);
    match code {
        Some(ERROR_FILE_NOT_FOUND | ERROR_NO_SUCH_DEVICE) => DeviceError::Lost(Box::new(e)),
        _ => e,
    }
}

pub(super) fn luid(adapter: &Adapter) -> u64 {
    // SAFETY: every bit pattern of the union is a `u64`.
    unsafe { adapter.get_luid().Value }
}

fn loaded() -> Result<&'static Wintun, DeviceError> {
    ensure_loaded()?;
    Ok(WINTUN.get().expect("ensure_loaded caches the handle"))
}

/// Resolve a path to wintun.dll by checking, in order:
///
///   1. The directory of the current executable (production / staged BINDIR)
///   2. The repo's `.cache/wintun/wintun.dll` (xtask deps output)
///
/// Returns the list of paths tried in the `WintunMissing` variant so the
/// failure mode is fully diagnosable in logs.
fn resolve_wintun_path() -> Result<PathBuf, DeviceError> {
    resolve_wintun_path_inner(std::env::current_exe().ok())
}

/// Inner implementation that accepts an explicit `current_exe` path for
/// testability.
fn resolve_wintun_path_inner(current_exe: Option<PathBuf>) -> Result<PathBuf, DeviceError> {
    let mut tried = Vec::new();

    // 1. Next to the executable. Production (MSI install) and the dev
    //    BINDIR staged by tooling both put wintun.dll here.
    if let Some(exe) = current_exe {
        let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("wintun.dll");
            if candidate.is_file() {
                return Ok(candidate);
            }
            tried.push(candidate);

            // 2. Repo cache fallback — useful when running `cargo run`
            // directly without staging the BINDIR. Walks up looking for
            // `.cache/wintun/wintun.dll` (the `cargo xtask deps` output).
            if let Some(p) = walk_up_for(dir, Path::new(".cache/wintun/wintun.dll")) {
                if p.is_file() {
                    return Ok(p);
                }
                tried.push(p);
            }
        }
    }

    Err(DeviceError::WintunMissing { tried })
}

/// Walk up from `start`, at most a fixed number of levels, looking for
/// `<dir>/<rel>`. Returns the first matching candidate path (the caller checks
/// it is a file). The bound covers `cargo`'s `target/<profile>/` layout and
/// nested worktrees.
fn walk_up_for(start: &Path, rel: &Path) -> Option<PathBuf> {
    let mut dir = start.to_path_buf();
    for _ in 0..8 {
        let candidate = dir.join(rel);
        if candidate.exists() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
    None
}

#[cfg(test)]
#[path = "wintun_tests.rs"]
mod wintun_tests;
