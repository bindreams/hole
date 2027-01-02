//! How a filter names programs ([`ProgramIds`]).

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;

use util::dir::Dir;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
use windows::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, VOLUME_NAME_NT,
};

use super::*;

/// What WFP knows a program by: the path of its file from the volume's device on, its ASCII letters in lower case, as
/// UTF-16 that ends in NUL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppId(Vec<u16>);

impl AppId {
    /// The id of the program in `file`, which need not be there yet: a block that stands must let out what galoshes
    /// unpacks later. `None` if its folder is not there either, so no program can be.
    fn of(file: &Path) -> Result<Option<Self>, RoutingError> {
        match Self::of_present(file) {
            Ok(id) => Ok(Some(id)),
            Err(code) if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 => {
                Self::of_absent(file).map_err(|e| failed(file, &e))
            }
            Err(code) => Err(failed(file, &io::Error::from_raw_os_error(code as i32))),
        }
    }

    /// The system's own answer, or its code. It has none for a file that is not there.
    #[allow(clippy::disallowed_methods)] // sanctioned FWPM call site
    fn of_present(file: &Path) -> Result<Self, u32> {
        let path: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: `path` ends in NUL and lives through the call, and `blob` is a live local.
        let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut blob) };
        if code != ERROR_SUCCESS.0 {
            return Err(code);
        }
        // SAFETY: the call succeeded, so `blob` points at `size` bytes. They are copied before they are freed.
        unsafe {
            let bytes = std::slice::from_raw_parts((*blob).data, (*blob).size as usize);
            let (units, _) = bytes.as_chunks::<2>();
            let id = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
            let mut blob = blob.cast();
            FwpmFreeMemory0(&mut blob);
            Ok(Self(id))
        }
    }

    /// What [`Self::of_present`] will answer once the file is there.
    fn of_absent(file: &Path) -> io::Result<Option<Self>> {
        let (Some(folder), Some(name)) = (file.parent(), file.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let folder = match Dir::open_to_take(folder) {
            Ok(folder) => folder,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        const SEPARATOR: u16 = b'\\' as u16;
        let mut path = device_path(&folder)?;
        // The root of a volume ends in one.
        if path.last() != Some(&SEPARATOR) {
            path.push(SEPARATOR);
        }
        path.extend(name.encode_wide());
        path.push(0);
        // The system lowers these letters and no others.
        for unit in &mut path {
            if let Ok(ascii) = u8::try_from(*unit) {
                *unit = u16::from(ascii.to_ascii_lowercase());
            }
        }
        Ok(Some(Self(path)))
    }

    /// The blob that a condition points at. It points into `self`, which must outlive the add of the filter.
    pub(super) fn blob(&self) -> FWP_BYTE_BLOB {
        FWP_BYTE_BLOB {
            size: size_of_val(self.0.as_slice()) as u32,
            data: self.0.as_ptr().cast_mut().cast(),
        }
    }
}

fn failed(file: &Path, e: &io::Error) -> RoutingError {
    let name = file.file_name().unwrap_or(OsStr::new("a program")).display();
    RoutingError::RouteSetup(format!("could not tell by what id the firewall knows {name}: {e}"))
}

/// The path of `folder` from the volume's device on, without a NUL.
fn device_path(folder: &Dir) -> io::Result<Vec<u16>> {
    let handle = HANDLE(folder.file().as_raw_handle());
    let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(VOLUME_NAME_NT.0 | FILE_NAME_NORMALIZED.0);
    let mut path = Vec::new();
    loop {
        // SAFETY: the handle is open for the call, and the slice is live and carries its own length.
        let length = unsafe { GetFinalPathNameByHandleW(handle, &mut path, flags) } as usize;
        match length {
            0 => return Err(io::Error::last_os_error()),
            // The length of a path that fits leaves its NUL out, and that of one that does not counts it.
            length if length < path.len() => {
                path.truncate(length);
                return Ok(path);
            }
            length => path.resize(length, 0),
        }
    }
}

/// The programs that one filter names: at least one, since a filter without a condition matches everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramIds(Vec<AppId>);

impl ProgramIds {
    /// The ids of `programs`, or `None` if that names none.
    pub fn of(programs: &OwnPrograms) -> Result<Option<Self>, RoutingError> {
        let mut ids = Vec::new();
        for file in &programs.files {
            match AppId::of(file)? {
                Some(id) => ids.push(id),
                None => tracing::warn!(
                    program = %file.file_name().unwrap_or_default().display(),
                    "the folder of this program is not there, so the kill switch is not told to let it out"
                ),
            }
        }
        Ok((!ids.is_empty()).then_some(Self(ids)))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &AppId> {
        self.0.iter()
    }
}

#[cfg(test)]
#[path = "app_id_tests.rs"]
mod app_id_tests;
