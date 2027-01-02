//! How a filter names programs ([`ProgramIds`]).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;

use util::dir::ReadDir;
use windows::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, GETFINALPATHNAMEBYHANDLE_FLAGS,
    VOLUME_NAME_NT,
};

use super::*;

/// What WFP knows a program by: the path of its file from the volume's device on, its ASCII letters in lower case, as
/// UTF-16 that ends in NUL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppId(Vec<u16>);

impl AppId {
    /// The id of the program in `file`, which need not be there yet: a block that stands must let out what galoshes
    /// unpacks later. Nor need the system be able to open it. `None` if its folder is not there either, so no program can
    /// be.
    ///
    /// Not from `FwpmGetAppIdFromFileName0`: it keeps the short names of a path (`PROGRA~1`), and the firewall knows a
    /// running program by the long ones.
    fn of(file: &Path) -> io::Result<Option<Self>> {
        if let Ok(present) = OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES.0).open(file) {
            return device_path(&present).map(Self::from_device_path).map(Some);
        }
        let (Some(folder), Some(name)) = (file.parent(), file.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let folder = match ReadDir::open(folder) {
            Ok(folder) => folder,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        const SEPARATOR: u16 = b'\\' as u16;
        let mut path = device_path(folder.file())?;
        // The root of a volume ends in one.
        if path.last() != Some(&SEPARATOR) {
            path.push(SEPARATOR);
        }
        path.extend(name.encode_wide());
        Ok(Some(Self::from_device_path(path)))
    }

    fn from_device_path(mut path: Vec<u16>) -> Self {
        // The system lowers these letters and no others.
        for unit in &mut path {
            if let Ok(ascii) = u8::try_from(*unit) {
                *unit = u16::from(ascii.to_ascii_lowercase());
            }
        }
        path.push(0);
        Self(path)
    }

    /// The blob that a condition points at. It points into `self`, which must outlive the add of the filter.
    pub(super) fn blob(&self) -> FWP_BYTE_BLOB {
        FWP_BYTE_BLOB {
            size: size_of_val(self.0.as_slice()) as u32,
            data: self.0.as_ptr().cast_mut().cast(),
        }
    }
}

/// The path of `file`, a folder too, from the volume's device on: its long names, and no NUL.
fn device_path(file: &File) -> io::Result<Vec<u16>> {
    let handle = HANDLE(file.as_raw_handle());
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
    /// The ids of `programs`, or `None` if that names none. One without an id is left out: it must not stop a connect that
    /// does not need it.
    pub fn of(programs: &OwnPrograms) -> Option<Self> {
        let mut ids = Vec::new();
        for file in &programs.files {
            let program = file.file_name().unwrap_or_default().display();
            match AppId::of(file) {
                Ok(Some(id)) => ids.push(id),
                Ok(None) => tracing::warn!(
                    %program,
                    "the folder of this program is not there, so the kill switch is not told to let it out"
                ),
                Err(e) => tracing::warn!(
                    %program,
                    error = &e as &dyn std::error::Error,
                    "the firewall's id of this program cannot be told, so the kill switch is not told to let it out"
                ),
            }
        }
        (!ids.is_empty()).then_some(Self(ids))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &AppId> {
        self.0.iter()
    }
}

#[cfg(test)]
#[path = "app_id_tests.rs"]
mod app_id_tests;
