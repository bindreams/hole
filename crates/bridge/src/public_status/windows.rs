//! A value of a volatile registry key. A file would not do: a program that opens one without sharing it keeps everybody
//! else from reading it, and the service from replacing it.

use std::io;

use windows::core::w;
use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::System::Registry::{KEY_QUERY_VALUE, KEY_SET_VALUE};
use windows_registry::{Key, Type, LOCAL_MACHINE};

use crate::registry_error::{gone, io_error};
use crate::service_scm::call_error::win32_code_of_hresult;

/// The key. It holds nothing else, and goes when the computer restarts. Who may write in it is inherited from
/// `SOFTWARE`: SYSTEM and administrators.
const KEY: &str = r"SOFTWARE\Hole";

const VALUE: &str = "Status";

struct Place {
    /// A [`Key`] is not `Send`.
    root: fn() -> &'static Key,
    path: String,
}

impl Place {
    fn installed() -> Self {
        Self {
            root: || LOCAL_MACHINE,
            path: KEY.to_owned(),
        }
    }
}

/// Removes the installed service's key, for an uninstall. That there is none is success.
pub(crate) fn remove_installed() -> io::Result<()> {
    remove_key(&Place::installed())
}

fn remove_key(Place { root, path }: &Place) -> io::Result<()> {
    match root().remove_tree(path) {
        Err(e) if gone(&e) => Ok(()),
        removed => removed.map_err(io_error),
    }
}

pub(crate) struct StatusWriter(Place);

impl StatusWriter {
    /// `_folder` is where the status is on a Mac.
    pub(crate) fn of_the_service(_folder: util::dir::Dir) -> Self {
        Self(Place::installed())
    }

    #[cfg(test)]
    pub(crate) fn under(root: fn() -> &'static Key, path: impl Into<String>) -> Self {
        let path = path.into();
        Self(Place { root, path })
    }

    /// Makes the key for each line, so one that an administrator deleted comes back.
    pub(super) fn put(&self, line: &str) -> io::Result<()> {
        let Self(Place { root, path }) = self;
        root()
            .options()
            .create()
            .volatile()
            .access(KEY_SET_VALUE.0)
            .open(path)
            .and_then(|key| key.set_string(VALUE, line))
            .map_err(io_error)
    }

    /// Takes the line away. That there is none is success.
    pub(crate) fn withdraw(&self) -> io::Result<()> {
        let Self(Place { root, path }) = self;
        let removed = root()
            .options()
            .access(KEY_SET_VALUE.0)
            .open(path)
            .and_then(|key| key.remove_value(VALUE));
        match removed {
            Err(e) if gone(&e) => Ok(()),
            removed => removed.map_err(io_error),
        }
    }
}

pub(crate) struct StatusReader(Place);

impl StatusReader {
    pub(crate) fn installed() -> Self {
        Self(Place::installed())
    }

    #[cfg(test)]
    pub(crate) fn under(root: fn() -> &'static Key, path: impl Into<String>) -> Self {
        let path = path.into();
        Self(Place { root, path })
    }

    pub(super) fn line(&self) -> io::Result<String> {
        let Self(Place { root, path }) = self;
        let key = root().options().access(KEY_QUERY_VALUE.0).open(path);
        read_line(&key.map_err(io_error)?)
    }
}

/// The value, read whole by one call. `Key::get_string` asks for the length first, and fails if the line has grown by the
/// time it reads.
fn read_line(key: &Key) -> io::Result<String> {
    let invalid = |why: &'static str| io::Error::new(io::ErrorKind::InvalidData, why);
    let mut buffer = vec![0; 1024];
    loop {
        // SAFETY: the name is a NUL-terminated literal. It is `VALUE`.
        match unsafe { key.raw_get_bytes(w!("Status"), &mut buffer) } {
            Ok((Type::String, bytes)) => {
                let units: Vec<u16> = bytes
                    .as_chunks()
                    .0
                    .iter()
                    .map(|unit| u16::from_le_bytes(*unit))
                    .collect();
                let text = units.strip_suffix(&[0]).unwrap_or(&units);
                return String::from_utf16(text).map_err(|_| invalid("the value is no UTF-16"));
            }
            Ok(_) => return Err(invalid("the value is no string")),
            Err(e) if win32_code_of_hresult(e.code().0) == ERROR_MORE_DATA.0 => buffer.resize(buffer.len() * 2, 0),
            Err(e) => return Err(io_error(e)),
        }
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
pub(super) mod windows_tests;
