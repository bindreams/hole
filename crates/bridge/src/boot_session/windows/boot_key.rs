//! The registry key that says a bridge started in this boot. It is volatile, so a restart of the computer removes it, and
//! it is under the service's own key, so an uninstall does.

use std::io;

use tracing::warn;
use windows::core::{Error, HSTRING, PCWSTR};
use windows::Win32::System::Registry::{
    RegCreateKeyExW, HKEY, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_VOLATILE,
};
use windows_registry::{Key, LOCAL_MACHINE};

use crate::boot_session::BootId;
use crate::platform::os::SERVICE_NAME;
use crate::registry_error::{io_error, missing};

/// The key's name under the service's.
const LEAF: &str = "Boot";
/// The value that names the boot.
const VALUE: &str = "BootEvent";
/// What the value holds for [`BootName::NoEvent`]. No [`BootId`] reads like this.
const NO_EVENT: &str = "none";

/// What the key says.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Recorded {
    Absent,
    Under(BootName),
}

/// What the boot goes by in which a bridge started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BootName {
    Event(BootId),
    /// The log could be read, and had no start of the computer.
    NoEvent,
    /// The log could not be read, or the key cannot be, which is logged.
    Unknown,
}

pub(super) struct BootKey {
    /// A [`Key`] is not `Send`.
    root: fn() -> &'static Key,
    /// The service's key.
    parent: String,
}

impl BootKey {
    pub(super) fn service() -> Self {
        Self::under(
            || LOCAL_MACHINE,
            format!(r"SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}"),
        )
    }

    pub(super) fn under(root: fn() -> &'static Key, parent: impl Into<String>) -> Self {
        Self {
            root,
            parent: parent.into(),
        }
    }

    pub(super) fn read(&self) -> Recorded {
        let leaf = (self.root)()
            .options()
            .access(KEY_QUERY_VALUE.0)
            .open(format!(r"{}\{LEAF}", self.parent));
        let leaf = match leaf {
            Ok(leaf) => leaf,
            Err(error) if missing(&error) => return Recorded::Absent,
            Err(error) => return Recorded::Under(unknown(&error)),
        };
        Recorded::Under(match leaf.get_string(VALUE) {
            Ok(name) if name == NO_EVENT => BootName::NoEvent,
            Ok(boot) => BootName::Event(BootId(boot)),
            Err(error) => unknown(&error),
        })
    }

    /// Makes the key say that a bridge started in the boot of this `name`. The service's key must exist: one made here
    /// would be volatile, or outlive the service.
    pub(super) fn write(&self, name: &BootName) -> io::Result<()> {
        let leaf = self.create_leaf().map_err(io_error)?;
        let written = match name {
            BootName::Event(boot) => leaf.set_string(VALUE, boot.as_str()),
            BootName::NoEvent => leaf.set_string(VALUE, NO_EVENT),
            BootName::Unknown => match leaf.remove_value(VALUE) {
                Err(error) if missing(&error) => Ok(()),
                removed => removed,
            },
        };
        written.map_err(io_error)
    }

    /// Only the last key of a path is created here, so only that one is volatile.
    fn create_leaf(&self) -> Result<Key, Error> {
        let parent = (self.root)()
            .options()
            .access(KEY_CREATE_SUB_KEY.0)
            .open(&self.parent)?;
        let mut leaf = HKEY::default();
        // SAFETY: `parent` is an open key, and it, the name and `leaf` outlive the call.
        unsafe {
            RegCreateKeyExW(
                HKEY(parent.as_raw()),
                &HSTRING::from(LEAF),
                None,
                PCWSTR::null(),
                REG_OPTION_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut leaf,
                None,
            )
        }
        .ok()?;
        // SAFETY: the call above opened the handle, and nothing else owns it.
        Ok(unsafe { Key::from_raw(leaf.0) })
    }
}

fn unknown(error: &Error) -> BootName {
    warn!(
        error = error as &dyn std::error::Error,
        "cannot read in which boot of the computer a bridge started last"
    );
    BootName::Unknown
}

#[cfg(test)]
#[path = "boot_key_tests.rs"]
mod boot_key_tests;
