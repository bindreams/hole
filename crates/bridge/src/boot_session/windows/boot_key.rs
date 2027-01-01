//! The registry key that holds the last power-on that was handled and the time of the person's last command. It is
//! volatile, so a restart of the computer removes it, and it is under the service's own key, so an uninstall does.

use std::io;

use tracing::warn;
use windows::core::{Error, HSTRING, PCWSTR};
use windows::Win32::System::Registry::{
    RegCreateKeyExW, HKEY, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_VOLATILE,
};
use windows_registry::{Key, LOCAL_MACHINE};

use super::interrupt_time::InterruptTime;
use crate::boot_session::BootId;
use crate::platform::os::SERVICE_NAME;
use crate::registry_error::{io_error, missing};

/// The key's name under the service's.
const LEAF: &str = "Boot";
/// The value that names the power-on.
const HANDLED: &str = "HandledPowerOn";
/// The value that holds the time of the command.
const COMMAND: &str = "LastCommand";
/// What [`HANDLED`] holds for [`PowerOn::NotInLog`]. No [`BootId`] reads like this.
const NOT_IN_LOG: &str = "none";

/// What a power-on goes by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PowerOn {
    Event(BootId),
    /// The log can be read, and has no power-on.
    NotInLog,
}

/// What the key holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) handled: Option<PowerOn>,
    pub(super) command: Option<InterruptTime>,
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

    /// Empty if the key is not there. `None`, once logged, if it cannot be read.
    pub(super) fn read(&self) -> Option<Record> {
        self.try_read()
            .inspect_err(|error| {
                warn!(
                    error = error as &dyn std::error::Error,
                    "cannot read for which start of the computer the startup choice was handled"
                );
            })
            .ok()
    }

    fn try_read(&self) -> Result<Record, Error> {
        let leaf = (self.root)()
            .options()
            .access(KEY_QUERY_VALUE.0)
            .open(format!(r"{}\{LEAF}", self.parent));
        let Some(leaf) = if_there(leaf)? else {
            return Ok(Record::default());
        };
        Ok(Record {
            handled: if_there(leaf.get_string(HANDLED))?.map(|name| match name.as_str() {
                NOT_IN_LOG => PowerOn::NotInLog,
                _ => PowerOn::Event(BootId(name)),
            }),
            command: if_there(leaf.get_u64(COMMAND))?.map(InterruptTime),
        })
    }

    pub(super) fn write_handled(&self, power_on: &PowerOn) -> io::Result<()> {
        let name = match power_on {
            PowerOn::Event(boot) => boot.as_str(),
            PowerOn::NotInLog => NOT_IN_LOG,
        };
        self.leaf()
            .and_then(|leaf| leaf.set_string(HANDLED, name))
            .map_err(io_error)
    }

    pub(super) fn write_command(&self, at: InterruptTime) -> io::Result<()> {
        self.leaf()
            .and_then(|leaf| leaf.set_u64(COMMAND, at.0))
            .map_err(io_error)
    }

    /// The key, made if it is not there. The service's must exist: one made here would be volatile, or outlive the
    /// service. Only the last key of a path is created here, so only that one is volatile.
    fn leaf(&self) -> Result<Key, Error> {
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

fn if_there<T>(read: Result<T, Error>) -> Result<Option<T>, Error> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[path = "boot_key_tests.rs"]
mod boot_key_tests;
