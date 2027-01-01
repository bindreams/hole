//! The registry key that holds the last power-on that was handled, the person's last command, and whether a bridge has
//! recovered what an earlier one left. It is volatile, so a restart of the computer removes it, and it is under the service's own key, so an uninstall does.

use std::io;

use tracing::warn;
use windows::core::{Error, HRESULT, HSTRING, PCWSTR};
use windows::Win32::Foundation::ERROR_INVALID_DATA;
use windows::Win32::System::Registry::{
    RegCreateKeyExW, HKEY, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_VOLATILE,
};
use windows_registry::{Key, LOCAL_MACHINE};

use super::interrupt_time::InterruptTime;
use crate::platform::os::SERVICE_NAME;
use crate::registry_error::{io_error, missing};

/// The key's name under the service's.
const LEAF: &str = "Boot";
/// The value that names the power-on.
const HANDLED: &str = "HandledPowerOn";
/// The value that holds the command.
const COMMAND: &str = "LastCommand";
/// The value that is there once a bridge has recovered. What it holds is not read.
const RECOVERED: &str = "Recovered";
/// What [`HANDLED`] holds for [`PowerOn::NotInLog`]. No [`LogEvent`] reads like this.
const NOT_IN_LOG: &str = "none";

/// What an event of the log goes by. Record numbers begin again in a log that was replaced, so the time goes with them. It
/// is never read for when the event was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct LogEvent {
    pub(super) record: u64,
    /// As a `FILETIME`.
    pub(super) created: u64,
}

impl LogEvent {
    fn name(self) -> String {
        let Self { record, created } = self;
        format!("{record}@{created}")
    }

    fn named(name: &str) -> Option<Self> {
        let (record, created) = name.split_once('@')?;
        Some(Self {
            record: record.parse().ok()?,
            created: created.parse().ok()?,
        })
    }
}

/// What a power-on goes by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PowerOn {
    /// The log can be read, and has no power-on.
    NotInLog,
    Event(LogEvent),
}

impl PowerOn {
    fn name(self) -> String {
        match self {
            PowerOn::NotInLog => NOT_IN_LOG.to_owned(),
            PowerOn::Event(event) => event.name(),
        }
    }

    fn named(name: &str) -> Option<Self> {
        if name == NOT_IN_LOG {
            return Some(PowerOn::NotInLog);
        }
        LogEvent::named(name).map(PowerOn::Event)
    }
}

/// A command of the person's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Command {
    pub(super) at: InterruptTime,
    /// The log's last power-on or sleep, as it was read in the wake in which the command was given. None if the log was not
    /// read in that wake, or had neither.
    pub(super) log_end: Option<LogEvent>,
}

impl Command {
    /// What [`COMMAND`] holds: one value, so that the two are always of the same command.
    fn text(self) -> String {
        let at = self.at.0;
        match self.log_end {
            None => at.to_string(),
            Some(event) => format!("{at} {}", event.name()),
        }
    }

    fn of_text(text: &str) -> Option<Self> {
        let (at, log_end) = match text.split_once(' ') {
            None => (text, None),
            Some((at, name)) => (at, Some(LogEvent::named(name)?)),
        };
        Some(Self {
            at: InterruptTime(at.parse().ok()?),
            log_end,
        })
    }
}

/// What the key holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) handled: Option<PowerOn>,
    pub(super) command: Option<Command>,
    pub(super) recovered: bool,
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
                    "cannot read what Hole did since the computer started"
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
            handled: read_as(&leaf, HANDLED, PowerOn::named)?,
            command: read_as(&leaf, COMMAND, Command::of_text)?,
            recovered: if_there(leaf.get_type(RECOVERED))?.is_some(),
        })
    }

    pub(super) fn write_handled(&self, power_on: PowerOn) -> io::Result<()> {
        self.leaf()
            .and_then(|leaf| leaf.set_string(HANDLED, power_on.name()))
            .map_err(io_error)
    }

    pub(super) fn write_command(&self, command: Command) -> io::Result<()> {
        self.leaf()
            .and_then(|leaf| leaf.set_string(COMMAND, command.text()))
            .map_err(io_error)
    }

    pub(super) fn write_recovered(&self) -> io::Result<()> {
        self.leaf()
            .and_then(|leaf| leaf.set_u32(RECOVERED, 1))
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

/// What `parse` makes of the text in `value`. None if there is no such value.
fn read_as<T>(leaf: &Key, value: &str, parse: impl FnOnce(&str) -> Option<T>) -> Result<Option<T>, Error> {
    let Some(text) = if_there(leaf.get_string(value))? else {
        return Ok(None);
    };
    match parse(&text) {
        Some(read) => Ok(Some(read)),
        None => Err(Error::new(
            HRESULT::from_win32(ERROR_INVALID_DATA.0),
            format!("{value} cannot be parsed: {text:?}"),
        )),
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
