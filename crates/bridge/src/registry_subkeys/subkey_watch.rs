//! Whether a registry key gained a subkey since a given moment.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Registry::{
    RegNotifyChangeKeyValue, HKEY, REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_THREAD_AGNOSTIC,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_registry::Key;

/// A change notification on one key, not its subtree.
///
/// A gained subkey changes the key. A lost one does too, but not on
/// `HKEY_USERS`: Windows signals the load of a hive there and not its unload.
pub(super) struct SubkeyWatch {
    /// Signalled by Windows, and never reset, once the key changed.
    changed: OwnedHandle,
}

impl SubkeyWatch {
    /// Starts watching `key`, which is open for `KEY_NOTIFY`.
    pub(super) fn arm(key: &Key) -> io::Result<Self> {
        // SAFETY: no attributes and no name; the handle returned is owned below.
        let event = unsafe { CreateEventW(None, true, false, None) }?;
        // SAFETY: `event` is a live handle nothing else owns.
        let changed = unsafe { OwnedHandle::from_raw_handle(event.0) };
        // SAFETY: `key` owns a live key and `event` a live event; Windows holds its own reference to the event for as
        // long as the notification stands.
        let status = unsafe {
            RegNotifyChangeKeyValue(
                HKEY(key.as_raw()),
                false,
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_THREAD_AGNOSTIC,
                Some(event),
                true,
            )
        };
        match status.is_ok() {
            true => Ok(Self { changed }),
            false => Err(io::Error::from_raw_os_error(status.0 as i32)),
        }
    }

    /// Whether the key has changed since [`Self::arm`].
    pub(super) fn changed(&self) -> io::Result<bool> {
        // SAFETY: `self.changed` is a live event. A wait of 0 reads its state.
        match unsafe { WaitForSingleObject(HANDLE(self.changed.as_raw_handle()), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            // WAIT_ABANDONED is for a mutex; an event has no other answer.
            other => unreachable!("WaitForSingleObject on an event returned {other:?}"),
        }
    }
}

#[cfg(test)]
#[path = "subkey_watch_tests.rs"]
mod subkey_watch_tests;
