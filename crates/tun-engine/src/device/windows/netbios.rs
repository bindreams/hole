//! NetBIOS over TCP/IP, kept off Hole's adapter. When an adapter gets an IPv4 address, Windows registers the computer's
//! NetBIOS names on it for about 3 seconds. It cannot remove the adapter until then, and the next one cannot be created
//! before the removal.

use std::io;

use tracing::warn;
use windows_registry::LOCAL_MACHINE;

use crate::device::identity::luid_guid;

const INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";

/// The value of `NetbiosOptions` that turns NetBIOS off for an adapter.
const OFF: u32 = 2;

/// Call it between the appearance of the adapter's IPv4 interface and its IPv4 address: Windows makes the key with the
/// interface, and reads the value when the address comes. It deletes the key with the adapter.
pub(super) fn turn_off(luid: u64) {
    if let Err(e) = write_off(luid) {
        warn!(
            error = &e as &dyn std::error::Error,
            "cannot turn NetBIOS off for the TUN adapter; a connect right after a disconnect can take seconds longer"
        );
    }
}

fn write_off(luid: u64) -> io::Result<()> {
    let guid = luid_guid(luid)?.ok_or(io::ErrorKind::NotFound)?;
    // Opened, not created: a key that Windows did not make would outlive the adapter.
    let key = LOCAL_MACHINE
        .options()
        .write()
        .open(format!(r"{INTERFACES}\Tcpip_{{{guid:?}}}"))?;
    Ok(key.set_u32("NetbiosOptions", OFF)?)
}
