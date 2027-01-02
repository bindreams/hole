//! NetBIOS over TCP/IP, kept off Hole's adapter: while Windows registers names on an adapter (about 3 s) it cannot
//! remove it, which delays the next Connect.

use std::io;

use tracing::warn;
use windows_registry::LOCAL_MACHINE;

use crate::device::identity::luid_guid;

const INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";

const NETBIOS_OFF: u32 = 2;

/// Call after the adapter's IPv4 interface appears and before its IPv4 address is set: Windows reads the value when the
/// address comes. The key is there by then (undocumented, measured: see tun-device.md).
pub(in crate::device) fn turn_off(luid: u64) {
    if let Err(e) = write_off(luid) {
        warn!(
            error = &e as &dyn std::error::Error,
            "cannot turn NetBIOS off for the TUN adapter; a connect right after a disconnect can take seconds longer"
        );
    }
}

/// Why NetBIOS stays on.
#[derive(Debug, thiserror::Error)]
enum TurnOffError {
    #[error("no interface has the LUID {luid:#x}")]
    NoInterface { luid: u64 },
    #[error("cannot read the adapter's GUID")]
    Guid(#[source] io::Error),
    #[error("cannot set NetbiosOptions in HKLM\\{key}")]
    Key { key: String, source: io::Error },
}

fn write_off(luid: u64) -> Result<(), TurnOffError> {
    let guid = luid_guid(luid)
        .map_err(TurnOffError::Guid)?
        .ok_or(TurnOffError::NoInterface { luid })?;
    let key = format!(r"{INTERFACES}\Tcpip_{{{guid:?}}}");
    // Opened, not created: a key that Windows did not make would outlive the adapter.
    LOCAL_MACHINE
        .options()
        .write()
        .open(&key)
        .and_then(|opened| opened.set_u32("NetbiosOptions", NETBIOS_OFF))
        .map_err(|e| TurnOffError::Key { key, source: e.into() })
}
