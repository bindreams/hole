//! Windows: the interface tables.

use tracing::warn;
use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL};
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};

use crate::gateway::platform::luid_value;
use crate::mib_table::InterfaceTable;

pub(super) fn host_lacks_ipv6() -> bool {
    host_lacks_ipv6_from(interfaces)
}

/// The LUID of every interface that has the family.
fn interfaces(family: ADDRESS_FAMILY) -> Result<Vec<u64>, WIN32_ERROR> {
    let table = InterfaceTable::read(family)?;
    Ok(table.rows().iter().map(|row| luid_value(&row.InterfaceLuid)).collect())
}

/// `interfaces` answers as [`interfaces`] does.
fn host_lacks_ipv6_from(interfaces: impl Fn(ADDRESS_FAMILY) -> Result<Vec<u64>, WIN32_ERROR>) -> bool {
    let an_adapter_has = |family| match interfaces(family) {
        Ok(luids) => Some(luids.into_iter().any(is_network_adapter)),
        // No interface has the family, or Windows runs without it.
        Err(ERROR_NOT_FOUND) => Some(false),
        Err(ERROR_NOT_SUPPORTED) => Some(false),
        Err(status) => {
            warn!(
                status = status.0,
                family = family.0,
                "the interface table cannot be read, so whether this computer has IPv6 is not known"
            );
            None
        }
    };
    an_adapter_has(AF_INET) == Some(true) && an_adapter_has(AF_INET6) == Some(false)
}

/// Loopback and tunnel interfaces are none. A LUID holds the interface's `IfType` in its top 16 bits.
fn is_network_adapter(luid: u64) -> bool {
    let interface_type = (luid >> 48) as u32;
    !matches!(interface_type, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL)
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
