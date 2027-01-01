//! Windows: the IPv6 interface table, and `DisabledComponents`, the switch Microsoft documents for IPv6
//! (<https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-ipv6-in-windows>). Windows
//! applies the switch only when it starts, so the table says what is in effect, and the switch whether it stays so.

use tracing::warn;
use windows::core::HSTRING;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL};
use windows::Win32::Networking::WinSock::AF_INET6;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};

use super::HostIpv6;
use crate::gateway::platform::luid_value;
use crate::mib_table::InterfaceTable;

/// The bit that turns IPv6 off on tunnel interfaces.
const TUNNELS_OFF: u32 = 0x01;
/// The bit that turns IPv6 off on every other interface but loopback.
const ADAPTERS_OFF: u32 = 0x10;

pub(super) fn host_ipv6() -> HostIpv6 {
    host_ipv6_from(ipv6_interfaces(), disabled_components())
}

/// The LUID of every interface that has IPv6.
pub(super) fn ipv6_interfaces() -> Result<Vec<u64>, WIN32_ERROR> {
    let table = InterfaceTable::read(AF_INET6)?;
    Ok(table.rows().iter().map(|row| luid_value(&row.InterfaceLuid)).collect())
}

fn disabled_components() -> Result<u32, WIN32_ERROR> {
    machine_dword(
        r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
        "DisabledComponents",
    )
}

/// The `REG_DWORD` value `name` of `HKLM\key`. `ERROR_FILE_NOT_FOUND`: there is none. `ERROR_UNSUPPORTED_TYPE`: it is
/// of another type.
pub(super) fn machine_dword(key: &str, name: &str) -> Result<u32, WIN32_ERROR> {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: `value` and `size` are live out-parameters, and `size` is `value`'s size.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(key),
            &HSTRING::from(name),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    if status != NO_ERROR {
        return Err(status);
    }
    Ok(value)
}

/// `interfaces` is the answer of [`ipv6_interfaces`], `disabled_components` that of the switch.
pub(super) fn host_ipv6_from(
    interfaces: Result<Vec<u64>, WIN32_ERROR>,
    disabled_components: Result<u32, WIN32_ERROR>,
) -> HostIpv6 {
    let interfaces = match interfaces {
        Ok(luids) => luids,
        // No interface has IPv6, or there is no IPv6 stack.
        Err(ERROR_NOT_FOUND) => Vec::new(),
        Err(ERROR_NOT_SUPPORTED) => Vec::new(),
        Err(status) => {
            warn!(
                status = status.0,
                "the IPv6 interfaces cannot be read; IPv6 counts as on"
            );
            return HostIpv6::Enabled;
        }
    };
    let setting = match disabled_components {
        Ok(value) => Some(value),
        Err(ERROR_FILE_NOT_FOUND) => None,
        Err(status) => {
            warn!(
                status = status.0,
                "DisabledComponents cannot be read; IPv6 counts as on"
            );
            return HostIpv6::Enabled;
        }
    };
    let types = || interfaces.iter().copied().map(interface_type);
    if types().any(|kind| kind != IF_TYPE_SOFTWARE_LOOPBACK && kind != IF_TYPE_TUNNEL) {
        return HostIpv6::Enabled;
    }
    let a_tunnel_has_it = types().any(|kind| kind == IF_TYPE_TUNNEL);
    let is_off = |value: u32, bit: u32| value & bit != 0;
    match setting {
        Some(value) if is_off(value, ADAPTERS_OFF) && !is_off(value, TUNNELS_OFF) => HostIpv6::AdaptersOff {
            disabled_components: value,
        },
        Some(value) if is_off(value, ADAPTERS_OFF) && !a_tunnel_has_it => HostIpv6::Off,
        disabled_components => HostIpv6::Unexplained { disabled_components },
    }
}

/// The interface's `IfType`, which a LUID holds in its top 16 bits.
fn interface_type(luid: u64) -> u32 {
    (luid >> 48) as u32
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;

#[cfg(test)]
#[path = "windows_privileged_tests.rs"]
mod windows_privileged_tests;
