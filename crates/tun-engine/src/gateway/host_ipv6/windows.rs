//! Windows: the IPv6 interface table, and `DisabledComponents`, the switch Microsoft documents for IPv6
//! (<https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-ipv6-in-windows>). Windows
//! applies the switch only when it starts, so the table says what is in effect, and the switch, where nobody wrote it
//! since the start, whether it stays so.

use tracing::warn;
use windows::core::{Owned, HSTRING};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, FILETIME, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL};
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6};
use windows::Win32::System::Registry::{
    RegGetValueW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RRF_RT_REG_DWORD,
};
use windows::Win32::System::SystemInformation::{GetSystemTimeAsFileTime, GetTickCount64};

use super::HostIpv6;
use crate::error::Ipv6Setting;
use crate::gateway::platform::luid_value;
use crate::mib_table::InterfaceTable;

/// The key that holds the switch.
const TCPIP6_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
/// The bit that turns IPv6 off on tunnel interfaces.
const TUNNELS_OFF: u32 = 0x01;
/// The bit that turns IPv6 off on every other interface but loopback.
const ADAPTERS_OFF: u32 = 0x10;

pub(super) fn host_ipv6() -> HostIpv6 {
    host_ipv6_from(
        interfaces(AF_INET6),
        machine_dword(TCPIP6_PARAMETERS, "DisabledComponents"),
        machine_key_written(TCPIP6_PARAMETERS).map(since_windows_started),
    )
}

pub(super) fn has_network_adapter() -> bool {
    has_network_adapter_from(interfaces(AF_INET))
}

/// The LUID of every interface that has the family.
pub(super) fn interfaces(family: ADDRESS_FAMILY) -> Result<Vec<u64>, WIN32_ERROR> {
    let table = InterfaceTable::read(family)?;
    Ok(table.rows().iter().map(|row| luid_value(&row.InterfaceLuid)).collect())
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

/// When `HKLM\key` or a value in it was last written, in `FILETIME` ticks.
fn machine_key_written(key: &str) -> Result<u64, WIN32_ERROR> {
    let mut handle = HKEY::default();
    // SAFETY: `handle` is a live out-parameter.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(key),
            None,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    };
    if status != NO_ERROR {
        return Err(status);
    }
    // SAFETY: the call above opened `handle`, and nothing else closes it.
    let handle = unsafe { Owned::new(handle) };
    let mut written = FILETIME::default();
    // SAFETY: `handle` is open for `KEY_QUERY_VALUE`, and `written` is the one out-parameter.
    let status = unsafe {
        RegQueryInfoKeyW(
            *handle,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut written),
        )
    };
    if status != NO_ERROR {
        return Err(status);
    }
    Ok(ticks(written))
}

/// Whether the time `written` is after the start of the Windows that runs now, by the computer's clock.
fn since_windows_started(written: u64) -> bool {
    // SAFETY: neither call has a precondition.
    let (now, uptime_ms) = unsafe { (ticks(GetSystemTimeAsFileTime()), GetTickCount64()) };
    is_since_start(written, now, uptime_ms)
}

/// `uptime_ms` is `GetTickCount64`'s, which counts sleep and hibernation too. A shutdown with Fast Startup hibernates
/// Windows, so the power-on after it is no start here.
fn is_since_start(written: u64, now: u64, uptime_ms: u64) -> bool {
    const TICKS_PER_MS: u64 = 10_000;
    written >= now.saturating_sub(uptime_ms * TICKS_PER_MS)
}

fn ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

/// `interfaces` is the answer of [`interfaces`] for IPv6, `disabled_components` that of the switch, and
/// `written_since_start` whether its key was written since Windows started.
pub(super) fn host_ipv6_from(
    interfaces: Result<Vec<u64>, WIN32_ERROR>,
    disabled_components: Result<u32, WIN32_ERROR>,
    written_since_start: Result<bool, WIN32_ERROR>,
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
    if interfaces.iter().copied().any(is_network_adapter) {
        return HostIpv6::Enabled;
    }
    let a_tunnel_has_it = interfaces.iter().any(|&luid| interface_type(luid) == IF_TYPE_TUNNEL);
    let is_off = |value: u32, bit: u32| value & bit != 0;
    match setting {
        Some(value) if is_off(value, ADAPTERS_OFF) && !is_off(value, TUNNELS_OFF) => HostIpv6::AdaptersOff {
            disabled_components: value,
        },
        Some(value) if is_off(value, ADAPTERS_OFF) && a_tunnel_has_it => HostIpv6::PendingRestart {
            disabled_components: value,
        },
        Some(value) if is_off(value, ADAPTERS_OFF) => match written_since_start {
            Ok(true) => HostIpv6::PendingRestart {
                disabled_components: value,
            },
            Ok(false) => HostIpv6::Off {
                setting: Ipv6Setting::DisabledComponents(Some(value)),
            },
            Err(status) => {
                warn!(
                    status = status.0,
                    "when DisabledComponents was written cannot be read; IPv6 counts as on"
                );
                HostIpv6::Enabled
            }
        },
        disabled_components => HostIpv6::Unexplained { disabled_components },
    }
}

/// `interfaces` is the answer of [`interfaces`] for IPv4. Where it is an error, no adapter is known to be there.
fn has_network_adapter_from(interfaces: Result<Vec<u64>, WIN32_ERROR>) -> bool {
    interfaces.is_ok_and(|luids| luids.into_iter().any(is_network_adapter))
}

/// Loopback and tunnel interfaces are none.
fn is_network_adapter(luid: u64) -> bool {
    !matches!(interface_type(luid), IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL)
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
