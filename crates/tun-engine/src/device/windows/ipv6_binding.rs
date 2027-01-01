//! Whether Windows will give an adapter its IPv6 interface, asked once its IPv4 one is there. Windows adds the two within
//! milliseconds of each other, in either order, so that one is there says nothing of the other.
//!
//! Microsoft documents `DisabledComponents`, and not that `Bind` lists a new adapter before its interfaces are there.
//! `docs/contributing/architecture/tun-device.md` has what was measured.

use std::io;

use tracing::warn;
use windows::core::GUID;
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_registry::LOCAL_MACHINE;

use crate::device::identity::luid_guid;
use crate::gateway::host_lacks_ipv6;

#[cfg(test)]
#[path = "ipv6_binding_tests.rs"]
mod ipv6_binding_tests;

const TCPIP6: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6";

/// The bit of `DisabledComponents` that keeps IPv6 off every interface that is no tunnel, from the next start of Windows.
const OFF_FOR_ADAPTERS: u32 = 0x10;

/// `false` only where the adapter with `luid` gets no IPv6 interface as Windows is set up now. Where that cannot be read
/// it may still come.
pub(super) fn may_come(luid: u64) -> bool {
    match Settings::read(luid) {
        Ok(settings) => settings.promise_ipv6(),
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "cannot read whether Windows gives the TUN adapter IPv6; it is waited for"
            );
            true
        }
    }
}

/// What decides whether an adapter gets IPv6.
#[derive(Debug, Clone, Copy)]
struct Settings {
    /// Whether IPv6 is switched on in the properties of the adapter.
    is_bound: bool,
    /// As in the registry, which a restart of Windows may still have to put into effect.
    disabled_components: u32,
    other_adapters_have_it: bool,
}

impl Settings {
    fn read(luid: u64) -> io::Result<Self> {
        let guid = luid_guid(luid)?.ok_or(io::ErrorKind::NotFound)?;
        let bound = LOCAL_MACHINE
            .open(format!(r"{TCPIP6}\Linkage"))?
            .get_multi_string("Bind")?;
        let disabled = LOCAL_MACHINE
            .open(format!(r"{TCPIP6}\Parameters"))?
            .get_u32("DisabledComponents");
        Ok(Self {
            is_bound: is_bound_to(guid, &bound),
            disabled_components: match disabled {
                Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => 0,
                disabled => disabled?,
            },
            other_adapters_have_it: !host_lacks_ipv6(),
        })
    }

    /// `DisabledComponents` alone does not tell: a value that was written since Windows started is not in effect. Neither
    /// does the lack of IPv6 elsewhere: it can be off for each of the other adapters and on for a new one.
    fn promise_ipv6(self) -> bool {
        let is_off_for_adapters = self.disabled_components & OFF_FOR_ADAPTERS != 0 && !self.other_adapters_have_it;
        self.is_bound && !is_off_for_adapters
    }
}

/// Whether `devices`, the value `Bind`, names the adapter with `guid`.
fn is_bound_to(guid: GUID, devices: &[String]) -> bool {
    let device = format!(r"\Device\{{{guid:?}}}");
    devices.iter().any(|bound| bound.eq_ignore_ascii_case(&device))
}
