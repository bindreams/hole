//! `DeviceConfig` — immutable configuration for a TUN device, constructed
//! via [`MutDeviceConfig`] inside [`Device::build`](super::Device::build).

use smoltcp::wire::{Ipv4Cidr, Ipv6Cidr};

use tun_engine_macros::freeze;

/// Where the TUN device's OS-visible name comes from.
///
/// - `Requested(name)`: the caller names the device.
/// - `KernelAssigned`: there is no requested name (an unset `sc_unit` asks
///   the kernel for the next free `utunN`).
///
/// Either way [`super::Device::identity`] holds the name the OS says the opened device has.
///
/// Both variants exist on every platform, but only macOS's `utun` driver
/// grants a kernel-assigned name: [`super::Device::build`] rejects
/// `KernelAssigned` with [`crate::error::DeviceError::InvalidConfig`] on
/// every other platform, before any OS call. See
/// `docs/contributing/architecture/tun-device.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunName {
    Requested(String),
    KernelAssigned,
}

impl From<&str> for TunName {
    fn from(name: &str) -> Self {
        TunName::Requested(name.to_string())
    }
}

impl From<String> for TunName {
    fn from(name: String) -> Self {
        TunName::Requested(name)
    }
}

/// Configuration for a TUN device.
///
/// `tun_name` and `mtu` are required (an empty [`TunName::Requested`] name,
/// or a zero MTU, cause `Device::build` to fail). At
/// least one of `ipv4`/`ipv6` must be set.
#[freeze]
pub struct DeviceConfig {
    /// The name requested for the TUN interface — NOT necessarily the name
    /// the OS ended up using: see [`TunName`]'s doc. The only correct
    /// post-open source of the device's real name is
    /// `super::Device::identity().alias()`.
    pub tun_name: TunName,
    /// The TUN device MTU.
    pub mtu: u16,
    /// The IPv4 address + mask assigned to the TUN.
    pub ipv4: Option<Ipv4Cidr>,
    /// The IPv6 address + mask assigned to the TUN.
    pub ipv6: Option<Ipv6Cidr>,
}

#[allow(clippy::derivable_impls)]
impl Default for MutDeviceConfig {
    fn default() -> Self {
        Self {
            tun_name: TunName::Requested(String::new()),
            mtu: 0,
            ipv4: None,
            ipv6: None,
        }
    }
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod config_tests;
