//! The opening of a TUN device through the `tun` crate, on systems that take none away while it is open.

use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tun::AbstractDevice;

use super::interface::AlwaysThere;
use super::{identity, ipv6_addr, unless_cancelled, DeviceConfig, Opened, TunName};
use crate::error::DeviceError;
use crate::gateway::host_lacks_ipv6;

#[cfg(test)]
#[path = "other_tests.rs"]
mod other_tests;

/// The packet I/O of an open device.
pub type PacketIo = tun::AsyncDevice;

/// Bridges the real driver into [`identity::resolve_identity`]'s seam.
impl identity::NameSource for PacketIo {
    fn tun_name(&self) -> std::io::Result<String> {
        // `AsyncDevice` derefs to the platform `tun::Device`, which is the
        // actual `AbstractDevice` impl; UFCS on `self` directly would look
        // for `AbstractDevice for AsyncDevice`, which doesn't exist.
        AbstractDevice::tun_name(&**self).map_err(std::io::Error::other)
    }
}

/// Waits for nothing but system calls, so the token is looked at between them.
pub(super) fn open(config: &DeviceConfig, cancel: &CancellationToken) -> Result<Opened, DeviceError> {
    unless_cancelled(cancel)?;
    let tun = tun::create_as_async(&build_tun_configuration(config))
        .map_err(|e| DeviceError::TunOpen(std::io::Error::other(e)))?;
    // There is no LUID here. The kernel has IPv6 on every device or on none, whatever came of the address.
    let identity = identity::resolve_identity(&tun, 0, &config.tun_name, !host_lacks_ipv6())?;
    let ipv6 = match config.ipv6 {
        Some(cidr) => {
            unless_cancelled(cancel)?;
            // From the device, never from the requested name: macOS can grant a different one.
            let index = interface_index_from(tun.tun_index().map_err(|e| e.to_string()))?;
            Some((index, ipv6_addr::assign(index, cidr)?))
        }
        None => None,
    };
    Ok(Opened {
        tun,
        identity,
        interfaces: Arc::new(AlwaysThere),
        ipv6,
    })
}

fn build_tun_configuration(config: &DeviceConfig) -> tun::Configuration {
    let mut tun_config = tun::Configuration::default();
    match &config.tun_name {
        TunName::Requested(name) => {
            tun_config.tun_name(name);
        }
        // Leave `tun::Configuration::tun_name` unset: macOS's `Device::new`
        // reads an unset name as `sc_unit: 0`, which asks the kernel for the
        // next free `utunN`.
        TunName::KernelAssigned => {}
    }
    tun_config.mtu(config.mtu).up();
    if let Some(cidr) = config.ipv4 {
        let mask = Ipv4Addr::from(v4_mask(cidr.prefix_len()));
        tun_config.address(cidr.address()).netmask(mask);
    }
    // `Configuration` holds a single address, so `open` assigns the IPv6 one itself.
    tun_config
}

fn v4_mask(prefix_len: u8) -> [u8; 4] {
    let mask: u32 = if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len as u32)
    };
    mask.to_be_bytes()
}

/// The device's interface index, or the reason there isn't one. `0` is a
/// reserved sentinel — real indices start at 1 — so it reads as a broken
/// device handle, never as a host without IPv6.
fn interface_index_from(raw: Result<i32, String>) -> Result<u32, DeviceError> {
    match raw {
        Ok(index) if index > 0 => Ok(index as u32),
        Ok(index) => Err(DeviceError::Ipv6Assign {
            index: 0,
            message: format!("the TUN reported interface index {index}; real indices start at 1"),
        }),
        Err(message) => Err(DeviceError::Ipv6Assign {
            index: 0,
            message: format!("the TUN's interface index is unavailable: {message}"),
        }),
    }
}
