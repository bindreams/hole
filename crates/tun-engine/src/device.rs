//! TUN device lifecycle — cross-platform open + per-platform driver loading.

mod addresses;
mod config;
pub mod identity;
pub mod interface;
mod ipv6_addr;
#[cfg(target_os = "windows")]
pub mod wintun;

#[cfg(not(target_os = "windows"))]
mod other;
#[cfg(target_os = "windows")]
pub(crate) mod windows;

#[cfg(not(target_os = "windows"))]
use self::other as platform;
#[cfg(target_os = "windows")]
use self::windows as platform;

#[cfg(test)]
#[path = "device_tests.rs"]
mod device_tests;

#[cfg(all(test, target_os = "windows"))]
pub(crate) mod identity_privileged_tests;

#[cfg(all(test, target_os = "windows"))]
mod ipv6_addr_privileged_tests;

#[cfg(all(test, target_os = "macos"))]
mod privileged_tests;

pub use addresses::{TUN_GATEWAY, TUN_GATEWAY6, TUN_SUBNET, TUN_SUBNET6};
pub use config::{DeviceConfig, MutDeviceConfig, TunName};
pub use identity::TunIdentity;
pub use ipv6_addr::Assigned;
pub use platform::PacketIo;

use std::sync::{Arc, Weak};

use tokio::io::AsyncRead;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use self::interface::{AlwaysThere, Interfaces};
use crate::error::DeviceError;

/// What a platform's `open` hands to [`Device::build`].
struct Opened {
    tun: PacketIo,
    identity: TunIdentity,
    interfaces: Arc<dyn Interfaces>,
    /// The interface index and what the interface holds, when an IPv6 CIDR was configured.
    ipv6: Option<(u32, Assigned)>,
}

/// The look at the token between two steps of an open that block.
fn unless_cancelled(cancel: &CancellationToken) -> Result<(), DeviceError> {
    match cancel.is_cancelled() {
        true => Err(DeviceError::Cancelled),
        false => Ok(()),
    }
}

/// An opened TUN device, ready to be handed to [`Engine::build`](crate::engine::Engine::build).
///
/// Owns the underlying packet I/O (`T`, a [`PacketIo`] except under
/// [`Engine::from_io`](crate::engine::Engine::from_io)) and retains the frozen
/// [`DeviceConfig`] so the engine can consult values like `mtu` without
/// plumbing them separately.
pub struct Device<T = PacketIo> {
    pub(crate) tun: T,
    /// The only long-lived strong reference. Fields drop in declaration order, so it goes right after `tun` closes.
    identity: Arc<TunIdentity>,
    pub(crate) config: DeviceConfig,
    /// `None` when no IPv6 CIDR was configured — the index is resolved only
    /// for the assignment, so `ipv6_assigned` is `None` under exactly the same
    /// condition.
    interface_index: Option<u32>,
    interfaces: Arc<dyn Interfaces>,
    ipv6_assigned: Option<Assigned>,
}

impl Device {
    /// Build and open a TUN device.
    ///
    /// Another program's adapter is never adopted (Windows): the one that has
    /// the name, or was created with it, is refused with
    /// `DeviceError::ForeignAdapter` and left as it is. See
    /// `crate::device::identity`'s module doc.
    ///
    /// Blocks: Windows adds the adapter's IPv4 and IPv6 interfaces some time
    /// after the adapter (`interface::INTERFACE_BOUND`). Call it on a thread
    /// that may block and that knows the runtime, as `tokio`'s
    /// `spawn_blocking` gives one. In async code it panics on Windows, and
    /// without a runtime on macOS.
    ///
    /// Once `cancel` fires, no wait here goes on. This closes what it has
    /// opened and then returns [`DeviceError::Cancelled`]. A system call that
    /// is running then is waited for, without a bound: it cannot be
    /// interrupted, and wintun can take seconds to create an adapter. A cancel
    /// during the last steps can find them done: then this returns the device.
    ///
    /// ```ignore
    /// let device = Device::build(&cancel, |c| {
    ///     c.tun_name = "hole-tun".into();
    ///     c.mtu = 1400;
    ///     c.ipv4 = Some("10.255.0.1/24".parse().unwrap());
    ///     c.ipv6 = Some("fdf8:f6d5:536e::1/64".parse().unwrap());
    /// })?;
    /// ```
    pub fn build<F>(cancel: &CancellationToken, init: F) -> Result<Self, DeviceError>
    where
        F: FnOnce(&mut MutDeviceConfig),
    {
        let mut c = MutDeviceConfig::default();
        init(&mut c);

        match &c.tun_name {
            TunName::Requested(name) => {
                if name.is_empty() {
                    return Err(DeviceError::InvalidConfig("tun_name is required"));
                }
            }
            // Only macOS's `utun` driver grants a kernel-assigned name (see
            // `TunName`); refusing it on every other platform keeps the Windows
            // ownership probe from seeing a config it cannot handle.
            TunName::KernelAssigned => {
                if !cfg!(target_os = "macos") {
                    return Err(DeviceError::InvalidConfig(
                        "tun_name: KernelAssigned is only supported on macOS",
                    ));
                }
            }
        }
        if c.mtu == 0 {
            return Err(DeviceError::InvalidConfig("mtu is required"));
        }
        if c.ipv4.is_none() && c.ipv6.is_none() {
            return Err(DeviceError::InvalidConfig("at least one of ipv4 / ipv6 must be set"));
        }

        let config = c.freeze();

        let Opened {
            tun,
            identity,
            interfaces,
            ipv6,
        } = platform::open(&config, cancel)?;
        let (interface_index, ipv6_assigned) = ipv6.unzip();
        if ipv6_assigned == Some(Assigned::Ipv6StackAbsent) {
            warn!(
                interface_index,
                verdict = ?ipv6_assigned,
                "TUN interface holds no IPv6 address; IPv6 flows cannot be sourced into the tunnel"
            );
        }

        Ok(Self {
            tun,
            identity: Arc::new(identity),
            config,
            interface_index,
            interfaces,
            ipv6_assigned,
        })
    }
}

impl<T> Device<T> {
    /// A device over I/O that [`Device::build`] did not open.
    pub(crate) fn from_io(tun: T, identity: Arc<TunIdentity>, config: DeviceConfig) -> Self {
        Self {
            tun,
            identity,
            config,
            interface_index: None,
            interfaces: Arc::new(AlwaysThere),
            ipv6_assigned: None,
        }
    }

    /// The OS interface index of the created device. `None` when no IPv6 CIDR
    /// was configured.
    pub fn interface_index(&self) -> Option<u32> {
        self.interface_index
    }

    /// What the OS interface ended up holding for the configured IPv6 CIDR.
    /// `None` when none was configured.
    ///
    /// Read this BEFORE handing the device to
    /// [`Engine::build`](crate::engine::Engine::build): that consumes the
    /// device.
    pub fn ipv6_assigned(&self) -> Option<Assigned> {
        self.ipv6_assigned
    }

    /// Access the frozen configuration.
    pub fn config(&self) -> &DeviceConfig {
        &self.config
    }

    /// The identity of the adapter this call opened — see
    /// `crate::device::identity`'s module doc.
    pub fn identity(&self) -> &TunIdentity {
        &self.identity
    }

    /// The identity for as long as the device is open: dead once the device,
    /// or the engine that consumed it, has closed the adapter.
    pub fn identity_while_open(&self) -> Weak<TunIdentity> {
        Arc::downgrade(&self.identity)
    }

    /// The IP interfaces the device needs, for as long as anyone asks.
    pub fn interfaces(&self) -> Arc<dyn Interfaces> {
        Arc::clone(&self.interfaces)
    }
}

impl<T: AsyncRead + Unpin> Device<T> {
    /// What the failure `e` of a step on this device comes from. `Ok(e)`: from the step itself. `Err`: from the device,
    /// which is [`DeviceError::Lost`] when the system took the adapter, or has [`DeviceError::NoIpv4`]. Waits for a
    /// missing interface, and drops the packets that arrive meanwhile.
    pub async fn step_failed<E>(&mut self, e: E) -> Result<E, DeviceError>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        interface::step_failed(self.interfaces.as_ref(), &mut self.tun, e).await
    }
}
