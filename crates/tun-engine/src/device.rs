//! TUN device lifecycle — cross-platform open + per-platform driver loading.

mod addresses;
mod config;
pub mod identity;
mod ipv6_addr;
#[cfg(target_os = "windows")]
pub mod wintun;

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

use std::sync::{Arc, Weak};

use tracing::warn;
use tun::{AbstractDevice, AsyncDevice};

use crate::error::DeviceError;

/// Bridges the real driver into [`identity::resolve_identity`]'s seam.
impl identity::NameSource for AsyncDevice {
    fn tun_name(&self) -> std::io::Result<String> {
        // `AsyncDevice` derefs to the platform `tun::Device`, which is the
        // actual `AbstractDevice` impl; UFCS on `self` directly would look
        // for `AbstractDevice for AsyncDevice`, which doesn't exist.
        AbstractDevice::tun_name(&**self).map_err(std::io::Error::other)
    }
}

/// An opened TUN device, ready to be handed to [`Engine::build`](crate::engine::Engine::build).
///
/// Owns the underlying packet I/O (`T`, a `tun::AsyncDevice` except under
/// [`Engine::from_io`](crate::engine::Engine::from_io)) and retains the frozen
/// [`DeviceConfig`] so the engine can consult values like `mtu` without
/// plumbing them separately.
pub struct Device<T = AsyncDevice> {
    pub(crate) tun: T,
    /// The only long-lived strong reference. Fields drop in declaration order, so it goes right after `tun` closes,
    /// whichever way the engine that owns this device ends.
    identity: Arc<TunIdentity>,
    pub(crate) config: DeviceConfig,
    /// `None` when no IPv6 CIDR was configured — the index is resolved only
    /// for the assignment, so `ipv6_assigned` is `None` under exactly the same
    /// condition.
    interface_index: Option<u32>,
    ipv6_assigned: Option<Assigned>,
}

impl Device {
    /// Build and open a TUN device.
    ///
    /// **Windows ownership check happens BEFORE the adapter is created** —
    /// see `crate::device::identity`'s module doc for the full argument.
    /// `tun` opens an existing adapter before falling back to create,
    /// so without this another program's adapter would
    /// be silently adopted. A pre-existing adapter that isn't ours refuses
    /// with `DeviceError::ForeignAdapter`, having written and engaged
    /// nothing. One that appears after the check is refused once it is open.
    ///
    /// ```ignore
    /// let device = Device::build(|c| {
    ///     c.tun_name = "hole-tun".into();
    ///     c.mtu = 1400;
    ///     c.ipv4 = Some("10.255.0.1/24".parse().unwrap());
    ///     c.ipv6 = Some("fdf8:f6d5:536e::1/64".parse().unwrap());
    /// })?;
    /// ```
    pub fn build<F>(init: F) -> Result<Self, DeviceError>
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

        // Pre-create ownership check (Windows only; it must run before
        // `create_as_async`, see the module doc on `identity`). The validation
        // above already rejected `KernelAssigned` off macOS, so that arm is
        // unreachable here.
        #[cfg(target_os = "windows")]
        let TunName::Requested(requested_name) = &config.tun_name
        else {
            unreachable!(
                "Device::build's validation rejects TunName::KernelAssigned on every non-macOS \
                 platform before this point is ever reached"
            )
        };
        #[cfg(target_os = "windows")]
        refuse_foreign_adapter(requested_name)?;

        let tun_config = build_tun_configuration(&config);

        let tun = tun::create_as_async(&tun_config).map_err(|e| DeviceError::TunOpen(std::io::Error::other(e)))?;

        // The LUID comes from the concrete device this call just opened, never
        // a name lookup.
        #[cfg(target_os = "windows")]
        let luid = {
            use tun::AbstractDeviceExt;
            tun.tun_luid()
        };
        #[cfg(target_os = "windows")]
        refuse_opened_if_foreign(luid, requested_name)?;
        #[cfg(not(target_os = "windows"))]
        let luid = 0u64;
        let identity = identity::resolve_identity(&tun, luid, &config.tun_name)?;

        let (interface_index, ipv6_assigned) = match config.ipv6 {
            // Read the index from the CREATED device, never from the requested
            // name: macOS can grant a different one.
            Some(cidr) => {
                let index = interface_index_from(tun.tun_index().map_err(|e| e.to_string()))?;
                let verdict = ipv6_addr::assign(index, cidr)?;
                if verdict == Assigned::Ipv6StackAbsent {
                    warn!(
                        interface_index = index,
                        verdict = ?verdict,
                        "TUN interface holds no IPv6 address; IPv6 flows cannot be sourced into the tunnel"
                    );
                }
                (Some(index), Some(verdict))
            }
            None => (None, None),
        };

        Ok(Self {
            tun,
            identity: Arc::new(identity),
            config,
            interface_index,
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
    /// `crate::device::identity`'s module doc. Used by `Dispatcher::new` to
    /// set the tunnel's interface metric and threaded through to
    /// `Dns::apply` and (Windows) `dns_confine::engage`.
    pub fn identity(&self) -> &TunIdentity {
        &self.identity
    }

    /// The identity for as long as the device is open: dead once the device,
    /// or the engine that consumed it, has closed the adapter.
    pub fn identity_while_open(&self) -> Weak<TunIdentity> {
        Arc::downgrade(&self.identity)
    }
}

/// Refuses `name` when another program's adapter has it, or when wintun would open one for it.
#[cfg(target_os = "windows")]
fn refuse_foreign_adapter(name: &str) -> Result<(), DeviceError> {
    use identity::{judge_incumbent, probe_incumbent, Incumbent, HOLE_ADAPTER_GUID};

    let named = probe_incumbent(name, HOLE_ADAPTER_GUID).map_err(DeviceError::TunOpen)?;
    // Before the refusal of `named`: the call makes wintun remove the adapters of programs that are gone.
    let opened = wintun::openable_as(name)?;
    if named == Incumbent::Foreign {
        return Err(DeviceError::ForeignAdapter { alias: name.to_owned() });
    }
    let Some(luid) = opened else {
        return Ok(());
    };
    match judge_incumbent(luid, HOLE_ADAPTER_GUID).map_err(DeviceError::TunOpen)? {
        Incumbent::None => Ok(()),
        Incumbent::Ours => Ok(()),
        Incumbent::Foreign => Err(foreign_adapter(luid, name)),
    }
}

/// Refuses the adapter just opened, which has `luid`, when it is another program's. One that cannot be judged is taken
/// to be Hole's.
#[cfg(target_os = "windows")]
fn refuse_opened_if_foreign(luid: u64, asked_for: &str) -> Result<(), DeviceError> {
    use identity::{judge_incumbent, Incumbent, HOLE_ADAPTER_GUID};

    match judge_incumbent(luid, HOLE_ADAPTER_GUID) {
        Ok(Incumbent::Ours) => {}
        Ok(Incumbent::Foreign) => return Err(foreign_adapter(luid, asked_for)),
        Ok(Incumbent::None) => warn!("no interface has the opened adapter's LUID; it is taken to be Hole's"),
        Err(e) => warn!(
            error = &e as &dyn std::error::Error,
            "cannot read whose the opened adapter is; it is taken to be Hole's"
        ),
    }
    Ok(())
}

/// The refusal of the adapter with `luid`, by the name it has now, or by `asked_for` if that cannot be read.
#[cfg(target_os = "windows")]
fn foreign_adapter(luid: u64, asked_for: &str) -> DeviceError {
    let alias = match identity::luid_alias(luid) {
        Ok(Some(alias)) => alias,
        Ok(None) => {
            warn!("the foreign adapter has gone; it is reported by the name asked for");
            asked_for.to_owned()
        }
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "cannot read the name of the foreign adapter; it is reported by the name asked for"
            );
            asked_for.to_owned()
        }
    };
    DeviceError::ForeignAdapter { alias }
}

/// Assemble the `tun::Configuration` [`Device::build`] hands to
/// `tun::create_as_async` — name, MTU, IPv4 address/netmask, and (Windows)
/// the requested adapter GUID. A separate function so a test can call it directly.
fn build_tun_configuration(config: &DeviceConfig) -> tun::Configuration {
    let mut tun_config = tun::Configuration::default();
    match &config.tun_name {
        TunName::Requested(name) => {
            tun_config.tun_name(name);
        }
        // Leave `tun::Configuration::tun_name` unset: macOS's `Device::new`
        // reads an unset name as `sc_unit: 0`, which asks the kernel for the
        // next free `utunN`. `Device::build` rejects this variant off macOS.
        TunName::KernelAssigned => {}
    }
    tun_config.mtu(config.mtu).up();
    if let Some(cidr) = config.ipv4 {
        let addr = cidr.address();
        let mask = std::net::Ipv4Addr::from(v4_mask(cidr.prefix_len()));
        tun_config.address(addr).netmask(mask);
    }
    // The `tun` crate's `Configuration` holds a single address, so the v6
    // CIDR is assigned to the OS interface separately, in `Device::build`.

    // Request our own GUID on every create. `device_guid` sets `()`
    // (doesn't chain), so this can't be folded into the builder chain
    // above; Windows-only setter, so the call site is `#[cfg]`-gated too.
    // Harmless on the ADOPT path: `tun` only consults `device_guid` inside
    // its `Adapter::create` arm.
    #[cfg(target_os = "windows")]
    tun_config.platform_config(|pc| pc.device_guid(identity::HOLE_ADAPTER_GUID));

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
