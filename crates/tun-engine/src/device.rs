//! TUN device lifecycle — cross-platform open + per-platform driver loading.

mod config;
pub mod identity;
mod ipv6_addr;
#[cfg(target_os = "windows")]
pub mod wintun;

#[cfg(test)]
#[path = "device_tests.rs"]
mod device_tests;

#[cfg(all(test, target_os = "windows"))]
mod ipv6_addr_privileged_tests;

#[cfg(all(test, target_os = "macos"))]
mod privileged_tests;

pub use config::{DeviceConfig, MutDeviceConfig, TunName};
pub use identity::TunIdentity;
pub use ipv6_addr::Assigned;

use tracing::warn;
use tun::{AbstractDevice, AsyncDevice};

use crate::error::DeviceError;

/// Bridges the real driver into [`identity::resolve_identity`]'s seam.
/// `tun::AbstractDevice::tun_name` is itself cross-platform, so this impl is
/// unconditional; `resolve_identity`'s `KernelAssigned` arm is the only
/// caller, and `Device::build`'s validation is what keeps that arm from
/// actually running off macOS (see its doc), not a `#[cfg]` on this impl.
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
/// Owns the underlying `tun::AsyncDevice` and retains the frozen
/// [`DeviceConfig`] so the engine can consult values like `mtu` without
/// plumbing them separately.
pub struct Device {
    tun: AsyncDevice,
    config: DeviceConfig,
    identity: TunIdentity,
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
    /// so without this a pre-existing `hole-tun` left by a crashed run would
    /// be silently adopted. A pre-existing adapter that isn't ours refuses
    /// with `DeviceError::ForeignAdapter`, having written and engaged
    /// nothing.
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
            // ownership probe and `resolve_identity`'s read-back arm from
            // seeing a config they cannot handle.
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
        {
            let TunName::Requested(requested_name) = &config.tun_name else {
                unreachable!(
                    "Device::build's validation rejects TunName::KernelAssigned on every non-macOS \
                     platform before this point is ever reached"
                )
            };
            match identity::probe_incumbent(requested_name, identity::HOLE_ADAPTER_GUID) {
                Ok(identity::Incumbent::None) | Ok(identity::Incumbent::Ours) => {}
                Ok(identity::Incumbent::Foreign) => {
                    return Err(DeviceError::ForeignAdapter {
                        alias: requested_name.clone(),
                    });
                }
                // A read failure is NEVER reported as ForeignAdapter —
                // "cannot read the GUID" and "the GUID is not ours" are
                // different facts, and only the second may refuse on
                // ownership grounds.
                Err(e) => return Err(DeviceError::TunOpen(e)),
            }
        }

        let tun_config = build_tun_configuration(&config);

        let tun = tun::create_as_async(&tun_config).map_err(|e| DeviceError::TunOpen(std::io::Error::other(e)))?;

        // Nothing is verified after the open (see the module doc on
        // `identity`). The LUID comes from the concrete device this call just
        // opened, never a name lookup.
        #[cfg(target_os = "windows")]
        let luid = {
            use tun::AbstractDeviceExt;
            tun.tun_luid()
        };
        #[cfg(not(target_os = "windows"))]
        let luid = 0u64;
        let identity = identity::resolve_identity(&config.tun_name, &tun, luid)?;

        let (interface_index, ipv6_assigned) = match config.ipv6 {
            // Read the index from the CREATED device, never from the requested
            // name: macOS can grant a different one.
            Some(cidr) => {
                let index = interface_index_from(tun.tun_index())?;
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
            config,
            identity,
            interface_index,
            ipv6_assigned,
        })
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
    /// device through [`into_inner`](Self::into_inner), which returns only the
    /// `AsyncDevice` and the config.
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

    /// Consume and return the underlying async TUN device. Used by the
    /// engine to drive its packet loop.
    #[doc(hidden)]
    pub fn into_inner(self) -> (AsyncDevice, DeviceConfig) {
        (self.tun, self.config)
    }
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
    // its `Adapter::create` arm, so this is inert whenever
    // `identity::probe_incumbent` already found `Ours`/`None` (the alias
    // didn't resolve) and `Adapter::open` succeeds instead.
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
/// device handle, never as a host without IPv6. A read that says the adapter is gone is [`DeviceError::Lost`].
fn interface_index_from(raw: tun::Result<i32>) -> Result<u32, DeviceError> {
    match raw {
        Ok(index) if index > 0 => Ok(index as u32),
        Ok(index) => Err(DeviceError::InterfaceIndex {
            message: format!("the TUN reported interface index {index}; real indices start at 1"),
        }),
        Err(e) if index_read_names_a_deleted_adapter(&e) => {
            Err(DeviceError::Lost(Box::new(DeviceError::InterfaceIndex {
                message: e.to_string(),
            })))
        }
        Err(e) => Err(DeviceError::InterfaceIndex { message: e.to_string() }),
    }
}

/// Whether a failed index read says the adapter was deleted under the build: wintun reads the index off the
/// adapter's LUID, and a deleted adapter's LUID is not found (measured: `ERROR_FILE_NOT_FOUND`, 5 of 5).
#[cfg(target_os = "windows")]
fn index_read_names_a_deleted_adapter(error: &tun::Error) -> bool {
    match error {
        tun::Error::WintunError(wintun_bindings::Error::Io(e)) => e
            .raw_os_error()
            .is_some_and(|code| names_a_deleted_interface(windows::Win32::Foundation::WIN32_ERROR(code as u32))),
        _ => false,
    }
}

/// Whether a failed index read says the adapter was deleted under the build: never on macOS, where a `utun`
/// lives as long as the descriptor the build holds.
#[cfg(not(target_os = "windows"))]
fn index_read_names_a_deleted_adapter(_error: &tun::Error) -> bool {
    false
}

/// Whether `code`, from an IP Helper call on the build's own interface index or LUID, says the interface is gone.
/// A deleted adapter answers `ERROR_FILE_NOT_FOUND` (measured on the index read and on `ConvertInterfaceIndexToLuid`);
/// `ERROR_NOT_FOUND` is IP Helper's other answer for an object that does not exist.
#[cfg(target_os = "windows")]
pub(crate) fn names_a_deleted_interface(code: windows::Win32::Foundation::WIN32_ERROR) -> bool {
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND};
    code == ERROR_FILE_NOT_FOUND || code == ERROR_NOT_FOUND
}
