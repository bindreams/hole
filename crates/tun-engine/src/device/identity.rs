//! Adapter identity: how `hole-tun` is told apart from an adapter that belongs
//! to something else.
//!
//! `tun` adopts an existing adapter of the requested name instead of creating
//! one, so on Windows [`super::Device::build`] reads the incumbent's GUID
//! **before** `create_as_async`, with `probe_incumbent` (pure reads: no handle
//! opened, no adapter touched):
//!
//! - Alias does not resolve: [`Incumbent::None`]. Proceed; a create follows.
//! - GUID equals [`HOLE_ADAPTER_GUID`]: [`Incumbent::Ours`]. Proceed and adopt
//!   the leftover.
//! - GUID differs: [`Incumbent::Foreign`]. Refuse with
//!   [`crate::error::DeviceError::ForeignAdapter`], having written and engaged
//!   nothing.
//! - The read itself fails: `Err`, which the caller maps to
//!   `DeviceError::TunOpen`, never `ForeignAdapter`. "Cannot read the GUID" and
//!   "the GUID is not ours" are different facts, and only the second may refuse
//!   on ownership grounds.
//!
//! Nothing is verified after the create, and there is no startup sweep of
//! adapters: a post-create GUID check would judge the create path too, turning
//! one Windows GUID-assignment quirk into a permanent refusal to connect, and a
//! sweep would rest on the false belief that only one bridge runs.
//!
//! The probe does not retry, so a probe that raced the alias lookup reads as
//! [`Incumbent::None`] and an existing adapter is adopted unverified: a missed
//! check, never a refusal.
//!
//! Do not probe with `wintun_bindings::Adapter::open` (its `Drop` closes the
//! adapter, which would destroy a live sibling bridge's) or `Adapter::get_guid`
//! (unreachable from this crate, and its error path returns a sentinel). The
//! reasoning is in `docs/contributing/architecture/tun-device.md`.

/// The GUID Hole requests for every adapter it mints, and the value
/// `probe_incumbent` compares an incumbent's GUID against. Never reuse it for
/// anything else.
pub const HOLE_ADAPTER_GUID: u128 = 0x8a3d1e6c_2f47_4b9a_9c1d_5e7f2a3b4c5d;

/// What a pre-create probe of the `hole-tun` alias found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incumbent {
    /// The alias does not resolve to any adapter. There is nothing to
    /// judge; `Device::build` is about to mint one.
    None,
    /// The alias resolves to an adapter whose GUID matches
    /// [`HOLE_ADAPTER_GUID`] — ours, from this run or an earlier one.
    Ours,
    /// The alias resolves to an adapter whose GUID does not match — not
    /// ours.
    Foreign,
}

/// The LUID of the adapter whose alias is `alias`, or `None` when no adapter has that alias. Every other failure of
/// the lookup is `Err`. The crate's one alias-to-LUID lookup.
#[cfg(target_os = "windows")]
pub fn alias_luid(alias: &str) -> std::io::Result<Option<u64>> {
    use windows::core::HSTRING;
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut luid = NET_LUID_LH::default();
    // SAFETY: the HSTRING is a NUL-terminated UTF-16 buffer alive for the call; `luid` is an owned out-param. Pure
    // read: no handle opened, no adapter touched.
    let rc = unsafe { ConvertInterfaceAliasToLuid(&HSTRING::from(alias), &mut luid) };
    // SAFETY: `NET_LUID_LH` is a union; `.Value` is its u64 representation.
    luid_answer(rc.0, unsafe { luid.Value })
}

/// [`alias_luid`]'s answer from `ConvertInterfaceAliasToLuid`'s status and the LUID it wrote. Pure, so the mapping is
/// tested on every platform.
#[cfg(any(target_os = "windows", test))]
fn luid_answer(status: u32, luid: u64) -> std::io::Result<Option<u64>> {
    // ERROR_INVALID_PARAMETER: what the call returns when no adapter has the alias.
    const ALIAS_NOT_FOUND: u32 = 87;
    match status {
        0 => Ok(Some(luid)),
        ALIAS_NOT_FOUND => Ok(None),
        other => Err(std::io::Error::from_raw_os_error(other as i32)),
    }
}

/// The index of the interface whose LUID is `luid`, or `None` when no interface has it (the adapter was deleted, or
/// never existed). Every other failure of the lookup is `Err`. A crash's phantom adapter still has its index.
#[cfg(target_os = "windows")]
pub fn luid_index(luid: u64) -> std::io::Result<Option<u32>> {
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut index = 0u32;
    // SAFETY: the LUID is an owned local and `index` an owned out-param. Pure read.
    let rc = unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut index) };
    index_answer(rc.0, index)
}

/// [`luid_index`]'s answer from `ConvertInterfaceLuidToIndex`'s status and the index it wrote. Pure, so the mapping is
/// tested on every platform.
#[cfg(any(target_os = "windows", test))]
fn index_answer(status: u32, index: u32) -> std::io::Result<Option<u32>> {
    // ERROR_FILE_NOT_FOUND: what the call returns for a LUID no interface has (measured on Windows 11).
    const NO_SUCH_INTERFACE: u32 = 2;
    match status {
        0 => Ok(Some(index)),
        NO_SUCH_INTERFACE => Ok(None),
        other => Err(std::io::Error::from_raw_os_error(other as i32)),
    }
}

/// The verdict on a resolved adapter whose GUID is `guid`. Pure, so it is tested on every platform.
#[cfg(any(target_os = "windows", test))]
fn classify_incumbent(guid: u128, expect: u128) -> Incumbent {
    if guid == expect {
        Incumbent::Ours
    } else {
        Incumbent::Foreign
    }
}

/// Probe `alias`'s incumbent adapter, pre-create. See the module doc for the
/// full argument. Windows-only: there is no adapter-GUID mechanism to probe
/// on macOS.
#[cfg(target_os = "windows")]
pub fn probe_incumbent(alias: &str, expect: u128) -> std::io::Result<Incumbent> {
    use windows::core::GUID;
    use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToGuid;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let Some(luid) = alias_luid(alias)? else {
        return Ok(Incumbent::None);
    };
    let luid = NET_LUID_LH { Value: luid };
    let mut guid = GUID::zeroed();
    // SAFETY: `luid` holds the LUID the alias just resolved to; `guid` is an owned out-param. Pure read.
    let rc: WIN32_ERROR = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(rc.0 as i32));
    }
    Ok(classify_incumbent(guid.to_u128(), expect))
}

/// The identity of an opened TUN adapter — its LUID and the alias it was
/// opened under. Carried through to `Dns::apply` and (Windows) to
/// `dns_confine::engage`, so both key on the concrete OS object this process
/// opened rather than a name it merely requested.
///
/// No value of this type can be produced from anything but an opened
/// [`super::Device`] (or, under test, `synthetic`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunIdentity {
    luid: u64,
    alias: String,
}

impl TunIdentity {
    pub(crate) fn from_open_device(alias: &str, luid: u64) -> Self {
        Self {
            luid,
            alias: alias.to_string(),
        }
    }

    /// The adapter's interface LUID: on Windows the split routes and the DNS-egress
    /// confinement name the adapter by it. Zero on macOS, which has no LUID: the
    /// route record keeps the zero, and no macOS code acts on it.
    pub fn luid(&self) -> u64 {
        self.luid
    }

    /// The alias/name the adapter was opened under.
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Test-only. Production callers go through [`super::Device::identity`].
    #[cfg(any(test, feature = "test-utils"))]
    pub fn synthetic(luid: u64, alias: &str) -> Self {
        Self::from_open_device(alias, luid)
    }
}

/// Seam over the one OS call [`super::config::TunName::KernelAssigned`]'s
/// read-back needs — `tun::AbstractDevice::tun_name` — so
/// [`resolve_identity`] is unit-testable without a real device. Implemented
/// for `tun::AsyncDevice` in `super` (device.rs, unconditionally — the
/// underlying `tun` call is itself cross-platform); tests substitute a fake.
pub(crate) trait NameSource {
    fn tun_name(&self) -> std::io::Result<String>;
}

/// Resolve the identity of a just-opened device given what name was
/// requested and its LUID (`0`, meaningless off Windows).
///
/// `Requested` carries the configured name straight through — `source` is
/// NEVER consulted. See [`super::config::TunName`]'s doc for why: reading
/// back a name the OS was already told to use would only add a new failure
/// mode, for a value Windows never needed to be told.
///
/// `KernelAssigned` has no requested name at all, so `source.tun_name()` is
/// the ONLY source, and its failure is fatal — falling back is impossible by
/// construction. This arm is reachable on every platform the type checker
/// sees, but [`super::Device::build`]'s validation rejects `KernelAssigned`
/// with `InvalidConfig` before a device is ever opened on a non-macOS
/// platform, so it never actually runs there.
pub(crate) fn resolve_identity<T: NameSource>(
    requested: &super::config::TunName,
    source: &T,
    luid: u64,
) -> Result<TunIdentity, crate::error::DeviceError> {
    match requested {
        super::config::TunName::Requested(name) => Ok(TunIdentity::from_open_device(name, luid)),
        super::config::TunName::KernelAssigned => source
            .tun_name()
            .map(|name| TunIdentity::from_open_device(&name, luid))
            .map_err(crate::error::DeviceError::TunOpen),
    }
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod identity_tests;
