//! Adapter identity: how `hole-tun` is told apart from an adapter that belongs
//! to something else.
//!
//! `tun` adopts an existing adapter of the requested name instead of creating
//! one, so on Windows [`super::Device::build`] reads the incumbent's GUID
//! **before** `create_as_async`, with `probe_incumbent` (pure reads: no handle
//! opened, no adapter touched):
//!
//! - No adapter has exactly that name: [`Incumbent::None`]. Proceed; a create
//!   follows.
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
    /// No adapter has exactly that alias. There is nothing to judge;
    /// `Device::build` is about to mint one.
    None,
    /// The alias resolves to an adapter whose GUID matches
    /// [`HOLE_ADAPTER_GUID`] — ours, from this run or an earlier one.
    Ours,
    /// The alias resolves to an adapter whose GUID does not match — not
    /// ours.
    Foreign,
}

/// The LUID of the adapter whose whole alias is `alias`, in any case; `None` when no adapter has it.
#[cfg(target_os = "windows")]
pub fn alias_luid(alias: &str) -> std::io::Result<Option<u64>> {
    use windows::core::HSTRING;
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut luid = NET_LUID_LH::default();
    // SAFETY: the HSTRING is NUL-terminated and alive for the call; `luid` is an owned out-param.
    let status = unsafe { ConvertInterfaceAliasToLuid(&HSTRING::from(alias), &mut luid) };
    // SAFETY: `Value` is the whole union as an integer.
    let Some(luid) = luid_answer(status.0, unsafe { luid.Value })? else {
        return Ok(None);
    };
    // Where no adapter has the alias, the call answers one whose alias begins with it.
    let found = luid_alias(luid)?;
    Ok(found.is_some_and(|found| is_same_alias(&found, alias)).then_some(luid))
}

/// The answer of `ConvertInterfaceAliasToLuid`, from its status and the LUID it wrote.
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

/// The index of the interface whose LUID is `luid`; `None` when no interface has it.
#[cfg(target_os = "windows")]
pub(crate) fn luid_index(luid: u64) -> std::io::Result<Option<u32>> {
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut index = 0u32;
    // SAFETY: the LUID is an owned local and `index` an owned out-param.
    let status = unsafe { ConvertInterfaceLuidToIndex(&NET_LUID_LH { Value: luid }, &mut index) };
    interface_answer(status.0, index)
}

/// The answer of a call that converts a LUID, from its status and the `value` it wrote.
#[cfg(any(target_os = "windows", test))]
fn interface_answer<T>(status: u32, value: T) -> std::io::Result<Option<T>> {
    // ERROR_FILE_NOT_FOUND: what the calls return for a LUID no interface has.
    const NO_SUCH_INTERFACE: u32 = 2;
    match status {
        0 => Ok(Some(value)),
        NO_SUCH_INTERFACE => Ok(None),
        other => Err(std::io::Error::from_raw_os_error(other as i32)),
    }
}

/// The GUID of the interface whose LUID is `luid`; `None` when no interface has it.
#[cfg(target_os = "windows")]
pub fn luid_guid(luid: u64) -> std::io::Result<Option<windows::core::GUID>> {
    use windows::core::GUID;
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToGuid;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut guid = GUID::zeroed();
    // SAFETY: the LUID is an owned local; `guid` is an owned out-param.
    let status = unsafe { ConvertInterfaceLuidToGuid(&NET_LUID_LH { Value: luid }, &mut guid) };
    interface_answer(status.0, guid)
}

/// The alias of the interface whose LUID is `luid`, an absent adapter's included; `None` when no interface has it.
#[cfg(target_os = "windows")]
pub(crate) fn luid_alias(luid: u64) -> std::io::Result<Option<String>> {
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToAlias;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    // `NDIS_IF_MAX_STRING_SIZE` WCHARs, and the NUL that ends them.
    let mut alias = [0u16; 256];
    // SAFETY: the LUID is an owned local; the binding passes the length of the owned buffer.
    let status = unsafe { ConvertInterfaceLuidToAlias(&NET_LUID_LH { Value: luid }, &mut alias) };
    let len = alias.iter().position(|&c| c == 0).unwrap_or(alias.len());
    interface_answer(status.0, String::from_utf16_lossy(&alias[..len]))
}

/// Whether `a` and `b` are one alias to Windows, which ignores case.
#[cfg(target_os = "windows")]
fn is_same_alias(a: &str, b: &str) -> bool {
    use windows::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};

    let [a, b] = [a, b].map(|alias| alias.encode_utf16().collect::<Vec<u16>>());
    // SAFETY: both slices are live for the call.
    unsafe { CompareStringOrdinal(&a, &b, true) == CSTR_EQUAL }
}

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
    let Some(luid) = alias_luid(alias)? else {
        return Ok(Incumbent::None);
    };
    let Some(guid) = luid_guid(luid)? else {
        return Ok(Incumbent::None);
    };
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

    /// The adapter's interface LUID. Zero and meaningless on macOS, where
    /// there is no LUID concept — nothing reads it there
    /// (`dns_confine` is Windows-gated entirely).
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
