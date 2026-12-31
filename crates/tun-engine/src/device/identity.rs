//! Adapter identity: how Hole's own adapter is told apart from an adapter that belongs to something else.
//!
//! While it is open, Hole's adapter is known by its LUID ([`TunIdentity::luid`]), and otherwise by
//! [`HOLE_ADAPTER_GUID`], which every device that [`super::Device::build`] returns has. A name is for people, and for records that hold nothing else: a person or another program can
//! change it, and Windows gives it to the next adapter.
//!
//! `tun` adopts an existing adapter that wintun finds by the requested name instead of creating
//! one, so on Windows [`super::Device::build`] reads the GUID of two adapters
//! **before** `create_as_async`: of the one that has the name now (`probe_incumbent`; wintun would rename it), and of the
//! one that wintun finds, which was created with the name and may have another now (`wintun::openable_as`).
//!
//! - There is none: [`Incumbent::None`]. Proceed; a create follows.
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
//! The probe does not retry, and an adapter can appear after it, so the device that was opened is judged once more.
//! A foreign one is refused then too, after `tun` gave it Hole's address and MTU. There is no startup sweep of adapters:
//! it would rest on the false belief that only one bridge runs. The reasoning is in
//! `docs/contributing/architecture/tun-device.md`.

/// The GUID Hole requests for every adapter it mints, and the value
/// `probe_incumbent` compares an incumbent's GUID against. Never reuse it for
/// anything else.
pub const HOLE_ADAPTER_GUID: u128 = 0x8a3d1e6c_2f47_4b9a_9c1d_5e7f2a3b4c5d;

/// Whose the adapter is that a pre-create probe looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incumbent {
    /// There is no such adapter, so nothing to judge.
    None,
    /// Its GUID is [`HOLE_ADAPTER_GUID`]: ours, from this run or an earlier one.
    Ours,
    /// Its GUID is another.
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

/// The LUID of the interface whose GUID is `guid`; `None` when no interface has it. The adapter of a process that was
/// killed keeps both until something removes it, as wintun does whenever a program opens or creates an adapter. Windows
/// can then give the LUID to another.
#[cfg(target_os = "windows")]
pub(crate) fn guid_luid(guid: u128) -> std::io::Result<Option<u64>> {
    use windows::core::GUID;
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceGuidToLuid;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut luid = NET_LUID_LH::default();
    // SAFETY: the GUID is a temporary alive for the call; `luid` is an owned out-param.
    let status = unsafe { ConvertInterfaceGuidToLuid(&GUID::from_u128(guid), &mut luid) };
    // SAFETY: `Value` is the whole union as an integer.
    luid_answer(status.0, unsafe { luid.Value })
}

/// Whether the adapter whose GUID is `guid` can carry traffic: an absent or a disabled one keeps its GUID and its LUID,
/// and has no IP interface.
#[cfg(target_os = "windows")]
pub(crate) fn guid_is_up(guid: u128) -> std::io::Result<bool> {
    use crate::net::metric::interface_row;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let Some(luid) = guid_luid(guid)? else {
        return Ok(false);
    };
    // A person can unbind either family from an adapter that is in use.
    for family in [AF_INET, AF_INET6] {
        let row = interface_row(luid, family).map_err(|status| std::io::Error::from_raw_os_error(status.0 as i32))?;
        if row.is_some() {
            // The LUID can have gone to another adapter between the two calls.
            return Ok(guid_luid(guid)? == Some(luid));
        }
    }
    Ok(false)
}

/// The answer of a call that converts to a LUID, from its status and the LUID it wrote.
#[cfg(any(target_os = "windows", test))]
fn luid_answer(status: u32, luid: u64) -> std::io::Result<Option<u64>> {
    // ERROR_INVALID_PARAMETER: what the calls return for an alias or a GUID no interface has.
    const NOT_FOUND: u32 = 87;
    match status {
        0 => Ok(Some(luid)),
        NOT_FOUND => Ok(None),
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
    match alias_luid(alias)? {
        Some(luid) => judge_incumbent(luid, expect),
        None => Ok(Incumbent::None),
    }
}

/// Whose the adapter with `luid` is; [`Incumbent::None`] when it has gone.
#[cfg(target_os = "windows")]
pub(super) fn judge_incumbent(luid: u64, expect: u128) -> std::io::Result<Incumbent> {
    let guid = luid_guid(luid)?;
    Ok(guid.map_or(Incumbent::None, |guid| classify_incumbent(guid.to_u128(), expect)))
}

/// The identity of an opened TUN adapter — its LUID and the alias it had
/// when it was opened. Carried through to `Dns::apply` and (Windows) to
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

    /// The name the OS gave the adapter when it was opened. On Windows a person can change it since, so nothing finds
    /// the adapter by it.
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Test-only. Production callers go through [`super::Device::identity`].
    #[cfg(any(test, feature = "test-utils"))]
    pub fn synthetic(luid: u64, alias: &str) -> Self {
        Self::from_open_device(alias, luid)
    }
}

/// Seam over `tun::AbstractDevice::tun_name`, so that [`resolve_identity`] is unit-testable without a real device.
/// Implemented for `tun::AsyncDevice` in `super`.
pub(crate) trait NameSource {
    fn tun_name(&self) -> std::io::Result<String>;
}

/// The identity of a just-opened device: its LUID (`0`, meaningless off Windows), and the name the OS says it has. The
/// name it was asked for can differ: wintun may give another one, and a leftover it adopts may have been renamed. Where
/// the OS cannot say, that name has to do. A name the kernel chose has no stand-in, so there a failed read is fatal.
pub(crate) fn resolve_identity<T: NameSource>(
    source: &T,
    luid: u64,
    asked_for: &super::TunName,
) -> Result<TunIdentity, crate::error::DeviceError> {
    let name = match (source.tun_name(), asked_for) {
        (Ok(name), _) => name,
        (Err(e), super::TunName::Requested(name)) => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                name,
                "cannot read the TUN device's name; it is taken to be the requested one"
            );
            name.clone()
        }
        (Err(e), super::TunName::KernelAssigned) => return Err(crate::error::DeviceError::TunOpen(e)),
    };
    Ok(TunIdentity::from_open_device(&name, luid))
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod identity_tests;
