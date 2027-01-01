//! An adapter's IPv4 and IPv6 interfaces, through IP Helper: whether and when each is there, and its address.
//!
//! IP Helper, not `netsh`: `netsh interface ipv6 add address` defaults to
//! `store=persistent`, which writes the address to the registry keyed by the
//! adapter GUID, and Hole requests the same GUID (`HOLE_ADAPTER_GUID`) on every
//! create, so a crash would leave the address waiting to be re-applied to the
//! next `hole-tun`. `CreateUnicastIpAddressEntry` has no persistence parameter,
//! keys on the interface identity, and returns a typed `WIN32_ERROR`. By its
//! contract nothing here outlives the adapter, so `recover_routes` has nothing
//! to sweep.
//!
//! Unverified: whether the assignment also creates an on-link route for the
//! prefix (Microsoft documents `OnLinkPrefixLength` as the prefix length and
//! no route side effect). Nothing here depends on it: the `/1` split routes
//! carry the flow either way.

use std::net::IpAddr;
use std::sync::Mutex;

use smoltcp::wire::IpCidr;
use tokio::sync::oneshot;
use tracing::warn;
use windows::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MibAddInstance, NotifyIpInterfaceChange,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual, AF_INET, AF_INET6, AF_UNSPEC,
};

use crate::device::identity::luid_alias;
use crate::device::interface::{Appearance, Interfaces, Missing};
use crate::error::AddressConflict;
use crate::mib_notification::Registration;
use crate::mib_table::{is_nothing_there, AddressTable};
use crate::net::metric::{self, interface_row, Family};

#[cfg(test)]
#[path = "interface_tests.rs"]
mod interface_tests;

// Whether it is there =================================================================================================

/// The interfaces that the adapter with `luid` needs: those of `families`, with the `addresses` they were given. An
/// interface takes its address with it when it goes, and comes back without it, so a missing address tells that the
/// interface was away at any time since.
pub(super) struct AdapterInterfaces {
    pub(super) luid: u64,
    pub(super) families: Vec<Family>,
    pub(super) addresses: Vec<IpCidr>,
}

impl Interfaces for AdapterInterfaces {
    fn missing(&self) -> Option<Missing> {
        let mut without_address = false;
        for &cidr in &self.addresses {
            match has_address(self.luid, cidr) {
                Ok(has_it) => without_address |= !has_it,
                Err(status) => warn!(
                    status = status.0,
                    %cidr,
                    "cannot tell whether the TUN adapter has its address; it is taken to have it"
                ),
            }
        }
        let mut absent: Vec<(Family, Appearance)> = Vec::new();
        for &family in &self.families {
            match appearance(self.luid, family) {
                Ok(appearance) => absent.extend(appearance.map(|a| (family, a))),
                Err(status) => warn!(
                    status = status.0,
                    ?family,
                    "cannot tell whether the TUN adapter has its interface; it is taken to have it"
                ),
            }
        }
        if absent.is_empty() {
            return without_address.then(|| Missing {
                ipv4: false,
                back: Box::pin(std::future::pending()),
            });
        }
        Some(Missing {
            ipv4: absent.iter().any(|(family, _)| *family == Family::V4),
            back: Box::pin(async move {
                for (_, appearance) in absent {
                    appearance.await;
                }
            }),
        })
    }
}

/// What the change callback needs: which interface to watch, and the one-shot
/// sender to fire.
struct WaitContext {
    luid: u64,
    family: Family,
    sender: Mutex<Option<oneshot::Sender<()>>>,
}

unsafe extern "system" fn on_interface_change(
    context: *const core::ffi::c_void,
    row: *const MIB_IPINTERFACE_ROW,
    notification_type: MIB_NOTIFICATION_TYPE,
) {
    if notification_type != MibAddInstance {
        return;
    }
    // An unwind across the FFI boundary is undefined behaviour.
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: registered with a `WaitContext` that `Registration` keeps
        // alive for as long as this can run.
        let ctx = unsafe { &*context.cast::<WaitContext>() };
        // SAFETY: `Row` is NULL only for `MibInitialNotification`, filtered
        // above and never requested (`initialnotification = false`).
        let row = unsafe { &*row };
        // SAFETY: `NET_LUID_LH` is a union of two POD views of one u64.
        if unsafe { row.InterfaceLuid.Value } != ctx.luid || row.Family != ctx.family.address_family() {
            return;
        }
        // The send never blocks. A parked callback would deadlock
        // `CancelMibChangeNotify2`, which waits for it.
        if let Some(tx) = ctx
            .sender
            .lock()
            .expect("interface-change sender mutex poisoned")
            .take()
        {
            let _ = tx.send(());
        }
    });
}

/// The appearance of the interface that the adapter with `luid` has for `family`; `None` when it is there.
///
/// Registers **first** and checks existence **second**: an interface that
/// Windows published before the registration emits no later `MibAddInstance`,
/// so without the check it would be waited for in vain.
pub(super) fn appearance(luid: u64, family: Family) -> Result<Option<Appearance>, WIN32_ERROR> {
    let (tx, rx) = oneshot::channel();
    let context = WaitContext {
        luid,
        family,
        sender: Mutex::new(Some(tx)),
    };
    // SAFETY: `on_interface_change` reads its context as a shared
    // `WaitContext` and never blocks. `initialnotification = false`: that
    // notification confirms the registration and carries a NULL row.
    let registration = unsafe {
        Registration::new(context, |context, handle| {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface_change), Some(context), false, handle)
        })
    }?;
    if interface_row(luid, family.address_family())?.is_some() {
        return Ok(None);
    }
    Ok(Some(Box::pin(async move {
        let _registration = registration;
        rx.await.expect("the registration holds the sender until it has sent");
    })))
}

// Its address =========================================================================================================

/// Why an adapter did not get its address.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AddressError {
    Conflict(AddressConflict),
    Call(WIN32_ERROR),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CreateAddressOutcome {
    /// The adapter has the address.
    Done,
    /// Windows refused the address because another adapter had it, and none has it any more.
    HolderGone,
}

/// Gives the interface of `cidr`'s family on the adapter with `luid` that address. One that has it already is left as it
/// is, and so is every other adapter.
pub(super) fn create_address(luid: u64, cidr: IpCidr) -> Result<CreateAddressOutcome, AddressError> {
    // SAFETY: the row is fully initialized by `unicast_row` and read-only here.
    match unsafe { CreateUnicastIpAddressEntry(&unicast_row(luid, cidr)) } {
        NO_ERROR => Ok(CreateAddressOutcome::Done),
        ERROR_OBJECT_ALREADY_EXISTS => already_exists(luid, cidr),
        other => Err(AddressError::Call(other)),
    }
}

/// What `ERROR_OBJECT_ALREADY_EXISTS` means for the adapter with `luid`. Windows answers it also when another adapter
/// has the address of `cidr`.
fn already_exists(luid: u64, cidr: IpCidr) -> Result<CreateAddressOutcome, AddressError> {
    let address = cidr.address().into();
    let holders = holders(address).map_err(AddressError::Call)?;
    if holders.contains(&Holder::of(luid, cidr)) {
        return Ok(CreateAddressOutcome::Done);
    }
    let Some(holder) = holders.first() else {
        return Ok(CreateAddressOutcome::HolderGone);
    };
    match luid_alias(holder.luid) {
        Ok(Some(alias)) => Err(AddressError::Conflict(AddressConflict {
            alias,
            address,
            prefix_len: holder.prefix_len,
            needed_prefix_len: cidr.prefix_len(),
        })),
        Ok(None) => Ok(CreateAddressOutcome::HolderGone),
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                luid = holder.luid,
                "cannot read the name of the adapter that has the TUN's address"
            );
            Err(AddressError::Call(ERROR_OBJECT_ALREADY_EXISTS))
        }
    }
}

/// Whether the adapter with `luid` has the address of `cidr`, as [`create_address`] gives it.
pub(super) fn has_address(luid: u64, cidr: IpCidr) -> Result<bool, WIN32_ERROR> {
    Ok(holders(cidr.address().into())?.contains(&Holder::of(luid, cidr)))
}

/// An adapter that has a given address, and the prefix it has it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Holder {
    luid: u64,
    prefix_len: u8,
}

impl Holder {
    /// The adapter with `luid`, if it has the address of `cidr` as it was to get it.
    fn of(luid: u64, cidr: IpCidr) -> Self {
        Self {
            luid,
            prefix_len: cidr.prefix_len(),
        }
    }
}

/// Every adapter that has `address`.
fn holders(address: IpAddr) -> Result<Vec<Holder>, WIN32_ERROR> {
    let table = match AddressTable::read(family_of(address).address_family()) {
        Ok(table) => table,
        Err(status) if is_nothing_there(status) => return Ok(Vec::new()),
        Err(status) => return Err(status),
    };
    let same = table
        .rows()
        .iter()
        .filter(|row| metric::address(&row.Address) == Some(address));
    Ok(same
        .map(|row| Holder {
            // SAFETY: every bit pattern of the union is a `u64`.
            luid: unsafe { row.InterfaceLuid.Value },
            prefix_len: row.OnLinkPrefixLength,
        })
        .collect())
}

fn family_of(address: IpAddr) -> Family {
    match address {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    }
}

/// The address row, created **non-tentative**: `DadState = IpDadStatePreferred`
/// makes the stack skip duplicate address detection for this address alone, so
/// there is no tentative window and no interface-wide state is touched.
fn unicast_row(luid: u64, cidr: IpCidr) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: `row` is a live, zeroed row of the right type.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };

    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    match cidr {
        IpCidr::Ipv4(cidr) => {
            row.Address.Ipv4.sin_family = AF_INET;
            row.Address.Ipv4.sin_addr = cidr.address().into();
        }
        IpCidr::Ipv6(cidr) => {
            row.Address.Ipv6.sin6_family = AF_INET6;
            row.Address.Ipv6.sin6_addr = cidr.address().into();
        }
    }
    row.OnLinkPrefixLength = cidr.prefix_len();
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.SkipAsSource = false;
    row.DadState = IpDadStatePreferred;
    // `InitializeUnicastIpAddressEntry` leaves both origins `Unchanged`.
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row
}
