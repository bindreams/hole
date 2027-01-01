//! The opening of Hole's wintun adapter. One handle does all of it: the adapter is opened or created, judged, given a
//! session, and only then waited for and configured.

mod interface;
mod network;
mod packet_io;

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use smoltcp::wire::{IpCidr, Ipv6Cidr};
use tokio::io::AsyncRead;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use windows::Win32::Foundation::{ERROR_NOT_SUPPORTED, ERROR_OBJECT_ALREADY_EXISTS, WIN32_ERROR};
use wintun_bindings::Adapter;

use self::interface::{appearance, create_address, AdapterInterfaces, AddressError, CreateAddressOutcome};
pub use self::packet_io::PacketIo;
use super::identity::{self, judge_incumbent, probe_incumbent, Incumbent, HOLE_ADAPTER_GUID};
use super::interface::{session_end, step_failed, wait_for_interface, SessionEnded, Waited};
use super::{wintun, Assigned, DeviceConfig, Opened, TunName};
use crate::error::DeviceError;
use crate::net::metric::Family;

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;

pub(super) fn open(config: &DeviceConfig) -> Result<Opened, DeviceError> {
    let TunName::Requested(name) = &config.tun_name else {
        unreachable!("Device::build refuses TunName::KernelAssigned on Windows")
    };
    let OwnAdapter { adapter, is_new } = hold_own_adapter(name)?;
    let mut adapter = OpenAdapter::over(adapter)?;
    adapter.io.forget_network_on_close();
    let luid = adapter.io.luid();
    let identity = identity::resolve_identity(&adapter.io, luid, &config.tun_name)?;

    adapter.wait_for_ipv4()?;
    if is_new {
        // Only now: right after the creation Windows may not know the adapter's GUID yet.
        judge_new(judge_incumbent(luid, HOLE_ADAPTER_GUID), luid, name)?;
    }
    let mut addresses = Vec::new();
    if let Some(cidr) = config.ipv4 {
        adapter.give_ipv4(cidr, &config.cancel)?;
        addresses.push(IpCidr::Ipv4(cidr));
    }
    let ipv6 = config
        .ipv6
        .map(|cidr| adapter.assign_ipv6(cidr, &config.cancel))
        .transpose()?;
    // Last, when every interface that will come is there: one that comes later keeps Windows' MTU.
    adapter.set_mtu(config.mtu)?;

    let mut families = vec![Family::V4];
    if let (Some((_, Assigned::Address)), Some(cidr)) = (ipv6, config.ipv6) {
        families.push(Family::V6);
        addresses.push(IpCidr::Ipv6(cidr));
    }
    Ok(Opened {
        tun: adapter.io,
        identity,
        interfaces: Arc::new(AdapterInterfaces {
            luid,
            families,
            addresses,
        }),
        ipv6,
    })
}

// Whose it is =========================================================================================================

/// The one handle of Hole's adapter.
pub(super) struct OwnAdapter {
    pub(super) adapter: Arc<Adapter>,
    /// Whether wintun created it just now. Its GUID is still to be judged then ([`judge_new`]).
    is_new: bool,
}

/// Hole's adapter: the one an earlier run left, or a new one. Refuses `name` when another program's adapter has it, or
/// was created with it.
pub(super) fn hold_own_adapter(name: &str) -> Result<OwnAdapter, DeviceError> {
    // wintun finds an adapter by the name it was created with. One that was created with another name and has this one
    // now would lose it to Hole's.
    let named = probe_incumbent(name, HOLE_ADAPTER_GUID).map_err(DeviceError::TunOpen)?;
    // Before the refusal of `named`: the call makes wintun remove the adapters of programs that are gone.
    let opened = wintun::open(name)?;
    if named == Incumbent::Foreign {
        return Err(DeviceError::ForeignAdapter { alias: name.to_owned() });
    }
    if let Some(adapter) = opened {
        // One that has gone since is replaced.
        if judge_held(wintun::luid(&adapter), name)? == Held::Ours {
            return Ok(OwnAdapter { adapter, is_new: false });
        }
    }
    let adapter = wintun::create(name, Some(HOLE_ADAPTER_GUID))?;
    Ok(OwnAdapter { adapter, is_new: true })
}

/// Judges the adapter that Hole created, from whose it `is`. Recovery finds the adapter of a running bridge by its GUID,
/// so one with another is refused. One whose GUID cannot be read is still the one Hole created, and the next step finds
/// one that has gone.
fn judge_new(is: io::Result<Incumbent>, luid: u64, asked_for: &str) -> Result<(), DeviceError> {
    match is {
        Ok(Incumbent::Ours | Incumbent::None) => Ok(()),
        Ok(Incumbent::Foreign) => Err(foreign_adapter(luid, asked_for)),
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "cannot read the GUID of the adapter that Hole created"
            );
            Ok(())
        }
    }
}

/// What [`judge_held`] found of an adapter that is not another program's.
#[derive(Debug, PartialEq, Eq)]
enum Held {
    Ours,
    Gone,
}

/// Judges the held adapter with `luid`. An error when it is another program's, by the name it has now, or by
/// `asked_for` if that cannot be read.
fn judge_held(luid: u64, asked_for: &str) -> Result<Held, DeviceError> {
    match judge_incumbent(luid, HOLE_ADAPTER_GUID).map_err(DeviceError::TunOpen)? {
        Incumbent::Ours => Ok(Held::Ours),
        Incumbent::None => Ok(Held::Gone),
        Incumbent::Foreign => Err(foreign_adapter(luid, asked_for)),
    }
}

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

// What it is given ====================================================================================================

/// An adapter with a packet session, while it is set up. Nobody else reads the session yet, and no route leads to it, so
/// the waits here drop what they read.
pub(super) struct OpenAdapter {
    pub(super) io: PacketIo,
}

impl OpenAdapter {
    pub(super) fn over(adapter: Arc<Adapter>) -> Result<Self, DeviceError> {
        let session = wintun::start_session(&adapter)?;
        let io = PacketIo::over(session).map_err(DeviceError::TunOpen)?;
        Ok(Self { io })
    }

    pub(super) fn wait_for_ipv4(&mut self) -> Result<(), DeviceError> {
        let waited = self.wait_for(Family::V4)?;
        appeared(Family::V4, waited).map(|_| ())
    }

    pub(super) fn give_ipv4(
        &mut self,
        cidr: smoltcp::wire::Ipv4Cidr,
        cancel: &CancellationToken,
    ) -> Result<(), DeviceError> {
        self.create_address(IpCidr::Ipv4(cidr), cancel)?.map_err(|e| {
            let e = match e {
                AddressError::Conflict(conflict) => conflict.into(),
                AddressError::Call(status) => {
                    DeviceError::TunOpen(os_error("cannot give the adapter its IPv4 address", status))
                }
            };
            self.step_failed(Family::V4, e)
        })
    }

    /// Gives the adapter its IPv6 address, and tells its interface index and what came of it.
    pub(super) fn assign_ipv6(
        &mut self,
        cidr: Ipv6Cidr,
        cancel: &CancellationToken,
    ) -> Result<(u32, Assigned), DeviceError> {
        let index = self.index()?;
        let waited = self.wait_for(Family::V6)?;
        if !appeared(Family::V6, waited)? {
            return Ok((index, Assigned::Ipv6StackAbsent));
        }
        match self.create_address(IpCidr::Ipv6(cidr), cancel)? {
            Ok(()) => Ok((index, Assigned::Address)),
            // Microsoft's code for "no IPv6 stack on the local computer and an
            // IPv6 address was specified".
            Err(AddressError::Call(ERROR_NOT_SUPPORTED)) => Ok((index, Assigned::Ipv6StackAbsent)),
            Err(AddressError::Conflict(conflict)) => Err(self.step_failed(Family::V6, conflict.into())),
            Err(AddressError::Call(status)) => {
                let message = format!("CreateUnicastIpAddressEntry failed with Win32 error {}", status.0);
                Err(self.step_failed(Family::V6, DeviceError::Ipv6Assign { index, message }))
            }
        }
    }

    fn create_address(
        &mut self,
        cidr: IpCidr,
        cancel: &CancellationToken,
    ) -> Result<Result<(), AddressError>, DeviceError> {
        let luid = self.io.luid();
        block_on(ask_for_address(|| create_address(luid, cidr), &mut self.io, cancel))
    }

    fn index(&mut self) -> Result<u32, DeviceError> {
        let message = match identity::luid_index(self.io.luid()) {
            Ok(Some(index)) => return Ok(index),
            Ok(None) => "the TUN has no interface index".to_owned(),
            Err(e) => format!("the TUN's interface index is unavailable: {e}"),
        };
        Err(self.step_failed(Family::V4, DeviceError::Ipv6Assign { index: 0, message }))
    }

    fn set_mtu(&mut self, mtu: u16) -> Result<(), DeviceError> {
        let set = self.io.adapter().set_mtu(mtu.into());
        set.map_err(|e| self.step_failed(Family::V4, DeviceError::TunOpen(e.into())))
    }

    fn wait_for(&mut self, family: Family) -> Result<Waited<io::Error>, DeviceError> {
        let appearance = appearance(self.io.luid(), family)
            .map_err(|status| DeviceError::TunOpen(os_error("cannot wait for the adapter's interface", status)))?;
        block_on(wait_for_interface(appearance, session_end(&mut self.io)))
    }

    /// [`step_failed`] for a step that needs the interface of `family`.
    fn step_failed(&mut self, family: Family, e: DeviceError) -> DeviceError {
        let interfaces = AdapterInterfaces {
            luid: self.io.luid(),
            families: vec![family],
            addresses: Vec::new(),
        };
        block_on(step_failed(&interfaces, &mut self.io, e)).unwrap_or_else(|no_clock| no_clock)
    }
}

/// The pace at which Windows is asked again for an address whose holder has gone.
const ASK_AGAIN_AFTER: Duration = Duration::from_millis(100);

/// Asks for an address with `ask`, and again each time the adapter that had it has gone since. A refusal is the answer
/// once the session that `io` reads has ended, which [`step_failed`] tells from any other, and after `cancel`.
async fn ask_for_address(
    mut ask: impl FnMut() -> Result<CreateAddressOutcome, AddressError>,
    io: &mut (impl AsyncRead + Unpin),
    cancel: &CancellationToken,
) -> Result<(), AddressError> {
    while ask()? == CreateAddressOutcome::HolderGone {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(AddressError::Call(ERROR_OBJECT_ALREADY_EXISTS)),
            _ = session_end(io) => return Err(AddressError::Call(ERROR_OBJECT_ALREADY_EXISTS)),
            () = tokio::time::sleep(ASK_AGAIN_AFTER) => {}
        }
    }
    Ok(())
}

/// What the wait for the interface of `family` means for the open: whether the interface is there. An adapter cannot do
/// without IPv4. One whose session goes on without IPv6 is not lost, and the open goes on without it.
fn appeared(family: Family, waited: Waited<io::Error>) -> Result<bool, DeviceError> {
    match (waited, family) {
        (Waited::Appeared, _) => Ok(true),
        (Waited::Ended(e), _) if SessionEnded::is(&e) => Err(DeviceError::Lost(Box::new(e))),
        (Waited::Ended(e), _) => Err(DeviceError::TunOpen(e)),
        (Waited::Neither, Family::V4) => Err(DeviceError::NoIpv4),
        (Waited::Neither, Family::V6) => Ok(false),
    }
}

fn os_error(what: &str, status: WIN32_ERROR) -> io::Error {
    let e = io::Error::from_raw_os_error(status.0 as i32);
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Blocks on `f`, which needs a clock. On a thread of its own, because the caller's may be running async code already.
fn block_on<F>(f: F) -> Result<F::Output, DeviceError>
where
    F: Future + Send,
    F::Output: Send,
{
    let blocks = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(DeviceError::TunOpen)?;
        Ok(runtime.block_on(f))
    };
    std::thread::scope(|scope| {
        let waits = scope.spawn(blocks);
        waits.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// A plain adapter named `name`, opened as Hole's is but without its GUID.
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::disallowed_methods, reason = "a test's own open is never cancelled")]
pub(crate) fn open_plain(name: &str, ipv4: smoltcp::wire::Ipv4Cidr, mtu: u16) -> Result<PacketIo, DeviceError> {
    let adapter = match wintun::open(name)? {
        Some(adapter) => adapter,
        None => wintun::create(name, None)?,
    };
    let mut adapter = OpenAdapter::over(adapter)?;
    adapter.wait_for_ipv4()?;
    adapter.give_ipv4(ipv4, &CancellationToken::new())?;
    adapter.set_mtu(mtu)?;
    Ok(adapter.io)
}
