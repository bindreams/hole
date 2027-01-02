//! The opening of Hole's wintun adapter. One handle does all of it: the adapter is opened or created, judged, given a
//! session, and only then waited for and configured.

mod interface;
mod ipv6_binding;
pub(super) mod netbios;
mod network;
mod packet_io;

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use smoltcp::wire::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use tokio::io::AsyncRead;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use windows::Win32::Foundation::{ERROR_NOT_SUPPORTED, WIN32_ERROR};
use wintun_bindings::Adapter;

use self::interface::{appearance, create_address, has_address, AdapterInterfaces, AddressError, CreateAddressOutcome};
use self::network::HoleNetwork;
pub use self::packet_io::PacketIo;
use super::identity::{self, judge_incumbent, probe_incumbent, Incumbent, HOLE_ADAPTER_GUID};
use super::interface::{condition, session_end, step_failed, Condition, Missing};
use super::{unless_cancelled, wintun, Assigned, DeviceConfig, Opened, TunName};
use crate::error::DeviceError;
use crate::net::metric::Family;

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;

pub(super) fn open(config: &DeviceConfig, cancel: &CancellationToken) -> Result<Opened, DeviceError> {
    drive(cancel, open_adapter(config, cancel))
}

/// Runs all of `open` on this thread, with one clock for all its waits, and ends it where it waits once `cancel` fires.
/// What it holds then is closed here, before this returns. Without a clock nothing is opened.
fn drive<T>(cancel: &CancellationToken, open: impl Future<Output = Result<T, DeviceError>>) -> Result<T, DeviceError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(DeviceError::TunOpen)?;
    runtime.block_on(async {
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(DeviceError::Cancelled),
            opened = open => opened,
        }
    })
}

/// Its waits end at the cancel in [`drive`]. wintun's calls block, so the token is looked at between them.
async fn open_adapter(config: &DeviceConfig, cancel: &CancellationToken) -> Result<Opened, DeviceError> {
    let TunName::Requested(name) = &config.tun_name else {
        unreachable!("Device::build refuses TunName::KernelAssigned on Windows")
    };
    let OwnAdapter { adapter, is_new } = hold_own_adapter(name, cancel)?;
    unless_cancelled(cancel)?;
    let mut adapter = OpenAdapter::over(adapter, Some(HoleNetwork))?;

    adapter.wait_for_ipv4().await?;
    if is_new {
        let luid = adapter.io.luid();
        // Only now: right after the creation Windows may not know the adapter's GUID yet.
        judge_new(judge_incumbent(luid, HOLE_ADAPTER_GUID), luid, name)?;
    }
    netbios::turn_off(adapter.io.luid());
    if let Some(cidr) = config.ipv4 {
        adapter.give_ipv4(cidr).await?;
    }
    let ipv6 = match config.ipv6 {
        Some(cidr) => Some(adapter.assign_ipv6(cidr).await?),
        None => None,
    };
    // Last, when every interface that will come is there: one that comes later keeps Windows' MTU.
    adapter.set_mtu(config.mtu).await?;
    adapter.settle(config, ipv6)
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
pub(super) fn hold_own_adapter(name: &str, cancel: &CancellationToken) -> Result<OwnAdapter, DeviceError> {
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
    unless_cancelled(cancel)?;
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
    /// Starts the packet session. `network` is for Hole's own adapter: what its close makes Windows forget.
    pub(super) fn over(adapter: Arc<Adapter>, network: Option<HoleNetwork>) -> Result<Self, DeviceError> {
        let session = wintun::start_session(&adapter)?;
        let io = PacketIo::over(session, network).map_err(DeviceError::TunOpen)?;
        Ok(Self { io })
    }

    pub(super) async fn wait_for_ipv4(&mut self) -> Result<(), DeviceError> {
        let missing = self.missing(Family::V4)?;
        appeared(condition(missing, session_end(&mut self.io)).await).map(|_| ())
    }

    pub(super) async fn give_ipv4(&mut self, cidr: Ipv4Cidr) -> Result<(), DeviceError> {
        let e = match self.create_address(IpCidr::Ipv4(cidr)).await? {
            Ok(()) => return Ok(()),
            Err(AddressError::Conflict(conflict)) => conflict.into(),
            Err(AddressError::Call(status)) => {
                DeviceError::TunOpen(os_error("cannot give the adapter its IPv4 address", status))
            }
        };
        Err(self.step_failed(Family::V4, e).await)
    }

    /// Gives the adapter its IPv6 address, and tells its interface index and what came of it.
    pub(super) async fn assign_ipv6(&mut self, cidr: Ipv6Cidr) -> Result<(u32, Assigned), DeviceError> {
        let index = self.index().await?;
        let missing = self.missing(Family::V6)?;
        // Of an adapter without IPv4 the settings say nothing: one that is being removed is bound to nothing either.
        if missing.is_some() && !ipv6_binding::may_come(self.io.luid()) && self.missing(Family::V4)?.is_none() {
            return Ok((index, Assigned::Ipv6StackAbsent));
        }
        if !appeared(condition(missing, session_end(&mut self.io)).await)? {
            return Ok((index, Assigned::Ipv6StackAbsent));
        }
        let answer = self.create_address(IpCidr::Ipv6(cidr)).await?;
        match ipv6_assigned(index, answer) {
            Ok(assigned) => Ok((index, assigned)),
            Err(e) => Err(self.step_failed(Family::V6, e).await),
        }
    }

    async fn create_address(&mut self, cidr: IpCidr) -> Result<Result<(), AddressError>, DeviceError> {
        let luid = self.io.luid();
        ask_for_address(cidr, || create_address(luid, cidr), &mut self.io).await
    }

    async fn index(&mut self) -> Result<u32, DeviceError> {
        let message = match identity::luid_index(self.io.luid()) {
            Ok(Some(index)) => return Ok(index),
            Ok(None) => "the TUN has no interface index".to_owned(),
            Err(e) => format!("the TUN's interface index is unavailable: {e}"),
        };
        let e = DeviceError::Ipv6Assign { index: 0, message };
        Err(self.step_failed(Family::V4, e).await)
    }

    async fn set_mtu(&mut self, mtu: u16) -> Result<(), DeviceError> {
        let Err(e) = self.io.adapter().set_mtu(mtu.into()) else {
            return Ok(());
        };
        Err(self.step_failed(Family::V4, DeviceError::TunOpen(e.into())).await)
    }

    /// Ends the open. `ipv6` is what came of the IPv6 address, which a program or a policy can have taken since. Whether
    /// the adapter still has it is decided here for the whole session: the tunnel carries IPv6, or it is blocked.
    pub(super) fn settle(self, config: &DeviceConfig, ipv6: Option<(u32, Assigned)>) -> Result<Opened, DeviceError> {
        let luid = self.io.luid();
        let mut families = vec![Family::V4];
        let mut addresses: Vec<IpCidr> = config.ipv4.map(IpCidr::Ipv4).into_iter().collect();
        let mut ipv6 = ipv6;
        let mut has_ipv6 = false;
        if let (Some((_, assigned @ Assigned::Address)), Some(cidr)) = (&mut ipv6, config.ipv6) {
            let cidr = IpCidr::Ipv6(cidr);
            has_ipv6 = has_address(luid, cidr)
                .map_err(|status| DeviceError::TunOpen(os_error("cannot read the adapter's IPv6 address", status)))?;
            if has_ipv6 {
                families.push(Family::V6);
                addresses.push(cidr);
            } else {
                *assigned = Assigned::Ipv6StackAbsent;
            }
        }
        let identity = identity::resolve_identity(&self.io, luid, &config.tun_name, has_ipv6)?;
        Ok(Opened {
            tun: self.io,
            identity,
            interfaces: Arc::new(AdapterInterfaces {
                luid,
                families,
                addresses,
            }),
            ipv6,
        })
    }

    /// The interface of `family`, if it is not there.
    fn missing(&self, family: Family) -> Result<Option<Missing>, DeviceError> {
        let appearance = appearance(self.io.luid(), family)
            .map_err(|status| DeviceError::TunOpen(os_error("cannot wait for the adapter's interface", status)))?;
        Ok(appearance.map(|back| Missing {
            ipv4: family == Family::V4,
            back,
        }))
    }

    /// [`step_failed`] for a step that needs the interface of `family`.
    async fn step_failed(&mut self, family: Family, e: DeviceError) -> DeviceError {
        let interfaces = AdapterInterfaces {
            luid: self.io.luid(),
            families: vec![family],
            addresses: Vec::new(),
        };
        match step_failed(&interfaces, &mut self.io, e).await {
            Ok(e) | Err(e) => e,
        }
    }
}

/// The pace at which Windows is asked again for an address whose holder has gone.
const ASK_AGAIN_AFTER: Duration = Duration::from_millis(100);

/// Asks for the address `cidr` with `ask`, and again each time the adapter that had it has gone since. `Err` when the
/// session that `io` reads ends first.
async fn ask_for_address(
    cidr: IpCidr,
    mut ask: impl FnMut() -> Result<CreateAddressOutcome, AddressError>,
    io: &mut (impl AsyncRead + Unpin),
) -> Result<Result<(), AddressError>, DeviceError> {
    let mut is_logged = false;
    loop {
        match ask() {
            Ok(CreateAddressOutcome::Done) => return Ok(Ok(())),
            Ok(CreateAddressOutcome::HolderGone) => {}
            Err(e) => return Ok(Err(e)),
        }
        if !is_logged {
            warn!(%cidr, "Windows refuses the TUN adapter its address, and no adapter has it any more; asking again");
            is_logged = true;
        }
        tokio::select! {
            biased;
            end = session_end(io) => return Err(end.into()),
            () = tokio::time::sleep(ASK_AGAIN_AFTER) => {}
        }
    }
}

/// What the wait for one interface means for the open: whether the interface is there. An adapter cannot do without IPv4.
/// One whose session goes on without IPv6 is not lost, and the open goes on without it.
fn appeared(condition: Condition<io::Error>) -> Result<bool, DeviceError> {
    match condition {
        Condition::Ended(end) => Err(end.into()),
        Condition::Whole => Ok(true),
        Condition::NoIpv4 => Err(DeviceError::NoIpv4),
        Condition::Incomplete => Ok(false),
    }
}

/// What Windows' `answer` to the request for an IPv6 address on the interface `index` means for the open.
fn ipv6_assigned(index: u32, answer: Result<(), AddressError>) -> Result<Assigned, DeviceError> {
    match answer {
        Ok(()) => Ok(Assigned::Address),
        // Microsoft's code for "no IPv6 stack on the local computer and an
        // IPv6 address was specified".
        Err(AddressError::Call(ERROR_NOT_SUPPORTED)) => Ok(Assigned::Ipv6StackAbsent),
        Err(AddressError::Conflict(conflict)) => Err(conflict.into()),
        Err(AddressError::Call(status)) => Err(DeviceError::Ipv6Assign {
            index,
            message: format!("CreateUnicastIpAddressEntry failed with Win32 error {}", status.0),
        }),
    }
}

/// A call to Windows that failed. Its source has the code.
#[derive(Debug, thiserror::Error)]
#[error("{what}")]
struct CallFailure {
    what: &'static str,
    source: io::Error,
}

fn os_error(what: &'static str, status: WIN32_ERROR) -> io::Error {
    let source = io::Error::from_raw_os_error(status.0 as i32);
    io::Error::new(source.kind(), CallFailure { what, source })
}

/// A plain adapter named `name`, opened as Hole's is but without its GUID. Blocks as [`crate::Device::build`] does.
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::disallowed_methods, reason = "a test's own open is never cancelled")]
pub(crate) fn open_plain(name: &str, ipv4: Ipv4Cidr, mtu: u16) -> Result<PacketIo, DeviceError> {
    drive(&CancellationToken::new(), async {
        let adapter = match wintun::open(name)? {
            Some(adapter) => adapter,
            None => wintun::create(name, None)?,
        };
        let mut adapter = OpenAdapter::over(adapter, None)?;
        adapter.wait_for_ipv4().await?;
        adapter.give_ipv4(ipv4).await?;
        adapter.set_mtu(mtu).await?;
        Ok(adapter.io)
    })
}
