//! TCP/UDP dispatcher — thin orchestrator around `tun_engine::Engine` and
//! [`HoleRouter`].
//!
//! Owned by `ProxyManager::start`, destroyed on `stop`. The actual
//! packet-loop and smoltcp state live inside `tun_engine`; this struct
//! just hands it a prepared Device + Router and drives the engine's run
//! loop on a background task.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Instant;

use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use tun_engine::device::interface::{Interfaces, Missing};
use tun_engine::gateway::BypassUpstream;
use tun_engine::helpers::BypassPinger;
use tun_engine::{Assigned, Device, Engine, EngineEnd, MutDeviceConfig, Router, TunIdentity};

use crate::drop_sink::LoggingDropSink;
use crate::ended::{watched, Ended};
use crate::endpoint::{InterfaceEndpoint, LocalDnsEndpoint, Socks5Endpoint};
use crate::filter::rules::LiveRules;
use crate::hole_router::HoleRouter;
use crate::proxy::{TUN_GATEWAY, TUN_GATEWAY6, TUN_SUBNET, TUN_SUBNET6};

#[cfg(not(target_os = "windows"))]
#[path = "dispatcher/macos.rs"]
mod adapter;
#[cfg(target_os = "windows")]
#[path = "dispatcher/windows.rs"]
mod adapter;

// The seam ============================================================================================================

/// What a tunnel is opened for.
pub struct TunSpec {
    /// The SS SOCKS5 listen port on 127.0.0.1.
    pub local_port: u16,
    /// The server the session is connected to. A flow to its address is never proxied.
    pub own_server: SocketAddr,
    /// The interfaces bypass sockets bind to, one per address family.
    pub bypass: BypassUpstream,
    /// The plugin's name, for diagnostic logs.
    pub plugin_name: Option<String>,
    /// Whether the plugin can carry UDP through the SS tunnel. Without it the router drops a UDP flow whose rule says
    /// `Proxy`, and never sends it in clear text.
    pub plugin_supports_udp: bool,
    /// What an app's half close does on the way to the server. `Socks5Endpoint` holds back one that would lose the
    /// answer.
    pub half_close: hole_common::plugin::HalfClose,
    /// The session's filter rules.
    pub rules: LiveRules,
    /// Where UDP/53 flows go: `Some` whenever DNS is enabled.
    pub local_dns_endpoint: Option<LocalDnsEndpoint>,
}

impl TunSpec {
    /// The router of the tunnel. What it runs by itself stops with `stop`.
    fn into_router(self, stop: &CancellationToken) -> Arc<dyn Router> {
        let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.local_port);
        Arc::new(HoleRouter::with_local_dns(
            Socks5Endpoint::new(proxy_addr, self.plugin_name, self.plugin_supports_udp, self.half_close),
            InterfaceEndpoint::new(self.bypass),
            BypassPinger::new(self.bypass, stop.child_token()),
            LoggingDropSink::new(),
            self.local_dns_endpoint,
            self.own_server,
            self.rules,
        ))
    }
}

/// The answer of [`Tun::open`]. `Ok(None)`: the cancel token fired first, and no device is left open.
pub type OpenFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<Dispatcher>, DispatcherStartError>> + Send + 'a>>;

/// Opens the TUN device and runs the packet engine over it. The one way production code opens a device, so a test can
/// put `MockTun` in its place (docs/contributing/architecture/test-isolation.md).
pub trait Tun: Send + Sync {
    fn open<'a>(&'a self, spec: TunSpec, cancel: &'a CancellationToken) -> OpenFuture<'a>;
}

/// The [`Tun`] of the operating system.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTun;

impl Tun for SystemTun {
    fn open<'a>(&'a self, spec: TunSpec, cancel: &'a CancellationToken) -> OpenFuture<'a> {
        #[allow(clippy::disallowed_methods)] // This is the seam the ban sends its callers to.
        Box::pin(Dispatcher::new(spec, cancel))
    }
}

// The running engine ==================================================================================================

/// How the spawned driver task ended, reported by `drain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverExit {
    /// The task returned normally, and told why — the TUN device (and kernel
    /// adapter handle) it owned is dropped.
    Drained(EngineEnd),
    /// The task was aborted before it returned.
    Aborted,
    /// The task panicked.
    Panicked,
    /// `shutdown()` was called again after already draining the driver.
    AlreadyDrained,
}

/// What [`Dispatcher::new`] can fail with. Keeps `tun_engine::DeviceError`
/// distinguishable from every other start-time I/O failure, so a caller can
/// match the specific variant (e.g. `DeviceError::ForeignAdapter`) instead
/// of a flattened `io::Error` whose type information is already gone.
#[derive(Debug, thiserror::Error)]
pub enum DispatcherStartError {
    #[error("{0}")]
    Device(#[source] tun_engine::DeviceError),
    /// The operating system removed the adapter while it was set up: the same open may succeed when it is made again.
    #[error("the network adapter went away while it was set up")]
    DeviceLost(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl From<tun_engine::DeviceError> for DispatcherStartError {
    fn from(e: tun_engine::DeviceError) -> Self {
        match e {
            tun_engine::DeviceError::Lost(cause) => Self::DeviceLost(cause),
            other => Self::Device(other),
        }
    }
}

/// Awaits `handle` in place and classifies how the driver task ended. No
/// bound: `Driver::run` observes its cancellation token at every await
/// (see `tun_engine::engine::{dns, egress}`), so this can only hang if
/// that guarantee is broken.
pub(crate) async fn drain(handle: &mut JoinHandle<EngineEnd>) -> DriverExit {
    match handle.await {
        Ok(end) => DriverExit::Drained(end),
        Err(e) if e.is_cancelled() => DriverExit::Aborted,
        Err(e) if e.is_panic() => DriverExit::Panicked,
        Err(e) => {
            warn!(error = &e as &dyn std::error::Error, "Dispatcher driver join error");
            DriverExit::Panicked
        }
    }
}

/// The main dispatcher — owns the TUN device and the
/// `HoleRouter` that decides each connection (via the engine driver).
pub struct Dispatcher {
    cancel: CancellationToken,
    /// Cleared only once a [`DriverExit`] exists for it — a `shutdown()`
    /// future dropped mid-drain leaves this `Some` so `Drop` can still
    /// drain the task rather than detaching it.
    driver_handle: Option<JoinHandle<EngineEnd>>,
    driver_abort: AbortHandle,
    /// Panics in debug builds if dropped without an awaited `shutdown()`.
    /// See `SystemDnsApplied` for the same discipline.
    bomb: drop_bomb::DebugDropBomb,
    ipv6_assigned: Option<Assigned>,
    /// The device's own reference, dead once the driver has closed the device.
    identity_while_open: Weak<TunIdentity>,
    interfaces: Arc<dyn Interfaces>,
    ended: Ended,
}

impl Dispatcher {
    /// Open the device and start the engine. Called through [`SystemTun`] only.
    ///
    /// `Ok(None)` means `cancel` fired while the device was being built; the half-built device is dropped on the
    /// blocking thread that owns it, releasing the adapter.
    pub async fn new(spec: TunSpec, cancel: &CancellationToken) -> Result<Option<Self>, DispatcherStartError> {
        let Some(device) = build_or_cancel(cancel, {
            let cancel = cancel.clone();
            || Device::build(|c| configure_device(c, cancel))
        })
        .await
        else {
            return Ok(None);
        };
        let mut device = device?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(None),
            set = adapter::set_metric(&mut device) => set?,
        }

        // Read before `Engine::build` consumes the device.
        let ipv6_assigned = device.ipv6_assigned();
        let identity_while_open = device.identity_while_open();
        let interfaces = device.interfaces();

        #[allow(clippy::disallowed_methods)]
        // Dispatcher owns its own subsystem cancel scope (tied to its lifecycle, not the start-cancel). See clippy.toml CancellationToken::new rule.
        let stop = CancellationToken::new();
        debug!(
            local_port = spec.local_port,
            bypass = ?spec.bypass,
            "starting the packet engine"
        );
        // DNS queries traverse the tunnel like any other traffic (no DnsInterceptor), and names are recovered from a
        // TLS/HTTP peek at connect time.
        let engine = Engine::build(device, spec.into_router(&stop), |c| {
            c.icmp_gateway_v4 = Some(TUN_GATEWAY);
            c.icmp_gateway_v6 = Some(TUN_GATEWAY6);
        })
        .map_err(|e| std::io::Error::other(format!("failed to build engine: {e}")))?;

        let driver = engine.run(stop.clone());
        Ok(Some(Self::spawn(
            stop,
            identity_while_open,
            interfaces,
            ipv6_assigned,
            driver,
        )))
    }

    /// A dispatcher over `driver`, the engine of a device that is open. `driver` owns the device, and ends once `stop`
    /// fires, or by itself when the device fails.
    pub(crate) fn spawn(
        stop: CancellationToken,
        identity_while_open: Weak<TunIdentity>,
        interfaces: Arc<dyn Interfaces>,
        ipv6_assigned: Option<Assigned>,
        driver: impl Future<Output = EngineEnd> + Send + 'static,
    ) -> Self {
        let (driver, ended) = watched(driver);
        let driver_handle = tokio::spawn(driver);
        Self {
            cancel: stop,
            driver_abort: driver_handle.abort_handle(),
            driver_handle: Some(driver_handle),
            bomb: drop_bomb::DebugDropBomb::new(
                "Dispatcher dropped without shutdown().await — the wintun adapter handle may leak",
            ),
            ipv6_assigned,
            identity_while_open,
            interfaces,
            ended,
        }
    }

    /// What the OS TUN interface ended up holding for [`TUN_SUBNET6`]; `None`
    /// when no IPv6 address was requested. Reported in the start log only. The
    /// probe of the TUN's own name decides whether the route runner stops at a
    /// failed IPv6 split, but `SystemRouting::install` fails the start on any
    /// missing planned route, an IPv6 split included (open, bindreams/hole#1299).
    pub fn ipv6_assigned(&self) -> Option<Assigned> {
        self.ipv6_assigned
    }

    /// The identity of the device this dispatcher opened, dead once the driver has closed it, also when it ended by
    /// itself. What works on the device upgrades this at the moment it does so: an adapter that has gone away can have
    /// left its LUID or its name to another one.
    pub fn identity_while_open(&self) -> &Weak<TunIdentity> {
        &self.identity_while_open
    }

    /// The interfaces the device needs and does not have now.
    pub fn missing_interfaces(&self) -> Option<Missing> {
        self.interfaces.missing()
    }

    /// How the packet engine ended, if its device has closed without a [`shutdown`](Self::shutdown).
    pub async fn engine_exit(&mut self) -> Option<DriverExit> {
        if self.identity_while_open.strong_count() > 0 || self.driver_handle.is_none() {
            return None;
        }
        // The task closes the device as it ends, so this waits for the rest of that only.
        Some(self.driver_exit().await)
    }

    /// Waits until the packet engine ends, without stopping it, and tells how.
    pub async fn driver_exit(&mut self) -> DriverExit {
        let Some(handle) = self.driver_handle.as_mut() else {
            return DriverExit::AlreadyDrained;
        };
        let exit = drain(handle).await;
        self.driver_handle = None;
        exit
    }

    /// The end of the packet engine: outside a shutdown, the device failed or went away.
    pub fn ended(&self) -> &Ended {
        &self.ended
    }

    /// Graceful shutdown. Cancels the driver, then joins its task with no
    /// bound — sound because `Driver::run` observes the same token at
    /// every await (`tun_engine::engine::{dns, egress}`), so the task is
    /// guaranteed to return once cancelled. Awaits through `&mut` rather
    /// than taking the handle, so a caller that drops this future mid-drain
    /// leaves `driver_handle` in place for `Drop` to finish draining
    /// instead of detaching the task. Idempotent — a second call reports
    /// [`DriverExit::AlreadyDrained`].
    ///
    /// What this actually waits for, on Windows: `Driver::run` returning
    /// drops the device, which runs the synchronous
    /// `WintunCloseAdapter` call (plus a registry subtree delete) in its
    /// `Drop`. That call is finite and uninterruptible — the reason a
    /// bound here would leak the adapter rather than merely being
    /// unnecessary.
    pub async fn shutdown(&mut self) -> DriverExit {
        debug!("Dispatcher shutting down");
        self.cancel.cancel();

        let started = Instant::now();
        debug!("Dispatcher draining driver");
        let exit = self.driver_exit().await;
        debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            ?exit,
            "Dispatcher driver drained"
        );

        self.bomb.defuse();
        debug!("Dispatcher shutdown complete");
        exit
    }
}

/// The device Hole asks for.
fn configure_device(c: &mut MutDeviceConfig, cancel: CancellationToken) {
    c.cancel = cancel;
    c.tun_name = adapter::name();
    c.mtu = 1400;
    c.ipv4 = Some(
        TUN_SUBNET
            .parse()
            .expect("TUN_SUBNET is a hard-coded valid CIDR string"),
    );
    c.ipv6 = Some(
        TUN_SUBNET6
            .parse()
            .expect("TUN_SUBNET6 is a hard-coded valid CIDR string"),
    );
}

/// Run `build` on a blocking thread, racing it against `cancel`; `None` when
/// the cancel won.
///
/// The device build can block on an OS interface-appearance notification, so
/// it must neither occupy a tokio worker nor outlive a Cancel — on a covered
/// (auto-connect) start the user's whole host stays fail-closed for exactly
/// that window. Nothing is future-drop-cancelled: on cancel the blocking task
/// runs to completion and drops its own `Device` there, releasing the wintun
/// adapter.
async fn build_or_cancel<T, F>(cancel: &CancellationToken, build: F) -> Option<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let task = tokio::task::spawn_blocking(build);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        // The task is never aborted, so a `JoinError` is always a panic.
        r = task => Some(r.unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))),
    }
}

/// Safety net for non-graceful paths (panic, cancel mid-`start_inner`, a
/// dropped future that owned this `Dispatcher`) — `shutdown()` is the
/// preferred, graceful teardown and clears `driver_handle` once it has
/// drained the task, so the normal stop path only runs the no-op `None`
/// arm below.
///
/// On the bridge's multi-thread runtime this always takes the
/// `MultiThread` arm and blocks — for as long as the driver task takes to
/// observe cancellation and return, plus the WintunCloseAdapter call in
/// its `Drop` — before this method returns. **Dropping a future that owns
/// a `Dispatcher` does not cancel that wait; it converts it into a
/// synchronous block on the dropping thread.** No caller may drop such a
/// future as a way to bound anything.
impl Drop for Dispatcher {
    fn drop(&mut self) {
        self.cancel.cancel();

        let Some(handle) = self.driver_handle.as_mut() else {
            // shutdown() already drained it; nothing to do.
            self.driver_abort.abort();
            return;
        };

        match tokio::runtime::Handle::try_current() {
            Ok(rt) if matches!(rt.runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread) => {
                // `block_in_place` releases this worker thread so the driver
                // task can be polled to completion on another one — the
                // `MultiThread` gate above is what makes that legal.
                // `rt.block_on` then blocks on that same runtime from
                // inside the released region.
                let exit = tokio::task::block_in_place(|| rt.block_on(drain(handle)));
                self.driver_handle = None;
                self.bomb.defuse();
                match exit {
                    DriverExit::Drained(end) => debug!(?end, "Dispatcher driver drained"),
                    DriverExit::Aborted => warn!("Dispatcher driver was aborted"),
                    DriverExit::Panicked => warn!("Dispatcher driver panicked"),
                    DriverExit::AlreadyDrained => {
                        unreachable!("handle was Some; drain() cannot report AlreadyDrained")
                    }
                }
            }
            _ => {
                // Current-thread runtime (skuld tests) or no runtime —
                // `block_in_place` would panic. Abort: the owning runtime drops
                // the task's future, and with it the device that holds the
                // adapter, possibly only after this returns.
                self.driver_abort.abort();
            }
        }
    }
}

#[cfg(test)]
#[path = "dispatcher_tests.rs"]
pub(crate) mod dispatcher_tests;

#[cfg(test)]
#[path = "dispatcher_privileged_tests.rs"]
mod dispatcher_privileged_tests;
