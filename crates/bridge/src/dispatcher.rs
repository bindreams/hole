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
use std::sync::Arc;
use std::time::Instant;

use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
#[cfg(target_os = "macos")]
use tun_engine::device::TunName;
use tun_engine::{Assigned, Device, Engine, MutDeviceConfig, TunIdentity};

use crate::drop_sink::LoggingDropSink;
use crate::endpoint::{InterfaceEndpoint, LocalDnsEndpoint, Socks5Endpoint};
use crate::filter::rules::RuleSet;
use crate::hole_router::HoleRouter;
#[cfg(target_os = "windows")]
use crate::proxy::config::WINDOWS_TUN_ALIAS;
use crate::proxy::{TUN_SUBNET, TUN_SUBNET6};

/// How the spawned driver task ended, reported by `drain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverExit {
    /// The task returned normally — the TUN device (and kernel adapter
    /// handle) it owned is dropped.
    Drained,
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
    /// Never [`DeviceError::Lost`](tun_engine::DeviceError::Lost): the `From` impl makes that one
    /// [`DeviceLost`](Self::DeviceLost).
    #[error("{0}")]
    Device(tun_engine::DeviceError),
    /// The adapter was deleted while the open held it: a step failed and the interface no longer resolves. Holds the
    /// step's own error. The start runs again.
    #[error("the TUN device was deleted while it was being set up: {0}")]
    DeviceLost(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl From<tun_engine::DeviceError> for DispatcherStartError {
    fn from(e: tun_engine::DeviceError) -> Self {
        match e {
            tun_engine::DeviceError::Lost(step) => Self::DeviceLost(step),
            e => Self::Device(e),
        }
    }
}

// Tunnel ==============================================================================================================

/// What a start hands [`Tunnel::open`]: the inputs the engine's router is built from.
pub struct TunnelSpec {
    /// SS SOCKS5 listen port on 127.0.0.1.
    pub local_port: u16,
    /// Upstream interface index for bypass sockets.
    pub iface_index: u32,
    /// Whether the upstream has IPv6.
    pub ipv6_available: bool,
    /// Human-readable plugin identifier, for diagnostic logs.
    pub plugin_name: Option<String>,
    /// Whether the plugin carries UDP. When `false`, the router drops UDP flows whose rule resolved to `Proxy`
    /// instead of falling back to the clear-text bypass (privacy invariant).
    pub plugin_supports_udp: bool,
    pub rules: RuleSet,
    /// The in-tunnel DNS interceptor, `Some` whenever DNS is enabled: the router diverts UDP/53 flows to it.
    pub local_dns_endpoint: Option<LocalDnsEndpoint>,
}

impl TunnelSpec {
    pub(crate) fn into_router(self) -> Arc<HoleRouter> {
        let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.local_port);
        Arc::new(HoleRouter::with_local_dns(
            Socks5Endpoint::new(proxy_addr, self.plugin_name, self.plugin_supports_udp),
            InterfaceEndpoint::new(self.iface_index, self.ipv6_available),
            LoggingDropSink::new(),
            self.local_dns_endpoint,
            self.rules,
        ))
    }
}

/// What [`Tunnel::open`] returns.
pub type OpenFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<Dispatcher>, DispatcherStartError>> + Send + 'a>>;

/// The TUN device and the engine over it: the seam beside `Proxy`, `Routing` and `Dns`
/// (docs/contributing/architecture/test-isolation.md).
pub trait Tunnel: Send + Sync {
    /// Open a device and start its engine. `Ok(None)` when `cancel` fired while the device was being built;
    /// [`DispatcherStartError::DeviceLost`] when the adapter was deleted while the open held it.
    fn open<'a>(&'a self, spec: TunnelSpec, cancel: &'a CancellationToken) -> OpenFuture<'a>;

    /// Whether the OS still has the interface `identity` names: on Windows its LUID, never the alias, which another
    /// adapter can take. `false` once the device is deleted; `true` says nothing about whether the device still
    /// works, which [`Dispatcher::is_running`] answers.
    fn device_present(&self, identity: &TunIdentity) -> bool;
}

/// The production [`Tunnel`]: a real device through [`Dispatcher::new`].
pub struct SystemTunnel;

impl Tunnel for SystemTunnel {
    fn open<'a>(&'a self, spec: TunnelSpec, cancel: &'a CancellationToken) -> OpenFuture<'a> {
        #[allow(clippy::disallowed_methods)] // the one sanctioned caller; see clippy.toml
        Box::pin(Dispatcher::new(spec, cancel))
    }

    fn device_present(&self, identity: &TunIdentity) -> bool {
        tun_engine::gateway::identity_resolves(identity)
    }
}

// Dispatcher ==========================================================================================================

/// Awaits `handle` in place and classifies how the driver task ended. No
/// bound: `Driver::run` observes its cancellation token at every await
/// (see `tun_engine::engine::{dns, egress}`), so this can only hang if
/// that guarantee is broken.
pub(crate) async fn drain(handle: &mut JoinHandle<()>) -> DriverExit {
    match handle.await {
        Ok(()) => DriverExit::Drained,
        Err(e) if e.is_cancelled() => DriverExit::Aborted,
        Err(e) if e.is_panic() => DriverExit::Panicked,
        Err(e) => {
            warn!(error = &e as &dyn std::error::Error, "Dispatcher driver join error");
            DriverExit::Panicked
        }
    }
}

/// The main dispatcher — owns the TUN device (via the engine driver)
/// and coordinates per-connection filter decisions (via `HoleRouter`).
pub struct Dispatcher {
    router: Arc<HoleRouter>,
    cancel: CancellationToken,
    /// Cleared only once a [`DriverExit`] exists for it — a `shutdown()`
    /// future dropped mid-drain leaves this `Some` so `Drop` can still
    /// drain the task rather than detaching it.
    driver_handle: Option<JoinHandle<()>>,
    driver_abort: AbortHandle,
    /// The end of the engine task.
    ended: crate::ended::Ended,
    /// Panics in debug builds if dropped without an awaited `shutdown()`.
    /// See `SystemDnsApplied` for the same discipline.
    bomb: drop_bomb::DebugDropBomb,
    ipv6_assigned: Option<Assigned>,
    /// The identity of the TUN device this dispatcher opened. Captured
    /// before the device is consumed by `Engine::build`; threaded to
    /// `Dns::apply` so DNS is confined to the adapter this process actually
    /// opened.
    identity: TunIdentity,
}

impl Dispatcher {
    /// Create and start the dispatcher over a new TUN device.
    ///
    /// `cancel` is the start's cancel token. `Ok(None)` means it fired while the device was being built; the
    /// half-built device is dropped on the blocking thread that owns it, releasing the adapter.
    pub async fn new(spec: TunnelSpec, cancel: &CancellationToken) -> Result<Option<Self>, DispatcherStartError> {
        let built = build_or_cancel(cancel, || Device::build(configure_tunnel_device)).await;
        let Some(device) = built else {
            return Ok(None);
        };
        let device = device?;

        #[cfg(target_os = "windows")]
        set_tunnel_metric(&device)?;

        // Read BEFORE `Engine::build`: that consumes the device through
        // `Device::into_inner`, which returns only the `AsyncDevice` and the
        // frozen config, so no later read is possible.
        let ipv6_assigned = device.ipv6_assigned();

        // Captured BEFORE `Engine::build` consumes `device` below.
        let identity = device.identity().clone();

        let local_port = spec.local_port;
        let iface_index = spec.iface_index;
        let router = spec.into_router();

        // Build the engine. DNS queries traverse the tunnel like any other
        // traffic (no DnsInterceptor), and names are recovered from TLS/HTTP
        // peek at connect time.
        let router_for_engine: Arc<dyn tun_engine::Router> = router.clone();
        let engine = Engine::build(device, router_for_engine, |_c| {})
            .map_err(|e| std::io::Error::other(format!("failed to build engine: {e}")))?;

        let dispatcher = Self::spawn(router, identity, ipv6_assigned, |cancel| engine.run(cancel));
        debug!("Dispatcher started (local_port={local_port}, iface_index={iface_index})");
        Ok(Some(dispatcher))
    }

    /// Run `driver` as this dispatcher's engine task, handed the dispatcher's own cancel token. [`Self::new`] runs
    /// the engine through it.
    pub(crate) fn spawn<F: Future<Output = ()> + Send + 'static>(
        router: Arc<HoleRouter>,
        identity: TunIdentity,
        ipv6_assigned: Option<Assigned>,
        driver: impl FnOnce(CancellationToken) -> F,
    ) -> Self {
        #[allow(clippy::disallowed_methods)]
        // Dispatcher owns its own subsystem cancel scope (tied to its lifecycle, not the start-cancel). See clippy.toml CancellationToken::new rule.
        let subsystem_cancel = CancellationToken::new();
        let (driver, ended) = crate::ended::watched(driver(subsystem_cancel.clone()));
        let driver_handle = tokio::spawn(driver);
        let driver_abort = driver_handle.abort_handle();
        Self {
            router,
            cancel: subsystem_cancel,
            driver_handle: Some(driver_handle),
            driver_abort,
            ended,
            bomb: drop_bomb::DebugDropBomb::new(
                "Dispatcher dropped without shutdown().await — the wintun adapter handle may leak",
            ),
            ipv6_assigned,
            identity,
        }
    }

    /// The end of the engine task. It ends on its own when the device fails under it (a read error, a closed
    /// device), and after [`Self::shutdown`].
    pub(crate) fn ended(&self) -> crate::ended::Ended {
        self.ended.clone()
    }

    /// Whether the engine task is still running: [`Self::ended`], read now.
    pub fn is_running(&self) -> bool {
        !self.ended.has_ended()
    }

    /// What the OS TUN interface ended up holding for [`TUN_SUBNET6`]; `None`
    /// when no IPv6 address was requested. Reported in the start log only. The
    /// probe of the TUN's own name decides whether the route runner stops at a
    /// failed IPv6 split, but `SystemRouting::install` fails the start on any
    /// missing planned route, an IPv6 split included (open, bindreams/hole#1299).
    pub fn ipv6_assigned(&self) -> Option<Assigned> {
        self.ipv6_assigned
    }

    /// Get the list of invalid (dropped) filter rules from the current ruleset.
    pub fn invalid_filters(&self) -> Vec<hole_common::protocol::InvalidFilter> {
        self.router.invalid_filters()
    }

    /// Hot-swap the filter rules without restarting the dispatcher.
    pub fn swap_rules(&self, new_rules: RuleSet) {
        self.router.swap_rules(new_rules);
    }

    /// The identity of the TUN device this dispatcher opened — the LUID and
    /// alias of the concrete OS object, not a name lookup. Threaded to
    /// `Routing::install`, `Routing::install_lockdown` and `Dns::apply`.
    pub fn identity(&self) -> &TunIdentity {
        &self.identity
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
    /// drops the `tun::AsyncDevice`, which runs the synchronous
    /// `WintunCloseAdapter` call (plus a registry subtree delete) in its
    /// `Drop`. That call is finite and uninterruptible — the reason a
    /// bound here would leak the adapter rather than merely being
    /// unnecessary.
    pub async fn shutdown(&mut self) -> DriverExit {
        debug!("Dispatcher shutting down");
        self.cancel.cancel();

        let exit = match self.driver_handle.as_mut() {
            None => DriverExit::AlreadyDrained,
            Some(handle) => {
                let started = Instant::now();
                debug!("Dispatcher draining driver");
                let exit = drain(handle).await;
                debug!(
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    ?exit,
                    "Dispatcher driver drained"
                );
                self.driver_handle = None;
                exit
            }
        };

        self.bomb.defuse();
        debug!("Dispatcher shutdown complete");
        exit
    }
}

/// The TUN device every start opens.
fn configure_tunnel_device(c: &mut MutDeviceConfig) {
    // On macOS the `tun` crate rejects any `Requested` name that
    // doesn't already have the kernel's own `utunN` shape, so asking
    // for the fixed `WINDOWS_TUN_ALIAS` there fails before Full mode
    // can start. `KernelAssigned` instead asks the driver for the
    // next free `utunN` and reads the real name back via
    // `Device::identity` (docs/contributing/architecture/tun-device.md).
    #[cfg(target_os = "macos")]
    {
        c.tun_name = TunName::KernelAssigned;
    }
    #[cfg(target_os = "windows")]
    {
        c.tun_name = WINDOWS_TUN_ALIAS.into();
    }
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

/// Give hole-tun the lowest possible interface metric so Windows prefers whatever resolver Hole advertises over the
/// physical adapter's (the confining half is `tun_engine::dns_confine`). Each family's answer goes through
/// [`metric_step`], which asks whether the interface still resolves while `device` is still held.
#[cfg(target_os = "windows")]
fn set_tunnel_metric(device: &Device) -> Result<(), DispatcherStartError> {
    use tun_engine::net::metric::{set_interface_metric, Family, TUNNEL_INTERFACE_METRIC};
    let luid = device.identity().luid();
    let resolves = || tun_engine::gateway::interface_resolves(device.identity().alias());
    for family in [Family::V4, Family::V6] {
        let outcome = set_interface_metric(luid, TUNNEL_INTERFACE_METRIC, family);
        metric_step(family, outcome, device.ipv6_assigned(), resolves)?;
    }
    Ok(())
}

/// What one family's metric `outcome` means for the start. A missing IPv4 row is fatal: a v4 row must exist for an
/// adapter that was just created. A missing IPv6 row over a live interface is logged and accepted: its cause is the
/// device's `Ipv6StackAbsent` `verdict` (see `tun_engine::net::metric`'s module doc). A failure, or a missing row of
/// either family, over an interface that no longer resolves is [`DispatcherStartError::DeviceLost`]: the adapter was
/// deleted, and the start must not go on over it.
#[cfg(target_os = "windows")]
fn metric_step(
    family: tun_engine::net::metric::Family,
    outcome: std::io::Result<tun_engine::net::metric::MetricOutcome>,
    verdict: Option<Assigned>,
    interface_resolves: impl FnOnce() -> bool,
) -> Result<(), DispatcherStartError> {
    use tun_engine::net::metric::{Family, MetricOutcome};
    let failure = match (family, outcome) {
        (_, Ok(MetricOutcome::Applied)) => return Ok(()),
        (Family::V4, Ok(MetricOutcome::NoInterfaceRow)) => {
            std::io::Error::other("hole-tun has no IPv4 interface row immediately after creation")
        }
        (Family::V6, Ok(MetricOutcome::NoInterfaceRow)) => {
            if interface_resolves() {
                warn!(?verdict, "hole-tun has no IPv6 interface row; IPv6 metric not set");
                return Ok(());
            }
            return Err(DispatcherStartError::DeviceLost(Box::new(std::io::Error::other(
                "hole-tun has no IPv6 interface row",
            ))));
        }
        (Family::V4, Err(e)) => std::io::Error::other(format!("failed to set hole-tun's IPv4 interface metric: {e}")),
        (Family::V6, Err(e)) => std::io::Error::other(format!("failed to set hole-tun's IPv6 interface metric: {e}")),
    };
    if interface_resolves() {
        Err(failure.into())
    } else {
        Err(DispatcherStartError::DeviceLost(Box::new(failure)))
    }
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
                    DriverExit::Drained => debug!("Dispatcher driver drained"),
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
mod dispatcher_tests;

#[cfg(test)]
#[path = "dispatcher_privileged_tests.rs"]
mod dispatcher_privileged_tests;
