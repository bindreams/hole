// Proxy lifecycle manager — start/stop/reload orchestration.
//
// # Design notes
//
// `ProxyManager` is parameterized over three traits and holds a fourth:
// - `P: Proxy`     — the proxy backend (production: `ShadowsocksProxy`).
// - `R: Routing`   — the OS routing provider (production: `SystemRouting`).
// - `D: Dns`       — the OS resolver settings (production: `SystemDns`).
// - `dyn Tunnel`   — the TUN device and its engine (production: `SystemTunnel`).
//
// `Proxy` and `Routing` return RAII associated types on success (`P::Running`;
// `R::Splits` and `R::Bypass`) whose Drop impls clean up their respective
// side effects. A failed install can hand back the `R::Bypass` guard too.
// `start_inner` builds a `Session` (see session.rs) that owns every resource
// from the moment it is acquired. Every exit ends in `Session::teardown`: a
// failed start runs it before returning the error, `stop` runs it on the
// committed session. Drop is the panic / dropped-future net only.
//
// **Cancellation is cooperative.** A `CancellationToken` is threaded
// *into* `start_inner` and every long-running phase observes it
// cooperatively. Future-drop cancellation (an outer `tokio::select!`)
// can't preempt a phase that needs async cleanup (DNS apply) — once a
// sync FFI is on a tokio worker the future can't be preempted. RAII Drop
// is retained as the catastrophic / panic teardown safety net only.
//
// A cycle's transient state lives in `self.posture`, one of `Idle` /
// `PendingStart` / `Session(RunningState<P, R>)` — see the `Posture` section
// below. On a successful `start`, the full `RunningState` is committed via
// `Posture::commit_session` strictly after `start_inner` returns `Ok(state)`;
// the cooperative-cancel path returns `Err(Cancelled)` before reaching the
// commit.
//
// The manager exposes no getter for `proxy`. `routing` is lent only as the shared handle
// [`ProxyManager::routing_handle`], which the Unblock escape needs; a test reaches mock
// state through `Arc` clones captured before the mock is handed to `new`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;
use util::port_alloc;

use dump::{dump, DeriveDump};
use hole_common::logging::redact_arm::{ip_family, ip_scope, server_kind, token_for};
use hole_common::protocol::{ProxyConfig, TunnelMode};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use tun_engine::gateway::GatewayInfo;
use tun_engine::routing::failclosed::lockdown_state::{self, Intent};
use tun_engine::routing::failclosed::CoverLock;
use tun_engine::routing::{CoverGuard, CoverPresence, RoutesInstalled, Routing, SystemRouting};

use crate::coverage::{CoverPlan, Coverage};
use crate::dispatcher::{Dispatcher, Tunnel, TunnelSpec};
use crate::reconciler::{teardown_cover_disposition, transient_cover_disposition, CoverDisposition};
use crate::service_stop::StopPhase;
use crate::session::Session;
use crate::start_cancel::{CancelSource, StartSlot};
use crate::supervisor::{SessionId, SessionWatch, SessionWatches};
use crate::target::{self, target_after, SessionEvent, Target};

use crate::dns::self_test::{
    build_local_dns, implicates_plugin_transport, report_plugin_output, run_forwarder_self_test, self_test_error_for,
    SelfTestOutcome,
};
use crate::dns::system::{Dns, DnsError, SystemDns};
use crate::proxy::{build_ss_config, Proxy, ProxyError, RunningProxy, ShadowsocksProxy, TrafficTotals};
use tun_engine::RoutingError;
use util::versioned_file::StoreError;

/// Why [`ProxyManager::turn_lockdown_off`] did not complete, in the order its steps run. Both are for the log: the
/// sentence the user sees is written by the IPC layer.
#[derive(Debug, thiserror::Error)]
pub enum LockdownOffError {
    /// The release did not confirm; the intent is unchanged.
    #[error("the covers could not be released")]
    Release(#[source] RoutingError),
    /// The release confirmed; only the setting did not save.
    #[error("the kill-switch setting could not be saved")]
    IntentNotSaved(#[source] StoreError),
}

/// Non-secret diagnostic view of a proxy-start event — suitable for
/// YAML-shaped logging via `dump!`.
///
/// There is no field an address can occupy. `server` is the entry's opaque
/// token; the address's shape is answered by `server_kind` / `server_family` /
/// `server_scope` instead. `server_family` and `server_scope` are `None`
/// only where no address was resolved.
#[derive(DeriveDump)]
struct ProxyStartedDiag<'a> {
    server: String,
    server_kind: &'static str,
    server_family: Option<&'static str>,
    server_scope: Option<&'static str>,
    server_port: u16,
    local_port: u16,
    tunnel_mode: &'a str,
    udp_proxy_available: bool,
    ipv6_bypass_available: bool,
}

/// Derive whether `Proxy`-routed UDP flows can be carried through the
/// tunnel, from a live plugin chain's sitrep-reported transports.
///
/// - `Some(transports)` — a plugin chain is running; UDP is available iff
///   the end-to-end transport intersection it reported includes
///   [`garter::Transports::UDP`].
/// - `None` — no plugin chain; the raw SOCKS5 path always carries UDP, so
///   UDP is available.
///
/// Takes `Option<Transports>` rather than `Option<&PluginChain>` so it is
/// trivially unit-testable without standing up a real chain (which owns a
/// `JoinHandle` + `CancellationToken`).
fn udp_available_from_chain(transports: Option<garter::Transports>) -> bool {
    match transports {
        Some(t) => t.contains(garter::Transports::UDP),
        None => true,
    }
}

/// Whether an out-of-band reachability probe must be suppressed because
/// Hole's OWN fail-closed cover — not network censorship — would explain a
/// blocked egress. A cover from ANY source suppresses it: a MEASURED standing
/// cover (`cover`, an OS probe — `Indeterminate`/`Unreachable` fold in with
/// `Live`/`Recorded`, since an uncertain probe must never wave the probe
/// through), this attempt's own held transient cover
/// (`transient_pending` — `Posture::PendingStart`), or a standing cover this
/// attempt is ABOUT to install (`standing_expected`, decided before
/// `routing.install` runs it).
fn suppresses_reachability_probe(cover: CoverPresence, transient_pending: bool, standing_expected: bool) -> bool {
    cover.is_present() || transient_pending || standing_expected
}

// State ===============================================================================================================

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProxyState {
    Stopped,
    Running,
}

// Running state =======================================================================================================

/// Per-cycle state owned only while a proxy is running: the [`Session`] plus the run's metadata. Release order and
/// the standing cover's fate are documented on [`Session::teardown`] and `ProxyManager::stop_with_progress`.
struct RunningState<P: Proxy, R: Routing, D: Dns> {
    session: Session<R, D, P::Running>,
    started_at: Instant,
    /// Whether UDP proxy relay is available (from plugin config).
    udp_proxy_available: bool,
    /// Whether IPv6 bypass is available (from gateway info).
    ipv6_bypass_available: bool,
    /// Rate window for [`ProxyManager::sample_traffic`]. `None` until the
    /// first sample after start. Lives here so it structurally cannot
    /// survive a stop/start cycle — the counters it derives deltas from
    /// reset with the `Server`.
    traffic_window: Option<TrafficWindow>,
}

/// How one run of [`ProxyManager::start_inner`] ended.
enum StartInnerOutcome<P: Proxy, R: Routing, D: Dns> {
    Started(Box<RunningState<P, R, D>>),
    /// The TUN device was lost while the start ran (see [`tunnel_lost`]). Everything the start held is released but
    /// the standing cover, which the caller settles as a [`SessionEvent::TunnelLost`] teardown's; the start runs again.
    TunnelLost {
        standing_cover: Option<R::Cover>,
    },
    /// The start was cancelled. Everything it held is released but the standing cover, which the caller settles by
    /// who cancelled it ([`CancelSource`]).
    Cancelled {
        standing_cover: Option<R::Cover>,
    },
    Failed(ProxyError),
}

/// Why a run of [`ProxyManager::start_inner`] that did not start is ending, decided before its teardown.
enum StartEnding {
    Cancelled,
    TunnelLost,
    Failed(ProxyError),
}

/// How one [`ProxyManager::stop_toward`] went.
struct StopOutcome {
    /// The proxy's own stop; a teardown never masks it.
    proxy: Result<(), ProxyError>,
    /// The session had a standing cover, and the settle kept its block in force.
    kept_block: bool,
}

impl StopOutcome {
    fn nothing_kept(proxy: Result<(), ProxyError>) -> Self {
        Self {
            proxy,
            kept_block: false,
        }
    }
}

/// What a completed start learned that is not a resource.
struct RunMeta {
    udp_proxy_available: bool,
    ipv6_bypass_available: bool,
}

/// What the tunnel's phases need from the phases before them.
struct TunnelPlan {
    socks5_port: u16,
    gw_info: GatewayInfo,
    ruleset: crate::filter::rules::RuleSet,
    udp_proxy_available: bool,
}

impl<P: Proxy, R: Routing, D: Dns> RunningState<P, R, D> {
    fn new(session: Session<R, D, P::Running>, meta: RunMeta) -> Self {
        Self {
            session,
            started_at: Instant::now(),
            udp_proxy_available: meta.udp_proxy_available,
            ipv6_bypass_available: meta.ipv6_bypass_available,
            traffic_window: None,
        }
    }

    /// The session, ready for [`Session::teardown`].
    fn into_session(self) -> Session<R, D, Option<P::Running>> {
        self.session.uncommit()
    }
}

/// Previous [`ProxyManager::sample_traffic`] observation.
///
/// `sampled_at` is a `tokio::time::Instant` (not std) so speed tests can
/// drive the window deterministically with `tokio::time::pause`/`advance`
/// instead of sleeping; outside a paused runtime it is the same monotonic
/// clock.
struct TrafficWindow {
    sampled_at: tokio::time::Instant,
    totals: TrafficTotals,
    speed_in_bps: u64,
    speed_out_bps: u64,
}

/// One traffic sample: cumulative totals plus speeds over the window
/// since the previous sample.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TrafficMetrics {
    pub totals: TrafficTotals,
    pub speed_in_bps: u64,
    pub speed_out_bps: u64,
}

// ProxyManager ========================================================================================================

/// The one reason an out-of-band death is reported to the GUI. A `&'static str`
/// so the status/toast surface is path-free by construction: unlike the
/// operation-error `last_error`, which can carry a filesystem path or hostname
/// from a failed start, this can never embed PII.
pub const DEATH_REASON: &str = "proxy task exited unexpectedly";

/// The [`DEATH_REASON`] counterpart for a session whose TUN device was lost and whose restart failed.
pub const TUNNEL_LOST_REASON: &str = "the tunnel device was lost and the connection could not be restored";

/// Whether `dispatcher`'s device is lost: its engine ended without a stop. That covers a deletion: on Windows the
/// engine's read of a deleted adapter ends (`ERROR_HANDLE_EOF`, 30 of 30 deletions measured, under a running session
/// and at every step of the open), and the supervisor awaits that end. No lookup of the interface stands in for it:
/// right after a deletion its alias and LUID can still resolve.
fn tunnel_lost(dispatcher: &Dispatcher) -> bool {
    !dispatcher.is_running()
}

pub struct ProxyManager<P: Proxy = ShadowsocksProxy, R: Routing = SystemRouting, D: Dns = SystemDns> {
    proxy: P,
    /// Shared, not owned outright: `IpcState` holds a clone of this SAME
    /// `Arc` beside the proxy mutex so the unblock escape
    /// (`ipc::handle_unblock`) can read cover presence and release covers
    /// WITHOUT taking `state.proxy.lock()` — the escape must work even while
    /// a teardown wedges that lock. See [`Self::routing_handle`].
    routing: Arc<R>,
    dns: D,
    tunnel: Box<dyn Tunnel>,
    /// See the `Posture` section below. The pending-start case holds the
    /// single transient fail-closed cover, engaged when a covered
    /// (auto-connect) start failed: the host stays blocked, not leaked,
    /// while no session is running. The live guard is held here (its `Drop`
    /// still runs) — released on a user stop/cancel or the next successful
    /// start. The transient cover is a global singleton, so a retry reuses
    /// this guard rather than engaging a second. It carries the server
    /// identity it permits so a same-server retry reuses the resolved IP
    /// instead of re-resolving under the cover (which it would block).
    posture: Posture<P, R, D>,
    last_error: Option<String>,
    /// The out-of-band death reason surfaced to the GUI status/toast, distinct
    /// from `last_error` (which keeps the rich, possibly-PII operation detail
    /// for diagnostics and the click-path start-error surface). Set only by
    /// `check_health`; cleared on every start attempt and on stop.
    death_reason: Option<&'static str>,
    /// Last successfully-started config. Used by `reload` to detect
    /// filter-only changes (hot-swap path vs full restart).
    active_config: Option<ProxyConfig>,
    /// Whether the server's plugin configuration supports UDP relay.
    udp_proxy_available: bool,
    /// Whether the upstream network has IPv6 connectivity.
    ipv6_bypass_available: bool,
    /// "Startup recovery found a standing cover live this run" — see
    /// [`Self::set_standing_cover_adopted`] for the full contract.
    ///
    /// The LIVE-COVER half only. The armed half, "the user wants the kill
    /// switch", is `bridge-lockdown.json`, written by `promote_adopted_claim`
    /// once a start honours this claim with a real `install_lockdown`. The two
    /// facts are kept apart so a plain disconnect cannot disarm the switch.
    adopted_standing_cover: bool,
    /// The count of Unblocks the tray has committed, shared with `IpcState::unblock_generation` (see
    /// [`Self::unblock_generation_handle`]). The transient cover section compares it under the cover lock against
    /// the snapshot in [`Coverage::Covered`]: an Unblock since then means the user released the cover the start is
    /// about to engage.
    unblock_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Where a start registers its token and a stop cancels it; see [`Self::start_cancel_handle`].
    start_cancel: StartSlot,
    /// The session committed last; a session in `posture` is this one.
    committed: SessionId,
    /// The watch of the session committed last, for the supervisor; see [`Self::session_watches`].
    watches: tokio::sync::watch::Sender<Option<SessionWatch>>,
    /// How the server hostname resolves; a test can inject a DoH querier.
    bootstrap: crate::dns::bootstrap::BootstrapResolver,
    /// Where bundled plugins resolve; a test can stage an install directory.
    plugin_source: crate::proxy::PluginSource,
    /// The `ech-doh` URL the most recent start derived. Test-only: the
    /// derivation is otherwise observable only through the plugin it spawns.
    #[cfg(test)]
    last_ech_doh: Option<String>,
}

/// A held block-until-connected cover plus the server identity it permits —
/// the payload of `Posture::PendingStart`.
/// `resolver_permit` is what was ACTUALLY passed to `install_failclosed_cover`
/// at the engage that produced `cover` — ground truth for what the LIVE OS
/// cover permits, frozen until the next fresh engage. A covered retry against
/// the same `host` reuses `server_ip` and never re-engages the cover UNLESS
/// this attempt's freshly re-derived permit now differs from `resolver_permit`
/// (e.g. the user added a plugin since the first attempt) — that drift makes
/// the held cover stale, and `start_cancellable` releases it so the engage
/// block re-engages fresh with the corrected permit.
struct BlockedStart<C> {
    cover: C,
    host: String,
    server_ip: IpAddr,
    /// Which resolver answered when this cover's IP was resolved. A covered
    /// retry never re-resolves, so it reuses this — revalidated against the
    /// retry's own config, so an edited resolver set is never overridden.
    pin: crate::dns::ech::PinSource,
    /// Distinct from `pin`: `pin` is revalidated every retry, this field is
    /// not — it describes the live OS cover, not the current config. See the
    /// struct doc for what it means.
    resolver_permit: Option<IpAddr>,
}

// Posture =============================================================================================================

/// Who owns `ProxyManager`'s per-cycle state right now: nobody, a pending
/// covered start, or a live session.
enum Posture<P: Proxy, R: Routing, D: Dns> {
    Idle,
    PendingStart(BlockedStart<R::Cover>),
    // Boxed: `RunningState` dwarfs `PendingStart`, and would otherwise size every
    // `Posture`, including the common `Idle`, to its largest variant.
    Session(Box<RunningState<P, R, D>>),
}

impl<P: Proxy, R: Routing, D: Dns> Posture<P, R, D> {
    fn session(&self) -> Option<&RunningState<P, R, D>> {
        match self {
            Posture::Session(s) => Some(s.as_ref()),
            _ => None,
        }
    }

    fn session_mut(&mut self) -> Option<&mut RunningState<P, R, D>> {
        match self {
            Posture::Session(s) => Some(s.as_mut()),
            _ => None,
        }
    }

    /// The held cover, if it is still the OS's: its install is current ([`CoverGuard::is_current`]), so no release
    /// has taken it since. Every read of a held cover goes through this, so a cover a release took is never
    /// reused, reported or trusted. A lock-free read: a section that decides over it reads it under the cover
    /// lock, where the answer cannot change.
    fn pending(&self) -> Option<&BlockedStart<R::Cover>> {
        match self {
            Posture::PendingStart(b) if b.cover.is_current() => Some(b),
            Posture::PendingStart(_) | Posture::Idle | Posture::Session(_) => None,
        }
    }

    /// Drop a held cover a release took, and keep one that is current.
    fn reap_taken(&mut self) {
        let taken = matches!(self, Posture::PendingStart(b) if !b.cover.is_current());
        if taken {
            self.take_pending();
        }
    }

    /// Release the held cover under `lock` whatever its state, and report whether it was still the OS's: the
    /// answer for a log that says a cover was released. The currency is read under the lock, where an Unblock
    /// cannot change it, so a cover an Unblock already took is dropped silently and reports `false`.
    #[must_use]
    fn release_pending(&mut self, lock: &CoverLock) -> bool {
        let Some(held) = self.take_pending() else {
            return false;
        };
        let in_force = held.cover.is_current();
        held.cover.release(lock);
        in_force
    }

    /// Take the pending-start payload, leaving `Idle`. `None`, and the
    /// posture left untouched, on any other variant — in particular this
    /// must not disturb a live session.
    fn take_pending(&mut self) -> Option<BlockedStart<R::Cover>> {
        if !matches!(self, Posture::PendingStart(_)) {
            return None;
        }
        match std::mem::replace(self, Posture::Idle) {
            Posture::PendingStart(b) => Some(b),
            _ => unreachable!("just matched PendingStart above"),
        }
    }

    /// Contract: no session, and no current held cover. Provers: `start_cancellable`'s
    /// `AlreadyRunning` guard rules out `Session`; the caller's own
    /// `self.posture.pending().is_none()` check, immediately before this
    /// call, rules out a current `PendingStart`. A held cover a release took is replaced, and its guard dropped.
    fn hold_pending(&mut self, held: BlockedStart<R::Cover>) {
        debug_assert!(
            !matches!(self, Posture::Session(_)) && self.pending().is_none(),
            "hold_pending: posture must hold no session and no standing cover — AlreadyRunning already ruled out a \
             session, and the caller's own pending().is_none() check ruled out a standing pending start"
        );
        *self = Posture::PendingStart(held);
    }

    /// Contract: the posture is `Idle`. Provers: `start_cancellable`'s
    /// `AlreadyRunning` guard rules out `Session`; the caller's own
    /// `take_pending()` call, immediately before this call, rules out a
    /// `PendingStart`.
    fn commit_session(&mut self, session: RunningState<P, R, D>) {
        debug_assert!(
            matches!(self, Posture::Idle),
            "commit_session: posture must be Idle — AlreadyRunning already ruled out a session, \
             and the caller's own take_pending() call ruled out a pending start"
        );
        *self = Posture::Session(Box::new(session));
    }
}

impl<P: Proxy, R: Routing> ProxyManager<P, R, SystemDns> {
    pub fn new(proxy: P, routing: R, tunnel: impl Tunnel + 'static) -> Self {
        Self::new_with_dns(proxy, routing, SystemDns::default(), tunnel)
    }
}

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// Construct a [`ProxyManager`] with an explicit [`Dns`] provider.
    /// Used by Layer-1 unit tests to substitute `MockDns` so cancel /
    /// shutdown propagation through `start_inner` can be observed
    /// without touching the OS resolver. Production code uses
    /// [`Self::new`].
    pub fn new_with_dns(proxy: P, routing: R, dns: D, tunnel: impl Tunnel + 'static) -> Self {
        Self {
            proxy,
            routing: Arc::new(routing),
            dns,
            tunnel: Box::new(tunnel),
            posture: Posture::Idle,
            last_error: None,
            death_reason: None,
            active_config: None,
            udp_proxy_available: true,
            ipv6_bypass_available: true,
            adopted_standing_cover: false,
            unblock_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            start_cancel: StartSlot::default(),
            committed: SessionId(0),
            watches: tokio::sync::watch::channel(None).0,
            bootstrap: Default::default(),
            plugin_source: Default::default(),
            #[cfg(test)]
            last_ech_doh: None,
        }
    }

    /// Test seam: override the DoH bootstrap querier so `start_inner` resolves
    /// the server hostname via `resolve_via_doh_with` (no OS resolver, no
    /// network).
    #[cfg(test)]
    pub fn set_bootstrap_querier_for_test(&mut self, q: std::sync::Arc<dyn crate::dns::bootstrap::DohQuerier>) {
        self.bootstrap = crate::dns::bootstrap::BootstrapResolver::with_querier(q);
    }

    /// Test seam: resolve bundled plugins next to `exe` instead of next to the
    /// test binary.
    #[cfg(test)]
    pub fn set_bridge_exe_for_test(&mut self, exe: std::path::PathBuf) {
        self.plugin_source = crate::proxy::PluginSource::build_dir(crate::proxy::BridgeExe::At(exe));
    }

    /// Where this manager's plugins come from; the entry point of each mode says so (a bare `new` looks beside the
    /// running executable).
    pub fn with_plugin_source(mut self, source: crate::proxy::PluginSource) -> Self {
        self.plugin_source = source;
        self
    }

    /// The source plugins resolve through. `IpcState::new` derives the server test's from this, so a connect and a
    /// test of a server look in the same place.
    pub fn plugin_source_handle(&self) -> crate::proxy::PluginSource {
        self.plugin_source.clone()
    }

    /// The bundled plugin `name` names, or why it cannot run. Side-effect free.
    fn resolve_configured_plugin(
        &self,
        name: &str,
    ) -> Result<crate::proxy::BundledPlugin, crate::proxy::PluginResolveError> {
        self.plugin_source.resolve(name)
    }

    /// Clone of the shared routing handle. `IpcState::new` derives
    /// `IpcState::routing` from this — a `Mutex`-free clone taken once at
    /// bind time, uncontended since the `ProxyManager` is freshly
    /// constructed there — so the unblock escape can act on routing without
    /// taking `state.proxy.lock()`. The routing is also the one source of the
    /// state directory (`Routing::state_dir`): the manager holds no copy.
    pub fn routing_handle(&self) -> Arc<R> {
        Arc::clone(&self.routing)
    }

    /// Clone of the Unblock counter. `IpcState::new` derives `IpcState::unblock_generation` from this, so the
    /// handler that bumps it and the starts that read it share one counter.
    pub fn unblock_generation_handle(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.unblock_generation)
    }

    /// Clone of the start slot. `IpcState::new` and the entry points take it before the manager is shared, so a Cancel
    /// or a stop reaches the start that holds the proxy lock without taking it.
    pub(crate) fn start_cancel_handle(&self) -> StartSlot {
        self.start_cancel.clone()
    }

    /// The watches of the sessions this manager commits, for [`crate::supervisor::supervise`].
    pub(crate) fn session_watches(&self) -> SessionWatches {
        self.watches.subscribe()
    }

    pub fn state(&self) -> ProxyState {
        // ProxyState is retained (Stopped/Running) to preserve the IPC
        // `StatusResponse.running` field semantics unchanged for the GUI.
        if self.posture.session().is_some() {
            ProxyState::Running
        } else {
            ProxyState::Stopped
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.posture
            .session()
            .map(|r| r.started_at.elapsed().as_secs())
            .unwrap_or(0)
    }

    /// Test seam: shift `started_at` backwards by `by`. Lets uptime
    /// tests assert "after N seconds elapsed" without sleeping or
    /// injecting a clock abstraction. No-op if not currently running.
    #[cfg(test)]
    pub fn shift_started_at_for_test(&mut self, by: std::time::Duration) {
        if let Some(r) = self.posture.session_mut() {
            r.started_at = r
                .started_at
                .checked_sub(by)
                .expect("shift_started_at_for_test: arithmetic underflow");
        }
    }

    /// Test seam: install `chain` as the live session's plugin chain. Panics
    /// when no session is running.
    #[cfg(test)]
    pub fn set_plugin_chain_for_test(&mut self, chain: crate::proxy::plugin::PluginChain) {
        let state_dir = self.routing.state_dir().to_path_buf();
        let session = &mut self
            .posture
            .session_mut()
            .expect("set_plugin_chain_for_test: no running session")
            .session;
        session.expect_plugins(state_dir);
        session.hold_plugin_chain(chain);
    }

    /// Sample cumulative tunnel-traffic totals and compute speeds over
    /// the window since the previous sample. Each call advances the
    /// window — the IPC metrics poll is the sampling event. `None` when
    /// stopped; the first sample after a start reports 0 bps.
    pub fn sample_traffic(&mut self) -> Option<TrafficMetrics> {
        let running = self.posture.session_mut()?;
        let totals = running.session.proxy.traffic_totals();
        let now = tokio::time::Instant::now();
        let (speed_in_bps, speed_out_bps) = match &running.traffic_window {
            None => (0, 0),
            Some(w) => {
                let elapsed = now.duration_since(w.sampled_at);
                if elapsed.is_zero() {
                    // Same-instant resample: nothing to divide by. Reuse
                    // the previous speeds and keep the window so the next
                    // real sample still has a usable base.
                    return Some(TrafficMetrics {
                        totals,
                        speed_in_bps: w.speed_in_bps,
                        speed_out_bps: w.speed_out_bps,
                    });
                }
                // Counters are monotonic within one RunningState: same
                // handle, fetch_add only, and the window dies with the state.
                debug_assert!(
                    totals.bytes_in >= w.totals.bytes_in && totals.bytes_out >= w.totals.bytes_out,
                    "traffic counters must be monotonic within a running session"
                );
                (
                    speed_bps(totals.bytes_in - w.totals.bytes_in, elapsed),
                    speed_bps(totals.bytes_out - w.totals.bytes_out, elapsed),
                )
            }
        };
        running.traffic_window = Some(TrafficWindow {
            sampled_at: now,
            totals,
            speed_in_bps,
            speed_out_bps,
        });
        Some(TrafficMetrics {
            totals,
            speed_in_bps,
            speed_out_bps,
        })
    }

    /// Test seam: rewind the traffic window's `sampled_at` by `by`, making
    /// the next sample's `elapsed > 0` a structural guarantee instead of a
    /// bet on clock granularity. Callers rewind by a tiny duration (1ms) —
    /// large rewinds can underflow past the `Instant` epoch (system boot).
    /// No-op when not running or before the first sample.
    #[cfg(test)]
    pub fn shift_traffic_window_for_test(&mut self, by: std::time::Duration) {
        if let Some(w) = self.posture.session_mut().and_then(|r| r.traffic_window.as_mut()) {
            w.sampled_at = w
                .sampled_at
                .checked_sub(by)
                .expect("shift_traffic_window_for_test: rewound past the Instant epoch");
        }
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// The out-of-band death reason for the GUI status/toast (path-free by
    /// type), or None if the proxy did not die unexpectedly.
    pub fn death_reason(&self) -> Option<&'static str> {
        self.death_reason
    }

    /// The routing provider's destination-independent default-route query, for
    /// `handle_diagnostics`. A single capability rather than the provider, so a
    /// test can answer it from the mock routing's gateway stub.
    ///
    /// `Routing::default_route`, not `default_gateway`: diagnostics runs
    /// with no session, so there is no `server_ip` a server-scoped probe
    /// could be given (see `Routing::default_gateway`'s doc).
    pub fn default_route(&self) -> Result<GatewayInfo, ProxyError> {
        self.routing.default_route().map_err(Into::into)
    }

    /// Get the list of invalid (dropped) filter rules from the current ruleset.
    pub fn invalid_filters(&self) -> Vec<hole_common::protocol::InvalidFilter> {
        self.posture
            .session()
            .and_then(|r| r.session.dispatcher.as_ref())
            .map(|d| d.invalid_filters())
            .unwrap_or_default()
    }

    /// Whether UDP proxy relay is available with the current config.
    pub fn udp_proxy_available(&self) -> bool {
        self.udp_proxy_available
    }

    /// Whether IPv6 bypass is available on the upstream network.
    pub fn ipv6_bypass_available(&self) -> bool {
        self.ipv6_bypass_available
    }

    /// What the OS says about a standing lockdown cover on the host right
    /// now — an OS probe (`Routing::lockdown_cover_presence`), not a
    /// recollection of what this process engaged. Distinct from the
    /// persisted intent (`lockdown_enabled`), and true of an adopted cover while
    /// nothing is running.
    pub fn cover_presence(&self) -> CoverPresence {
        self.routing.lockdown_cover_presence()
    }

    /// Whether a covered start failed and left the host fail-closed (blocked, not
    /// leaked) while not running — the GUI's distinct blocked state. This is
    /// the one sanctioned exception that still reads `Posture`: it answers a
    /// TRANSIENT, tunnel-surface question (`Posture::PendingStart`, a fact
    /// about THIS attempt's own held cover) that the standing-cover probe
    /// does not measure at all.
    pub fn blocked_until_connected(&self) -> bool {
        self.posture.pending().is_some()
    }

    #[cfg(test)]
    pub(crate) fn last_ech_doh(&self) -> Option<&str> {
        self.last_ech_doh.as_deref()
    }

    /// Record or clear the claim "a standing cover is live this run and this
    /// process has not released it".
    ///
    /// Set from startup recovery's `Adopt`, gated additionally on a MEASURED
    /// `CoverPresence::Live` (see `crate::route_recovery`) — `Adopt` alone also
    /// covers `Recorded`/`Indeterminate`, which the OS did not confirm.
    ///
    /// Cleared at four sites. Three release the cover and clear only on
    /// CONFIRMED success — never on the guard's own `Drop`, which can only warn
    /// on failure, not report it: `turn_lockdown_off`'s idle arm, a `UserStop`
    /// teardown, and `check_health` tearing down a dead session, each after its
    /// own `release_all_covers` call returns `Ok`. The fourth,
    /// `turn_lockdown_off`'s mid-session arm, releases nothing — the session's
    /// own cover is untouched, `stop_with` alone decides its fate — and clears
    /// only because the user's newly-persisted explicit off must not keep
    /// being overridden by a stale claim. A `Cutover` stop deliberately leaves
    /// it set — it does not open the host.
    pub fn set_standing_cover_adopted(&mut self, adopted: bool) {
        self.adopted_standing_cover = adopted;
    }

    /// The raw claim, so a test can tell the live-cover half from the armed
    /// half `bridge-lockdown.json` carries. Both public reads fold the two
    /// together.
    #[cfg(test)]
    pub(crate) fn standing_cover_adopted(&self) -> bool {
        self.adopted_standing_cover
    }

    /// **Status reply + tray escape.** Whether the kill switch should read as
    /// armed: the intent's `reads_armed` fold, OR this run adopted a standing
    /// cover it has not released.
    ///
    /// The `|| adopted` disjunct keeps the Unblock item on the menu when the
    /// intent file is gone and its repair write failed: the escape must not
    /// depend on that file.
    ///
    /// An explicit recorded `Off` wins over the claim outright: the claim is
    /// only ever cleared by in-process paths, so an out-of-process writer
    /// (`hole bridge unlock`, on the bridge's own state_dir) can record `Off`
    /// while the claim from a still-running bridge's earlier recovery stays
    /// set. Without this, that unlock is invisible to the tray and the next
    /// connect re-engages the cover it just escaped.
    pub fn lockdown_enabled(&self) -> bool {
        let intent = lockdown_state::load_intent(self.routing.state_dir());
        !matches!(intent, lockdown_state::Intent::Off) && (self.adopted_standing_cover || intent.reads_armed())
    }

    /// **Connect path + update-consent gate.** Whether a standing cover holds,
    /// or is about to hold, the host: the intent's `installs_standing_cover`
    /// fold, OR this run adopted one.
    ///
    /// Differs from [`Self::lockdown_enabled`] on exactly one input — an
    /// `Unreadable` intent with no adopted cover — where it answers *no*, so
    /// the covered start engages the transient block-until-connected cover
    /// instead of skipping it for a standing cover that only arrives after
    /// `routing.install`, and `consent_gate` truthfully reports that no
    /// standing cover holds the update gap.
    ///
    /// The `|| adopted` disjunct is load-bearing on the connect path: an
    /// adopted cover is inert, so it still names the PREVIOUS run's TUN and
    /// server IP. A connect that did not re-engage would bring up a new TUN the
    /// live cover blocks — connected, with no traffic.
    ///
    /// An explicit recorded `Off` wins over the claim outright — see
    /// [`Self::lockdown_enabled`]'s doc for why: without it, the next connect
    /// after an out-of-process `hole bridge unlock` re-installs the cover the
    /// user just escaped.
    pub fn standing_cover_expected(&self) -> bool {
        let intent = lockdown_state::load_intent(self.routing.state_dir());
        !matches!(intent, lockdown_state::Intent::Off)
            && (self.adopted_standing_cover || intent.installs_standing_cover())
    }

    /// Record the kill-switch intent as on in the routing's state directory, under the routing's cover lock.
    /// Installs nothing: the next start engages the standing cover. ERRORS when the write fails: the bridge cannot
    /// honor a kill switch it cannot persist (a silent `Ok(())` would be a fail-open footgun: the GUI would believe
    /// lockdown is armed when nothing was written).
    pub fn turn_lockdown_on(&self) -> Result<(), StoreError> {
        let lock = self.routing.lock_covers();
        lockdown_state::set_enabled(&lock, true, self.routing.owner())
    }

    /// Turn the kill-switch intent off, releasing the cover UNCONDITIONALLY.
    /// Reads no session posture: a live session's cover is released too.
    ///
    /// There is deliberately no presence check in front of the release: it is
    /// idempotent, and at an explicit user disarm a stale `Absent` would report
    /// success while the host stays blocked. A redundant release costs nothing;
    /// a skipped one strands the user. `handle_unblock` follows the same rule.
    ///
    /// Release-then-persist ordering is load-bearing: the tray offers this
    /// escape while the intent is on, so flipping the intent off after a
    /// FAILED release would delete the user's only retry affordance while
    /// the host is still held closed. The intent moves only after the release
    /// confirms.
    ///
    /// "Confirms" is bounded by what a delete-by-key can observe, and on
    /// Windows that is narrower for a `FWPM_FILTER_FLAG_BOOTTIME` key than for
    /// a persistent one — see `failclosed::Clearance`. Disarming in a boot
    /// where the bridge never engaged reports success over a key that may
    /// still have a boot-time record behind it.
    ///
    /// That is not gated here. This escape leaves the binary in place, so the
    /// difference stays recoverable: the next engage re-arms the key, and
    /// `hole bridge unlock` is still on disk. The uninstall gate
    /// (`cutover::release_covers`) is the one caller for which it is not, and
    /// it reads the `Clearance` this path drops.
    pub fn turn_lockdown_off(&mut self) -> Result<(), LockdownOffError> {
        let lock = self.routing.lock_covers();
        // Drop any held transient guard's in-process authority first. Not a
        // condition — a no-op when nothing is pending — it exists so no live
        // guard outlives the OS objects `release_all_covers` is about to
        // delete out from under it.
        if let Some(held) = self.posture.take_pending() {
            held.cover.release(&lock);
        }

        self.routing
            .release_all_covers(&lock)
            .map_err(LockdownOffError::Release)?;
        // The clear confirmed, so the host is open: an adopted cover no
        // longer holds it. Dropping this claim is what stops the tray
        // from rendering `Lockdown: On` over an open host for the life
        // of the process.
        self.set_standing_cover_adopted(false);

        // Only now move the intent. A failure here means only the SETTING did
        // not save, which the caller must be able to say distinctly from a failed
        // release.
        lockdown_state::set_enabled(&lock, false, self.routing.owner()).map_err(LockdownOffError::IntentNotSaved)
    }

    /// Non-cancellable convenience wrapper around
    /// [`start_cancellable`](Self::start_cancellable). Equivalent to
    /// passing a fresh, never-signaled `CancellationToken`. Used by
    /// existing callers (tests, `reload`) that don't need cancel
    /// semantics.
    pub async fn start(&mut self, config: &ProxyConfig) -> Result<(), ProxyError> {
        #[allow(clippy::disallowed_methods)]
        // Non-cancellable shim: callers explicitly opt out of cancel semantics. See clippy.toml CancellationToken::new rule.
        let token = CancellationToken::new();
        self.start_cancellable(config, Coverage::Uncovered, token).await
    }

    /// Start the proxy with a caller-supplied `CancellationToken`.
    /// Signaling the token at any point during `start_inner` returns
    /// `Err(ProxyError::Cancelled)` and rolls back partial state (via
    /// `Session::teardown`, run inside `start_inner`) without mutating `self`.
    ///
    /// **Cooperative cancellation.** The token is threaded *into*
    /// `start_inner` and every long-running phase observes it
    /// cooperatively — see the `start_inner` doc and the per-phase
    /// cancel-aware wrappers. (Future-drop cancellation — racing
    /// `start_inner` against the token in an outer `tokio::select!` —
    /// cannot preempt a phase whose inner future never yields, e.g. a
    /// sync FFI on a tokio worker.)
    ///
    /// Three race scenarios are handled correctly:
    ///
    /// 1. **Cancel before the start begins.** The check ahead of the plugin
    ///    pre-flight fires immediately and returns `Cancelled` without doing
    ///    any work, whatever the pre-flight would have refused.
    /// 2. **Cancel mid-flight.** Each phase's cancel-aware wrapper
    ///    returns `Cancelled` cooperatively, and `Session::teardown` then
    ///    releases what the start had acquired.
    /// 3. **Cancel right after `start_inner` returns `Ok(started)`.**
    ///    Commit to `self` happens after `start_inner` yields, so the
    ///    late cancel cannot race the commit. The started session is left
    ///    running, plugin chain included; the client sees `Ok(())`. A caller
    ///    that wanted to cancel that late can follow up with an explicit stop.
    ///
    pub async fn start_cancellable(
        &mut self,
        config: &ProxyConfig,
        coverage: Coverage,
        cancel: CancellationToken,
    ) -> Result<(), ProxyError> {
        debug!(
            local_port = config.local_port,
            tunnel_mode = ?config.tunnel_mode,
            plugin = ?config.server.plugin,
            server = %token_for(&config.server.id),
            server_kind = server_kind(config.server.server.expose()),
            server_port = config.server.server_port,
            "ProxyManager::start_cancellable entered"
        );
        // A block this start keeps from the dead session it replaces, or from a lost run of its own, is settled against
        // the target this start moves toward, not the record, which the caller writes only once the start has ended.
        let toward = Target::Connected {
            config: Box::new(config.clone()),
        };
        // A block kept that way: this start, not the run or the session that installed it, decides its fate once it
        // ends.
        let mut kept_block = false;
        if self.posture.session().is_some() {
            // A session whose part has ended is dead even before the supervisor takes the lock to settle it: this
            // start settles it with the same event and takes its place.
            let Some(event) = self.check_health() else {
                return Err(ProxyError::AlreadyRunning);
            };
            let stopped = self.stop_toward(event, |_| toward.clone(), |_| {}).await;
            kept_block = stopped.kept_block;
            if let Err(e) = stopped.proxy {
                error!(
                    error = &e as &dyn std::error::Error,
                    "error tearing down proxy after the session died"
                );
            }
        }
        // From here until this start returns, a stop reaches it through the slot; a stop already waiting cancels it now.
        let slot = self.start_cancel.clone();
        let _holder = slot.hold(&cancel);
        // `handle_unblock` takes no `state.proxy` lock, so it may have released every OS-level cover while this
        // manager was not holding it. A `PendingStart` whose cover it took is a zombie: the OS objects it claims
        // to hold are gone. Drop it before the reuse checks below can trust it (`pending()` filters it out too).
        self.posture.reap_taken();

        // A (re)start supersedes any prior out-of-band death — clear the death
        // reason regardless of this attempt's outcome.
        self.death_reason = None;

        // A cancelled start reports the cancel, not whatever else it would have refused.
        if cancel.is_cancelled() {
            self.settle_cancelled_start_cover(slot.cancel_source(), None, kept_block);
            return Err(self.cancelled_start());
        }

        // A plugin Hole cannot run is refused before anything else happens: no
        // DoH bootstrap, no cover engaged or released, no state touched beyond
        // `last_error`.
        let plugin = match config
            .server
            .plugin
            .as_deref()
            .map(|name| self.resolve_configured_plugin(name))
            .transpose()
        {
            Ok(plugin) => plugin,
            Err(e) => {
                if kept_block {
                    self.release_kept_block();
                }
                let e = ProxyError::from(e);
                self.last_error = Some(e.to_string());
                warn!(
                    error = &e as &dyn std::error::Error,
                    "start refused: the configured plugin cannot run"
                );
                return Err(e);
            }
        };

        let bootstrap = self.bootstrap.clone();

        // A DIFFERENT server's hostname needs a FRESH DoH resolution — not
        // guaranteed to land on the resolver already baked into the held cover
        // (see `BlockedStart`'s doc) — so a start for a different server must
        // release the held cover BEFORE resolving.
        let stale = self
            .posture
            .pending()
            .is_some_and(|b| b.host != config.server.server.expose());
        if stale && self.release_held_cover() {
            warn!("start for a different server while blocked: releasing the held cover before re-resolving");
        }

        // Resolve the server IP over private DoH. A same-server retry under the
        // held cover reuses the cached IP and pin, through the resolver so that
        // address is armed the same way.
        let (server_ip, pin) = match self
            .posture
            .pending()
            .filter(|b| b.host == config.server.server.expose())
        {
            Some(b) => {
                let cached = crate::dns::bootstrap::Bootstrapped {
                    server_ip: b.server_ip,
                    via: b.pin,
                };
                let b = crate::dns::bootstrap::BootstrapResolver::reuse(&config.server, cached, &config.dns);
                (b.server_ip, b.via)
            }
            None => match Self::resolve_server_ip(config, &bootstrap, &cancel).await {
                Ok(b) => (b.server_ip, b.via),
                Err(ProxyError::Cancelled) => {
                    self.settle_cancelled_start_cover(slot.cancel_source(), None, kept_block);
                    return Err(self.cancelled_start());
                }
                Err(e) => {
                    if kept_block {
                        self.release_kept_block();
                    }
                    self.last_error = Some(e.to_string());
                    // No IP: this start engaged no cover. The presence is the probe's read at this moment, logged as
                    // measured.
                    warn!(
                        error = &e as &dyn std::error::Error,
                        ?coverage,
                        cover_presence = ?self.cover_presence(),
                        "could not resolve the server; this start engaged no cover"
                    );
                    return Err(e);
                }
            },
        };

        // `ech_doh` (what ex-ray is TOLD to fetch) and `ech_resolver_permit`
        // (what THIS ATTEMPT would permit it to reach) both read the one resolved
        // plugin's descriptor, so the two cannot drift apart under a future edit
        // to either gate. Every outcome of the pin reaches ex-ray as one URL, so
        // `derive_ech_doh` names the reason in the log.
        let ech_doh = crate::proxy::plugin::derive_ech_doh(plugin.as_ref().map(|p| p.descriptor()), &config.dns, pin);
        #[cfg(test)]
        {
            self.last_ech_doh = ech_doh.as_ref().map(|e| e.url.clone());
        }

        // `ech_doh` is Hole's CANDIDATE — what it would tell ex-ray, before
        // `inject_plugin_directives` runs. That injection rewrites `ech-doh`
        // only for a plugin whose descriptor `takes_hole_directives`, and even
        // then an operator's own `ech-doh` already in `plugin_opts` can win
        // first-wins over Hole's (see `effective_ech_doh`'s doc). The cover
        // must be gated on whether Hole's candidate is the EFFECTIVE value
        // ex-ray actually dials — not on `ech_doh.is_some()` alone — or a
        // plugin that takes no Hole directives, or an operator's own override,
        // would widen the cover for a fetch that provably does not use it. The
        // residual warning below also reads `effective_ech_doh` directly, to
        // name an operator-won address the cover cannot permit either.
        let effective_ech_doh = plugin
            .as_ref()
            .map_or(crate::proxy::plugin::EffectiveEchDoh::None, |p| {
                crate::proxy::plugin::effective_ech_doh(
                    p.descriptor(),
                    config.server.plugin_opts.as_deref(),
                    ech_doh.as_ref(),
                )
            });
        let ech_effective = matches!(effective_ech_doh, crate::proxy::plugin::EffectiveEchDoh::Holes);

        // `ech_doh.resolver`, read directly — not re-derived from `pin` — is
        // the exact address the ECH-config fetch will dial (see `EchDoh`'s
        // doc for why permitting it costs no new trust regardless of
        // `PinSource`). Gated on `ech_effective`, not `ech_doh.is_some()`.
        let ech_resolver_permit = ech_effective.then_some(ech_doh.as_ref()).flatten().map(|e| e.resolver);
        debug!(
            ?ech_resolver_permit,
            ?pin,
            ech_effective,
            "failclosed cover resolver permit"
        );

        // A corrupt or absent lockdown-state file resolves to NOT STANDING — the
        // fail-SAFE direction (we engage, blocking not leaking).
        let lockdown_on = self.standing_cover_expected();

        match coverage.plan(lockdown_on) {
            CoverPlan::Engage { unblock_snapshot } => {
                self.engage_transient_cover(
                    config.server.server.expose(),
                    server_ip,
                    pin,
                    ech_resolver_permit,
                    &effective_ech_doh,
                    unblock_snapshot,
                );
            }
            CoverPlan::HandToLockdown => {
                // Covered retry after the user enabled lockdown mid-blocked-state:
                // release the held cover. Unless an adopted standing cover already holds the host, it is uncovered
                // from here until the standing cover engages after the plugin chain and `routing.install`; a start
                // that fails first never engages it, so the window lasts as long as the starts fail
                // (open, bindreams/hole#1206).
                if self.release_held_cover() {
                    warn!(
                        "covered retry with lockdown newly enabled: releasing the held cover; unless an adopted standing \
                         cover holds the host it is uncovered until the standing lockdown cover engages, which a \
                         failing start never reaches"
                    );
                }
            }
            CoverPlan::FailOpen => {
                // Manual (uncovered) connect or reload-while-blocked: fail-open by
                // design. Releasing the held cover opens egress — logged so the fail-open
                // has a visible disposition, never a silent drop.
                if self.release_held_cover() {
                    warn!("uncovered start while blocked: releasing the held cover (host fail-open by design)");
                }
            }
        }
        // Whether THIS attempt still holds a transient cover after the
        // release/reuse decisions above — read once here so `start_inner`
        // (which can never observe `Posture::Session`, only `Idle`/
        // `PendingStart`) gets an explicit bool instead of recomputing it
        // from session state. A lock-free read: a stale `true` (an Unblock took
        // the cover meanwhile) only skips the reachability probe.
        let transient_pending = self.posture.pending().is_some();

        // The ECH-resolver stall is a disclosed residual (docs/contributing/architecture/kill-switch.md,
        // "The transient cover"), gated on `effective_ech_doh`, the value that will
        // ACTUALLY reach ex-ray: `Holes` still stalls only if a repair's
        // restore left the LIVE held permit different from what this
        // attempt needs (`live_permit != ech_resolver_permit`); `Operators(url)`
        // always stalls, since the cover never permits an operator-chosen
        // address; `None` never stalls (no fetch is attempted) but a
        // repair's restore can still leave the LIVE permit WIDER than this
        // attempt needs — the opposite residual direction, a kill-switch
        // widening rather than a stall risk.
        if let Some(live_permit) = self.posture.pending().map(|b| b.resolver_permit) {
            match &effective_ech_doh {
                crate::proxy::plugin::EffectiveEchDoh::None => {
                    if live_permit.is_some() {
                        warn!(
                            ?pin,
                            ?live_permit,
                            "covered start: the fail-closed cover still permits a resolver address this \
                             attempt does not need (a repair's restore left it stale); the kill switch is \
                             wider than the current config requires"
                        );
                    }
                }
                crate::proxy::plugin::EffectiveEchDoh::Holes => {
                    if live_permit != ech_resolver_permit {
                        warn!(
                            ?pin,
                            ech_doh_url = ?ech_doh.as_ref().map(|e| &e.url),
                            ?live_permit,
                            ?ech_resolver_permit,
                            "covered start: the ECH-config fetch will dial a resolver the fail-closed cover \
                             does not permit (a repair's restore left it stale); it may stall to ex-ray's \
                             client timeout"
                        );
                    }
                }
                crate::proxy::plugin::EffectiveEchDoh::Operators(url) => {
                    warn!(
                        operator_ech_doh = %url,
                        "covered start: the plugin's own ech-doh overrides Hole's and dials a resolver the \
                         fail-closed cover does not permit; it may stall to ex-ray's client timeout"
                    );
                }
            }
        }

        // A start whose device was lost runs again, with no cap: each run is a whole start, and `cancel` ends it.
        let result: Result<RunningState<P, R, D>, ProxyError> = loop {
            debug!("awaiting start_inner");
            let outcome = Self::start_inner(
                &self.proxy,
                &self.routing,
                &self.dns,
                &*self.tunnel,
                config,
                server_ip,
                ech_doh.clone(),
                transient_pending,
                lockdown_on,
                plugin.clone(),
                cancel.clone(),
            )
            .await;
            match outcome {
                StartInnerOutcome::Started(state) => break Ok(*state),
                StartInnerOutcome::Cancelled { standing_cover } => {
                    self.settle_cancelled_start_cover(slot.cancel_source(), standing_cover, kept_block);
                    break Err(ProxyError::Cancelled);
                }
                StartInnerOutcome::Failed(e) => {
                    // A failed start leaves no block it installed (T6), a lost run's included.
                    if kept_block {
                        self.release_kept_block();
                    }
                    break Err(e);
                }
                StartInnerOutcome::TunnelLost { standing_cover } => {
                    warn!("the TUN device was lost during the start; starting again");
                    let installed = standing_cover.is_some();
                    let disposition =
                        self.settle_cover_with(SessionEvent::TunnelLost, standing_cover, |_| toward.clone());
                    kept_block |= installed && disposition.keeps_the_cover();
                }
            }
        };

        // Commit (or record the error) in the outer function, so the
        // only path that commits a session via `Posture::commit_session` is
        // strictly after start_inner has completed successfully.
        match result {
            Ok(state) => {
                // Tunnel is up: release the block-until-connected cover (drop →
                // disengage; already None when lockdown subsumed it — the standing
                // lockdown cover holds instead).
                drop(self.posture.take_pending());
                self.udp_proxy_available = state.udp_proxy_available;
                self.ipv6_bypass_available = state.ipv6_bypass_available;
                let udp_proxy_available = self.udp_proxy_available;
                let ipv6_bypass_available = self.ipv6_bypass_available;
                self.committed = SessionId(self.committed.0 + 1);
                let watch = SessionWatch {
                    id: self.committed,
                    proxy: state.session.proxy.ended(),
                    chain: state.session.plugin_chain().map(|c| c.ended()),
                    engine: state.session.dispatcher.as_ref().map(|d| d.ended()),
                };
                self.posture.commit_session(state);
                self.watches.send_replace(Some(watch));
                self.active_config = Some(config.clone());
                self.last_error = None;
                let diag = ProxyStartedDiag {
                    server: token_for(&config.server.id),
                    server_kind: server_kind(config.server.server.expose()),
                    server_family: Some(ip_family(server_ip)),
                    server_scope: Some(ip_scope(server_ip)),
                    server_port: config.server.server_port,
                    local_port: config.local_port,
                    tunnel_mode: tunnel_mode_label(&config.tunnel_mode),
                    udp_proxy_available,
                    ipv6_bypass_available,
                };
                info!(started = %dump!(&diag), "proxy started");
                Ok(())
            }
            Err(ProxyError::Cancelled) => Err(self.cancelled_start()),
            Err(e) => {
                // Covered start failed: RETAIN the held cover (the posture keeps
                // it as `PendingStart`, so its Drop does NOT run) — the host stays
                // blocked, not leaked, until a later successful start, a user
                // stop/cancel, or a bridge restart. A retry reuses this single held
                // guard and its resolved IP.
                self.last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    /// Engage the transient block-until-connected cover for a covered start whose lockdown intent is off: one
    /// section under the cover lock, so the held cover this decides over cannot be taken, and no Unblock can run,
    /// between the read and the install. Never `.await`s.
    ///
    /// A held cover's `resolver_permit` is fixed at engage time; this re-engages whenever this attempt's fresh
    /// derivation DIFFERS from what the held cover already has. A narrowing to `None` (the plugin was removed, or
    /// `effective_ech_doh` no longer resolves to `Holes`) drifts too: a wider-than-needed permit is a real
    /// widening of the kill switch (the resolver permit carries no App-ID/process scoping on either platform, so
    /// every process on the host has it), not a correction with no benefit. `repair_fallback` captures what is
    /// given up: `Some((old_permit, original_pin))` means a good cover existed a moment ago, so a failed fresh
    /// engage restores it instead of leaving the host uncovered. `original_pin` is the held cover's `pin`, not
    /// this attempt's locally revalidated one: `revalidate` only ever downgrades (`Answered` ->
    /// `ResolverDeselected`), so persisting a downgraded value would make that loss permanent even once the
    /// original resolver returns to `dns.servers`.
    ///
    /// A retry whose desired permit still matches a value a PRIOR repair proved unreachable repairs again like any
    /// other drift: the corrected engage's failure could be transient, and there is no principled way to tell
    /// "will fail again" from "would now succeed" without trying.
    ///
    /// The transient cover is a global singleton, so a second is never constructed over the same objects. An
    /// engage failure proceeds UNCOVERED (aborting would leave the user unconnected AND unprotected), surfaced via
    /// `last_error`, unless this was a repair: then the compensating engage of the OLD permit is attempted first,
    /// and it takes BOTH engages failing to lose the cover. A held cover a release took (`is_current` false) is not
    /// reused: the start engages fresh.
    fn engage_transient_cover(
        &mut self,
        host: &str,
        server_ip: IpAddr,
        pin: crate::dns::ech::PinSource,
        ech_resolver_permit: Option<IpAddr>,
        effective_ech_doh: &crate::proxy::plugin::EffectiveEchDoh,
        unblock_snapshot: u64,
    ) {
        let routing = Arc::clone(&self.routing);
        let lock = routing.lock_covers();

        // The tray's Unblock holds this lock through its release and bumps the counter before it lets go, so a
        // count that moved since the snapshot is an Unblock that ran during this start. The lockdown intent reads
        // the same before and after it (`Off` is "no standing cover", as is never armed), so only the counter can
        // tell. The user released the cover this start was about to engage: it installs none and proceeds
        // uncovered, as an uncovered start does. A repair's restore engage is in this same section.
        if self.unblock_generation.load(std::sync::atomic::Ordering::SeqCst) != unblock_snapshot {
            info!("an Unblock ran since this covered start began: no transient cover is engaged");
            return;
        }

        let repair_fallback: Option<(Option<IpAddr>, crate::dns::ech::PinSource)> = self
            .posture
            .pending()
            .filter(|b| b.host == host && b.resolver_permit != ech_resolver_permit)
            .map(|b| (b.resolver_permit, b.pin));
        if repair_fallback.is_some() {
            // On macOS the release reloads `/etc/pf.conf`, so the host is open until the re-engage below. Re-engaging
            // over the live cover instead is open, bindreams/hole#758.
            if let Some(held) = self.posture.take_pending() {
                held.cover.release(&lock);
            }
            warn!(
                "covered retry: this attempt's resolver permit differs from the held cover's; \
                 releasing it so a fresh engage can correct it — egress is briefly OPEN until \
                 the corrected (or, on failure, the restored) cover re-engages below"
            );
        }
        if self.posture.pending().is_some() {
            return;
        }

        // A repair's corrected engage carries forward the ORIGINAL cover's `pin`; a fresh engage has no prior
        // cover to preserve, so `pin` (fresh from resolve, or a first same-host reuse) is correct as-is.
        let engaged_pin = repair_fallback.map_or(pin, |(_, original_pin)| original_pin);
        match routing.install_failclosed_cover(&lock, server_ip, ech_resolver_permit) {
            Ok(cover) => {
                self.posture.hold_pending(BlockedStart {
                    cover,
                    host: host.to_string(),
                    server_ip,
                    pin: engaged_pin,
                    resolver_permit: ech_resolver_permit,
                });
            }
            Err(e) => {
                let Some((old_permit, original_pin)) = repair_fallback else {
                    warn!(
                        error = &e as &dyn std::error::Error,
                        "failed to engage fail-closed cover on covered start; host NOT blocked, proceeding open"
                    );
                    self.last_error = Some(e.to_string());
                    return;
                };
                match routing.install_failclosed_cover(&lock, server_ip, old_permit) {
                    Ok(cover) => {
                        self.posture.hold_pending(BlockedStart {
                            cover,
                            host: host.to_string(),
                            server_ip,
                            pin: original_pin,
                            resolver_permit: old_permit,
                        });
                        // The restored permit is stale either way, but which direction it's stale in depends on
                        // whether the fetch this attempt needs an ECH resolver at all: widening repairs
                        // (`Holes`) restore something narrower than needed, so the fetch may stall; narrowing
                        // repairs (`None`/`Operators`, no fetch this cover permits anyway) instead restore
                        // something WIDER than needed — a live kill-switch permit for an address nothing dials,
                        // not a stall risk.
                        if matches!(effective_ech_doh, crate::proxy::plugin::EffectiveEchDoh::Holes) {
                            warn!(
                                error = &e as &dyn std::error::Error,
                                "failed to engage the corrected fail-closed cover; restored the \
                                 PREVIOUS permit instead of leaving the host open — ex-ray's ECH \
                                 fetch may still stall against the now-stale permit"
                            );
                        } else {
                            warn!(
                                error = &e as &dyn std::error::Error,
                                ?old_permit,
                                "failed to engage the corrected fail-closed cover; restored the \
                                 PREVIOUS permit instead of leaving the host open — the fail-closed \
                                 cover still permits a resolver address this attempt no longer needs"
                            );
                        }
                        self.last_error = Some(e.to_string());
                    }
                    Err(e2) => {
                        warn!(
                            error = &e as &dyn std::error::Error,
                            restore_error = &e2 as &dyn std::error::Error,
                            "failed to engage BOTH the corrected and the previous fail-closed \
                             cover; host NOT blocked, proceeding open"
                        );
                        self.last_error = Some(e.to_string());
                    }
                }
            }
        }
    }

    /// [`Posture::release_pending`] under a cover lock taken here. The section has no `.await`: the lock is `!Send`.
    /// A start with no held cover never takes the lock, so an Unblock holding it cannot make that start wait.
    #[must_use]
    fn release_held_cover(&mut self) -> bool {
        if !matches!(self.posture, Posture::PendingStart(_)) {
            return false;
        }
        let lock = self.routing.lock_covers();
        self.posture.release_pending(&lock)
    }

    /// The one exit of a cancelled start, early or late: the user, or the start's own token, cancelled it, so the
    /// held cover is dropped. A cancel records no `last_error`.
    fn cancelled_start(&mut self) -> ProxyError {
        drop(self.posture.take_pending());
        info!("proxy start cancelled");
        ProxyError::Cancelled
    }

    /// Resolve the proxy server's hostname to an IP over PRIVATE DoH using the
    /// configured `dns.servers` — never the OS resolver — for EVERY start,
    /// independent of `dns.enabled`. Fail-closed unless `dns.allow_insecure_bootstrap`.
    /// The hostname stays the SNI name; only the route + plugin handoff use the IP.
    /// Host logged here, not in the error, so the PII-free toast omits it.
    async fn resolve_server_ip(
        config: &ProxyConfig,
        bootstrap: &crate::dns::bootstrap::BootstrapResolver,
        cancel: &CancellationToken,
    ) -> Result<crate::dns::bootstrap::Bootstrapped, ProxyError> {
        if cancel.is_cancelled() {
            return Err(ProxyError::Cancelled);
        }
        let res = bootstrap.resolve(&config.server, &config.dns).await;
        Ok(res.inspect_err(|e| {
            warn!(
                server = %token_for(&config.server.id),
                server_kind = server_kind(config.server.server.expose()),
                error = e as &dyn std::error::Error,
                "DoH bootstrap resolution failed"
            )
        })?)
    }

    /// Produce a [`RunningState`] without touching `self`.
    ///
    /// Every resource a phase acquires goes into one [`Session`] the moment it exists, so the `?` exits of
    /// [`Self::acquire`] need no unwinding of their own: on any `Err` this runs `Session::teardown`, the same
    /// release `stop` runs, before returning the error. A failed start drops its standing cover; a cancelled one, or one
    /// whose device was lost, hands it back for the caller to settle.
    /// The teardown observes no cancel token, so a cancel that arrives during it cannot cut it short.
    ///
    /// Each long-running phase observes `cancel`; [`Self::acquire`] says how, and which phases are checked only at
    /// their boundary.
    // DI params (the proxy/routing/dns seams + config + cancel + the
    // test-querier seam); bundling into a struct adds more noise than the warning.
    #[allow(clippy::too_many_arguments)]
    async fn start_inner(
        proxy: &P,
        routing: &R,
        dns: &D,
        tunnel: &dyn Tunnel,
        config: &ProxyConfig,
        server_ip: IpAddr,
        ech_doh: Option<crate::dns::ech::EchDoh>,
        // Whether THIS attempt still holds a transient (block-until-connected)
        // cover, snapshotted by the caller before this call — `start_inner`
        // can only ever be reached with `Posture::Idle` or `PendingStart`
        // (never `Session`), so this bool is the whole of what the outer
        // posture can tell phase 4's reachability-probe gate below.
        transient_pending: bool,
        // `ProxyManager::standing_cover_expected`, derived ONCE by the caller
        // (which also used it to decide whether to engage the transient cover),
        // so this start cannot answer the question two ways.
        standing_cover_expected: bool,
        // The bundled plugin the caller resolved before any start work, if the
        // config names one.
        plugin: Option<crate::proxy::BundledPlugin>,
        cancel: CancellationToken,
    ) -> StartInnerOutcome<P, R, D> {
        debug!("start_inner entered");
        let mut session = Session::empty();
        let acquired = Self::acquire(
            &mut session,
            proxy,
            routing,
            dns,
            tunnel,
            config,
            server_ip,
            ech_doh,
            transient_pending,
            standing_cover_expected,
            plugin,
            cancel,
        )
        .await;
        // A device deleted while the open held it is the open's own error. Past the open, the engine's end is read
        // after the last phase; an end that arrives later wakes the supervisor. A cancel outranks both: the user asked
        // for the start to end.
        let lost =
            matches!(acquired, Err(ProxyError::DeviceLost(_))) || session.dispatcher.as_ref().is_some_and(tunnel_lost);
        let ending = match acquired {
            Err(ProxyError::Cancelled) => StartEnding::Cancelled,
            Ok(_) if lost => StartEnding::TunnelLost,
            Err(error) if lost => {
                warn!(
                    error = &error as &dyn std::error::Error,
                    "a start phase failed after the TUN device was lost"
                );
                StartEnding::TunnelLost
            }
            Ok(meta) => return StartInnerOutcome::Started(Box::new(RunningState::new(session.commit(), meta))),
            Err(error) => StartEnding::Failed(error),
        };
        let torn = session.teardown(&mut |_| {}).await;
        // The start's own outcome is what returns; a proxy that also failed to stop is logged, never masked.
        if let Err(stop_err) = torn.proxy {
            warn!(
                error = &stop_err as &dyn std::error::Error,
                "proxy did not stop cleanly while releasing a failed start"
            );
        }
        match ending {
            StartEnding::Failed(error) => {
                Self::release_failed_start_cover(routing, torn.standing_cover);
                StartInnerOutcome::Failed(error)
            }
            StartEnding::Cancelled => StartInnerOutcome::Cancelled {
                standing_cover: torn.standing_cover,
            },
            StartEnding::TunnelLost => StartInnerOutcome::TunnelLost {
                standing_cover: torn.standing_cover,
            },
        }
    }

    /// A cancelled start's standing cover, and the block a lost run of it kept (`kept_block`), by who cancelled it:
    /// released for the user's Cancel, as a failed start's is; kept for a stop, whose own event then settles it
    /// ([`Self::stop_with_progress`]).
    fn settle_cancelled_start_cover(&mut self, source: CancelSource, cover: Option<R::Cover>, kept_block: bool) {
        match source.standing_cover() {
            CoverDisposition::ReleaseNow => {
                Self::release_failed_start_cover(&self.routing, cover);
                if kept_block {
                    self.release_kept_block();
                }
            }
            CoverDisposition::KeepEngaged => {
                if let Some(cover) = cover {
                    cover.disarm();
                }
            }
        }
    }

    /// Release the block a lost run of this start installed and kept. Its guard is disarmed, so the release is the
    /// confirmable sweep a teardown's release uses.
    fn release_kept_block(&mut self) {
        let routing = Arc::clone(&self.routing);
        let lock = routing.lock_covers();
        self.apply_cover_disposition(&lock, CoverDisposition::ReleaseNow, None);
    }

    /// A failed start's standing cover is released, never kept: one section under the cover lock, like every other
    /// release of it. Never `.await`s.
    fn release_failed_start_cover(routing: &R, cover: Option<R::Cover>) {
        let Some(cover) = cover else { return };
        let lock = routing.lock_covers();
        cover.release(&lock);
    }

    /// The phases of a start, each acquisition recorded in `session` the moment it exists, the proxy included. A
    /// `?` anywhere here leaves what was acquired in the session for [`Session::teardown`].
    ///
    /// Each long-running phase observes the supplied `cancel` token and returns `Err(ProxyError::Cancelled)`
    /// cooperatively. Two phases differ:
    /// - **Phase 2 (proxy.start)** is dropped, not awaited, on cancel. That is sound because a `Proxy` owns no async
    ///   cleanup obligation on an in-flight start.
    /// - **Phase 6 (routing.install)** is synchronous and checked at its boundary only: the netsh/route shell-outs
    ///   cannot be interrupted from this process. The recovery-state-before-mutation ordering is
    ///   [`tun_engine::routing::SystemRouting::install`]'s contract.
    ///
    /// Phase 5 (`Dispatcher::new`) is raced on `spawn_blocking` because its device build waits for the TUN
    /// interface's IPv6 half, and on a covered start a cancel it could not observe would extend the fail-closed
    /// window; on cancel the blocking task finishes and drops its own `Device`.
    // DI params (the proxy/routing/dns seams + config + cancel + the
    // test-querier seam); bundling into a struct adds more noise than the warning.
    #[allow(clippy::too_many_arguments)]
    async fn acquire(
        session: &mut Session<R, D, Option<P::Running>>,
        proxy: &P,
        routing: &R,
        dns: &D,
        tunnel: &dyn Tunnel,
        config: &ProxyConfig,
        server_ip: IpAddr,
        ech_doh: Option<crate::dns::ech::EchDoh>,
        transient_pending: bool,
        standing_cover_expected: bool,
        plugin: Option<crate::proxy::BundledPlugin>,
        cancel: CancellationToken,
    ) -> Result<RunMeta, ProxyError> {
        let cancel = &cancel;
        let plugin = plugin.as_ref();
        // Before any exit: a start that fails anywhere, even cancelled before its first phase, reaps what a
        // configured plugin may have recorded.
        if plugin.is_some() {
            session.expect_plugins(routing.state_dir().to_path_buf());
        }

        // Pre-flight: short-circuit a pre-cancelled token before any work.
        if cancel.is_cancelled() {
            return Err(ProxyError::Cancelled);
        }

        // `server_ip` is resolved by the caller (`start_cancellable`) via private
        // DoH BEFORE this fn, so the fail-closed cover can be owned in the outer
        // scope — un-leakable by construction: `start_inner`'s many `?` exits
        // cannot drop a cover they never hold.
        let server_host = crate::dns::bootstrap::handoff_host(server_ip);

        // Phase 1: start plugin chain via Garter if a plugin is configured.
        // `start_plugin_chain` threads `cancel` through to its readiness
        // wait + bind_ephemeral retries.
        if let Some(plugin) = plugin {
            let chain = crate::proxy::plugin::start_plugin_chain(
                plugin,
                config.server.plugin_opts.as_deref(),
                &server_host,
                config.server.server_port,
                Some(routing.state_dir()),
                routing.owner(),
                config.diagnostic_plugin_tap,
                cancel,
                ech_doh.as_ref(),
            )
            .await?;
            session.hold_plugin_chain(chain);
        }

        // Cancel observed between phases — required because a
        // pre-cancelled token can slip past `start_plugin_chain` when
        // there is no plugin configured (the `if let` branch above is
        // skipped entirely).
        if cancel.is_cancelled() {
            return Err(ProxyError::Cancelled);
        }

        // UDP availability: when a plugin chain is running, use the
        // transports it reported via sitrep; with no plugin the raw SOCKS5
        // path carries UDP, so default to available. Computed once here (in
        // scope for both the SocksOnly and Full branches below) so all
        // three start sites read the same live value.
        let udp_proxy_available = udp_available_from_chain(session.plugin_chain().map(|c| c.transports()));

        // Build shadowsocks config. When a plugin chain is running,
        // point ss-service at the chain's local port.
        //
        // Pure-VPN starts (Full mode, no user-facing listeners)
        // cannot build the config yet — the internal SOCKS5 port is
        // allocated by bind_ephemeral in phase 2 — so run the same
        // typed validation now to keep rejects fast and typed, before
        // any Full-mode preamble work.
        let plugin_local = session.plugin_chain().map(|c| c.local_addr());
        let pure_vpn = matches!(config.tunnel_mode, TunnelMode::Full) && !config.proxy_socks5;
        let ss_config = if pure_vpn {
            crate::proxy::validate_proxy_config(config)?;
            None
        } else {
            Some(build_ss_config(config, plugin_local, server_ip, None)?)
        };

        // SocksOnly mode: skip everything routing-related (wintun preload,
        // DNS resolution, gateway detection, route installation). Just start
        // the proxy tunnel — `build_ss_config` has already omitted the TUN
        // local instance, so `shadowsocks-service::local::Server::new` will
        // only bind the SOCKS5 listener.
        if matches!(config.tunnel_mode, TunnelMode::SocksOnly) {
            let ss_config = ss_config.expect("SocksOnly start always has a prebuilt ss_config");
            debug!(local_count = ss_config.local.len(), "calling proxy.start");
            // Phase 2 (SocksOnly): race proxy.start against cancel.
            let running_proxy = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(ProxyError::Cancelled),
                r = proxy.start(ss_config) => r?,
            };
            session.proxy = Some(running_proxy);
            debug!("proxy.start returned Ok");

            // Harness-only (HOLE_BRIDGE_SELF_TEST): connect to our own SOCKS5
            // port from inside the bridge to distinguish a broken cross-process
            // loopback from a broken/never-opened listener. Compare with the
            // test process's external connect outcome:
            //   self-OK + ext-OK            → no bug
            //   self-OK + ext-WSAETIMEDOUT  → cross-process loopback broken
            //   self-WSAETIMEDOUT           → listener broken
            //   self-ECONNREFUSED           → listener never opened
            // No pre-sleep: Server::new().await has already done bind+listen
            // so the kernel queues SYNs into the backlog regardless of whether
            // user-space accept() has been called. Any failure IS the signal.
            if std::env::var_os("HOLE_BRIDGE_SELF_TEST").is_some() {
                let port = config.local_port;
                tokio::spawn(async move {
                    let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
                    let started = std::time::Instant::now();
                    match tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::TcpStream::connect(addr))
                        .await
                    {
                        Ok(Ok(_stream)) => info!(
                            port,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "in-bridge self-test connect OK"
                        ),
                        Ok(Err(e)) => error!(
                            port,
                            error = &e as &dyn std::error::Error,
                            os_code = ?e.raw_os_error(),
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "in-bridge self-test connect failed"
                        ),
                        Err(_) => error!(port, "in-bridge self-test connect timed out after 5s"),
                    }
                });
            }

            return Ok(RunMeta {
                udp_proxy_available,
                ipv6_bypass_available: false,
            });
        }

        // Full mode: pre-load wintun.dll explicitly so we can give a
        // descriptive error if it's missing. See tun_engine::device::wintun.
        #[cfg(target_os = "windows")]
        tun_engine::device::wintun::ensure_loaded()?;

        // Query the OS default gateway via the routing provider.
        let gw_info = routing.default_gateway(server_ip)?;

        // Compile filter rules.
        let ruleset = crate::filter::rules::RuleSet::from_user_rules(&config.filters);

        // CRITICAL ORDERING (phases 3..=7 below): the forwarder self-test gate (4) runs before any
        // system state (routes, system DNS, TUN adapter) is mutated, so a failing gate leaves nothing to
        // undo beyond the proxy and plugin chain the session teardown releases. Reordering
        // re-introduces a dead-tunnel DNS hijack with the GUI reporting "Running".
        // `start_blocks_on_forwarder_self_test_failure` pins that `routing.install` is not called when
        // the gate fails.

        // Phase 2 (Full mode): start the SS SOCKS5 proxy, racing the
        // start future against cancel.
        //
        // The TUN data plane rides the user-facing SOCKS5 listener when
        // it is enabled. On a pure-VPN start (no user-facing listeners)
        // the internal SOCKS5 instance binds an ephemeral loopback
        // port instead, so nothing is bound on the user-configured
        // ports. TCP+UDP: the SOCKS5 instance is always TcpAndUdp.
        let socks5_port = if let Some(ss_config) = ss_config {
            let running = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(ProxyError::Cancelled),
                r = proxy.start(ss_config) => r?,
            };
            session.proxy = Some(running);
            config.local_port
        } else {
            let bind = port_alloc::bind_ephemeral(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port_alloc::Protocols::TCP | port_alloc::Protocols::UDP,
                |port| async move {
                    let ss_config = build_ss_config(config, plugin_local, server_ip, Some(port))
                        .map_err(proxy_start_err_to_io_err)?;
                    proxy.start(ss_config).await.map_err(proxy_start_err_to_io_err)
                },
            );
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(ProxyError::Cancelled),
                r = bind => match r {
                    Ok((port, running)) => {
                        session.proxy = Some(running);
                        port
                    }
                    Err(_) if cancel.is_cancelled() => return Err(ProxyError::Cancelled),
                    Err(e) => return Err(ProxyError::Runtime(e)),
                },
            }
        };

        Self::bring_up_tunnel(
            session,
            routing,
            dns,
            tunnel,
            config,
            server_ip,
            transient_pending,
            standing_cover_expected,
            plugin,
            TunnelPlan {
                socks5_port,
                gw_info,
                ruleset,
                udp_proxy_available,
            },
            cancel,
        )
        .await
    }

    /// The phases after the proxy runs: the DNS forwarder and its gate, the dispatcher, routes, the standing cover and
    /// system DNS.
    #[allow(clippy::too_many_arguments)] // DI params, as for `acquire`.
    async fn bring_up_tunnel(
        session: &mut Session<R, D, Option<P::Running>>,
        routing: &R,
        dns: &D,
        tunnel: &dyn Tunnel,
        config: &ProxyConfig,
        server_ip: IpAddr,
        transient_pending: bool,
        standing_cover_expected: bool,
        plugin: Option<&crate::proxy::BundledPlugin>,
        plan: TunnelPlan,
        cancel: &CancellationToken,
    ) -> Result<RunMeta, ProxyError> {
        let TunnelPlan {
            socks5_port,
            gw_info,
            ruleset,
            udp_proxy_available,
        } = plan;

        // Phase 3: build the in-TUN DNS endpoint + forwarder. Err on the
        // degenerate `dns.enabled && servers.is_empty()` config. Returns the
        // forwarder Arc so the gate can drive it without re-plumbing. The
        // outer `tokio::select!` re-emits Cancelled canonically.
        let (local_dns_endpoint, forwarder) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProxyError::Cancelled),
            r = build_local_dns(&config.dns, socks5_port, gw_info.ipv6_available, cancel.clone()) => r?,
        };

        // Phase 4: blocking forwarder self-test gate. Runs synchronously
        // BEFORE Dispatcher::new / routing.install / Dns::apply.
        // On Err, the session's teardown stops the proxy and the plugin chain.
        // System state is untouched. `run_forwarder_self_test`
        // observes cancel cooperatively: its one walk races cancel in a
        // biased `select!`, checked before every poll of the walk.
        if let Some(fwd) = forwarder.as_ref() {
            // Race an out-of-band reachability probe against the self-test so it
            // adds NO latency. Skip it under an active fail-closed cover — this
            // start's engaged transient cover, a pre-existing/adopted standing
            // one THIS PROCESS never released (measured, not recalled from
            // session state — a standing cover from a crashed prior run is
            // `Idle` here but still live on the host), or one this bridge is
            // ABOUT to install (`standing_cover_expected`, since routing.install
            // for the standing cover runs after this gate) — because Hole's
            // OWN cover would classify the probe's egress as blocked and
            // mis-report it as censorship; keep the original self-test reason
            // instead.
            let cover = routing.lockdown_cover_presence();
            let cover_active = suppresses_reachability_probe(cover, transient_pending, standing_cover_expected);
            let probe = (!cover_active).then(|| {
                // The DoH-resolved IP, never the proxy domain: the reachability
                // probe must not OS-resolve the hostname (that would reopen the
                // DNS leak this feature closes).
                let host = server_ip.to_string();
                let token = token_for(&config.server.id);
                let port = config.server.server_port;
                let has_plugin = plugin.is_some();
                let opts = config.server.plugin_opts.clone();
                let pc = cancel.child_token();
                // Hold a clone to wind the probe down cooperatively on the paths
                // that don't await its verdict.
                let stop = pc.clone();
                let handle = tokio::spawn(async move {
                    crate::reachability::probe_server_reachability(
                        &host,
                        port,
                        &token,
                        has_plugin,
                        opts.as_deref(),
                        &pc,
                    )
                    .await
                });
                (handle, stop)
            });

            let outcome = run_forwarder_self_test(
                std::sync::Arc::clone(fwd),
                config.dns.servers.clone(),
                config.diagnostic_plugin_tap,
                cancel.clone(),
            )
            .await;
            match outcome {
                // Self-test passed: cancel the probe token.
                SelfTestOutcome::Ok { .. } => {
                    if let Some((_, stop)) = probe {
                        stop.cancel();
                    }
                }
                // The user asked for the cancel; stop the probe and propagate.
                SelfTestOutcome::Cancelled => {
                    if let Some((_, stop)) = probe {
                        stop.cancel();
                    }
                    return Err(ProxyError::Cancelled);
                }
                // The forwarder failed: await the concurrent probe's verdict and
                // reclassify the error. It ran in parallel, so the wait is at most
                // the probe's remaining budget, not its full duration on top.
                // `elapsed_ms` rides in the outcome, measured by the self-test
                // itself, so the duration in the user's sentence can never grow
                // to include this wait.
                SelfTestOutcome::Failed {
                    attempts,
                    elapsed_ms,
                    reason,
                } => {
                    let verdict = match probe {
                        Some((handle, _stop)) => match handle.await {
                            Ok(v) => Some(v),
                            // The probe's verdict outranks the self-test's own
                            // reading, so losing it degrades the report — WARN,
                            // or the downgrade is invisible at the default level.
                            Err(e) => {
                                warn!(
                                    error = &e as &dyn std::error::Error,
                                    "reachability probe task did not complete; its verdict is unavailable"
                                );
                                None
                            }
                        },
                        None => None,
                    };
                    // A cancel that fired during the gate makes the probe return
                    // Inconclusive; surface it as Cancelled, not a server toast.
                    if cancel.is_cancelled() {
                        return Err(ProxyError::Cancelled);
                    }
                    // Checked against the pre-verdict `reason` AND `verdict`
                    // directly (not against the FINAL `ProxyError`): once
                    // `InconclusiveTransport` and `Other` both collapse into
                    // `ForwarderSelfTestFailed`, that value alone can no
                    // longer tell them apart — see `implicates_plugin_transport`'s doc.
                    if implicates_plugin_transport(&reason, verdict) {
                        report_plugin_output(session.plugin_chain().map(|c| &**c.log()));
                    }
                    return Err(self_test_error_for(verdict, attempts, elapsed_ms, reason));
                }
            }
        }

        // Phase 5: cancel checkpoint before the tunnel opens, which then
        // observes the token cooperatively while the device is built.
        if cancel.is_cancelled() {
            return Err(ProxyError::Cancelled);
        }
        // Start the dispatcher (owns TUN device + smoltcp).
        let spec = TunnelSpec {
            local_port: socks5_port,
            iface_index: gw_info.interface_index,
            ipv6_available: gw_info.ipv6_available,
            plugin_name: plugin.as_ref().map(|p| p.descriptor().name.to_string()),
            plugin_supports_udp: udp_proxy_available,
            rules: ruleset,
            local_dns_endpoint,
        };
        let Some(dispatcher) = tunnel.open(spec, cancel).await? else {
            return Err(ProxyError::Cancelled);
        };
        let dispatcher = session.dispatcher.insert(dispatcher);

        // The identity of the TUN device this start opened: the concrete OS object, never a name
        // lookup (a name can resolve to someone else's adapter). Threaded to `routing.install`, `Dns::apply`
        // and the standing lockdown cover (`install_standing_cover`, which hands it to `install_lockdown`).
        let tun_identity = dispatcher.identity().clone();

        // The TUN's IPv6 verdict, read from the dispatcher because `Engine::build` has consumed the
        // device. Logged only. The probe of the TUN's own name decides whether the route runner stops at a
        // failed IPv6 split, but `SystemRouting::install` fails the start on any missing planned route, an
        // IPv6 split included (open, bindreams/hole#1299).
        let tun_ipv6 = dispatcher.ipv6_assigned();

        // Phase 6: cancel checkpoint before routing.install (sync; mid-
        // call preemption isn't structurally possible — netsh/route
        // shell-outs are uninterruptible from our process).
        if cancel.is_cancelled() {
            return Err(ProxyError::Cancelled);
        }
        // Install the routes — NOW traffic starts flowing to the TUN.
        let splits = session.hold_routes(routing.install(&tun_identity, server_ip, &gw_info))?;
        // The families `splits` itself confirmed landed; see `RoutesInstalled::routed_families`.
        let routed = splits.routed_families();
        info!(
            ?tun_ipv6,
            ipv6_upstream = gw_info.ipv6_available,
            "TUN routes installed"
        );

        // Process image paths for the standing lockdown cover's own
        // App-ID permit (`routing.install_lockdown` below) — see
        // `lockdown_app_ids`'s doc. The plugin's comes off the running chain, so
        // the permit names the file that ran.
        let app_ids = lockdown_app_ids(session.plugin_chain());

        // Standing lockdown cover. Engaged only when intent is on; when off this block
        // is a no-op. Engaged AFTER routing.install (TUN exists => LUID resolvable)
        // and BEFORE Dns::apply, so the line is held the moment routes go live.
        // FAIL-FATAL: an engage error under intent-on aborts the start and the
        // session's teardown releases the routes — the opposite of the transient
        // cover's fail-open.
        if standing_cover_expected {
            session.hold_standing_cover(install_standing_cover(routing, server_ip, &tun_identity, &app_ids)?);
        }

        // Phase 7: confine DNS egress to hole-tun and advertise the
        // configured resolver IPs on it, AFTER routes install so the OS
        // "best-route to DNS server" lookup resolves through the TUN.
        // OS UDP/53 to those IPs routes into hole-tun and is intercepted by
        // the in-TUN LocalDnsEndpoint; OS TCP/53 falls through the proxy
        // cascade to the real resolver over the tunnel. (No loopback :53
        // server.) Pass the FULL list, not a v4 filter: `set_servers`
        // advertises both the v4 and v6 families from their own entries (an
        // unconfigured family is left untouched), so a mixed or v6 resolver
        // list is carried end-to-end on both platforms.
        //
        // FAIL-FATAL on every error shape: Hole writes no DNS settings to an adapter it does not own,
        // so the WFP confinement (Windows) is the ONLY thing standing between OS DNS and the LAN
        // resolver; a degraded-but-running session here would be a silent leak on a session the UI
        // reports as connected. `Cancelled` and every other `DnsError` fail the start and the
        // session's teardown releases what it holds.
        if forwarder.is_some() {
            let advertise_ips: Vec<IpAddr> = config.dns.servers.clone();
            session.dns = match dns
                .apply(advertise_ips, routed, tun_identity, server_ip, cancel.clone())
                .await
            {
                Ok(a) => Some(a),
                Err(DnsError::Cancelled) => return Err(ProxyError::Cancelled),
                #[cfg(target_os = "windows")]
                Err(DnsError::Confine(e)) => return Err(ProxyError::DnsConfinementFailed { source: Box::new(e) }),
                Err(DnsError::Io(e)) => return Err(ProxyError::Runtime(e)),
            };
        }

        Ok(RunMeta {
            udp_proxy_available,
            ipv6_bypass_available: gw_info.ipv6_available,
        })
    }

    /// Back-compat shim: a plain stop is a user stop (target moves to `Off`,
    /// which releases the standing cover).
    pub async fn stop(&mut self) -> Result<(), ProxyError> {
        self.stop_with(SessionEvent::UserStopped).await
    }

    /// Stop the proxy in response to `event`. The standing lockdown cover's fate comes from
    /// [`teardown_cover_disposition`], decided against the *persisted* [`Target`](crate::target::Target) `event`
    /// moves it to (see [`persist_session_event`](Self::persist_session_event)), not from `event` itself.
    /// Routes/DNS/proxy/plugin tear down identically regardless of `event`.
    ///
    /// The posture is replaced with `Idle` up front. `Idle` settles the standing cover only; `PendingStart` decides the held
    /// transient cover's fate directly from `event` (a separate mechanism from the standing cover, which
    /// `teardown_cover_disposition` governs); `Session` runs the full teardown.
    pub async fn stop_with(&mut self, event: SessionEvent) -> Result<(), ProxyError> {
        self.stop_with_progress(event, |_| {}).await
    }

    /// [`Self::stop_with`], calling `on_phase` as each teardown step is about to
    /// start, in teardown order. The service reports these to the SCM as
    /// `StopPending` checkpoints, so a wedged step is attributable. A phase is
    /// entered only when its work exists in this session (no dispatcher in
    /// SOCKS-only mode, no plugin chain without a plugin), and always before
    /// that work, never after it.
    pub async fn stop_with_progress(
        &mut self,
        event: SessionEvent,
        on_phase: impl FnMut(StopPhase),
    ) -> Result<(), ProxyError> {
        self.stop_toward(event, target::load, on_phase).await.proxy
    }

    /// The one teardown of [`Self::stop_with_progress`], with the standing cover settled against what `target` reads
    /// (handed the state directory). A stop reads the record, at the settle rather than carried from
    /// `persist_session_event`, since the teardown's phases await in between; a start that replaces a dead session
    /// passes the target it moves toward.
    async fn stop_toward(
        &mut self,
        event: SessionEvent,
        target: impl FnOnce(&std::path::Path) -> Target,
        mut on_phase: impl FnMut(StopPhase),
    ) -> StopOutcome {
        on_phase(StopPhase::PersistTarget);
        self.persist_session_event(event).await;

        match std::mem::replace(&mut self.posture, Posture::Idle) {
            // No session, but a block may be in force: one a start cancelled by this stop kept, one a failed start or
            // restart left, or one this run adopted. The stop's event settles it as a session's teardown would.
            Posture::Idle => {
                on_phase(StopPhase::SettleCover);
                self.settle_cover_with(event, None, target);
                StopOutcome::nothing_kept(Ok(()))
            }
            Posture::PendingStart(b) => {
                // Fate of a block-until-connected cover a failed covered start
                // left engaged. Clear the stale error/death so a
                // Disconnect-from-blocked lands the same clean state a normal
                // stop does.
                on_phase(StopPhase::SettleCover);
                match transient_cover_disposition(event) {
                    CoverDisposition::ReleaseNow => drop(b.cover),
                    CoverDisposition::KeepEngaged => b.cover.disarm(),
                }
                self.last_error = None;
                self.death_reason = None;
                StopOutcome::nothing_kept(Ok(()))
            }
            Posture::Session(state) => {
                // The cover's fate is decided by `cover_step` against the target `event` just moved us to, not by
                // `event` itself.
                let torn = state.into_session().teardown(&mut on_phase).await;
                on_phase(StopPhase::SettleCover);
                let installed = torn.standing_cover.is_some();
                let disposition = self.settle_cover_with(event, torn.standing_cover, target);
                let res = StopOutcome {
                    proxy: torn.proxy,
                    kept_block: installed && disposition.keeps_the_cover(),
                };

                // Snapshot WFP + NDIS post-teardown. Emits warn when wintun-
                // related references remain in either layer. Cheap and
                // log-visible on user machines so bug reports carry the verdict
                // without needing debug mode. Bridge owns the diagnostics
                // module; tun-engine's route guards can't call these.
                #[cfg(target_os = "windows")]
                {
                    crate::diagnostics::wfp::log_snapshot("post-teardown");
                    crate::diagnostics::ndis::log_snapshot("post-teardown");
                }

                // Clear any error from a previous failed start, except on a GaveUp teardown:
                // `check_health` just set last_error/death_reason to explain why THIS session
                // ended, and clearing them here would erase that explanation before the GUI/toast
                // reads it.
                if !event.preserves_death_reason() {
                    self.last_error = None;
                    self.death_reason = None;
                }
                self.active_config = None;
                self.udp_proxy_available = true;
                self.ipv6_bypass_available = true;
                info!("proxy stopped");
                res
            }
        }
    }

    /// Fold `adopted_standing_cover` into the persisted lockdown intent the
    /// same way `lockdown_enabled()`/`standing_cover_expected()` already do.
    /// Boot-time crash recovery (`route_recovery::record_recovery_outcome`)
    /// calls `set_standing_cover_adopted(true)` on a live-cover finding
    /// WITHOUT touching the intent file, so a raw `load_intent()` here would
    /// read `Unset`/`Off` for an adopted-but-unpersisted cover and
    /// `cover_step` would incorrectly release it.
    pub(crate) fn effective_lockdown_intent(&self) -> Intent {
        let intent = lockdown_state::load_intent(self.routing.state_dir());
        if !matches!(intent, Intent::Off) && self.adopted_standing_cover {
            Intent::On
        } else {
            intent
        }
    }

    /// One section under the cover lock that reads the presence, the intent and the target (`target`, handed the
    /// state directory), decides with `cover_step` and acts, so an Unblock cannot land between the decision and the
    /// act. Returns what it decided.
    fn settle_cover_with(
        &mut self,
        event: SessionEvent,
        cover: Option<R::Cover>,
        target: impl FnOnce(&std::path::Path) -> Target,
    ) -> CoverDisposition {
        let routing = Arc::clone(&self.routing);
        let lock = routing.lock_covers();
        let presence = routing.lockdown_cover_presence();
        let intent = self.effective_lockdown_intent();
        let target = target(self.routing.state_dir());
        let disposition = teardown_cover_disposition(event, intent, presence, &target);
        self.apply_cover_disposition(&lock, disposition, cover);
        disposition
    }

    /// Act on a `cover_step` decision against the standing cover guard, under the cover lock.
    ///
    /// `Engage` is unreachable here: by the time a session's teardown runs,
    /// the TUN/routes it would need (`server_ip`, `TunIdentity`, `app_ids`)
    /// are already gone — engaging a fresh cover happens at connect time or
    /// at boot-time reconcile, never mid-teardown (`ipc::handle_lockdown`
    /// turning lockdown on mid-session only persists the intent: `turn_lockdown_on` installs nothing). Treating
    /// it like `Hold` is the safe direction: it never opens the host.
    fn apply_cover_disposition(&mut self, lock: &CoverLock, disposition: CoverDisposition, cover: Option<R::Cover>) {
        match disposition {
            CoverDisposition::ReleaseNow => {
                // The guard's own Drop can only WARN on a genuine OS failure
                // — Drop cannot return a value, and silence there is
                // indistinguishable from a clean release (see
                // `failclosed::Cover`'s Drop doc). Release via the fallible,
                // confirmable path FIRST — the same one the `Nobody` arm of
                // `turn_lockdown_off` uses — and clear the live-cover half of
                // the claim only on a CONFIRMED open host: a false clear here
                // makes the Unblock item disappear exactly when it is still needed.
                match self.routing.release_all_covers(lock) {
                    Ok(()) => self.set_standing_cover_adopted(false),
                    Err(e) => tracing::warn!(
                        error = &e as &dyn std::error::Error,
                        "lockdown cover release could not be confirmed; keeping the escape visible"
                    ),
                }
                // After a confirmed release this guard is stale and deletes nothing. After a failed one it may be
                // either: a sweep that released only its kind has outdated it, one that released only the other kind
                // leaves it current to retry its own deletes. Either way `Err` keeps the adopted claim set, so the
                // escape stays visible while any kind is held.
                if let Some(c) = cover {
                    c.release(lock);
                }
            }
            CoverDisposition::KeepEngaged => {
                if let Some(c) = cover {
                    c.disarm();
                }
            }
        }
    }

    /// Move the persisted [`Target`](crate::target::Target) according to `event`. Runs before any teardown so `cover_step` in
    /// the teardown's settle always reads the post-event target, never a stale pre-write one: `cover_step`'s
    /// `Target::Off` arm ignores intent entirely while `Target::Connected`'s arm is intent-dependent, so which arm
    /// applies must already reflect `event`. A failed write is logged; the settle reads the record as it stands.
    async fn persist_session_event(&mut self, event: SessionEvent) {
        let state_dir = self.routing.state_dir().to_path_buf();
        let owner = self.routing.owner();
        let outcome = tokio::task::spawn_blocking(move || {
            target::apply(&state_dir, owner, move |current| target_after(current, event))
        })
        .await;
        match outcome {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::error!(
                error = &e as &dyn std::error::Error,
                "failed to persist target after session event; reading current disk state instead of guessing"
            ),
            Err(e) => tracing::error!(
                error = &e as &dyn std::error::Error,
                "target-persistence task panicked; the settle re-reads the on-disk target"
            ),
        }
    }

    pub async fn reload(&mut self, config: &ProxyConfig) -> Result<(), ProxyError> {
        let Some(ref active) = self.active_config else {
            // Not running: just start.
            return self.start(config).await;
        };

        // Structural equality check (ignoring filters). Any field that
        // changes which listeners are bound — or where they bind — must
        // appear here; otherwise toggling e.g. `proxy_http` on a running
        // bridge would take the hot-swap fast path and silently leave
        // the HTTP listener unbound. DnsConfig is included for the same
        // reason — a DnsConfig edit must force a full stop + start so the
        // DnsForwarder + in-TUN LocalDnsEndpoint are rebuilt with the new
        // transport/servers and the OS is re-advertised the new resolver IPs.
        let structural_same = active.server == config.server
            && active.local_port == config.local_port
            && active.tunnel_mode == config.tunnel_mode
            && active.dns == config.dns
            && active.proxy_socks5 == config.proxy_socks5
            && active.proxy_http == config.proxy_http
            && active.local_port_http == config.local_port_http
            // Toggling diagnostic_plugin_tap wraps/unwraps the plugin chain in TapPlugin, which is
            // fixed at chain construction. Hot-swap can't rebuild the chain, so it forces a full
            // stop + start.
            && active.diagnostic_plugin_tap == config.diagnostic_plugin_tap;

        if structural_same {
            // Fast path: hot-swap filter rules without restart.
            let new_ruleset = crate::filter::rules::RuleSet::from_user_rules(&config.filters);
            if let Some(state) = self.posture.session() {
                if let Some(ref dispatcher) = state.session.dispatcher {
                    dispatcher.swap_rules(new_ruleset);
                }
            }
            self.active_config = Some(config.clone());
            info!("filter rules hot-swapped");
            Ok(())
        } else {
            // Slow path: full stop + start. A hot-swap-incapable config edit is not a disconnect, so
            // the target must not move to `Off`: `Blipped` is the event for that, and `cover_step`'s
            // `Connected`+`On`+`Live` arm then holds the standing cover across the gap.
            self.stop_with(SessionEvent::Blipped).await?;
            self.start(config).await
        }
    }

    /// What ended the running session, if anything did: a proxy task or plugin chain that exited on its own (a
    /// shadowsocks panic, an upstream failure, a plugin process dying mid-session) is a [`SessionEvent::GaveUp`],
    /// and records [`DEATH_REASON`]; a lost TUN device ([`tunnel_lost`]) with the proxy and plugin alive is a
    /// [`SessionEvent::TunnelLost`], and records no death. Performs no teardown: [`Self::settle_death`] feeds the
    /// event to [`Self::stop_with`], so a death and the cover decision it drives share the one teardown.
    ///
    /// Reads each part's end ([`crate::ended::Ended`]), the signal the supervisor awaits, so the supervisor never
    /// wakes for a death this reads as healthy.
    pub(crate) fn check_health(&mut self) -> Option<SessionEvent> {
        let state = self.posture.session()?;
        if state.session.proxy.ended().has_ended() {
            error!("proxy task exited unexpectedly");
        } else if state.session.plugin_chain().is_some_and(|c| c.ended().has_ended()) {
            error!("plugin chain exited unexpectedly");
        } else if state.session.dispatcher.as_ref().is_some_and(tunnel_lost) {
            warn!("the TUN device was lost; restarting the session");
            return Some(SessionEvent::TunnelLost);
        } else {
            return None;
        }
        self.last_error = Some(DEATH_REASON.into());
        // Path-free death reason for the GUI status/toast.
        self.death_reason = Some(DEATH_REASON);
        Some(SessionEvent::GaveUp)
    }

    /// Act on the death of session `id`, which the supervisor saw end ([`crate::supervisor::supervise`]). Nothing
    /// when `id` is not the running session: it was stopped or replaced, and its end is that stop's. Otherwise the
    /// session is torn down with the event [`Self::check_health`] reads, and started again when the event says so
    /// ([`SessionEvent::restarts_session`]), with `restart` as the start's token. A restart that fails gives the
    /// target up ([`SessionEvent::GaveUp`]) and reports [`TUNNEL_LOST_REASON`].
    pub(crate) async fn settle_death(&mut self, id: SessionId, restart: CancellationToken) {
        if self.posture.session().is_none() || self.committed != id {
            return;
        }
        let event = self
            .check_health()
            .expect("a part of session `id` ended, and check_health reads the same ends");
        let config = self
            .active_config
            .clone()
            .expect("a running session has the config it started with");
        if let Err(e) = self.stop_with(event).await {
            error!(
                error = &e as &dyn std::error::Error,
                "error tearing down proxy after the session died"
            );
        }
        if !event.restarts_session() {
            return;
        }
        match self.start_cancellable(&config, Coverage::Uncovered, restart).await {
            Ok(()) => {}
            // A stop ended the restart; the stop says why the session is down.
            Err(ProxyError::Cancelled) => {}
            Err(e) => {
                warn!(
                    error = &e as &dyn std::error::Error,
                    "could not restart the session after its TUN device was lost; giving up"
                );
                let gave_up = self.stop_with(SessionEvent::GaveUp).await;
                if let Err(e) = gave_up {
                    error!(
                        error = &e as &dyn std::error::Error,
                        "error settling the session that could not be restarted"
                    );
                }
                self.death_reason = Some(TUNNEL_LOST_REASON);
            }
        }
    }
}

// Pure-VPN ephemeral bind =============================================================================================

/// Map errors from a pure-VPN ephemeral bind attempt into `io::Error`
/// for [`port_alloc::bind_ephemeral`]'s retry classification.
/// `Runtime` unwraps to its `io::Error` so a genuine listener bind race
/// (`AddrInUse` from shadowsocks-service's in-process bind) is
/// classified by `is_bind_race` and retried on a fresh port; every
/// other variant is deterministic for a given config (validation,
/// cipher, plugin name) and becomes a non-retryable
/// `io::Error::other`. The IPC layer surfaces `ProxyError` to clients
/// as a message string, so wrapping the round-trip in
/// `ProxyError::Runtime` preserves the user-visible text.
fn proxy_start_err_to_io_err(e: ProxyError) -> std::io::Error {
    match e {
        ProxyError::Runtime(io) => io,
        other => std::io::Error::other(other.to_string()),
    }
}

// Traffic rate ========================================================================================================

/// `bytes` over `elapsed` as bits per second. u128 intermediate so the
/// multiply cannot overflow; saturates at u64::MAX.
fn speed_bps(bytes: u64, elapsed: std::time::Duration) -> u64 {
    let bits = bytes as u128 * 8 * 1_000_000_000;
    let nanos = elapsed.as_nanos().max(1);
    u64::try_from(bits / nanos).unwrap_or(u64::MAX)
}

/// Stable human-readable label for a `TunnelMode` — used by
/// `ProxyStartedDiag` so the dump output doesn't vary with Debug
/// formatting changes.
fn tunnel_mode_label(mode: &TunnelMode) -> &'static str {
    match mode {
        TunnelMode::Full => "full",
        TunnelMode::SocksOnly => "socks_only",
    }
}

/// Install the standing cover, one section under the cover lock so the lock is never held across an `.await`.
///
/// The intent is re-read here, right before the install it gates: `standing_cover_expected` was snapshotted by the
/// caller before plugin-chain, DNS-bootstrap and TUN-device work that can take long enough for the tray's Unblock
/// (`handle_unblock`, which takes no `state.proxy` lock) to land in between. An `Off` recorded first overrides the
/// stale `true`, so a start that began before an Unblock installs nothing after it; any other fresh read (`On`,
/// `Unreadable`, `Unset`) leaves the snapshot's verdict (which already folded in `adopted_standing_cover`) alone.
/// The Unblock holds the lock through its release and its `Off`, so the read and the install cannot straddle it.
fn install_standing_cover<R: Routing>(
    routing: &R,
    server_ip: IpAddr,
    tun: &tun_engine::TunIdentity,
    app_ids: &[std::path::PathBuf],
) -> Result<Option<R::Cover>, ProxyError> {
    let lock = routing.lock_covers();
    if matches!(lockdown_state::load_intent(lock.state_dir()), Intent::Off) {
        return Ok(None);
    }
    let cover = routing.install_lockdown(&lock, server_ip, tun, app_ids)?;
    promote_adopted_claim(&lock, routing.owner());
    Ok(Some(cover))
}

/// Write the armed state to `bridge-lockdown.json` the moment an adopted claim
/// is first honoured by a real `install_lockdown`. A cover this bridge just
/// installed is first-hand evidence, stronger than the startup measurement
/// `decide_cover_recovery` grounds its own repair write in.
///
/// Promotes only over `Unset` ([`lockdown_state::Intent::admits_adoption_promotion`]); an unreadable record already
/// reads armed and may hold the user's `Off`.
/// An explicit recorded `Off` is never overwritten: a claim is never proof the intent is still unset, so
/// [`lockdown_state::promote_unrecorded`] decides from the record it reads inside its own update.
///
/// `lock` is the caller's cover lock. It excludes every writer of that record in this process (the tray's Unblock, the
/// lockdown handler, session teardown and the boot reconcile all take it), so none lands between the install and this
/// write. It does not exclude another process: nothing writes the record while a bridge runs (`hole bridge unlock` and
/// the cutover need `BridgeLiveness`), which is a premise of this function, not something it checks.
///
/// Best-effort: the write only makes the preference durable, and failing the
/// connect over a bookkeeping error would be the worse trade.
fn promote_adopted_claim(lock: &CoverLock, owner: Option<(u32, u32)>) {
    if let Err(e) = lockdown_state::promote_unrecorded(lock, owner) {
        warn!(
            error = &e as &dyn std::error::Error,
            "lockdown: could not persist the adopted kill switch; it will not survive this run"
        );
    }
}

/// The process image paths the lockdown cover is asked to permit by App-ID: the
/// binary the plugin chain was spawned from (if a plugin is configured), then
/// the bridge's own exe. Built the same on every platform; only Windows acts on
/// them (macOS pf has no per-process matching and `engage_lockdown` ignores
/// them). Path-keyed so the permit survives a cutover rename.
fn lockdown_app_ids(plugin: Option<&crate::proxy::plugin::PluginChain>) -> Vec<std::path::PathBuf> {
    let mut ids: Vec<std::path::PathBuf> = plugin.map(|c| c.binary().to_path_buf()).into_iter().collect();
    match std::env::current_exe() {
        Ok(exe) => ids.push(exe),
        // The bridge's own egress still rides the server-IP permit, so a
        // missing exe path narrows but does not break the cover. Only Windows
        // acts on App-IDs, so only there is the permit set actually smaller.
        Err(e) => {
            let error = &e as &dyn std::error::Error;
            if cfg!(windows) {
                warn!(error, "lockdown: current_exe() failed; bridge App-ID permit omitted");
            } else {
                debug!(error, "lockdown: current_exe() failed; no bridge App-ID to name");
            }
        }
    }
    ids
}

#[cfg(test)]
#[path = "proxy_manager_tests.rs"]
pub(crate) mod proxy_manager_tests;

#[cfg(test)]
#[path = "proxy_manager_release_tests.rs"]
mod proxy_manager_release_tests;

#[cfg(test)]
#[path = "proxy_manager_lockdown_permit_tests.rs"]
mod proxy_manager_lockdown_permit_tests;

// E2E test platform policy:
//
// - **Non-galoshes** DistHarness e2e (`e2e_none`, lifecycle, cipher, and the
//   listener-selection tests) run on every Hole platform (Win+mac).
// - **galoshes-fronted** tests front a galoshes *server* via the garter
//   `ChainRunner` launcher (`plugin_e2e::ssserver`), which the `SsServerHandle`
//   fixture keeps alive for the test's lifetime. The socks-only WS/IPv6
//   roundtrips run on **Win+mac**; WS-TLS and QUIC are macOS-only (Windows
//   custom-cert limit), and the Full-mode `mod tun` variants are Windows-only
//   (`mod tun` is `cfg(target_os = "windows")` and needs elevation). Broader
//   galoshes transport coverage on Windows lives in the `plugin-e2e` crate.
// - Within `mod tun`, only the `_captures_unowned_destination` pair proves
//   tunnel transit. The `_local_networking_intact` pair and the listener
//   file's UDP test dial addresses the host holds, which never reach
//   `hole-tun`; they prove Full mode starts without breaking host-local
//   networking.
#[cfg(test)]
#[path = "proxy_manager_e2e_tests.rs"]
mod proxy_manager_e2e_tests;

// Session-level composition guard: a real Full-mode session started through
// the production path with the kill switch armed still carries its own
// tunnel traffic while an off-tunnel probe is blocked. See that module's doc
// for what it does and does not establish. Runs on both platforms Hole ships
// Full mode on — the elevated `tun` lane gates it
// (see that module's own doc), not a platform `cfg`.
#[cfg(test)]
#[path = "proxy_manager_live_tun_permit_e2e_tests.rs"]
mod proxy_manager_live_tun_permit_e2e_tests;

// A real Full-mode start's three OS-visible effects (utun,
// split routes, derived DNS config) and their clean removal, judged only by
// reading the OS back — never our own return values. macOS-only (the file is
// `#![cfg(target_os = "macos")]`); the module is still registered
// unconditionally so a non-macOS build still typechecks the `cfg`-gated
// contents.
#[cfg(test)]
#[path = "proxy_manager_macos_full_tunnel_privileged_tests.rs"]
mod proxy_manager_macos_full_tunnel_privileged_tests;

#[cfg(test)]
#[path = "proxy_manager_listener_e2e_tests.rs"]
mod proxy_manager_listener_e2e_tests;
