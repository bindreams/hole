// Proxy lifecycle manager — start/stop orchestration.
//
// # Design notes
//
// `ProxyManager` reaches the operating system through four traits:
// - `P: Proxy`     — the proxy backend (production: `ShadowsocksProxy`).
// - `R: Routing`   — the OS routing provider (production: `SystemRouting`).
// - `D: Dns`       — the OS resolver settings (production: `SystemDns`).
// - `dyn Tun`      — the TUN device and its packet engine (production: `SystemTun`).
//
// The first two return RAII associated types on success (`P::Running`;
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
// `Posture::commit_session` strictly after `start_inner` returns `Ok`;
// the cooperative-cancel path returns `Err(Cancelled)` before reaching the
// commit.
//
// The manager exposes no getter for `proxy`. `routing` is lent only as the shared handle
// [`ProxyManager::routing_handle`], which the Unblock escape needs; a test reaches mock
// state through `Arc` clones captured before the mock is handed to `new`.

use std::net::{IpAddr, Ipv4Addr};
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Weak};
use std::time::Instant;
use util::port_alloc;

use crate::proxy::plugin::{admit_plugin, AdmittedPlugin};
use dump::{dump, DeriveDump};
use futures_util::FutureExt;
use hole_common::config::{FilterRule, ServerEntry};
use hole_common::logging::redact_arm::{arm_server, ip_family, ip_scope, server_kind, token_for};
use hole_common::protocol::{Leftover, ProxyConfig, SessionSource, TunnelMode};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use tun_engine::device::interface::{condition, Condition, Missing, SessionEnd};
use tun_engine::gateway::{BypassUpstream, DefaultInterfaces, GatewayInfo, ServerRoute};
use tun_engine::routing::failclosed::lockdown_state::{self, Intent};
use tun_engine::routing::failclosed::{CoverLock, ReleaseError};
use tun_engine::routing::state as route_state;
use tun_engine::routing::{BlockedIpv6, CoverGuard, CoverPresence, RoutesInstalled, Routing, SystemRouting};
use tun_engine::TunIdentity;

use crate::connection::{Change, ChangeUnderWay, Connection, PublishedCover, PublishedSession, Restart, SessionFacts};
use crate::coverage::{CoverPlan, Coverage};
use crate::dispatcher::{Dispatcher, Tun, TunSpec};
use crate::filter::rules::{LiveRules, RuleSet};
use crate::known_lockdown::{intent_at_install, KnownLockdown, KnownLockdownCell};
use crate::network_reader::{NetworkBefore, NetworkReader};
use crate::own_group::OwnGroup;
use crate::reconciler::{
    failed_start_cover_disposition, teardown_cover_disposition, transient_cover_disposition, CoverDisposition,
};
use crate::service_stop::StopPhase;
use crate::session::{Session, Teardown};
use crate::session_config::session_config;
use crate::settings::SettingsStore;
use crate::started_by::{LostDevicePlan, StartedBy};
use crate::state_placement::SecretStatePlacement;
use crate::target::{self, target_after, SessionEvent, Target};
use crate::unreleased_covers::UnreleasedCovers;

use crate::dns::self_test::{
    build_local_dns, implicates_plugin_transport, report_plugin_output, run_forwarder_self_test, self_test_error_for,
    SelfTestOutcome,
};
use crate::dns::system::{Dns, DnsError, SystemDns};
use crate::proxy::{build_ss_config, PluginSource, Proxy, ProxyError, RunningProxy, ShadowsocksProxy, StartFailure};
use crate::traffic::TrafficMeter;
use util::versioned_file::StoreError;

mod persist;
mod restart;
mod retry;

pub(crate) use persist::TargetNotRecorded;

/// Why [`ProxyManager::turn_lockdown_off`] did not complete, in the order its steps run. Both are for the log: the
/// sentence the user sees is written by the IPC layer.
#[derive(Debug, thiserror::Error)]
pub enum LockdownOffError {
    /// The release did not confirm; the intent is unchanged.
    #[error("the covers could not be released")]
    Release(#[source] ReleaseError),
    /// The release confirmed; only the setting did not save.
    #[error("the kill-switch setting could not be saved")]
    IntentNotSaved(#[source] StoreError),
}

/// Why [`ProxyManager::turn_lockdown_on`] left the kill-switch intent as it was.
#[derive(Debug, thiserror::Error)]
pub enum LockdownOnError {
    #[error("the request was withdrawn before it was carried out")]
    Withdrawn,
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
/// cover (`cover`, an OS probe — `Indeterminate`/`Unreachable`/`NotPermitted` fold in with
/// `Live`/`Recorded`, since an uncertain probe must never wave the probe
/// through), this attempt's own held transient cover
/// (`transient_pending` — `Posture::PendingStart`), or a standing cover this
/// attempt is ABOUT to install (`standing_expected`, decided before
/// `routing.install` runs it).
fn suppresses_reachability_probe(cover: CoverPresence, transient_pending: bool, standing_expected: bool) -> bool {
    cover.is_present() || transient_pending || standing_expected
}

/// The interfaces Bypass flows leave by: each family's default interface in `found`. A family whose default cannot be
/// read never fails Start; it falls back to the interface of `server_route`, the route to the server, when that
/// interface reaches the family (`ipv4_available`, `ipv6_available`), whatever the server's family. Otherwise, as for
/// loopback under a loopback server, the family has no upstream and its Bypass flows are dropped. A default that was
/// read and names no interface reaching its family leaves no upstream of that family.
fn bypass_upstream(found: DefaultInterfaces, server_route: &GatewayInfo) -> BypassUpstream {
    let ipv4_index = found.ipv4.unwrap_or_else(|e| {
        let fallback = server_route.ipv4_available.then_some(server_route.interface_index);
        warn!(
            error = &e as &dyn std::error::Error,
            server_route_reaches_ipv4 = fallback.is_some(),
            "the IPv4 default route cannot be read: IPv4 Bypass flows leave by the route to the server if it reaches IPv4"
        );
        fallback
    });
    let ipv6_index = found.ipv6.unwrap_or_else(|e| {
        let fallback = server_route.ipv6_available.then_some(server_route.interface_index);
        warn!(
            error = &e as &dyn std::error::Error,
            server_route_reaches_ipv6 = fallback.is_some(),
            "the IPv6 default route cannot be read: IPv6 Bypass flows leave by the route to the server if it reaches IPv6"
        );
        fallback
    });
    BypassUpstream { ipv4_index, ipv6_index }
}

// State ===============================================================================================================

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProxyState {
    Stopped,
    Running,
}

// Running state =======================================================================================================

/// Per-cycle state owned only while a proxy is running: the [`Session`] plus its place in the [`Connection`]. Release
/// order and the standing cover's fate are documented on [`Session::teardown`] and `ProxyManager::stop_with_progress`.
struct RunningState<P: Proxy, R: Routing, D: Dns> {
    session: Session<R, D, P::Running>,
    /// The filter rules its flows go by. Empty without a TUN: nothing is filtered then.
    rules: LiveRules,
    /// Where its config came from.
    source: SessionSource,
    /// Empty without a tunnel.
    tunnel: Option<restart::TunnelNetwork>,
    since: tokio::time::Instant,
    published: PublishedSession,
}

/// What a completed start learned that is not a resource.
struct RunMeta {
    /// Whether UDP proxy relay is available (from plugin config).
    udp_proxy_available: bool,
    /// Whether IPv6 bypass is available: whether the Bypass upstream has an IPv6 interface, and the session does not
    /// block IPv6.
    ipv6_bypass_available: bool,
    blocked_ipv6: Option<BlockedIpv6>,
    rules: LiveRules,
}

/// What the tunnel's phases need from the phases before them.
struct TunnelPlan {
    socks5_port: u16,
    /// The route to the server, which says whether the server gets a bypass and by which hop.
    server_route: ServerRoute,
    /// The interfaces Bypass flows leave by; whether it has an IPv6 one decides whether they and the DNS forwarder
    /// may use IPv6.
    bypass: BypassUpstream,
    rules: LiveRules,
    udp_proxy_available: bool,
}

impl<P: Proxy, R: Routing, D: Dns> RunningState<P, R, D> {
    /// `not_before`: [`Watched::not_before`](crate::connection::Watched::not_before).
    fn new(
        session: Session<R, D, P::Running>,
        meta: &RunMeta,
        source: SessionSource,
        tunnel: Option<restart::TunnelNetwork>,
        not_before: Option<tokio::time::Instant>,
        connection: &Connection,
    ) -> Self {
        let published = connection.publish_session(SessionFacts {
            started_at: Instant::now(),
            server: tunnel.as_ref().map(|tunnel| tunnel.server),
            not_before,
            restart: Restart::NotOwed,
            udp_proxy_available: meta.udp_proxy_available,
            ipv6_bypass_available: meta.ipv6_bypass_available,
            blocked_ipv6: meta.blocked_ipv6,
            rules: meta.rules.clone(),
            traffic: TrafficMeter::new(session.proxy.traffic_counters()),
        });
        Self {
            session,
            rules: meta.rules.clone(),
            source,
            tunnel,
            since: tokio::time::Instant::now(),
            published,
        }
    }

    /// The part of the session that has ended by itself, if any.
    fn ended_part(&self) -> Option<&'static str> {
        if self.session.proxy.ended().has_ended() {
            return Some("proxy task");
        }
        let chain = self.session.plugin_chain()?;
        chain.ended().has_ended().then_some("plugin chain")
    }

    /// The session, ready for [`Session::teardown`].
    fn into_session(self) -> Session<R, D, Option<P::Running>> {
        self.session.uncommit()
    }
}

/// What [`ProxyManager::end_posture`] ended, with the cover it held, still armed.
enum EndedPosture<R: Routing> {
    Idle,
    PendingStart(R::Cover),
    /// With where its config came from.
    Session(Teardown<R>, SessionSource),
}

#[derive(Debug, thiserror::Error)]
#[error("the operating system took the adapter")]
struct AdapterTaken;

/// What a run comes to over the device it opened, from what its `phases` came to. Phases that succeeded are worth nothing
/// over an interface that was missing: it took its address, its routes and its metric with it, and is back without them.
async fn over_device<T>(
    dispatcher: &mut Dispatcher,
    phases: Result<T, ProxyError>,
    cancel: &CancellationToken,
) -> Result<T, ProxyError> {
    if matches!(phases, Err(ProxyError::Cancelled)) {
        return phases;
    }
    let found = match dispatcher.engine_exit().await {
        Some(exit) => Condition::Ended(exit.session_end()),
        None => {
            let missing = dispatcher.missing_interfaces().map(|missing| match &phases {
                Ok(_) => Missing {
                    back: Box::pin(std::future::pending()),
                    ..missing
                },
                Err(_) => missing,
            });
            let end = async { dispatcher.driver_exit().await.session_end() };
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    log_phase_failure(&phases, "a phase of the start failed before the start was cancelled");
                    return Err(ProxyError::Cancelled);
                }
                found = condition(missing, end) => found,
            }
        }
    };
    match (found, phases) {
        (Condition::Ended(SessionEnd::AdapterLost(_)), Ok(_)) => Err(ProxyError::DeviceLost(Box::new(AdapterTaken))),
        (Condition::Ended(SessionEnd::AdapterLost(_)), Err(e)) => Err(ProxyError::DeviceLost(Box::new(e))),
        (Condition::Ended(SessionEnd::Other(exit)), phases) => {
            warn!(?exit, "the packet engine stopped during the start");
            log_phase_failure(
                &phases,
                "a phase of the start failed after the packet engine had stopped",
            );
            Err(ProxyError::EngineStopped(exit))
        }
        (Condition::NoIpv4 | Condition::Incomplete, Ok(_)) => Err(ProxyError::AddressTaken),
        (Condition::NoIpv4, phases @ Err(_)) => {
            log_phase_failure(&phases, "a phase of the start failed, and the adapter has no IPv4");
            Err(ProxyError::NoIpv4)
        }
        (Condition::Whole, phases) | (Condition::Incomplete, phases @ Err(_)) => phases,
    }
}

/// Logs the phase's error before the caller replaces it with another.
fn log_phase_failure<T>(phases: &Result<T, ProxyError>, what: &str) {
    if let Err(e) = phases {
        warn!(error = e as &dyn std::error::Error, "{what}");
    }
}

// ProxyManager ========================================================================================================

/// The one reason an out-of-band death is reported to the GUI. A `&'static str`
/// so the status/toast surface is path-free by construction: unlike the
/// operation-error `last_error`, which can carry a filesystem path or hostname
/// from a failed start, this can never embed PII.
pub const DEATH_REASON: &str = "proxy task exited unexpectedly";

pub struct ProxyManager<P: Proxy = ShadowsocksProxy, R: Routing = SystemRouting, D: Dns = SystemDns> {
    proxy: P,
    tun: Box<dyn Tun>,
    /// Shared, not owned outright: `IpcState` holds a clone of this SAME
    /// `Arc` beside the proxy mutex so the unblock escape
    /// (`ipc::handle_unblock`) can read cover presence and release covers
    /// WITHOUT taking `state.proxy.lock()` — the escape must work even while
    /// a teardown wedges that lock. See [`Self::routing_handle`].
    routing: Arc<R>,
    dns: D,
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
    /// The connection that should exist and is tried again, for as long as no session of it runs.
    retry: Option<retry::Retry>,
    pace: retry::Pace,
    network: NetworkReader<R>,
    /// What a client may ask while this manager is locked.
    connection: Connection,
    /// The system-wide settings, read by each start from [`SessionSource::Settings`].
    settings: Arc<SettingsStore>,
    /// What this run knows about Lockdown beside its record. Says nothing about whether a cover is up: that is
    /// [`Self::cover_presence`].
    known_lockdown: KnownLockdownCell,
    unreleased_covers: UnreleasedCovers,
    /// The count of Unblocks the tray has committed, shared with `IpcState::unblock_generation` (see
    /// [`Self::unblock_generation_handle`]). The transient cover section compares it under the cover lock against
    /// the snapshot in [`Coverage::Covered`]: an Unblock since then means the user released the cover the start is
    /// about to engage.
    unblock_generation: Arc<std::sync::atomic::AtomicU64>,
    /// How the server hostname resolves; a test can inject a DoH querier.
    bootstrap: crate::dns::bootstrap::BootstrapResolver,
    /// Where bundled plugins resolve; a test can stage an install directory.
    plugin_source: PluginSource,
    /// This process's place in the `hole` group.
    own_group: OwnGroup,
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
    _published: PublishedCover,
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

    /// Contract: the posture is `Idle`. Provers: `start_cancellable`'s `AlreadyRunning` guard rules out `Session`; the
    /// caller's own `pending()` check and `reap_taken()` call rule out a `PendingStart`.
    fn hold_pending(&mut self, held: BlockedStart<R::Cover>) {
        debug_assert!(
            matches!(self, Posture::Idle),
            "hold_pending: posture must be Idle — AlreadyRunning already ruled out a session, and the caller's own \
             pending() check and reap_taken() call ruled out a pending start"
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
    /// `own_group` is this process's place in the `hole` group, by which the kill switch lets its sockets out on macOS.
    pub fn new(proxy: P, routing: R, tun: impl Tun + 'static, own_group: OwnGroup) -> Self {
        Self::new_with_dns(proxy, routing, SystemDns::default(), tun, own_group)
    }
}

impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// Construct a [`ProxyManager`] with an explicit [`Dns`] provider.
    /// Used by Layer-1 unit tests to substitute `MockDns` so cancel /
    /// shutdown propagation through `start_inner` can be observed
    /// without touching the OS resolver. Production code uses
    /// [`Self::new`].
    pub fn new_with_dns(proxy: P, routing: R, dns: D, tun: impl Tun + 'static, own_group: OwnGroup) -> Self {
        let routing = Arc::new(routing);
        Self {
            settings: Arc::new(SettingsStore::new(routing.state_dir(), routing.owner())),
            proxy,
            tun: Box::new(tun),
            network: NetworkReader::new(Arc::clone(&routing)),
            routing,
            dns,
            posture: Posture::Idle,
            retry: None,
            pace: retry::Pace::default(),
            connection: Connection::default(),
            known_lockdown: KnownLockdownCell::default(),
            unreleased_covers: UnreleasedCovers::default(),
            unblock_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            bootstrap: Default::default(),
            plugin_source: Default::default(),
            own_group,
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
        self.plugin_source = PluginSource::build_dir(crate::proxy::BridgeExe::At(exe));
    }

    /// Where this manager's plugins come from; the entry point of each mode says so (a bare `new` looks beside the
    /// running executable).
    pub fn with_plugin_source(mut self, source: PluginSource) -> Self {
        self.plugin_source = source;
        self
    }

    /// The shared [`OwnGroup`], for an access refresh, which takes no proxy lock.
    pub(crate) fn own_group_handle(&self) -> OwnGroup {
        self.own_group.clone()
    }

    /// The source plugins resolve through. `IpcState::new` derives the server test's from this, so a connect and a
    /// test of a server look in the same place.
    pub fn plugin_source_handle(&self) -> PluginSource {
        self.plugin_source.clone()
    }

    /// [`admit_plugin`] for this manager's plugin source. A refusal is logged; only a start records it.
    fn admit_configured_plugin<'a>(&self, server: &'a ServerEntry) -> Result<Option<AdmittedPlugin<'a>>, ProxyError> {
        admit_plugin(&self.plugin_source, server).inspect_err(|e| {
            warn!(
                error = e as &dyn std::error::Error,
                "refused: the plugin cannot run as configured"
            );
        })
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

    /// The shared [`NetworkReader`]: the driver reads without the proxy lock.
    pub(crate) fn network_reader_handle(&self) -> NetworkReader<R> {
        self.network.clone()
    }

    /// Clone of the Unblock counter. `IpcState::new` derives `IpcState::unblock_generation` from this, so the
    /// handler that bumps it and the starts that read it share one counter.
    pub fn unblock_generation_handle(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.unblock_generation)
    }

    /// The shared [`KnownLockdown`]: an Unblock writes it and takes no proxy lock.
    pub(crate) fn known_lockdown_handle(&self) -> KnownLockdownCell {
        self.known_lockdown.clone()
    }

    /// The shared [`UnreleasedCovers`]: an Unblock writes it and Status reads it, and neither takes the proxy lock for it.
    pub(crate) fn unreleased_covers_handle(&self) -> UnreleasedCovers {
        self.unreleased_covers.clone()
    }

    /// The shared [`Connection`]: a client's requests read it and take no proxy lock.
    pub(crate) fn connection_handle(&self) -> Connection {
        self.connection.clone()
    }

    /// The one [`SettingsStore`] of this bridge: what a client changes is what the next start reads.
    pub(crate) fn settings_handle(&self) -> Arc<SettingsStore> {
        Arc::clone(&self.settings)
    }

    /// Where the config of the connection comes from that runs or is being tried again.
    pub(crate) fn connection_source(&self) -> Option<&SessionSource> {
        let running = self.posture.session().map(|running| &running.source);
        running.or_else(|| self.retry.as_ref().map(|retry| &retry.source))
    }

    pub fn state(&self) -> ProxyState {
        if self.posture.session().is_some() {
            ProxyState::Running
        } else {
            ProxyState::Stopped
        }
    }

    /// What the OS says about a standing lockdown cover on the host right
    /// now — an OS probe (`Routing::lockdown_cover_presence`), not a
    /// recollection of what this process engaged. Distinct from the
    /// persisted intent (`lockdown_enabled`), and true of an adopted cover while
    /// nothing is running.
    pub fn cover_presence(&self) -> CoverPresence {
        self.routing.lockdown_cover_presence()
    }

    #[cfg(test)]
    pub(crate) fn last_ech_doh(&self) -> Option<&str> {
        self.last_ech_doh.as_deref()
    }

    /// Record what this run knows about Lockdown. Startup recovery says [`KnownLockdown::SeenOn`] of a cover it
    /// *measured* as live (see `crate::route_recovery`). Lifting the cover leaves it: only turning Lockdown on or off
    /// moves it afterwards.
    pub fn set_known_lockdown(&self, known: KnownLockdown) {
        self.known_lockdown.set(&self.routing.lock_covers(), known);
    }

    #[cfg(test)]
    pub(crate) fn known_lockdown(&self) -> KnownLockdown {
        self.known_lockdown.get()
    }

    /// The Lockdown intent this run goes by: [`KnownLockdown`] over the record.
    pub(crate) fn effective_lockdown_intent(&self) -> Intent {
        effective_intent(&self.known_lockdown, self.routing.state_dir())
    }

    /// **Status reply.** Whether Lockdown should read as on: the `reads_armed` fold of the effective intent.
    pub fn lockdown_enabled(&self) -> bool {
        self.effective_lockdown_intent().reads_armed()
    }

    /// **Connect path, update-consent gate and status reply.** Whether a standing cover holds,
    /// or is about to hold, the host: the effective intent's `installs_standing_cover` fold.
    ///
    /// Differs from [`Self::lockdown_enabled`] on exactly one input, an `Unreadable` record that nothing this run
    /// knows stands in for. There it answers *no*, so
    /// the covered start engages the transient block-until-connected cover
    /// instead of skipping it for a standing cover that only arrives after
    /// `routing.install`, and `consent_gate` truthfully reports that no
    /// standing cover holds the update gap.
    ///
    /// A cover found at the start is expected on the connect path: it is inert, so it still names the PREVIOUS run's
    /// TUN and server IP, and a connect that did not re-engage would bring up a new TUN the
    /// live cover blocks — connected, with no traffic. It also re-installs the cover after a Disconnect has lifted
    /// it, when no record says Lockdown is on.
    pub fn standing_cover_expected(&self) -> bool {
        self.effective_lockdown_intent().installs_standing_cover()
    }

    /// Record the kill-switch intent as on in the routing's state directory, under the routing's cover lock.
    /// Installs nothing: the next start engages the standing cover, or a restart does before it begins. ERRORS when the
    /// write fails: the bridge cannot honor a kill switch it cannot persist (a silent `Ok(())` would be a fail-open
    /// footgun: the GUI would believe lockdown is armed when nothing was written).
    ///
    /// `withdrawn` says whether the request has been taken back. It is asked under the cover lock, so an Unblock that
    /// withdraws the request first and then takes that lock finds it refused, or its intent already written.
    pub fn turn_lockdown_on(&self, withdrawn: impl FnOnce() -> bool) -> Result<(), LockdownOnError> {
        let lock = self.routing.lock_covers();
        if withdrawn() {
            return Err(LockdownOnError::Withdrawn);
        }
        lockdown_state::set_enabled(&lock, true, self.routing.owner()).map_err(LockdownOnError::IntentNotSaved)?;
        self.known_lockdown.set(&lock, KnownLockdown::ByRecord);
        Ok(())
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

        self.unreleased_covers
            .release_all(&*self.routing, &lock)
            .map_err(LockdownOffError::Release)?;
        // Holds for this run also when the write below fails.
        self.known_lockdown.set(&lock, KnownLockdown::TurnedOff);
        self.try_at_once();

        // Only now move the intent. A failure here means only the SETTING did
        // not save, which the caller must be able to say distinctly from a failed
        // release.
        lockdown_state::set_enabled(&lock, false, self.routing.owner()).map_err(LockdownOffError::IntentNotSaved)
    }

    /// Non-cancellable convenience wrapper around
    /// [`start_cancellable`](Self::start_cancellable) with an explicit
    /// `config`. Equivalent to passing a fresh, never-signaled
    /// `CancellationToken`. Used by tests that don't need cancel semantics.
    pub async fn start(&mut self, config: &ProxyConfig) -> Result<(), ProxyError> {
        #[allow(clippy::disallowed_methods)]
        // Non-cancellable shim: callers explicitly opt out of cancel semantics. See clippy.toml CancellationToken::new rule.
        let token = CancellationToken::new();
        let source = SessionSource::Explicit(Box::new(config.clone()));
        self.start_cancellable(&source, Coverage::Uncovered, token).await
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
    /// The config is built here, under the lock its caller holds on the manager: a filter change that lands after the
    /// settings were read waits for that lock and corrects the session ([`Self::swap_filters`]).
    pub async fn start_cancellable(
        &mut self,
        source: &SessionSource,
        coverage: Coverage,
        cancel: CancellationToken,
    ) -> Result<(), ProxyError> {
        if self.posture.session().is_some() {
            return Err(ProxyError::AlreadyRunning);
        }
        if self.retry.is_some() {
            return Err(ProxyError::Reconnecting);
        }
        let connecting = self.begin_connecting();
        self.start_begun(connecting, source, coverage, StartedBy::Person, cancel)
            .await
    }

    /// Tells of a connect as under way, for a caller that has steps of its own to take before [`Self::start_begun`]
    /// makes it. No session runs.
    pub(crate) fn begin_connecting(&self) -> ChangeUnderWay {
        debug_assert!(self.posture.session().is_none(), "a session runs already");
        self.connection.begin(Change::Connecting)
    }

    /// [`Self::start_cancellable`] once no session runs, for the connect that `connecting` tells of. It is under way
    /// also while it stores that it reached the server. The connection is a new one, so the pace begins anew.
    pub(crate) async fn start_begun(
        &mut self,
        connecting: ChangeUnderWay,
        source: &SessionSource,
        coverage: Coverage,
        started_by: StartedBy,
        cancel: CancellationToken,
    ) -> Result<(), ProxyError> {
        self.pace.reset();
        let network = retry::network_before_a_try(&self.network, source);
        self.start_over(connecting, source, coverage, started_by, network, cancel)
            .await
    }

    /// [`Self::start_begun`] over `network`, as it was before.
    ///
    /// If it fails, and the connection should exist ([`StartedBy::is_tried_again`]), the next try is due after the pace.
    /// A start that panics has failed too. A cancelled one leaves the tries as they were.
    async fn start_over(
        &mut self,
        connecting: ChangeUnderWay,
        source: &SessionSource,
        coverage: Coverage,
        started_by: StartedBy,
        mut network: NetworkBefore,
        cancel: CancellationToken,
    ) -> Result<(), ProxyError> {
        let start = self.start_once(source, coverage, started_by, &mut network, cancel);
        let outcome = AssertUnwindSafe(start).catch_unwind().await;
        // Before `connecting` ends: the state goes from a try to the wait for the next one.
        if self.posture.session().is_some() {
            // Also after a panic, which can come once the session is made.
            self.retry = None;
        } else {
            let failure = match &outcome {
                Ok(Ok(())) => unreachable!("a start that succeeds has made a session"),
                Ok(Err(error)) => error.start_failure(),
                Err(_panic) => StartFailure::Failed,
            };
            // Before the target: an Unblock that this does not count has left `Off` in it.
            let unblocks = self.unblock_generation.load(std::sync::atomic::Ordering::SeqCst);
            if started_by.is_tried_again(&target::load(self.routing.state_dir()), failure) {
                let unsaved = started_by.unsaved(unblocks, self.unsaved());
                self.await_next_try(source, coverage, unsaved, network.found());
            }
        }
        drop(connecting);
        outcome.unwrap_or_else(|panic| resume_unwind(panic))
    }

    /// One start, which a lost device can make run several times.
    async fn start_once(
        &mut self,
        source: &SessionSource,
        coverage: Coverage,
        started_by: StartedBy,
        network: &mut NetworkBefore,
        cancel: CancellationToken,
    ) -> Result<(), ProxyError> {
        // `handle_unblock` takes no `state.proxy` lock, so it may have released every OS-level cover while this
        // manager was not holding it. A `PendingStart` whose cover it took is a zombie: the OS objects it claims
        // to hold are gone. Drop it before the reuse checks below can trust it (`pending()` filters it out too).
        self.posture.reap_taken();

        // A (re)start supersedes any prior out-of-band death — clear the death
        // reason regardless of this attempt's outcome.
        self.connection.forget_death();

        // A cancelled start reports the cancel, not whatever else it would have refused.
        if cancel.is_cancelled() {
            return Err(self.cancelled_start());
        }

        // Without a config, or with a refused plugin, the start ends before anything else happens: no DoH bootstrap,
        // no cover engaged or released, no state touched beyond `last_error`.
        let settings = self.settings.settings_async().await;
        let config = session_config(source, &settings).map_err(|e| {
            self.connection.record_error(e.to_string());
            ProxyError::from(e)
        })?;
        let config = &config;
        // Before the first line or error that can hold the address. An explicit config is armed nowhere else.
        arm_server(&config.server);
        debug!(
            local_port = config.local_port,
            tunnel_mode = ?config.tunnel_mode,
            plugin = ?config.server.plugin,
            server = %token_for(&config.server.id),
            server_kind = server_kind(config.server.server.expose()),
            server_port = config.server.server_port,
            "ProxyManager::start_cancellable: config built"
        );
        let plugin = self
            .admit_configured_plugin(&config.server)
            .inspect_err(|e| self.connection.record_error(e.to_string()))?;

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

        // A standing cover that an earlier run left names that run's server and, from an older release, may lack a permit
        // for one of Hole's programs, so it can block the lookup below.
        if self.standing_cover_expected() {
            match admit(&self.routing, &self.own_group, &self.plugin_source, Some(&cancel)).await {
                Ok(()) => {}
                Err(ProxyError::Cancelled) => return Err(self.cancelled_start()),
                Err(e) => {
                    self.connection.record_error(e.to_string());
                    return Err(e);
                }
            }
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
            None => match Self::resolve_server_ip(&self.routing, config, &bootstrap, &cancel).await {
                Ok(b) => (b.server_ip, b.via),
                Err(ProxyError::Cancelled) => return Err(self.cancelled_start()),
                Err(e) => {
                    self.connection.record_error(e.to_string());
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
        let descriptor = plugin.as_ref().map(|p| p.plugin().descriptor());
        let ech_doh = crate::proxy::plugin::derive_ech_doh(descriptor, &config.dns, pin);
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
                crate::proxy::plugin::effective_ech_doh(p, ech_doh.as_ref())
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
        let lockdown = self.effective_lockdown_intent();

        match coverage.plan(lockdown.installs_standing_cover()) {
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
                // Manual (uncovered) connect while blocked: fail-open by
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

        // Each run starts with a check of the token, so a Disconnect ends this whatever the devices do.
        let result = loop {
            debug!("awaiting start_inner");
            let run = Self::start_inner(
                &self.proxy,
                &self.routing,
                &self.dns,
                self.tun.as_ref(),
                &self.known_lockdown,
                &self.own_group,
                &self.plugin_source,
                config,
                server_ip,
                ech_doh.as_ref(),
                transient_pending,
                lockdown,
                plugin.as_ref(),
                &self.network,
                network,
                |recorded| started_by.cover_target(source, recorded),
                &cancel,
            )
            .await;
            match (run, started_by.after_lost_device()) {
                (Err(ProxyError::DeviceLost(cause)), LostDevicePlan::StartAgain) => warn!(
                    error = &*cause as &dyn std::error::Error,
                    "the network adapter went away under the start; starting again"
                ),
                (run, _) => break run,
            }
        };

        // Commit (or record the error) in the outer function, so the
        // only path that commits a session via `Posture::commit_session` is
        // strictly after start_inner has completed successfully.
        match result {
            Ok((session, meta)) => {
                // Tunnel is up: release the block-until-connected cover (drop →
                // disengage; already None when lockdown subsumed it — the standing
                // lockdown cover holds instead).
                drop(self.posture.take_pending());
                let tunnel = match config.tunnel_mode {
                    TunnelMode::Full => {
                        let built_on = network.known().cloned();
                        let seen = self.retry.as_ref().and_then(|retry| retry.seen.clone());
                        Some(restart::TunnelNetwork {
                            server: server_ip,
                            seen: seen.or_else(|| built_on.clone()),
                            built_on,
                        })
                    }
                    TunnelMode::SocksOnly => None,
                };
                self.posture.commit_session(RunningState::new(
                    session,
                    &meta,
                    source.clone(),
                    tunnel,
                    self.pace.not_before(),
                    &self.connection,
                ));
                self.connection.forget_failures();
                let diag = ProxyStartedDiag {
                    server: token_for(&config.server.id),
                    server_kind: server_kind(config.server.server.expose()),
                    server_family: Some(ip_family(server_ip)),
                    server_scope: Some(ip_scope(server_ip)),
                    server_port: config.server.server_port,
                    local_port: config.local_port,
                    tunnel_mode: tunnel_mode_label(&config.tunnel_mode),
                    udp_proxy_available: meta.udp_proxy_available,
                    ipv6_bypass_available: meta.ipv6_bypass_available,
                };
                info!(started = %dump!(&diag), "proxy started");
                match source {
                    SessionSource::Settings => record_connected(&self.settings, &config.server.id).await,
                    // Its server may be in no list.
                    SessionSource::Explicit(_) => {}
                }
                Ok(())
            }
            Err(ProxyError::Cancelled) => Err(self.cancelled_start()),
            Err(e) => {
                // Covered start failed: RETAIN the held cover (the posture keeps
                // it as `PendingStart`, so its Drop does NOT run) — the host stays
                // blocked, not leaked, until a later successful start, a user
                // stop/cancel, or a bridge restart. A retry reuses this single held
                // guard and its resolved IP.
                self.connection.record_error(e.to_string());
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
        self.posture.reap_taken();

        // A repair's corrected engage carries forward the ORIGINAL cover's `pin`; a fresh engage has no prior
        // cover to preserve, so `pin` (fresh from resolve, or a first same-host reuse) is correct as-is.
        let engaged_pin = repair_fallback.map_or(pin, |(_, original_pin)| original_pin);
        match routing.install_failclosed_cover(&lock, server_ip, ech_resolver_permit) {
            Ok(cover) => {
                self.posture.hold_pending(BlockedStart {
                    _published: self.connection.publish_held_cover(cover.stamp()),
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
                    self.connection.record_error(e.to_string());
                    return;
                };
                match routing.install_failclosed_cover(&lock, server_ip, old_permit) {
                    Ok(cover) => {
                        self.posture.hold_pending(BlockedStart {
                            _published: self.connection.publish_held_cover(cover.stamp()),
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
                        self.connection.record_error(e.to_string());
                    }
                    Err(e2) => {
                        warn!(
                            error = &e as &dyn std::error::Error,
                            restore_error = &e2 as &dyn std::error::Error,
                            "failed to engage BOTH the corrected and the previous fail-closed \
                             cover; host NOT blocked, proceeding open"
                        );
                        self.connection.record_error(e.to_string());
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
        routing: &R,
        config: &ProxyConfig,
        bootstrap: &crate::dns::bootstrap::BootstrapResolver,
        cancel: &CancellationToken,
    ) -> Result<crate::dns::bootstrap::Bootstrapped, ProxyError> {
        // Dropping the lookup leaves nothing behind.
        let resolved = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ProxyError::Cancelled),
            resolved = bootstrap.resolve(&config.server, &config.dns, || routing.default_interfaces()) => resolved,
        };
        resolved
            .inspect_err(|e| {
                warn!(
                    server = %token_for(&config.server.id),
                    server_kind = server_kind(config.server.server.expose()),
                    error = e as &dyn std::error::Error,
                    "DoH bootstrap resolution failed"
                )
            })
            .map_err(|e| match e {
                crate::dns::bootstrap::BootstrapError::OnlyIpv6Resolvers => ProxyError::OnlyIpv6Resolvers,
                e => ProxyError::DohBootstrap(e),
            })
    }

    /// Produce a committed [`Session`] without touching `self`.
    ///
    /// Every resource a phase acquires goes into one [`Session`] the moment it exists, so the `?` exits of
    /// [`Self::acquire`] need no unwinding of their own: on any `Err` this runs `Session::teardown`, the same
    /// release `stop` runs, and then settles the standing cover, before returning the error. For a connection that is not
    /// on record the kill switch's block is then down until the next run installs its own, also when the caller starts
    /// again after a lost device.
    /// The teardown observes no cancel token, so a cancel that arrives during it cannot cut it short.
    ///
    /// Once the packet engine has ended there is no tunnel, so every outcome but a cancel is then a failure:
    /// `DeviceLost` if the system took the adapter, `EngineStopped` otherwise.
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
        tun: &dyn Tun,
        known_lockdown: &KnownLockdownCell,
        own_group: &OwnGroup,
        plugin_source: &PluginSource,
        config: &ProxyConfig,
        server_ip: IpAddr,
        ech_doh: Option<&crate::dns::ech::EchDoh>,
        // Whether THIS attempt still holds a transient (block-until-connected)
        // cover, snapshotted by the caller before this call — `start_inner`
        // can only ever be reached with `Posture::Idle` or `PendingStart`
        // (never `Session`), so this bool is the whole of what the outer
        // posture can tell phase 4's reachability-probe gate below.
        transient_pending: bool,
        // `ProxyManager::effective_lockdown_intent` as the start began, which also
        // decided the transient cover. The install asks again, under the cover lock.
        lockdown: Intent,
        // The plugin the caller admitted before any start work, if the config
        // names one.
        plugin: Option<&AdmittedPlugin<'_>>,
        network_reader: &NetworkReader<R>,
        // Settled before the first route is changed.
        network: &mut NetworkBefore,
        // The target that the cover of a failed start is settled by, over the one on record.
        cover_target: impl FnOnce(Target) -> Target,
        cancel: &CancellationToken,
    ) -> Result<(Session<R, D, P::Running>, RunMeta), ProxyError> {
        debug!("start_inner entered");
        let mut session = Session::empty();
        let acquired = Self::acquire(
            &mut session,
            proxy,
            routing,
            dns,
            tun,
            known_lockdown,
            own_group,
            plugin_source,
            config,
            server_ip,
            ech_doh,
            transient_pending,
            lockdown,
            plugin,
            network_reader,
            network,
            cancel,
        )
        .await;
        let acquired = match session.dispatcher.as_mut() {
            Some(dispatcher) => over_device(dispatcher, acquired, cancel).await,
            None => acquired,
        };
        match acquired {
            Ok(meta) => Ok((session.commit(), meta)),
            Err(error) => {
                let torn = session.teardown(&mut |_| {}).await;
                // The start's own error is what returns; a proxy that also failed to stop is logged, never masked.
                if let Err(stop_err) = torn.proxy {
                    warn!(
                        error = &stop_err as &dyn std::error::Error,
                        "proxy did not stop cleanly while releasing a failed start"
                    );
                }
                Self::settle_failed_start_cover(routing, known_lockdown, cover_target, torn.standing_cover);
                Err(error)
            }
        }
    }

    /// What becomes of a failed start's standing cover ([`failed_start_cover_disposition`]): one section under the cover
    /// lock, as in [`Self::settle_standing_cover`]. Never `.await`s.
    fn settle_failed_start_cover(
        routing: &R,
        known_lockdown: &KnownLockdownCell,
        cover_target: impl FnOnce(Target) -> Target,
        cover: Option<R::Cover>,
    ) {
        let Some(cover) = cover else { return };
        let lock = routing.lock_covers();
        let intent = effective_intent(known_lockdown, routing.state_dir());
        let presence = routing.lockdown_cover_presence();
        let target = cover_target(target::load(routing.state_dir()));
        match failed_start_cover_disposition(intent, presence, &target) {
            CoverDisposition::ReleaseNow => cover.release(&lock),
            CoverDisposition::KeepEngaged => cover.disarm(),
        }
    }

    /// The phases of a start, each acquisition recorded in `session` the moment it exists, the proxy included. A
    /// `?` anywhere here leaves what was acquired in the session for [`Session::teardown`].
    ///
    /// Each long-running phase observes the supplied `cancel` token and returns `Err(ProxyError::Cancelled)`
    /// cooperatively. Two phases differ:
    /// - **Phase 2 (proxy.start)** is dropped, not awaited, on cancel. That is sound because a `Proxy` owns no async
    ///   cleanup obligation on an in-flight start.
    /// - **Phase 6 (routing.install)** is synchronous and checked at its boundary only: the route commands
    ///   cannot be interrupted from this process. The recovery-state-before-mutation ordering is
    ///   [`tun_engine::routing::SystemRouting::install`]'s contract.
    ///
    /// Phase 5 (`Tun::open`) waits for the TUN adapter's IP interfaces, and a cancel ends those waits. It returns only
    /// once no device is open, so a cancel still waits for a system call that is running.
    // DI params (the proxy/routing/dns seams + config + cancel + the
    // test-querier seam); bundling into a struct adds more noise than the warning.
    #[allow(clippy::too_many_arguments)]
    async fn acquire(
        session: &mut Session<R, D, Option<P::Running>>,
        proxy: &P,
        routing: &R,
        dns: &D,
        tun: &dyn Tun,
        known_lockdown: &KnownLockdownCell,
        own_group: &OwnGroup,
        plugin_source: &PluginSource,
        config: &ProxyConfig,
        server_ip: IpAddr,
        ech_doh: Option<&crate::dns::ech::EchDoh>,
        transient_pending: bool,
        lockdown: Intent,
        plugin: Option<&AdmittedPlugin<'_>>,
        network_reader: &NetworkReader<R>,
        network: &mut NetworkBefore,
        cancel: &CancellationToken,
    ) -> Result<RunMeta, ProxyError> {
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
                &server_host,
                config.server.server_port,
                Some(routing.state_dir()),
                routing.owner(),
                config.diagnostic_plugin_tap,
                cancel,
                ech_doh,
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
                blocked_ipv6: None,
                rules: LiveRules::default(),
            });
        }

        // Full mode: pre-load wintun.dll explicitly so we can give a
        // descriptive error if it's missing. See tun_engine::device::wintun.
        #[cfg(target_os = "windows")]
        tun_engine::device::wintun::ensure_loaded()?;

        // From here on a read of the routes can find what this start did to them.
        network.settle();
        routing.delete_leftover_routes()?;
        // What the tunnel is built over, read just before the two lookups below. Without an answer the earlier read stands.
        let live = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ProxyError::Cancelled),
            live = network_reader.read(None) => live,
        };
        if let Some(routes) = live.default_routes {
            *network = NetworkBefore::Known(Some(routes));
        }

        // The route to the server feeds the server bypass; each family's default interface feeds Bypass flows.
        let server_route = routing.default_gateway(server_ip)?;
        let bypass = bypass_upstream(routing.default_interfaces(), server_route.route());

        // Compile filter rules.
        let rules = LiveRules::new(RuleSet::from_user_rules(&config.filters));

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
            tun,
            known_lockdown,
            own_group,
            plugin_source,
            config,
            server_ip,
            transient_pending,
            lockdown,
            plugin.map(AdmittedPlugin::plugin),
            TunnelPlan {
                socks5_port,
                server_route,
                bypass,
                rules,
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
        tun: &dyn Tun,
        known_lockdown: &KnownLockdownCell,
        own_group: &OwnGroup,
        plugin_source: &PluginSource,
        config: &ProxyConfig,
        server_ip: IpAddr,
        transient_pending: bool,
        lockdown: Intent,
        plugin: Option<&crate::proxy::BundledPlugin>,
        plan: TunnelPlan,
        cancel: &CancellationToken,
    ) -> Result<RunMeta, ProxyError> {
        let TunnelPlan {
            socks5_port,
            server_route,
            bypass,
            rules,
            udp_proxy_available,
        } = plan;
        let upstream_has_ipv6 = bypass.ipv6_index.is_some();

        // Phase 3: build the in-TUN DNS endpoint + forwarder. Err on the
        // degenerate `dns.enabled && servers.is_empty()` config. Returns the
        // forwarder Arc so the gate can drive it without re-plumbing. The
        // outer `tokio::select!` re-emits Cancelled canonically.
        let (local_dns_endpoint, forwarder) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProxyError::Cancelled),
            r = build_local_dns(&config.dns, socks5_port, upstream_has_ipv6, cancel.clone()) => r?,
        };

        // Phase 4: blocking forwarder self-test gate. Runs synchronously
        // BEFORE Tun::open / routing.install / Dns::apply.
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
            // ABOUT to install (as `lockdown` says, since routing.install
            // for the standing cover runs after this gate) — because Hole's
            // OWN cover would classify the probe's egress as blocked and
            // mis-report it as censorship; keep the original self-test reason
            // instead.
            let cover = routing.lockdown_cover_presence();
            let cover_active =
                suppresses_reachability_probe(cover, transient_pending, lockdown.installs_standing_cover());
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

        // Phase 5: cancel checkpoint before the TUN is opened, which then
        // observes the token cooperatively while the device is built.
        if cancel.is_cancelled() {
            return Err(ProxyError::Cancelled);
        }
        let spec = TunSpec {
            local_port: socks5_port,
            own_server: std::net::SocketAddr::new(server_ip, config.server.server_port),
            bypass,
            plugin_name: plugin.map(|p| p.descriptor().name.to_string()),
            plugin_supports_udp: udp_proxy_available,
            half_close: hole_common::plugin::HalfClose::through(plugin.map(|p| p.descriptor())),
            rules: rules.clone(),
            local_dns_endpoint,
        };
        let Some(dispatcher) = tun.open(spec, cancel).await? else {
            return Err(ProxyError::Cancelled);
        };
        let dispatcher = session.dispatcher.insert(dispatcher);

        // The TUN device this start opened: the concrete OS object, never a name lookup (a name can resolve to someone
        // else's adapter). Dead once the device has closed, and each phase below asks at the moment it uses it.
        let tun_while_open = dispatcher.identity_while_open().clone();

        // The TUN's IPv6 verdict, read from the dispatcher because `Engine::build` has consumed the
        // device. Logged only.
        let tun_ipv6 = dispatcher.ipv6_assigned();

        // For the standing cover below. Here, because once the routes are in nothing may keep them waiting for it.
        let intent = intent_at_install(lockdown, effective_intent(known_lockdown, routing.state_dir()));
        if intent.installs_standing_cover() {
            look_for_own_group(own_group).await?;
        }

        // Phase 6: cancel checkpoint before routing.install (sync; mid-
        // call preemption isn't structurally possible — the route
        // commands are uninterruptible from our process).
        if cancel.is_cancelled() {
            return Err(ProxyError::Cancelled);
        }
        // Install the routes — NOW traffic starts flowing to the TUN.
        let splits = session.hold_routes(routing.install(&tun_while_open, server_ip, &server_route))?;
        // The families `splits` itself confirmed landed; see `RoutesInstalled::routed_families`.
        let routed = splits.routed_families();
        let blocked_ipv6 = splits.blocked_ipv6();
        info!(?tun_ipv6, ?bypass, "TUN routes installed");

        // Standing lockdown cover. Engaged only when intent is on; when off this block
        // is a no-op. Engaged AFTER routing.install (TUN exists => LUID resolvable)
        // and BEFORE Dns::apply, so the line is held the moment routes go live.
        // FAIL-FATAL: an engage error under intent-on aborts the start and the
        // session's teardown releases the routes — the opposite of the transient
        // cover's fail-open.
        let cover = until_rules_hold(cancel, || {
            install_standing_cover(
                routing,
                known_lockdown,
                own_group,
                plugin_source,
                lockdown,
                server_ip,
                &tun_while_open,
            )
        })
        .await?;
        session.hold_standing_cover(cover);

        // Phase 7: confine DNS egress to hole-tun and advertise the
        // configured resolver IPs on it, AFTER routes install so the OS
        // "best-route to DNS server" lookup resolves through the TUN.
        // OS UDP/53 to those IPs routes into hole-tun and is intercepted by
        // the in-TUN LocalDnsEndpoint; OS TCP/53 falls through the proxy
        // cascade to the real resolver over the tunnel. (No loopback :53
        // server.) Pass the FULL list: `apply` drops the resolvers of a family
        // that is not in `routed`.
        //
        // FAIL-FATAL on every error shape: Hole writes no DNS settings to an adapter it does not own,
        // so the WFP confinement (Windows) is the ONLY thing standing between OS DNS and the LAN
        // resolver; a degraded-but-running session here would be a silent leak on a session the UI
        // reports as connected. `Cancelled` and every other `DnsError` fail the start and the
        // session's teardown releases what it holds.
        if forwarder.is_some() {
            let advertise_ips: Vec<IpAddr> = config.dns.servers.clone();
            let tun = TunIdentity::of_open_device(&tun_while_open)?;
            session.dns = match dns.apply(advertise_ips, routed, tun, server_ip, cancel.clone()).await {
                Ok(a) => Some(a),
                Err(DnsError::Cancelled) => return Err(ProxyError::Cancelled),
                #[cfg(target_os = "windows")]
                Err(DnsError::Confine(e)) => return Err(ProxyError::DnsConfinementFailed { source: Box::new(e) }),
                Err(DnsError::NoRoutedResolver) => return Err(ProxyError::OnlyIpv6Resolvers),
                Err(DnsError::Io(e)) => return Err(ProxyError::Runtime(e)),
            };
        }

        Ok(RunMeta {
            udp_proxy_available,
            ipv6_bypass_available: upstream_has_ipv6 && blocked_ipv6.is_none(),
            blocked_ipv6,
            rules,
        })
    }

    /// End the session in response to `event`, which is never the user's Disconnect
    /// ([`Self::disconnect_and_open`]). The standing lockdown cover's fate comes from
    /// [`teardown_cover_disposition`], decided against the target that [`SessionEvent::cover_target`] names: for all but
    /// a session that is made again the *persisted* [`Target`] `event` moves it to (see
    /// [`persist_target`](Self::persist_target)).
    /// Routes/DNS/proxy/plugin tear down identically regardless of `event`.
    ///
    /// The posture is replaced with `Idle` up front. `Idle` is a no-op; `PendingStart` decides the held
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
        let _disconnecting = self.connection.begin(Change::Disconnecting);
        self.end(event, on_phase).await
    }

    /// [`Self::stop_with_progress`] inside a change that is under way.
    async fn end(&mut self, event: SessionEvent, mut on_phase: impl FnMut(StopPhase)) -> Result<(), ProxyError> {
        on_phase(StopPhase::PersistTarget);
        self.persist_target(move |current| target_after(current, event)).await;

        match self.end_posture(&mut on_phase).await {
            EndedPosture::Idle => Ok(()),
            EndedPosture::PendingStart(cover) => {
                // Fate of a block-until-connected cover a failed covered start
                // left engaged. Clear the stale error/death so this lands the same
                // clean state a stop of a session does.
                on_phase(StopPhase::SettleCover);
                match transient_cover_disposition(event) {
                    CoverDisposition::ReleaseNow => drop(cover),
                    CoverDisposition::KeepEngaged => cover.disarm(),
                }
                self.connection.forget_failures();
                Ok(())
            }
            EndedPosture::Session(torn, source) => {
                on_phase(StopPhase::SettleCover);
                self.settle_standing_cover(event, &source, torn.standing_cover);
                let res = torn.proxy;

                // Clear any error from a previous failed start, except on a GaveUp teardown:
                // `check_health` just set last_error/death_reason to explain why THIS session
                // ended, and clearing them here would erase that explanation before the GUI/toast
                // reads it.
                if !event.preserves_death_reason() {
                    self.connection.forget_failures();
                }
                res
            }
        }
    }

    /// The user's Disconnect. Ends whatever is running and lifts every block, whatever the posture, the Lockdown
    /// setting and the presence say. Lockdown stays as it is. Each step runs even when one before it failed, and
    /// logs its own failure; `Err` names what is left.
    pub async fn disconnect_and_open(&mut self, mut on_phase: impl FnMut(StopPhase)) -> Result<(), Vec<Leftover>> {
        let _disconnecting = self.connection.begin(Change::Disconnecting);
        self.end_retries();
        let mut left = Vec::new();

        on_phase(StopPhase::PersistTarget);
        if !self.persist_target(|_current| Target::Off).await {
            left.push(Leftover::Target);
        }

        let (cover, proxy) = match self.end_posture(&mut on_phase).await {
            EndedPosture::Idle => (None, Ok(())),
            EndedPosture::PendingStart(cover) => (Some(cover), Ok(())),
            EndedPosture::Session(torn, _) => (torn.standing_cover, torn.proxy),
        };
        if let Err(e) = proxy {
            // It tells how the proxy had ended. A returned `RunningProxy::stop` is the proof that it is down.
            warn!(
                error = &e as &dyn std::error::Error,
                "the proxy had ended with an error"
            );
        }

        for file in route_state::files(self.routing.state_dir(), self.routing.boot()) {
            match route_state::read(&file) {
                route_state::Found::Nothing => {}
                route_state::Found::Records(_) => {
                    error!("a route record is still there after the disconnect");
                    left.push(Leftover::Routes);
                }
                route_state::Found::Unreadable { path, cause } => {
                    error!(path = %path.display(), %cause, "the route record cannot be read after the disconnect");
                    left.push(Leftover::RoutesUnknown);
                }
            }
        }
        left.dedup();

        on_phase(StopPhase::SettleCover);
        let lock = self.routing.lock_covers();
        if self.release_covers(&lock, cover).is_err() {
            // The release may fail over an open host, so what the user hears is measured after it.
            let measured = self.routing.lockdown_cover_presence();
            left.extend(cover_left(measured, self.unreleased_covers.any_unmeasured()));
        }
        drop(lock);

        self.connection.forget_failures();
        if left.is_empty() {
            Ok(())
        } else {
            Err(left)
        }
    }

    /// Takes the posture down to `Idle`. The cover it held is the caller's to settle.
    async fn end_posture(&mut self, on_phase: &mut impl FnMut(StopPhase)) -> EndedPosture<R> {
        match std::mem::replace(&mut self.posture, Posture::Idle) {
            Posture::Idle => EndedPosture::Idle,
            Posture::PendingStart(b) => EndedPosture::PendingStart(b.cover),
            Posture::Session(state) => {
                let source = state.source.clone();
                let torn = state.into_session().teardown(on_phase).await;
                info!("proxy stopped");
                EndedPosture::Session(torn, source)
            }
        }
    }

    /// Settle the standing cover guard of a session from `source` that `event` ended: one section under the cover lock
    /// that reads the presence, the intent and the target, decides with `cover_step` and acts, so an Unblock cannot
    /// land between the decision and the act. The target is read from the record, not carried from
    /// `persist_target`: the teardown's phases awaited since it wrote it.
    fn settle_standing_cover(&mut self, event: SessionEvent, source: &SessionSource, cover: Option<R::Cover>) {
        let routing = Arc::clone(&self.routing);
        let lock = routing.lock_covers();
        let presence = routing.lockdown_cover_presence();
        let intent = self.effective_lockdown_intent();
        let target = event.cover_target(source, target::load(self.routing.state_dir()));
        let disposition = teardown_cover_disposition(intent, presence, &target);
        self.apply_cover_disposition(&lock, disposition, cover);
    }

    /// Act on a `cover_step` decision against the standing cover guard, under the cover lock.
    ///
    /// `Engage` is unreachable here: by the time a session's teardown runs,
    /// the TUN/routes it would need (`server_ip`, `TunIdentity`, the plugin)
    /// are already gone — engaging a fresh cover happens at connect time or
    /// at boot-time reconcile, never mid-teardown (`ipc::handle_lockdown`
    /// turning lockdown on mid-session only persists the intent: `turn_lockdown_on` installs nothing). Treating
    /// it like `Hold` is the safe direction: it never opens the host.
    fn apply_cover_disposition(&mut self, lock: &CoverLock, disposition: CoverDisposition, cover: Option<R::Cover>) {
        match disposition {
            // Logged there.
            CoverDisposition::ReleaseNow => drop(self.release_covers(lock, cover)),
            CoverDisposition::KeepEngaged => {
                if let Some(c) = cover {
                    c.disarm();
                }
            }
        }
    }

    /// Release every cover, the guard `cover` included. `Err`, once logged, if the host could not be confirmed open.
    fn release_covers(&self, lock: &CoverLock, cover: Option<R::Cover>) -> Result<(), ReleaseError> {
        // The guard's `Drop` can only warn on failure (see `failclosed::Cover`), so release through the confirmable
        // path first.
        let released = self.unreleased_covers.release_all(&*self.routing, lock);
        if let Err(e) = &released {
            tracing::warn!(
                error = e as &dyn std::error::Error,
                "lockdown cover release could not be confirmed"
            );
        }
        // After a confirmed release this guard is stale and deletes nothing. After a failed one it may be
        // either: a sweep that released only its kind has outdated it, one that released only the other kind
        // leaves it current to retry its own deletes.
        if let Some(c) = cover {
            c.release(lock);
        }
        released
    }

    /// Change the persisted [`Target`]. Runs before any teardown so `cover_step` in
    /// `settle_standing_cover` always reads the changed target, never a stale pre-write one: `cover_step`'s
    /// `Target::Off` arm ignores intent entirely while `Target::Connected`'s arm is intent-dependent, so which arm
    /// applies must already reflect why the session ends. `false`, once logged, if it was not saved: the settle reads
    /// the record as it stands.
    async fn persist_target(&mut self, change: impl FnOnce(Target) -> Target + Send + 'static) -> bool {
        let state_dir = self.routing.state_dir().to_path_buf();
        let owner = self.routing.owner();
        let outcome = tokio::task::spawn_blocking(move || {
            target::apply(&state_dir, &SecretStatePlacement::of_this_process(owner), change)
        })
        .await;
        match outcome {
            Ok(Ok(_)) => return true,
            Ok(Err(e)) => tracing::error!(
                error = &e as &dyn std::error::Error,
                "failed to persist target after session event; reading current disk state instead of guessing"
            ),
            Err(e) => tracing::error!(
                error = &e as &dyn std::error::Error,
                "target-persistence task panicked; the settle re-reads the on-disk target"
            ),
        }
        false
    }

    /// Replaces the filter rules of a session from [`SessionSource::Settings`]. Starts and stops nothing.
    pub fn swap_filters(&mut self, filters: &[FilterRule]) {
        let Some(running) = self.posture.session() else {
            return;
        };
        match &running.source {
            SessionSource::Settings => {
                running.rules.swap(RuleSet::from_user_rules(filters));
                info!("filter rules replaced");
            }
            SessionSource::Explicit(_) => {}
        }
    }

    /// Sync health check: detects a proxy task or plugin chain that exited on
    /// its own (e.g. shadowsocks panic, upstream connection failure, or a
    /// plugin process dying mid-session). Both report the same
    /// [`DEATH_REASON`]. Performs no teardown itself — it only records the
    /// failure and reports it as a [`SessionEvent::GaveUp`] for the caller to
    /// feed into [`Self::stop_with`], so the give-up path and the cover
    /// decision it drives share the one teardown implementation instead of a
    /// hand-copy.
    ///
    /// **Error-discard note**: this function cannot await the dead
    /// handle, so the underlying task's `io::Result` is discarded.
    /// Callers that need the task's error must use `stop_with().await`
    /// instead. Not made async because every caller would then have to
    /// be made async too.
    pub fn check_health(&mut self) -> Option<SessionEvent> {
        error!("{} exited unexpectedly", self.posture.session()?.ended_part()?);
        self.connection.record_death(DEATH_REASON);
        Some(SessionEvent::GaveUp)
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

// Diagnostics =========================================================================================================

/// Stable human-readable label for a `TunnelMode` — used by
/// `ProxyStartedDiag` so the dump output doesn't vary with Debug
/// formatting changes.
fn tunnel_mode_label(mode: &TunnelMode) -> &'static str {
    match mode {
        TunnelMode::Full => "full",
        TunnelMode::SocksOnly => "socks_only",
    }
}

/// Run `attempt`, a change to the firewall rules, until no other program changes them under it, or `cancel` is
/// cancelled. A paced re-check: each try reads the rules again, and in the pause an Unblock that waits for the cover
/// lock gets it.
async fn until_rules_hold<T>(
    cancel: &CancellationToken,
    mut attempt: impl FnMut() -> Result<T, tun_engine::RoutingError>,
) -> Result<T, ProxyError> {
    let mut waiting = false;
    loop {
        match attempt() {
            Err(e @ tun_engine::RoutingError::RulesChanged) => {
                if !waiting {
                    waiting = true;
                    warn!(
                        error = &e as &dyn std::error::Error,
                        "trying again until the rules hold still"
                    );
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(ProxyError::Cancelled),
                    () = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                }
            }
            done => return Ok(done?),
        }
    }
}

/// [`Routing::admit_own_traffic`], and again while another program changes the rules under it, until `repeat_until` is
/// cancelled. `None`: one try. Each is one section under the cover lock. The group is looked for again before the first.
///
/// On the blocking pool, since it can wait for the cover lock and changes the firewall.
pub(crate) async fn admit<R: Routing>(
    routing: &Arc<R>,
    own_group: &OwnGroup,
    plugin_source: &PluginSource,
    repeat_until: Option<&CancellationToken>,
) -> Result<(), ProxyError> {
    let (routing, own_group, cancel) = (Arc::clone(routing), own_group.clone(), repeat_until.cloned());
    let plugin_source = plugin_source.clone();
    let runtime = tokio::runtime::Handle::current();
    let task = tokio::task::spawn_blocking(move || {
        own_group.look_again();
        let attempt = || {
            let lock = routing.lock_covers();
            routing.admit_own_traffic(&lock, own_group.own_programs(&plugin_source).as_ref())
        };
        match cancel {
            Some(cancel) => runtime.block_on(until_rules_hold(&cancel, attempt)),
            None => Ok(attempt()?),
        }
    });
    task.await
        .unwrap_or_else(|panicked| Err(ProxyError::Runtime(panicked.into())))
}

/// [`OwnGroup::look_again`], on the blocking pool.
async fn look_for_own_group(own_group: &OwnGroup) -> Result<(), ProxyError> {
    let own_group = own_group.clone();
    tokio::task::spawn_blocking(move || own_group.look_again())
        .await
        .map_err(|panicked| ProxyError::Runtime(panicked.into()))
}

/// What a release that could not be confirmed left, from the presence `measured` after it and
/// [`UnreleasedCovers::any_unmeasured`]. `None`: the network is open, or, on `NotPermitted`, nothing of this bridge's
/// own is left. Only `Live` says that a block is there: `Recorded` is Hole's own record, which the operating system did
/// not confirm.
fn cover_left(measured: CoverPresence, any_unmeasured: bool) -> Option<Leftover> {
    use tun_engine::routing::CoverPresence as Probed;
    match measured {
        Probed::Live => Some(Leftover::Cover),
        Probed::Recorded { .. } => Some(Leftover::CoverUnknown),
        Probed::Indeterminate => Some(Leftover::CoverUnknown),
        Probed::Unreachable => Some(Leftover::CoverUnknown),
        Probed::NotPermitted => any_unmeasured.then_some(Leftover::CoverUnknown),
        Probed::Absent => any_unmeasured.then_some(Leftover::CoverUnknown),
    }
}

pub(crate) fn effective_intent(known: &KnownLockdownCell, state_dir: &std::path::Path) -> Intent {
    known.get().over(lockdown_state::load_intent(state_dir))
}

/// Keeps with the server `id` that a connect reached it. The session is up whatever becomes of the record.
async fn record_connected(settings: &Arc<SettingsStore>, id: &str) {
    let store = Arc::clone(settings);
    let id = id.to_owned();
    match tokio::task::spawn_blocking(move || store.record_connected(&id)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!(
            error = &e as &dyn std::error::Error,
            "the server's validation could not be saved"
        ),
        Err(e) => error!(
            error = &e as &dyn std::error::Error,
            "saving the server's validation panicked"
        ),
    }
}

/// Install the standing cover, one section under the cover lock so the lock is never held across an `.await`.
///
/// Whether to install is asked here, from the record and [`KnownLockdown`] as they are now, not only from the intent the
/// start `began` with ([`intent_at_install`]): the work in between can take long enough for the tray's Unblock
/// (`handle_unblock`, which takes no `state.proxy` lock) to land. The Unblock holds the lock through its release and its
/// writes of both, so the read and the install cannot straddle it, and it counts also when it could save nothing.
///
/// Whether this process has the group is read under the lock too: this replaces the rules in force, and an access refresh
/// that took the group and added its permit to them did so before the lock was taken here.
fn install_standing_cover<R: Routing>(
    routing: &R,
    known_lockdown: &KnownLockdownCell,
    own_group: &OwnGroup,
    plugin_source: &PluginSource,
    began: Intent,
    server_ip: IpAddr,
    tun: &Weak<TunIdentity>,
) -> Result<Option<R::Cover>, tun_engine::RoutingError> {
    let lock = routing.lock_covers();
    let now = effective_intent(known_lockdown, lock.state_dir());
    if !intent_at_install(began, now).installs_standing_cover() {
        return Ok(None);
    }
    let tun = TunIdentity::of_open_device(tun)?;
    let own = own_group.own_programs(plugin_source);
    let cover = routing.install_lockdown(&lock, server_ip, &tun, own.as_ref())?;
    // The record can be lost while this block stands. A reconnect that only knew the record would then keep the block,
    // which is for the old server and TUN, or connect without one.
    known_lockdown.set(&lock, KnownLockdown::SeenOn);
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

#[cfg(test)]
#[path = "proxy_manager_tests.rs"]
pub(crate) mod proxy_manager_tests;

#[cfg(test)]
#[path = "proxy_manager_release_tests.rs"]
mod proxy_manager_release_tests;

#[cfg(test)]
#[path = "proxy_manager_lockdown_permit_tests.rs"]
mod proxy_manager_lockdown_permit_tests;

#[cfg(test)]
#[path = "proxy_manager_admission_tests.rs"]
mod proxy_manager_admission_tests;

#[cfg(test)]
#[path = "proxy_manager_lost_device_tests.rs"]
mod proxy_manager_lost_device_tests;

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

#[cfg(test)]
#[path = "proxy_manager_bypass_rule_e2e_tests.rs"]
mod proxy_manager_bypass_rule_e2e_tests;

#[cfg(test)]
#[path = "proxy_manager_lost_server_route_e2e_tests.rs"]
mod proxy_manager_lost_server_route_e2e_tests;
