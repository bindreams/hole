// `CancellationToken::new` is pervasive across these tests as the test
// harness's root signal; module-level allow per clippy.toml's
// "Bridge cancellation contract" sanctioned-test-file exception.
#![allow(clippy::disallowed_methods)]

use super::*;
use crate::dns::forwarder::UpstreamCause;
use crate::ended::ended_tests::already_ended;
use crate::ended::{watched, Ended};
use crate::proxy::{Proxy, ProxyError, RunningProxy, TrafficCounters, TrafficTotals};
use crate::target::Target;
use crate::test_support::doh_stub::FailingQuerier;
use crate::test_support::mock_tun::MockTun;
use crate::test_support::plugin_install::{
    empty_install, fake_install_with_unspawnable_ex_ray, install_with_built_ex_ray,
};
use crate::test_support::{explicit, target_records};
use crate::traffic::TrafficMetrics;
use hole_common::config::ServerEntry;
use hole_common::protocol::ProxyConfig;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tun_engine::gateway::{BypassUpstream, DefaultInterfaces, GatewayError, GatewayInfo, NextHop, ServerRoute};
use tun_engine::routing::failclosed::{lockdown_state, CoverKind, CoverLock, InstallStamp, OwnPrograms, ReleaseError};
use tun_engine::routing::{
    self, state as route_state, InstallFailure, InstallResult, InstalledRoutes, RouteId, RoutedFamilies,
    RoutesInstalled, Routing,
};
use tun_engine::{RoutingError, TunIdentity};

/// What a client is told, asked of the manager.
impl<P: Proxy, R: Routing, D: Dns> ProxyManager<P, R, D> {
    /// Installs `chain` as the live session's plugin chain. Panics when no session is running.
    pub(crate) fn set_plugin_chain(&mut self, chain: crate::proxy::plugin::PluginChain) {
        let state_dir = self.routing.state_dir().to_path_buf();
        let Posture::Session(running) = &mut self.posture else {
            panic!("set_plugin_chain: no running session");
        };
        running.session.expect_plugins(state_dir);
        running.session.hold_plugin_chain(chain);
    }

    pub(crate) fn uptime_secs(&self) -> u64 {
        self.connection.report().uptime_secs
    }

    pub(crate) fn death_reason(&self) -> Option<&'static str> {
        self.connection.report().death_reason
    }

    pub(crate) fn ipv6_bypass_available(&self) -> bool {
        self.connection.report().ipv6_bypass_available
    }

    pub(crate) fn sample_traffic(&self) -> Option<TrafficMetrics> {
        self.connection.sample_traffic().map(|(metrics, _uptime)| metrics)
    }

    pub(crate) fn blocked_until_connected(&self) -> bool {
        self.connection.blocked_until_connected()
    }

    pub(crate) fn last_error(&self) -> Option<String> {
        self.connection.last_error()
    }
}

// MockProxy ===========================================================================================================

/// Thread-safe test instrumentation shared between `MockProxy` (the factory)
/// and the `MockRunning` handles it issues. Each test constructs one and
/// clones `Arc` fields out before handing the mock to `ProxyManager::new`.
#[derive(Default)]
pub(crate) struct MockProxyState {
    pub(crate) start_calls: AtomicU32,
    /// Completed `RunningProxy::stop` calls.
    pub(crate) stop_calls: AtomicU32,
    /// `RunningProxy::stop` counts the call and then reports an error.
    pub(crate) fail_stop: AtomicBool,
    pub(crate) fail_start: AtomicBool,
    /// If true, `MockRunning::ended` has ended: simulates a crashed ss task for `check_health_detects_crashed_task`.
    pub(crate) crashed: AtomicBool,
    /// Last shadowsocks Config passed to `start` — lets tests assert
    /// which local instances a start produced (e.g. the pure-VPN
    /// internal ephemeral SOCKS5 instance).
    pub(crate) last_config: std::sync::Mutex<Option<shadowsocks_service::config::Config>>,
    /// Cumulative traffic counters surfaced via `MockRunning::traffic_counters`.
    /// Tests `fetch_add` to simulate tunnel traffic. Zeroed on every
    /// successful `start`, mirroring the fresh `FlowStat` a new
    /// shadowsocks `Server` creates.
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    /// When `Some`, dropping a [`MockRunning`] appends "proxy" to this log.
    drop_log: std::sync::Mutex<Option<crate::test_support::EventLog>>,
}

pub(crate) struct MockProxy {
    state: Arc<MockProxyState>,
    /// If Some, `start` awaits this gate before returning — used to park
    /// start mid-flight so cancellation tests can fire the cancel token
    /// while the future is suspended in `proxy.start(...)`.
    start_gate: Option<Arc<tokio::sync::Notify>>,
    /// If Some, `start` fires this sender on entry — before awaiting
    /// `start_gate`. Lets tests park until `start` is *known* to be in
    /// flight, instead of sleeping. One-shot per MockProxy.
    start_entered: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    /// If Some, run on every `start` once it is past the gate — where
    /// production's plugin chain has already recorded its pid.
    start_hook: Option<Box<dyn Fn() + Send + Sync>>,
}

impl MockProxyState {
    /// Record "proxy" in `log` whenever a running handle is dropped.
    pub(crate) fn log_drops_to(&self, log: crate::test_support::EventLog) {
        *self.drop_log.lock().unwrap() = Some(log);
    }
}

impl MockProxy {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(MockProxyState::default()),
            start_gate: None,
            start_entered: std::sync::Mutex::new(None),
            start_hook: None,
        }
    }

    pub(crate) fn failing_start() -> Self {
        let m = Self::new();
        m.state.fail_start.store(true, Ordering::SeqCst);
        m
    }

    pub(crate) fn with_start_gate(gate: Arc<tokio::sync::Notify>) -> Self {
        let mut m = Self::new();
        m.start_gate = Some(gate);
        m
    }

    pub(crate) fn with_start_hook(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.start_hook = Some(Box::new(hook));
        self
    }

    pub(crate) fn with_entered_signal(mut self, tx: oneshot::Sender<()>) -> Self {
        self.start_entered = std::sync::Mutex::new(Some(tx));
        self
    }

    pub(crate) fn state_handle(&self) -> Arc<MockProxyState> {
        Arc::clone(&self.state)
    }
}

impl Proxy for MockProxy {
    type Running = MockRunning;

    async fn start(&self, config: shadowsocks_service::config::Config) -> Result<MockRunning, ProxyError> {
        *self.state.last_config.lock().unwrap() = Some(config);
        // Fire entered signal BEFORE awaiting the gate.
        if let Some(tx) = self.start_entered.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(gate) = self.start_gate.as_ref() {
            gate.notified().await;
        }
        if let Some(hook) = self.start_hook.as_ref() {
            hook();
        }
        self.state.start_calls.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_start.load(Ordering::SeqCst) {
            return Err(ProxyError::Runtime(io::Error::other("mock start failure")));
        }
        // Fresh session ⇒ fresh counters (production: a new Server
        // creates a new FlowStat).
        self.state.bytes_in.store(0, Ordering::SeqCst);
        self.state.bytes_out.store(0, Ordering::SeqCst);
        let (task, ended) = watched(std::future::pending());
        Ok(MockRunning {
            state: Arc::clone(&self.state),
            handle: Some(tokio::spawn(task)),
            ended,
        })
    }
}

pub(crate) struct MockRunning {
    state: Arc<MockProxyState>,
    handle: Option<JoinHandle<io::Result<()>>>,
    ended: Ended,
}

impl RunningProxy for MockRunning {
    fn ended(&self) -> Ended {
        match self.state.crashed.load(Ordering::SeqCst) {
            true => already_ended(),
            false => self.ended.clone(),
        }
    }

    async fn stop(mut self) -> Result<(), ProxyError> {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
        self.state.stop_calls.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_stop.load(Ordering::SeqCst) {
            return Err(ProxyError::Runtime(io::Error::other("mock stop failure")));
        }
        Ok(())
    }

    fn traffic_counters(&self) -> Arc<dyn TrafficCounters> {
        self.state.clone()
    }
}

impl TrafficCounters for MockProxyState {
    fn totals(&self) -> TrafficTotals {
        TrafficTotals {
            bytes_in: self.bytes_in.load(Ordering::SeqCst),
            bytes_out: self.bytes_out.load(Ordering::SeqCst),
        }
    }
}

impl Drop for MockRunning {
    fn drop(&mut self) {
        if let Some(log) = self.state.drop_log.lock().unwrap().as_ref() {
            log.lock().unwrap().push("proxy");
        }
        // Mirror `ShadowsocksRunning::drop` best-effort abort. Without this,
        // the task leaks for the remainder of the test process.
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

/// What the session of `pm` does with a new TCP flow to `domain`.
pub(crate) fn session_decides<P: Proxy, R: Routing, D: Dns>(
    pm: &ProxyManager<P, R, D>,
    domain: &str,
) -> hole_common::config::FilterAction {
    use crate::filter::engine::{decide, ConnInfo, L4Proto};
    let session = pm.posture.session().expect("a session");
    let flow = ConnInfo {
        dst: "192.0.2.1:443".parse().unwrap(),
        domain: Some(domain.to_owned()),
        proto: L4Proto::Tcp,
    };
    decide(&session.rules.current(), &flow).action
}

// MockRouting =========================================================================================================

/// What a test runs when a cover install begins.
type InstallHook = Box<dyn FnOnce() + Send>;

pub(crate) struct MockRoutingState {
    pub(super) install_calls: AtomicU32,
    pub(crate) teardown_calls: AtomicU32,
    pub(crate) fail_install: AtomicBool,
    fail_gateway: AtomicBool,
    pub(crate) cover_engage_calls: AtomicU32,
    pub(crate) cover_disengage_calls: AtomicU32,
    pub(crate) lockdown_engage_calls: AtomicU32,
    pub(crate) lockdown_disengage_calls: AtomicU32,
    pub(crate) fail_lockdown: AtomicBool,
    /// Each entry makes one `install_lockdown` answer `RulesChanged`, after cancelling the token if there is one.
    pub(crate) changed_rules: std::sync::Mutex<Vec<Option<CancellationToken>>>,
    /// Hole's own programs as each `admit_own_traffic` call was told of them.
    pub(crate) admissions: std::sync::Mutex<Vec<Option<OwnPrograms>>>,
    /// What the next `admit_own_traffic` calls fail with, the last entry first, and a start each one cancels. Empty:
    /// the call succeeds.
    pub(crate) admission_failures: std::sync::Mutex<Vec<(Option<CancellationToken>, RoutingError)>>,
    fail_cover: AtomicBool,
    /// Number of `release_all_covers` calls, so a test can assert the
    /// unconditional escape fired exactly once (or not at all).
    pub(crate) release_all_calls: AtomicU32,
    /// `release_all_covers` fails when set, for the kinds in `failed_release`.
    pub(crate) fail_release: AtomicBool,
    pub(crate) failed_release: std::sync::Mutex<Vec<CoverKind>>,
    /// The guard's own `Drop` (mirroring the real `Cover::drop` calling `lockdown_disengage`) leaves the measured
    /// presence untouched instead of clearing it when set. The Drop is a second release attempt only after a FAILED
    /// sweep (after a successful one the guard is stale and deletes nothing), so this simulates BOTH real attempts
    /// failing to confirm, the only scenario in which the OS cover can genuinely remain engaged.
    pub(crate) fail_lockdown_disengage_on_drop: AtomicBool,
    /// Last `server_ip` passed to `install`, so a test can assert the bypass
    /// route received the DoH-resolved IP (not a system-resolved one).
    last_install_server_ip: std::sync::Mutex<Option<IpAddr>>,
    /// The `server_route` passed to the last `install`.
    last_install_route: std::sync::Mutex<Option<ServerRoute>>,
    /// The LUID of the TUN of each `install` that found it open.
    install_luids: std::sync::Mutex<Vec<u64>>,
    /// The TUN of the last `install`, kept as `SystemRouting` keeps it.
    last_install_tun: std::sync::Mutex<Weak<TunIdentity>>,
    /// The LUID of the TUN each installed standing cover lets out.
    lockdown_luids: std::sync::Mutex<Vec<u64>>,
    /// The next `install` finds no interface to add a split route on.
    pub(crate) lose_next_tun: AtomicBool,
    /// Runs once, as the next `install` has succeeded.
    after_install: std::sync::Mutex<Option<InstallHook>>,
    /// Hole's own programs as the last `install_lockdown` call was told of them.
    pub(crate) last_lockdown_own: std::sync::Mutex<Option<Option<OwnPrograms>>>,
    /// The server the last installed standing cover lets out.
    pub(crate) last_lockdown_server_ip: std::sync::Mutex<Option<IpAddr>>,
    /// Last `server_ip` passed to `install_failclosed_cover`, so a test can assert
    /// the cover permits exactly the resolved server IP.
    last_cover_server_ip: std::sync::Mutex<Option<IpAddr>>,
    /// Last `resolver_ip` passed to `install_failclosed_cover`, so a test can
    /// assert the cover permits exactly the ONE pinned resolver (or none).
    last_cover_resolver_ip: std::sync::Mutex<Option<IpAddr>>,
    /// `install_failclosed_cover` fails whenever its `resolver_ip` argument
    /// is a MEMBER of this set, succeeding for every other value — lets a
    /// test simulate "the corrected permit fails to engage, but the previous
    /// one still would" (a singleton set) for the stale-permit repair's
    /// compensating restore, or "both the corrected AND the restore fail"
    /// (a set containing both values) for the double-failure fail-open path.
    /// `fail_cover` (always-fail) is unaffected and takes priority.
    fail_cover_for_resolvers: std::sync::Mutex<std::collections::HashSet<Option<IpAddr>>>,
    /// `install_failclosed_cover` calls, counted at ENTRY, before any failure
    /// the mock injects: tells "never tried" from "tried and refused", which
    /// `cover_engage_calls` (counted only on success) cannot.
    pub(crate) cover_engage_attempts: AtomicU32,
    /// Runs once, at the entry of the next `install_failclosed_cover` or `install_lockdown`, under the cover lock
    /// the caller holds: a test parks the install here to put another party's release behind it.
    on_install: std::sync::Mutex<Option<(u32, InstallHook)>>,
    /// Counted at the entry of each, before it can be held.
    pub(crate) presence_probes: AtomicU32,
    /// Runs once, at the entry of the next presence probe.
    pub(crate) on_presence_probe: std::sync::Mutex<Option<InstallHook>>,
    /// What happened, in order: an install's "engage begins" (the park hook) and "engage ends", a sweep's "release"
    /// (or "release failed"), a split-route teardown's "routes", a server-bypass teardown's "bypass", and a
    /// standing guard's drop that deleted, "lockdown".
    pub(crate) events: crate::test_support::EventLog,
    /// `install` excludes any [`RouteId`] in this set from the persisted
    /// `installed` list — simulates a route whose `add` failed (e.g. another
    /// VPN already holds that prefix), analogous to `fail_cover_for_resolvers`.
    fail_routes_for: std::sync::Mutex<std::collections::HashSet<RouteId>>,
    /// The `installed` set `MockRoutes::drop` saw — the routes a test's mock
    /// teardown "tore down". Under the fail-closed contract, a successful
    /// install's `installed` is always the full planned set, so this is
    /// currently only exercised to prove no teardown ran at all (`is_none()`
    /// in `partial_route_failure_fails_closed_and_clears_state`).
    pub(crate) last_teardown_installed: std::sync::Mutex<Option<Vec<RouteId>>>,
    /// What `lockdown_cover_presence` reports — a test's stand-in for the OS
    /// probe, settable independently of whether any session is running.
    pub(crate) cover_presence: std::sync::Mutex<tun_engine::routing::CoverPresence>,
    /// What `upstream` answers; `None`: the read fails.
    pub(crate) upstream: std::sync::Mutex<Option<tun_engine::gateway::Upstream>>,
    /// How often it was read.
    pub(crate) upstream_reads: tokio::sync::watch::Sender<u32>,
    /// Runs in the next read, once that has its answer.
    pub(crate) on_upstream_read: std::sync::Mutex<Option<InstallHook>>,
    pub(crate) net_changes: crate::test_support::net_changes::Announcer,
    /// What `enters_tun` answers.
    pub(crate) server_enters_tun: AtomicBool,
    /// Runs in the next teardown of a session's split routes.
    pub(crate) on_teardown: std::sync::Mutex<Option<InstallHook>>,
}

impl Default for MockRoutingState {
    fn default() -> Self {
        Self {
            install_calls: AtomicU32::new(0),
            teardown_calls: AtomicU32::new(0),
            fail_install: AtomicBool::new(false),
            fail_gateway: AtomicBool::new(false),
            cover_engage_calls: AtomicU32::new(0),
            cover_disengage_calls: AtomicU32::new(0),
            lockdown_engage_calls: AtomicU32::new(0),
            lockdown_disengage_calls: AtomicU32::new(0),
            fail_lockdown: AtomicBool::new(false),
            changed_rules: std::sync::Mutex::new(Vec::new()),
            admissions: std::sync::Mutex::new(Vec::new()),
            admission_failures: std::sync::Mutex::new(Vec::new()),
            fail_cover: AtomicBool::new(false),
            release_all_calls: AtomicU32::new(0),
            fail_release: AtomicBool::new(false),
            failed_release: std::sync::Mutex::new(vec![CoverKind::Transient, CoverKind::Lockdown]),
            fail_lockdown_disengage_on_drop: AtomicBool::new(false),
            last_install_server_ip: std::sync::Mutex::new(None),
            last_install_route: std::sync::Mutex::new(None),
            install_luids: std::sync::Mutex::default(),
            last_install_tun: std::sync::Mutex::new(Weak::new()),
            lockdown_luids: std::sync::Mutex::default(),
            lose_next_tun: AtomicBool::new(false),
            after_install: std::sync::Mutex::default(),
            last_lockdown_own: std::sync::Mutex::new(None),
            last_lockdown_server_ip: std::sync::Mutex::new(None),
            last_cover_server_ip: std::sync::Mutex::new(None),
            last_cover_resolver_ip: std::sync::Mutex::new(None),
            fail_cover_for_resolvers: std::sync::Mutex::new(std::collections::HashSet::new()),
            cover_engage_attempts: AtomicU32::new(0),
            on_install: std::sync::Mutex::new(None),
            presence_probes: AtomicU32::new(0),
            on_presence_probe: std::sync::Mutex::new(None),
            events: Arc::default(),
            fail_routes_for: std::sync::Mutex::new(std::collections::HashSet::new()),
            last_teardown_installed: std::sync::Mutex::new(None),
            cover_presence: std::sync::Mutex::new(tun_engine::routing::CoverPresence::Absent),
            upstream: std::sync::Mutex::new(Some(crate::test_support::upstream::over_ipv4(7))),
            upstream_reads: tokio::sync::watch::Sender::new(0),
            on_upstream_read: std::sync::Mutex::default(),
            net_changes: Default::default(),
            server_enters_tun: AtomicBool::new(false),
            on_teardown: std::sync::Mutex::default(),
        }
    }
}

impl MockRoutingState {
    pub(crate) fn install_luids(&self) -> Vec<u64> {
        self.install_luids.lock().unwrap().clone()
    }

    pub(crate) fn lockdown_luids(&self) -> Vec<u64> {
        self.lockdown_luids.lock().unwrap().clone()
    }

    /// Runs `hook` once the next `install` has succeeded.
    pub(crate) fn after_next_install(&self, hook: impl FnOnce() + Send + 'static) {
        *self.after_install.lock().unwrap() = Some(Box::new(hook));
    }

    /// Runs `hook` as the next cover install begins.
    pub(crate) fn on_next_cover_install(&self, hook: impl FnOnce() + Send + 'static) {
        *self.on_install.lock().unwrap() = Some((0, Box::new(hook)));
    }

    fn run_on_install(&self) {
        let hook = {
            let mut armed = self.on_install.lock().unwrap();
            match armed.as_mut() {
                Some((skip, _)) if *skip > 0 => {
                    *skip -= 1;
                    None
                }
                Some(_) => armed.take().map(|(_, hook)| hook),
                None => None,
            }
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Park the install after `skip` more installs have gone through: the install reports "engage begins", signals
    /// the returned receiver, and waits for the returned sender before it completes. A test holds another party
    /// (the tray's Unblock) behind the cover lock the install is under, then lets the install go.
    fn park_install(self: &Arc<Self>, skip: u32) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let state = Arc::clone(self);
        *self.on_install.lock().unwrap() = Some((
            skip,
            Box::new(move || {
                state.events.lock().unwrap().push("engage begins");
                entered_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            }),
        ));
        (entered_rx, go_tx)
    }
}

pub(crate) struct MockRouting {
    state: Arc<MockRoutingState>,
    /// Directory where the crash-recovery state file is written. Each
    /// `MockRouting` owns its own `state_dir` — in production,
    /// `SystemRouting::new(state_dir, owner)` does the same. Tests hand the
    /// routing a `TempDir` (see `new_manager`) to keep writes isolated.
    state_dir: PathBuf,
    /// What `default_gateway` returns, as the hop of a bypass.
    server_route: GatewayInfo,
    /// The routes of an earlier session that `delete_leftover_routes` fails to delete the first time; empty: none.
    leftover: std::sync::Mutex<Vec<RouteId>>,
    /// What `default_interfaces` answers for IPv4: an interface index, or the error it fails with.
    default_ipv4: Result<Option<u32>, fn() -> GatewayError>,
    /// What `default_interfaces` answers for IPv6.
    default_ipv6: Result<Option<u32>, fn() -> GatewayError>,
    blocks_ipv6: bool,
    /// The prefixes an install routes.
    splits: Vec<routing::split::SplitPrefix>,
}

/// The route `MockRouting`'s lookups return by default; its interface is also the IPv4 default interface.
fn mock_ethernet_route() -> GatewayInfo {
    GatewayInfo {
        next_hop: NextHop::Via(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        interface_name: "MockEthernet".into(),
        interface_index: 7,
        #[cfg(target_os = "windows")]
        interface_luid: 7 << 24,
        ipv4_available: true,
        ipv6_available: false,
    }
}

impl MockRouting {
    pub(crate) fn new(state_dir: PathBuf) -> Self {
        Self {
            state: Arc::new(MockRoutingState::default()),
            state_dir,
            server_route: mock_ethernet_route(),
            leftover: std::sync::Mutex::default(),
            default_ipv4: Ok(Some(mock_ethernet_route().interface_index)),
            default_ipv6: Ok(None),
            blocks_ipv6: false,
            splits: routing::split_prefixes().to_vec(),
        }
    }

    /// An install routes IPv4 alone, as over a TUN without IPv6.
    fn without_tun_ipv6(mut self) -> Self {
        self.splits.retain(|prefix| !prefix.is_ipv6());
        self
    }

    /// The route names `name`, standing in for a foreign VPN adapter (`dns_apply_targets_only_the_hole_tun`).
    fn with_gateway_interface_name(mut self, name: &str) -> Self {
        self.server_route.interface_name = name.into();
        self
    }

    fn with_server_route(mut self, server_route: GatewayInfo) -> Self {
        self.server_route = server_route;
        self
    }

    pub(crate) fn with_leftover(mut self, routes: Vec<RouteId>) -> Self {
        self.leftover = std::sync::Mutex::new(routes);
        self
    }

    fn with_default_interfaces(
        mut self,
        ipv4: Result<Option<u32>, fn() -> GatewayError>,
        ipv6: Result<Option<u32>, fn() -> GatewayError>,
    ) -> Self {
        self.default_ipv4 = ipv4;
        self.default_ipv6 = ipv6;
        self
    }

    /// Each install blocks IPv6.
    fn with_blocked_ipv6(mut self) -> Self {
        self.blocks_ipv6 = true;
        self
    }

    fn failing_install(state_dir: PathBuf) -> Self {
        let m = Self::new(state_dir);
        m.state.fail_install.store(true, Ordering::SeqCst);
        m
    }

    pub(crate) fn failing_gateway(state_dir: PathBuf) -> Self {
        let m = Self::new(state_dir);
        m.state.fail_gateway.store(true, Ordering::SeqCst);
        m
    }

    fn failing_lockdown(state_dir: PathBuf) -> Self {
        let m = Self::new(state_dir);
        m.state.fail_lockdown.store(true, Ordering::SeqCst);
        m
    }

    /// Every split route of one family this platform installs, in install order.
    pub(crate) fn splits_of(ipv6: bool) -> Vec<RouteId> {
        routing::split_prefixes()
            .iter()
            .filter(|prefix| prefix.is_ipv6() == ipv6)
            .map(|prefix| RouteId::Split(*prefix))
            .collect()
    }

    /// `install` succeeds but excludes `ids` from the persisted/returned
    /// `installed` set — simulating a partial route failure (e.g. another
    /// VPN already holding one of the split prefixes).
    pub(crate) fn failing_routes(state_dir: PathBuf, ids: impl IntoIterator<Item = RouteId>) -> Self {
        let m = Self::new(state_dir);
        m.state.fail_routes_for.lock().unwrap().extend(ids);
        m
    }

    pub(crate) fn state(&self) -> Arc<MockRoutingState> {
        Arc::clone(&self.state)
    }
}

impl Routing for MockRouting {
    type Splits = MockRoutes;
    type Bypass = MockBypass;

    fn install(
        &self,
        tun: &Weak<TunIdentity>,
        server_ip: IpAddr,
        server_route: &ServerRoute,
    ) -> InstallResult<MockRoutes, MockBypass> {
        let Some(identity) = tun.upgrade() else {
            return Err(RoutingError::TunClosed.into());
        };
        if self.state.lose_next_tun.swap(false, Ordering::SeqCst) {
            return Err(RoutingError::RouteSetup("no interface has the LUID".into()).into());
        }
        let tun_name = identity.alias().to_owned();
        self.state.install_luids.lock().unwrap().push(identity.luid());
        drop(identity);
        let route = server_route.route();
        self.state.install_calls.fetch_add(1, Ordering::SeqCst);
        *self.state.last_install_server_ip.lock().unwrap() = Some(server_ip);
        *self.state.last_install_route.lock().unwrap() = Some(server_route.clone());
        *self.state.last_install_tun.lock().unwrap() = tun.clone();

        // Narrowed by `fail_routes_for` — a real partial install (e.g.
        // another VPN already holding one of the split prefixes) never
        // records the failed id, matching `SystemRouting::install`'s
        // per-command checkpointing.
        let fail_routes_for = self.state.fail_routes_for.lock().unwrap();
        let planned = routing::planned_routes(server_ip, server_route, &self.splits);
        let installed: Vec<RouteId> = planned
            .iter()
            .copied()
            .filter(|id| !fail_routes_for.contains(id))
            .collect();
        drop(fail_routes_for);

        // Match `SystemRouting::install`'s critical ordering: write the
        // state file BEFORE any route mutation (or in this case, before
        // the fail flag is checked). This keeps the file-lifecycle tests
        // honest — they observe the same write-then-clear behavior.
        let persisted = route_state::RouteState {
            tun_name,
            server_ip,
            interface_name: route.interface_name.clone(),
            original_gateway: route.gateway_ip(),
            route_form: route.next_hop.into(),
            luids: None,
            installed: installed.clone(),
        };
        route_state::write(&route_state::file(&self.state_dir), &persisted, None)
            .map_err(|e| RoutingError::RouteSetup(format!("mock persist failed: {e}")))?;

        if self.state.fail_install.load(Ordering::SeqCst) {
            // Defensive: match `SystemRouting::install`'s error path —
            // clear the stale file we just wrote.
            let _ = route_state::remove(&route_state::file(&self.state_dir));
            return Err(RoutingError::RouteSetup("mock install failure".into()).into());
        }

        // All or nothing, as the real install.
        if installed.len() != planned.len() {
            // Fail closed as `rollback_and_record` does: the splits are rolled back, and a bypass that went in is
            // handed back with the error, its guard owning a record that names only it. Unlike there, every split
            // delete confirms.
            let file = route_state::file(&self.state_dir);
            let holds_bypass = installed.contains(&RouteId::ServerBypass);
            if holds_bypass {
                let record = route_state::RouteState {
                    installed: vec![RouteId::ServerBypass],
                    ..persisted
                };
                route_state::write(&file, &record, None)
                    .map_err(|e| RoutingError::RouteSetup(format!("mock persist failed: {e}")))?;
            } else {
                let _ = route_state::remove(&file);
            }
            let bypass = holds_bypass.then(|| MockBypass {
                state: Arc::clone(&self.state),
                state_dir: self.state_dir.clone(),
            });
            return Err(InstallFailure {
                error: RoutingError::RouteSetup(format!(
                    "route install incomplete: {}/{} routes confirmed",
                    installed.len(),
                    planned.len()
                )),
                bypass,
            });
        }

        // A guard whatever the server: which servers get no bypass is `SystemRouting`'s rule, not this mock's.
        let bypass = Some(MockBypass {
            state: Arc::clone(&self.state),
            state_dir: self.state_dir.clone(),
        });
        let hook = self.state.after_install.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(InstalledRoutes {
            splits: MockRoutes {
                state: Arc::clone(&self.state),
                installed,
                blocked_ipv6: self
                    .blocks_ipv6
                    .then_some(tun_engine::routing::BlockedIpv6 { server: server_ip }),
            },
            bypass,
        })
    }

    fn delete_leftover_routes(&self) -> Result<(), RoutingError> {
        let routes = std::mem::take(&mut *self.leftover.lock().unwrap());
        match routes.is_empty() {
            true => Ok(()),
            false => Err(tun_engine::LeftoverRoutes {
                routes,
                unreadable_record: None,
            }
            .into()),
        }
    }

    fn default_gateway(&self, _dest: IpAddr) -> Result<ServerRoute, RoutingError> {
        if self.state.fail_gateway.load(Ordering::SeqCst) {
            return Err(crate::test_support::mock_gateway_failure());
        }
        Ok(ServerRoute::NeedsBypass(self.server_route.clone()))
    }

    fn default_interfaces(&self) -> DefaultInterfaces {
        if self.state.fail_gateway.load(Ordering::SeqCst) {
            return DefaultInterfaces {
                ipv4: Err(crate::test_support::mock_gateway_error()),
                ipv6: Err(crate::test_support::mock_gateway_error()),
            };
        }
        DefaultInterfaces {
            ipv4: self.default_ipv4.map_err(|failure| failure()),
            ipv6: self.default_ipv6.map_err(|failure| failure()),
        }
    }

    fn upstream(&self) -> Result<tun_engine::gateway::Upstream, RoutingError> {
        let hook = self.state.on_upstream_read.lock().unwrap().take();
        let stated = self.state.upstream.lock().unwrap().clone();
        self.state.upstream_reads.send_modify(|reads| *reads += 1);
        if let Some(hook) = hook {
            hook();
        }
        stated.ok_or_else(crate::test_support::mock_gateway_failure)
    }

    type NetChanges = crate::test_support::net_changes::StatedNetChanges;

    fn net_changes(&self) -> std::io::Result<Self::NetChanges> {
        Ok(self.state.net_changes.subscribe())
    }

    fn has_default_route(&self) -> Result<bool, RoutingError> {
        unreachable!("only the diagnostics poll reads it")
    }

    fn enters_tun(&self, _dest: IpAddr) -> Result<bool, RoutingError> {
        Ok(self.state.server_enters_tun.load(Ordering::SeqCst))
    }

    type Cover = MockCover;

    fn install_failclosed_cover(
        &self,
        lock: &CoverLock,
        server_ip: IpAddr,
        resolver_ip: Option<IpAddr>,
    ) -> Result<MockCover, RoutingError> {
        self.state.cover_engage_attempts.fetch_add(1, Ordering::SeqCst);
        self.state.run_on_install();
        if self.state.fail_cover.load(Ordering::SeqCst) {
            return Err(RoutingError::RouteSetup("mock cover failure".into()));
        }
        if self
            .state
            .fail_cover_for_resolvers
            .lock()
            .unwrap()
            .contains(&resolver_ip)
        {
            return Err(RoutingError::RouteSetup("mock cover failure for this resolver".into()));
        }
        *self.state.last_cover_server_ip.lock().unwrap() = Some(server_ip);
        *self.state.last_cover_resolver_ip.lock().unwrap() = resolver_ip;
        self.state.cover_engage_calls.fetch_add(1, Ordering::SeqCst);
        self.state.events.lock().unwrap().push("engage ends");
        Ok(MockCover {
            state: Arc::clone(&self.state),
            lockdown: false,
            stamp: lock.stamp_install(CoverKind::Transient),
        })
    }

    fn install_lockdown(
        &self,
        lock: &CoverLock,
        server_ip: IpAddr,
        tun: &TunIdentity,
        own: Option<&OwnPrograms>,
    ) -> Result<MockCover, RoutingError> {
        self.state.run_on_install();
        if self.state.fail_lockdown.load(Ordering::SeqCst) {
            return Err(RoutingError::RouteSetup("mock lockdown failure".into()));
        }
        if let Some(cancelled) = self.state.changed_rules.lock().unwrap().pop() {
            if let Some(token) = cancelled {
                token.cancel();
            }
            return Err(RoutingError::RulesChanged);
        }
        *self.state.last_lockdown_server_ip.lock().unwrap() = Some(server_ip);
        *self.state.last_lockdown_own.lock().unwrap() = Some(own.cloned());
        self.state.lockdown_luids.lock().unwrap().push(tun.luid());
        self.state.lockdown_engage_calls.fetch_add(1, Ordering::SeqCst);
        self.state.events.lock().unwrap().push("engage ends");
        // Mirrors the real OS: a successful engage is what a subsequent
        // `lockdown_cover_presence` probe would find.
        *self.state.cover_presence.lock().unwrap() = tun_engine::routing::CoverPresence::Live;
        Ok(MockCover {
            state: Arc::clone(&self.state),
            lockdown: true,
            stamp: lock.stamp_install(CoverKind::Lockdown),
        })
    }

    fn admit_own_traffic(&self, _lock: &CoverLock, own: Option<&OwnPrograms>) -> Result<(), RoutingError> {
        self.state.admissions.lock().unwrap().push(own.cloned());
        let Some((cancelled, failure)) = self.state.admission_failures.lock().unwrap().pop() else {
            return Ok(());
        };
        if let Some(token) = cancelled {
            token.cancel();
        }
        Err(failure)
    }

    fn lock_covers(&self) -> CoverLock {
        CoverLock::acquire(self.state_dir())
    }

    fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn owner(&self) -> Option<(u32, u32)> {
        None
    }

    fn boot(&self) -> Option<&route_state::BootId> {
        static THIS_START: std::sync::LazyLock<route_state::BootId> =
            std::sync::LazyLock::new(|| route_state::BootId::new("this").unwrap());
        Some(&THIS_START)
    }

    fn release_all_covers(&self, lock: &CoverLock) -> Result<(), ReleaseError> {
        self.state.release_all_calls.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_release.load(Ordering::SeqCst) {
            self.state.events.lock().unwrap().push("release failed");
            return Err(ReleaseError {
                failed: self.state.failed_release.lock().unwrap().clone(),
                cause: RoutingError::RouteSetup("mock release_all_covers failure".into()),
            });
        }
        // All or nothing: the mock answers with the table's stated outcome and never models a sweep that
        // releases one kind and fails the other. A success outdates every guard; a failure outdates none.
        self.state.events.lock().unwrap().push("release");
        *self.state.cover_presence.lock().unwrap() = tun_engine::routing::CoverPresence::Absent;
        lock.outdate_stamps(CoverKind::Transient);
        lock.outdate_stamps(CoverKind::Lockdown);
        Ok(())
    }

    fn lockdown_cover_presence(&self) -> tun_engine::routing::CoverPresence {
        self.state.presence_probes.fetch_add(1, Ordering::SeqCst);
        let hook = self.state.on_presence_probe.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        *self.state.cover_presence.lock().unwrap()
    }
}

pub(crate) struct MockRoutes {
    state: Arc<MockRoutingState>,
    /// The routes `install` actually recorded — mirrors `SystemSplitRoutes.installed`.
    installed: Vec<RouteId>,
    blocked_ipv6: Option<tun_engine::routing::BlockedIpv6>,
}

impl Drop for MockRoutes {
    fn drop(&mut self) {
        self.state.teardown_calls.fetch_add(1, Ordering::SeqCst);
        self.state.events.lock().unwrap().push("routes");
        *self.state.last_teardown_installed.lock().unwrap() = Some(self.installed.clone());
        let hook = self.state.on_teardown.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// The server-bypass guard: logs "bypass" to `events` when dropped and, released last as in production, removes the
/// route record.
pub(crate) struct MockBypass {
    state: Arc<MockRoutingState>,
    state_dir: PathBuf,
}

impl Drop for MockBypass {
    fn drop(&mut self) {
        self.state.events.lock().unwrap().push("bypass");
        let _ = route_state::remove(&route_state::file(&self.state_dir));
    }
}

impl RoutesInstalled for MockRoutes {
    /// The families of the routes `MockRouting::install` confirmed (narrowed by `fail_routes_for`).
    fn routed_families(&self) -> RoutedFamilies {
        RoutedFamilies::of(&self.installed)
    }

    fn blocked_ipv6(&self) -> Option<tun_engine::routing::BlockedIpv6> {
        self.blocked_ipv6
    }
}

pub(crate) struct MockCover {
    state: Arc<MockRoutingState>,
    /// Whether this guard holds the standing lockdown cover (vs the transient
    /// fail-closed cover) — selects which disengage counter Drop bumps, mirroring
    /// the kind-aware `failclosed::Cover`.
    lockdown: bool,
    /// Which install this guard came from, as the real guards carry it: a guard a later install or a completed
    /// sweep outdated disengages nothing.
    stamp: InstallStamp,
}

impl MockCover {
    /// What a disengage does, as the real guard's does: counted and, for the standing cover, the presence probe
    /// stops finding it.
    fn disengage(state: &MockRoutingState, lockdown: bool) {
        if lockdown {
            state.lockdown_disengage_calls.fetch_add(1, Ordering::SeqCst);
            state.events.lock().unwrap().push("lockdown");
            // Mirrors the real OS: an actual disengage (not `disarm`, after which
            // the real guard's `Drop` disengages nothing) is what a
            // subsequent `lockdown_cover_presence` probe would no longer find
            // — UNLESS this Drop's own disengage attempt is simulated as
            // failing to confirm too (`fail_lockdown_disengage_on_drop`).
            if !state.fail_lockdown_disengage_on_drop.load(Ordering::SeqCst) {
                *state.cover_presence.lock().unwrap() = tun_engine::routing::CoverPresence::Absent;
            }
        } else {
            state.cover_disengage_calls.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for MockCover {
    fn drop(&mut self) {
        self.stamp
            .release_on_drop(|_| Self::disengage(&self.state, self.lockdown));
    }
}

impl tun_engine::routing::CoverGuard for MockCover {
    /// Mirror `failclosed::Cover::disarm`: consume the guard so it disengages
    /// nothing and the disengage counter does NOT move — the cutover persists the
    /// cover instead of disengaging it. The mock holds nothing to empty, so it
    /// skips its `Drop` outright.
    fn disarm(self) {
        std::mem::forget(self);
    }

    /// Under the held lock a drop IS the explicit release, so this is one, after the lock-dir check the real guards
    /// make.
    fn release(self, lock: &CoverLock) {
        self.stamp.assert_held_under(lock);
        drop(self);
    }

    fn stamp(&self) -> InstallStamp {
        self.stamp
    }
}

// MockRouting lockdown instrumentation ================================================================================
//
// These exercise the mock seam directly (no ProxyManager) so the later
// standing-guard lifecycle tests (engage / fail-FATAL / disengage) can rely on
// the counters, fail flag, and kind-aware Drop dispatch being correct.

#[skuld::test]
fn mock_install_lockdown_records_engage_and_drop_records_disengage() {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let state = routing.state();

    let cover = routing
        .install_lockdown(
            &routing.lock_covers(),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            &TunIdentity::synthetic(0xFEED, "hole-tun"),
            None,
        )
        .expect("lockdown engages");
    assert_eq!(state.lockdown_engage_calls.load(Ordering::SeqCst), 1);
    // The transient-cover counter must NOT move — the two covers are distinct.
    assert_eq!(state.cover_engage_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.lockdown_disengage_calls.load(Ordering::SeqCst), 0);

    drop(cover);
    assert_eq!(state.lockdown_disengage_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.cover_disengage_calls.load(Ordering::SeqCst), 0);
}

#[skuld::test]
fn a_stale_guard_release_after_a_completed_sweep_deletes_nothing() {
    // The stamp rule the real guards follow: a completed sweep took what the guard held, so its later drop (or
    // release) must not disengage a second time.
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let state = routing.state();
    let transient = routing
        .install_failclosed_cover(&routing.lock_covers(), IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), None)
        .unwrap();
    let standing = routing
        .install_lockdown(
            &routing.lock_covers(),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            &TunIdentity::synthetic(0xFEED, "hole-tun"),
            None,
        )
        .unwrap();
    assert!(transient.is_current() && standing.is_current());

    routing.release_all_covers(&routing.lock_covers()).unwrap();
    assert!(!transient.is_current() && !standing.is_current());
    drop(transient);
    drop(standing);

    assert_eq!(state.cover_disengage_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
}

/// A disposition log says a cover was released only when this call released a cover still in force: a cover an
/// Unblock already took is dropped silently.
#[skuld::test]
fn releasing_a_held_cover_reports_it_only_when_it_was_still_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let held = |routing: &MockRouting| {
        let cover = routing
            .install_failclosed_cover(&routing.lock_covers(), IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), None)
            .unwrap();
        Posture::<MockProxy, MockRouting, SystemDns>::PendingStart(BlockedStart {
            _published: Connection::default().publish_held_cover(cover.stamp()),
            cover,
            host: "proxy.example".into(),
            server_ip: IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            pin: crate::dns::ech::PinSource::NoQueryNeeded,
            resolver_permit: None,
        })
    };

    let state = routing.state();
    let disengaged = || state.cover_disengage_calls.load(Ordering::SeqCst);

    let mut current = held(&routing);
    assert!(current.release_pending(&routing.lock_covers()));
    assert!(matches!(current, Posture::Idle));
    assert_eq!(disengaged(), 1, "the cover in force is disengaged once");

    let mut taken = held(&routing);
    let lock = routing.lock_covers();
    routing.release_all_covers(&lock).unwrap();
    assert!(!taken.release_pending(&lock));
    drop(lock);
    assert!(matches!(taken, Posture::Idle));
    assert_eq!(disengaged(), 1, "a guard an Unblock outdated disengages nothing itself");

    let lock = routing.lock_covers();
    assert!(!Posture::<MockProxy, MockRouting, SystemDns>::Idle.release_pending(&lock));
    assert_eq!(disengaged(), 1, "no held cover, nothing to disengage");
}

#[skuld::test]
fn a_failed_release_leaves_a_guard_current_so_its_drop_retries() {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let state = routing.state();
    let transient = routing
        .install_failclosed_cover(&routing.lock_covers(), IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), None)
        .unwrap();
    state.fail_release.store(true, Ordering::SeqCst);

    assert!(routing.release_all_covers(&routing.lock_covers()).is_err());
    assert!(transient.is_current());
    drop(transient);

    assert_eq!(state.cover_disengage_calls.load(Ordering::SeqCst), 1);
}

#[skuld::test]
fn mock_failing_lockdown_returns_err_without_recording() {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::failing_lockdown(dir.path().to_path_buf());
    let state = routing.state();

    let result = routing.install_lockdown(
        &routing.lock_covers(),
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        &TunIdentity::synthetic(0xFEED, "hole-tun"),
        None,
    );
    assert!(result.is_err(), "failing_lockdown must return Err");
    assert_eq!(state.lockdown_engage_calls.load(Ordering::SeqCst), 0);
}

// Helpers =============================================================================================================

pub(crate) fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

/// A covered start's coverage with the Unblock count read now, as the IPC handler reads it when the start begins.
pub(crate) fn covered_now<P: Proxy, R: Routing, D: Dns>(pm: &ProxyManager<P, R, D>) -> Coverage {
    Coverage::Covered {
        unblock_snapshot: pm.unblock_generation_handle().load(Ordering::SeqCst),
    }
}

/// Current-thread, unlike `rt()`: `tokio::time::pause()` panics on a
/// multi-thread runtime. For tests that drive the DNS self-test gate against
/// a closed/black-holed real socket, where the gate's own bound is seconds,
/// not milliseconds, and this box's `rt()` tests must not grow by it.
pub(super) fn current_thread_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Build a `ProxyManager` backed by a fresh `TempDir`. Caller must hold
/// the returned `TempDir` for the scope of the manager so its contents
/// (any written `bridge-routes.json`) live until drop.
fn new_manager(proxy: MockProxy) -> (ProxyManager<MockProxy, MockRouting>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
    (pm, dir)
}

/// `new_manager` returning the `MockRoutingState` handle, so a test can read
/// the `server_ip` that `install` received — without a test-only reader on the
/// production manager API.
fn new_manager_capturing(
    proxy: MockProxy,
) -> (
    ProxyManager<MockProxy, MockRouting>,
    Arc<MockRoutingState>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let state = routing.state();
    let pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
    (pm, state, dir)
}

/// `new_manager` variant that allows supplying a preconfigured `MockRouting`
/// (e.g. `MockRouting::failing_install` or `failing_gateway`). Used by the
/// routing/gateway failure tests.
fn new_manager_with_routing(
    proxy: MockProxy,
    routing: MockRouting,
    dir: tempfile::TempDir,
) -> (ProxyManager<MockProxy, MockRouting>, tempfile::TempDir) {
    let pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
    (pm, dir)
}

/// Build a manager over `routing` with the lockdown intent seeded to `enabled` in
/// the routing's state directory, which is where `start_inner` reads
/// `bridge-lockdown.json`. The manager resolves bundled plugins in a fake
/// install whose `ex-ray` resolves but cannot run (see
/// [`fake_install_with_unspawnable_ex_ray`], whose exe feeds `set_bridge_exe_for_test`), so a start naming `ex-ray` engages
/// any cover and then fails at the spawn, whatever this host has installed. The
/// caller keeps the `TempDir` alive.
fn new_manager_with_lockdown(
    proxy: MockProxy,
    routing: MockRouting,
    enabled: bool,
) -> ProxyManager<MockProxy, MockRouting> {
    lockdown_state::set_enabled(&routing.lock_covers(), enabled, None).unwrap();
    let install_exe = fake_install_with_unspawnable_ex_ray(routing.state_dir());
    let mut pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
    pm.set_bridge_exe_for_test(install_exe);
    pm
}

/// `new_manager_with_routing` variant that also substitutes `MockDns` for
/// `SystemDns`, so a unit test can reach Phase 7 (`Dns::apply`) and inspect
/// what it was called with, without touching the host's real OS DNS.
fn new_manager_with_dns(
    proxy: MockProxy,
    routing: MockRouting,
    dns: crate::test_support::mock_dns::MockDns,
    dir: tempfile::TempDir,
) -> (
    ProxyManager<MockProxy, MockRouting, crate::test_support::mock_dns::MockDns>,
    tempfile::TempDir,
) {
    let pm = ProxyManager::new_with_dns(proxy, routing, dns, MockTun::new(), OwnGroup::unneeded());
    (pm, dir)
}

pub(crate) fn test_config() -> ProxyConfig {
    ProxyConfig {
        server: ServerEntry {
            id: "test-id".into(),
            name: "test-server".into(),
            server: "127.0.0.1".into(),
            server_port: 8388,
            password: "test".into(),
            method: "aes-256-gcm".into(),
            plugin: None,
            plugin_opts: None,
            validation: None,
        },
        local_port: 1080,
        tunnel_mode: hole_common::protocol::TunnelMode::Full,
        filters: Vec::new(),
        // dns.enabled = false skips the forwarder self-test gate in happy-path tests:
        // MockProxy binds no TCP listener, so the forwarder's Socks5Connector to
        // `127.0.0.1:1080` would cost up to TUNNEL_QUERY_TIMEOUT on every test. Tests that
        // exercise the gate enable DNS explicitly (see the self_test mod).
        dns: hole_common::config::DnsConfig {
            enabled: false,
            ..hole_common::config::DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    }
}

/// `plugin_opts` for a plugin config that actually reaches ex-ray's ECH
/// switch: TLS enabled via the bare `tls` flag, a domain `host` (ECH needs
/// an SNI domain to key its DoH lookup on — an absent, empty, or IP-literal
/// `host` means ex-ray dials with an IP-literal `ServerName`, so
/// `ApplyECH` bails before ever dialing DoH), `ech` left at its `auto`
/// default (`crates/ex-ray/config.go`;
/// `third_party/v2ray-core/transport/internet/tls/ech.go`). Bare
/// `plugin = Some("ex-ray")` with no options — TCP-only, no `tls`, no
/// `host` — never reaches ECH at all regardless of `ech-doh`; tests that
/// need a real cover permit or an ECH-posture warning must opt in via this
/// constant, matching a real postern config
/// (`a_postern_config_composes_into_holes_pinned_url` in plugin.rs).
const ECH_CAPABLE_OPTS: &str = "tls;host=cdn.example";

// Tests ===============================================================================================================

/// A Full-mode start reaches `Dns::apply` once the forwarder answers. `MockProxy` binds nothing,
/// so the phase-4 self-test gate would fail first; `Socks5DnsUpstream` serves as the real listener
/// at `config.local_port` and `MockDns` stands in for `SystemDns`, so the start clears the gate
/// and reaches phase 7.
#[skuld::test]
fn start_reaches_dns_apply_when_the_forwarder_answers() {
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = crate::test_support::mock_dns::MockDns::new();
        let dns_state = dns.state_handle();

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let (mut pm, _dir) = new_manager_with_dns(MockProxy::new(), routing, dns, dir);

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        pm.start(&config).await.unwrap();

        assert_eq!(dns_state.calls().len(), 1, "Dns::apply must be called exactly once");

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// `Routing::install`, `Routing::install_lockdown` and `Dns::apply` are each given the device the start opened. The
/// identity is synthetic here, so this is no naming guard: macOS's kernel-assigned naming is pinned by
/// `dispatcher_privileged_tests.rs::dispatcher_opens_tun_names_the_interface_it_opened`.
#[skuld::test]
fn install_and_lockdown_name_the_device_dns_was_given() {
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = crate::test_support::mock_dns::MockDns::new();
        let dns_state = dns.state_handle();

        let dir = tempfile::tempdir().unwrap();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let routing_state = routing.state();
        let mock_tun = MockTun::new();
        let tun = mock_tun.state();
        let mut pm = ProxyManager::new_with_dns(MockProxy::new(), routing, dns, mock_tun, OwnGroup::unneeded());
        assert!(
            pm.standing_cover_expected(),
            "HARNESS: the lockdown intent set above must make install_lockdown reachable"
        );

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        pm.start(&config).await.unwrap();

        let opened = [tun.identity(0).luid()];
        assert_eq!(routing_state.install_luids(), opened);
        assert_eq!(routing_state.lockdown_luids(), opened);
        let dns_luids: Vec<u64> = dns_state.calls().iter().map(|call| call.luid).collect();
        assert_eq!(dns_luids, opened);

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// `SystemRouting` tells Hole's routes from the machine's only while the identity it was handed is alive.
#[skuld::test]
fn the_tun_handed_to_install_is_alive_until_the_session_stops() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let routing_state = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let tun_is_open = || routing_state.last_install_tun.lock().unwrap().upgrade().is_some();

        pm.start(&test_config()).await.unwrap();
        assert!(tun_is_open(), "the session runs");

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert!(!tun_is_open(), "the stop closed the device");
    });
}

#[skuld::test]
fn start_transitions_to_running() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        assert_eq!(pm.state(), ProxyState::Stopped);

        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);
        assert!(pm.uptime_secs() == 0 || pm.uptime_secs() == 1);

        // Cleanup
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn stop_transitions_to_stopped() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Stopped);
    });
}

#[skuld::test]
fn stop_when_stopped_is_noop() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        assert_eq!(pm.state(), ProxyState::Stopped);

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Stopped);
    });
}

#[skuld::test]
fn start_when_running_returns_already_running() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.start(&test_config()).await.unwrap();

        let err = pm.start(&test_config()).await.unwrap_err();
        assert!(matches!(err, ProxyError::AlreadyRunning));

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn start_failure_stays_stopped() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::failing_start());
        let err = pm.start(&test_config()).await.unwrap_err();

        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(pm.last_error().is_some());
        assert!(err.to_string().contains("mock start failure"));
    });
}

#[skuld::test]
fn route_failure_rolls_back_proxy() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::failing_install(dir.path().to_path_buf());
        let routing_state = routing.state();

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        let err = pm.start(&test_config()).await.unwrap_err();

        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(err.to_string().contains("mock install failure"));
        // Proxy was started before routing.install was called.
        assert_eq!(proxy_state.start_calls.load(Ordering::SeqCst), 1);
        // install_calls incremented once (the failing call).
        assert_eq!(routing_state.install_calls.load(Ordering::SeqCst), 1);
        // `MockRoutes` was never returned, so the teardown counter stayed at 0.
        assert_eq!(routing_state.teardown_calls.load(Ordering::SeqCst), 0);
        assert!(pm.last_error().is_some());
    });
}
#[skuld::test]
fn route_failure_stops_the_proxy_it_started() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::failing_install(dir.path().to_path_buf());
        let routing_state = routing.state();

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        pm.start(&test_config()).await.unwrap_err();

        assert_eq!(
            proxy_state.stop_calls.load(Ordering::SeqCst),
            1,
            "a start that fails after proxy.start must stop the proxy it started"
        );
        assert_eq!(routing_state.teardown_calls.load(Ordering::SeqCst), 0);
    });
}

// A failed start releases what it acquired ----------------------------------------------------------------------------

/// What a failed start had acquired by the time it failed, and so what must have been released.
struct Acquired {
    proxy: bool,
    routes: bool,
    /// The order the routing mock saw the releases in.
    events: &'static [&'static str],
}

/// The mock handles a failed-start row watches.
pub(super) struct Watched {
    pub(super) proxy: Arc<MockProxyState>,
    pub(super) routing: Arc<MockRoutingState>,
    dns: Arc<crate::test_support::mock_dns::MockDnsState>,
}

pub(super) type DnsManager = ProxyManager<MockProxy, MockRouting, crate::test_support::mock_dns::MockDns>;

/// A manager over fresh mocks. `lockdown` seeds the kill-switch intent, so the start installs the standing cover.
pub(super) fn watched_manager(
    proxy: MockProxy,
    routing: MockRouting,
    dns: crate::test_support::mock_dns::MockDns,
    lockdown: bool,
) -> (DnsManager, Watched) {
    if lockdown {
        lockdown_state::set_enabled(&routing.lock_covers(), true, None).unwrap();
    }
    let watched = Watched {
        proxy: proxy.state_handle(),
        routing: routing.state(),
        dns: dns.state_handle(),
    };
    (
        ProxyManager::new_with_dns(proxy, routing, dns, MockTun::new(), OwnGroup::unneeded()),
        watched,
    )
}

/// What the start released must be exactly what it acquired, and a stop afterwards must find nothing left to stop.
async fn assert_failed_start_released(label: &str, pm: &mut DnsManager, watched: &Watched, acquired: &Acquired) {
    let proxy_stops = u32::from(acquired.proxy);
    let route_teardowns = u32::from(acquired.routes);
    assert_eq!(
        pm.state(),
        ProxyState::Stopped,
        "{label}: a failed start leaves no session"
    );
    assert_eq!(
        watched.proxy.stop_calls.load(Ordering::SeqCst),
        proxy_stops,
        "{label}: proxy.stop() runs once for a started proxy and never for one that was not"
    );
    assert_eq!(
        watched.routing.teardown_calls.load(Ordering::SeqCst),
        route_teardowns,
        "{label}: routes are torn down iff they were installed"
    );
    assert!(
        !watched.dns.shutdown_called(),
        "{label}: DNS was never applied, so there is nothing to restore"
    );
    assert_eq!(
        *watched.routing.events.lock().unwrap(),
        acquired.events,
        "{label}: release order"
    );

    pm.disconnect_and_open(|_| {}).await.unwrap();
    assert_eq!(
        watched.proxy.stop_calls.load(Ordering::SeqCst),
        proxy_stops,
        "{label}: stop after a failed start must not stop the proxy again"
    );
}

/// `test_config` with the DNS forwarder on, pointed at `local_port`'s SOCKS5 listener.
pub(super) fn forwarder_config(local_port: u16) -> ProxyConfig {
    let mut config = test_config();
    config.local_port = local_port;
    config.dns.enabled = true;
    config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
    config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];
    config
}

#[skuld::test]
fn a_failed_start_stops_exactly_what_it_started() {
    use crate::test_support::mock_dns::{FailKind, MockDns};
    rt().block_on(async {
        // The proxy itself fails: nothing was acquired.
        {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::failing_start(),
                MockRouting::new(dir.path().to_path_buf()),
                MockDns::new(),
                false,
            );
            pm.start(&test_config()).await.unwrap_err();
            let acquired = Acquired {
                proxy: false,
                routes: false,
                events: &[],
            };
            assert_failed_start_released("proxy start fails", &mut pm, &watched, &acquired).await;
        }

        // Cancelled while parked inside proxy.start: the start future is dropped before a handle exists.
        {
            let dir = tempfile::tempdir().unwrap();
            let gate = Arc::new(tokio::sync::Notify::new());
            let (entered_tx, entered_rx) = oneshot::channel();
            let proxy = MockProxy::with_start_gate(gate.clone()).with_entered_signal(entered_tx);
            let (mut pm, watched) =
                watched_manager(proxy, MockRouting::new(dir.path().to_path_buf()), MockDns::new(), false);
            let token = CancellationToken::new();
            let config = test_config();
            {
                let source = explicit(&config);
                let start = pm.start_cancellable(&source, Coverage::Uncovered, token.clone());
                tokio::pin!(start);
                tokio::select! {
                    _ = &mut start => panic!("start cannot finish while parked in proxy.start"),
                    r = entered_rx => r.expect("MockProxy::start never entered"),
                }
                token.cancel();
                assert!(matches!(start.await, Err(ProxyError::Cancelled)));
            }
            gate.notify_one();
            let acquired = Acquired {
                proxy: false,
                routes: false,
                events: &[],
            };
            assert_failed_start_released("cancel inside proxy.start", &mut pm, &watched, &acquired).await;
        }

        // The cancel lands right after the proxy came up.
        {
            let dir = tempfile::tempdir().unwrap();
            let token = CancellationToken::new();
            let hook_token = token.clone();
            let proxy = MockProxy::new().with_start_hook(move || hook_token.cancel());
            let (mut pm, watched) =
                watched_manager(proxy, MockRouting::new(dir.path().to_path_buf()), MockDns::new(), false);
            let err = pm
                .start_cancellable(&explicit(&test_config()), Coverage::Uncovered, token)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::Cancelled), "got {err:?}");
            let acquired = Acquired {
                proxy: true,
                routes: false,
                events: &[],
            };
            assert_failed_start_released("cancel after proxy.start", &mut pm, &watched, &acquired).await;
        }

        // The forwarder cannot be built: dns.enabled with no resolver to forward to.
        {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::new(),
                MockRouting::new(dir.path().to_path_buf()),
                MockDns::new(),
                false,
            );
            let mut config = test_config();
            config.dns.enabled = true;
            config.dns.servers = Vec::new();
            pm.start(&config).await.unwrap_err();
            let acquired = Acquired {
                proxy: true,
                routes: false,
                events: &[],
            };
            assert_failed_start_released("forwarder build fails", &mut pm, &watched, &acquired).await;
        }

        // routing.install fails outright.
        {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::new(),
                MockRouting::failing_install(dir.path().to_path_buf()),
                MockDns::new(),
                false,
            );
            pm.start(&test_config()).await.unwrap_err();
            let acquired = Acquired {
                proxy: true,
                routes: false,
                events: &[],
            };
            assert_failed_start_released("routing.install fails", &mut pm, &watched, &acquired).await;
        }

        // routing.install lands only part of the fatal routes: the mock rolls back and never hands out a guard.
        {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::new(),
                MockRouting::failing_routes(dir.path().to_path_buf(), [MockRouting::splits_of(false)[0]]),
                MockDns::new(),
                false,
            );
            pm.start(&test_config()).await.unwrap_err();
            let acquired = Acquired {
                proxy: true,
                routes: false,
                events: &[],
            };
            assert_failed_start_released("partial routes", &mut pm, &watched, &acquired).await;
        }

        // The standing cover fails to engage after the routes went in.
        {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::new(),
                MockRouting::failing_lockdown(dir.path().to_path_buf()),
                MockDns::new(),
                true,
            );
            pm.start(&test_config()).await.unwrap_err();
            let acquired = Acquired {
                proxy: true,
                routes: true,
                events: &["routes", "bypass"],
            };
            assert_failed_start_released("standing cover fails", &mut pm, &watched, &acquired).await;
        }

        // dns.apply is cancelled after the routes went in.
        {
            let dir = tempfile::tempdir().unwrap();
            let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
                .await
                .unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::new(),
                MockRouting::new(dir.path().to_path_buf()),
                MockDns::new().fail_with(FailKind::Cancelled),
                false,
            );
            let err = pm.start(&forwarder_config(upstream.port())).await.unwrap_err();
            assert!(matches!(err, ProxyError::Cancelled), "got {err:?}");
            let acquired = Acquired {
                proxy: true,
                routes: true,
                events: &["routes", "bypass"],
            };
            assert_failed_start_released("dns.apply cancelled", &mut pm, &watched, &acquired).await;
        }

        // dns.apply fails with an I/O error after the routes went in.
        {
            let dir = tempfile::tempdir().unwrap();
            let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
                .await
                .unwrap();
            let (mut pm, watched) = watched_manager(
                MockProxy::new(),
                MockRouting::new(dir.path().to_path_buf()),
                MockDns::new().fail_with(FailKind::Io),
                false,
            );
            let err = pm.start(&forwarder_config(upstream.port())).await.unwrap_err();
            assert!(matches!(err, ProxyError::Runtime(_)), "got {err:?}");
            let acquired = Acquired {
                proxy: true,
                routes: true,
                events: &["routes", "bypass"],
            };
            assert_failed_start_released("dns.apply fails", &mut pm, &watched, &acquired).await;
        }
    });
}

#[skuld::test]
fn a_failed_start_releases_routes_before_the_standing_cover() {
    // Stop's order: the cover's persistent filters outlive the routes they cover.
    rt().block_on(async {
        use crate::test_support::mock_dns::{FailKind, MockDns};
        let dir = tempfile::tempdir().unwrap();
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let (mut pm, watched) = watched_manager(
            MockProxy::new(),
            MockRouting::new(dir.path().to_path_buf()),
            MockDns::new().fail_with(FailKind::Cancelled),
            true,
        );

        pm.start(&forwarder_config(upstream.port())).await.unwrap_err();

        assert_eq!(
            *watched.routing.events.lock().unwrap(),
            ["engage ends", "routes", "bypass", "lockdown"],
            "the cover engaged, then routes were released before the cover"
        );
    });
}

// A resolve would fail on the server's name; a built ex-ray would start and be routed to; an unspawnable one turns a
// spawn attempt into a plugin error.
#[skuld::test]
fn a_start_with_a_handoff_option_is_refused_before_anything_runs() {
    type Install = fn(&Path) -> PathBuf;
    let installs: [(&str, Install); 2] = [
        ("built ex-ray", |dir| {
            install_with_built_ex_ray(dir, &plugin_e2e::locators::locate_ex_ray())
        }),
        ("unspawnable ex-ray", fake_install_with_unspawnable_ex_ray),
    ];
    rt().block_on(async {
        for tunnel_mode in [
            hole_common::protocol::TunnelMode::Full,
            hole_common::protocol::TunnelMode::SocksOnly,
        ] {
            for (label, install) in installs {
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let routing_state = routing.state();
                let proxy = MockProxy::new();
                let proxy_state = proxy.state_handle();
                let mut pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
                pm.set_bridge_exe_for_test(install(dir.path()));
                pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
                let mut config = test_config();
                config.tunnel_mode = tunnel_mode;
                config.server.server = "proxy.example".into();
                config.server.plugin = Some("ex-ray".into());
                config.server.plugin_opts = Some("remoteAddr=203.0.113.77".into());

                let result = pm.start(&config).await;

                assert_eq!(
                    pm.last_error(),
                    result.as_ref().err().map(ToString::to_string),
                    "a refused start records its refusal under {tunnel_mode:?} with {label}"
                );
                let refused = matches!(
                    &result,
                    Err(ProxyError::PluginOptionSetsHandoff(keys)) if keys == &[crate::proxy::HandoffKey::RemoteAddr]
                );
                let proxy_starts = proxy_state.start_calls.load(Ordering::SeqCst);
                let route_installs = routing_state.install_calls.load(Ordering::SeqCst);
                assert_eq!(
                    (refused, proxy_starts, route_installs),
                    (true, 0, 0),
                    "(refused, proxy starts, route installs) under {tunnel_mode:?} with {label}: {result:?}"
                );
            }
        }
    });
}

#[skuld::test]
fn a_failed_start_reaps_recorded_plugins() {
    // A plugin that cannot be spawned fails phase 1 before any chain handle exists; the records in the state
    // directory must still be reaped, as a stop reaps them.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let mut child = crate::test_support::reap_child::EchoChild::spawn();
        crate::plugin_state::append_record(dir.path(), child.record(), None).unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
        let mut config = test_config();
        config.server.plugin = Some("ex-ray".into());

        pm.start(&config).await.unwrap_err();

        assert!(
            !child.echoes(),
            "the recorded plugin must not answer after the failed start"
        );
        assert!(
            !dir.path().join(crate::plugin_state::STATE_FILE_NAME).exists(),
            "a reap that accounted for every record must clear the state file"
        );
    });
}

#[skuld::test]
fn a_start_cancelled_at_its_pre_flight_check_reaps_recorded_plugins() {
    // `start_cancellable` turns a token cancelled on entry away itself; one cancelled after that reaches
    // `start_inner`'s own pre-flight check, which returns before any phase runs. The plugin the start was
    // configured with may still have records to reap.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let mut child = crate::test_support::reap_child::EchoChild::spawn();
        crate::plugin_state::append_record(dir.path(), child.record(), None).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut config = test_config();
        config.server.plugin = Some("ex-ray".into());
        let install = crate::proxy::BridgeExe::At(fake_install_with_unspawnable_ex_ray(dir.path()));

        let source = crate::proxy::PluginSource::build_dir(install);
        let plugin = crate::proxy::plugin::admit_plugin(&source, &config.server).expect("the install holds ex-ray");

        let routing = Arc::new(MockRouting::new(dir.path().to_path_buf()));
        let err = ProxyManager::<MockProxy, MockRouting, crate::test_support::mock_dns::MockDns>::start_inner(
            &MockProxy::new(),
            &routing,
            &crate::test_support::mock_dns::MockDns::new(),
            &MockTun::new(),
            &KnownLockdownCell::default(),
            &OwnGroup::unneeded(),
            &config,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            None,
            false,
            Intent::Unset,
            plugin.as_ref(),
            &NetworkReader::new(Arc::clone(&routing)),
            &mut NetworkBefore::Known(None),
            |recorded| recorded,
            &cancel,
        )
        .await
        .err()
        .expect("a cancelled start fails");

        assert!(matches!(err, ProxyError::Cancelled), "got {:?}", err);
        assert!(
            !child.echoes(),
            "the recorded plugin must not answer after the cancelled start"
        );
    });
}

#[skuld::test]
fn check_health_detects_crashed_task() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();

        let (mut pm, _dir) = new_manager(proxy);
        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);

        // Simulate a crashed ss task by flipping the shared state's
        // `crashed` flag. The running `MockRunning` reads this from its
        // cloned `Arc<MockProxyState>` via `ended()`.
        state.crashed.store(true, Ordering::SeqCst);

        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(pm.last_error().unwrap().contains("unexpectedly"));
    });
}

#[skuld::test]
fn an_unexpected_death_moves_the_target_off() {
    // `check_health`'s GaveUp event must run through the same
    // `persist_session_event` path a user stop does, moving the target to
    // `Off` — otherwise a reconciling boot would read a stale `Connected`
    // and reconnect after a crash the user never asked to resume.
    rt().block_on(async {
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
        pm.start(&test_config()).await.unwrap();
        target_records::save(
            dir.path(),
            &Target::Connected {
                source: SessionSource::Explicit(Box::new(test_config())),
            },
            None,
        )
        .unwrap();

        proxy_state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert_eq!(
            target::load(dir.path()),
            Target::Off,
            "an unexpected death must move the target off, not leave it Connected"
        );
    });
}

#[skuld::test]
fn an_unexpected_death_releases_the_cover_after_the_session() {
    // Same teardown-ordering guarantee as a user stop
    // (`user_stop_tears_down_routes_before_releasing_the_lockdown_cover`),
    // but driven by `check_health`'s GaveUp: the standing cover's persistent
    // filters must still outlive the routes they cover on a crash, not just
    // a clean stop.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let mut pm = new_manager_with_lockdown(proxy, routing, true);
        pm.start(&test_config()).await.unwrap();

        st.events.lock().unwrap().clear();
        proxy_state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert_eq!(
            *st.events.lock().unwrap(),
            ["routes", "bypass", "release"],
            "the standing cover's persistent filters must outlive the routes they cover, even on a crash"
        );
    });
}

#[skuld::test]
fn an_unexpected_death_restores_dns() {
    // `check_health`'s GaveUp path must run the same DNS teardown a clean
    // stop does — otherwise a crash leaves the host still pointed at the
    // (now-dead) in-TUN forwarder for its DNS.
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = crate::test_support::mock_dns::MockDns::new();
        let dns_state = dns.state_handle();

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let (mut pm, _dir) = new_manager_with_dns(proxy, routing, dns, dir);

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        pm.start(&config).await.unwrap();
        assert_eq!(dns_state.calls().len(), 1, "Dns::apply must be called exactly once");

        proxy_state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert!(
            dns_state.shutdown_called(),
            "an unexpected death must still restore DNS, not just a clean stop"
        );
    });
}

// death_reason: path-free GUI/toast surface, distinct from last_error =================================================

#[skuld::test]
fn check_health_sets_path_free_death_reason() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        pm.start(&test_config()).await.unwrap();

        state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert_eq!(
            pm.death_reason(),
            Some(DEATH_REASON),
            "out-of-band death surfaces the sentinel"
        );
        assert!(
            !DEATH_REASON.contains('/') && !DEATH_REASON.contains('\\'),
            "death reason is path-free"
        );
    });
}

/// The PII guarantee: a failed start records its arbitrary (possibly
/// path-bearing) error in `last_error` for diagnostics, but NEVER in
/// `death_reason` — so it can never reach the GUI status/toast.
#[skuld::test]
fn failed_start_records_last_error_but_not_death_reason() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::failing_start());
        let _ = pm.start(&test_config()).await.unwrap_err();

        assert!(
            pm.last_error().is_some(),
            "failed start records last_error for diagnostics"
        );
        assert_eq!(
            pm.death_reason(),
            None,
            "a failed start is not a death — must not surface to the toast"
        );
    });
}

/// A (re)start supersedes a prior death: the death reason clears so a later
/// poll cannot re-toast a stale death.
#[skuld::test]
fn restart_clears_prior_death_reason() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        pm.start(&test_config()).await.unwrap();

        state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();
        assert_eq!(pm.death_reason(), Some(DEATH_REASON));

        state.crashed.store(false, Ordering::SeqCst);
        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.death_reason(), None, "a successful restart clears the death reason");
    });
}

/// stop() clears the death reason too (a clean stop is not a death).
#[skuld::test]
fn stop_clears_death_reason() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        pm.start(&test_config()).await.unwrap();

        state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();
        assert_eq!(pm.death_reason(), Some(DEATH_REASON));

        // A fresh start then a clean stop must leave no death reason behind.
        state.crashed.store(false, Ordering::SeqCst);
        pm.start(&test_config()).await.unwrap();
        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(pm.death_reason(), None);
    });
}

#[skuld::test]
fn check_health_does_not_mark_healthy_task_as_crashed() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);

        // The mock's start spawns a 3600s sleep task — still healthy
        // after a short delay. check_health must NOT flip to Stopped.
        assert_eq!(pm.check_health(), None);
        assert_eq!(pm.state(), ProxyState::Running);

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

// A plugin chain's exit is a session death (a plugin dying mid-session) ===============================================

/// A chain whose task the test ends on demand (a plugin dying), and the end of that task.
fn controllable_chain() -> (crate::proxy::plugin::PluginChain, oneshot::Sender<()>, Ended) {
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let task = async move {
        let _ = release_rx.await;
        Ok(())
    };
    let chain = crate::proxy::plugin::PluginChain::over_task_for_test(
        task,
        CancellationToken::new(),
        crate::proxy::BundledPlugin::for_test("v2ray-plugin", std::env::temp_dir().join("ex-ray")),
    );
    let ended = chain.ended();
    (chain, release_tx, ended)
}

#[skuld::test]
fn check_health_reports_a_session_whose_plugin_chain_task_ended() {
    current_thread_rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.start(&test_config()).await.unwrap();
        let (chain, release, ended) = controllable_chain();
        pm.set_plugin_chain(chain);

        assert_eq!(pm.check_health(), None, "a live chain is a healthy session");

        release.send(()).unwrap();
        ended.wait().await;

        let event = pm.check_health().expect("a chain that exited must report GaveUp");
        assert_eq!(event, SessionEvent::GaveUp);
        pm.stop_with(event).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Stopped);
    });
}

#[skuld::test]
fn a_plugin_chain_death_surfaces_the_path_free_death_reason() {
    current_thread_rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.start(&test_config()).await.unwrap();
        let (chain, release, ended) = controllable_chain();
        pm.set_plugin_chain(chain);

        release.send(()).unwrap();
        ended.wait().await;
        let event = pm.check_health().expect("a chain that exited must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert_eq!(
            pm.death_reason(),
            Some(DEATH_REASON),
            "the GUI must be told the session died"
        );
        assert!(
            pm.last_error().unwrap().contains("unexpectedly"),
            "last_error must record the death"
        );
    });
}

#[skuld::test]
fn a_plugin_chain_death_moves_the_target_off() {
    current_thread_rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.start(&test_config()).await.unwrap();
        target_records::save(
            dir.path(),
            &Target::Connected {
                source: SessionSource::Explicit(Box::new(test_config())),
            },
            None,
        )
        .unwrap();
        let (chain, release, ended) = controllable_chain();
        pm.set_plugin_chain(chain);

        release.send(()).unwrap();
        ended.wait().await;
        let event = pm.check_health().expect("a chain that exited must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert_eq!(
            target::load(dir.path()),
            Target::Off,
            "a plugin death takes the same teardown as a proxy death"
        );
    });
}

#[skuld::test]
fn uptime_increases_while_running() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.start(&test_config()).await.unwrap();

        // Simulate "1.1s has elapsed since start" by rewinding the
        // started_at marker. Deterministic — no sleep.
        pm.connection.shift_started_at(Duration::from_millis(1100));
        assert!(pm.uptime_secs() >= 1);

        pm.disconnect_and_open(|_| {}).await.unwrap();
        // After stop, uptime should be 0
        assert_eq!(pm.uptime_secs(), 0);
    });
}

// Traffic metrics =====================================================================================================

#[skuld::test]
fn sample_traffic_is_none_when_stopped() {
    rt().block_on(async {
        let (pm, _dir) = new_manager(MockProxy::new());
        assert!(pm.sample_traffic().is_none());
    });
}

#[skuld::test]
fn sample_traffic_reports_cumulative_totals() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        pm.start(&test_config()).await.unwrap();

        state.bytes_in.fetch_add(1_048_576, Ordering::SeqCst);
        state.bytes_out.fetch_add(65_536, Ordering::SeqCst);

        let m = pm.sample_traffic().expect("running");
        assert_eq!(m.totals.bytes_in, 1_048_576);
        assert_eq!(m.totals.bytes_out, 65_536);

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn sample_traffic_speed_is_zero_on_first_sample() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        pm.start(&test_config()).await.unwrap();
        state.bytes_in.fetch_add(10_000, Ordering::SeqCst);

        let m = pm.sample_traffic().expect("running");
        assert_eq!(m.speed_in_bps, 0, "no window exists before the first sample");
        assert_eq!(m.speed_out_bps, 0);

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
async fn sample_traffic_computes_speed_over_window() {
    // Current-thread runtime (skuld async) + paused clock: the window's
    // tokio::time::Instant advances exactly 1s, so the speeds are exact.
    tokio::time::pause();
    let proxy = MockProxy::new();
    let state = proxy.state_handle();
    let (mut pm, _dir) = new_manager(proxy);
    pm.start(&test_config()).await.unwrap();
    let _ = pm.sample_traffic().expect("running"); // establish the window at totals (0, 0)

    state.bytes_in.fetch_add(1_000_000, Ordering::SeqCst);
    state.bytes_out.fetch_add(500_000, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(1)).await;

    let m = pm.sample_traffic().expect("running");
    assert_eq!(m.speed_in_bps, 8_000_000, "1_000_000 bytes over exactly 1s");
    assert_eq!(m.speed_out_bps, 4_000_000);

    pm.disconnect_and_open(|_| {}).await.unwrap();
}

#[skuld::test]
fn sample_traffic_resets_on_restart() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        pm.start(&test_config()).await.unwrap();
        let _ = pm.sample_traffic().expect("running");
        state.bytes_in.fetch_add(1_000, Ordering::SeqCst);
        pm.disconnect_and_open(|_| {}).await.unwrap();

        // MockProxy::start zeroes the counters, mirroring the fresh
        // FlowStat a new shadowsocks Server creates.
        pm.start(&test_config()).await.unwrap();
        let m = pm.sample_traffic().expect("running");
        assert_eq!(m.totals, TrafficTotals::default(), "fresh session inherits no totals");
        assert_eq!(
            (m.speed_in_bps, m.speed_out_bps),
            (0, 0),
            "fresh session inherits no window"
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

// Routing mock isolation ==============================================================================================

/// A stop runs the mock routing's teardown, not a real routing subprocess. The teardown RAII guard
/// is the `Routing::Splits` associated type, so `MockRoutes::drop` (not
/// `SystemSplitRoutes::drop`) runs on stop. If teardown skipped the trait, `teardown_calls` would
/// stay at 0 after a clean start then stop.
#[skuld::test]
fn stop_runs_mock_teardown_not_real_netsh() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let routing_state = routing.state();

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        pm.start(&test_config()).await.unwrap();
        assert_eq!(routing_state.teardown_calls.load(Ordering::SeqCst), 0);

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(
            routing_state.teardown_calls.load(Ordering::SeqCst),
            1,
            "MockRoutes::Drop must run exactly once per stop — if this fails, a real-routing bypass has been reintroduced"
        );
    });
}

/// Runtime belt-and-suspenders for the compile-time `disallowed_methods`
/// clippy lint. Runs serial so the global counter is exclusively owned
/// during this test. Asserts absolute zero because any nonzero value
/// proves a proxy_manager test path asked the system for a real route operation.
#[skuld::test(serial)]
fn proxy_manager_tests_never_issue_a_route_operation() {
    routing::ROUTING_OPERATION_COUNT.store(0, Ordering::SeqCst);

    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        for _ in 0..10 {
            pm.start(&test_config()).await.unwrap();
            pm.disconnect_and_open(|_| {}).await.unwrap();
        }
    });

    let count = routing::ROUTING_OPERATION_COUNT.load(Ordering::SeqCst);
    assert_eq!(count, 0, "proxy_manager tests must not touch the real route table");
}

/// The fail-closed cover path must also never issue a real route operation
/// from a mock: the routing isolation contract extends to the cover. Engage +
/// drop N covers through the mock and assert zero spawns and balanced
/// engage/disengage counts.
#[skuld::test(serial)]
fn mock_cover_engage_disengage_never_spawns() {
    routing::ROUTING_OPERATION_COUNT.store(0, Ordering::SeqCst);

    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let st = routing.state();
    for _ in 0..10 {
        let cover = routing
            .install_failclosed_cover(&routing.lock_covers(), "1.2.3.4".parse().unwrap(), None)
            .unwrap();
        drop(cover);
    }

    assert_eq!(routing::ROUTING_OPERATION_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 10);
    assert_eq!(st.cover_disengage_calls.load(Ordering::SeqCst), 10);
}

#[skuld::test(serial)]
fn mock_install_failclosed_cover_records_the_resolver_argument() {
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let st = routing.state();
    let resolver: IpAddr = "9.9.9.9".parse().unwrap();

    let cover = routing
        .install_failclosed_cover(&routing.lock_covers(), "1.2.3.4".parse().unwrap(), Some(resolver))
        .unwrap();
    assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(resolver));
    drop(cover);

    let cover = routing
        .install_failclosed_cover(&routing.lock_covers(), "1.2.3.4".parse().unwrap(), None)
        .unwrap();
    assert_eq!(
        *st.last_cover_resolver_ip.lock().unwrap(),
        None,
        "a None resolver_ip must be recorded as None, not left stale from the prior call"
    );
    drop(cover);
}

// Standing lockdown guard lifecycle ===================================================================================
//
// `start_inner` engages the standing lockdown cover AFTER routing.install and
// BEFORE Dns::apply, ONLY when `bridge-lockdown.json` intent is on. The Cover
// is held by the session only on the Ok path; `stop()` disengages it. A
// failed engage under intent-on is fail-FATAL: it aborts the start and the
// session's teardown releases the routes (mirror of the forwarder-self-test gate).

#[skuld::test]
fn lockdown_off_does_not_engage_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);

        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);
        assert_eq!(
            pm.cover_presence(),
            CoverPresence::Absent,
            "lockdown OFF must leave no cover engaged"
        );
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            0,
            "lockdown OFF must be byte-identical to today (no engage)"
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(st.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
    });
}

#[skuld::test]
fn lockdown_on_engages_after_install_and_is_released_on_stop() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);

        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);
        assert_ne!(
            pm.cover_presence(),
            CoverPresence::Absent,
            "intent-on start must engage the cover"
        );
        assert_eq!(st.install_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            1,
            "engaged on a lockdown-on start"
        );
        assert_eq!(
            st.lockdown_disengage_calls.load(Ordering::SeqCst),
            0,
            "still engaged while running"
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(pm.cover_presence(), CoverPresence::Absent, "cover released after stop");
        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "the sweep released the cover"
        );
        assert_eq!(
            st.lockdown_disengage_calls.load(Ordering::SeqCst),
            0,
            "not a guard's drop: a stale guard deletes nothing after the sweep"
        );
    });
}

#[skuld::test]
fn lockdown_engage_failure_is_fatal_and_tears_down() {
    // Fail-FATAL mirror of start_blocks_on_forwarder_self_test_failure: a
    // failed lockdown engage under intent-ON aborts the start and tears down
    // routes (the opposite of the transient cover's fail-open).
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::failing_lockdown(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);

        let err = pm.start(&test_config()).await.unwrap_err();
        assert!(
            err.to_string().contains("mock lockdown failure"),
            "expected the lockdown engage error, got {err}"
        );
        assert_eq!(pm.state(), ProxyState::Stopped);
        // routes WERE installed (engage runs after install) then torn down on
        // the Err unwind — net teardown count equals install count.
        assert_eq!(st.install_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            st.teardown_calls.load(Ordering::SeqCst),
            1,
            "routes must be torn down when lockdown engage fails (fail-FATAL)"
        );
        // The engage never succeeded, so no cover was committed and none disengaged.
        assert_eq!(st.lockdown_engage_calls.load(Ordering::SeqCst), 0);
        assert_eq!(st.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
        assert!(pm.last_error().is_some());
    });
}

/// Another program changing the firewall rules under the install costs another try, until it goes through or the start is
/// cancelled.
#[skuld::test]
fn a_start_repeats_an_install_that_the_rules_changed_under() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        st.changed_rules.lock().unwrap().extend([None, None]);
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);

        pm.start(&test_config()).await.unwrap();
        assert!(st.changed_rules.lock().unwrap().is_empty());
        assert_eq!(st.lockdown_engage_calls.load(Ordering::SeqCst), 1);
        pm.disconnect_and_open(|_| {}).await.unwrap();

        let token = CancellationToken::new();
        // The last entry comes first; the other one is left for a try that must not happen.
        st.changed_rules.lock().unwrap().extend([None, Some(token.clone())]);
        let err = pm
            .start_cancellable(&explicit(&test_config()), Coverage::Uncovered, token)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::Cancelled), "got {err:?}");
        assert_eq!(st.changed_rules.lock().unwrap().len(), 1);
        assert_eq!(st.lockdown_engage_calls.load(Ordering::SeqCst), 1);
    });
}

// The tray's Unblock against a standing install -----------------------------------------------------------------------
//
// `install_standing_cover` is the one section a start installs its standing cover in, so these drive it directly.

fn standing_install_inputs() -> (IpAddr, Arc<TunIdentity>) {
    (
        IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
        Arc::new(TunIdentity::synthetic(0xFEED, "hole-tun")),
    )
}

/// Order A: an Unblock that holds the cover lock when the start arrives records its `Off` before the start reads
/// anything, so the start installs nothing. A start that read the intent before the lock would see the `On`.
#[skuld::test]
fn a_standing_start_that_arrives_during_an_unblock_installs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    let routing = Arc::new(MockRouting::new(dir.path().to_path_buf()));
    let st = routing.state();
    let (ip, tun) = standing_install_inputs();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (arrived_tx, arrived_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();

    let installed = std::thread::scope(|scope| {
        let unblock = scope.spawn({
            let routing = Arc::clone(&routing);
            move || {
                let lock = routing.lock_covers();
                held_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                routing.release_all_covers(&lock).unwrap();
                lockdown_state::set_enabled(&lock, false, None).unwrap();
            }
        });
        held_rx.recv().unwrap();
        let start = scope.spawn(|| {
            arrived_tx.send(()).unwrap();
            install_standing_cover(
                &*routing,
                &KnownLockdownCell::default(),
                &OwnGroup::unneeded(),
                Intent::On,
                ip,
                &Arc::downgrade(&tun),
                None,
            )
        });
        arrived_rx.recv().unwrap();
        go_tx.send(()).unwrap();
        unblock.join().unwrap();
        start.join().unwrap().expect("the section does not fail")
    });

    assert!(installed.is_none(), "the start read the Off the Unblock recorded");
    assert_eq!(st.lockdown_engage_calls.load(Ordering::SeqCst), 0);
    assert_eq!(st.release_all_calls.load(Ordering::SeqCst), 1);
}

/// The ways a Lockdown record can be lost.
const LOST_RECORDS: [&str; 2] = ["unreadable", "missing"];

fn lose_lockdown_record(state_dir: &Path, lost: &str) {
    let record = state_dir.join(lockdown_state::STATE_FILE_NAME);
    match lost {
        "unreadable" => std::fs::write(record, b"{corrupt").unwrap(),
        "missing" => std::fs::remove_file(record).unwrap(),
        other => panic!("{other}"),
    }
}

/// A connection whose Lockdown record said on when it began. With `lost`, the record goes before its block is installed.
/// A later start needs another permit of the gate.
async fn connected_under_lockdown(
    state_dir: &Path,
    lost: Option<&str>,
) -> (
    ProxyManager<MockProxy, MockRouting>,
    Arc<MockRoutingState>,
    Arc<tokio::sync::Notify>,
) {
    lockdown_state::set_enabled(&CoverLock::acquire(state_dir), true, None).unwrap();
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered) = oneshot::channel();
    let proxy = MockProxy::with_start_gate(Arc::clone(&gate)).with_entered_signal(entered_tx);
    let routing = MockRouting::new(state_dir.to_path_buf());
    let st = routing.state();
    let mut pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());

    let config = test_config();
    let (started, ()) = tokio::join!(pm.start(&config), async {
        entered.await.expect("the start reaches the proxy");
        if let Some(lost) = lost {
            lose_lockdown_record(state_dir, lost);
        }
        gate.notify_one();
    });
    started.unwrap();
    (pm, st, gate)
}

#[skuld::test]
fn a_start_that_began_with_lockdown_on_blocks_although_its_record_was_lost_meanwhile() {
    let mut wrong = Vec::new();
    for lost in LOST_RECORDS {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, st, _gate) = connected_under_lockdown(dir.path(), Some(lost)).await;
            if st.lockdown_engage_calls.load(Ordering::SeqCst) != 1 {
                wrong.push(format!("{lost}: connected with no block"));
            }
            pm.disconnect_and_open(|_| {}).await.unwrap();
        });
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The block names the server it lets out, so one left from the connection before stops the new one's traffic.
#[skuld::test]
fn a_connect_to_another_server_blocks_for_that_server_although_the_lockdown_record_was_lost() {
    let mut wrong = Vec::new();
    for (lost, before_the_block) in LOST_RECORDS.into_iter().flat_map(|lost| [(lost, true), (lost, false)]) {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let (mut pm, st, gate) = connected_under_lockdown(dir.path(), before_the_block.then_some(lost)).await;
            let target = Target::Connected {
                source: SessionSource::Explicit(Box::new(test_config())),
            };
            target_records::save(dir.path(), &target, None).unwrap();
            // The install writes a missing record again.
            lose_lockdown_record(dir.path(), lost);

            let mut other = test_config();
            other.server.server = "10.0.0.1".into();
            pm.disconnect_and_open(|_| {}).await.unwrap();
            gate.notify_one();
            pm.start(&other).await.unwrap();

            let blocks = pm.cover_presence();
            let lets_out = *st.last_lockdown_server_ip.lock().unwrap();
            if (blocks, lets_out) != (CoverPresence::Live, Some("10.0.0.1".parse().unwrap())) {
                wrong.push(format!(
                    "{lost}, before the block: {before_the_block}: the block is {blocks:?} and lets out {lets_out:?}"
                ));
            }
            pm.disconnect_and_open(|_| {}).await.unwrap();
        });
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Order B: the Unblock begins while the standing install is inside its OS step and releases wholly after it; the
/// start's guard is then stale and its drop disengages nothing more.
#[skuld::test]
fn an_unblock_waits_for_a_standing_install_in_flight_and_then_releases_it() {
    let dir = tempfile::tempdir().unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    let routing = Arc::new(MockRouting::new(dir.path().to_path_buf()));
    let st = routing.state();
    let (ip, tun) = standing_install_inputs();
    let (entered, go) = st.park_install(0);

    let installed = std::thread::scope(|scope| {
        let start = scope.spawn(|| {
            install_standing_cover(
                &*routing,
                &KnownLockdownCell::default(),
                &OwnGroup::unneeded(),
                Intent::On,
                ip,
                &Arc::downgrade(&tun),
                None,
            )
        });
        entered.recv().unwrap();
        let unblock = scope.spawn(|| {
            let lock = routing.lock_covers();
            routing.release_all_covers(&lock).unwrap();
        });
        go.send(()).unwrap();
        unblock.join().unwrap();
        start.join().unwrap().expect("the section does not fail")
    });

    assert_eq!(
        *st.events.lock().unwrap(),
        ["engage begins", "engage ends", "release"],
        "the release ran wholly after the install"
    );
    let cover = installed.expect("the install ran first");
    assert!(
        !tun_engine::routing::CoverGuard::is_current(&cover),
        "the release took the cover the start installed"
    );
    drop(cover);
    assert_eq!(st.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
}

#[skuld::test]
fn lockdown_engage_failure_tears_down_routes_only() {
    // Fail-FATAL engage: routes were installed (engage runs after install) then the
    // `?` on install_lockdown fails the start, whose teardown releases the routes the
    // session holds. The lockdown cover is never constructed (the `?` fires before it
    // is handed to the session), so the ordered recorder must show exactly one teardown — "routes" —
    // and the cover disengage counter must stay at zero. (On a clean stop the order
    // is the reverse — routes then release — by design; see ProxyManager::stop.)
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::failing_lockdown(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);

        let err = pm.start(&test_config()).await.unwrap_err();
        assert!(err.to_string().contains("mock lockdown failure"));
        assert_eq!(pm.state(), ProxyState::Stopped);

        assert_eq!(
            *st.events.lock().unwrap(),
            ["routes", "bypass"],
            "engage failure tears down routes only; no cover was created"
        );
        assert_eq!(st.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
    });
}

#[skuld::test]
fn user_stop_tears_down_routes_before_releasing_the_lockdown_cover() {
    // The clean-stop path tears down routes before the sweep releases the standing cover. The standing cover's
    // persistent filters must outlive the routes they cover.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);
        pm.start(&test_config()).await.unwrap();

        st.events.lock().unwrap().clear();
        pm.disconnect_and_open(|_| {}).await.unwrap();

        assert_eq!(
            *st.events.lock().unwrap(),
            ["routes", "bypass", "release"],
            "the standing cover's persistent filters must outlive the routes they cover"
        );
    });
}

// Stop-phase reporting (Windows StopPending) --------------------------------------------------------------------------

use crate::service_stop::StopPhase;

/// Runs `stop_with_progress(ProcessExiting)` and returns each entered phase with
/// the teardown work already finished at that moment: (phase, DNS restored,
/// proxy stops completed, route teardowns completed).
async fn stop_recording_phases<D: crate::dns::system::Dns>(
    pm: &mut ProxyManager<MockProxy, MockRouting, D>,
    dns_restored: impl Fn() -> bool,
    proxy: &MockProxyState,
    routing: &MockRoutingState,
) -> Vec<(StopPhase, bool, u32, u32)> {
    let mut seen = Vec::new();
    pm.stop_with_progress(SessionEvent::ProcessExiting, |phase| {
        seen.push((
            phase,
            dns_restored(),
            proxy.stop_calls.load(Ordering::SeqCst),
            routing.teardown_calls.load(Ordering::SeqCst),
        ));
    })
    .await
    .unwrap();
    seen
}

#[skuld::test]
fn a_full_session_stop_enters_each_phase_before_the_work_it_names() {
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = crate::test_support::mock_dns::MockDns::new();
        let dns_state = dns.state_handle();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let routing_state = routing.state();
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let mut pm = ProxyManager::new_with_dns(proxy, routing, dns, MockTun::new(), OwnGroup::unneeded());
        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];
        pm.start(&config).await.unwrap();

        let seen = stop_recording_phases(&mut pm, || dns_state.shutdown_called(), &proxy_state, &routing_state).await;

        // No plugin is configured, so its phase is not entered: a phase names work that is about to run.
        assert_eq!(
            seen,
            vec![
                (StopPhase::PersistTarget, false, 0, 0),
                (StopPhase::RestoreDns, false, 0, 0),
                (StopPhase::TearDownSplits, true, 0, 0),
                (StopPhase::StopEngine, true, 0, 1),
                (StopPhase::StopProxy, true, 0, 1),
                (StopPhase::TearDownBypass, true, 1, 1),
                (StopPhase::SettleCover, true, 1, 1),
            ]
        );
    });
}

#[skuld::test]
fn stopping_an_idle_manager_enters_only_the_target_persist() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let mut seen = Vec::new();
        pm.stop_with_progress(SessionEvent::ProcessExiting, |phase| seen.push(phase))
            .await
            .unwrap();
        assert_eq!(seen, vec![StopPhase::PersistTarget]);
    });
}

#[skuld::test]
fn stop_with_cutover_disarms_lockdown_but_user_stop_disengages() {
    rt().block_on(async {
        // UserStop: the release opens the host.
        {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);
            pm.start(&test_config()).await.unwrap();

            pm.disconnect_and_open(|_| {}).await.unwrap();
            assert_eq!(pm.cover_presence(), CoverPresence::Absent, "user stop opens the host");
            assert_eq!(st.release_all_calls.load(Ordering::SeqCst), 1, "the sweep released");
            assert_eq!(
                st.lockdown_disengage_calls.load(Ordering::SeqCst),
                0,
                "not a guard's drop"
            );
        }
        // Cutover: the cover is disarmed (persist-without-disengage) so the
        // persistent filters survive the restart; routes still tear down.
        {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            // Seed a `Connected` target: `cover_step`'s `Off` arm ignores
            // intent and would release the cover regardless of `event`, so
            // reaching the `Connected` arm's `Hold` (what a cutover needs)
            // requires the target to already read `Connected` before the
            // stop.
            target_records::save(
                dir.path(),
                &Target::Connected {
                    source: SessionSource::Explicit(Box::new(test_config())),
                },
                None,
            )
            .unwrap();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);
            pm.start(&test_config()).await.unwrap();
            assert_eq!(st.teardown_calls.load(Ordering::SeqCst), 0);

            pm.stop_with(SessionEvent::CutoverRestart).await.unwrap();
            assert_eq!(
                pm.cover_presence(),
                CoverPresence::Live,
                "cutover keeps the cover in force (disarmed, not released)"
            );
            assert_eq!(
                st.teardown_calls.load(Ordering::SeqCst),
                1,
                "cutover still tears down routes"
            );
        }
    });
}

// last_error coverage for early-failure paths =========================================================================

/// A plugin Hole does not ship is refused with the typed error before the
/// proxy is ever started; the user-visible `last_error` names the plugin and
/// lists the bundled ones.
#[skuld::test]
fn unbundled_plugin_is_refused_before_anything_starts() {
    rt().block_on(async {
        let backend = MockProxy::new();
        let state = backend.state_handle();
        let (mut pm, _dir) = new_manager(backend);
        let mut config = test_config();
        config.server.plugin = Some("kcptun".into());

        let err = pm.start(&config).await.unwrap_err();

        assert!(
            matches!(&err, ProxyError::PluginResolve(crate::proxy::config::PluginResolveError::NotBundled { name }) if name == "kcptun"),
            "got: {err:?}"
        );
        assert_eq!(state.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(pm.state(), ProxyState::Stopped);
        let last = pm.last_error().expect("refusal must set last_error");
        assert!(last.contains("kcptun") && last.contains("Bundled plugins:"), "{last}");
    });
}

#[skuld::test]
fn build_config_failure_sets_last_error() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        let mut config = test_config();
        config.server.method = "not-a-real-cipher".into();

        let err = pm.start(&config).await.unwrap_err();
        assert!(matches!(err, ProxyError::InvalidMethod(_)));
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(pm.last_error().is_some(), "build_ss_config failure must set last_error");
        assert!(pm.last_error().unwrap().contains("not-a-real-cipher"));
    });
}

/// The resolvers never answer, and a stop waits for the start to end.
#[skuld::test]
fn a_start_cancelled_while_it_resolves_the_server_ends_at_once() {
    struct SilentQuerier(tokio::sync::Notify);

    #[async_trait::async_trait]
    impl crate::dns::bootstrap::DohQuerier for SilentQuerier {
        async fn query(&self, _server: IpAddr, _wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            self.0.notify_one();
            std::future::pending().await
        }
    }

    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let mut pm = ProxyManager::new(
            MockProxy::new(),
            MockRouting::new(dir.path().to_path_buf()),
            MockTun::new(),
            OwnGroup::unneeded(),
        );
        let querier = std::sync::Arc::new(SilentQuerier(tokio::sync::Notify::new()));
        pm.set_bootstrap_querier_for_test(querier.clone());
        let mut config = test_config();
        config.server.server = "server.example".into();
        let coverage = covered_now(&pm);
        let cancel = CancellationToken::new();

        let source = explicit(&config);
        let (result, ()) = tokio::join!(pm.start_cancellable(&source, coverage, cancel.clone()), async {
            querier.0.notified().await;
            cancel.cancel();
        });

        assert!(matches!(result, Err(ProxyError::Cancelled)), "{result:?}");
        assert_eq!(pm.last_error(), None);
        assert_eq!(pm.state(), ProxyState::Stopped);
    });
}

#[skuld::test]
fn doh_bootstrap_failure_sets_last_error() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
        let mut config = test_config();
        // RFC 2606 reserves .invalid for guaranteed-non-resolution; the stub
        // querier fails every query at once, so resolve fails without any network.
        config.server.server = "test.invalid".into();

        let err = pm.start(&config).await.unwrap_err();
        assert!(matches!(err, ProxyError::DohBootstrap(_)), "fail-closed: {err:?}");
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(pm.last_error().is_some(), "DoH bootstrap failure must set last_error");
        // last_error is the PII-free DohBootstrap Display — host is in the log, not here.
        assert!(!pm.last_error().unwrap().contains("test.invalid"));
    });
}

/// A start that cannot resolve the server logs the failure with the measured cover presence, whatever the start's
/// coverage and whatever the probe answered. The line states what the start did, not whether the host is blocked.
#[skuld::test]
fn a_start_that_cannot_resolve_logs_the_measured_cover_presence() {
    use crate::test_support::log_capture::VecWriter;
    use tracing_subscriber::fmt;
    use tracing_subscriber::layer::{Layer, SubscriberExt};
    use tun_engine::routing::CoverPresence;

    for presence in [
        CoverPresence::Live,
        CoverPresence::Recorded { os_answered: true },
        CoverPresence::Absent,
        CoverPresence::Indeterminate,
        CoverPresence::Unreachable,
        CoverPresence::NotPermitted,
    ] {
        for covered in [true, false] {
            current_thread_rt().block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                *routing.state.cover_presence.lock().unwrap() = presence;
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
                let mut config = test_config();
                // RFC 2606 reserves .invalid for guaranteed non-resolution.
                config.server.server = "test.invalid".into();
                let coverage = if covered { covered_now(&pm) } else { Coverage::Uncovered };

                let err = pm
                    .start_cancellable(&explicit(&config), coverage, CancellationToken::new())
                    .await
                    .unwrap_err();
                assert!(matches!(err, ProxyError::DohBootstrap(_)), "{err:?}");

                let output = writer.snapshot_string();
                let want = format!("cover_presence={presence:?}");
                assert!(
                    output.contains("could not resolve the server") && output.contains(&want),
                    "covered={covered}: the resolve failure must log `{want}`; got:\n{output}"
                );
            });
        }
    }
}

#[skuld::test]
fn gateway_failure_sets_last_error() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::failing_gateway(dir.path().to_path_buf());
        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);

        let err = pm.start(&test_config()).await.unwrap_err();
        assert!(matches!(err, ProxyError::Gateway(_)));
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(pm.last_error().is_some(), "default_gateway failure must set last_error");
        assert_eq!(
            pm.last_error().unwrap(),
            "gateway detection failed: Could not read the system routing table. See bridge.log for details."
        );
    });
}

/// A COVERED start (auto-connect) that fails at the gateway step — the
/// shape of "Hole's own fail-closed cover severed a third-party VPN the
/// upstream route depended on": the cover engages successfully (it names
/// only the server + resolver, not anything the third-party VPN needs), and
/// `default_gateway` then fails. `Err(e) => { self.last_error = ...; Err(e) }`
/// in `start_cancellable` already retains the cover unconditionally on any
/// non-cancel failure; this test establishes that the retained-cover state
/// is LEGIBLE: `blocked_until_connected()` reads true, and the recorded
/// reason is a gateway failure specifically,
/// distinguishable from an ordinary unreachable-server failure (compare
/// `RouteSetup`'s prefix) rather than a generic message that could be either.
#[skuld::test]
fn a_covered_start_that_fails_over_a_third_party_upstream_reports_blocked() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::failing_gateway(dir.path().to_path_buf());
        let mut pm = new_manager_with_lockdown(proxy, routing, false);

        let err = pm
            .start_cancellable(&explicit(&test_config()), covered_now(&pm), CancellationToken::new())
            .await
            .unwrap_err();

        assert!(matches!(err, ProxyError::Gateway(_)), "got {err:?}");
        assert!(
            pm.blocked_until_connected(),
            "a covered start's cover must be RETAINED on failure, never released"
        );
        let reason = pm.last_error().expect("a failed covered start must record a reason");
        assert!(
            reason.starts_with("gateway detection failed:"),
            "the retained-cover reason must be legibly a gateway failure, not a generic \
             unreachable-server message an operator could mistake for a DNS/connect problem: {reason:?}"
        );
    });
}

/// It ends as any failed start does: no session, no route, and a covered start's block stays. The route to the server is
/// not looked up beside the leftover: that lookup would fail here with its own error.
#[skuld::test]
fn a_start_over_a_leftover_route_leaves_no_session_and_keeps_its_block() {
    rt().block_on(async {
        for covered in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf()).with_leftover(vec![RouteId::ServerBypass]);
            let state = Arc::clone(&routing.state);
            state.fail_gateway.store(true, Ordering::SeqCst);
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            let coverage = if covered { covered_now(&pm) } else { Coverage::Uncovered };

            let err = pm
                .start_cancellable(&explicit(&test_config()), coverage, CancellationToken::new())
                .await
                .unwrap_err();

            let what = format!("covered: {covered}");
            assert!(
                matches!(&err, ProxyError::LeftoverRoutes(left) if left.routes[..] == [RouteId::ServerBypass]),
                "{what}: {err:?}"
            );
            assert_eq!(pm.state(), ProxyState::Stopped, "{what}");
            assert!(pm.last_error().is_some(), "{what}");
            assert_eq!(state.install_calls.load(Ordering::SeqCst), 0, "{what}");
            assert_eq!(pm.blocked_until_connected(), covered, "{what}");
        }
    });
}

#[skuld::test]
fn stop_clears_last_error() {
    rt().block_on(async {
        // Successful start clears last_error itself. The point of this
        // test is to verify the stop() side: any error left over from a
        // hypothetical earlier failed start must be cleared on a clean
        // stop.
        let (mut pm, _dir) = new_manager(MockProxy::new());
        pm.start(&test_config()).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);

        // Inject a stale error to simulate "previous failed start" residue.
        pm.connection.record_error("stale error from a previous run".into());

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(
            pm.last_error().is_none(),
            "stop() must clear last_error so diagnostics report bridge=ok again"
        );
    });
}

// State-file side effects =============================================================================================

#[skuld::test]
fn start_writes_state_file_then_stop_clears_it() {
    rt().block_on(async {
        let (mut pm, dir) = new_manager(MockProxy::new());
        let state_path = dir.path().join(route_state::STATE_FILE_NAME);
        assert!(!state_path.exists());

        pm.start(&test_config()).await.unwrap();
        assert!(state_path.exists(), "state file must exist while proxy is running");

        // Verify the content contains the server IP
        let util::versioned_file::Loaded::Current { value: loaded, .. } = route_state::load(dir.path()) else {
            panic!("the record written by install must read as a current one");
        };
        assert_eq!(loaded.server_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert!(!state_path.exists(), "state file must be cleared on clean stop");
    });
}

#[skuld::test]
fn route_failure_clears_stale_state_file() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(route_state::STATE_FILE_NAME);
        let routing = MockRouting::failing_install(dir.path().to_path_buf());

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        let err = pm.start(&test_config()).await.unwrap_err();
        assert!(err.to_string().contains("mock install failure"));

        // Even on install failure, no stale file should remain — the
        // mock's `install` error path clears the file it just wrote,
        // mirroring `SystemRouting::install`'s defensive rollback.
        assert!(
            !state_path.exists(),
            "state file must be cleared on routing.install failure"
        );
    });
}

/// A partial route failure (another VPN already holds one of the split
/// prefixes) must fail the whole `start` closed, not return a degraded
/// tunnel: `SystemRouting::install` treats a narrowed `installed` as a hard error and rolls
/// back, because a user who believes traffic is captured when some of it is not is worse off than
/// one told Hole failed to connect. `MockRouting::failing_routes` mirrors that contract.
#[skuld::test]
fn partial_route_failure_fails_closed_and_clears_state() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(route_state::STATE_FILE_NAME);
        let routing = MockRouting::failing_routes(dir.path().to_path_buf(), [MockRouting::splits_of(false)[0]]);
        let routing_state = routing.state();

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        // A non-loopback server so `planned_routes` includes the bypass —
        // `test_config()`'s default `127.0.0.1` would not.
        let mut config = test_config();
        config.server.server = "9.9.9.9".into();

        let err = pm.start(&config).await.unwrap_err();
        assert!(err.to_string().contains("route install incomplete"), "got: {err}");

        assert_eq!(
            pm.state(),
            ProxyState::Stopped,
            "a failed-closed install must leave the manager idle, not holding a degraded guard"
        );
        assert!(
            !state_path.exists(),
            "a partial install must roll back and clear the state file, not leak a narrowed record"
        );
        assert!(
            routing_state.last_teardown_installed.lock().unwrap().is_none(),
            "no split guard was ever handed out, so MockRoutes::drop must never have run"
        );
    });
}

/// A failed install whose bypass went in hands its guard back; the start keeps it until the proxy has stopped, so the
/// proxy's connections to the server never lose the bypass while it runs.
#[skuld::test]
fn a_failed_install_s_bypass_outlives_the_proxy_of_the_start() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::failing_routes(dir.path().to_path_buf(), [MockRouting::splits_of(false)[0]]);
        // The proxy's drop, at the end of its `stop()`, logs "proxy" beside the bypass guard's "bypass".
        let events = Arc::clone(&routing.state().events);
        proxy.state_handle().log_drops_to(Arc::clone(&events));

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        // A non-loopback server, so the bypass is planned and goes in before the failing split.
        let mut config = test_config();
        config.server.server = "9.9.9.9".into();

        let err = pm.start(&config).await.unwrap_err();
        assert!(err.to_string().contains("route install incomplete"), "got: {err}");
        assert_eq!(
            *events.lock().unwrap(),
            ["proxy", "bypass"],
            "the bypass is released once, after the proxy has stopped"
        );
    });
}

// Cancellation ========================================================================================================

#[skuld::test]
fn start_cancellable_succeeds_when_not_cancelled() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        let token = CancellationToken::new();
        pm.start_cancellable(&explicit(&test_config()), Coverage::Uncovered, token)
            .await
            .unwrap();
        assert_eq!(pm.state(), ProxyState::Running);
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn start_cancellable_cancelled_during_ss_start_rolls_back() {
    rt().block_on(async {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let proxy = MockProxy::with_start_gate(gate.clone()).with_entered_signal(entered_tx);
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let routing_state = routing.state();
        let state_path = dir.path().join(route_state::STATE_FILE_NAME);

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        let token = CancellationToken::new();

        // Fire the cancel once `proxy.start(...)` is *known* to be parked
        // on the gate. Deterministic — no sleep.
        let cancel_clone = token.clone();
        tokio::spawn(async move {
            entered_rx.await.expect("MockProxy::start never entered");
            cancel_clone.cancel();
        });

        let err = pm
            .start_cancellable(&explicit(&test_config()), Coverage::Uncovered, token)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::Cancelled), "expected Cancelled, got {err:?}");
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(
            pm.last_error().is_none(),
            "ProxyError::Cancelled must NOT be recorded as last_error"
        );
        assert!(
            !state_path.exists(),
            "state file must be cleared on cancel during proxy.start"
        );
        // routing.install was never called, so no teardown should have run.
        assert_eq!(routing_state.install_calls.load(Ordering::SeqCst), 0);
        assert_eq!(routing_state.teardown_calls.load(Ordering::SeqCst), 0);

        // The gate is still held — release it so the spawned mock task
        // can drop cleanly.
        gate.notify_one();
    });
}

#[skuld::test]
fn start_cancellable_cancel_before_start_returns_immediately() {
    rt().block_on(async {
        let (mut pm, dir) = new_manager(MockProxy::new());
        let state_path = dir.path().join(route_state::STATE_FILE_NAME);
        let token = CancellationToken::new();
        token.cancel(); // already cancelled before start is even called

        let err = pm
            .start_cancellable(&explicit(&test_config()), Coverage::Uncovered, token)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::Cancelled));
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(pm.last_error().is_none());
        assert!(!state_path.exists());
    });
}

/// A start cancelled before it begins reports the cancel, not the refusal of a
/// plugin the pre-flight would otherwise have rejected.
#[skuld::test]
fn start_cancellable_cancel_before_start_beats_the_plugin_refusal() {
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        let mut config = test_config();
        config.server.plugin = Some("not-a-bundled-plugin".into());
        let token = CancellationToken::new();
        token.cancel();

        let err = pm
            .start_cancellable(&explicit(&config), Coverage::Uncovered, token)
            .await
            .unwrap_err();

        assert!(matches!(err, ProxyError::Cancelled), "got {err:?}");
        assert!(pm.last_error().is_none());
    });
}

#[skuld::test]
fn start_cancellable_late_cancel_on_finished_token_is_noop() {
    // Sanity check that cancelling a CancellationToken AFTER its owning
    // start has already completed is a harmless no-op.
    rt().block_on(async {
        let (mut pm, _dir) = new_manager(MockProxy::new());
        let token = CancellationToken::new();
        pm.start_cancellable(&explicit(&test_config()), Coverage::Uncovered, token.clone())
            .await
            .unwrap();
        assert_eq!(pm.state(), ProxyState::Running);

        // Late cancel — must not panic, must not mutate proxy state.
        token.cancel();
        assert_eq!(pm.state(), ProxyState::Running);
        assert!(pm.last_error().is_none());

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn start_cancellable_dropped_future_runs_guards() {
    // Drop-safety: even without CancellationToken, dropping the start
    // future at an await point must clean up. Uses the `entered` signal
    // to know when proxy.start is parked on the gate, then drops the
    // future via a `select!` race — deterministic, no time-based wait.
    rt().block_on(async {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let proxy = MockProxy::with_start_gate(gate.clone()).with_entered_signal(entered_tx);
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let routing_state = routing.state();
        let state_path = dir.path().join(route_state::STATE_FILE_NAME);

        let (mut pm, _dir) = new_manager_with_routing(proxy, routing, dir);
        let token = CancellationToken::new();

        // Race the start future against the entered signal. When the
        // entered arm wins, `select!` drops the `&mut f` arm and the
        // surrounding scope drops `f`, running the drop-safety guards.
        {
            let cfg = test_config();
            let source = explicit(&cfg);
            let f = pm.start_cancellable(&source, Coverage::Uncovered, token);
            tokio::pin!(f);
            tokio::select! {
                _ = &mut f => panic!("start should not complete while gate is unfired"),
                res = entered_rx => res.expect("MockProxy::start never entered"),
            }
        }

        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(
            !state_path.exists(),
            "install was never called so the state file was never written"
        );
        assert_eq!(routing_state.install_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            routing_state.teardown_calls.load(Ordering::SeqCst),
            0,
            "routing.install never ran, so teardown should not have either"
        );

        gate.notify_one();
    });
}

// Pure-VPN ============================================================================================================

#[skuld::test]
fn pure_vpn_start_binds_internal_ephemeral_socks5() {
    rt().block_on(async {
        let proxy = MockProxy::new();
        let state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        let mut config = test_config();
        config.proxy_socks5 = false;
        config.proxy_http = false;

        pm.start(&config).await.unwrap();
        assert_eq!(pm.state(), ProxyState::Running);

        {
            let guard = state.last_config.lock().unwrap();
            let ss_config = guard.as_ref().expect("proxy.start captured a config");
            assert_eq!(ss_config.local.len(), 1, "exactly one internal SOCKS5 instance");
            let addr = ss_config.local[0].config.addr.as_ref().expect("local must have addr");
            let sock = match addr {
                shadowsocks::config::ServerAddr::SocketAddr(s) => *s,
                other => panic!("expected SocketAddr, got {other:?}"),
            };
            assert_eq!(sock.ip(), std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            assert_ne!(sock.port(), 0, "ephemeral port must be resolved, not 0");
            assert_ne!(sock.port(), config.local_port, "configured port must stay unused");
        }

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn pure_vpn_start_cancellable_during_proxy_start() {
    rt().block_on(async {
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let proxy = MockProxy::with_start_gate(gate.clone()).with_entered_signal(entered_tx);
        let (mut pm, _dir) = new_manager(proxy);
        let mut config = test_config();
        config.proxy_socks5 = false;
        config.proxy_http = false;
        let token = CancellationToken::new();

        // Fire the cancel once `proxy.start(...)` is *known* to be parked
        // on the gate (inside the bind_ephemeral op). Deterministic — no
        // sleep.
        let cancel_clone = token.clone();
        tokio::spawn(async move {
            entered_rx.await.expect("MockProxy::start never entered");
            cancel_clone.cancel();
        });

        let err = pm
            .start_cancellable(&explicit(&config), Coverage::Uncovered, token)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::Cancelled), "expected Cancelled, got {err:?}");
        assert_eq!(pm.state(), ProxyState::Stopped);
        // No gate release needed: the cancel drops the parked
        // `proxy.start` future before it passes the gate, so the mock's
        // sleeper task is never spawned.
    });
}

// DNS-apply instrumentation tests =====================================================================================
//
// The ONE production target (`hole-tun`) is pinned by
// `dns_apply_targets_only_the_hole_tun` below, which drives `start_inner`,
// not a hand-built `SystemDns::apply` call.

/// Smoke-test: `apply_dns_settings` must emit an INFO log
/// `"apply_dns_settings done"` with an `elapsed_ms` field so a slow apply
/// is diagnosable without raising the log level. Uses a succeeding mock
/// backend + confiner: `apply` is fail-fatal on a real failure, so a
/// nonexistent alias can't be used to force a fast no-op path instead.
#[cfg(target_os = "windows")]
#[skuld::test]
fn dns_apply_emits_done_info_log() {
    use crate::dns::system::windows::{DnsConfiner, WinDnsBackend};
    use crate::dns::system::{Dns, DnsApplied, RoutedFamilies, SystemDns};
    use crate::dns_state::{AdapterId, DnsPrior, DnsPriorAdapter};
    use crate::test_support::log_capture::VecWriter;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;
    use tracing_subscriber::fmt;
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    struct OkBackend;
    impl WinDnsBackend for OkBackend {
        fn get_settings(&self, alias: &str) -> std::io::Result<Option<DnsPriorAdapter>> {
            Ok(Some(DnsPriorAdapter {
                id: AdapterId::WindowsAlias {
                    value: alias.to_string(),
                },
                name_at_capture: alias.to_string(),
                v4: DnsPrior::None,
                v6: DnsPrior::None,
            }))
        }
        fn set_servers(&self, _luid: u64, _servers: &[IpAddr]) -> std::io::Result<()> {
            Ok(())
        }
        fn restore(&self, _adapter: &DnsPriorAdapter) -> std::io::Result<()> {
            Ok(())
        }
        fn restore_family(&self, _alias: &str, _ipv6: bool, _prior: &DnsPrior) -> std::io::Result<()> {
            Ok(())
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }
    struct OkConfiner;
    impl DnsConfiner for OkConfiner {
        fn engage(
            &self,
            _tun_luid: u64,
            _server_ip: IpAddr,
        ) -> Result<Box<dyn std::any::Any + Send>, tun_engine::confine::ConfineError> {
            Ok(Box::new(()))
        }
    }

    // Current-thread runtime so `tokio::spawn` in `SystemDns::apply`
    // (or anything downstream) stays on the test thread. The helper
    // asserts this at install time.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let writer = VecWriter::new();
            let subscriber = tracing_subscriber::registry().with(
                fmt::layer()
                    .with_writer(writer.clone())
                    .with_ansi(false)
                    .with_filter(tracing_subscriber::filter::LevelFilter::INFO),
            );
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

            let dns = SystemDns::new_with_backend(Arc::new(OkBackend), Arc::new(OkConfiner));
            let mut applied = dns
                .apply(
                    vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                    RoutedFamilies { v4: true, v6: true },
                    tun_engine::TunIdentity::synthetic(0xFEED, "hole-tun"),
                    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                    CancellationToken::new(),
                )
                .await
                .expect("apply ok");
            applied.shutdown().await;

            let output = writer.snapshot_string();
            assert!(
                output.contains("apply_dns_settings done"),
                "expected 'apply_dns_settings done' in INFO log; got:\n{output}"
            );
            assert!(
                output.contains("elapsed_ms"),
                "expected 'elapsed_ms' in INFO log; got:\n{output}"
            );
            assert!(output.contains("INFO"), "expected INFO level; got:\n{output}");
        });
}

// Phase 7 target + fail-fatal tests ===================================================================================

/// `Dns::apply` must be reachable only with `hole-tun` — never the foreign
/// gateway interface name `MockRouting::default_gateway` reports. Drives
/// the REAL `start_inner` wiring (not a hand-built `MockDns::apply` call),
/// so this catches a second target being reintroduced; it cannot catch the
/// identity itself being wrong — `TunIdentity` having no production
/// constructor reachable from a `GatewayInfo` is what rules that out.
#[skuld::test]
fn dns_apply_targets_only_the_hole_tun() {
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = crate::test_support::mock_dns::MockDns::new();
        let dns_state = dns.state_handle();

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf()).with_gateway_interface_name("PretendForeignVpnTun");
        let (mut pm, _dir) = new_manager_with_dns(MockProxy::new(), routing, dns, dir);

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        pm.start(&config).await.unwrap();

        let calls = dns_state.calls();
        assert_eq!(calls.len(), 1, "Dns::apply must be called exactly once");
        assert_eq!(
            calls[0].targets,
            vec!["mock-tun-0".to_string()],
            "Dns::apply must target only hole-tun"
        );
        assert!(
            !calls[0].targets.iter().any(|t| t == "PretendForeignVpnTun"),
            "the foreign gateway interface name must never appear in the recorded call: {:?}",
            calls[0].targets
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// A `set_servers` failure on Windows is fail-fatal, pinned through
/// `start_inner` with a REAL `SystemDns` (a failing `WinDnsBackend` mock +
/// an always-succeeding confiner mock) — `confinement_failure_aborts_the_start`
/// below pins a DIFFERENT arm (`DnsError::Confine`) and cannot stand in for
/// this one.
#[cfg(target_os = "windows")]
#[skuld::test]
fn windows_set_servers_failure_aborts_the_start() {
    use crate::dns::system::windows::{DnsConfiner, WinDnsBackend};
    use crate::dns::system::SystemDns;
    use crate::dns_state::{DnsPrior, DnsPriorAdapter};

    struct FailingSetBackend;
    impl WinDnsBackend for FailingSetBackend {
        fn get_settings(&self, _alias: &str) -> std::io::Result<Option<DnsPriorAdapter>> {
            unreachable!("apply never calls get_settings")
        }
        fn set_servers(&self, _luid: u64, _servers: &[IpAddr]) -> std::io::Result<()> {
            Err(std::io::Error::other("mock set_servers failure"))
        }
        fn restore(&self, _adapter: &DnsPriorAdapter) -> std::io::Result<()> {
            unreachable!("apply never calls restore")
        }
        fn restore_family(&self, _alias: &str, _ipv6: bool, _prior: &DnsPrior) -> std::io::Result<()> {
            unreachable!("apply never calls restore_family")
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }
    struct OkConfiner;
    impl DnsConfiner for OkConfiner {
        fn engage(
            &self,
            _tun_luid: u64,
            _server_ip: IpAddr,
        ) -> Result<Box<dyn std::any::Any + Send>, tun_engine::confine::ConfineError> {
            Ok(Box::new(()))
        }
    }

    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = SystemDns::new_with_backend(std::sync::Arc::new(FailingSetBackend), std::sync::Arc::new(OkConfiner));

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new_with_dns(MockProxy::new(), routing, dns, MockTun::new(), OwnGroup::unneeded());

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        let result = pm.start(&config).await;
        match result {
            Err(ProxyError::Runtime(_)) => {}
            other => panic!(
                "expected Err(ProxyError::Runtime), got {}",
                describe_start_result(&other)
            ),
        }
        assert_eq!(pm.state(), ProxyState::Stopped, "no session may be left running");
    });
}

/// Asserts the SPECIFIC `DnsError::Confine` / `ProxyError::DnsConfinementFailed`
/// variant, not just `state() == Stopped` — the latter alone would pass
/// vacuously for any early failure; the paired negative below keeps this
/// from passing because the start failed for unrelated reasons. Windows-only:
/// `confine` is Windows-gated entirely, and macOS has no confinement to
/// fail.
#[cfg(target_os = "windows")]
#[skuld::test]
fn confinement_failure_aborts_the_start() {
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns =
            crate::test_support::mock_dns::MockDns::new().fail_with(crate::test_support::mock_dns::FailKind::Confine);

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let (mut pm, _dir) = new_manager_with_dns(MockProxy::new(), routing, dns, dir);

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        let result = pm.start(&config).await;
        match result {
            Err(e @ ProxyError::DnsConfinementFailed { .. }) => {
                assert_eq!(
                    e.to_string(),
                    "could not confine DNS to the tunnel: could not reach the firewall",
                    "the toast text must not change"
                );
                assert!(
                    util::error::chain(&e).any(|link| link.to_string().contains("mock confine failure")),
                    "the log line must carry the OS cause: {e:?}"
                );
            }
            other => panic!(
                "expected Err(DnsConfinementFailed), got {}",
                describe_start_result(&other)
            ),
        }
        assert_eq!(pm.state(), ProxyState::Stopped);
    });
}

/// The paired negative for [`confinement_failure_aborts_the_start`]: a
/// successful confinement must NOT abort the start. Without this, the
/// failure test could pass vacuously if `start` always failed on this
/// config for some unrelated reason.
#[skuld::test]
fn successful_confinement_does_not_abort_the_start() {
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = crate::test_support::mock_dns::MockDns::new();

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let (mut pm, _dir) = new_manager_with_dns(MockProxy::new(), routing, dns, dir);

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        pm.start(&config)
            .await
            .expect("start must succeed with a successful confinement");
        assert_eq!(pm.state(), ProxyState::Running);

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// The toast of a start with only IPv6 resolvers, on a computer whose uplink reaches IPv6 by the interface `ipv6`, and
/// how many installs it ran.
async fn start_with_ipv6_resolvers(ipv6: Option<u32>, dns: crate::test_support::mock_dns::MockDns) -> (String, u32) {
    use hole_common::protocol::StartError;
    let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf()).with_default_interfaces(Ok(Some(11)), Ok(ipv6));
    let routing_state = routing.state();
    let (mut pm, _dir) = new_manager_with_dns(MockProxy::new(), routing, dns, dir);

    let mut config = test_config();
    config.local_port = upstream.port();
    config.dns.enabled = true;
    config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
    config.dns.servers = vec!["2606:4700:4700::1111".parse().unwrap()];

    let error = pm.start(&config).await.unwrap_err();
    assert_eq!(pm.state(), ProxyState::Stopped);
    match StartError::from(&error) {
        StartError::Failed { message } => (message, routing_state.install_calls.load(Ordering::SeqCst)),
        other => panic!("expected Failed, got {other:?}"),
    }
}

const ONLY_IPV6_RESOLVERS_TOAST: &str = "Hole cannot use your DNS resolvers: they all have IPv6 addresses, and this \
     computer has no IPv6 connection. In Settings, under DNS forwarder, add an IPv4 address to Resolver IPs, or choose \
     another Resolver.";

#[skuld::test]
fn a_person_with_only_ipv6_resolvers_and_no_ipv6_is_told_to_add_an_ipv4_one_before_anything_changes() {
    rt().block_on(async {
        let dns = crate::test_support::mock_dns::MockDns::new();
        let (message, installs) = start_with_ipv6_resolvers(None, dns).await;
        assert_eq!(message, ONLY_IPV6_RESOLVERS_TOAST);
        assert_eq!(installs, 0);
    });
}

/// The server's name is looked up through the same resolvers. That lookup fails for an offline computer too, which no
/// resolver helps, and for a resolver that refuses, which was reached.
#[skuld::test]
fn a_lookup_without_a_route_to_a_resolver_names_ipv6_ones_on_a_computer_with_ipv4_alone() {
    use UpstreamCause::{NoRoute, Unreachable};
    const V4: &str = "1.1.1.1";
    const V6: &str = "2606:4700:4700::1111";
    fn unread() -> GatewayError {
        GatewayError::NoDefaultRoute
    }
    rt().block_on(async {
        for (ipv4, ipv6, resolvers, cause, named) in [
            (Ok(Some(11)), Ok(None), &[V6][..], NoRoute, true),
            (Ok(Some(11)), Ok(None), &[V6][..], Unreachable, false),
            (Ok(Some(11)), Ok(None), &[V6, V4][..], NoRoute, false),
            (Ok(Some(11)), Ok(Some(22)), &[V6][..], NoRoute, false),
            (Ok(None), Ok(None), &[V6][..], NoRoute, false),
            (
                Ok(Some(11)),
                Err(unread as fn() -> GatewayError),
                &[V6][..],
                NoRoute,
                false,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf()).with_default_interfaces(ipv4, ipv6);
            let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
            pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(cause)));
            let mut config = doh_config_with_server_host("proxy.example", TunnelMode::Full);
            config.server.plugin = None;
            config.dns.servers = resolvers.iter().map(|ip| ip.parse().unwrap()).collect();

            let error = pm.start(&config).await.unwrap_err();
            let found = matches!(error, ProxyError::OnlyIpv6Resolvers);
            assert_eq!(
                found, named,
                "IPv4 {ipv4:?}, IPv6 {ipv6:?}, {resolvers:?}, {cause}: {error:?}"
            );
            assert!(found || matches!(error, ProxyError::DohBootstrap(_)), "{error:?}");
            assert_eq!(pm.last_error(), Some(error.to_string()));
        }
    });
}

/// The uplink has IPv6, and Hole's adapter has none.
#[skuld::test]
fn a_person_whose_resolvers_the_installed_routes_leave_out_is_told_the_same() {
    use crate::test_support::mock_dns::{FailKind, MockDns};
    rt().block_on(async {
        let dns = MockDns::new().fail_with(FailKind::NoRoutedResolver);
        let (message, installs) = start_with_ipv6_resolvers(Some(22), dns).await;
        assert_eq!(message, ONLY_IPV6_RESOLVERS_TOAST);
        assert_eq!(installs, 1);
    });
}

/// PII-free-ish debug helper: `ProxyError` doesn't need to hide anything in
/// tests, but `Result<(), ProxyError>` isn't `Debug` when the `Ok` payload
/// doesn't matter — this just renders the two cases we care about. Used
/// only by `confinement_failure_aborts_the_start` (Windows-only).
#[cfg(target_os = "windows")]
fn describe_start_result(result: &Result<(), ProxyError>) -> String {
    match result {
        Ok(()) => "Ok(())".to_string(),
        Err(e) => format!("Err({e})"),
    }
}

// Transports-driven UDP-drop policy ===================================================================================
//
// The three `RunningState`/`Dispatcher::new` start sites read
// `udp_available_from_chain(plugin_chain.transports())`. The derivation
// is the testable unit: a TCP-only chain (`[tcp]`) yields `false`, a
// TCP+UDP chain yields `true`, and no plugin yields `true`. Standing up a
// real `ProxyManager` start needs elevation (routing/TUN), so the
// derivation is extracted into `udp_available_from_chain(Option<Transports>)`
// and tested directly — the same value flows into all three start sites.

#[skuld::test]
fn udp_unavailable_when_chain_reports_tcp_only() {
    // A TCP-only plugin (plain v2ray-plugin) reports `[tcp]` via sitrep.
    assert!(!udp_available_from_chain(Some(garter::Transports::TCP)));
}

#[skuld::test]
fn udp_available_when_chain_reports_tcp_and_udp() {
    // A UDP-capable plugin (galoshes, YAMUX) reports `[tcp, udp]`.
    assert!(udp_available_from_chain(Some(
        garter::Transports::TCP | garter::Transports::UDP
    )));
}

#[skuld::test]
fn udp_available_when_chain_reports_udp_only() {
    // Defensive: UDP present in the set is sufficient regardless of TCP.
    assert!(udp_available_from_chain(Some(garter::Transports::UDP)));
}

#[skuld::test]
fn udp_available_when_no_plugin() {
    // No plugin chain — the raw SOCKS5 path always carries UDP.
    assert!(udp_available_from_chain(None));
}

#[skuld::test]
fn udp_unavailable_when_chain_reports_empty_transports() {
    // Degenerate (a chain that serves nothing): UDP is not present, so
    // the privacy-preserving default is to drop Proxy-routed UDP.
    assert!(!udp_available_from_chain(Some(garter::Transports::empty())));
}

// DoH bootstrap wiring ================================================================================================

use crate::dns::bootstrap::DohQuerier;
use hole_common::protocol::TunnelMode;

use crate::test_support::doh_stub::WiringStubQuerier;

fn doh_config_with_server_host(host: &str, mode: TunnelMode) -> ProxyConfig {
    ProxyConfig {
        server: ServerEntry {
            id: "doh-test".into(),
            name: "doh-test".into(),
            server: host.into(),
            server_port: 8388,
            password: "test".into(),
            method: "aes-256-gcm".into(),
            plugin: Some("v2ray-plugin".into()),
            plugin_opts: Some("host=example.com".into()),
            validation: None,
        },
        local_port: 1080,
        tunnel_mode: mode,
        filters: Vec::new(),
        dns: hole_common::config::DnsConfig {
            enabled: false, // skip the forwarder self-test gate
            servers: vec!["1.1.1.1".parse().unwrap()],
            protocol: hole_common::config::DnsProtocol::Https,
            allow_insecure_bootstrap: false,
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    }
}

// The Bypass upstream =================================================================================================

fn unreadable() -> Result<Option<u32>, GatewayError> {
    Err(GatewayError::NoDefaultRoute)
}

fn unreadable_v6() -> Result<Option<u32>, GatewayError> {
    Err(crate::test_support::mock_gateway_error())
}

/// A route to the server on `interface_index`, which reaches IPv4, and IPv6 when `ipv6_available`.
fn route_via(interface_index: u32, ipv6_available: bool) -> GatewayInfo {
    GatewayInfo {
        interface_index,
        #[cfg(target_os = "windows")]
        interface_luid: u64::from(interface_index) << 24,
        ipv4_available: true,
        ipv6_available,
        ..mock_ethernet_route()
    }
}

/// The route to a loopback server: the loopback interface, which reaches neither family off the box.
fn loopback_route() -> GatewayInfo {
    GatewayInfo {
        interface_index: 1,
        #[cfg(target_os = "windows")]
        interface_luid: 1 << 24,
        ipv4_available: false,
        ipv6_available: false,
        ..mock_ethernet_route()
    }
}

/// Each family leaves by its own default interface. A family whose default cannot be read leaves by the route to the
/// server when that route reaches the family, and otherwise has no Bypass.
#[skuld::test]
fn each_family_bypasses_by_its_own_default_or_else_by_the_route_to_the_server() {
    let found = |ipv4, ipv6| DefaultInterfaces { ipv4, ipv6 };
    let upstream = |ipv4_index, ipv6_index| BypassUpstream { ipv4_index, ipv6_index };
    #[rustfmt::skip]
    let cases: Vec<(&str, DefaultInterfaces, GatewayInfo, BypassUpstream)> = vec![
        ("IPv4 on A, IPv6 on B", found(Ok(Some(11)), Ok(Some(22))), route_via(22, true), upstream(Some(11), Some(22))),
        ("no IPv6 route, the server's reaches IPv6", found(Ok(Some(11)), Ok(None)), route_via(11, true),
            upstream(Some(11), None)),
        ("a loopback server", found(Ok(Some(11)), Ok(Some(11))), loopback_route(), upstream(Some(11), Some(11))),
        ("IPv4 read, its interface reaches no IPv4", found(Ok(None), Ok(Some(22))), route_via(22, true),
            upstream(None, Some(22))),
        ("IPv4 unreadable", found(unreadable(), Ok(Some(22))), route_via(14, false), upstream(Some(14), Some(22))),
        ("IPv4 unreadable, a loopback server", found(unreadable(), Ok(Some(22))), loopback_route(),
            upstream(None, Some(22))),
        ("IPv4 unreadable, an IPv6 server whose route reaches IPv4", found(unreadable(), Ok(Some(22))),
            route_via(22, true), upstream(Some(22), Some(22))),
        ("IPv6 unreadable, the server's route reaches IPv6", found(Ok(Some(11)), unreadable_v6()), route_via(22, true),
            upstream(Some(11), Some(22))),
        ("IPv6 unreadable, the server's route does not", found(Ok(Some(11)), unreadable_v6()), route_via(22, false),
            upstream(Some(11), None)),
        ("both unreadable", found(unreadable(), unreadable_v6()), route_via(22, true), upstream(Some(22), Some(22))),
        ("both unreadable, a loopback server", found(unreadable(), unreadable_v6()), loopback_route(),
            upstream(None, None)),
    ];
    for (case, found, server_route, expected) in cases {
        assert_eq!(bypass_upstream(found, &server_route), expected, "{case}");
    }
}

fn ipv6_server_config() -> ProxyConfig {
    let mut config = test_config();
    config.server.server = "2001:db8::5".into();
    config
}

/// IPv4 only on adapter A, native IPv6 only on adapter B, an IPv6 server: Start reads both families' defaults, so
/// IPv6 Bypass is on, and the server bypass follows the route to the server.
#[skuld::test]
fn full_start_on_a_split_adapter_host_bypasses_ipv6_by_the_ipv6_adapter() {
    let server_route = route_via(22, true);
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf())
            .with_server_route(server_route.clone())
            .with_default_interfaces(Ok(Some(11)), Ok(Some(22)));
        let rstate = routing.state();
        let (mut pm, _dir) = new_manager_with_routing(MockProxy::new(), routing, dir);

        pm.start(&ipv6_server_config()).await.unwrap();

        assert!(pm.ipv6_bypass_available(), "adapter B reaches IPv6");
        assert_eq!(
            *rstate.last_install_route.lock().unwrap(),
            Some(ServerRoute::NeedsBypass(server_route)),
            "the server bypass follows the route to the server"
        );
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// A host whose IPv4 default route's interface reaches no IPv4 (the probe failed on it) still starts, and the
/// router gets no interface for an IPv4 Bypass.
#[skuld::test]
fn full_start_succeeds_when_the_ipv4_default_reaches_no_ipv4() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf())
            .with_server_route(route_via(22, true))
            .with_default_interfaces(Ok(None), Ok(Some(22)));
        let mock_tun = MockTun::new();
        let tun = mock_tun.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, mock_tun, OwnGroup::unneeded());

        pm.start(&ipv6_server_config()).await.unwrap();

        assert!(pm.ipv6_bypass_available(), "IPv6 Bypass is unaffected");
        let bypass = tun.with_spec(0, |spec| (spec.bypass.ipv4_index, spec.bypass.ipv6_index));
        assert_eq!(bypass, (None, Some(22)));
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// A host whose IPv4 default route reaches no IPv6 and where no other interface does: no IPv6 Bypass.
#[skuld::test]
fn full_start_on_an_ipv4_only_host_has_no_ipv6_bypass() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf())
            .with_server_route(route_via(11, false))
            .with_default_interfaces(Ok(Some(11)), Ok(None));
        let (mut pm, _dir) = new_manager_with_routing(MockProxy::new(), routing, dir);

        pm.start(&test_config()).await.unwrap();

        assert!(!pm.ipv6_bypass_available());
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// The block stops IPv6 on every adapter, the one a Bypass would leave by included.
#[skuld::test]
fn a_session_that_blocks_ipv6_has_no_ipv6_bypass() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf())
            .with_server_route(route_via(11, true))
            .with_default_interfaces(Ok(Some(11)), Ok(Some(11)))
            .with_blocked_ipv6();
        let (mut pm, _dir) = new_manager_with_routing(MockProxy::new(), routing, dir);

        pm.start(&test_config()).await.unwrap();

        assert!(!pm.ipv6_bypass_available());
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// A family whose default cannot be read never fails Start, and its Bypass flows follow the route to the server: for
/// IPv6, whatever the server's family, when that route reaches IPv6. A default that was read and found no IPv6 route
/// leaves no IPv6 Bypass.
#[skuld::test]
fn full_start_survives_one_unreadable_family_and_follows_the_route_to_the_server() {
    type Ipv4Answer = Result<Option<u32>, fn() -> GatewayError>;
    type Ipv6Answer = Result<Option<u32>, fn() -> GatewayError>;
    let no_route: fn() -> GatewayError = || GatewayError::NoDefaultRoute;
    let failed: fn() -> GatewayError = crate::test_support::mock_gateway_error;
    #[rustfmt::skip]
    let cases: [(&str, Ipv4Answer, Ipv6Answer, ProxyConfig, GatewayInfo, bool); 6] = [
        ("IPv6 query failed, IPv6 server", Ok(Some(11)), Err(failed), ipv6_server_config(), route_via(22, true), true),
        ("IPv6 query failed, IPv4 server", Ok(Some(11)), Err(failed), test_config(), route_via(22, true), true),
        ("IPv6 query failed, IPv4 server with no IPv6", Ok(Some(11)), Err(failed), test_config(), route_via(22, false), false),
        ("IPv4 unreadable, IPv4 server", Err(no_route), Ok(Some(22)), test_config(), route_via(22, true), true),
        ("IPv4 unreadable, no IPv6 route", Err(failed), Ok(None), ipv6_server_config(), route_via(22, true), false),
        ("IPv4 unreadable, a loopback server", Err(no_route), Ok(None), test_config(), loopback_route(), false),
    ];
    for (case, ipv4, ipv6, config, server_route, ipv6_bypass) in cases {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf())
                .with_server_route(server_route)
                .with_default_interfaces(ipv4, ipv6);
            let (mut pm, _dir) = new_manager_with_routing(MockProxy::new(), routing, dir);

            pm.start(&config)
                .await
                .unwrap_or_else(|e| panic!("{case}: Start failed: {e:?}"));

            assert_eq!(pm.ipv6_bypass_available(), ipv6_bypass, "{case}");
            pm.disconnect_and_open(|_| {}).await.unwrap();
        });
    }
}

#[skuld::test]
fn full_start_resolves_server_ip_via_doh_and_routes_with_it() {
    let expected: IpAddr = "203.0.113.7".parse().unwrap();
    rt().block_on(async {
        let (mut pm, rstate, _dir) = new_manager_capturing(MockProxy::new());
        pm.set_bootstrap_querier_for_test(Arc::new(WiringStubQuerier {
            host: "proxy.example".into(),
            ip: expected,
        }));
        // A configured plugin would spawn a real subprocess; this Full-mode
        // assertion is about the bypass route, so use a plugin-less config — the
        // resolve still runs above Phase 1 and feeds routing.install.
        let mut config = doh_config_with_server_host("proxy.example", TunnelMode::Full);
        config.server.plugin = None;
        pm.start(&config).await.unwrap();
        assert_eq!(
            *rstate.last_install_server_ip.lock().unwrap(),
            Some(expected),
            "bypass route got the DoH-resolved IP"
        );
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn bare_ss_dials_doh_resolved_ip_not_hostname() {
    // Bare SS (no plugin) with a HOSTNAME server: the shadowsocks ServerConfig
    // handed to proxy.start must carry the DoH-resolved IP, not the hostname —
    // otherwise shadowsocks-rust OS-resolves the proxy domain at connect time
    // and re-leaks it.
    let expected: IpAddr = "203.0.113.7".parse().unwrap();
    rt().block_on(async {
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let (mut pm, _dir) = new_manager(proxy);
        pm.set_bootstrap_querier_for_test(Arc::new(WiringStubQuerier {
            host: "proxy.example".into(),
            ip: expected,
        }));
        let mut config = doh_config_with_server_host("proxy.example", TunnelMode::Full);
        config.server.plugin = None;
        pm.start(&config).await.unwrap();

        {
            let guard = proxy_state.last_config.lock().unwrap();
            let ss_config = guard.as_ref().expect("proxy.start captured a config");
            match ss_config.server[0].config.addr() {
                shadowsocks::config::ServerAddr::SocketAddr(addr) => {
                    assert_eq!(addr.ip(), expected, "bare-SS endpoint must be the resolved IP");
                    assert_eq!(addr.port(), config.server.server_port);
                }
                other => panic!("bare-SS endpoint must be the resolved IP socket, got {other:?}"),
            }
        }

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// A plugin that cannot run is refused before the DoH bootstrap: with a
/// querier that fails every query, a start that resolved first would report
/// `DohBootstrap`.
#[skuld::test]
fn a_plugin_that_cannot_run_is_refused_before_the_doh_bootstrap() {
    rt().block_on(async {
        let (mut pm, dir) = new_manager(MockProxy::new());
        pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
        // An empty install: `ex-ray` is missing beside the bridge exe.
        pm.set_bridge_exe_for_test(empty_install(dir.path()));
        let mut config = doh_config_with_server_host("proxy.example", TunnelMode::SocksOnly);
        config.server.plugin = Some("v2ray-plugin".into());

        let err = pm.start(&config).await.unwrap_err();

        assert!(
            matches!(
                &err,
                ProxyError::PluginResolve(crate::proxy::PluginResolveError::BinaryMissing { .. })
            ),
            "expected the plugin refusal before any DoH query, got {err:?}"
        );
        assert_eq!(pm.last_error(), Some(err.to_string()));
    });
}

/// A covered start refused for its plugin engages no cover: nothing was resolved
/// and nothing blocked, so the host is left as it was.
#[skuld::test]
fn a_covered_start_refused_for_its_plugin_engages_no_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
        pm.set_bootstrap_querier_for_test(Arc::new(WiringStubQuerier {
            host: "proxy.example".into(),
            ip: "203.0.113.7".parse().unwrap(),
        }));
        let mut config = doh_config_with_server_host("proxy.example", TunnelMode::Full);
        config.server.plugin = Some("kcptun".into());

        let err = pm
            .start_cancellable(&explicit(&config), covered_now(&pm), CancellationToken::new())
            .await
            .unwrap_err();

        assert!(matches!(err, ProxyError::PluginResolve(_)), "got {err:?}");
        assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 0);
        assert!(!pm.blocked_until_connected());
    });
}

#[skuld::test]
fn full_start_fails_closed_when_doh_cannot_resolve() {
    // A stub that fails at once → Unreachable → DohBootstrap, hermetic (no
    // system DNS or network).
    rt().block_on(async {
        let (mut pm, rstate, _dir) = new_manager_capturing(MockProxy::new());
        pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
        let mut config = doh_config_with_server_host("proxy.example", TunnelMode::Full);
        config.server.plugin = None;
        let err = pm.start(&config).await.unwrap_err();
        assert!(
            matches!(err, ProxyError::DohBootstrap(_)),
            "fail-closed start error: {err:?}"
        );
        assert_eq!(
            *rstate.last_install_server_ip.lock().unwrap(),
            None,
            "no route installed on a failed resolve"
        );
    });
}

// Forwarder self-test gate tests ======================================================================================
//
// `start_inner` runs `run_forwarder_self_test` synchronously BEFORE
// installing TUN routes / applying system DNS. A failed gate returns
// `Err(ProxyError::ForwarderSelfTestFailed)` and the failed start's teardown
// releases what it acquired without ever hijacking the user's system DNS into
// a dead tunnel.

#[cfg(test)]
mod self_test {
    use super::*;
    use crate::test_support::log_capture::VecWriter;
    use hole_common::config::{DnsConfig, DnsProtocol};
    use tracing_subscriber::fmt;
    use tracing_subscriber::layer::{Layer, SubscriberExt};

    /// The gate REACHES `report_plugin_output`. Driven through the real
    /// `start_inner` failure arm with the mock backends: `MockProxy` binds no
    /// listener, so the forwarder's SOCKS5 connect cannot complete and the gate
    /// fails. No plugin is configured, so the `None` branch is what proves the
    /// call site exists — the `Some` branch differs only in the argument, and
    /// `tests/plugin_chain.rs` proves a real chain's ring holds the child's
    /// lines.
    ///
    /// Which classification comes out is deliberately NOT asserted: the SOCKS5
    /// port is a real one, and pinning a variant would make the test depend on
    /// nothing else being bound there. `classify_failure_covers_every_branch`
    /// and `a_refused_local_hop_is_reported_as_no_connection` pin the variants
    /// against stub connectors that own their outcome.
    #[skuld::test]
    fn a_failed_gate_reaches_the_plugin_output_report() {
        let writer = VecWriter::new();
        // Current-thread: `set_default_in_current_thread` is thread-local, and
        // the gate's work runs in tasks this start spawns.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                // A standing lockdown suppresses the out-of-band reachability probe,
                // whose TcpRefused verdict would otherwise replace the gate's own
                // reading (see `self_test_error_for`'s precedence).
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);
                let mut cfg = test_config();
                // A real listener HELD open for the whole test, not a
                // free_port()-allocated number: `free_port` only proves the
                // port was free at the moment it probed, and nothing stops
                // another process claiming and answering on it before the
                // gate dials — a TOCTOU that would flip this run to
                // `Other` (a reply arrived) and fail the assertion below as
                // a flake. The listener never `accept()`s, so the SOCKS5
                // handshake `Socks5Connector::connect_tcp` waits on never
                // completes; the gate still fails (this test's whole point),
                // just via a hung handshake instead of an instant refusal.
                let held_port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                cfg.local_port = held_port.local_addr().unwrap().port();
                cfg.dns = DnsConfig {
                    enabled: true,
                    servers: vec!["127.0.0.1".parse().unwrap()],
                    protocol: DnsProtocol::PlainTcp,
                    allow_insecure_bootstrap: false,
                };
                // Paused AFTER the listener is bound: the gate's own
                // TUNNEL_QUERY_TIMEOUT now bounds this hung handshake, and
                // on real wall clock that would cost a full
                // resolver bound in a suite that is prone to hang.
                // The socket never becomes ready, so the runtime idles and
                // auto-advance drives the budget deterministically instead —
                // faster than before, not slower.
                tokio::time::pause();
                pm.start(&cfg).await.expect_err("the gate must fail with no listener");
            });
        let output = writer.snapshot_string();
        assert!(
            output.contains(crate::proxy::plugin_log::NO_PLUGIN_CONFIGURED),
            "the failed gate must report on the plugin chain; got:\n{output}"
        );
    }

    /// The `None` branch above proves the call site exists; this proves the
    /// `Some` branch actually reaches a real chain's lines. Drives the EXACT
    /// expression `start_inner` uses — `plugin_chain.as_ref().map(|c| &**c.log())`
    /// — against a `PluginChain::for_test` seeded with lines, rather than a
    /// hand-constructed `Option<&PluginLog>`, so a regression in that
    /// double-deref/reference conversion would show up here. The spawn +
    /// readiness machinery that BUILDS a real `PluginChain` is proven
    /// separately, against a real child, by `tests/plugin_chain.rs`.
    #[skuld::test]
    async fn a_configured_plugins_lines_reach_the_report_through_the_real_call_site() {
        let log = crate::proxy::plugin_log::PluginLog::new();
        log.push_line("transport/internet/tls: ECH required but no ECH config could be obtained");
        let plugin_chain = Some(crate::proxy::plugin::PluginChain::for_test(
            log,
            CancellationToken::new(),
            crate::proxy::BundledPlugin::for_test("v2ray-plugin", std::env::temp_dir().join("ex-ray")),
        ));

        let writer = VecWriter::new();
        let subscriber = tracing_subscriber::registry().with(
            fmt::layer()
                .with_writer(writer.clone())
                .with_ansi(false)
                .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
        );
        {
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
            // The exact expression from start_inner's SelfTestOutcome::Failed arm.
            super::report_plugin_output(plugin_chain.as_ref().map(|c| &**c.log()));
        }

        let output = writer.snapshot_string();
        assert!(
            output.contains("ECH required"),
            "a configured plugin's ring must reach the report through this call site; got:\n{output}"
        );
    }

    /// A port of loopback that refuses while the socket is held: bound, so no one else's, and not listening.
    fn refusing_port() -> (socket2::Socket, u16) {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        socket
            .bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        let port = socket.local_addr().unwrap().as_socket_ipv4().unwrap().port();
        (socket, port)
    }

    /// **Load-bearing**: when the forwarder self-test fails, `start_cancellable`
    /// returns `Err(ForwarderSelfTestFailed)` AND `routing.install` is NEVER
    /// called. Catches any future regression that re-orders the gate
    /// AFTER route install, which would hijack OS DNS into a dead tunnel.
    ///
    /// Test plumbing: `MockProxy::new()` does not bind a real TCP listener
    /// on `127.0.0.1:1080`, so the forwarder's `Socks5Connector` connection
    /// fails — refused fast on most platforms, black-holed on others (see
    /// `refusing_connector.rs`), so the gate's own bound (`TUNNEL_QUERY_TIMEOUT`,
    /// seconds not milliseconds) can be on the critical path; paused virtual
    /// time keeps this test fast regardless.
    #[skuld::test]
    fn start_blocks_on_forwarder_self_test_failure() {
        current_thread_rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let routing_state = routing.state();
            let state_path = dir.path().join(route_state::STATE_FILE_NAME);

            let (mut pm, _dir) = new_manager_with_routing(MockProxy::new(), routing, dir);

            // Enable the DNS gate. The forwarder will fail because nothing
            // listens on `127.0.0.1:<local_port>` (MockProxy.start returns
            // Ok without binding).
            let mut cfg = test_config();
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["127.0.0.1".parse().unwrap()];
            let (_held, port) = refusing_port();
            cfg.server.server_port = port;

            tokio::time::pause();
            let err = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await
                .unwrap_err();

            assert!(
                matches!(err, ProxyError::ForwarderSelfTestFailed { .. }),
                "expected ForwarderSelfTestFailed, got {err:?}"
            );
            assert_eq!(pm.state(), ProxyState::Stopped);
            assert_eq!(
                routing_state.install_calls.load(Ordering::SeqCst),
                0,
                "routing.install MUST NOT be called when self-test fails"
            );
            assert_eq!(routing_state.teardown_calls.load(Ordering::SeqCst), 0);
            assert!(!state_path.exists(), "no state file when install never ran");
            assert!(
                pm.last_error()
                    .map(|s| s.contains("forwarder self-test failed"))
                    .unwrap_or(false),
                "last_error should mention the self-test failure; got {:?}",
                pm.last_error()
            );
        });
    }

    /// Pure-VPN: the resolved ephemeral port — not
    /// `config.local_port` — must be what `build_local_dns` (and
    /// `Dispatcher::new`) receive. The regression mode is a swap back to
    /// `config.local_port` at a consumer call site, which would make the
    /// forwarder's `Socks5Connector` dial the configured port. Detect it
    /// by listening on `config.local_port` for the duration of a pure-VPN
    /// start with the forwarder enabled and asserting zero connection
    /// attempts. (The start itself fails at the self-test gate either
    /// way — MockProxy binds nothing — which also guarantees every
    /// connector dial has completed before the assertion runs.)
    #[skuld::test]
    fn pure_vpn_start_never_dials_the_configured_port() {
        // Current-thread + paused, same reason as
        // `start_blocks_on_forwarder_self_test_failure`: the gate dials a
        // real, never-bound port and that bound is seconds.
        current_thread_rt().block_on(async {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let configured_port = listener.local_addr().unwrap().port();

            let (mut pm, _dir) = new_manager(MockProxy::new());
            let mut cfg = test_config();
            cfg.proxy_socks5 = false;
            cfg.proxy_http = false;
            cfg.local_port = configured_port;
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["127.0.0.1".parse().unwrap()];
            let (_held, port) = refusing_port();
            cfg.server.server_port = port;

            tokio::time::pause();
            let err = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await
                .unwrap_err();
            assert!(
                matches!(err, ProxyError::ForwarderSelfTestFailed { .. }),
                "expected ForwarderSelfTestFailed, got {err:?}"
            );

            match listener.accept() {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {} // nothing dialed local_port
                Ok((_, peer)) => panic!("pure-VPN start dialed the configured local_port (from {peer})"),
                Err(e) => panic!("unexpected accept error: {e}"),
            }
        });
    }

    /// `dns.enabled = false` → start happy path is unchanged. Gate is
    /// skipped; routes install; proxy transitions to Running.
    #[skuld::test]
    fn start_succeeds_when_dns_disabled() {
        rt().block_on(async {
            let (mut pm, _dir) = new_manager(MockProxy::new());
            // test_config() already has dns.enabled = false.
            pm.start_cancellable(&explicit(&test_config()), Coverage::Uncovered, CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(pm.state(), ProxyState::Running);
            pm.disconnect_and_open(|_| {}).await.unwrap();
        });
    }

    // Self-test verdict → error mapping (live-Connect reason rewrite) -------------------------------------------------
    //
    // `self_test_error_for` is the pure mapping from a reachability verdict to the
    // `ProxyError` surfaced to the toast: `Blocked` becomes the typed
    // `NetworkBlocked`; `TcpRefused`/`TcpTimeout` rewrite the reason; everything
    // else keeps the original self-test reason. No real TUN / bridge start needed.

    /// A server config whose `server` points at a closed loopback port, so the
    /// out-of-band probe (no plugin → Raw transport) terminates with a
    /// closed-port verdict (`TcpRefused`) and the self-test gate fails (MockProxy
    /// binds no listener for the forwarder). Returns the (manager, config) ready
    /// to drive the gate.
    fn gate_failure_setup(lockdown: bool) -> (ProxyManager<MockProxy, MockRouting>, ProxyConfig, tempfile::TempDir) {
        // A bound-then-dropped listener yields a port that is closed for the test's
        // duration, so a connect there is refused, not accepted.
        let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = probe_l.local_addr().unwrap();
        drop(probe_l);

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let pm = new_manager_with_lockdown(MockProxy::new(), routing, lockdown);

        let mut cfg = test_config();
        cfg.server.server = closed.ip().to_string().into();
        cfg.server.server_port = closed.port();
        cfg.dns.enabled = true;
        cfg.dns.servers = vec!["127.0.0.1".parse().unwrap()];
        (pm, cfg, dir)
    }

    /// cover-skip: with the lockdown intent ON, the gate must NOT run the probe
    /// (a standing kill-switch cover would block it and we'd mis-report Hole's own
    /// lockdown as censorship). The probe would rewrite this into
    /// `ForwarderSelfTestFailed` with a "refused"/"did not respond" reason; with
    /// the probe skipped, the self-test's own reading decides instead — not one
    /// byte was ever written, so it is the typed `NoTunnelConnection`.
    #[skuld::test]
    fn lockdown_on_skips_probe_keeps_original_reason() {
        // Current-thread + paused: the gate's own bound is seconds, not
        // milliseconds, against a closed port that some platforms
        // black-hole rather than refuse (see `gate_failure_setup`'s doc).
        current_thread_rt().block_on(async {
            let (mut pm, cfg, _dir) = gate_failure_setup(true);
            tokio::time::pause();
            let err = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await
                .unwrap_err();
            // Either reading is admissible: a closed loopback port is REFUSED on
            // some platforms and black-holed on others (see
            // `refusing_connector.rs`), and those classify as
            // `NoTunnelConnection` and `TunnelSetupIncomplete` respectively.
            // This test is about the probe being suppressed so the gate's OWN
            // reading survives, not about which of the two it is — the variants
            // are pinned against stub connectors in
            // `classify_failure_covers_every_branch`.
            assert!(
                matches!(
                    err,
                    ProxyError::NoTunnelConnection { .. } | ProxyError::TunnelSetupIncomplete { .. }
                ),
                "lockdown-on must skip the probe and keep the self-test's own reading, got {err:?}"
            );
        });
    }

    /// Regression: the same closed-port setup as `lockdown_off_runs_probe_rewrites_reason`
    /// (probe runs, its verdict overrides the gate's own `NoConnection`
    /// reading) must NOT quote the plugin's output — no plugin is
    /// configured here either, so a firing report would say
    /// `NO_PLUGIN_CONFIGURED` beside a failure the code has already
    /// attributed to the probe's verdict, not the (nonexistent) plugin.
    /// Current-thread runtime: `set_default_in_current_thread` is
    /// thread-local, and the gate's work runs in tasks this start spawns.
    #[skuld::test]
    fn a_probe_override_suppresses_the_plugin_output_report() {
        let writer = VecWriter::new();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let (mut pm, cfg, _dir) = gate_failure_setup(false);
                pm.start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                    .await
                    .expect_err("both the probe and the gate must fail");
            });
        let output = writer.snapshot_string();
        assert!(
            !output.contains(crate::proxy::plugin_log::NO_PLUGIN_CONFIGURED),
            "the probe's verdict overrides the gate's own reading, so the plugin-output \
             report must not fire; got:\n{output}"
        );
    }

    /// Control: with lockdown OFF the probe DOES run, so the same closed-port
    /// server rewrites the reason to the probe's verdict — proving the
    /// lockdown-on skip above is load-bearing, not vacuous. Every supported
    /// kernel refuses a closed port, so the rewrite says "refused".
    #[skuld::test]
    fn lockdown_off_runs_probe_rewrites_reason() {
        rt().block_on(async {
            let (mut pm, cfg, _dir) = gate_failure_setup(false);
            let err = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await
                .unwrap_err();
            match err {
                ProxyError::ForwarderSelfTestFailed { reason, .. } => {
                    assert!(
                        reason.contains("refused"),
                        "lockdown-off must run the probe and rewrite the reason, got {reason:?}"
                    );
                }
                other => panic!("expected ForwarderSelfTestFailed, got {other:?}"),
            }
        });
    }

    // Block-until-connected cover =====================================================================================
    //
    // A covered start (auto-connect intent) engages the fail-closed cover BEFORE
    // start_inner and, on failure, RETAINS it (host stays blocked). The gate
    // fixture fails the start deterministically, so these assert engage/disengage
    // counts + the retained-blocked state via the mock's kind-aware counters.

    /// Gate fixture that also hands back the mock routing state so a test can read
    /// the transient-cover engage/disengage counters. Server is a closed loopback
    /// port (IP literal → resolves trivially, no DoH querier needed).
    fn covered_gate_setup(
        lockdown: bool,
    ) -> (
        ProxyManager<MockProxy, MockRouting>,
        ProxyConfig,
        Arc<MockRoutingState>,
        tempfile::TempDir,
    ) {
        let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = probe_l.local_addr().unwrap();
        drop(probe_l);
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let pm = new_manager_with_lockdown(MockProxy::new(), routing, lockdown);
        let mut cfg = test_config();
        cfg.server.server = closed.ip().to_string().into();
        cfg.server.server_port = closed.port();
        cfg.dns.enabled = true;
        cfg.dns.servers = vec!["127.0.0.1".parse().unwrap()];
        (pm, cfg, st, dir)
    }

    #[skuld::test]
    fn covered_start_engages_and_retains_cover_on_failure() {
        rt().block_on(async {
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                1,
                "covered start engages once"
            );
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                0,
                "a failed covered start must RETAIN the cover, not disengage it"
            );
            assert!(
                pm.blocked_until_connected(),
                "host stays blocked after a failed covered start"
            );
        });
    }

    /// A start for another server releases the held cover before it resolves. One refused for its plugin options
    /// never gets that far, so the cover stays.
    #[skuld::test]
    fn a_start_refused_for_its_plugin_options_keeps_a_held_cover() {
        rt().block_on(async {
            let (mut pm, mut cfg, st, _dir) = covered_gate_setup(false);
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(pm.blocked_until_connected());
            pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
            cfg.server.server = "proxy.example".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some("remoteAddr=203.0.113.77".into());

            let err = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();

            let disengages = st.cover_disengage_calls.load(Ordering::SeqCst);
            assert_eq!(
                (disengages, pm.blocked_until_connected()),
                (0, true),
                "(cover releases, still blocked) after {err:?}"
            );
            assert!(
                matches!(
                    &err,
                    ProxyError::PluginOptionSetsHandoff(keys) if keys == &[crate::proxy::HandoffKey::RemoteAddr]
                ),
                "got {err:?}"
            );
        });
    }

    #[skuld::test]
    fn cutover_while_blocked_disarms_the_transient_cover_user_stop_disengages() {
        rt().block_on(async {
            // A covered start that failed holds the transient cover (host blocked).
            // A cutover must DISARM it — persist the fail-closed filters across the
            // restart gap — never disengage; a user Disconnect disengages (opens the
            // host). Mirrors stop_with_cutover_disarms_lockdown for the standing cover.
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert!(pm.blocked_until_connected());
            pm.stop_with(SessionEvent::CutoverRestart).await.unwrap();
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                0,
                "cutover disarms the held cover (filters persist across the restart), never disengages"
            );
            assert!(
                !pm.blocked_until_connected(),
                "the manager releases the cover either way — the disarm keeps only the OS filters"
            );

            // User-stop branch, fresh manager: a Disconnect disengages (opens host).
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            pm.disconnect_and_open(|_| {}).await.unwrap();
            assert_eq!(
                st.release_all_calls.load(Ordering::SeqCst),
                1,
                "a user Disconnect releases the held cover"
            );
            assert!(!pm.blocked_until_connected());
        });
    }

    #[skuld::test]
    fn uncovered_start_never_engages_cover() {
        rt().block_on(async {
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            let _ = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                0,
                "a manual (uncovered) start never engages"
            );
            assert!(!pm.blocked_until_connected());
        });
    }

    #[skuld::test]
    fn covered_start_subsumed_when_lockdown_intent_on() {
        rt().block_on(async {
            // Lockdown intent on: the transient cover is subsumed (the standing
            // lockdown cover holds the line), so we must NOT engage it.
            let (mut pm, cfg, st, _dir) = covered_gate_setup(true);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                0,
                "lockdown-on subsumes the transient cover"
            );
            assert!(!pm.blocked_until_connected());
        });
    }

    /// A pending-start stop releases the transient cover (a WFP release on
    /// Windows) under a phase of its own: the checkpoint must not still read
    /// the target-file write while that release runs. Each tuple is a phase and
    /// the transient-cover disengages completed when it was entered.
    #[skuld::test]
    fn a_pending_start_stop_enters_a_phase_before_the_transient_cover_is_released() {
        rt().block_on(async {
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(pm.blocked_until_connected());

            let mut seen = Vec::new();
            pm.stop_with_progress(SessionEvent::ProcessExiting, |phase| {
                seen.push((phase, st.cover_disengage_calls.load(Ordering::SeqCst)));
            })
            .await
            .unwrap();

            assert_eq!(
                seen,
                vec![(StopPhase::PersistTarget, 0), (StopPhase::SettleCover, 0)],
                "the cover release must follow its phase"
            );
            assert_eq!(st.cover_disengage_calls.load(Ordering::SeqCst), 1);
        });
    }

    /// The disarm half of the same arm (cutover) has OS work too: closing the
    /// cover's handle. It is entered under the same phase.
    #[skuld::test]
    fn a_pending_start_cutover_stop_enters_the_same_phase_before_disarming() {
        rt().block_on(async {
            let (mut pm, cfg, _st, _dir) = covered_gate_setup(false);
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            let mut seen = Vec::new();
            pm.stop_with_progress(SessionEvent::CutoverRestart, |phase| seen.push(phase))
                .await
                .unwrap();
            assert_eq!(seen, vec![StopPhase::PersistTarget, StopPhase::SettleCover]);
        });
    }

    #[skuld::test]
    fn user_stop_while_blocked_releases_cover_and_clears_error() {
        rt().block_on(async {
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(pm.blocked_until_connected());
            pm.disconnect_and_open(|_| {}).await.unwrap();
            assert!(
                !pm.blocked_until_connected(),
                "a user Disconnect opens the blocked host"
            );
            assert_eq!(
                st.release_all_calls.load(Ordering::SeqCst),
                1,
                "the Disconnect releases the retained cover"
            );
            assert!(
                pm.last_error().is_none(),
                "Disconnect-from-blocked clears the stale error"
            );
        });
    }

    #[skuld::test]
    fn same_server_retry_reuses_the_held_cover() {
        rt().block_on(async {
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            // Retry to the SAME server+resolvers while blocked: reuse the guard.
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                1,
                "same-server retry reuses the guard (no re-engage)"
            );
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                0,
                "the reused guard is never disengaged"
            );
            assert!(pm.blocked_until_connected());
        });
    }

    #[skuld::test]
    fn different_server_retry_releases_stale_cover_and_re_engages_fresh() {
        rt().block_on(async {
            // End-state for a literal-IP server switch (no DoH — both are literals):
            // a retry to a DIFFERENT server releases the stale cover (it permits only
            // the OLD server) and engages a FRESH cover permitting the new one, never
            // a second cover over the held singleton. The release-before-DoH ORDERING
            // is proven separately by `different_hostname_retry_re_resolves_uncovered…`.
            let (mut pm, mut cfg, st, _dir) = covered_gate_setup(false);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            cfg.server.server = "127.0.0.2".into();
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                1,
                "the stale cover for the old server is released"
            );
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "a fresh cover is engaged for the new server"
            );
            assert_eq!(
                *st.last_cover_server_ip.lock().unwrap(),
                Some("127.0.0.2".parse().unwrap()),
                "the fresh cover permits the new server IP"
            );
            assert!(pm.blocked_until_connected(), "still blocked, now on the new server");
        });
    }

    #[skuld::test]
    fn covered_start_success_releases_cover() {
        rt().block_on(async {
            // A covered start that SUCCEEDS releases the cover (the tunnel is the
            // protection now) — blocked_until_connected must be false.
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.start_cancellable(&explicit(&test_config()), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(pm.state(), ProxyState::Running);
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1, "covered start engages");
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                1,
                "success releases the cover"
            );
            assert!(!pm.blocked_until_connected());
            pm.disconnect_and_open(|_| {}).await.unwrap();
        });
    }

    #[skuld::test]
    fn covered_start_cancel_releases_cover() {
        rt().block_on(async {
            // A user cancel of a covered start releases the cover (same trust as a
            // disconnect), NOT retains it.
            let gate = Arc::new(tokio::sync::Notify::new());
            let (entered_tx, entered_rx) = oneshot::channel();
            let proxy = MockProxy::with_start_gate(gate.clone()).with_entered_signal(entered_tx);
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(proxy, routing, false);
            let token = CancellationToken::new();
            let cancel_clone = token.clone();
            tokio::spawn(async move {
                entered_rx.await.expect("MockProxy::start never entered");
                cancel_clone.cancel();
            });
            let err = pm
                .start_cancellable(&explicit(&test_config()), covered_now(&pm), token)
                .await
                .unwrap_err();
            assert!(matches!(err, ProxyError::Cancelled), "expected Cancelled, got {err:?}");
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                1,
                "covered start engages before the cancel"
            );
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                1,
                "cancel releases the cover"
            );
            assert!(
                !pm.blocked_until_connected(),
                "a cancelled covered start does not leave the host blocked"
            );
            gate.notify_one();
        });
    }

    #[skuld::test]
    fn covered_start_engage_failure_proceeds_uncovered() {
        rt().block_on(async {
            // If the OS cover install FAILS on a fresh covered start, the bridge
            // warns and proceeds UNCOVERED (aborting would leave the user
            // unconnected AND unprotected) — no cover is retained, so the host is
            // not (falsely) reported blocked.
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            st.fail_cover.store(true, Ordering::SeqCst);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                0,
                "the engage failed, so none is counted"
            );
            assert!(
                !pm.blocked_until_connected(),
                "a failed engage retains no cover — host is not reported blocked"
            );
        });
    }

    // The tray's Unblock against a start ------------------------------------------------------------------------------
    //
    // The cover lock orders them: an engage in flight holds it through its OS step, so an Unblock that arrives
    // waits for the engage and then releases what it installed (order B); one that held it first has released and
    // recorded before a start reads anything (order A, the standing path's `install_standing_cover` tests).

    /// Order B: the Unblock begins while the engage is inside its OS step, and its release runs wholly after the
    /// install. The start's cover is then the release's to have taken: a held cover a release took is not
    /// reported blocked, and its guard's drop deletes nothing more.
    #[skuld::test]
    fn an_unblock_waits_for_an_engage_in_flight_and_then_releases_it() {
        let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
        let routing = pm.routing_handle();
        let (entered, go) = st.park_install(0);
        let runtime = rt();

        std::thread::scope(|scope| {
            let start = scope.spawn(|| {
                runtime
                    .block_on(pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new()))
                    .unwrap_err()
            });
            entered.recv().unwrap();
            let unblock = scope.spawn(|| {
                let lock = routing.lock_covers();
                routing.release_all_covers(&lock).unwrap();
            });
            go.send(()).unwrap();
            start.join().unwrap();
            unblock.join().unwrap();
        });

        assert_eq!(
            *st.events.lock().unwrap(),
            ["engage begins", "engage ends", "release"],
            "the release ran wholly after the install"
        );
        assert!(!pm.blocked_until_connected(), "the release took the held cover");
        drop(pm);
        assert_eq!(
            st.cover_disengage_calls.load(Ordering::SeqCst),
            0,
            "the cover is gone once: the stale guard deletes nothing more"
        );
    }

    /// Order B for a repair's restore engage: the corrected engage fails, the old permit is restored, and the
    /// Unblock begins during THAT install. The repair released the held cover itself; the restored one is the
    /// Unblock's.
    #[skuld::test]
    fn an_unblock_waits_for_a_repairs_restore_install_and_then_releases_it() {
        let runtime = rt();
        let (mut pm, cfg, st, resolver, _dir) = runtime.block_on(repair_setup());
        st.fail_cover_for_resolvers.lock().unwrap().insert(Some(resolver));
        let routing = pm.routing_handle();
        let (entered, go) = st.park_install(1);
        st.events.lock().unwrap().clear();
        let disengaged = st.cover_disengage_calls.load(Ordering::SeqCst);

        std::thread::scope(|scope| {
            let start = scope.spawn(|| {
                runtime
                    .block_on(pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new()))
                    .unwrap_err()
            });
            entered.recv().unwrap();
            let unblock = scope.spawn(|| {
                let lock = routing.lock_covers();
                routing.release_all_covers(&lock).unwrap();
            });
            go.send(()).unwrap();
            start.join().unwrap();
            unblock.join().unwrap();
        });

        assert_eq!(
            *st.events.lock().unwrap(),
            ["engage begins", "engage ends", "release"],
            "the restore install finished before the release ran"
        );
        assert!(!pm.blocked_until_connected(), "the release took the restored cover");
        drop(pm);
        assert_eq!(
            st.cover_disengage_calls.load(Ordering::SeqCst) - disengaged,
            1,
            "only the held cover the repair released: the restored one is the release's, and its guard is stale"
        );
    }

    /// A release the start did not overlap has nothing to do with it: a start that begins after an Unblock ended
    /// installs its cover.
    #[skuld::test]
    fn an_unblock_that_ended_before_the_start_began_does_not_cancel_it() {
        rt().block_on(async {
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            let routing = pm.routing_handle();
            routing.release_all_covers(&routing.lock_covers()).unwrap();
            pm.unblock_generation_handle().fetch_add(1, Ordering::SeqCst);

            let err = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();

            assert!(
                !matches!(err, ProxyError::Cancelled),
                "an Unblock that finished before this start began is not an input: the start is a fresh decision: {err:?}"
            );
            assert!(pm.blocked_until_connected(), "the covered start holds its cover");
            assert_eq!(st.cover_engage_attempts.load(Ordering::SeqCst), 1);
        });
    }

    /// A querier that runs a hook once, at its first query, then answers as `inner` does: lets a test land an
    /// Unblock in the window between a start's entry and its cover section (the resolve is the one `.await`).
    struct HookQuerier {
        inner: CountingQuerier,
        hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    #[async_trait::async_trait]
    impl DohQuerier for HookQuerier {
        async fn query(&self, server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook();
            }
            self.inner.query(server, wire).await
        }
    }

    /// An Unblock that begins after the start took its snapshot and ends before the start reaches its cover
    /// section is not an input the section can ignore: intent `Off` reads the same before and after it, so the
    /// section would engage a block-until-connected cover the user had just released. The start installs no
    /// transient cover and proceeds uncovered, as an uncovered start does.
    #[skuld::test]
    fn a_covered_start_with_an_unblock_between_its_entry_and_the_lock_installs_nothing() {
        rt().block_on(async {
            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            let generation = pm.unblock_generation_handle();
            let routing = pm.routing_handle();
            pm.set_bootstrap_querier_for_test(Arc::new(HookQuerier {
                inner: CountingQuerier {
                    host: "proxy.example".into(),
                    ip: closed.ip(),
                    queries: AtomicU32::new(0),
                },
                hook: std::sync::Mutex::new(Some(Box::new(move || {
                    // The Unblock, as `handle_unblock` runs it: release under the lock, then announce.
                    routing.release_all_covers(&routing.lock_covers()).unwrap();
                    generation.fetch_add(1, Ordering::SeqCst);
                }))),
            }));
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.server_port = closed.port();
            cfg.server.plugin = None;
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["1.0.0.1".parse().unwrap()];

            let result = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await;

            assert_eq!(
                st.release_all_calls.load(Ordering::SeqCst),
                1,
                "guard: the Unblock ran during the resolve"
            );
            assert!(
                !matches!(result, Err(ProxyError::Cancelled)),
                "the start proceeds uncovered: {result:?}"
            );
            assert_eq!(
                st.cover_engage_attempts.load(Ordering::SeqCst),
                0,
                "no transient cover is installed after an Unblock that ran since the start began"
            );
            assert!(!pm.blocked_until_connected());
        });
    }

    /// A start begins when its handler is entered, before it waits for `state.proxy`. An Unblock that commits
    /// during that wait is concurrent with the start, so the cover section must see it: the handler's snapshot,
    /// not one the start takes later, decides.
    #[skuld::test]
    fn a_covered_start_whose_unblock_committed_while_it_waited_for_the_proxy_installs_nothing() {
        rt().block_on(async {
            let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
            let generation = pm.unblock_generation_handle();
            let routing = pm.routing_handle();

            // The handler's snapshot, then the Unblock `handle_unblock` runs while the start waits.
            let snapshot = generation.load(Ordering::SeqCst);
            routing.release_all_covers(&routing.lock_covers()).unwrap();
            generation.fetch_add(1, Ordering::SeqCst);

            let result = pm
                .start_cancellable(
                    &explicit(&cfg),
                    Coverage::Covered {
                        unblock_snapshot: snapshot,
                    },
                    CancellationToken::new(),
                )
                .await;

            assert_eq!(
                snapshot + 1,
                generation.load(Ordering::SeqCst),
                "guard: the Unblock committed"
            );
            assert!(
                !matches!(result, Err(ProxyError::Cancelled)),
                "the start proceeds uncovered: {result:?}"
            );
            assert_eq!(
                st.cover_engage_attempts.load(Ordering::SeqCst),
                0,
                "no transient cover is installed after an Unblock that committed since the start began"
            );
            assert!(!pm.blocked_until_connected());
        });
    }

    /// A start that installs no cover never takes the cover lock, so an Unblock holding it cannot make a plain
    /// start wait: this start returns while another thread holds the lock (a start that waited would never
    /// return).
    #[skuld::test]
    fn an_uncovered_start_proceeds_while_an_unblock_holds_the_cover_lock() {
        let (mut pm, cfg, st, _dir) = covered_gate_setup(false);
        let routing = pm.routing_handle();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        std::thread::scope(|scope| {
            let unblock = scope.spawn(move || {
                let _lock = routing.lock_covers();
                held_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            held_rx.recv().unwrap();

            let err = rt()
                .block_on(pm.start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new()))
                .unwrap_err();

            assert!(!matches!(err, ProxyError::Cancelled), "{err:?}");
            assert_eq!(st.cover_engage_attempts.load(Ordering::SeqCst), 0);
            release_tx.send(()).unwrap();
            unblock.join().unwrap();
        });
    }

    /// The status read consults the held cover's stamp: a held cover a release has taken is not reported blocked,
    /// even before any start reaps it.
    #[skuld::test]
    fn a_held_cover_a_release_took_is_not_reported_blocked() {
        rt().block_on(async {
            let (mut pm, cfg, _st, _dir) = covered_gate_setup(false);
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(pm.blocked_until_connected());

            let routing = pm.routing_handle();
            routing.release_all_covers(&routing.lock_covers()).unwrap();

            assert!(!pm.blocked_until_connected());
        });
    }

    #[skuld::test]
    fn covered_start_cover_permits_the_doh_resolved_ip_not_the_hostname() {
        rt().block_on(async {
            // The cover must permit the DoH-RESOLVED IP, not the server hostname —
            // the onward connect target (plugin + self-test) dials the IP. A hostname
            // server routed through the querier makes the resolved IP (203.0.113.9)
            // provably distinct from the config's server string.
            let resolved: IpAddr = "203.0.113.9".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: resolved,
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["1.1.1.1".parse().unwrap()];
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                *st.last_cover_server_ip.lock().unwrap(),
                Some(resolved),
                "the cover permits the DoH-resolved IP, not the hostname"
            );
        });
    }

    /// A one-hostname DoH stub that COUNTS queries, so a test can prove a covered
    /// retry reuses the resolved IP instead of re-querying under the held cover.
    struct CountingQuerier {
        host: String,
        ip: IpAddr,
        queries: AtomicU32,
    }

    #[async_trait::async_trait]
    impl DohQuerier for CountingQuerier {
        async fn query(&self, _server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            crate::dns::forwarder::answered_or_servfail(wire, || {
                use hickory_proto::op::{Message, MessageType, OpCode, Query};
                use hickory_proto::rr::rdata::A;
                use hickory_proto::rr::{Name, RData, Record, RecordType};
                self.queries.fetch_add(1, Ordering::SeqCst);
                let q = Message::from_vec(wire).ok()?;
                if q.queries.first()?.query_type() != RecordType::A {
                    return None; // force the resolver onto the A path (IPv4-preferred).
                }
                let IpAddr::V4(v4) = self.ip else { return None };
                let n = Name::from_ascii(format!("{}.", self.host)).ok()?;
                let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
                reply.add_query(Query::query(n.clone(), RecordType::A));
                reply.add_answer(Record::from_rdata(n, 60, RData::A(A(v4))));
                reply.to_vec().ok()
            })
        }
    }

    /// A DoH stub that answers ONLY for one specific resolver address and fails
    /// every other. `CountingQuerier` ignores which resolver it was asked and
    /// answers unconditionally, so it cannot distinguish "the resolver that
    /// answered" from "the first resolver configured" — this one can, by putting
    /// the answering address somewhere OTHER than `dns.servers[0]`.
    struct SelectiveQuerier {
        answering: IpAddr,
        host: String,
        ip: IpAddr,
    }

    #[async_trait::async_trait]
    impl DohQuerier for SelectiveQuerier {
        async fn query(&self, server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            if server != self.answering {
                return Err(UpstreamCause::Unreachable);
            }
            crate::dns::forwarder::answered_or_servfail(wire, || {
                use hickory_proto::op::{Message, MessageType, OpCode, Query};
                use hickory_proto::rr::rdata::A;
                use hickory_proto::rr::{Name, RData, Record, RecordType};
                let q = Message::from_vec(wire).ok()?;
                if q.queries.first()?.query_type() != RecordType::A {
                    return None; // force the resolver onto the A path (IPv4-preferred).
                }
                let IpAddr::V4(v4) = self.ip else { return None };
                let n = Name::from_ascii(format!("{}.", self.host)).ok()?;
                let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
                reply.add_query(Query::query(n.clone(), RecordType::A));
                reply.add_answer(Record::from_rdata(n, 60, RData::A(A(v4))));
                reply.to_vec().ok()
            })
        }
    }

    #[skuld::test]
    fn covered_start_cover_permits_the_pinned_ech_resolver() {
        rt().block_on(async {
            // The cover must permit the resolver that ANSWERED the DoH bootstrap —
            // proven by putting a resolver that never answers FIRST in
            // `dns.servers` and the one that DOES answer second. `SelectiveQuerier`
            // fails every server except `answering_resolver`, so a wrong
            // implementation that permits `dns.servers[0]` (or "the first
            // configured resolver") fails this assertion.
            let resolved: IpAddr = "203.0.113.9".parse().unwrap();
            let failing_resolver: IpAddr = "8.8.8.8".parse().unwrap();
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(SelectiveQuerier {
                answering: answering_resolver,
                host: "proxy.example".into(),
                ip: resolved,
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            cfg.dns.servers = vec![failing_resolver, answering_resolver];
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                Some(answering_resolver),
                "the cover permits the resolver that ANSWERED, not the first one configured"
            );
        });
    }

    // Integration-level proof of the reachability gate, at the WIRING
    // boundary (`start_cancellable` -> `effective_ech_doh` ->
    // `install_failclosed_cover`), not just the pure `classify_ech_doh`
    // function boundary covered in plugin.rs's own unit tests. A plugin IS
    // configured and a resolver DID answer, but `plugin_opts` never enables
    // TLS (no `tls`, no `mode=quic`) — ex-ray's `buildTLSConfig` (and its
    // whole `ech` switch) is unreachable, so the cover must not widen for a
    // fetch that provably cannot happen.
    #[skuld::test]
    fn covered_start_with_a_non_tls_capable_plugin_does_not_permit_a_resolver() {
        rt().block_on(async {
            let resolved: IpAddr = "203.0.113.9".parse().unwrap();
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: resolved,
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some("mode=websocket;host=cdn.example".into()); // no `tls`, no `mode=quic`
            cfg.dns.enabled = true;
            cfg.dns.servers = vec![answering_resolver];
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                None,
                "a resolver answered and a plugin is configured, but TLS is never enabled, so ex-ray \
                 never reaches its ECH switch — the cover must not permit the resolver"
            );
        });
    }

    #[skuld::test]
    fn covered_start_without_a_plugin_does_not_permit_any_resolver() {
        rt().block_on(async {
            // No plugin means no later ECH lookup at all — permitting a resolver
            // here would widen the cover for no reason. Uses a HOSTNAME server
            // with a querier that DOES answer (`pin` = `Answered`), so the ONLY
            // reason the permit stays `None` is the plugin gate itself — a
            // literal-IP fixture would already yield `NoQueryNeeded` regardless of
            // that gate and could not isolate it.
            let resolved: IpAddr = "203.0.113.9".parse().unwrap();
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: resolved,
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            assert!(cfg.server.plugin.is_none(), "sanity: this scenario requires no plugin");
            cfg.dns.servers = vec![answering_resolver];
            // Outcome (Ok/Err) is irrelevant here: `install_failclosed_cover` is
            // called BEFORE `start_inner` runs, so the assertions below hold
            // either way — no need to force a failure.
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await;
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                1,
                "sanity: the cover must actually have engaged, or `None` below proves nothing"
            );
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), None);
        });
    }

    #[skuld::test]
    fn covered_start_with_a_literal_server_ip_still_permits_the_constructed_resolver() {
        rt().block_on(async {
            // A literal-IP server needs no bootstrap query at all
            // (`PinSource::NoQueryNeeded` short-circuits before dialing
            // anything), but `ech_doh_url` still constructs a real,
            // IP-literal `ech-doh` URL from the configured `dns.servers`
            // (IPv4-preferred) — Hole authored that address, so
            // config-authorship trust alone is judged sufficient to permit
            // it (`a_literal_server_entry_falls_back_without_a_pin` proves
            // the URL itself) — see `EchDoh::resolver`'s doc.
            let permitted_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            let mut cfg = test_config();
            cfg.server.server = "203.0.113.9".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            cfg.dns.servers = vec![permitted_resolver];
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(permitted_resolver));
        });
    }

    #[skuld::test]
    fn covered_start_with_insecure_bootstrap_fallback_still_permits_the_constructed_resolver() {
        rt().block_on(async {
            // Every configured resolver failed and the OS resolver supplied the
            // server address (`allow_insecure_bootstrap`, `PinSource::SecureBootstrapFailed`),
            // but `ech_doh_url` still constructs the `ech-doh` URL from
            // `dns.servers` the same way as the literal-IP case above — same
            // reasoning, same permit.
            let permitted_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
            let mut cfg = test_config();
            // Resolvable on every CI host without network.
            cfg.server.server = "localhost".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            cfg.dns.allow_insecure_bootstrap = true;
            cfg.dns.servers = vec![permitted_resolver];
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(permitted_resolver));
        });
    }

    #[skuld::test]
    fn covered_retry_does_not_re_engage_or_change_the_resolver_permit() {
        rt().block_on(async {
            // A same-server retry reuses the cached pin without a
            // fresh DoH query, so the cover — engaged once, at the first attempt —
            // must keep permitting the SAME resolver: never re-engaged, never
            // widened, never narrowed.
            let resolved: IpAddr = "203.0.113.9".parse().unwrap();
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: resolved,
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            cfg.dns.enabled = true;
            cfg.dns.servers = vec![answering_resolver];

            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(answering_resolver));

            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                1,
                "the retry reuses the held cover — no second engage"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                Some(answering_resolver),
                "the recorded resolver permit is still the first attempt's — never re-derived on retry"
            );
        });
    }

    /// A covered retry that reuses the held cover's address resolves nothing, so
    /// the address must still be armed under the retry's own entry token: the
    /// entry may carry another id than the one the cover was engaged for.
    #[skuld::test]
    fn covered_retry_arms_the_reused_address_under_its_own_entry() {
        rt().block_on(async {
            let resolved: IpAddr = "198.51.100.131".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "reuse-arm.example".into(),
                ip: resolved,
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier.clone());
            let mut cfg = test_config();
            cfg.server.server = "reuse-arm.example".into();
            cfg.server.id = "11111111-0000-0000-0000-00000000aaaa".into();
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["1.0.0.1".parse().unwrap()];

            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            let queries = querier.queries.load(Ordering::SeqCst);

            // The same server under another entry: the held cover is reused, nothing is resolved.
            cfg.server.id = "22222222-0000-0000-0000-00000000bbbb".into();
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();

            assert_eq!(
                querier.queries.load(Ordering::SeqCst),
                queries,
                "the retry must not resolve"
            );
            assert_eq!(
                util::redact::redact_str(&resolved.to_string()),
                hole_common::logging::redact_arm::token_for(&cfg.server.id),
                "the reused address must be armed under the retry's own entry"
            );
        });
    }

    // A retry that NARROWS to nothing needed (e.g. the plugin was removed)
    // must STILL release-then-reengage — see `repair_fallback`'s doc in
    // proxy_manager.rs for why a wider-than-needed permit is a real
    // widening, not a harmless superset.
    #[skuld::test]
    fn covered_retry_narrowing_to_no_permit_re_engages_to_correct_it() {
        rt().block_on(async {
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: "203.0.113.9".parse().unwrap(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.plugin = Some("ex-ray".into()); // attempt 1: plugin present
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            cfg.dns.enabled = true;
            cfg.dns.servers = vec![answering_resolver];

            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(answering_resolver));

            cfg.server.plugin = None; // attempt 2: plugin removed, nothing to permit now
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "narrowing to no permit must release-then-reengage to correct the cover"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                None,
                "the corrected (narrower) permit replaces the old, wider one"
            );
        });
    }

    // When a NARROWING repair's corrected engage (to `None`) itself fails,
    // the restore falls back to the OLD (wider) permit — the residual is a
    // kill-switch WIDENING (a live permit for a resolver nothing needs), not
    // an ECH-fetch stall (no fetch is even attempted when the desired
    // permit is `None`). Both the restore-success warning and the
    // structural residual check must describe THIS direction accurately,
    // not reuse the "may stall" wording written for the opposite
    // (widening-repair) failure.
    #[skuld::test]
    fn covered_retry_narrowing_repair_failure_warns_about_the_stale_wide_permit_not_a_stall() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
                let querier = Arc::new(CountingQuerier {
                    host: "proxy.example".into(),
                    ip: "203.0.113.9".parse().unwrap(),
                    queries: AtomicU32::new(0),
                });
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let st = routing.state();
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                pm.set_bootstrap_querier_for_test(querier);
                let mut cfg = test_config();
                cfg.server.server = "proxy.example".into();
                cfg.server.plugin = Some("ex-ray".into()); // attempt 1: plugin present
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                cfg.dns.enabled = true;
                cfg.dns.servers = vec![answering_resolver];

                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();
                assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(answering_resolver));

                // Attempt 2: plugin removed (wants None), but engaging None
                // is configured to fail — the restore falls back to
                // Some(answering_resolver).
                st.fail_cover_for_resolvers.lock().unwrap().insert(None);
                cfg.server.plugin = None;
                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();
                assert_eq!(
                    *st.last_cover_resolver_ip.lock().unwrap(),
                    Some(answering_resolver),
                    "the restore falls back to the OLD, wider permit"
                );

                let output = writer.snapshot_string();
                assert!(
                    output.contains("no longer needs"),
                    "expected the over-permit residual wording, not the ECH-stall one; got:\n{output}"
                );
                assert!(
                    !output.contains("ECH fetch may still stall") && !output.contains("does not permit"),
                    "must not claim an ECH-fetch stall risk when no fetch is attempted; got:\n{output}"
                );
            });
    }

    #[skuld::test]
    fn covered_retry_after_adding_a_plugin_repairs_the_stale_permit() {
        rt().block_on(async {
            // Attempt 1 has NO plugin, so the cover engages with
            // `resolver_permit: None`. The user then adds a plugin (same host)
            // and retries. Merely DETECTING the drift and warning would leave
            // the held cover permitting `None` forever while `ech_doh` now
            // targets a real address — a permanent stall. The fix instead
            // REPAIRS it: releases the stale-permit cover and re-engages fresh
            // with the corrected permit, so the retry can actually succeed
            // instead of merely being diagnosed as broken.
            //
            // `dns.enabled = true` on attempt 1 is REQUIRED: with a plugin-less
            // start and the default `dns.enabled = false` (`test_config()`'s own
            // choice, to dodge the forwarder self-test gate), attempt 1
            // SUCCEEDS outright (no gate to fail it) — same shape as
            // `covered_start_success_releases_cover` — which releases the cover
            // on success and leaves nothing held for attempt 2 to find. Setting
            // `dns.enabled = true` routes attempt 1 through the forwarder
            // self-test gate instead, which `MockProxy` cannot satisfy (it binds
            // no real listener), so attempt 1 deterministically fails and RETAINS
            // the cover — the precondition this whole test depends on. The
            // resolved server address is a bound-then-dropped LOOPBACK port
            // (closed, immediate ECONNREFUSED) rather than a routable address —
            // matches `covered_gate_setup`'s own pattern — so the failure is
            // fast and deterministic, not a network-timeout gamble.
            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: closed.ip(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.server_port = closed.port();
            cfg.server.plugin = None; // attempt 1: no plugin
            cfg.dns.enabled = true; // forces attempt 1 to fail via the self-test gate (see comment above)
            cfg.dns.servers = vec![answering_resolver];

            let err1 = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(
                !matches!(err1, ProxyError::Cancelled),
                "sanity: attempt 1 must fail via the self-test gate, not cancel, got {err1:?}"
            );
            assert!(
                pm.blocked_until_connected(),
                "sanity: attempt 1's failure must retain the cover"
            );
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                None,
                "attempt 1 has no plugin, so nothing is permitted"
            );
            assert_eq!(pm.last_ech_doh(), None, "attempt 1 has no plugin, so no ech-doh either");

            cfg.server.plugin = Some("ex-ray".into()); // attempt 2: plugin added
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "the stale-permit cover is released and a FRESH cover is engaged — the repair, not just a diagnosis"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                Some(answering_resolver),
                "the fresh engage permits exactly what THIS attempt's ech-doh now needs"
            );
            assert_eq!(
                pm.last_ech_doh(),
                Some("https://1.0.0.1/dns-query"),
                "and the cover now matches it — no more stall for this retry"
            );
        });
    }

    #[skuld::test]
    fn covered_retry_repair_restores_the_previous_permit_when_the_corrected_engage_fails() {
        rt().block_on(async {
            // Same drift as `covered_retry_after_adding_a_plugin_repairs_the_stale_permit`
            // (attempt 1: no plugin, permit `None`; attempt 2: plugin added, permit
            // should become `Some(answering_resolver)`), but the corrected engage
            // itself FAILS — simulated by `fail_cover_for_resolvers`, which fails
            // `install_failclosed_cover` ONLY for `Some(answering_resolver)`. The
            // repair must not let this failure leave the host uncovered: it falls
            // back to re-engaging the OLD permit (`None`), so the host stays
            // covered by SOMETHING rather than by nothing.
            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: closed.ip(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.server_port = closed.port();
            cfg.server.plugin = None; // attempt 1: no plugin
            cfg.dns.enabled = true; // forces attempt 1 to fail via the self-test gate
            cfg.dns.servers = vec![answering_resolver];

            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), None);

            // Only the CORRECTED permit fails to engage — the previous one (`None`)
            // still would, if retried.
            st.fail_cover_for_resolvers
                .lock()
                .unwrap()
                .insert(Some(answering_resolver));

            cfg.server.plugin = Some("ex-ray".into()); // attempt 2: plugin added
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();

            assert!(
                pm.blocked_until_connected(),
                "the compensating restore must leave the host covered, not open"
            );
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "one failed corrected-permit attempt (uncounted) plus one successful restore of the old permit"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                None,
                "the restored cover permits the OLD value, not the corrected one that failed to engage"
            );
            // The whole repair is one section under the cover lock: the held cover is released inside it, the
            // corrected engage fails, and the restore engages, without the section waiting on the lock it holds.
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                1,
                "the held cover the repair released; the restored one is still held"
            );
            assert_eq!(
                st.cover_engage_attempts.load(Ordering::SeqCst),
                3,
                "first engage, corrected, restore"
            );
        });
    }

    /// Attempt 1 (no plugin, permit `None`) engages and fails at the self-test;
    /// attempt 2 adds an ECH-capable plugin, so its corrected permit is
    /// `Some(answering_resolver)`. Returns the manager parked between them.
    async fn repair_setup() -> (
        ProxyManager<MockProxy, MockRouting>,
        ProxyConfig,
        Arc<MockRoutingState>,
        IpAddr,
        tempfile::TempDir,
    ) {
        let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = probe_l.local_addr().unwrap();
        drop(probe_l);
        let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
        let querier = Arc::new(CountingQuerier {
            host: "proxy.example".into(),
            ip: closed.ip(),
            queries: AtomicU32::new(0),
        });
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
        pm.set_bootstrap_querier_for_test(querier);
        let mut cfg = test_config();
        cfg.server.server = "proxy.example".into();
        cfg.server.server_port = closed.port();
        cfg.server.plugin = None;
        cfg.dns.enabled = true;
        cfg.dns.servers = vec![answering_resolver];
        pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
        cfg.server.plugin = Some("ex-ray".into());
        cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
        (pm, cfg, st, answering_resolver, dir)
    }

    #[skuld::test]
    fn covered_retry_repair_restore_warning_fires_when_the_corrected_engage_fails() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        // Same scenario as the structural test above; asserts the repair's OWN
        // "restored the PREVIOUS permit" log line fires, so the operator sees WHY
        // the cover is narrower than the current attempt's config would derive.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let closed = probe_l.local_addr().unwrap();
                drop(probe_l);
                let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
                let querier = Arc::new(CountingQuerier {
                    host: "proxy.example".into(),
                    ip: closed.ip(),
                    queries: AtomicU32::new(0),
                });
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let st = routing.state();
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                pm.set_bootstrap_querier_for_test(querier);
                let mut cfg = test_config();
                cfg.server.server = "proxy.example".into();
                cfg.server.server_port = closed.port();
                cfg.server.plugin = None;
                cfg.dns.enabled = true;
                cfg.dns.servers = vec![answering_resolver];

                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();
                st.fail_cover_for_resolvers
                    .lock()
                    .unwrap()
                    .insert(Some(answering_resolver));
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                assert!(
                    output.contains("restored the PREVIOUS permit instead of leaving the host open"),
                    "expected the compensating-restore warning; got:\n{output}"
                );
            });
    }

    // The LIVE cover (restored to the OLD permit) now permits something
    // OTHER than what this attempt's ech_doh needs — the residual-stall
    // warning must fire here too, not just the restore warning above: an
    // operator debugging a stalled connect needs the "may stall" line, not
    // only "a permit correction failed".
    #[skuld::test]
    fn covered_retry_repair_restore_also_fires_the_residual_stall_warning() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let closed = probe_l.local_addr().unwrap();
                drop(probe_l);
                let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
                let querier = Arc::new(CountingQuerier {
                    host: "proxy.example".into(),
                    ip: closed.ip(),
                    queries: AtomicU32::new(0),
                });
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let st = routing.state();
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                pm.set_bootstrap_querier_for_test(querier);
                let mut cfg = test_config();
                cfg.server.server = "proxy.example".into();
                cfg.server.server_port = closed.port();
                cfg.server.plugin = None;
                cfg.dns.enabled = true;
                cfg.dns.servers = vec![answering_resolver];

                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();
                st.fail_cover_for_resolvers
                    .lock()
                    .unwrap()
                    .insert(Some(answering_resolver));
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                assert!(
                    output.contains("the fail-closed cover does not permit"),
                    "expected the residual-stall warning on the restore-mismatch path; got:\n{output}"
                );
            });
    }

    // A retry whose desired permit is UNCHANGED from one a previous repair
    // already proved unreachable is not skipped: there is no principled way
    // to tell a transient engage failure (e.g. momentary WFP/pf contention)
    // from a lasting one without trying again, so every matching drift
    // re-attempts the correction. Attempt 3 proves the retry happens (not
    // skipped); attempt 4 proves it lands once the transient failure clears.
    #[skuld::test]
    fn covered_retry_repeats_the_correction_every_time_a_permit_stays_unreachable() {
        rt().block_on(async {
            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: closed.ip(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.server_port = closed.port();
            cfg.server.plugin = None;
            cfg.dns.enabled = true;
            cfg.dns.servers = vec![answering_resolver];

            // Attempt 1: engages with permit None.
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);

            // Attempt 2: plugin added, wants Some(answering_resolver), that
            // engage keeps failing — restore succeeds.
            st.fail_cover_for_resolvers
                .lock()
                .unwrap()
                .insert(Some(answering_resolver));
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "attempt 2: one failed corrected attempt (uncounted) + one successful restore"
            );

            // Attempt 3: identical config — still wants the SAME
            // Some(answering_resolver) the previous attempt already proved
            // unreachable. Must re-attempt the correction (fails again,
            // uncounted) and restore again (counted) — not skip.
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                3,
                "a repeat of the same still-unreachable permit must re-attempt the repair, not skip it"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                None,
                "the held cover still permits the restored OLD value, not the still-unreachable one"
            );

            // Attempt 4: STILL the same desired value, but now able to engage
            // (the transient failure has passed) — the repair lands.
            st.fail_cover_for_resolvers.lock().unwrap().clear();
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                4,
                "a transient failure must not permanently wedge repair for this value"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                Some(answering_resolver),
                "the repair finally lands once the value is reachable again"
            );
        });
    }

    // The one security-relevant fail-open branch of this state machine:
    // BOTH the corrected engage AND the compensating restore fail. The host
    // must end up genuinely uncovered (not a stale belief that it's still
    // covered), a real reason must be surfaced (not silently cleared as if
    // the attempt succeeded), and the next retry must start fresh rather
    // than staying wedged.
    #[skuld::test]
    fn covered_retry_repair_both_engages_failing_leaves_the_host_uncovered() {
        rt().block_on(async {
            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);
            let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: closed.ip(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.server_port = closed.port();
            cfg.server.plugin = None;
            cfg.dns.enabled = true;
            cfg.dns.servers = vec![answering_resolver];

            // Attempt 1: engages with permit None.
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert!(pm.blocked_until_connected());

            // Attempt 2: plugin added, wants Some(answering_resolver) — BOTH
            // that corrected value AND the OLD value (None) it would restore
            // to are configured to fail engaging.
            st.fail_cover_for_resolvers.lock().unwrap().insert(Some(answering_resolver));
            st.fail_cover_for_resolvers.lock().unwrap().insert(None);
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();

            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                1,
                "both engage attempts failed — neither counts as a successful engage"
            );
            assert!(
                !pm.blocked_until_connected(),
                "both engages failing must leave the host genuinely UNCOVERED, not a stale belief that it's still covered"
            );
            // NOT the specific cover-engage error text: the covered start still
            // proceeds into `start_inner` on a fail-open engage failure (by
            // design — see the surrounding comment), and its own outcome is
            // what `last_error` ultimately reflects (or clears to `None`, on
            // success) once the whole attempt concludes. The cover-engage
            // failure itself is surfaced separately, in the WARN log (see
            // `covered_retry_repair_both_engages_failing_warns_host_not_blocked`)
            // — checked here only for "a real reason was surfaced", not
            // silently cleared as if the attempt had succeeded.
            assert!(
                pm.last_error().is_some(),
                "an uncovered host must surface SOME reason, not silently read as a clean success — got: {:?}",
                pm.last_error()
            );

            // Attempt 3: unchanged config. With the cover gone, this is an
            // ordinary fresh engage attempt (not a repair) — no wedge.
            st.fail_cover_for_resolvers.lock().unwrap().clear();
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "the next retry must re-engage fresh from scratch, not stay wedged uncovered"
            );
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(answering_resolver));
        });
    }

    #[skuld::test]
    fn covered_retry_repair_both_engages_failing_warns_host_not_blocked() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let closed = probe_l.local_addr().unwrap();
                drop(probe_l);
                let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
                let querier = Arc::new(CountingQuerier {
                    host: "proxy.example".into(),
                    ip: closed.ip(),
                    queries: AtomicU32::new(0),
                });
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let st = routing.state();
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                pm.set_bootstrap_querier_for_test(querier);
                let mut cfg = test_config();
                cfg.server.server = "proxy.example".into();
                cfg.server.server_port = closed.port();
                cfg.server.plugin = None;
                cfg.dns.enabled = true;
                cfg.dns.servers = vec![answering_resolver];

                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();
                st.fail_cover_for_resolvers
                    .lock()
                    .unwrap()
                    .insert(Some(answering_resolver));
                st.fail_cover_for_resolvers.lock().unwrap().insert(None);
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                assert!(
                    output.contains("failed to engage BOTH the corrected and the previous fail-closed"),
                    "expected the both-failed warning; got:\n{output}"
                );
            });
    }

    // A repair that already failed once for a given desired permit (B) must
    // still repair normally when a LATER retry wants a different value (C):
    // nothing about a prior failed correction lingers onto an unrelated one.
    // Reachable because `ech_doh_url`'s unpinned fallback re-derives from
    // THIS attempt's `dns.servers` every time, even once a pin has gone
    // `ResolverDeselected` for good (`revalidate` never un-deselects it) —
    // editing `dns.servers` between retries changes the fallback address
    // with no fresh DoH query.
    #[skuld::test]
    fn covered_retry_repair_resumes_normally_for_a_different_new_resolver() {
        rt().block_on(async {
            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);
            let resolver_a: IpAddr = "1.0.0.1".parse().unwrap();
            let resolver_b: IpAddr = "9.9.9.9".parse().unwrap();
            let resolver_c: IpAddr = "8.8.8.8".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: closed.ip(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.server_port = closed.port();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            cfg.dns.enabled = true;
            cfg.dns.servers = vec![resolver_a];

            // Attempt 1: pin = Answered(A), engages Some(A).
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(resolver_a));

            // Attempt 2: `dns.servers` -> [B]; A is deselected, the fallback
            // picks B. B's engage is configured to fail; the restore falls
            // back to A.
            st.fail_cover_for_resolvers.lock().unwrap().insert(Some(resolver_b));
            cfg.dns.servers = vec![resolver_b];
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "attempt 2: restore re-engage"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                Some(resolver_a),
                "attempt 2: restored to A"
            );

            // Attempt 3: `dns.servers` -> [C] — a different value from either
            // A or B. Must repair normally.
            cfg.dns.servers = vec![resolver_c];
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                3,
                "a different new desired permit must repair normally"
            );
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(resolver_c));
        });
    }

    // A repair must not overwrite the held cover's ORIGINAL pin with the
    // revalidated (possibly downgraded) snapshot from the repairing
    // attempt — `revalidate` only ever downgrades `Answered` to
    // `ResolverDeselected`, never the reverse, so storing the downgraded
    // value back into `BlockedStart::pin` makes the loss PERMANENT: a later
    // retry that restores the original resolver to `dns.servers` can never
    // recover `Answered`, even though a same-host retry that never
    // triggered a repair would have (it always revalidates the covers's
    // ORIGINAL `pin`, untouched). Attempt 3 here reverts `dns.servers` to
    // exactly what attempt 1 answered from — the "unpinned" warning must
    // NOT fire, proving the original `Answered` provenance survived the
    // attempt-2 repair.
    #[skuld::test]
    fn covered_retry_repair_preserves_the_original_pin_across_a_correction() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
            let writer = VecWriter::new();
            let subscriber = tracing_subscriber::registry().with(
                fmt::layer()
                    .with_writer(writer.clone())
                    .with_ansi(false)
                    .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
            );
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);
            let resolver_a: IpAddr = "1.0.0.1".parse().unwrap();
            let resolver_b: IpAddr = "9.9.9.9".parse().unwrap();
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: closed.ip(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier);
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.server.server_port = closed.port();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
            cfg.dns.enabled = true;
            cfg.dns.servers = vec![resolver_a];

            // Attempt 1: fresh resolve, A answers -> pin = Answered(A).
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(resolver_a));

            // Attempt 2: `dns.servers` -> [B]. A same-host retry never
            // re-resolves, so B is never actually queried this session —
            // ResolverDeselected is the CORRECT pin for attempt 2 itself.
            // The corrected engage (permit Some(B)) succeeds; this is the
            // bug's site: the new BlockedStart must still remember A was
            // ONCE verified-answering, not just that B currently isn't.
            cfg.dns.servers = vec![resolver_b];
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(resolver_b));
            let after_attempt_2 = writer.snapshot_string();
            assert!(
                after_attempt_2.contains("the cached DoH resolver is no longer configured"),
                "attempt 2: B was never queried this session, so the unpinned warning is correct here; got:\n{after_attempt_2}"
            );

            // Attempt 3: `dns.servers` reverts to exactly [A] — the SAME
            // resolver attempt 1 verified answering. Repair corrects the
            // permit back to Some(A); the unpinned warning must NOT
            // reappear, because `revalidate` is being applied to the
            // ORIGINAL Answered(A), not to attempt 2's ResolverDeselected.
            cfg.dns.servers = vec![resolver_a];
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(*st.last_cover_resolver_ip.lock().unwrap(), Some(resolver_a));
            let after_attempt_3 = writer.snapshot_string();
            assert_eq!(
                after_attempt_3.matches("the cached DoH resolver is no longer configured").count(),
                1,
                "attempt 3 reverts to the ORIGINALLY-answered resolver; the unpinned warning must not \
                 fire again (only attempt 2's occurrence should be present) — got:\n{after_attempt_3}"
            );
        });
    }

    // An operator's own `ech-doh` (not Hole's) winning is a stall risk the
    // cover can never fix by permitting it — the residual-stall diagnostic
    // must still name it, distinctly from the "nothing pinned" case.
    #[skuld::test]
    fn covered_start_residual_warning_fires_for_an_operator_ech_doh_override() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                let mut cfg = test_config();
                // Literal-IP server: Hole's own candidate is unpinned
                // (NoQueryNeeded), so it never outranks an IP-literal operator
                // value — the operator's own ech-doh wins.
                cfg.server.server = "203.0.113.9".into();
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(format!("{ECH_CAPABLE_OPTS};ech-doh=https://8.8.8.8/dns-query"));
                cfg.dns.enabled = true;
                cfg.dns.servers = vec!["1.0.0.1".parse().unwrap()];
                let _ = pm
                    .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                assert!(
                    output.contains("plugin's own ech-doh"),
                    "expected the operator-override residual warning; got:\n{output}"
                );
            });
    }

    // `ech_doh_url` constructs a real address from the configured resolvers
    // even for `PinSource::NoQueryNeeded`, and the cover permits exactly
    // that address
    // (`covered_start_with_a_literal_server_ip_still_permits_the_constructed_resolver`),
    // so the "genuinely can't permit anything" residual warning must not
    // fire for a literal-IP server.
    #[skuld::test]
    fn covered_start_no_residual_warning_for_a_literal_server_ip() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                let mut cfg = test_config();
                cfg.server.server = "203.0.113.9".into();
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                cfg.dns.enabled = true;
                cfg.dns.servers = vec!["1.0.0.1".parse().unwrap()];
                let _ = pm
                    .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                assert!(
                    !output.contains("the fail-closed cover does not permit"),
                    "a literal-IP server's constructed resolver is now permitted; got:\n{output}"
                );
            });
    }

    // `effective_ech_doh` (queried once from the permit-derivation path) must
    // NOT re-trigger `inject_plugin_directives`'s ECH-posture logging — that
    // function runs a SECOND time, for real, when `start_plugin_chain`
    // actually spawns the plugin. A regression that made `effective_ech_doh`
    // call `inject_plugin_directives` (instead of the side-effect-free
    // `classify_ech_doh`) would double-emit every such warning on every
    // start. Literal-IP server: `ech_doh` derives an UNPINNED URL, which
    // emits the "resolver has not been exercised" line exactly once per
    // `inject_plugin_directives` call.
    #[skuld::test]
    fn effective_ech_doh_query_does_not_double_emit_the_injection_warning() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                // The manager's fake install resolves `ex-ray`; the spawn fails after
                // `inject_plugin_directives`.
                let mut cfg = test_config();
                cfg.server.server = "203.0.113.9".into();
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                cfg.dns.enabled = true;
                cfg.dns.servers = vec!["1.0.0.1".parse().unwrap()];
                let _ = pm
                    .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                let occurrences = output.matches("the ECH lookup uses a resolver that has not been exercised").count();
                assert_eq!(
                    occurrences, 1,
                    "expected exactly one injection-warning emission (from the real spawn's \
                     inject_plugin_directives call, not from effective_ech_doh's permit query too); got {occurrences}:\n{output}"
                );
            });
    }

    #[skuld::test]
    fn covered_start_no_residual_warning_for_a_pinned_resolver() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        // Negative direction: a healthy, fully-permitted covered start must NOT
        // emit the residual-gap warning — proves it isn't spuriously noisy.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let resolved: IpAddr = "203.0.113.9".parse().unwrap();
                let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
                let querier = Arc::new(CountingQuerier {
                    host: "proxy.example".into(),
                    ip: resolved,
                    queries: AtomicU32::new(0),
                });
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                pm.set_bootstrap_querier_for_test(querier);
                let mut cfg = test_config();
                cfg.server.server = "proxy.example".into();
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                cfg.dns.servers = vec![answering_resolver];
                let _ = pm
                    .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                assert!(
                    !output.contains("the fail-closed cover does not permit"),
                    "a fully-pinned covered start must not emit the residual-gap warning; got:\n{output}"
                );
            });
    }

    #[skuld::test]
    fn covered_retry_repair_warning_fires_when_the_permit_is_stale() {
        use crate::test_support::log_capture::VecWriter;
        use tracing_subscriber::fmt;
        use tracing_subscriber::layer::{Layer, SubscriberExt};

        // Same scenario as covered_retry_after_adding_a_plugin_repairs_the_stale_permit
        // (plugin added between attempts), asserting the repair's OWN log line
        // fires — that test only proves the structural effect (re-engage,
        // corrected permit), not that the operator sees why.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let writer = VecWriter::new();
                let subscriber = tracing_subscriber::registry().with(
                    fmt::layer()
                        .with_writer(writer.clone())
                        .with_ansi(false)
                        .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
                );
                let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);

                let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let closed = probe_l.local_addr().unwrap();
                drop(probe_l);
                let answering_resolver: IpAddr = "1.0.0.1".parse().unwrap();
                let querier = Arc::new(CountingQuerier {
                    host: "proxy.example".into(),
                    ip: closed.ip(),
                    queries: AtomicU32::new(0),
                });
                let dir = tempfile::tempdir().unwrap();
                let routing = MockRouting::new(dir.path().to_path_buf());
                let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
                pm.set_bootstrap_querier_for_test(querier);
                let mut cfg = test_config();
                cfg.server.server = "proxy.example".into();
                cfg.server.server_port = closed.port();
                cfg.server.plugin = None;
                cfg.dns.enabled = true;
                cfg.dns.servers = vec![answering_resolver];

                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();
                cfg.server.plugin = Some("ex-ray".into());
                cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
                pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                    .await
                    .unwrap_err();

                let output = writer.snapshot_string();
                assert!(
                    output.contains("releasing it so a fresh engage can correct it"),
                    "expected the repair warning on the stale-permit retry; got:\n{output}"
                );
            });
    }

    #[skuld::test]
    fn covered_retry_reuses_the_resolved_ip_without_re_querying_doh() {
        rt().block_on(async {
            // A covered start resolves the server hostname via DoH (uncovered),
            // engages the cover, and fails (host blocked). The cover permits the
            // resolved IP, NOT the DoH resolvers, so a retry MUST reuse the cached
            // IP — re-querying DoH under the held cover would be blocked and wedge
            // the retry. We observe reuse via the DoH querier's call count.
            let querier = Arc::new(CountingQuerier {
                host: "proxy.example".into(),
                ip: "203.0.113.9".parse().unwrap(),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier.clone());
            let mut cfg = test_config();
            cfg.server.server = "proxy.example".into();
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["1.1.1.1".parse().unwrap()];

            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            let after_first = querier.queries.load(Ordering::SeqCst);
            assert!(after_first >= 1, "the first covered start resolves via DoH");
            assert!(pm.blocked_until_connected(), "the failed covered start holds the cover");

            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                querier.queries.load(Ordering::SeqCst),
                after_first,
                "the covered retry reuses the resolved IP and does NOT re-query DoH under the cover"
            );
        });
    }

    /// A covered start that fails, leaving the cover (and its cached pin) held.
    /// Returns the manager (plus the mock routing state, so a test can assert
    /// on re-engage counts and permits) so a retry can be driven against an
    /// edited config.
    async fn covered_start_holding_the_cover(
        dir: tempfile::TempDir,
    ) -> (
        ProxyManager<MockProxy, MockRouting>,
        ProxyConfig,
        tempfile::TempDir,
        Arc<MockRoutingState>,
    ) {
        let querier = Arc::new(CountingQuerier {
            host: "proxy.example".into(),
            ip: "203.0.113.9".parse().unwrap(),
            queries: AtomicU32::new(0),
        });
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
        pm.set_bootstrap_querier_for_test(querier);
        let mut cfg = test_config();
        cfg.server.server = "proxy.example".into();
        // Only a plugin chain carries an ECH lookup, so `ech_resolver_permit` is
        // `Some` only with a plugin configured.
        cfg.server.plugin = Some("ex-ray".into());
        cfg.server.plugin_opts = Some(ECH_CAPABLE_OPTS.into());
        // v6 first so the PIN and the IPv4-preferring fallback disagree — with a
        // single-entry list every assertion below would pass on a discarded pin.
        // `CountingQuerier` ignores which resolver it was asked, so the first
        // entry is the one that answers.
        cfg.dns.servers = vec!["2606:4700:4700::1111".parse().unwrap(), "1.0.0.1".parse().unwrap()];

        pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
            .await
            .unwrap_err();
        assert!(pm.blocked_until_connected(), "the failed covered start holds the cover");
        (pm, cfg, dir, st)
    }

    #[skuld::test]
    fn a_covered_start_pins_the_ech_lookup_to_the_resolver_that_answered() {
        rt().block_on(async {
            let (pm, _cfg, _dir, _st) = covered_start_holding_the_cover(tempfile::tempdir().unwrap()).await;
            assert_eq!(pm.last_ech_doh(), Some("https://[2606:4700:4700::1111]/dns-query"));
        });
    }

    // The retry must keep the pin when nothing changed — a wiring slip that
    // discarded it would still look "unpinned", which the deselection test
    // alone cannot distinguish from the correct answer.
    #[skuld::test]
    fn a_covered_retry_keeps_the_pin_when_the_resolvers_are_unchanged() {
        rt().block_on(async {
            let (mut pm, cfg, _dir, _st) = covered_start_holding_the_cover(tempfile::tempdir().unwrap()).await;
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(pm.last_ech_doh(), Some("https://[2606:4700:4700::1111]/dns-query"));
        });
    }

    // A plugin-less start carries no ECH lookup, so it derives no `ech-doh` —
    // and therefore never reports one as unpinned.
    #[skuld::test]
    fn a_plugin_less_start_derives_no_ech_doh() {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            let cfg = test_config();
            assert!(cfg.server.plugin.is_none(), "the default test config has no plugin");
            let _ = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await;
            assert_eq!(pm.last_ech_doh(), None);
        });
    }

    // A literal-IP server entry needs no bootstrap query, so nothing is pinned —
    // the URL still comes from the config, IPv4-preferring rather than positional.
    #[skuld::test]
    fn a_literal_server_entry_falls_back_without_a_pin() {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            let mut cfg = test_config();
            cfg.server.server = "203.0.113.9".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.dns.servers = vec!["2606:4700:4700::1111".parse().unwrap(), "1.0.0.1".parse().unwrap()];
            let _ = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await;
            assert_eq!(pm.last_ech_doh(), Some("https://1.0.0.1/dns-query"));
        });
    }

    // Every resolver failed and the OS resolver supplied the address, so no
    // resolver is known to serve the ECH lookup — the URL is still derived,
    // because omitting it refuses the start under `ech=always`.
    #[skuld::test]
    fn an_insecure_bootstrap_fallback_derives_an_unpinned_url() {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(Arc::new(FailingQuerier(UpstreamCause::Unreachable)));
            let mut cfg = test_config();
            // Resolvable on every CI host without network.
            cfg.server.server = "localhost".into();
            cfg.server.plugin = Some("ex-ray".into());
            cfg.dns.allow_insecure_bootstrap = true;
            cfg.dns.servers = vec!["2606:4700:4700::1111".parse().unwrap(), "1.0.0.1".parse().unwrap()];
            let _ = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await;
            assert_eq!(pm.last_ech_doh(), Some("https://1.0.0.1/dns-query"));
        });
    }

    // The cover is keyed by hostname alone, so a retry can arrive with an edited
    // resolver set — `revalidate` must catch that here, not only in isolation.
    // Also proves the drift is REPAIRED, not merely diagnosed: the deselected
    // IPv6 resolver's stale permit must be released and re-engaged to match
    // the NEW fallback address `ech_doh_url` constructs from the retry's own
    // `dns.servers` (`ResolverDeselected` is still permitted — see
    // `EchDoh::resolver`'s doc — just no longer the OLD address) — the same
    // repair path as `covered_retry_after_adding_a_plugin_repairs_the_stale_permit`,
    // exercised here via a resolver SWAP rather than a plugin addition.
    #[skuld::test]
    fn a_covered_retry_drops_a_resolver_the_user_deselected() {
        rt().block_on(async {
            let (mut pm, mut cfg, _dir, st) = covered_start_holding_the_cover(tempfile::tempdir().unwrap()).await;
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                Some("2606:4700:4700::1111".parse().unwrap()),
                "sanity: the initial engage pinned the answering IPv6 resolver"
            );
            cfg.dns.servers = vec!["8.8.8.8".parse().unwrap()];
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(
                pm.last_ech_doh(),
                Some("https://8.8.8.8/dns-query"),
                "a deselected resolver is dropped and the retry's own config supplies the fallback"
            );
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "the stale IPv6 permit is released and a fresh cover is re-engaged — the repair, not just a diagnosis"
            );
            assert_eq!(
                *st.last_cover_resolver_ip.lock().unwrap(),
                Some("8.8.8.8".parse().unwrap()),
                "the fresh engage permits the NEW fallback address, not the deselected one"
            );
        });
    }

    /// A DoH stub mapping several hostnames to IPv4s (and counting queries), so a
    /// test can drive a switch between two different-hostname servers.
    struct MappingQuerier {
        map: std::collections::HashMap<String, std::net::Ipv4Addr>,
        queries: AtomicU32,
    }

    #[async_trait::async_trait]
    impl DohQuerier for MappingQuerier {
        async fn query(&self, _server: IpAddr, wire: &[u8]) -> Result<Vec<u8>, UpstreamCause> {
            crate::dns::forwarder::answered_or_servfail(wire, || {
                use hickory_proto::op::{Message, MessageType, OpCode, Query};
                use hickory_proto::rr::rdata::A;
                use hickory_proto::rr::{Name, RData, Record, RecordType};
                self.queries.fetch_add(1, Ordering::SeqCst);
                let q = Message::from_vec(wire).ok()?;
                let question = q.queries.first()?;
                if question.query_type() != RecordType::A {
                    return None; // force the resolver onto the A path (IPv4-preferred).
                }
                let name = question.name().to_string();
                let ip = *self.map.get(name.trim_end_matches('.'))?;
                let n = Name::from_ascii(&name).ok()?;
                let mut reply = Message::new(0, MessageType::Response, OpCode::Query);
                reply.add_query(Query::query(n.clone(), RecordType::A));
                reply.add_answer(Record::from_rdata(n, 60, RData::A(A(ip))));
                reply.to_vec().ok()
            })
        }
    }

    #[skuld::test]
    fn different_hostname_retry_re_resolves_uncovered_and_re_engages() {
        rt().block_on(async {
            // A covered start blocked on server A, then a retry to a DIFFERENT hostname
            // B, must RELEASE A's cover before resolving B (else DoH under A's cover is
            // blocked and B never resolves), then engage a FRESH cover permitting B's
            // resolved IP. The mock cover is a no-op guard, so this asserts the ordering
            // via observable side-effects: re-resolution happened + cover now permits B.
            let ip_a: IpAddr = "203.0.113.10".parse().unwrap();
            let ip_b: IpAddr = "203.0.113.20".parse().unwrap();
            let querier = Arc::new(MappingQuerier {
                map: std::collections::HashMap::from([
                    ("proxy-a.example".to_string(), std::net::Ipv4Addr::new(203, 0, 113, 10)),
                    ("proxy-b.example".to_string(), std::net::Ipv4Addr::new(203, 0, 113, 20)),
                ]),
                queries: AtomicU32::new(0),
            });
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(querier.clone());
            let mut cfg = test_config();
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["1.1.1.1".parse().unwrap()];

            cfg.server.server = "proxy-a.example".into();
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(st.cover_engage_calls.load(Ordering::SeqCst), 1);
            assert_eq!(*st.last_cover_server_ip.lock().unwrap(), Some(ip_a));
            let queries_after_a = querier.queries.load(Ordering::SeqCst);

            cfg.server.server = "proxy-b.example".into();
            pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(
                querier.queries.load(Ordering::SeqCst) > queries_after_a,
                "the different-hostname retry must RE-RESOLVE (uncovered), never wedge on the stale cover"
            );
            assert_eq!(
                st.cover_disengage_calls.load(Ordering::SeqCst),
                1,
                "the stale cover for server A is released before re-resolving"
            );
            assert_eq!(
                st.cover_engage_calls.load(Ordering::SeqCst),
                2,
                "a fresh cover is engaged for server B"
            );
            assert_eq!(
                *st.last_cover_server_ip.lock().unwrap(),
                Some(ip_b),
                "the fresh cover permits server B's resolved IP"
            );
            assert!(pm.blocked_until_connected(), "still blocked, now on server B");
        });
    }

    /// The covered start engages the cover before start_inner, so the probe-
    /// suppression predicate (cover_active) sees the live in-process signal even
    /// with NO lockdown intent — the self-test's own reading survives instead of
    /// the probe's rewrite. Mirrors `lockdown_on_skips_probe_keeps_original_reason`;
    /// the control is `lockdown_off_runs_probe_rewrites_reason` (uncovered → probe
    /// runs).
    #[skuld::test]
    fn covered_start_without_lockdown_suppresses_probe() {
        // Current-thread + paused: same platform-latency reason as
        // `lockdown_on_skips_probe_keeps_original_reason`.
        current_thread_rt().block_on(async {
            let (mut pm, cfg, _st, _dir) = covered_gate_setup(false);
            tokio::time::pause();
            let err = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            // Same platform split as `lockdown_on_skips_probe_keeps_original_reason`:
            // the closed loopback port is refused on some platforms and
            // black-holed on others, so both readings are admissible. What
            // this test pins is that the gate's own reading survives.
            assert!(
                matches!(
                    err,
                    ProxyError::NoTunnelConnection { .. } | ProxyError::TunnelSetupIncomplete { .. }
                ),
                "a covered start engages a cover, so the probe is skipped and the self-test's own \
                 reading (not one byte written) surfaces, got {err:?}"
            );
        });
    }

    /// Leak regression: the start-time reachability probe must connect to the
    /// DoH-resolved IP, never OS-resolve the proxy domain. The server is a
    /// non-resolvable domain that ONLY the DoH stub maps — to the closed loopback
    /// port — and lockdown is OFF so the probe runs. Probing the resolved IP hits
    /// the closed port → `TcpRefused` → the gate reason is rewritten.
    /// If the probe regressed to OS-resolving the domain, the lookup would fail →
    /// `DnsFailed` verdict → `self_test_error_for` keeps the ORIGINAL reason, so
    /// the rewrite assertion fails.
    #[skuld::test]
    fn probe_connects_to_doh_resolved_ip_not_hostname() {
        rt().block_on(async {
            // A bound-then-dropped listener: a port closed for the test's duration,
            // so a connect there is refused.
            let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = probe_l.local_addr().unwrap();
            drop(probe_l);

            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.set_bootstrap_querier_for_test(Arc::new(WiringStubQuerier {
                host: "probe-leak.example".into(),
                ip: closed.ip(),
            }));

            let mut cfg = test_config();
            cfg.server.server = "probe-leak.example".into();
            cfg.server.server_port = closed.port();
            cfg.dns.enabled = true;
            cfg.dns.servers = vec!["1.1.1.1".parse().unwrap()];
            cfg.dns.protocol = hole_common::config::DnsProtocol::Https;
            cfg.dns.allow_insecure_bootstrap = false;

            let err = pm
                .start_cancellable(&explicit(&cfg), Coverage::Uncovered, CancellationToken::new())
                .await
                .unwrap_err();
            match err {
                ProxyError::ForwarderSelfTestFailed { reason, .. } => {
                    let rewritten = if cfg!(target_os = "windows") {
                        reason.contains("refused") || reason.contains("did not respond")
                    } else {
                        reason.contains("refused")
                    };
                    assert!(
                        rewritten,
                        "probe must connect to the DoH-resolved IP (closed port → refused/timeout); \
                         an OS-resolve of the domain would yield DnsFailed and keep the original \
                         reason, got {reason:?}"
                    );
                }
                other => panic!("expected ForwarderSelfTestFailed, got {other:?}"),
            }
        });
    }

    // Cover state model ===============================================================================================
    //
    // `cover_presence()` is a MEASURED fact (an OS probe via
    // `Routing::lockdown_cover_presence`) — it does not derive from
    // `Posture` at all, so there is nothing to pin agreement between anymore.
    // `blocked_until_connected()` remains the one sanctioned exception that
    // still reads `Posture` (see its doc on `ProxyManager`); the structural
    // guard below, `no_bridge_source_derives_cover_state_from_a_session`
    // (replacing `cover_tests.rs`'s deleted
    // `the_standing_cover_field_has_exactly_one_reader`), catches a future
    // second access of `Session.lockdown` inside session.rs (the compiler
    // keeps every other file out).

    /// The mock's measured `cover_presence()` tracks a session's lifecycle —
    /// engaged after a lockdown-on start, cleared after `stop()` — and stays
    /// `Absent` throughout when intent is off. Does NOT prove a cover
    /// stranded by a previous process is invisible to all of this — there is
    /// no probe for that in this stage.
    #[skuld::test]
    fn cover_presence_tracks_a_lockdown_session_lifecycle() {
        rt().block_on(async {
            // Lockdown-on: Absent -> Live -> Absent.
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);

            assert_eq!(pm.cover_presence(), CoverPresence::Absent);
            assert!(!pm.blocked_until_connected());

            pm.start(&test_config()).await.unwrap();
            assert_ne!(pm.cover_presence(), CoverPresence::Absent);
            assert!(!pm.blocked_until_connected());

            pm.disconnect_and_open(|_| {}).await.unwrap();
            assert_eq!(pm.cover_presence(), CoverPresence::Absent);
            assert!(!pm.blocked_until_connected());

            // Intent off: no lockdown engage, so the probe never leaves Absent.
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            pm.start(&test_config()).await.unwrap();
            assert_eq!(pm.cover_presence(), CoverPresence::Absent);
            assert!(!pm.blocked_until_connected());
        });
    }

    /// Pins `blocked_until_connected()` to a failed covered start: the
    /// posture is `PendingStart`, not `Session`, not `Idle`, and the
    /// measured `cover_presence()` — the standing lockdown probe — is
    /// unaffected by a TRANSIENT cover, since no lockdown was ever engaged.
    #[skuld::test]
    fn posture_reports_a_pending_start_after_a_failed_covered_start() {
        rt().block_on(async {
            let (mut pm, cfg, _st, _dir) = covered_gate_setup(false);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();

            assert!(matches!(pm.posture, Posture::PendingStart(_)));
            assert!(pm.blocked_until_connected());
            assert_eq!(pm.cover_presence(), CoverPresence::Absent);
        });
    }

    /// `Session.lockdown` is named with `.lockdown` exactly twice in session.rs: `hold_standing_cover` (only writer)
    /// and `Session::teardown` (only reader); `commit`/`uncommit` move it by pattern. A further reader would
    /// re-derive cover state from a session instead of measuring it.
    #[skuld::test]
    fn no_bridge_source_derives_cover_state_from_a_session() {
        let pattern = regex::Regex::new(r"\.lockdown\b").unwrap();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/session.rs");
        let text = std::fs::read_to_string(path).expect("failed to read session.rs");

        let accesses: Vec<(usize, &str)> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| pattern.is_match(line))
            .map(|(i, line)| (i + 1, line.trim()))
            .collect();

        assert_eq!(
            accesses.len(),
            2,
            "`.lockdown` is accessed by `hold_standing_cover` (the write) and `Session::teardown` (the one read) \
             only; a pattern-destructuring read is invisible to this count. Found: {accesses:?}"
        );
    }

    // The next three exercise `Posture`'s method contracts directly,
    // independent of any call site, so a future call site that violates one
    // fails a test instead of silently drifting — before this, `Posture` got
    // nothing but prose and reasoning about the present call graph, the same
    // unenforced-invariant shape this stage exists to remove.

    /// Fails against a `take_pending` written as
    /// `std::mem::replace(self, Idle)` without restoring a non-`PendingStart`
    /// variant, which would silently destroy a live session and leak every
    /// guard it owns.
    #[skuld::test]
    fn posture_take_pending_leaves_a_session_untouched() {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);
            pm.start(&test_config()).await.unwrap();

            assert!(pm.posture.take_pending().is_none());
            assert_eq!(pm.state(), ProxyState::Running);
            assert_ne!(pm.cover_presence(), CoverPresence::Absent);

            pm.disconnect_and_open(|_| {}).await.unwrap();
        });
    }

    /// `hold_pending`'s contract ("posture must be Idle") is exercised
    /// against both of its invalid inputs: a live `Session` (below; a silent
    /// overwrite would drop a live `RunningState` without `stop_with`'s
    /// ordered teardown) and an existing `PendingStart`
    /// (`posture_hold_pending_rejects_a_posture_that_already_holds_one`,
    /// next). `commit_session`'s `debug_assert!` stays unexercised, and that
    /// IS a disclosed gap, not an oversight: reaching it needs a second
    /// `RunningState`, which cannot be built without a live `P::Running` and
    /// a hand-rolled fixture whose cost exceeds what the assert is worth.
    #[skuld::test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "hold_pending: posture must be Idle")]
    fn posture_hold_pending_rejects_a_running_session() {
        rt().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, false);
            let cfg = test_config();
            pm.start(&cfg).await.unwrap();
            assert_eq!(pm.state(), ProxyState::Running, "setup must leave a live session");

            let server_ip: IpAddr = cfg.server.server.expose().parse().unwrap();
            // Another directory's routing, so installing a second cover does not outdate the one `pm` holds.
            let other_dir = tempfile::tempdir().unwrap();
            let second_routing = MockRouting::new(other_dir.path().to_path_buf());
            let cover = second_routing
                .install_failclosed_cover(&second_routing.lock_covers(), server_ip, None)
                .unwrap();
            pm.posture.hold_pending(BlockedStart {
                _published: Connection::default().publish_held_cover(cover.stamp()),
                cover,
                host: cfg.server.server.expose().to_string(),
                server_ip,
                pin: crate::dns::ech::PinSource::NoQueryNeeded,
                resolver_permit: None,
            });
        });
    }

    /// The other of `hold_pending`'s two invalid inputs — an existing
    /// `PendingStart`. See the comment above.
    #[skuld::test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "hold_pending: posture must be Idle")]
    fn posture_hold_pending_rejects_a_posture_that_already_holds_one() {
        rt().block_on(async {
            let (mut pm, cfg, _st, _dir) = covered_gate_setup(false);
            let _ = pm
                .start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
                .await
                .unwrap_err();
            assert!(pm.blocked_until_connected(), "setup must leave a pending start held");

            let server_ip: IpAddr = cfg.server.server.expose().parse().unwrap();
            // Another directory's routing, so installing a second cover does not outdate the one `pm` holds.
            let other_dir = tempfile::tempdir().unwrap();
            let second_routing = MockRouting::new(other_dir.path().to_path_buf());
            let cover = second_routing
                .install_failclosed_cover(&second_routing.lock_covers(), server_ip, None)
                .unwrap();
            pm.posture.hold_pending(BlockedStart {
                _published: Connection::default().publish_held_cover(cover.stamp()),
                cover,
                host: cfg.server.server.expose().to_string(),
                server_ip,
                pin: crate::dns::ech::PinSource::NoQueryNeeded,
                resolver_permit: None,
            });
        });
    }
}

// Adopted-cover claim =================================================================================================

#[skuld::test]
fn lockdown_enabled_reports_armed_when_the_intent_file_is_unreadable() {
    // Losing the record is not the user telling us to disarm, so the tray keeps
    // rendering Lockdown: On and keeps the Unblock item on the menu.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(lockdown_state::STATE_FILE_NAME), b"{corrupt").unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

    assert!(pm.lockdown_enabled(), "a corrupt intent must read as ARMED");
    assert!(
        !pm.standing_cover_expected(),
        "but it must NOT be taken as authority to install a standing cover"
    );
}

#[skuld::test]
fn a_corrupt_intent_file_still_engages_the_transient_cover() {
    // The fail-safe direction: block early rather than skip the transient cover
    // for a standing cover that only arrives after routing.install.
    rt().block_on(async {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = probe.local_addr().unwrap();
        drop(probe);

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(lockdown_state::STATE_FILE_NAME), b"{corrupt").unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let mut cfg = test_config();
        cfg.server.server = closed.ip().to_string().into();
        cfg.server.server_port = closed.port();
        cfg.dns.enabled = true;
        cfg.dns.servers = vec!["127.0.0.1".parse().unwrap()];

        pm.start_cancellable(&explicit(&cfg), covered_now(&pm), CancellationToken::new())
            .await
            .unwrap_err();

        assert_eq!(
            st.cover_engage_calls.load(Ordering::SeqCst),
            1,
            "a covered start over a corrupt intent must engage the transient cover"
        );
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            0,
            "and must not install a standing cover off an unreadable record"
        );
        assert!(pm.blocked_until_connected());
        assert!(pm.lockdown_enabled(), "the escape stays offered throughout");
    });
}

#[skuld::test]
fn an_adopted_cover_makes_the_connect_path_expect_a_standing_cover() {
    // The otherwise-stranded cell: an EMPTY state dir (no intent at all) plus a
    // cover recovery adopted. An inert Adopt still names the previous run's TUN
    // and server IP, so this connect must re-engage through install_lockdown or
    // it comes up connected with no traffic.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());

        assert!(
            !pm.standing_cover_expected(),
            "baseline: an empty state dir expects none"
        );
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        assert!(pm.standing_cover_expected());
        assert!(pm.lockdown_enabled(), "and the tray reports armed");

        pm.start(&test_config()).await.unwrap();
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            1,
            "the adopted cover must be refreshed by this start's install_lockdown"
        );
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn a_user_stop_that_dropped_a_standing_cover_leaves_lockdown_on() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        pm.start(&test_config()).await.unwrap();

        pm.disconnect_and_open(|_| {}).await.unwrap();
        assert_eq!(
            pm.cover_presence(),
            CoverPresence::Absent,
            "the user stop opened the host"
        );
        assert_eq!(st.release_all_calls.load(Ordering::SeqCst), 1, "the sweep released");
        assert_eq!(
            st.lockdown_disengage_calls.load(Ordering::SeqCst),
            0,
            "not a guard's drop"
        );
        assert_eq!(
            lockdown_state::load_intent(dir.path()),
            lockdown_state::Intent::On,
            "the start recorded it, and only turn_lockdown_off may clear it"
        );
        assert!(pm.lockdown_enabled(), "so the tray still reports the switch armed");
        assert!(pm.standing_cover_expected(), "and the next start re-engages");
    });
}

#[skuld::test]
fn a_cutover_stop_keeps_the_claim() {
    // A cutover DISARMS the cover: the filters survive the restart, so the host
    // is still held closed and the escape must still be offered.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        pm.start(&test_config()).await.unwrap();
        // `cover_step`'s `Off` arm ignores intent outright, so reaching the
        // `Connected` arm's `Hold` (what a cutover needs) requires the
        // target to already read `Connected` — `start()` itself never
        // persists it (that is `ipc::persist_after_start`'s job).
        target_records::save(
            dir.path(),
            &Target::Connected {
                source: SessionSource::Explicit(Box::new(test_config())),
            },
            None,
        )
        .unwrap();

        pm.stop_with(SessionEvent::CutoverRestart).await.unwrap();
        assert_eq!(
            pm.cover_presence(),
            CoverPresence::Live,
            "a cutover disarms rather than releases"
        );
        assert!(pm.lockdown_enabled(), "a cutover is no request to turn Lockdown off");
        assert!(pm.standing_cover_expected());
    });
}

#[skuld::test]
fn a_cutover_leaves_the_persisted_target_connected() {
    // `target_after`'s `CutoverRestart` arm is already proved pure in
    // `target.rs`'s own tests; this proves the same thing through
    // `ProxyManager::stop_with`'s integration with disk state — a cutover
    // must not touch the persisted target at all, so the restarted bridge's
    // boot-time reconciliation still finds `Connected` and resumes.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.start(&test_config()).await.unwrap();
        let connected = Target::Connected {
            source: SessionSource::Explicit(Box::new(test_config())),
        };
        target_records::save(dir.path(), &connected, None).unwrap();

        pm.stop_with(SessionEvent::CutoverRestart).await.unwrap();

        assert_eq!(
            target::load(dir.path()),
            connected,
            "a cutover restart must leave the persisted target untouched"
        );
    });
}

#[skuld::test]
fn an_adopted_kill_switch_survives_a_stop_and_start() {
    // The claim that startup recovery measured is the ONLY record of an armed
    // kill switch in the Adopt cells that record no intent. If a stop is
    // allowed to destroy it, the next start re-derives `false` and installs
    // nothing — a disconnect silently disarms the kill switch.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);

        pm.start(&test_config()).await.unwrap();
        assert_eq!(st.lockdown_engage_calls.load(Ordering::SeqCst), 1);
        pm.disconnect_and_open(|_| {}).await.unwrap();

        assert!(
            pm.standing_cover_expected(),
            "a stop opens the host but must not disarm the kill switch"
        );
        pm.start(&test_config()).await.unwrap();
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            2,
            "the second start must install the standing cover again"
        );
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

/// No connection ran, so nothing recorded what the adopted block said. A Disconnect lifts it and Lockdown stays on.
#[skuld::test]
fn a_disconnect_that_lifts_an_adopted_block_keeps_the_kill_switch_on() {
    rt().block_on(async {
        for record in [None, Some("{corrupt")] {
            let dir = tempfile::tempdir().unwrap();
            if let Some(text) = record {
                std::fs::write(dir.path().join(lockdown_state::STATE_FILE_NAME), text).unwrap();
            }
            let routing = MockRouting::new(dir.path().to_path_buf());
            let st = routing.state();
            *st.cover_presence.lock().unwrap() = CoverPresence::Live;
            let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
            pm.set_known_lockdown(KnownLockdown::SeenOn);

            pm.disconnect_and_open(|_| {}).await.unwrap();
            assert_eq!(pm.cover_presence(), CoverPresence::Absent, "{record:?}");

            pm.start(&test_config()).await.unwrap();
            assert_eq!(
                (pm.lockdown_enabled(), pm.cover_presence()),
                (true, CoverPresence::Live),
                "{record:?}: the next connection blocks"
            );
            pm.disconnect_and_open(|_| {}).await.unwrap();
        }
    });
}

#[skuld::test]
fn an_unexpected_session_death_releases_the_cover_after_the_session() {
    // The release is a consequence of the target moving to `Off`, and it must follow the session
    // teardown it covered, not precede it.
    rt().block_on(async {
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        pm.start(&test_config()).await.unwrap();
        target_records::save(
            dir.path(),
            &Target::Connected {
                source: SessionSource::Explicit(Box::new(test_config())),
            },
            None,
        )
        .unwrap();

        st.events.lock().unwrap().clear();
        proxy_state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert_eq!(
            target::load(dir.path()),
            Target::Off,
            "an unexpected death must move the target off"
        );
        assert_eq!(
            *st.events.lock().unwrap(),
            ["routes", "bypass", "release"],
            "the standing cover must be released after the session it covered, not before"
        );
    });
}

#[skuld::test]
fn a_user_stop_whose_release_does_not_confirm_keeps_the_escape() {
    // The Unblock item follows `CoverPresence`, the measured OS fact.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        pm.start(&test_config()).await.unwrap();

        st.fail_release.store(true, Ordering::SeqCst);
        st.fail_lockdown_disengage_on_drop.store(true, Ordering::SeqCst);
        assert_eq!(pm.disconnect_and_open(|_| {}).await, Err(vec![Leftover::Cover]));

        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "the confirmable release path must be tried"
        );
        assert_eq!(
            pm.cover_presence(),
            tun_engine::routing::CoverPresence::Live,
            "an unconfirmed release must leave the measured cover reading engaged"
        );
        assert!(pm.lockdown_enabled());
    });
}

#[skuld::test]
fn a_crashed_session_whose_release_does_not_confirm_keeps_the_escape() {
    // Same proof as above, over `check_health`'s teardown of a dead session,
    // asserted against `CoverPresence` for the same reason.
    rt().block_on(async {
        let proxy = MockProxy::new();
        let proxy_state = proxy.state_handle();
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(proxy, routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        pm.start(&test_config()).await.unwrap();

        st.fail_release.store(true, Ordering::SeqCst);
        st.fail_lockdown_disengage_on_drop.store(true, Ordering::SeqCst);
        proxy_state.crashed.store(true, Ordering::SeqCst);
        let event = pm.check_health().expect("crashed task must report GaveUp");
        pm.stop_with(event).await.unwrap();

        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "the confirmable release path must be tried"
        );
        assert_eq!(
            pm.cover_presence(),
            tun_engine::routing::CoverPresence::Live,
            "an unconfirmed release during health-check teardown must leave the measured cover reading engaged"
        );
        assert!(pm.lockdown_enabled());
    });
}

#[skuld::test]
fn turning_lockdown_off_mid_session_clears_a_stale_adopted_claim() {
    // A claim carried in from startup recovery (or from this session's own adoption) must not keep
    // overriding an explicit off the user just persisted mid-session, or the toggle springs back to
    // "on" and a second Unblock click reports success while changing nothing observable.
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);
        pm.start(&test_config()).await.unwrap();

        pm.turn_lockdown_off().expect("a running session must not error");
        assert!(
            !lockdown_state::load_intent(dir.path()).reads_armed(),
            "the intent must be recorded off"
        );
        assert!(
            !pm.lockdown_enabled(),
            "a stale adopted claim must not keep the tray reporting armed over a recorded off"
        );

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn lockdown_reads_honor_an_out_of_process_off_over_a_stale_claim() {
    // `hole bridge unlock` (cutover::unlock) writes `enabled: false`
    // straight into the running bridge's bridge-lockdown.json — it never goes
    // through `turn_lockdown_off`, so the run still knows `SeenOn`.
    // Simulated here the same way: writing the state file directly, not via
    // any ProxyManager setter.
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
    pm.set_known_lockdown(KnownLockdown::SeenOn);

    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), false, None).unwrap();

    assert!(
        !pm.lockdown_enabled(),
        "an explicitly recorded off must win over a stale adopted claim"
    );
    assert!(
        !pm.standing_cover_expected(),
        "and the next start must not re-engage the standing cover"
    );
}

#[skuld::test]
fn an_out_of_process_unlock_prevents_the_next_start_from_re_engaging_the_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        pm.set_known_lockdown(KnownLockdown::SeenOn);

        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), false, None).unwrap();

        pm.start(&test_config()).await.unwrap();
        assert_eq!(
            st.lockdown_engage_calls.load(Ordering::SeqCst),
            0,
            "a fixed re-read must not re-arm the cover the user just escaped"
        );
        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}

#[skuld::test]
fn promote_adopted_claim_does_not_clobber_a_recorded_off() {
    // Simulates the out-of-process race window between start_inner's
    // `standing_cover_expected()` snapshot and this call: `hole bridge
    // unlock` records Off directly in bridge-lockdown.json, the same
    // `lockdown_state::set_enabled` call `cutover::unlock` makes on the
    // running bridge's state_dir, bypassing every in-process setter.
    let dir = tempfile::tempdir().unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), false, None).unwrap();

    promote_adopted_claim(&CoverLock::acquire(dir.path()), None);

    assert_eq!(
        lockdown_state::load_intent(dir.path()),
        lockdown_state::Intent::Off,
        "a cover this start just installed must not overwrite an explicitly recorded off"
    );
}

#[skuld::test]
fn promote_adopted_claim_arms_an_unset_intent() {
    let unset = tempfile::tempdir().unwrap();
    promote_adopted_claim(&CoverLock::acquire(unset.path()), None);
    assert_eq!(lockdown_state::load_intent(unset.path()), lockdown_state::Intent::On);
}

#[skuld::test]
fn promote_adopted_claim_leaves_an_unreadable_intent_as_it_is() {
    // A newer schema may hold the user's `Off`; the promotion must not turn it into `On`.
    let unreadable = tempfile::tempdir().unwrap();
    let path = unreadable.path().join(lockdown_state::STATE_FILE_NAME);
    let bytes: &[u8] = br#"{"version":2,"enabled":false}"#;
    std::fs::write(&path, bytes).unwrap();

    promote_adopted_claim(&CoverLock::acquire(unreadable.path()), None);

    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        lockdown_state::load_intent(unreadable.path()),
        lockdown_state::Intent::Unreadable
    );
}

// Start-diagnostic redaction ==========================================================================================

/// `ProxyStartedDiag` is the richest Hole-authored line on the start path.
/// Its shape is the guarantee: there is no field an address can occupy.
#[skuld::test]
fn proxy_start_diag_carries_no_address() {
    use hole_common::logging::redact_arm::token_for;

    const ENTRY_ID: &str = "8f2a1c04-0000-0000-0000-000000000000";
    const HOSTNAME: &str = "vpn.example.invalid";
    const ADDR: &str = "203.0.113.7";
    let ip: std::net::IpAddr = ADDR.parse().expect("literal");

    let diag = super::ProxyStartedDiag {
        server: token_for(ENTRY_ID),
        server_kind: hole_common::logging::redact_arm::server_kind(HOSTNAME),
        server_family: Some(hole_common::logging::redact_arm::ip_family(ip)),
        server_scope: Some(hole_common::logging::redact_arm::ip_scope(ip)),
        server_port: 8388,
        local_port: 4073,
        tunnel_mode: "full",
        udp_proxy_available: true,
        ipv6_bypass_available: false,
    };
    let rendered = dump::dump!(&diag).to_string();
    assert!(rendered.contains(&token_for(ENTRY_ID)), "{rendered}");
    assert!(!rendered.contains(HOSTNAME), "{rendered}");
    assert!(!rendered.contains(ADDR), "{rendered}");
    assert!(rendered.contains("global"), "the scope must survive: {rendered}");
    assert!(rendered.contains("domain"), "the kind must survive: {rendered}");
}

/// The `routed_families()` value a completed install reports must reach
/// `Dns::apply` unchanged. Both ends are covered in isolation —
/// `routed_families` by `routed_families_reports_only_the_splits_that_landed`
/// in tun-engine, `apply`'s use of the value by the per-platform DNS tests —
/// but nothing proved the wire between them. An install over a TUN without
/// IPv6 routes IPv4 alone, so the value arriving as
/// `{v4: true, v6: false}` is the whole claim.
#[skuld::test]
fn the_installed_routed_families_reach_dns_apply() {
    rt().block_on(async {
        let upstream = crate::test_support::socks5_dns_upstream::Socks5DnsUpstream::bind()
            .await
            .unwrap();
        let dns = crate::test_support::mock_dns::MockDns::new();
        let dns_state = dns.state_handle();

        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf()).without_tun_ipv6();
        let (mut pm, _dir) = new_manager_with_dns(MockProxy::new(), routing, dns, dir);

        let mut config = test_config();
        config.local_port = upstream.port();
        config.dns.enabled = true;
        config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
        config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

        pm.start(&config).await.unwrap();

        let dns_calls = dns_state.calls();
        assert_eq!(dns_calls.len(), 1, "Dns::apply must be called exactly once");
        assert_eq!(
            dns_calls[0].routed,
            RoutedFamilies { v4: true, v6: false },
            "Dns::apply must receive the families the install actually landed, not a default"
        );
    });
}

// Explicit disarm =====================================================================================================

/// `cover_step` holds on every unknown, which is right for a steady-state
/// reconciler with no information — but a user Disconnect is an explicit
/// disarm and must lean the other way. Keying teardown on `cover_step` alone
/// would let an `Unreachable` probe produce `Hold`, which disarms the guard and
/// leaves the filters installed with nothing left to own them.
#[skuld::test]
fn a_user_disconnect_with_an_unreachable_probe_releases_the_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let st = routing.state();
        let mut pm = new_manager_with_lockdown(MockProxy::new(), routing, true);
        pm.start(&test_config()).await.unwrap();
        *st.cover_presence.lock().unwrap() = CoverPresence::Unreachable;

        pm.disconnect_and_open(|_| {}).await.unwrap();

        assert_eq!(
            st.release_all_calls.load(Ordering::SeqCst),
            1,
            "a user disconnect whose probe could not reach the firewall must still release: \
             disarming there strands the filters with no owner"
        );
    });
}
