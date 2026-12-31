use super::*;
use crate::own_group::own_group_tests::{group_taken, programs_named};
use crate::proxy::{Proxy, ProxyError, RunningProxy, TrafficCounters, TrafficTotals};
use crate::proxy_manager::ProxyManager;
use crate::proxy_manager::ProxyState;
use crate::socket::LocalStream;
use crate::test_support::socket_path::test_socket_path;
use bytes::Bytes;
use hole_common::config::ServerEntry;
use hole_common::protocol::{ConnectionState, DiagnosticsResponse, MetricsResponse, ProxyConfig};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Weak;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tun_engine::gateway::{GatewayInfo, NextHop, RouteHop, ServerRoute, Upstream};
use tun_engine::routing::failclosed::{lockdown_state, CoverKind, CoverLock, ReleaseError};
use tun_engine::routing::{
    self as routing, state as route_state, InstallResult, InstalledRoutes, RoutedFamilies, RoutesInstalled, Routing,
};
use tun_engine::{RoutingError, TunIdentity};

// MockProxy ===========================================================================================================

/// Cumulative traffic counters shared between `MockProxy` and the
/// `MockRunning` handles it issues. Tests clone the `Arc` out before
/// handing the mock to `ProxyManager::new` and `fetch_add` to simulate
/// tunnel traffic. Zeroed on every successful `start`, mirroring the
/// fresh `FlowStat` a new shadowsocks `Server` creates.
#[derive(Default)]
struct MockTraffic {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

struct MockProxy {
    fail_start: AtomicBool,
    /// If `Some(n)`, `start` succeeds for its first `n` calls and fails
    /// (with `fail_message`) on every call after — independent of
    /// `fail_start`, which fails from the very first call. Lets a test
    /// drive a `reload` whose *initial* start succeeded but whose
    /// stop+start slow-path retry fails.
    fail_from_call: Option<u32>,
    start_calls: AtomicU32,
    traffic: Arc<MockTraffic>,
    /// If Some, `start` awaits this gate before returning. Used to
    /// simulate a slow start so tests can race `POST /v1/cancel` against
    /// an in-flight `POST /v1/start`.
    start_gate: Option<Arc<tokio::sync::Notify>>,
    /// If Some, `start` fires this sender on entry — before awaiting
    /// `start_gate`. Lets tests park until the proxy is *known* to be
    /// inside `start()` instead of sleeping a guess-duration. One-shot
    /// per MockProxy (subsequent entries do nothing); the test pattern
    /// is "spawn task A; await entered; act on the parked state."
    start_entered: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    /// Message for the `fail_start` error. A plugin-chain failure can embed
    /// the resolved server address (garter formats `remote_host` into its
    /// chain errors), and that string reaches a GUI toast.
    fail_message: String,
    /// `RunningProxy::stop` fails with a cause only `source()` carries.
    fail_stop: Arc<AtomicBool>,
    /// `RunningProxy::is_alive` reports a dead session.
    crashed: Arc<AtomicBool>,
    /// The next `start` panics.
    panic_next_start: AtomicBool,
    /// If Some, every `RunningProxy::stop` is held on it.
    held_stop: Option<Arc<HeldStop>>,
}

/// An awaited `RunningProxy::stop`, held by the test. A dropped `MockRunning` touches none of it.
#[derive(Default)]
struct HeldStop {
    entered: tokio::sync::Notify,
    gate: tokio::sync::Notify,
    finished: AtomicBool,
}

impl MockProxy {
    fn new() -> Self {
        Self {
            fail_start: AtomicBool::new(false),
            fail_from_call: None,
            start_calls: AtomicU32::new(0),
            traffic: Arc::new(MockTraffic::default()),
            start_gate: None,
            start_entered: std::sync::Mutex::new(None),
            fail_message: "mock failure".to_string(),
            fail_stop: Arc::new(AtomicBool::new(false)),
            crashed: Arc::new(AtomicBool::new(false)),
            panic_next_start: AtomicBool::new(false),
            held_stop: None,
        }
    }

    fn failing() -> Self {
        Self {
            fail_start: AtomicBool::new(true),
            ..Self::new()
        }
    }

    fn failing_with(message: &str) -> Self {
        Self {
            fail_start: AtomicBool::new(true),
            fail_message: message.to_string(),
            ..Self::new()
        }
    }

    /// Succeeds on the first `start` call, fails every one after — for a
    /// test driving a `reload` whose initial start must succeed and whose
    /// slow-path retry must fail.
    fn failing_from_second_start(message: &str) -> Self {
        Self {
            fail_from_call: Some(1),
            fail_message: message.to_string(),
            ..Self::new()
        }
    }

    fn gated(gate: Arc<tokio::sync::Notify>) -> Self {
        Self {
            start_gate: Some(gate),
            ..Self::new()
        }
    }

    fn with_entered_signal(mut self, tx: oneshot::Sender<()>) -> Self {
        self.start_entered = std::sync::Mutex::new(Some(tx));
        self
    }
}

impl Proxy for MockProxy {
    type Running = MockRunning;

    async fn start(&self, _config: shadowsocks_service::config::Config) -> Result<MockRunning, ProxyError> {
        // Fire the entered signal BEFORE awaiting the gate so the test
        // can sequence subsequent operations on the parked state.
        if let Some(tx) = self.start_entered.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(gate) = self.start_gate.as_ref() {
            gate.notified().await;
        }
        assert!(!self.panic_next_start.swap(false, Ordering::SeqCst), "a mock panic");
        let call_index = self.start_calls.fetch_add(1, Ordering::SeqCst);
        let fails_this_call =
            self.fail_start.load(Ordering::SeqCst) || self.fail_from_call.is_some_and(|n| call_index >= n);
        if fails_this_call {
            return Err(ProxyError::Runtime(io::Error::other(self.fail_message.clone())));
        }
        // Fresh session ⇒ fresh counters (production: a new Server
        // creates a new FlowStat).
        self.traffic.bytes_in.store(0, Ordering::SeqCst);
        self.traffic.bytes_out.store(0, Ordering::SeqCst);
        let handle = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            Ok(())
        });
        Ok(MockRunning {
            handle: Some(handle),
            traffic: Arc::clone(&self.traffic),
            fail_stop: Arc::clone(&self.fail_stop),
            crashed: Arc::clone(&self.crashed),
            held_stop: self.held_stop.clone(),
        })
    }
}

struct MockRunning {
    handle: Option<JoinHandle<io::Result<()>>>,
    traffic: Arc<MockTraffic>,
    fail_stop: Arc<AtomicBool>,
    crashed: Arc<AtomicBool>,
    held_stop: Option<Arc<HeldStop>>,
}

impl RunningProxy for MockRunning {
    fn is_alive(&self) -> bool {
        !self.crashed.load(Ordering::SeqCst) && self.handle.as_ref().is_some_and(|h| !h.is_finished())
    }
    async fn stop(mut self) -> Result<(), ProxyError> {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
        if let Some(held) = &self.held_stop {
            held.entered.notify_one();
            held.gate.notified().await;
            held.finished.store(true, Ordering::SeqCst);
        }
        if self.fail_stop.load(Ordering::SeqCst) {
            return Err(ProxyError::Runtime(crate::test_support::io_error_hiding(
                crate::test_support::MOCK_ROOT_CAUSE,
            )));
        }
        Ok(())
    }
    fn traffic_counters(&self) -> Arc<dyn TrafficCounters> {
        self.traffic.clone()
    }
}

impl TrafficCounters for MockTraffic {
    fn totals(&self) -> TrafficTotals {
        TrafficTotals {
            bytes_in: self.bytes_in.load(Ordering::SeqCst),
            bytes_out: self.bytes_out.load(Ordering::SeqCst),
        }
    }
}

impl Drop for MockRunning {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

// MockRouting =========================================================================================================

type Admissions = Arc<std::sync::Mutex<Vec<Option<tun_engine::routing::failclosed::OwnPrograms>>>>;

struct MockRouting {
    state_dir: PathBuf,
    /// Fails BOTH `default_gateway` (server-scoped) and `has_default_route`
    /// (diagnostics) — "the gateway is unavailable" as a caller-independent
    /// fact about the mocked host.
    fail_gateway: Arc<AtomicBool>,
    /// Fails ONLY `default_gateway` (server-scoped), leaving `upstream`
    /// (diagnostics) succeeding — proves the diagnostics poll does not go
    /// through the server-scoped path (`the_diagnostics_probe_does_not_take_a_server`).
    fail_server_gateway_only: AtomicBool,
    /// Number of `release_all_covers` calls, so a test can assert the
    /// unconditional escape fired exactly once (or not at all). `Arc`-shared
    /// (mirroring `MockProxy::traffic`) so a test can clone it out BEFORE
    /// `routing` moves into the `ProxyManager`.
    release_all_calls: Arc<AtomicU32>,
    /// `release_all_covers` fails with `mock_gateway_failure()` when set: the
    /// one `RoutingError` whose cause only `source()` carries.
    fail_release: Arc<AtomicBool>,
    /// Hole's own programs as each `admit_own_traffic` call was told of them.
    admissions: Admissions,
    /// What the next `admit_own_traffic` calls fail with, the last entry first. Empty: the call succeeds.
    admission_failures: std::sync::Mutex<Vec<RoutingError>>,
    /// The next `admit_own_traffic` says that it began, and ends once the test sends or drops its sender.
    held_admission: std::sync::Mutex<Option<(oneshot::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    /// What `lockdown_cover_presence` reports — a test's stand-in for the OS
    /// probe. Defaults to `Absent`.
    cover_presence: std::sync::Mutex<tun_engine::routing::CoverPresence>,
    /// The state dir of the cover lock `release_all_covers` was handed: the Unblock releases under the lock of its
    /// own state dir.
    released_under: Arc<std::sync::Mutex<Option<PathBuf>>>,
    /// Set once a standing cover this routing installed is gone: its guard was released, or dropped while armed.
    standing_cover_gone: Arc<AtomicBool>,
    /// The machine's own default routes, as `upstream` reads them.
    own_default_routes: Arc<std::sync::Mutex<Upstream>>,
}

/// A default route of the machine's own.
fn mock_default_route() -> RouteHop {
    RouteHop {
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        interface_index: 1,
        #[cfg(target_os = "windows")]
        interface_luid: 1 << 24,
        interface_alias: "MockEthernet".into(),
    }
}

impl MockRouting {
    fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            fail_gateway: Arc::new(AtomicBool::new(false)),
            fail_server_gateway_only: AtomicBool::new(false),
            release_all_calls: Arc::new(AtomicU32::new(0)),
            fail_release: Arc::new(AtomicBool::new(false)),
            admissions: Arc::default(),
            admission_failures: std::sync::Mutex::new(Vec::new()),
            held_admission: std::sync::Mutex::new(None),
            cover_presence: std::sync::Mutex::new(tun_engine::routing::CoverPresence::Absent),
            released_under: Arc::new(std::sync::Mutex::new(None)),
            standing_cover_gone: Arc::new(AtomicBool::new(false)),
            own_default_routes: Arc::new(std::sync::Mutex::new(Upstream {
                ipv4: Some(mock_default_route()),
                ipv6: None,
            })),
        }
    }

    /// Builder: report `presence` from `lockdown_cover_presence` instead of
    /// the default `Absent`.
    fn with_cover_presence(self, presence: tun_engine::routing::CoverPresence) -> Self {
        *self.cover_presence.lock().unwrap() = presence;
        self
    }

    fn failing_gateway(state_dir: PathBuf) -> Self {
        Self {
            fail_gateway: Arc::new(AtomicBool::new(true)),
            ..Self::new(state_dir)
        }
    }

    fn failing_server_gateway_only(state_dir: PathBuf) -> Self {
        Self {
            fail_server_gateway_only: AtomicBool::new(true),
            ..Self::new(state_dir)
        }
    }
}

impl Routing for MockRouting {
    type Splits = MockRoutes;
    type Bypass = ();

    fn install(
        &self,
        tun: &Weak<TunIdentity>,
        server_ip: IpAddr,
        server_route: &ServerRoute,
    ) -> InstallResult<MockRoutes, ()> {
        let route = server_route.route();
        // Match SystemRouting ordering: write the state file BEFORE
        // any mutation, so tests that assert on `bridge-routes.json`
        // see the same write-then-clear lifecycle as production.
        let persisted = route_state::RouteState {
            tun_name: tun.upgrade().expect("the TUN is open").alias().to_owned(),
            server_ip,
            interface_name: route.interface_name.clone(),
            original_gateway: route.gateway_ip(),
            route_form: route.next_hop.into(),
            installed: routing::planned_routes(server_ip, server_route),
            stale: Vec::new(),
        };
        route_state::write(&route_state::file(&self.state_dir), &persisted, None)
            .map_err(|e| RoutingError::RouteSetup(format!("mock persist failed: {e}")))?;
        Ok(InstalledRoutes {
            splits: MockRoutes {
                state_dir: self.state_dir.clone(),
            },
            bypass: Some(()),
        })
    }

    fn default_gateway(&self, _dest: IpAddr) -> Result<ServerRoute, RoutingError> {
        if self.fail_server_gateway_only.load(Ordering::SeqCst) || self.fail_gateway.load(Ordering::SeqCst) {
            return Err(crate::test_support::mock_gateway_failure());
        }
        Ok(ServerRoute::NeedsBypass(GatewayInfo {
            next_hop: NextHop::Via(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            interface_name: "MockEthernet".into(),
            interface_index: 1,
            #[cfg(target_os = "windows")]
            interface_luid: 1 << 24,
            ipv4_available: true,
            ipv6_available: false,
        }))
    }

    fn default_interfaces(&self) -> tun_engine::gateway::DefaultInterfaces {
        tun_engine::gateway::DefaultInterfaces {
            ipv4: Ok(Some(1)),
            ipv6: Ok(None),
        }
    }

    /// Deliberately ignores `fail_server_gateway_only` — that flag configures
    /// the SERVER-SCOPED mock failure `default_gateway` returns, and this is
    /// the destination-independent diagnostics probe. If diagnostics routed
    /// through the server-scoped mock instead,
    /// `the_diagnostics_probe_does_not_take_a_server` would catch it.
    fn upstream(&self) -> Result<Upstream, RoutingError> {
        unreachable!("the product does not read it yet")
    }

    fn has_default_route(&self) -> Result<bool, RoutingError> {
        if self.fail_gateway.load(Ordering::SeqCst) {
            return Err(crate::test_support::mock_gateway_failure());
        }
        let own = self.own_default_routes.lock().unwrap();
        Ok(own.ipv4.is_some() || own.ipv6.is_some())
    }

    fn enters_tun(&self, _dest: IpAddr) -> Result<bool, RoutingError> {
        unreachable!("the product does not read it yet")
    }

    type Cover = MockCover;

    fn install_failclosed_cover(
        &self,
        lock: &tun_engine::routing::failclosed::CoverLock,
        _server_ip: IpAddr,
        _resolver_ip: Option<IpAddr>,
    ) -> Result<MockCover, RoutingError> {
        Ok(MockCover {
            gone: None,
            stamp: lock.stamp_install(CoverKind::Transient),
        })
    }

    fn install_lockdown(
        &self,
        lock: &tun_engine::routing::failclosed::CoverLock,
        _server_ip: IpAddr,
        _tun: &TunIdentity,
        _own: Option<&tun_engine::routing::failclosed::OwnPrograms>,
    ) -> Result<MockCover, RoutingError> {
        Ok(MockCover {
            stamp: lock.stamp_install(CoverKind::Lockdown),
            gone: Some(Arc::clone(&self.standing_cover_gone)),
        })
    }

    fn admit_own_traffic(
        &self,
        _lock: &tun_engine::routing::failclosed::CoverLock,
        own: Option<&tun_engine::routing::failclosed::OwnPrograms>,
    ) -> Result<(), RoutingError> {
        let held = self.held_admission.lock().unwrap().take();
        if let Some((begun, end)) = held {
            let _ = begun.send(());
            let _ = end.recv();
        }
        self.admissions.lock().unwrap().push(own.cloned());
        self.admission_failures.lock().unwrap().pop().map_or(Ok(()), Err)
    }

    fn lock_covers(&self) -> tun_engine::routing::failclosed::CoverLock {
        tun_engine::routing::failclosed::CoverLock::acquire(self.state_dir())
    }

    fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn owner(&self) -> Option<(u32, u32)> {
        None
    }

    fn release_all_covers(&self, lock: &tun_engine::routing::failclosed::CoverLock) -> Result<(), ReleaseError> {
        self.release_all_calls.fetch_add(1, Ordering::SeqCst);
        *self.released_under.lock().unwrap() = Some(lock.state_dir().to_path_buf());
        if self.fail_release.load(Ordering::SeqCst) {
            return Err(ReleaseError {
                failed: vec![CoverKind::Transient, CoverKind::Lockdown],
                cause: crate::test_support::mock_gateway_failure(),
            });
        }
        Ok(())
    }

    fn lockdown_cover_presence(&self) -> tun_engine::routing::CoverPresence {
        *self.cover_presence.lock().unwrap()
    }
}

struct MockCover {
    /// [`MockRouting::standing_cover_gone`], until the guard is disarmed.
    gone: Option<Arc<AtomicBool>>,
    stamp: tun_engine::routing::failclosed::InstallStamp,
}

impl Drop for MockCover {
    fn drop(&mut self) {
        if let Some(gone) = &self.gone {
            gone.store(true, Ordering::SeqCst);
        }
    }
}

impl tun_engine::routing::CoverGuard for MockCover {
    fn disarm(mut self) {
        self.gone = None;
    }
    fn release(self, _lock: &tun_engine::routing::failclosed::CoverLock) {}
    fn stamp(&self) -> tun_engine::routing::failclosed::InstallStamp {
        self.stamp
    }
}

struct MockRoutes {
    state_dir: PathBuf,
}

impl Drop for MockRoutes {
    fn drop(&mut self) {
        let _ = route_state::remove(&route_state::file(&self.state_dir));
    }
}

impl RoutesInstalled for MockRoutes {
    // `install` above always persists the full `planned_routes`
    // set — this module's mock never simulates a partial install — so the
    // families routed are always both.
    fn routed_families(&self) -> RoutedFamilies {
        RoutedFamilies { v4: true, v6: true }
    }
}

// Helpers =============================================================================================================

use crate::test_support::rt;
use crate::test_support::target_records;

/// Build a mock proxy manager backed by a throw-away state dir. Uses
/// `tempfile::tempdir().keep()` so the directory is created but its
/// auto-cleanup Drop is suppressed — the directory lives until the
/// process exits, which is fine for unit tests.
fn mock_proxy() -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    mock_proxy_in(tempfile::tempdir().unwrap().keep())
}

/// `mock_proxy` over a state dir the test chooses: the routing owns it, and every handler reads it from there.
fn mock_proxy_in(state_dir: PathBuf) -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    Arc::new(Mutex::new(ProxyManager::new(
        MockProxy::new(),
        MockRouting::new(state_dir),
        OwnGroup::unneeded(),
    )))
}

/// `mock_proxy` variant whose mock routing reports
/// `presence` from `lockdown_cover_presence` — a test's stand-in for the OS
/// probe, independent of whether any session is running.
fn mock_proxy_with_cover_presence(
    presence: tun_engine::routing::CoverPresence,
) -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(state_dir).with_cover_presence(presence);
    let pm = ProxyManager::new(MockProxy::new(), routing, OwnGroup::unneeded());
    Arc::new(Mutex::new(pm))
}

/// `mock_proxy` variant that also hands back the mock
/// routing's `release_all_calls` / `fail_release` handles (cloned out BEFORE
/// `routing` moves into the manager, mirroring `mock_proxy_with_traffic`), so
/// a test can assert the escape fired and drive a failure. Presence defaults
/// to `Live`.
#[allow(clippy::type_complexity)]
fn mock_proxy_with_release_state() -> (
    Arc<Mutex<ProxyManager<MockProxy, MockRouting>>>,
    Arc<AtomicU32>,
    Arc<AtomicBool>,
    PathBuf,
) {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(state_dir.clone()).with_cover_presence(tun_engine::routing::CoverPresence::Live);
    let release_all_calls = Arc::clone(&routing.release_all_calls);
    let fail_release = Arc::clone(&routing.fail_release);
    let pm = ProxyManager::new(MockProxy::new(), routing, OwnGroup::unneeded());
    (Arc::new(Mutex::new(pm)), release_all_calls, fail_release, state_dir)
}

/// `mock_proxy` variant that also hands back the mock's traffic counters
/// so tests can simulate tunnel bytes.
fn mock_proxy_with_traffic() -> (Arc<Mutex<ProxyManager<MockProxy, MockRouting>>>, Arc<MockTraffic>) {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(state_dir);
    let mock = MockProxy::new();
    let traffic = Arc::clone(&mock.traffic);
    (
        Arc::new(Mutex::new(ProxyManager::new(mock, routing, OwnGroup::unneeded()))),
        traffic,
    )
}

fn failing_proxy() -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(state_dir);
    Arc::new(Mutex::new(ProxyManager::new(
        MockProxy::failing(),
        routing,
        OwnGroup::unneeded(),
    )))
}

fn gateway_failing_proxy() -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::failing_gateway(state_dir);
    Arc::new(Mutex::new(ProxyManager::new(
        MockProxy::new(),
        routing,
        OwnGroup::unneeded(),
    )))
}

/// Only the SERVER-SCOPED `default_gateway` fails; `has_default_route`
/// (diagnostics) still succeeds.
fn server_gateway_failing_proxy() -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::failing_server_gateway_only(state_dir);
    Arc::new(Mutex::new(ProxyManager::new(
        MockProxy::new(),
        routing,
        OwnGroup::unneeded(),
    )))
}

fn gated_proxy(
    gate: Arc<tokio::sync::Notify>,
    entered: oneshot::Sender<()>,
) -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(state_dir);
    let mock = MockProxy::gated(gate).with_entered_signal(entered);
    Arc::new(Mutex::new(ProxyManager::new(mock, routing, OwnGroup::unneeded())))
}

fn sample_config() -> ProxyConfig {
    ProxyConfig {
        server: ServerEntry {
            id: "test-id".to_string(),
            name: "Test".to_string(),
            server: "127.0.0.1".into(),
            server_port: 8388,
            method: "aes-256-gcm".to_string(),
            password: "pw".to_string().into(),
            plugin: None,
            plugin_opts: None,
            validation: None,
        },
        local_port: 4073,
        tunnel_mode: hole_common::protocol::TunnelMode::Full,
        filters: Vec::new(),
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

/// Test HTTP client that enforces the tower::Service `ready()` contract.
struct TestClient {
    sender: http1::SendRequest<Full<Bytes>>,
    _conn: tokio::task::JoinHandle<()>,
}

impl TestClient {
    /// Connect to a test IPC server and perform HTTP/1.1 handshake.
    async fn connect(path: &Path) -> Self {
        let stream = LocalStream::connect(path).await.unwrap();
        let io = TokioIo::new(stream);
        let (sender, conn) = http1::handshake(io).await.unwrap();
        let _conn = tokio::spawn(async move {
            let _ = conn.await;
        });
        Self { sender, _conn }
    }

    async fn send(&mut self, req: http::Request<Full<Bytes>>) -> http::Response<hyper::body::Incoming> {
        self.sender.ready().await.unwrap();
        #[allow(clippy::disallowed_methods)] // ready() called above
        self.sender.send_request(req).await.unwrap()
    }
}

async fn get_status(client: &mut TestClient) -> StatusResponse {
    let req = http::Request::builder()
        .method("GET")
        .uri(ROUTE_STATUS)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.send(req).await;
    assert_eq!(resp.status(), 200);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

/// Consume the response body and return the status code (required before next request on keep-alive).
async fn consume(resp: http::Response<hyper::body::Incoming>) -> u16 {
    let status = resp.status().as_u16();
    let _ = resp.into_body().collect().await;
    status
}

/// `X-Hole-Attempt-Id`: the per-attempt idempotency key the GUI mints and sends
/// on both Start and Cancel; the bridge scopes start-cancellation to it.
const ATTEMPT_ID_HEADER: &str = "x-hole-attempt-id";

async fn post_start(
    client: &mut TestClient,
    config: &ProxyConfig,
    attempt_id: &str,
) -> http::Response<hyper::body::Incoming> {
    let body_bytes = serde_json::to_vec(config).unwrap();
    let req = http::Request::builder()
        .method("POST")
        .uri(ROUTE_START)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header(ATTEMPT_ID_HEADER, attempt_id)
        .body(Full::new(Bytes::from(body_bytes)))
        .unwrap();
    client.send(req).await
}

async fn post_stop(client: &mut TestClient) -> http::Response<hyper::body::Incoming> {
    let req = http::Request::builder()
        .method("POST")
        .uri(ROUTE_STOP)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    client.send(req).await
}

async fn post_cancel(client: &mut TestClient, attempt_id: &str) -> http::Response<hyper::body::Incoming> {
    let req = http::Request::builder()
        .method("POST")
        .uri(ROUTE_CANCEL)
        .header("host", "localhost")
        .header(ATTEMPT_ID_HEADER, attempt_id)
        .body(Full::new(Bytes::new()))
        .unwrap();
    client.send(req).await
}

async fn post_lockdown(client: &mut TestClient, enabled: bool) -> http::Response<hyper::body::Incoming> {
    let body = serde_json::to_vec(&hole_common::protocol::LockdownRequest { enabled }).unwrap();
    let req = http::Request::builder()
        .method("POST")
        .uri(ROUTE_LOCKDOWN)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    client.send(req).await
}

async fn post_unblock(client: &mut TestClient) -> http::Response<hyper::body::Incoming> {
    let req = http::Request::builder()
        .method("POST")
        .uri(ROUTE_UNBLOCK)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    client.send(req).await
}

/// The body of an Unblock that supersedes no request.
fn naming_none() -> Result<Json<UnblockRequest>, JsonRejection> {
    Ok(Json(UnblockRequest::default()))
}

async fn post_refresh_access(client: &mut TestClient) -> http::Response<hyper::body::Incoming> {
    let req = http::Request::builder()
        .method("POST")
        .uri(hole_common::protocol::ROUTE_REFRESH_ACCESS)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    client.send(req).await
}

async fn post_reload(client: &mut TestClient, config: &ProxyConfig) -> http::Response<hyper::body::Incoming> {
    let body_bytes = serde_json::to_vec(config).unwrap();
    let req = http::Request::builder()
        .method("POST")
        .uri(ROUTE_RELOAD)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body_bytes)))
        .unwrap();
    client.send(req).await
}

/// The version of the bridges these tests update; older than the 0.7.2 that `RELEASED_SHA256SUMS` lists.
const OWN_VERSION: &str = "0.7.1";

/// The name a release gives this platform's update archive, with `version` in the version's place, a version or not.
fn archive_name(version: &str) -> String {
    let host = PlatformKind::HOST.expect("the bridge is tested on a released platform");
    UpdateAsset::new(semver::Version::new(0, 0, 0), host)
        .to_string()
        .replace("0.0.0", version)
}

/// The status and the message of an update that ended without a cutover.
fn failure(ended: Result<Json<EmptyResponse>, UpdateApplyError>) -> (StatusCode, String) {
    match ended {
        Err(UpdateApplyError::Failed((status, Json(ErrorResponse { message })))) => (status, message),
        other => panic!("{other:?}"),
    }
}

async fn post_update_apply(
    client: &mut TestClient,
    payload_path: &str,
    consent: bool,
) -> http::Response<hyper::body::Incoming> {
    // The manifest and signature are placeholders: the consent (403) and single-occupancy (409) gates fire before
    // re-verification. The name must be an installable one, since it is checked before consent.
    let name = archive_name("0.7.2");
    post_update_apply_full(client, payload_path, consent, "sums", "sig", &name, None).await
}

async fn post_update_apply_full(
    client: &mut TestClient,
    payload_path: &str,
    consent: bool,
    sha256sums: &str,
    sha256sums_minisig: &str,
    asset_name: &str,
    app_dest: Option<&str>,
) -> http::Response<hyper::body::Incoming> {
    let body = serde_json::to_vec(&hole_common::protocol::UpdateApplyRequest {
        payload_path: payload_path.into(),
        target_version: "0.3.0".into(),
        consent,
        sha256sums: sha256sums.into(),
        sha256sums_minisig: sha256sums_minisig.into(),
        asset_name: asset_name.into(),
        app_dest: app_dest.map(|s| s.to_string()),
    })
    .unwrap();
    let req = http::Request::builder()
        .method("POST")
        .uri(hole_common::protocol::ROUTE_UPDATE_APPLY)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    client.send(req).await
}

// Tests ===============================================================================================================

#[skuld::test]
fn server_accepts_connection() {
    rt().block_on(async {
        let path = test_socket_path("accept");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let stream = LocalStream::connect(&path).await.unwrap();
        drop(stream);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn run_until_returns_only_after_every_connection_has_released_the_proxy() {
    // The service drops the proxy manager as the last handle in a teardown
    // phase of its own. That only holds if no connection task still holds a
    // router clone when the server stops.
    rt().block_on(async {
        let path = test_socket_path("run-until");
        let proxy = mock_proxy();
        let observer = Arc::clone(&proxy);
        let server = IpcServer::bind(&path, proxy, "test", lifecycle()).unwrap();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let run = tokio::spawn(async move {
            server
                .run_until(
                    async {
                        let _ = stop_rx.await;
                    },
                    |_| {},
                )
                .await
        });

        // A live keep-alive connection: its handler task exists when the stop lands.
        let mut client = TestClient::connect(&path).await;
        get_status(&mut client).await;

        stop_tx.send(()).unwrap();
        run.await.unwrap();
        assert_eq!(
            Arc::strong_count(&observer),
            1,
            "a connection task or the server still holds the proxy"
        );
        drop(client);
    });
}

#[skuld::test]
fn every_response_carries_bridge_version_header() {
    rt().block_on(async {
        let path = test_socket_path("ver-header");
        let server = IpcServer::bind(&path, mock_proxy(), "9.9.9", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let mut client = TestClient::connect(&path).await;
        let req = http::Request::builder()
            .method("GET")
            .uri(ROUTE_STATUS)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.send(req).await;
        assert_eq!(resp.headers().get("x-hole-bridge-version").unwrap(), "9.9.9");
        let _ = resp.into_body().collect().await;
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn error_response_carries_bridge_version_header() {
    rt().block_on(async {
        let path = test_socket_path("ver-err-header");
        let server = IpcServer::bind(&path, failing_proxy(), "9.9.9", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let mut client = TestClient::connect(&path).await;
        let resp = post_start(&mut client, &sample_config(), "t").await;
        assert_eq!(resp.status(), 500);
        assert_eq!(resp.headers().get("x-hole-bridge-version").unwrap(), "9.9.9");
        let _ = resp.into_body().collect().await;
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn version_route_returns_injected_version() {
    rt().block_on(async {
        let path = test_socket_path("ver-route");
        let server = IpcServer::bind(&path, mock_proxy(), "9.9.9", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let mut client = TestClient::connect(&path).await;
        let req = http::Request::builder()
            .method("GET")
            .uri(ROUTE_VERSION)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.send(req).await;
        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: hole_common::protocol::VersionResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(v.version, "9.9.9");
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn status_when_not_running_returns_false() {
    rt().block_on(async {
        let path = test_socket_path("status");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let status = get_status(&mut client).await;

        assert_eq!(
            status,
            StatusResponse {
                state: ConnectionState::Stopped,
                uptime_secs: 0,
                error: None,
                invalid_filters: Vec::new(),
                udp_proxy_available: true,
                ipv6_bypass_available: true,
                lockdown_enabled: false,
                cover_presence: hole_common::protocol::CoverPresence::Absent,
                release_unconfirmed: false,
                blocked_until_connected: false,
                settings_revision: hole_common::settings::Revision::absent(),
                folder_repair: hole_common::protocol::FolderRepair::None,
            }
        );
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// What an earlier update left in the state folder stands for all that is in it.
#[skuld::test]
async fn an_update_is_refused_before_it_claims_or_stages_while_the_log_folder_cannot_be_used() {
    use super::FoldersAtStart;
    let state_dir = tempfile::tempdir().unwrap();
    let left = state_dir.path().join(".update-payload").join("archive");
    std::fs::create_dir(left.parent().unwrap()).unwrap();
    std::fs::write(&left, b"left").unwrap();
    let state = ipc_state(mock_proxy_in(state_dir.path().to_owned()));
    let found = FoldersAtStart {
        repair: hole_common::protocol::FolderRepair::LogFolderUnusable,
        logs_unusable: true,
    };
    state.folders_at_start.set(found).unwrap();
    let download = tempfile::tempdir().unwrap();
    let payload = download.path().join("payload");
    std::fs::write(&payload, b"hello world").unwrap();
    let request = update_request(&payload, download.path());

    let refused = super::handle_update_apply(axum::extract::State(Arc::clone(&state)), Json(request)).await;

    let (status, message) = failure(refused);
    assert_eq!(message, super::UPDATE_NEEDS_THE_LOG_FOLDER);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(std::fs::read_dir(&state.log_dir).unwrap().count(), 0);
    assert_eq!(std::fs::read(&left).unwrap(), b"left");
    assert_eq!(std::fs::read_dir(state_dir.path()).unwrap().count(), 1);
}

#[skuld::test]
fn multiple_requests_on_same_connection() {
    rt().block_on(async {
        let path = test_socket_path("multi");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let s1 = get_status(&mut client).await;
        assert_eq!(s1.state, ConnectionState::Stopped);

        let s2 = get_status(&mut client).await;
        assert_eq!(s2.state, ConnectionState::Stopped);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// As the service starts: its folders, its socket, its state folder, then the requests.
#[skuld::test]
fn status_and_an_update_go_by_what_the_start_found_of_the_services_folders_as_long_as_the_bridge_runs() {
    use crate::own_folders::own_folders_tests::let_others_in;
    use crate::own_folders::service::{service_tests::Service, ServiceFolder};
    use hole_common::protocol::FolderRepair;
    type Spoil = fn(&Service);
    fn spoil_the_logs(service: &Service) {
        std::fs::remove_dir(&service.own.logs).unwrap();
        std::fs::write(&service.own.logs, "file").unwrap();
    }
    // (what is wrong, what `Status` says, whether an update is refused for the log folder)
    let table: [(Spoil, FolderRepair, bool); 5] = [
        (|_| {}, FolderRepair::None, false),
        (
            |service| let_others_in(&service.own.state),
            FolderRepair::Permissions,
            false,
        ),
        (
            |service| drop(service.plant(ServiceFolder::Root)),
            FolderRepair::LinkRemoved,
            false,
        ),
        (spoil_the_logs, FolderRepair::LogFolderUnusable, true),
        (
            |service| {
                spoil_the_logs(service);
                let_others_in(&service.own.state);
            },
            FolderRepair::Permissions,
            true,
        ),
    ];
    for (spoil, told, no_update) in table {
        rt().block_on(async {
            let service = Service::installed();
            spoil(&service);
            let path = test_socket_path("repaired");
            let folders = service.outer(true).root_usable().unwrap();
            let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
            let _lock = folders.enter_state(&service.own.state, &server).await.unwrap();
            let handle = tokio::spawn(async move { server.run_once().await.unwrap() });

            let mut client = TestClient::connect(&path).await;
            for _ in 0..2 {
                assert_eq!(get_status(&mut client).await.folder_repair, told);
            }
            // Without consent, so that no other update goes on.
            let refused = post_update_apply(&mut client, "payload", false).await;
            let body = refused.into_body().collect().await.unwrap().to_bytes();
            let answer: ErrorResponse = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                answer.message == super::UPDATE_NEEDS_THE_LOG_FOLDER,
                no_update,
                "{told:?}: {}",
                answer.message
            );

            drop(client);
            handle.abort();
            let _ = handle.await;
        });
    }
}

#[skuld::test]
fn lockdown_post_sets_intent_and_status_reflects_it() {
    rt().block_on(async {
        let path = test_socket_path("lockdown-post");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // POST /v1/lockdown { enabled: true }
        let resp = post_lockdown(&mut client, true).await;
        assert_eq!(resp.status(), 200, "lockdown POST should 200");
        assert_eq!(
            resp.headers().get("x-hole-bridge-version").unwrap(),
            "test",
            "version header stamped on the lockdown response"
        );
        let _ = resp.into_body().collect().await;

        // GET /v1/status reflects the intent (same connection).
        let status = get_status(&mut client).await;
        assert!(status.lockdown_enabled, "status must reflect the set intent");
        assert_eq!(
            status.cover_presence,
            hole_common::protocol::CoverPresence::Absent,
            "no cover engaged while stopped"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn an_adopted_cover_with_no_session_reports_engaged() {
    // A cover left behind by a crashed prior process — adopted on this
    // bridge's start, with no session ever created in THIS process — must
    // still surface as engaged. `cover_presence` is a measured probe of the
    // OS, not a derivation from `Posture`, so it owes nothing to the
    // in-process session that would otherwise be the only source of truth.
    rt().block_on(async {
        let path = test_socket_path("adopted-cover-no-session");
        let server = IpcServer::bind(
            &path,
            mock_proxy_with_cover_presence(tun_engine::routing::CoverPresence::Live),
            "test",
            lifecycle(),
        )
        .unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let status = get_status(&mut client).await;
        assert_eq!(
            status.state,
            ConnectionState::Stopped,
            "no session exists in this process"
        );
        assert_eq!(
            status.cover_presence,
            hole_common::protocol::CoverPresence::Live,
            "the measured cover must be reported even with no session"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// The app has no words of its own for a pf that refuses a bridge without root.
#[skuld::test]
fn a_pf_that_refuses_the_process_goes_over_the_wire_as_unreachable() {
    assert_eq!(
        wire_cover_presence(tun_engine::routing::CoverPresence::NotPermitted),
        hole_common::protocol::CoverPresence::Unreachable
    );
}

// POST /v1/unblock ====================================================================================================

async fn parse_error_body(resp: http::Response<hyper::body::Incoming>) -> hole_common::protocol::ErrorResponse {
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

#[skuld::test]
fn unblock_clears_covers_and_returns_ok() {
    rt().block_on(async {
        let path = test_socket_path("unblock-ok");
        let (proxy, release_all_calls, _fail_release, _dir) = mock_proxy_with_release_state();
        let server = IpcServer::bind(&path, proxy, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_unblock(&mut client).await;
        assert_eq!(resp.status(), 200, "unblock on a clean, idle manager must 200");
        let _ = resp.into_body().collect().await;
        assert_eq!(release_all_calls.load(Ordering::SeqCst), 1);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// The escape never refuses. A session still running with a live
/// cover and the target going `Off` is exactly the wedged-teardown case the
/// escape exists for; it must release the cover and 200, not 409.
#[skuld::test]
fn a_wedged_teardown_with_an_off_target_releases_the_cover() {
    rt().block_on(async {
        let path = test_socket_path("unblock-running");
        let (proxy, release_all_calls, _fail_release, dir) = mock_proxy_with_release_state();
        // Seed the intent ON so the post-unblock "now off" assertion below
        // actually exercises the persist — a fresh tempdir with no
        // bridge-lockdown.json already reads `false`, which would let that
        // assertion pass vacuously regardless of whether the handler wrote
        // anything.
        lockdown_state::set_enabled(&CoverLock::acquire(&dir), true, None).unwrap();
        let server = IpcServer::bind(&path, proxy, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let start_resp = post_start(&mut client, &sample_config(), "attempt-1").await;
        assert_eq!(consume(start_resp).await, 200, "setup: the session must start");

        let resp = post_unblock(&mut client).await;
        assert_eq!(
            resp.status(),
            200,
            "the escape never refuses, even with a session still running"
        );
        let _ = resp.into_body().collect().await;
        assert_eq!(
            release_all_calls.load(Ordering::SeqCst),
            1,
            "a live cover must be released regardless of the running session"
        );
        assert!(!lockdown_state::load_enabled(&dir), "the intent must be recorded off");

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// The Unblock's record stands: a start it met, and does not name, connects without writing the connection back.
/// Where the Unblock waited for the proxy lock this would hang; `an_unblock_does_not_queue_for_the_proxy` fails then.
#[skuld::test]
fn an_unblock_is_answered_while_a_start_holds_the_proxy() {
    rt().block_on(async {
        let path = test_socket_path("unblock-during-start");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered) = oneshot::channel();
        let state_dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(state_dir.path().to_owned());
        let released = Arc::clone(&routing.release_all_calls);
        let proxy = MockProxy::gated(Arc::clone(&gate)).with_entered_signal(entered_tx);
        let manager = Arc::new(Mutex::new(ProxyManager::new(proxy, routing, OwnGroup::unneeded())));
        let server = IpcServer::bind(&path, Arc::clone(&manager), "test", lifecycle()).unwrap();
        let serving = tokio::spawn(server.run_n(2));
        let starting = tokio::spawn({
            let path = path.clone();
            async move {
                let mut client = TestClient::connect(&path).await;
                consume(post_start(&mut client, &sample_config(), "a").await).await
            }
        });
        entered.await.expect("the start reaches the proxy");

        late_request_tests::unblock_naming(&path, &["another"]).await;

        assert!(manager.try_lock().is_err(), "the start still has the proxy");
        assert_eq!(released.load(Ordering::SeqCst), 1);
        gate.notify_one();
        assert_eq!(starting.await.unwrap(), 200);
        assert_eq!(target::load(state_dir.path()), Target::Off);
        serving.await.unwrap().unwrap();
    });
}

/// See [`an_unblock_is_answered_while_a_start_holds_the_proxy`].
#[skuld::test]
fn an_unblock_is_answered_while_a_stop_holds_the_proxy() {
    rt().block_on(async {
        let path = test_socket_path("unblock-during-stop");
        let held = Arc::new(HeldStop::default());
        let proxy = MockProxy {
            held_stop: Some(Arc::clone(&held)),
            ..MockProxy::new()
        };
        let state_dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(state_dir.path().to_owned());
        let released = Arc::clone(&routing.release_all_calls);
        let manager = Arc::new(Mutex::new(ProxyManager::new(proxy, routing, OwnGroup::unneeded())));
        let server = IpcServer::bind(&path, Arc::clone(&manager), "test", lifecycle()).unwrap();
        let serving = tokio::spawn(server.run_n(2));
        let stopping = tokio::spawn({
            let path = path.clone();
            async move {
                let mut client = TestClient::connect(&path).await;
                let started = consume(post_start(&mut client, &sample_config(), "a").await).await;
                assert_eq!(started, 200, "setup: the session must start");
                consume(post_stop(&mut client).await).await
            }
        });
        held.entered.notified().await;
        let before = released.load(Ordering::SeqCst);

        let mut client = TestClient::connect(&path).await;
        assert_eq!(consume(post_unblock(&mut client).await).await, 200);

        assert!(manager.try_lock().is_err(), "the stop still has the proxy");
        assert_eq!(released.load(Ordering::SeqCst), before + 1);
        held.gate.notify_one();
        assert_eq!(stopping.await.unwrap(), 200);
        assert_eq!(target::load(state_dir.path()), Target::Off);
        drop(client);
        serving.await.unwrap().unwrap();
    });
}

/// A tokio mutex hands a released lock to whoever queued for it, so `try_lock` then fails. The lock is let go for a
/// moment at each step of the Unblock.
#[skuld::test]
async fn an_unblock_does_not_queue_for_the_proxy() {
    let manager = mock_proxy();
    let state = ipc_state(Arc::clone(&manager));
    let mut held = manager.lock().await;
    let unblock = tokio::spawn(handle_unblock(axum::extract::State(state), naming_none()));

    while !unblock.is_finished() {
        tokio::task::yield_now().await;
        drop(held);
        held = manager.try_lock().expect("the Unblock does not wait for the proxy");
    }

    assert!(unblock.await.unwrap().is_ok());
}

#[skuld::test]
fn unblock_reports_a_failed_release() {
    rt().block_on(async {
        let path = test_socket_path("unblock-fail");
        let (proxy, _release_all_calls, fail_release, _dir) = mock_proxy_with_release_state();
        fail_release.store(true, Ordering::SeqCst);
        let server = IpcServer::bind(&path, proxy, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_unblock(&mut client).await;
        assert_eq!(
            resp.status(),
            500,
            "a failed release must be reported, not silently swallowed as 200"
        );
        let _ = resp.into_body().collect().await;

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn unblock_error_bodies_carry_no_filesystem_path() {
    fn assert_no_path(message: &str) {
        assert!(
            !message.contains('\\') && !message.contains('/'),
            "error body reaching a GUI toast must carry no filesystem path: {message:?}"
        );
    }

    rt().block_on(async {
        // The 500 (failed release) case: the only error case unblock has, since
        // the escape never refuses.
        let path = test_socket_path("unblock-nopath-500");
        let (proxy, _calls, fail_release, _dir) = mock_proxy_with_release_state();
        fail_release.store(true, Ordering::SeqCst);
        let server = IpcServer::bind(&path, proxy, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let mut client = TestClient::connect(&path).await;
        let resp = post_unblock(&mut client).await;
        assert_eq!(resp.status(), 500);
        assert_no_path(&parse_error_body(resp).await.message);
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn lockdown_off_releases_covers_through_the_same_path() {
    rt().block_on(async {
        let path = test_socket_path("lockdown-off-releases");
        let (proxy, release_all_calls, _fail_release, _dir) = mock_proxy_with_release_state();
        let server = IpcServer::bind(&path, proxy, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_lockdown(&mut client, false).await;
        assert_eq!(
            resp.status(),
            200,
            "turning the toggle off with nothing running must 200"
        );
        let _ = resp.into_body().collect().await;
        assert_eq!(
            release_all_calls.load(Ordering::SeqCst),
            1,
            "the toggle must release through the SAME path unblock uses, not just persist the intent"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// The IPC state over `routing`: handlers read the state dir from it.
fn ipc_state_over(routing: MockRouting) -> Arc<IpcState<MockProxy, MockRouting>> {
    ipc_state(Arc::new(Mutex::new(ProxyManager::new(
        MockProxy::new(),
        routing,
        OwnGroup::unneeded(),
    ))))
}

#[skuld::test]
async fn an_unblock_holds_the_cover_lock_before_its_first_firewall_call() {
    let dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(dir.clone());
    let released_under = Arc::clone(&routing.released_under);
    let state = ipc_state_over(routing);

    let _ = super::handle_unblock(axum::extract::State(Arc::clone(&state)), naming_none())
        .await
        .unwrap();

    assert_eq!(
        released_under.lock().unwrap().as_deref(),
        Some(dir.as_path()),
        "the release ran under the cover lock of the Unblock's own state dir"
    );
    // And the lock ends with the Unblock: a later acquire returns instead of waiting for ever.
    drop(state.routing.lock_covers());
}
#[skuld::test]
async fn an_unblock_whose_release_fails_records_no_off_and_drops_the_lock() {
    let dir = tempfile::tempdir().unwrap().keep();
    lockdown_state::set_enabled(&CoverLock::acquire(&dir), true, None).unwrap();
    let routing = MockRouting::new(dir.clone());
    routing.fail_release.store(true, Ordering::SeqCst);
    let state = ipc_state_over(routing);

    let result = super::handle_unblock(axum::extract::State(Arc::clone(&state)), naming_none()).await;

    assert!(result.is_err());
    assert_eq!(
        lockdown_state::load_intent(&dir),
        lockdown_state::Intent::On,
        "a release that failed records no `Off`: the user's retry, and the next start, still see the armed intent"
    );
    assert_eq!(
        state.unblock_generation.load(Ordering::SeqCst),
        0,
        "and no unblock is announced"
    );
    drop(state.routing.lock_covers());
}
#[skuld::test]
fn a_dropped_unblock_handler_future_still_runs_its_release_and_persist_to_the_end() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let dir = tempfile::tempdir().unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    let routing = MockRouting::new(dir.path().to_owned());
    let release_all_calls = Arc::clone(&routing.release_all_calls);
    let state = ipc_state_over(routing);

    // Declared first, dropped last: dropping it joins the persist, which waits on `holder`, which
    // waits on `let_go_tx`. A failed assertion drops `let_go_tx` first and unblocks the chain.
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (let_go_tx, let_go_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let dir = dir.path().to_owned();
        move || {
            target::apply(&dir, None, |current| {
                entered_tx.send(()).unwrap();
                let _ = let_go_rx.recv();
                current
            })
        }
    });
    entered_rx.recv().unwrap();

    runtime.block_on(async {
        let mut handler = Box::pin(super::handle_unblock(axum::extract::State(state), naming_none()));
        let polled = handler.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(polled, Poll::Pending), "the persist is waiting on the lock");
    });

    // The handler future is gone; the section it spawned is not: it finishes once its record lock is free.
    let_go_tx.send(()).unwrap();
    holder.join().unwrap().unwrap();
    drop(runtime);
    assert_eq!(release_all_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        lockdown_state::load_intent(dir.path()),
        lockdown_state::Intent::Off,
        "the persist ran to its end after the future was dropped"
    );
}

/// Seam guard with the sibling teardown item: `handle_unblock` must consume
/// no session posture at all, so a stopping session's reported posture can
/// never reach this decision — the escape reads only the reconciler's
/// target/presence, off the proxy mutex entirely.
#[skuld::test]
fn the_unblock_handler_reads_no_session_posture() {
    let src = include_str!("ipc.rs");
    let start = src
        .find("async fn handle_unblock")
        .expect("handle_unblock must exist in ipc.rs");
    let after_start = &src[start + 1..];
    let end = after_start
        .find("\nasync fn ")
        .or_else(|| after_start.find("\nfn "))
        .map(|i| start + 1 + i)
        .unwrap_or(src.len());
    let handler_src = &src[start..end];

    let pattern = regex::Regex::new(r"(?i)posture|holder").unwrap();
    assert!(
        !pattern.is_match(handler_src),
        "handle_unblock must take no Posture/holder input — the escape reads only the \
         reconciler's target/presence, never a session's reported posture:\n{handler_src}"
    );
}

#[skuld::test]
fn update_apply_lockdown_off_without_consent_is_refused() {
    // The consent seam: a lockdown-off update without consent must be refused
    // BEFORE any extract/spawn, with 403 (a client precondition failure, not a
    // server error). `mock_proxy()` defaults lockdown off.
    rt().block_on(async {
        let path = test_socket_path("update-apply-no-consent");
        let log_dir = tempfile::tempdir().unwrap().keep();
        let server =
            IpcServer::bind_with_log_dir(&path, mock_proxy(), OWN_VERSION, log_dir.clone(), lifecycle(), None).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_update_apply(&mut client, "/tmp/x.msi", false).await;
        assert_eq!(
            resp.status(),
            403,
            "lockdown-off update without consent must be refused with 403"
        );
        let _ = resp.into_body().collect().await;
        // No marker was written (the refusal preceded the marker write).
        assert!(!hole_common::update_marker::is_present(&log_dir));

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn update_apply_with_existing_marker_is_409() {
    // Single-occupancy: a present marker means a cutover is already in flight.
    rt().block_on(async {
        let path = test_socket_path("update-apply-409");
        let log_dir = tempfile::tempdir().unwrap().keep();
        hole_common::update_marker::claim(
            &log_dir,
            &hole_common::update_marker::MarkerInfo {
                driver: cosca::identity::ProcessId::current()
                    .to_record()
                    .expect("persist this process's identity"),
            },
            None,
        )
        .unwrap();
        let server =
            IpcServer::bind_with_log_dir(&path, mock_proxy(), "test", log_dir.clone(), lifecycle(), None).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        // Consent true so the 409 occupancy check (which runs first) is what fires.
        let resp = post_update_apply(&mut client, "/tmp/x.msi", true).await;
        assert_eq!(resp.status(), 409, "a second cutover must be rejected");
        let _ = resp.into_body().collect().await;

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// Build a genuine `com.hole.app` bundle under `parent` so the macOS app_dest
/// pre-flight passes and a test can reach the payload re-verify step. On Windows
/// there is no app_dest gate, so callers pass `None` instead.
#[cfg(target_os = "macos")]
fn make_valid_app_dest(parent: &std::path::Path) -> std::path::PathBuf {
    let app = parent.join("Hole.app");
    let contents = app.join("Contents");
    std::fs::create_dir_all(contents.join("MacOS")).unwrap();
    std::fs::write(
        contents.join("Info.plist"),
        "<?xml version=\"1.0\"?>\n<plist><dict>\n<key>CFBundleIdentifier</key>\n<string>com.hole.app</string>\n</dict></plist>\n",
    )
    .unwrap();
    app
}

/// Tests that stage an update payload. On Windows every test process stages in the one folder beside the test
/// executable, so they take turns.
#[skuld::label]
const UPDATE_PAYLOAD: skuld::Label;

/// `path` in the place of the installed service's state folder, and this test's account in root's.
fn service_folder_at(path: &Path) -> ServiceFolder {
    #[cfg(target_os = "macos")]
    let owner = crate::test_support::macos_files::me();
    #[cfg(not(target_os = "macos"))]
    let owner = (0, 0);
    ServiceFolder {
        path: path.to_path_buf(),
        checked_above: 0,
        owner,
    }
}

/// `state`, its state folder taken for the installed service's.
fn as_the_service(mut state: IpcState<MockProxy, MockRouting>) -> IpcState<MockProxy, MockRouting> {
    state.service_folder = Some(service_folder_at(state.routing.state_dir()));
    state
}

/// The folders an update stages in, empty: on Windows an earlier test process used the same ones.
fn empty_staging_folders(state_dir: &Path) -> StagingFolders {
    let folders = StagingFolders::new(state_dir, Some(&service_folder_at(state_dir))).unwrap();
    folders.remove_payload();
    folders.remove_images();
    assert!(!folders.payload().exists() && !folders.images().exists());
    folders
}

#[skuld::test(labels = [UPDATE_PAYLOAD], serial = UPDATE_PAYLOAD)]
fn update_apply_unverifiable_payload_is_422_and_clears_the_marker() {
    // The bridge re-verifies the payload offline before anything irreversible.
    // A present payload whose manifest is not signed by the production key (the
    // GUI is untrusted) is refused with 422. The marker is claimed before staging
    // (single-occupancy), then cleared on the verify failure — so no cutover is
    // left in progress and no actor is spawned.
    rt().block_on(async {
        let path = test_socket_path("update-apply-422");
        let log_dir = tempfile::tempdir().unwrap().keep();
        let payload_dir = tempfile::tempdir().unwrap();
        let payload = payload_dir.path().join("hole.msi");
        std::fs::write(&payload, b"hello world").unwrap();

        // macOS gates the destination before the payload; supply a genuine bundle
        // so the re-verify step is what fails here. Windows has no app_dest gate.
        #[cfg(target_os = "macos")]
        let app_dest_dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "macos")]
        let app_dest = make_valid_app_dest(app_dest_dir.path());
        #[cfg(target_os = "macos")]
        let app_dest = Some(app_dest.to_string_lossy().into_owned());
        #[cfg(not(target_os = "macos"))]
        let app_dest: Option<String> = None;

        let state_dir = tempfile::tempdir().unwrap();
        let folders = empty_staging_folders(state_dir.path());
        let proxy = mock_proxy_in(state_dir.path().to_owned());
        let state = IpcState::new(proxy, OWN_VERSION, log_dir.clone(), path.to_path_buf(), lifecycle());
        let server = IpcServer::bind_state(as_the_service(state)).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        // Consent true so the 403/409 gates pass and re-verification is reached;
        // the manifest is well-formed but not production-signed.
        let resp = post_update_apply_full(
            &mut client,
            &payload.to_string_lossy(),
            true,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9  hole.zip\n",
            "untrusted comment: forged\nnot-a-real-signature\n",
            &archive_name("0.7.2"),
            app_dest.as_deref(),
        )
        .await;
        assert_eq!(resp.status(), 422, "an unverifiable payload must be refused with 422");
        let _ = resp.into_body().collect().await;
        // The marker is claimed then cleared on the verify failure — no cutover
        // is left in progress.
        assert!(
            !hole_common::update_marker::is_present(&log_dir),
            "a verify failure must clear the marker it claimed"
        );
        assert!(!folders.payload().exists(), "the copy that was verified is left");

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// The published `SHA256SUMS` of Hole 0.7.2 and its signature: a manifest the release key signed.
const RELEASED_SHA256SUMS: &str = "\
3e1f4856c15836a7ad3c61c331f4d83b7f0320dc97e0b19098a3e985eb1b679a  hole-0.7.2-darwin-amd64.dmg\n\
1ce993eca7d279837da07d271ba9f1d811de70b142b4b63c74cf83ce7e7cc88f  hole-0.7.2-darwin-amd64.tar.gz\n\
a68637a196c7908dfafe6251aa8d9cdd7a7c253a9b10321af258e0a6b26b4f58  hole-0.7.2-darwin-arm64.dmg\n\
abce203a15d3b60b99ff28efdbe6ca62791dfc0c329d30d902509c01a13748dc  hole-0.7.2-darwin-arm64.tar.gz\n\
6204aa3c0b3dd273f9d7c61dfe19dc5a9db86228ebcdbe5b00820b87d28f9493  hole-0.7.2-windows-amd64.msi\n\
feafb86ca6e326f52e422c8e3125a2c254eeff19dd6299ce99ba87aa51eca27b  hole-0.7.2-windows-amd64.zip\n\
";
const RELEASED_SHA256SUMS_MINISIG: &str = "\
untrusted comment: signature from minisign secret key\n\
RUR/A9sHYSwUIUsDKbkkGvtBM4GmvkqIFW31eBua4nTd+C0syDZPYuZB5Hviy6nt/Hu5s2steJoleIQs9ENuVQYlYCMUSzZLnAs=\n\
trusted comment: timestamp:1796498343	file:SHA256SUMS	hashed\n\
nPK7xm0K8BQLVcbfZisyf0UEkg5AkrcYooGBT+hMuHIAjUXcIldA3yPa/o8OeqwL2pdANjv3Hx15fPxbm9xMAg==\n\
";

#[skuld::test(labels = [UPDATE_PAYLOAD], serial = UPDATE_PAYLOAD)]
fn a_payload_that_does_not_match_the_manifest_is_refused_without_its_hash() {
    /// The SHA-256 of `hello world`.
    const PAYLOAD_HASH: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let folder = tempfile::tempdir().unwrap();
        let payload = folder.path().join("payload");
        std::fs::write(&payload, b"hello world").unwrap();
        let request = UpdateApplyRequest {
            sha256sums: RELEASED_SHA256SUMS.into(),
            sha256sums_minisig: RELEASED_SHA256SUMS_MINISIG.into(),
            ..update_request(&payload, folder.path())
        };

        let state = ipc_state(mock_proxy());
        let refused = super::handle_update_apply(axum::extract::State(state), Json(request)).await;

        let (status, message) = failure(refused);
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{message}");
        assert_eq!(message, "payload verification failed: SHA-256 hash mismatch");
        let log = writer.snapshot();
        assert!(log.contains(&message), "the refusal is logged: {log}");
        assert!(!log.contains(PAYLOAD_HASH), "{log}");
    });
}

#[skuld::test]
fn an_archive_that_is_not_an_update_for_this_bridge_is_refused_before_anything_is_claimed() {
    let version = |text: &str| semver::Version::parse(text).unwrap();
    let not_newer = |offered: &str| UpdateRefusal::NotNewer {
        offered: version(offered),
        installed: version(OWN_VERSION),
    };
    let other_platform = |asset| UpdateRefusal::OtherPlatform {
        asset,
        host: PlatformKind::HOST,
    };
    let mut expected = vec![
        (archive_name("0.7.0"), not_newer("0.7.0")),
        (archive_name("0.7.1"), not_newer("0.7.1")),
        (archive_name("0.7.1-rc.1"), not_newer("0.7.1-rc.1")),
        (String::new(), UpdateRefusal::NotAnArchive),
        ("hole-0.7.2-windows-amd64.msi".into(), UpdateRefusal::NotAnArchive),
        (archive_name("latest"), UpdateRefusal::NotAnArchive),
        (archive_name(r"0.7.2-x\..\y"), UpdateRefusal::NotAnArchive),
        (archive_name("0.7.2-../y"), UpdateRefusal::NotAnArchive),
        (archive_name("0.7.2-\u{e9}"), UpdateRefusal::NotAnArchive),
    ];
    for (name, platform) in [
        ("hole-0.7.2-windows-amd64.zip", PlatformKind::WindowsAmd64),
        ("hole-0.7.2-darwin-arm64.tar.gz", PlatformKind::DarwinArm64),
        ("hole-0.7.2-darwin-amd64.tar.gz", PlatformKind::DarwinAmd64),
    ] {
        if name != archive_name("0.7.2") {
            expected.push((name.into(), other_platform(platform)));
        }
    }
    assert_eq!(expected.len(), 11);
    rt().block_on(async {
        let path = test_socket_path("update-not-installable");
        let log_dir = tempfile::tempdir().unwrap();
        // Lockdown is off and no consent is given; an Exit has begun, so the marker cannot be claimed; and the bridge
        // is not the installed service, so on macOS it has no staging folder.
        let lifecycle = lifecycle();
        lifecycle.begin_exit(|| false).unwrap();
        let state = IpcState::new(
            mock_proxy(),
            OWN_VERSION,
            log_dir.path().to_owned(),
            path.to_path_buf(),
            lifecycle,
        );
        let server = IpcServer::bind_state(state).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });
        let mut client = TestClient::connect(&path).await;

        for (name, refusal) in expected {
            let answer = post_update_apply_full(
                &mut client,
                "no-such-payload",
                false,
                RELEASED_SHA256SUMS,
                RELEASED_SHA256SUMS_MINISIG,
                &name,
                None,
            )
            .await;

            assert_eq!(answer.status(), StatusCode::PRECONDITION_FAILED, "{name:?}");
            let body = answer.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                serde_json::from_slice::<UpdateRefusal>(&body).unwrap(),
                refusal,
                "{name:?}"
            );
            assert!(!hole_common::update_marker::is_present(log_dir.path()), "{name:?}");
        }
        drop(client);
        handle.await.unwrap().unwrap();
    });
}

/// The request names a version of its own beside the archive's name.
#[skuld::test(labels = [UPDATE_PAYLOAD], serial = UPDATE_PAYLOAD)]
async fn the_version_in_an_update_request_changes_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let payload = folder.path().join("payload");
    std::fs::write(&payload, b"hello world").unwrap();
    for target_version in ["0.7.2", "0.0.1", "9.9.9", "", "test", r"x\..\y", "x/../y"] {
        let request = |version: &str| UpdateApplyRequest {
            target_version: target_version.into(),
            sha256sums: RELEASED_SHA256SUMS.into(),
            sha256sums_minisig: RELEASED_SHA256SUMS_MINISIG.into(),
            asset_name: archive_name(version),
            ..update_request(&payload, folder.path())
        };
        let apply = |request| super::handle_update_apply(axum::extract::State(ipc_state(mock_proxy())), Json(request));

        let (status, message) = failure(apply(request("0.7.2")).await);
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{target_version:?}: {message}"
        );
        assert_eq!(message, "payload verification failed: SHA-256 hash mismatch");

        match apply(request("0.7.1")).await {
            Err(UpdateApplyError::Refused(UpdateRefusal::NotNewer { offered, installed })) => {
                assert_eq!(
                    (offered.to_string(), installed.to_string()),
                    ("0.7.1".into(), "0.7.1".into())
                );
            }
            other => panic!("{target_version:?}: {other:?}"),
        }
    }
}

#[skuld::test]
fn a_bridge_that_cannot_read_its_own_version_logs_it_when_built() {
    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
    let folder = tempfile::tempdir().unwrap();

    let _state = IpcState::new(
        mock_proxy(),
        "unreadable",
        folder.path().to_owned(),
        PathBuf::new(),
        lifecycle(),
    );

    let log = writer.snapshot();
    assert!(log.contains("cannot read its own version"), "{log}");
}

#[skuld::test]
async fn a_bridge_that_cannot_read_its_own_version_takes_no_update() {
    let folder = tempfile::tempdir().unwrap();
    let state = IpcState::new(
        mock_proxy(),
        "unreadable",
        folder.path().to_owned(),
        PathBuf::new(),
        lifecycle(),
    );
    let request = update_request(&folder.path().join("missing"), folder.path());

    let refused =
        super::handle_update_apply(axum::extract::State(Arc::new(as_the_service(state))), Json(request)).await;

    let (status, message) = failure(refused);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{message}");
    assert!(!hole_common::update_marker::is_present(folder.path()));
}

/// A post-marker failure must clear the marker (else the GUI masks Disconnected
/// and a later shutdown wrongly disarms the cover). A non-existent payload passes
/// consent/409/app_dest, the marker is claimed, then `stage_payload` fails to copy
/// the source (I/O) → 500 and the marker is cleared. macOS-gated: there the
/// private staging dir is the per-test `state_dir`, so concurrent tests don't
/// collide; on Windows it is the shared install dir (production serializes that via
/// the single global marker, which per-test markers can't reproduce). The extract/
/// spawn clears are unreachable in-test (they need a production-signed payload) but
/// use this same proven clear-on-failure pattern.
#[cfg(target_os = "macos")]
#[skuld::test]
fn update_apply_staging_io_failure_clears_the_marker() {
    rt().block_on(async {
        let path = test_socket_path("update-apply-stage-io");
        let log_dir = tempfile::tempdir().unwrap().keep();
        let payload_dir = tempfile::tempdir().unwrap();
        let missing = payload_dir.path().join("does-not-exist.dmg");

        let app_dest_dir = tempfile::tempdir().unwrap();
        let app_dest = Some(make_valid_app_dest(app_dest_dir.path()).to_string_lossy().into_owned());

        let state = IpcState::new(
            mock_proxy(),
            OWN_VERSION,
            log_dir.clone(),
            path.to_path_buf(),
            lifecycle(),
        );
        let server = IpcServer::bind_state(as_the_service(state)).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_update_apply_full(
            &mut client,
            &missing.to_string_lossy(),
            true,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9  hole.dmg\n",
            "untrusted comment: forged\nnot-a-real-signature\n",
            &archive_name("0.7.2"),
            app_dest.as_deref(),
        )
        .await;
        assert_eq!(resp.status(), 500, "a staging I/O failure is a server fault");
        let _ = resp.into_body().collect().await;
        assert!(
            !hole_common::update_marker::is_present(&log_dir),
            "a post-marker staging failure must clear the marker it claimed"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// macOS: a `.app` swap target whose bundle identity is not `com.hole.app` (a
/// spoofed `Evil.app`) is refused 400 BEFORE the marker — the bridge anchors the
/// swap to a root-trusted identity, never the GUI-supplied path. A destination
/// precondition is distinct from a payload-verify failure (which is 422). Runs on
/// the macOS unprivileged lane (the rejection precedes any privileged step).
#[cfg(target_os = "macos")]
#[skuld::test]
fn update_apply_spoofed_app_dest_is_400_no_marker() {
    rt().block_on(async {
        let path = test_socket_path("update-apply-app-dest-422");
        let log_dir = tempfile::tempdir().unwrap().keep();
        let payload_dir = tempfile::tempdir().unwrap();
        let payload = payload_dir.path().join("hole.dmg");
        std::fs::write(&payload, b"hello world").unwrap();

        // A bundle with a foreign CFBundleIdentifier — the security case.
        let evil_dir = tempfile::tempdir().unwrap();
        let evil = evil_dir.path().join("Evil.app");
        std::fs::create_dir_all(evil.join("Contents").join("MacOS")).unwrap();
        std::fs::write(
            evil.join("Contents").join("Info.plist"),
            "<?xml version=\"1.0\"?>\n<plist><dict>\n<key>CFBundleIdentifier</key>\n<string>com.evil.app</string>\n</dict></plist>\n",
        )
        .unwrap();

        let server = IpcServer::bind_with_log_dir(&path, mock_proxy(), OWN_VERSION, log_dir.clone(), lifecycle(), None).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        // Consent true so the destination gate (not consent/409) is what fires;
        // the payload/manifest never matter because app_dest is checked first.
        let resp = post_update_apply_full(
            &mut client,
            &payload.to_string_lossy(),
            true,
            "deadbeef  hole.dmg\n",
            "sig",
            &archive_name("0.7.2"),
            Some(&evil.to_string_lossy()),
        )
        .await;
        assert_eq!(resp.status(), 400, "a spoofed bundle identity must be refused with 400");
        let _ = resp.into_body().collect().await;
        assert!(
            !hole_common::update_marker::is_present(&log_dir),
            "a destination rejection must not write a marker"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// What an earlier update left in the folder stands for all that is in it: a refused update removes nothing.
#[cfg(target_os = "macos")]
#[skuld::test]
async fn an_update_is_refused_before_it_claims_or_stages_when_others_can_change_the_services_folder() {
    use std::os::unix::fs::PermissionsExt;
    let state_dir = tempfile::tempdir().unwrap();
    let left = state_dir.path().join(".update-payload").join("archive");
    std::fs::create_dir(left.parent().unwrap()).unwrap();
    std::fs::write(&left, b"left").unwrap();
    std::fs::set_permissions(state_dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let state = ipc_state(mock_proxy_in(state_dir.path().to_owned()));
    let download = tempfile::tempdir().unwrap();
    let payload = download.path().join("payload");
    std::fs::write(&payload, b"hello world").unwrap();
    let request = update_request(&payload, download.path());

    let refused = super::handle_update_apply(axum::extract::State(Arc::clone(&state)), Json(request)).await;

    let (status, message) = failure(refused);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{message}");
    let named = format!("{}: its mode is 777", state_dir.path().display());
    assert!(message.contains(&named), "{message}");
    assert!(!hole_common::update_marker::is_present(&state.log_dir));
    assert_eq!(std::fs::read(&left).unwrap(), b"left");
    assert!(!state_dir.path().join(".update-staging").exists());
    assert_eq!(std::fs::read(&payload).unwrap(), b"hello world");
}

#[cfg(target_os = "macos")]
#[skuld::test]
async fn a_bridge_that_is_not_the_service_refuses_an_update_before_it_claims_or_stages() {
    let state_dir = tempfile::tempdir().unwrap();
    let log_dir = tempfile::tempdir().unwrap();
    let proxy = mock_proxy_in(state_dir.path().to_owned());
    let log = log_dir.path().to_owned();
    let state = Arc::new(IpcState::new(proxy, OWN_VERSION, log, PathBuf::new(), lifecycle()));
    let download = tempfile::tempdir().unwrap();
    let payload = download.path().join("payload");
    std::fs::write(&payload, b"hello world").unwrap();
    let request = update_request(&payload, download.path());

    let refused = super::handle_update_apply(axum::extract::State(Arc::clone(&state)), Json(request)).await;

    let (status, message) = failure(refused);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{message}");
    assert_eq!(message, super::UPDATE_NEEDS_THE_SERVICE);
    assert!(!hole_common::update_marker::is_present(&state.log_dir));
    assert_eq!(std::fs::read_dir(state_dir.path()).unwrap().count(), 0);
}

/// The caller names the bundle, and its files may be slow to read, so the runtime does not wait for them.
#[cfg(target_os = "macos")]
#[skuld::test]
fn update_apply_checks_app_dest_off_the_runtime() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let state = ipc_state(mock_proxy());
        let (release, released) = std::sync::mpsc::channel::<()>();
        let held = tokio::task::spawn_blocking(move || released.recv());
        let folder = tempfile::tempdir().unwrap();
        let mut request = update_request(&folder.path().join("payload"), folder.path());
        request.app_dest = Some(folder.path().join("Missing.app").to_string_lossy().into_owned());

        let mut update = Box::pin(super::handle_update_apply(
            axum::extract::State(Arc::clone(&state)),
            Json(request),
        ));
        assert!(
            poll_once(update.as_mut()).is_pending(),
            "checked on the runtime's thread"
        );

        release.send(()).unwrap();
        held.await.unwrap().unwrap();
        assert_eq!(failure(update.await).0, StatusCode::BAD_REQUEST);
        assert!(!hole_common::update_marker::is_present(&state.log_dir));
    });
}

#[skuld::test]
fn invalid_request_returns_error_response() {
    rt().block_on(async {
        let path = test_socket_path("invalid");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // Send garbage body to start endpoint
        let req = http::Request::builder()
            .method("POST")
            .uri(ROUTE_START)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from("not valid json!!")))
            .unwrap();
        let resp = client.send(req).await;
        assert!(resp.status().is_client_error());

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn server_handles_client_disconnect() {
    rt().block_on(async {
        let path = test_socket_path("disconnect");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let stream = LocalStream::connect(&path).await.unwrap();
        drop(stream);

        handle.await.unwrap();
    });
}

#[skuld::test]
fn start_request_starts_proxy() {
    rt().block_on(async {
        let path = test_socket_path("start");
        let pm = mock_proxy();
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // Start
        assert_eq!(consume(post_start(&mut client, &sample_config(), "t").await).await, 200);

        // Status should show running
        let status = get_status(&mut client).await;
        assert_eq!(status.state, ConnectionState::Connected, "after Start");

        // Stop (cleanup)
        assert_eq!(consume(post_stop(&mut client).await).await, 200);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn stop_request_stops_proxy() {
    rt().block_on(async {
        let path = test_socket_path("stop");
        let pm = mock_proxy();
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // Start
        consume(post_start(&mut client, &sample_config(), "t").await).await;

        // Stop
        assert_eq!(consume(post_stop(&mut client).await).await, 200);

        // Status should show stopped
        let status = get_status(&mut client).await;
        assert_eq!(status.state, ConnectionState::Stopped, "after Stop");

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn start_failure_returns_error() {
    rt().block_on(async {
        let path = test_socket_path("start-fail");
        let pm = failing_proxy();
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_start(&mut client, &sample_config(), "t").await;

        match start_error_body(resp).await {
            StartError::Failed { message } => assert!(
                message.contains("mock failure"),
                "expected mock failure message, got: {message}"
            ),
            other => panic!("expected StartError::Failed, got {other:?}"),
        }

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn setting_the_target_persists_the_startup_preference() {
    // At the IPC layer rather than the pure save/load round-trip
    // `target_tests.rs` covers: an actual Start
    // request carrying `x-hole-on-startup` writes the preference, and a
    // fresh `load_startup_preference` (no in-memory state carried over,
    // simulating a bridge restart) reads it back.
    rt().block_on(async {
        let path = test_socket_path("on-startup-persist");
        let state_dir = tempfile::tempdir().unwrap().keep();
        let server = IpcServer::bind(&path, mock_proxy_in(state_dir.clone()), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let req = http::Request::builder()
            .method("POST")
            .uri(ROUTE_START)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header(ATTEMPT_ID_HEADER, "t")
            .header(ON_STARTUP_HEADER, "always_connect")
            .body(Full::new(Bytes::from(serde_json::to_vec(&sample_config()).unwrap())))
            .unwrap();
        consume(client.send(req).await).await;

        let pref = target::load_startup_preference(&state_dir);
        assert_eq!(
            pref.on_startup,
            StartupBehavior::AlwaysConnect,
            "a fresh load must read back the preference the IPC Start carried"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn a_start_with_no_startup_preference_leaves_the_persisted_one_alone() {
    // The CLI has no Settings preference to push and sends no
    // `X-Hole-On-Startup` header at all (distinct from an old client, which
    // omits it not knowing it exists — both look identical on the wire, and
    // are handled identically: nothing pushed). Either way, a Start missing
    // the header must never downgrade a persisted preference (e.g. a real
    // `AlwaysConnect` the GUI set) down to the wire default. It still
    // records the connect as the fallback candidate for `AlwaysConnect` —
    // that much is true regardless of who started it.
    rt().block_on(async {
        let path = test_socket_path("on-startup-noop");
        let state_dir = tempfile::tempdir().unwrap().keep();
        target_records::save_startup_preference(
            &state_dir,
            &target::StartupPreference {
                on_startup: StartupBehavior::AlwaysConnect,
                candidate: None,
            },
            None,
        )
        .unwrap();
        let server = IpcServer::bind(&path, mock_proxy_in(state_dir.clone()), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let req = http::Request::builder()
            .method("POST")
            .uri(ROUTE_START)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header(ATTEMPT_ID_HEADER, "t")
            // deliberately no ON_STARTUP_HEADER
            .body(Full::new(Bytes::from(serde_json::to_vec(&sample_config()).unwrap())))
            .unwrap();
        consume(client.send(req).await).await;

        let pref = target::load_startup_preference(&state_dir);
        assert_eq!(
            pref.on_startup,
            StartupBehavior::AlwaysConnect,
            "a Start with no on_startup header must not overwrite the persisted preference"
        );
        assert_eq!(
            pref.candidate.map(|c| c.server.server.expose().to_owned()),
            Some(sample_config().server.server.expose().to_owned()),
            "a successful start still updates the AlwaysConnect fallback candidate"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// Build an `IpcState` directly (bypassing `IpcServer::bind*`, which cannot
/// wire up the test-only persist gate) so `persist_after_start` can be
/// parked exactly inside its write window — between `start_cancellable`
/// returning and the target/startup-preference write landing. The routing
/// owns `dir`, so `handle_stop`'s and `handle_start`'s writes land in the
/// same file.
fn ipc_state_with_persist_gate(
    dir: PathBuf,
) -> (
    Arc<IpcState<MockProxy, MockRouting>>,
    Arc<tokio::sync::Notify>,
    oneshot::Receiver<()>,
) {
    let proxy = Arc::new(Mutex::new(ProxyManager::new(
        MockProxy::new(),
        MockRouting::new(dir.clone()),
        OwnGroup::unneeded(),
    )));
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered_rx) = oneshot::channel();
    let mut state = IpcState::new(proxy, "test", dir, PathBuf::new(), lifecycle());
    state.persist_gate = Some(gate.clone());
    state.persist_entered = std::sync::Mutex::new(Some(entered_tx));
    (Arc::new(state), gate, entered_rx)
}

#[skuld::test]
async fn a_stop_landing_while_a_start_persists_does_not_get_reverted_to_connected() {
    // The start's persist runs inside the proxy lock, so a Stop dispatched
    // while a Start is mid-persist cannot begin its own write until the
    // Start's is durably on disk. Off must win, never be reverted back to
    // Connected by the Start's write landing later.
    let dir = tempfile::tempdir().unwrap().keep();
    let (state, persist_gate, persist_entered) = ipc_state_with_persist_gate(dir.clone());

    let state_a = state.clone();
    let start = tokio::spawn(async move {
        handle_start(
            axum::extract::State(state_a),
            axum::http::HeaderMap::new(),
            Json(sample_config()),
        )
        .await
    });

    // Park until A is *known* to be inside its persist window (holding the
    // proxy lock, start_cancellable already returned) — deterministic, no
    // sleep.
    persist_entered.await.expect("persist_after_start never entered");

    // B's Stop needs the same proxy lock A is holding through its persist;
    // it cannot run until A's whole critical section — persist included —
    // completes. Spawn it so it queues rather than blocking this task.
    let state_b = state.clone();
    let stop = tokio::spawn(async move { handle_stop(axum::extract::State(state_b)).await });

    // Let A's persist proceed. Only once it (and the rest of A's critical
    // section) finishes does the lock free up for B.
    persist_gate.notify_one();

    let _ = start.await.expect("A task panicked").expect("A's start must succeed");
    let _ = stop.await.expect("B task panicked").expect("B's stop must succeed");

    assert_eq!(
        target::load(&dir),
        Target::Off,
        "a Stop dispatched while Start was mid-persist must win: it must not be reverted back to \
         Connected by the Start's own persist finishing later"
    );
}

#[skuld::test]
async fn a_second_start_cannot_begin_while_the_first_is_still_persisting() {
    // `handle_start`'s single-occupancy `in_flight` guard holds until the
    // persist has completed — so two overlapping starts can
    // never have their persist windows in flight together. A second Start
    // dispatched while the first is mid-persist is rejected with 409.
    let dir = tempfile::tempdir().unwrap().keep();
    let (state, persist_gate, persist_entered) = ipc_state_with_persist_gate(dir.clone());

    let state_a = state.clone();
    let start_a = tokio::spawn(async move {
        handle_start(
            axum::extract::State(state_a),
            axum::http::HeaderMap::new(),
            Json(sample_config()),
        )
        .await
    });

    persist_entered.await.expect("persist_after_start never entered");

    // B's Start while A is mid-persist: must be rejected outright (409-
    // equivalent `StartHandlerError::Concurrent`) rather than being admitted
    // to race A's still-in-flight preference write.
    let state_b = state.clone();
    let start_b = handle_start(
        axum::extract::State(state_b),
        axum::http::HeaderMap::new(),
        Json(sample_config()),
    )
    .await;
    assert!(
        matches!(start_b, Err(StartHandlerError::Concurrent)),
        "a second start must be rejected (StartHandlerError::Concurrent) while the first is still persisting"
    );

    persist_gate.notify_one();
    let _ = start_a.await.expect("A task panicked").expect("A's start must succeed");
}

#[skuld::test]
fn ipc_start_never_engages_the_cover_even_on_failure() {
    // `handle_start` hardcodes `Coverage::Uncovered`: no wire signal can make an IPC-driven start covered; the only
    // covered start is the bridge's own boot-time reconcile, which bypasses IPC. A failed IPC start therefore never
    // leaves the host fail-closed, whatever header a client sends.
    rt().block_on(async {
        let path = test_socket_path("ipc-start-uncovered");
        let server = IpcServer::bind(&path, failing_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let mut client = TestClient::connect(&path).await;
        consume(post_start(&mut client, &sample_config(), "t").await).await;
        let status = get_status(&mut client).await;
        assert!(
            !status.blocked_until_connected,
            "an IPC-driven start must never stay fail-closed on failure"
        );
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn reload_request_reloads_proxy() {
    rt().block_on(async {
        let path = test_socket_path("reload");
        let pm = mock_proxy();
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // Start first
        consume(post_start(&mut client, &sample_config(), "t").await).await;

        // Reload
        assert_eq!(consume(post_reload(&mut client, &sample_config()).await).await, 200);

        // Should still be running after reload
        let status = get_status(&mut client).await;
        assert_eq!(status.state, ConnectionState::Connected, "after Reload");

        // Cleanup
        consume(post_stop(&mut client).await).await;

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// Build an `IpcState` directly, over a routing that owns `dir` (what `handle_start`/`handle_reload` persist
/// through), without the persist-gate machinery `ipc_state_with_persist_gate` adds.
fn ipc_state_with_dir(dir: PathBuf) -> Arc<IpcState<MockProxy, MockRouting>> {
    ipc_state_with_dir_and_proxy(dir, MockProxy::new())
}

/// As [`ipc_state_with_dir`], but with a caller-supplied `MockProxy` — for a
/// test that needs its `start` calls to behave differently across a
/// start/reload sequence (e.g. succeed then fail).
fn ipc_state_with_dir_and_proxy(dir: PathBuf, proxy: MockProxy) -> Arc<IpcState<MockProxy, MockRouting>> {
    ipc_state(Arc::new(Mutex::new(ProxyManager::new(
        proxy,
        MockRouting::new(dir),
        OwnGroup::unneeded(),
    ))))
}

#[skuld::test]
async fn reload_persists_the_new_config_on_the_hot_swap_path() {
    // 4d0e66d7: a reload whose config is structurally the same (only
    // filters differ) takes `ProxyManager::reload`'s fast, hot-swap path,
    // which never calls `start_cancellable` — so nothing wrote the new
    // config to the persisted target until this handler does. Left
    // unpersisted, a crash right after this reload would recover with the
    // PRE-reload filters, silently reverting the swap.
    let dir = tempfile::tempdir().unwrap().keep();
    let state = ipc_state_with_dir(dir.clone());

    let _ = handle_start(
        axum::extract::State(state.clone()),
        axum::http::HeaderMap::new(),
        Json(sample_config()),
    )
    .await
    .expect("start must succeed");

    let mut reloaded = sample_config();
    reloaded.filters = vec![hole_common::config::FilterRule {
        address: "example.com".to_string(),
        matching: hole_common::config::MatchType::Exactly,
        action: hole_common::config::FilterAction::Block,
    }];

    let _ = handle_reload(axum::extract::State(state.clone()), Json(reloaded.clone()))
        .await
        .expect("reload must succeed");

    match target::load(&dir) {
        Target::Connected { config } => assert_eq!(
            *config, reloaded,
            "a hot-swapped reload must persist the NEW config, filters included"
        ),
        other => panic!("expected Target::Connected after a successful reload, got {other:?}"),
    }
}

#[skuld::test]
async fn reload_persists_the_new_config_on_the_stop_start_path() {
    // 4d0e66d7: a reload whose config differs structurally (here,
    // `local_port`) takes `ProxyManager::reload`'s slow stop+start path,
    // which calls `ProxyManager::start` directly — the ProxyManager-level
    // entry point that, like `handle_start`'s own call to
    // `start_cancellable`, never persists on its own (persistence is this
    // IPC layer's job, same division `persist_after_start` already keeps
    // for a plain Start).
    let dir = tempfile::tempdir().unwrap().keep();
    let state = ipc_state_with_dir(dir.clone());

    let _ = handle_start(
        axum::extract::State(state.clone()),
        axum::http::HeaderMap::new(),
        Json(sample_config()),
    )
    .await
    .expect("start must succeed");

    let mut reloaded = sample_config();
    reloaded.local_port = sample_config().local_port + 1;

    let _ = handle_reload(axum::extract::State(state.clone()), Json(reloaded.clone()))
        .await
        .expect("reload must succeed");

    match target::load(&dir) {
        Target::Connected { config } => assert_eq!(
            *config, reloaded,
            "a stop+start reload must persist the NEW config, not the pre-reload one"
        ),
        other => panic!("expected Target::Connected after a successful reload, got {other:?}"),
    }
}

#[skuld::test]
fn a_stopped_server_answers_no_open_connection() {
    rt().block_on(async {
        let path = test_socket_path("run-cancel");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let handle = tokio::spawn(server.run_until(
            async {
                let _ = stopped.await;
            },
            |_| {},
        ));

        // Connect a client so there's an active connection handler task
        let mut client = TestClient::connect(&path).await;
        let status = get_status(&mut client).await;
        assert_eq!(status.state, ConnectionState::Stopped);

        stop.send(()).unwrap();
        handle.await.unwrap();

        // The connection handler should have been aborted by the stop.
        // A subsequent request must fail — the hyper client observes the
        // FIN/RST on the closed connection and errors. If a regression
        // makes send_request hang on a dead connection, the test
        // framework's overall timeout surfaces the hang.
        //
        // ready() is intentionally omitted: the server is already dead, so we're
        // testing that send_request on a broken connection fails.
        #[allow(clippy::disallowed_methods)]
        let result = client
            .sender
            .send_request(
                http::Request::builder()
                    .method("GET")
                    .uri(ROUTE_STATUS)
                    .header("host", "localhost")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await;
        assert!(result.is_err(), "request should fail after server cancellation");
    });
}

#[skuld::test]
fn unknown_route_returns_404() {
    rt().block_on(async {
        let path = test_socket_path("404");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let req = http::Request::builder()
            .method("GET")
            .uri("/v1/nonexistent")
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.send(req).await;
        assert_eq!(resp.status(), 404);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn wrong_method_returns_405() {
    rt().block_on(async {
        let path = test_socket_path("405");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let req = http::Request::builder()
            .method("POST")
            .uri(ROUTE_STATUS)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = client.send(req).await;
        assert_eq!(resp.status(), 405);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

// New endpoint helpers ================================================================================================

async fn get_metrics(client: &mut TestClient) -> MetricsResponse {
    let req = http::Request::builder()
        .method("GET")
        .uri(ROUTE_METRICS)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.send(req).await;
    assert_eq!(resp.status(), 200);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

async fn get_diagnostics(client: &mut TestClient) -> DiagnosticsResponse {
    let req = http::Request::builder()
        .method("GET")
        .uri(ROUTE_DIAGNOSTICS)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.send(req).await;
    assert_eq!(resp.status(), 200);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

// New endpoint tests ==================================================================================================

#[skuld::test]
fn metrics_returns_zeros_when_stopped() {
    rt().block_on(async {
        let path = test_socket_path("metrics-stopped");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let metrics = get_metrics(&mut client).await;

        assert_eq!(metrics.bytes_in, 0);
        assert_eq!(metrics.bytes_out, 0);
        assert_eq!(metrics.speed_in_bps, 0);
        assert_eq!(metrics.speed_out_bps, 0);
        assert_eq!(metrics.uptime_secs, 0);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn metrics_returns_uptime_when_running() {
    rt().block_on(async {
        let path = test_socket_path("metrics-running");
        let pm = mock_proxy();
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // Start proxy
        assert_eq!(consume(post_start(&mut client, &sample_config(), "t").await).await, 200);

        let metrics = get_metrics(&mut client).await;
        // Running but idle: no traffic injected into the mock, so totals are 0.
        assert_eq!(metrics.bytes_in, 0);
        assert_eq!(metrics.bytes_out, 0);
        // uptime_secs should be >= 0 (may be 0 if < 1s elapsed, which is fine)
        // The important thing is no error occurs.

        // Cleanup
        consume(post_stop(&mut client).await).await;

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn metrics_reports_traffic_totals_when_running() {
    rt().block_on(async {
        let path = test_socket_path("metrics-traffic");
        let (pm, traffic) = mock_proxy_with_traffic();
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        assert_eq!(consume(post_start(&mut client, &sample_config(), "t").await).await, 200);

        traffic.bytes_in.fetch_add(1_048_576, Ordering::SeqCst);
        traffic.bytes_out.fetch_add(65_536, Ordering::SeqCst);

        let metrics = get_metrics(&mut client).await;
        assert_eq!(metrics.bytes_in, 1_048_576);
        assert_eq!(metrics.bytes_out, 65_536);

        consume(post_stop(&mut client).await).await;
        let metrics = get_metrics(&mut client).await;
        assert_eq!(metrics.bytes_in, 0, "stopped bridge reports zero totals");
        assert_eq!(metrics.bytes_out, 0);
        assert_eq!(metrics.speed_in_bps, 0, "stopped bridge reports zero speeds");
        assert_eq!(metrics.speed_out_bps, 0);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn metrics_reports_speed_over_window() {
    rt().block_on(async {
        let path = test_socket_path("metrics-speed");
        let (pm, traffic) = mock_proxy_with_traffic();
        let pm_for_shift = Arc::clone(&pm);
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        assert_eq!(consume(post_start(&mut client, &sample_config(), "t").await).await, 200);

        // First poll establishes the rate window.
        let first = get_metrics(&mut client).await;
        assert_eq!(first.speed_in_bps, 0, "no window exists before the first poll");

        // Plumbing-only assertion: bytes arriving between two polls must
        // surface as a nonzero speed. The exact rate math is unit-tested
        // under a paused clock in proxy_manager_tests.rs. The 1ms rewind
        // makes the second poll's `elapsed > 0` structural — without it,
        // both polls landing on the same clock tick would hit the
        // `elapsed.is_zero()` branch and return the previous (zero) speed.
        traffic.bytes_in.fetch_add(1_000_000_000, Ordering::SeqCst);
        pm_for_shift
            .lock()
            .await
            .connection_handle()
            .shift_traffic_window(std::time::Duration::from_millis(1));

        let metrics = get_metrics(&mut client).await;
        assert!(metrics.speed_in_bps > 0, "speed_in_bps must reflect the byte delta");

        consume(post_stop(&mut client).await).await;
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn diagnostics_bridge_running() {
    rt().block_on(async {
        let path = test_socket_path("diag-running");
        let pm = mock_proxy();
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // Start proxy
        assert_eq!(consume(post_start(&mut client, &sample_config(), "t").await).await, 200);

        let diag = get_diagnostics(&mut client).await;
        assert_eq!(diag.app, "ok");
        assert_eq!(diag.bridge, "ok");
        assert_eq!(diag.network, "ok"); // MockRouting names a default route
                                        // vpn_server and internet are always "unknown" on the wire — the
                                        // GUI computes them from the selected ServerEntry's persisted
                                        // validation state.
        assert_eq!(diag.vpn_server, "unknown");
        assert_eq!(diag.internet, "unknown");

        // Cleanup
        consume(post_stop(&mut client).await).await;

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn diagnostics_network_error_when_gateway_unavailable() {
    rt().block_on(async {
        let path = test_socket_path("diag-net-err");
        let server = IpcServer::bind(&path, gateway_failing_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let diag = get_diagnostics(&mut client).await;

        // Bridge IPC is up; the host has no detectable default gateway.
        assert_eq!(diag.app, "ok");
        assert_eq!(diag.bridge, "ok");
        assert_eq!(diag.network, "error");
        // vpn_server and internet are always "unknown" on the wire — the
        // GUI computes them from the selected ServerEntry's persisted
        // validation state.
        assert_eq!(diag.vpn_server, "unknown");
        assert_eq!(diag.internet, "unknown");

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// Hole's own routes stand in the table for the whole session: they are no way to the network.
#[skuld::test]
fn the_network_light_follows_the_machines_own_default_routes_during_a_session() {
    rt().block_on(async {
        let path = test_socket_path("diag-own-default");
        let routing = MockRouting::new(tempfile::tempdir().unwrap().keep());
        let own_default_routes = Arc::clone(&routing.own_default_routes);
        let pm = Arc::new(Mutex::new(ProxyManager::new(
            MockProxy::new(),
            routing,
            OwnGroup::unneeded(),
        )));
        let server = IpcServer::bind(&path, pm, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        assert_eq!(consume(post_start(&mut client, &sample_config(), "t").await).await, 200);

        let route = || Some(mock_default_route());
        for (ipv4, ipv6, light) in [
            (route(), route(), "ok"),
            (route(), None, "ok"),
            (None, route(), "ok"),
            (None, None, "error"),
        ] {
            let routes = Upstream { ipv4, ipv6 };
            *own_default_routes.lock().unwrap() = routes.clone();
            assert_eq!(get_diagnostics(&mut client).await.network, light, "{routes:?}");
        }

        consume(post_stop(&mut client).await).await;
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// The diagnostics poll runs with no session (and so no `server_ip`) —
/// `ProxyManager::has_default_route` must not go through the server-scoped
/// `Routing::default_gateway`, which a probe with no server could not even
/// call correctly. `server_gateway_failing_proxy` fails ONLY the
/// server-scoped method, so this would read `network: "error"` if
/// diagnostics routed through it instead.
#[skuld::test]
fn the_diagnostics_probe_does_not_take_a_server() {
    rt().block_on(async {
        let path = test_socket_path("diag-no-server");
        let server = IpcServer::bind(&path, server_gateway_failing_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let diag = get_diagnostics(&mut client).await;
        assert_eq!(diag.network, "ok");

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn diagnostics_proxy_stopped() {
    rt().block_on(async {
        let path = test_socket_path("diag-stopped");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let diag = get_diagnostics(&mut client).await;

        // Bridge IPC is up (we are handling this request); the proxy is stopped
        // but no operation has failed, so `pm.last_error()` is None and the
        // diagnostics handler reports `bridge = "ok"`. App is always "ok" by
        // convention (bridge can't observe the GUI directly). Network is
        // computed from the host's default gateway and the MockRouting returns
        // Ok. vpn_server and internet are always "unknown" on the wire — the
        // GUI computes them from the selected ServerEntry's persisted
        // validation state.
        assert_eq!(diag.app, "ok");
        assert_eq!(diag.bridge, "ok");
        assert_eq!(diag.network, "ok");
        assert_eq!(diag.vpn_server, "unknown");
        assert_eq!(diag.internet, "unknown");

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn diagnostics_bridge_error_after_failed_start() {
    rt().block_on(async {
        let path = test_socket_path("diag-bridge-err");
        let server = IpcServer::bind(&path, gateway_failing_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;

        // Trigger a failed start so ProxyManager.last_error is populated.
        // The gateway-failing mock makes default_gateway return Err, which
        // ProxyManager::start records via inspect_err.
        let resp = post_start(&mut client, &sample_config(), "t").await;
        assert_eq!(resp.status(), 500);
        let _ = resp.into_body().collect().await;

        let diag = get_diagnostics(&mut client).await;
        // Bridge IPC is up but the most recent operation failed — this is
        // exactly the situation the old hardcoded "ok" was masking.
        assert_eq!(diag.app, "ok");
        assert_eq!(diag.bridge, "error");

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// PII guarantee: a failed start populates `last_error` (which can carry
/// a path/hostname), but `StatusResponse.error` surfaces only the path-free
/// death reason — None here, since a failed start is not an out-of-band death.
/// So the rich error never reaches the GUI toast even though diagnostics see it.
#[skuld::test]
fn status_error_excludes_failed_start_detail() {
    rt().block_on(async {
        let path = test_socket_path("status-no-pii");
        let server = IpcServer::bind(&path, gateway_failing_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_start(&mut client, &sample_config(), "t").await;
        assert_eq!(resp.status(), 500);
        let _ = resp.into_body().collect().await;

        let status = get_status(&mut client).await;
        assert_eq!(
            status.error, None,
            "failed-start detail must not reach StatusResponse.error"
        );
        // Diagnostics still see the failure via last_error (covered by
        // diagnostics_bridge_error_after_failed_start).

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// A failed start's cause reaches bridge.log, not the toast.
#[skuld::test]
async fn a_failed_start_logs_the_cause_the_toast_points_at() {
    let (subscriber, writer) = redacting_capture();
    let result = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::handle_start(
            axum::extract::State(ipc_state(gateway_failing_proxy())),
            axum::http::HeaderMap::new(),
            Json(sample_config()),
        )
        .await
    };

    let Err(super::StartHandlerError::Failed(StartError::Failed { message })) = result else {
        panic!("expected a generic start failure");
    };
    assert_eq!(
        message, "gateway detection failed: Could not read the system routing table. See bridge.log for details.",
        "the toast text must stay the fixed sentence"
    );
    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_GATEWAY_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

/// The diagnostics poll reports only "error"; the cause belongs in bridge.log.
#[skuld::test]
async fn a_failed_network_probe_logs_the_cause() {
    let (subscriber, writer) = redacting_capture();
    let Json(diag) = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::handle_diagnostics(axum::extract::State(ipc_state(gateway_failing_proxy()))).await
    };

    assert_eq!(diag.network, "error", "the diagnostics payload must stay as it was");
    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_GATEWAY_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

// Failure sites log the cause chain ===================================================================================
//
// Each handler answers a failure with a fixed, PII-free sentence; the cause behind
// it belongs in bridge.log. The causes below are carried by `source()` only, so a
// site that logs only the error's `Display` loses them.

/// A started session whose stop can be made to fail, or whose liveness can be
/// made to report dead.
async fn started_proxy() -> (
    Arc<Mutex<ProxyManager<MockProxy, MockRouting>>>,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    let state_dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(state_dir);
    let mock = MockProxy::new();
    let fail_stop = Arc::clone(&mock.fail_stop);
    let crashed = Arc::clone(&mock.crashed);
    let proxy = Arc::new(Mutex::new(ProxyManager::new(mock, routing, OwnGroup::unneeded())));
    proxy.lock().await.start(&sample_config()).await.expect("mock start");
    (proxy, fail_stop, crashed)
}

/// [`sample_config`] with a change that a running session takes only by a restart.
fn restarting_config() -> ProxyConfig {
    let mut config = sample_config();
    config.local_port += 1;
    config
}

#[skuld::test]
async fn a_failed_stop_logs_the_cause() {
    let (proxy, fail_stop, _crashed) = started_proxy().await;
    fail_stop.store(true, Ordering::SeqCst);
    let (subscriber, writer) = redacting_capture();
    let result = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::handle_stop(axum::extract::State(ipc_state(proxy))).await
    };

    assert!(result.is_ok(), "the proxy is down all the same");
    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_ROOT_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

#[skuld::test]
async fn a_failed_reload_logs_the_cause() {
    let routing = MockRouting::new(tempfile::tempdir().unwrap().keep());
    let fail_gateway = Arc::clone(&routing.fail_gateway);
    let mut pm = ProxyManager::new(MockProxy::new(), routing, OwnGroup::unneeded());
    pm.start(&sample_config()).await.unwrap();
    fail_gateway.store(true, Ordering::SeqCst);
    let state = ipc_state(Arc::new(Mutex::new(pm)));
    let (subscriber, writer) = redacting_capture();
    let result = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::handle_reload(axum::extract::State(state), Json(restarting_config())).await
    };

    let Err((_, Json(body))) = result else {
        panic!("a failed reload must be reported");
    };
    assert_eq!(
        body.message, "gateway detection failed: Could not read the system routing table. See bridge.log for details.",
        "the toast text must stay the fixed sentence"
    );
    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_GATEWAY_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

/// The poll that notices a dead session also tears it down; a failed teardown
/// is logged, `status` and `metrics` alike. The poll does not wait for it, and it has the proxy until it ends.
#[skuld::test]
async fn a_failed_teardown_after_a_dead_session_logs_the_cause_on_status() {
    let (proxy, fail_stop, crashed) = started_proxy().await;
    fail_stop.store(true, Ordering::SeqCst);
    crashed.store(true, Ordering::SeqCst);
    let (subscriber, writer) = redacting_capture();
    {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        let _ = super::handle_status(axum::extract::State(ipc_state(Arc::clone(&proxy)))).await;
        drop(proxy.lock().await);
    }

    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_ROOT_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

#[skuld::test]
async fn a_failed_teardown_after_a_dead_session_logs_the_cause_on_metrics() {
    let (proxy, fail_stop, crashed) = started_proxy().await;
    fail_stop.store(true, Ordering::SeqCst);
    crashed.store(true, Ordering::SeqCst);
    let (subscriber, writer) = redacting_capture();
    {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        let _ = super::handle_metrics(axum::extract::State(ipc_state(Arc::clone(&proxy)))).await;
        drop(proxy.lock().await);
    }

    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_ROOT_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

/// Asked for by the user, or by the process's end: no failure.
#[skuld::test]
async fn a_cancelled_reload_is_not_logged_as_a_failure() {
    let (proxy, _fail_stop, _crashed) = started_proxy().await;
    let state = ipc_state(proxy);
    let (subscriber, writer) = redacting_capture();
    let result = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        let mut reload = Box::pin(super::handle_reload(
            axum::extract::State(Arc::clone(&state)),
            Json(restarting_config()),
        ));
        assert!(poll_once(reload.as_mut()).is_pending());
        state.lifecycle.stop_starts();
        reload.await
    };

    let Err((_, Json(body))) = result else {
        panic!("the reload was not cancelled");
    };
    assert_eq!(body.message, ProxyError::Cancelled.to_string());
    let log = writer.snapshot();
    assert!(!log.contains("ERROR"), "{log}");
}

/// A manager whose routing's intent file cannot be written: a directory occupies the file's name, a real OS failure
/// of the write alone.
fn proxy_whose_intent_cannot_be_saved() -> Arc<Mutex<ProxyManager<MockProxy, MockRouting>>> {
    let state_dir = tempfile::tempdir().unwrap().keep();
    std::fs::create_dir(state_dir.join(lockdown_state::STATE_FILE_NAME)).unwrap();
    mock_proxy_in(state_dir)
}

/// A kill switch the bridge cannot persist fails loudly over the socket: a silent 200 would make the GUI believe
/// lockdown is armed when nothing was written.
#[skuld::test]
fn lockdown_post_that_cannot_save_answers_500() {
    rt().block_on(async {
        let path = test_socket_path("lockdown-unsaved");
        let server = IpcServer::bind(&path, proxy_whose_intent_cannot_be_saved(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let resp = post_lockdown(&mut client, true).await;
        assert_eq!(
            resp.status(),
            500,
            "a lockdown POST whose intent cannot be saved must error, not silently succeed"
        );
        let body = parse_error_body(resp).await;
        assert_eq!(
            body.message, "the kill-switch setting could not be saved",
            "the body is a written sentence, not the internal error's text"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// A directory where the intent file belongs: the intent cannot be saved. The message says only that the
/// setting was not saved; why is in bridge.log.
#[skuld::test]
async fn a_kill_switch_off_that_cannot_save_logs_why() {
    let (subscriber, writer) = redacting_capture();
    let state = ipc_state(proxy_whose_intent_cannot_be_saved());
    let result = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::handle_lockdown(
            axum::extract::State(state),
            axum::http::HeaderMap::new(),
            Json(LockdownRequest { enabled: false }),
        )
        .await
    };

    let Err((_, Json(body))) = result else {
        panic!("an unsaved intent must be reported");
    };
    assert_eq!(
        body.message,
        "the network was unblocked, but the kill-switch setting could not be saved"
    );
    let log = writer.snapshot();
    let cause = unsaved_intent_cause();
    assert!(
        log.contains(&format!("error.sources=[{cause}")),
        "bridge.log must name the cause: {log}"
    );
}

/// The kill switch turned on logs the `StoreError`: it is the only thing that can fail the toggle.
#[skuld::test]
async fn a_failed_kill_switch_on_logs_the_store_error() {
    let (subscriber, writer) = redacting_capture();
    let state = ipc_state(proxy_whose_intent_cannot_be_saved());
    let result = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::handle_lockdown(
            axum::extract::State(state),
            axum::http::HeaderMap::new(),
            Json(LockdownRequest { enabled: true }),
        )
        .await
    };

    let Err((_, Json(body))) = result else {
        panic!("an unsaved intent must be reported");
    };
    assert_eq!(body.message, "the kill-switch setting could not be saved");
    let log = writer.snapshot();
    let cause = unsaved_intent_cause();
    assert!(
        log.contains(&format!("error={cause}")),
        "bridge.log must carry the cause: {log}"
    );
}

/// The text of the failure `proxy_whose_intent_cannot_be_saved` produces, taken from the store itself.
fn unsaved_intent_cause() -> String {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(lockdown_state::STATE_FILE_NAME)).unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None)
        .unwrap_err()
        .to_string()
}

#[skuld::test]
async fn a_failed_unblock_release_logs_the_cause() {
    let dir = tempfile::tempdir().unwrap().keep();
    let routing = MockRouting::new(dir.clone());
    routing.fail_release.store(true, Ordering::SeqCst);
    let state = ipc_state_over(routing);
    let (subscriber, writer) = redacting_capture();
    let result = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        super::handle_unblock(axum::extract::State(state), naming_none()).await
    };

    let Err((_, Json(body))) = result else {
        panic!("a failed release must be reported");
    };
    assert_eq!(body.message, "the network could not be fully unblocked");
    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_GATEWAY_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

// Cancel tests ========================================================================================================

/// Parse the typed `StartError` from a Start-route 500 body.
async fn start_error_body(resp: http::Response<hyper::body::Incoming>) -> StartError {
    assert_eq!(resp.status(), 500, "expected 500 for a failed start");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

#[skuld::test]
fn cancel_while_start_in_flight_returns_cancelled() {
    // Two concurrent connections. A posts Start against a gated mock so
    // start hangs inside MockProxy::start. B posts Cancel. A's Start response must come back
    // with 500 + "cancelled" promptly (not after the full gate duration,
    // which never elapses in this test).
    rt().block_on(async {
        let path = test_socket_path("cancel-in-flight");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let server = IpcServer::bind(&path, gated_proxy(gate.clone(), entered_tx), "test", lifecycle()).unwrap();
        // Bound the accept loop to exactly the two connections this test
        // uses, instead of running indefinitely. See `run_n` docstring.
        let handle = tokio::spawn(async move { server.run_n(2).await });

        // Connection A: owns its client end. Spawn a task that drives the
        // start request so this test task can issue a cancel concurrently.
        let path_a = path.clone();
        let start_future = tokio::spawn(async move {
            let mut client_a = TestClient::connect(&path_a).await;
            let resp = post_start(&mut client_a, &sample_config(), "t").await;
            (client_a, resp)
        });

        // Park until A is *known* to be inside MockProxy::start (before
        // it awaits the gate). Deterministic — no sleep.
        entered_rx.await.expect("MockProxy::start never entered");

        // Connection B: cancel the in-flight start. Must succeed without
        // waiting for the in-flight Start (which never completes since the
        // gate is not released).
        let mut client_b = TestClient::connect(&path).await;
        let cancel_resp = post_cancel(&mut client_b, "t").await;
        assert_eq!(
            cancel_resp.status(),
            200,
            "cancel must succeed even while start is in flight"
        );

        // Wait for A's Start to return. With cancellation working correctly
        // the select! branch fires, drop-safety unwinds the partial state,
        // and Cancelled is returned promptly. If cancellation regresses,
        // start_future hangs forever and the test framework's overall
        // timeout surfaces the failure.
        let (_client_a, resp_a) = start_future.await.expect("start task panicked");
        assert_eq!(start_error_body(resp_a).await, StartError::Cancelled);

        // Release the gate so the mock's start() future can settle if it
        // is still parked anywhere; harmless no-op if already dropped.
        gate.notify_one();
        // run_n(2) returns once both connections are handled; abort is a
        // belt-and-suspenders cleanup.
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn cancel_before_start_is_pre_armed_and_consumed() {
    // A cancel arriving before any start is in flight pre-arms a flag
    // that the next start consumes. The next Start returns 500 +
    // "cancelled" immediately without even attempting to acquire the
    // proxy mutex or call Proxy::start.
    rt().block_on(async {
        let path = test_socket_path("cancel-prearm");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        // Single client connection — use run_once to avoid long-lived
        // accept polling on Windows.
        let handle = tokio::spawn(async move { server.run_once().await });

        let mut client = TestClient::connect(&path).await;

        // Pre-arm: cancel attempt A with no start in flight — still 200 Ack.
        let resp = post_cancel(&mut client, "A").await;
        assert_eq!(consume(resp).await, 200);

        // Start carrying the SAME attempt id A — rejected as cancelled,
        // consuming the named pre-arm.
        let start_resp = post_start(&mut client, &sample_config(), "A").await;
        assert_eq!(start_error_body(start_resp).await, StartError::Cancelled);

        // A second start (a different attempt B) with no pre-arm succeeds.
        assert_eq!(consume(post_start(&mut client, &sample_config(), "B").await).await, 200);

        // Cleanup
        consume(post_stop(&mut client).await).await;

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn cancel_with_no_start_is_ack_idempotent() {
    // Double-cancel with no start in flight — both 200. The pre-arm flag
    // is idempotent: arming it twice is equivalent to arming it once.
    rt().block_on(async {
        let path = test_socket_path("cancel-noop");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });

        let mut client = TestClient::connect(&path).await;

        assert_eq!(consume(post_cancel(&mut client, "t").await).await, 200);
        assert_eq!(consume(post_cancel(&mut client, "t").await).await, 200);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn concurrent_start_is_rejected_with_conflict() {
    // Client A holds a start parked inside MockProxy::start on the gate. Client B
    // sends a second Start concurrently. B must be rejected with 409
    // Conflict rather than silently overwriting A's token slot — the
    // slot is single-occupancy because a Cancel targets exactly one
    // in-flight start.
    rt().block_on(async {
        let path = test_socket_path("concurrent-start");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let server = IpcServer::bind(&path, gated_proxy(gate.clone(), entered_tx), "test", lifecycle()).unwrap();
        // 3 connections: A start, B start, C cancel.
        let handle = tokio::spawn(async move { server.run_n(3).await });

        // Client A parks inside MockProxy::start.
        let path_a = path.clone();
        let a_future = tokio::spawn(async move {
            let mut client_a = TestClient::connect(&path_a).await;
            let resp = post_start(&mut client_a, &sample_config(), "t").await;
            (client_a, resp)
        });

        // Park until A is inside MockProxy::start (token registered).
        entered_rx.await.expect("MockProxy::start never entered");

        // Client B sends a concurrent Start and must be rejected.
        let mut client_b = TestClient::connect(&path).await;
        let b_resp = post_start(&mut client_b, &sample_config(), "t").await;
        assert_eq!(
            b_resp.status(),
            409,
            "concurrent start must be rejected with 409 Conflict"
        );
        let b_body = b_resp.into_body().collect().await.unwrap().to_bytes();
        let b_err: ErrorResponse = serde_json::from_slice(&b_body).unwrap();
        assert!(
            b_err.message.contains("already in progress"),
            "unexpected message: {}",
            b_err.message
        );

        // B's rejection must not have perturbed A's token slot — a
        // subsequent cancel must still reach A. Send it.
        let mut client_c = TestClient::connect(&path).await;
        assert_eq!(consume(post_cancel(&mut client_c, "t").await).await, 200);

        // A's start must return Cancelled. If cancellation regresses,
        // a_future hangs and the test framework's timeout surfaces it.
        let (_client_a, a_resp) = a_future.await.expect("A task panicked");
        assert_eq!(start_error_body(a_resp).await, StartError::Cancelled);

        gate.notify_one();
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn stale_prearm_does_not_cancel_unrelated_start() {
    // Attempt A starts and succeeds; a late
    // Cancel(A) loses the race and pre-arms (no in-flight start); the frontend's
    // compensating follow-up Stop fires. The NEXT, unrelated Connect (attempt B)
    // must SUCCEED — the stale pre-arm for A can never match B's id.
    rt().block_on(async {
        let path = test_socket_path("stale-prearm-unrelated");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });

        let mut client = TestClient::connect(&path).await;

        // Attempt A: start succeeds.
        assert_eq!(consume(post_start(&mut client, &sample_config(), "A").await).await, 200);
        // User clicks Cancel late — Start(A) already succeeded, so this Cancel
        // arrives with no in-flight start and pre-arms for A.
        assert_eq!(consume(post_cancel(&mut client, "A").await).await, 200);
        // Frontend's compensating follow-up Stop.
        assert_eq!(consume(post_stop(&mut client).await).await, 200);

        // Attempt B: a brand-new connect. Must NOT consume the stale A arm.
        assert_eq!(
            consume(post_start(&mut client, &sample_config(), "B").await).await,
            200,
            "second, unrelated Connect must succeed — the stale pre-arm for A must not kill it"
        );

        consume(post_stop(&mut client).await).await;
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn named_prearm_still_cancels_its_own_attempt() {
    // The legitimate pre-arm race must still work: a Cancel that beats its own
    // Start's registration (SAME id) still cancels THAT start. Guards against a
    // fix that over-corrects and breaks the race the pre-arm was built for.
    rt().block_on(async {
        let path = test_socket_path("named-prearm-same");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });
        let mut client = TestClient::connect(&path).await;

        assert_eq!(consume(post_cancel(&mut client, "A").await).await, 200); // pre-arm A
        let start = post_start(&mut client, &sample_config(), "A").await; // same id
        assert_eq!(start_error_body(start).await, StartError::Cancelled);
        // A fresh attempt afterward succeeds (the arm was a one-shot for A).
        assert_eq!(consume(post_start(&mut client, &sample_config(), "B").await).await, 200);

        consume(post_stop(&mut client).await).await;
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn prearm_without_arriving_start_does_not_block_future_starts() {
    // Cancel(A) arms with no in-flight start; A's start NEVER arrives and no
    // Stop fires (the case clear-on-stop alone cannot fix). The next unrelated
    // Start(B) must still SUCCEED and self-heal the stale A arm, so a subsequent
    // Start(C) also succeeds.
    rt().block_on(async {
        let path = test_socket_path("prearm-never-arrives");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });
        let mut client = TestClient::connect(&path).await;

        assert_eq!(consume(post_cancel(&mut client, "A").await).await, 200); // arm A, no start
        assert_eq!(consume(post_start(&mut client, &sample_config(), "B").await).await, 200);
        consume(post_stop(&mut client).await).await;
        // Self-heal proven: C is unaffected by the long-dead A arm.
        assert_eq!(consume(post_start(&mut client, &sample_config(), "C").await).await, 200);

        consume(post_stop(&mut client).await).await;
        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn cross_id_cancel_does_not_cancel_unrelated_in_flight_start() {
    // Start(B) parks in-flight on the gate. Cancel(A) (A != B) arrives: it must
    // 200 and pre-arm A WITHOUT signalling B's token. Releasing the gate lets B
    // complete normally (200), proving an unrelated cancel never aborts it.
    rt().block_on(async {
        let path = test_socket_path("cross-id-cancel");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let server = IpcServer::bind(&path, gated_proxy(gate.clone(), entered_tx), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move { server.run_n(2).await });

        // Connection B: a start parked inside MockProxy::start.
        let path_b = path.clone();
        let start_future = tokio::spawn(async move {
            let mut client_b = TestClient::connect(&path_b).await;
            let resp = post_start(&mut client_b, &sample_config(), "B").await;
            (client_b, resp)
        });
        entered_rx.await.expect("MockProxy::start never entered");

        // Connection A: cancel a DIFFERENT attempt. Must 200 and not touch B.
        let mut client_a = TestClient::connect(&path).await;
        assert_eq!(consume(post_cancel(&mut client_a, "A").await).await, 200);

        // Release the gate: B is not cancelled, so it returns 200.
        gate.notify_one();
        let (_client_b, resp_b) = start_future.await.expect("start task panicked");
        assert_eq!(consume(resp_b).await, 200, "an unrelated cancel must not abort B");

        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn concurrent_double_cancel_during_start_both_succeed() {
    // Two Cancel requests arrive on separate connections while a single
    // Start is in flight. Both must succeed with 200 — the cancel path
    // is idempotent, and the second cancel sees the token already
    // signaled and is a no-op that still returns 200. The in-flight
    // Start must return Cancelled promptly.
    rt().block_on(async {
        let path = test_socket_path("double-cancel");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let server = IpcServer::bind(&path, gated_proxy(gate.clone(), entered_tx), "test", lifecycle()).unwrap();
        // 3 connections: A start, B cancel, C cancel.
        let handle = tokio::spawn(async move { server.run_n(3).await });

        // Client A parks inside MockProxy::start.
        let path_a = path.clone();
        let a_future = tokio::spawn(async move {
            let mut client_a = TestClient::connect(&path_a).await;
            let resp = post_start(&mut client_a, &sample_config(), "t").await;
            (client_a, resp)
        });
        entered_rx.await.expect("MockProxy::start never entered");

        // Two concurrent cancels on separate connections.
        let path_b = path.clone();
        let b_task = tokio::spawn(async move {
            let mut client = TestClient::connect(&path_b).await;
            post_cancel(&mut client, "t").await
        });
        let path_c = path.clone();
        let c_task = tokio::spawn(async move {
            let mut client = TestClient::connect(&path_c).await;
            post_cancel(&mut client, "t").await
        });

        let b_resp = b_task.await.unwrap();
        let c_resp = c_task.await.unwrap();
        assert_eq!(b_resp.status(), 200);
        assert_eq!(c_resp.status(), 200);

        // A's start returns Cancelled. If cancellation regresses,
        // a_future hangs and the test framework's timeout surfaces it.
        let (_client_a, a_resp) = a_future.await.expect("A task panicked");
        assert_eq!(start_error_body(a_resp).await, StartError::Cancelled);

        gate.notify_one();
        handle.abort();
        let _ = handle.await;
    });
}

// The socket's access list (Windows only) =============================================================================

#[cfg(target_os = "windows")]
const GROUP_SID: &str = "S-1-5-21-1234567890-1234567890-1234567890-1093";
#[cfg(target_os = "windows")]
const MEMBER_SID: &str = "S-1-5-21-1234567890-1234567890-1234567890-1001";
/// A member that is not a user: Windows lists a well-known SID the same way.
#[cfg(target_os = "windows")]
const WELL_KNOWN_MEMBER_SID: &str = "S-1-5-4";

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_access_list_names_the_group_then_each_member() {
    let sddl = crate::ipc::build_sddl(GROUP_SID, &[MEMBER_SID.to_owned(), WELL_KNOWN_MEMBER_SID.to_owned()]);

    assert_eq!(
        sddl,
        format!(
            "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{GROUP_SID})(A;;GA;;;{MEMBER_SID})(A;;GA;;;{WELL_KNOWN_MEMBER_SID})"
        )
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_access_list_of_a_group_without_members_is_the_group_alone() {
    assert_eq!(
        crate::ipc::build_sddl(GROUP_SID, &[]),
        format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{GROUP_SID})")
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_access_list_leaves_out_a_member_that_is_not_a_sid() {
    // Text that would close the entry and open one for Everyone.
    let injection = "S-1-1-0)(A;;GA;;;S-1-1-0";

    let sddl = crate::ipc::build_sddl(GROUP_SID, &[injection.to_owned(), MEMBER_SID.to_owned()]);

    assert_eq!(
        sddl,
        format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{GROUP_SID})(A;;GA;;;{MEMBER_SID})")
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn is_valid_sid_string_accepts_valid() {
    assert!(crate::ipc::is_valid_sid_string("S-1-5-21-1234567890-1001"));
    assert!(crate::ipc::is_valid_sid_string("S-1-1-0"));
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn is_valid_sid_string_rejects_invalid() {
    assert!(!crate::ipc::is_valid_sid_string(""));
    assert!(!crate::ipc::is_valid_sid_string("not-a-sid"));
    assert!(!crate::ipc::is_valid_sid_string("S-1-1-0)(A;;GA;;;S-1-1-0"));
    assert!(!crate::ipc::is_valid_sid_string("S-1-1-0 "));
}

/// Text that is not a SID, with a piece of it on a second line.
#[cfg(target_os = "windows")]
const PLANTED_SID_TEXT: &str = "hunter2-SECRET
second-line-SECRET";

/// Everything `body` logs at any level, as text.
#[cfg(target_os = "windows")]
fn logs_of(body: impl FnOnce()) -> String {
    use tracing_subscriber::layer::SubscriberExt;

    let writer = crate::test_support::log_capture::VecWriter::new();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer.clone())
            .with_ansi(false),
    );
    {
        let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
        body();
    }
    writer.snapshot_string()
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_dacl_builder_logs_no_text_of_a_sid_it_rejects() {
    let mut sddl = String::new();
    let logs = logs_of(|| sddl = crate::ipc::build_sddl(GROUP_SID, &[PLANTED_SID_TEXT.to_owned()]));

    assert!(!sddl.contains("SECRET"), "a rejected SID reached the SDDL: {sddl}");
    assert!(logs.contains("malformed SID"), "the rejection was not reported: {logs}");
    assert!(!logs.contains("SECRET"), "the rejected text reached the log: {logs}");
    assert!(!logs.contains("hunter2"), "the rejected text reached the log: {logs}");
}

// The access list a bind sets (Windows only) ==========================================================================

/// The trustees `sddl` names in entries of its own, in order: the entries a folder passed down are left out.
#[cfg(target_os = "windows")]
fn own_trustees(sddl: &str) -> Vec<String> {
    crate::test_support::dacl::aces(sddl)
        .into_iter()
        .filter(|ace| !ace.is_inherited())
        .map(|ace| ace.trustee)
        .collect()
}

/// The trustees a socket must name of its own for `group_sid` and `member_sids`, as Windows prints them. Written out
/// here, not built by the code under test.
#[cfg(target_os = "windows")]
fn printed_trustees(group_sid: &str, member_sids: &[&str]) -> Vec<String> {
    let mut sddl = format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{group_sid})");
    for member in member_sids {
        sddl.push_str(&format!("(A;;GA;;;{member})"));
    }
    own_trustees(&crate::test_support::dacl::printed_sddl(&sddl))
}

/// The group and members are stated here, so this does not depend on whether the machine has a `hole` group.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_access_list_set_on_a_socket_names_the_group_and_each_member() {
    let path = test_socket_path("set-access-list");
    let _listener = crate::socket::LocalListener::bind_restricted(&path).unwrap();

    crate::ipc::set_access_list(
        &path,
        GROUP_SID,
        &[MEMBER_SID.to_owned(), WELL_KNOWN_MEMBER_SID.to_owned()],
    )
    .unwrap();

    assert_eq!(
        own_trustees(&crate::test_support::dacl::dacl_sddl(&path)),
        printed_trustees(GROUP_SID, &[MEMBER_SID, WELL_KNOWN_MEMBER_SID])
    );
    let _ = std::fs::remove_file(&path);
}

/// An access list holds 64 KB. A group with more members than fit must still be admitted as a group: its members who
/// have signed in since they joined carry it in their tokens.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_member_list_too_long_for_an_access_list_still_admits_the_group() {
    let path = test_socket_path("long-access-list");
    let _listener = crate::socket::LocalListener::bind_restricted(&path).unwrap();
    let members: Vec<String> = (0..3000)
        .map(|n| format!("S-1-5-21-1234567890-1234567890-1234567890-{}", 2000 + n))
        .collect();

    let result = crate::ipc::set_access_list(&path, GROUP_SID, &members);

    let error = result
        .expect_err("3000 members fitted into one access list")
        .to_string();
    assert!(
        error.contains("3000 members") && error.contains("the group alone is admitted"),
        "the error does not say what the socket was left with: {error}"
    );
    assert_eq!(
        own_trustees(&crate::test_support::dacl::dacl_sddl(&path)),
        printed_trustees(GROUP_SID, &[])
    );
    let _ = std::fs::remove_file(&path);
}

/// The trustees a socket's own entries must name for the `hole` group as the account database holds it now, as
/// Windows prints them. Without a `hole` group that is SYSTEM and Administrators.
#[cfg(target_os = "windows")]
fn trustees_of_the_group_now() -> Vec<String> {
    let sddl = match crate::group::group_sid().expect("the lookup of the `hole` group") {
        Some(group) => {
            let members = crate::group::member_sids().expect("the members of a `hole` group that exists");
            crate::ipc::build_sddl(&group, &members)
        }
        None => crate::ipc::SDDL_BASE.to_owned(),
    };
    // Windows prints some SIDs as aliases, so both sides go through its printer.
    own_trustees(&crate::test_support::dacl::printed_sddl(&sddl))
}

/// `IpcServer::bind` is the bind every bridge makes, and each one sets the socket's access list from the account
/// database as it is at that moment. A second bind of the same path is a bridge restart.
///
/// What this shows depends on the machine. Without a `hole` group it shows the two base entries; with one, the group
/// and each member. That a member's own entry admits a user whose token has no group is the installed test's to show
/// (`msi-installer/tests/installed/test_member_access.py`): it needs a second token.
#[cfg(target_os = "windows")]
#[skuld::test]
fn every_bind_sets_the_access_list_the_account_database_gives() {
    use crate::test_support::dacl::{aces, dacl_sddl};

    let expected = trustees_of_the_group_now();
    let path = test_socket_path("access-list");

    for bind in ["first", "second"] {
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();

        let sddl = dacl_sddl(&path);
        assert_eq!(
            own_trustees(&sddl),
            expected,
            "the {bind} bind did not set the access list the group gives: {sddl}"
        );
        assert!(
            aces(&sddl)
                .iter()
                .filter(|ace| !ace.is_inherited())
                .all(|ace| ace.kind == "A" && ace.rights == "FA"),
            "the {bind} bind set an entry that is not full control: {sddl}"
        );

        drop(server);
    }
}

/// A request to a running bridge to refresh its socket's access list sets what the account database says. The list
/// is replaced beforehand by one naming a group and a member stated here (no machine has them), so the two lists
/// differ whether or not the machine has a `hole` group. That the user the request admits is one the socket refused
/// before is the installed test's to show (`test_grant_access_admits_a_user_while_the_bridge_runs`): it needs a second
/// token.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_refresh_request_sets_the_access_list_the_account_database_gives() {
    use crate::test_support::dacl::dacl_sddl;

    rt().block_on(async {
        let path = test_socket_path("refresh-access");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let expected = trustees_of_the_group_now();
        crate::ipc::set_access_list(&path, GROUP_SID, &[MEMBER_SID.to_owned()]).unwrap();
        assert_ne!(
            own_trustees(&dacl_sddl(&path)),
            expected,
            "the list set beforehand is the one the account database gives, so the request could change nothing"
        );
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let status = post_refresh_access(&mut client).await.status();
        let sddl = dacl_sddl(&path);

        assert_eq!(status, 200, "the request was not served");
        assert_eq!(
            own_trustees(&sddl),
            expected,
            "the request did not set the access list the group gives: {sddl}"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// A bridge whose socket's name is gone cannot set its list, for real on both platforms: the set names the socket by
/// path. The refresh must say so, with a written sentence and not the error's text, which names a path.
#[skuld::test]
fn a_refresh_that_cannot_set_the_access_list_answers_500() {
    rt().block_on(async {
        let path = test_socket_path("refresh-access-unset");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let mut client = TestClient::connect(&path).await;
        std::fs::remove_file(&path).expect("the socket's name, removed after the client connected");

        let resp = post_refresh_access(&mut client).await;

        assert_eq!(
            resp.status(),
            500,
            "a refresh that set nothing must error, not answer success"
        );
        let body = parse_error_body(resp).await;
        assert_eq!(
            body.message, "the bridge could not set its socket's access list from the hole group",
            "the body is a written sentence, not the internal error's text"
        );

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

/// Asks a bridge whose admissions fail with `failures`, the last first, to refresh. The answer's status, and what the
/// admissions made by then were told of.
fn refresh_with_admission_failures(
    name: &str,
    failures: Vec<RoutingError>,
) -> (
    http::StatusCode,
    Vec<Option<tun_engine::routing::failclosed::OwnPrograms>>,
) {
    rt().block_on(async {
        let path = test_socket_path(name);
        let routing = MockRouting::new(tempfile::tempdir().unwrap().keep());
        *routing.admission_failures.lock().unwrap() = failures;
        let admissions = Arc::clone(&routing.admissions);
        let pm = ProxyManager::new(MockProxy::new(), routing, group_taken(501));
        let proxy = Arc::new(Mutex::new(pm));
        let server = IpcServer::bind(&path, proxy, "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let mut client = TestClient::connect(&path).await;

        let status = post_refresh_access(&mut client).await.status();
        let admitted = admissions.lock().unwrap().clone();

        drop(client);
        handle.abort();
        let _ = handle.await;
        (status, admitted)
    })
}

/// `grant-access` may have just made the group, and a block that is up must then let the bridge out at once. Another
/// program changing the firewall rules meanwhile costs another try.
#[skuld::test]
fn a_refresh_admits_the_bridges_own_traffic_before_it_answers() {
    let own = programs_named(Some(501), None);
    assert_eq!(
        refresh_with_admission_failures("refresh-admits", vec![]).1,
        std::slice::from_ref(&own)
    );
    let changed = vec![RoutingError::RulesChanged, RoutingError::RulesChanged];
    assert_eq!(
        refresh_with_admission_failures("refresh-admits-again", changed).1,
        [own.clone(), own.clone(), own]
    );
}

/// The person who was added can use the bridge, whatever the firewall said.
#[skuld::test]
fn a_refresh_answers_by_the_access_list_when_the_admission_fails() {
    let expected = refresh_with_admission_failures("refresh-admitted", vec![]);
    let refused = vec![RoutingError::RouteSetup("mock admission failure".into())];
    assert_eq!(
        refresh_with_admission_failures("refresh-not-admitted", refused),
        expected
    );
}

// bind() smoke tests: the bind every bridge makes.

#[skuld::test]
fn bind_accepts_connection() {
    rt().block_on(async {
        let path = test_socket_path("bind-accept");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });
        let stream = LocalStream::connect(&path).await.unwrap();
        drop(stream);
        handle.abort();
        let _ = handle.await;
    });
}

#[skuld::test]
fn bind_status_query() {
    rt().block_on(async {
        let path = test_socket_path("bind-status");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let handle = tokio::spawn(async move {
            server.run_once().await.unwrap();
        });

        let mut client = TestClient::connect(&path).await;
        let status = get_status(&mut client).await;
        assert_eq!(status.state, ConnectionState::Stopped);
        assert_eq!(status.uptime_secs, 0);

        drop(client);
        handle.abort();
        let _ = handle.await;
    });
}

// Socket lifecycle tests ==============================================================================================

/// The name stays, for the next bind to replace.
#[skuld::test]
async fn a_dropped_server_refuses_connections_and_its_path_can_be_bound_again() {
    let path = test_socket_path("bound-again");
    drop(IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap());
    assert!(path.exists(), "the name was removed");
    let refused = LocalStream::connect(&path).await.err().expect("nothing listens");
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused, "{refused}");

    let _server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
    LocalStream::connect(&path).await.unwrap();
}

/// The server waits for a client when the stop comes, and the runtime has no blocking thread to give.
#[skuld::test]
fn a_stopped_server_refuses_connections_while_the_blocking_threads_are_busy() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let path = test_socket_path("busy-threads");
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
        let (release, held) = hold_blocking_thread();
        held.await.unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let mut serve = Box::pin(server.run_until(async { stopped.await.unwrap() }, |_| {}));
        assert!(poll_once(serve.as_mut()).is_pending());

        stop.send(()).unwrap();
        serve.await;

        // Not `LocalStream::connect`, which needs the held thread.
        let refused = crate::socket::Address::new(&path)
            .unwrap()
            .connect()
            .expect_err("the stopped server still listens");
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused, "{refused}");
        release.send(()).unwrap();
    });
}

#[skuld::test]
fn build_cutover_marker_carries_this_processs_identity() {
    let me = cosca::identity::ProcessId::current();
    let m = super::build_cutover_marker(me.to_record().expect("persist this process's identity"));
    assert_eq!(
        cosca::identity::ProcessId::try_from(&m.driver).expect("the marker's driver must restore"),
        me,
        "the marker must name the writing process, not a synthesized record"
    );
}

#[skuld::test]
fn extraction_failure_omits_the_path() {
    // An IPC error message reaches a GUI toast verbatim, so the path-bearing
    // detail must land in bridge.log while the client message stays PII-free.
    use garter::test_utils::WaitableWriter;
    use garter::tracing_test::set_default_in_current_thread;

    let writer = WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    let _g = set_default_in_current_thread(subscriber);

    let e = io::Error::other("read C:\\ProgramData\\hole\\state\\.update-staging\\hole.exe");
    let (code, Json(ErrorResponse { message })) = super::extraction_failure(&e);

    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !message.contains("ProgramData"),
        "message must not carry the path: {message}"
    );
    assert!(
        !message.contains('\\'),
        "message must not carry a path separator: {message}"
    );

    // The path-bearing detail must still reach bridge.log for diagnosis.
    let log = writer.snapshot();
    assert!(log.contains("ProgramData"), "log must carry the redacted detail: {log}");
}

#[skuld::test]
fn an_extraction_refused_by_a_folder_answers_with_the_folder_and_its_fix() {
    use crate::unsafe_folders::{Cause, Purpose, UnsafeFolder, UnsafeFolders};
    let e = io::Error::other(UnsafeFolders {
        purpose: Purpose::Service,
        folders: vec![UnsafeFolder {
            path: "/Library/PrivilegedHelperTools".into(),
            causes: vec![Cause::Mode { mode: 0o777 }, Cause::AccessList],
        }],
    });

    let (code, Json(ErrorResponse { message })) = super::extraction_failure(&e);

    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    for part in [
        "/Library/PrivilegedHelperTools: its mode is 777, its access list lets others change it",
        "sudo chmod go-w '/Library/PrivilegedHelperTools'",
        "sudo chmod -N '/Library/PrivilegedHelperTools'",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
}

/// The answer of [`super::staging_folders_failure`], and what it logged.
fn staging_folders_answer(failure: &StagingFoldersError) -> (StatusCode, String, String) {
    let (subscriber, writer) = redacting_capture();
    let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
    let (code, Json(ErrorResponse { message })) = super::staging_folders_failure(failure);
    (code, message, writer.snapshot())
}

#[skuld::test]
fn an_update_refused_by_the_services_folder_answers_with_the_folder_and_its_fix() {
    use crate::unsafe_folders::{Cause, Purpose, UnsafeFolder, UnsafeFolders};
    let failure = StagingFoldersError::Unsafe(UnsafeFolders {
        purpose: Purpose::UpdateFiles,
        folders: vec![UnsafeFolder {
            path: "/var/db/hole".into(),
            causes: vec![Cause::Owner { uid: 501 }],
        }],
    });

    let (code, message, log) = staging_folders_answer(&failure);

    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        message,
        "Hole does not prepare an update where someone other than root can change it, or in a folder it cannot check. \
         Fix these, then try again.\n\n/var/db/hole: it is owned by uid 501\n\n\
         Run this in Terminal:\n\nsudo chown root:wheel '/var/db/hole'"
    );
    assert!(log.contains("/var/db/hole (it is owned by uid 501)"), "{log}");
}

#[skuld::test]
fn an_update_through_a_bridge_started_by_hand_answers_without_its_folder_and_logs_it() {
    let failure = StagingFoldersError::NotTheService("/Users/someone/state".into());

    let (code, message, log) = staging_folders_answer(&failure);

    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        message,
        "an update needs Hole's installed service, and this bridge was started by hand"
    );
    assert!(log.contains("/Users/someone/state"), "{log}");
}

#[skuld::test]
fn extraction_failure_logs_the_cause_chain() {
    use garter::test_utils::WaitableWriter;
    use garter::tracing_test::set_default_in_current_thread;

    let writer = WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    let _g = set_default_in_current_thread(subscriber);

    let e = crate::test_support::io_error_hiding(crate::test_support::MOCK_ROOT_CAUSE);
    let (_, Json(ErrorResponse { message })) = super::extraction_failure(&e);

    assert_eq!(message, "update extraction failed");
    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_ROOT_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}

// Redaction arming and the IPC boundary ===============================================================================
//
// `203.0.113.7` is RFC 5737 documentation space and appears in no other
// fixture. The registry is process-global and grow-only; these run under
// `cargo nextest`, one process per test.

const REDACT_ADDR: &str = "203.0.113.7";
const REDACT_ENTRY_ID: &str = "8f2a1c04-0000-0000-0000-000000000000";

/// A capture wrapped exactly as production wraps the log-file writer.
fn redacting_capture() -> (
    impl tracing::Subscriber + Send + Sync,
    garter::test_utils::WaitableWriter,
) {
    let writer = garter::test_utils::WaitableWriter::new();
    let sink = writer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || util::redact::RedactingWriter::new(sink.clone()))
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    (subscriber, writer)
}

fn ipc_state(proxy: Arc<Mutex<ProxyManager<MockProxy, MockRouting>>>) -> Arc<IpcState<MockProxy, MockRouting>> {
    let log_dir = tempfile::tempdir().unwrap().keep();
    let state = IpcState::new(proxy, OWN_VERSION, log_dir, PathBuf::new(), lifecycle());
    Arc::new(as_the_service(state))
}

fn redaction_config() -> ProxyConfig {
    let mut config = sample_config();
    config.server.id = REDACT_ENTRY_ID.to_string();
    config.server.server = REDACT_ADDR.into();
    config
}

/// Stands in for the open-ended set of producers the sink exists for: a
/// dependency at the default global `info`, which no per-site edit reaches.
fn emit_third_party_line(addr: &str) {
    tracing::info!(target: "some_dependency::dialer", "creating connection to {addr}:8388");
}

#[skuld::test]
async fn start_request_arms_redaction_before_it_logs() {
    let (subscriber, writer) = redacting_capture();
    let token = hole_common::logging::redact_arm::token_for(REDACT_ENTRY_ID);
    {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        let _ = super::handle_start(
            axum::extract::State(ipc_state(mock_proxy())),
            axum::http::HeaderMap::new(),
            Json(redaction_config()),
        )
        .await;
        emit_third_party_line(REDACT_ADDR);
    }

    assert_eq!(
        util::redact::redact_str(REDACT_ADDR),
        token,
        "the start handler must arm the configured address"
    );
    let log = writer.snapshot();
    assert!(
        log.contains("ProxyManager::start_cancellable entered"),
        "the handler did not reach the start path at all: {log}"
    );
    assert!(!log.contains(REDACT_ADDR), "the address reached the log: {log}");
    assert!(log.contains(&token), "the token is missing from the log: {log}");
}

/// The `/v1/test-server` handler is its own route with its own arming call: it
/// would ship unarmed while `start_request_arms_redaction_before_it_logs` still
/// passed. The stub records the registry's rendering of the configured host at
/// each query, and the host resolves to a multicast documentation address
/// (RFC 5771): a TCP connect to it cannot be answered, and the preflight gives
/// up after a short timeout. The connect is still attempted, so no verdict is
/// asserted, only what the handler armed.
#[skuld::test]
async fn test_server_request_arms_the_configured_and_the_resolved_address() {
    let host = "armed-before-first-use.example";
    let resolved: std::net::IpAddr = "233.252.0.1".parse().unwrap();
    let mut entry = redaction_config().server;
    entry.id = "c1a0b7e2-0000-0000-0000-000000000000".to_string();
    // A hostname, so the run goes through a DoH bootstrap leg (a literal IP
    // would short-circuit it).
    entry.server = host.into();
    let dns = hole_common::config::DnsConfig {
        servers: vec!["1.1.1.1".parse().unwrap()],
        ..hole_common::config::DnsConfig::default()
    };
    let probe = Arc::new(crate::test_support::doh_stub::ArmedProbeQuerier {
        inner: crate::test_support::doh_stub::WiringStubQuerier {
            host: host.into(),
            ip: resolved,
        },
        host_as_rendered: Default::default(),
    });
    let mut state = IpcState::new(
        mock_proxy(),
        "test",
        tempfile::tempdir().unwrap().keep(),
        PathBuf::new(),
        lifecycle(),
    );
    state.test_server_config = crate::server_test::TestConfig {
        bootstrap: crate::dns::bootstrap::BootstrapResolver::with_querier(probe.clone()),
        preflight_timeout: std::time::Duration::from_millis(500),
        ..crate::server_test::TestConfig::production(crate::proxy::PluginSource::default())
    };
    let token = hole_common::logging::redact_arm::token_for(&entry.id);
    assert_eq!(
        util::redact::redact_str(&resolved.to_string()),
        resolved.to_string(),
        "the resolved address must start unarmed"
    );

    let response = super::handle_test_server(
        axum::extract::State(Arc::new(state)),
        Json(hole_common::protocol::TestServerRequest { entry, dns }),
    )
    .await;

    assert_ne!(
        response.0.outcome,
        hole_common::protocol::ServerTestOutcome::DnsFailed,
        "the run must resolve through the stub"
    );
    let rendered = probe.host_as_rendered.lock().unwrap().clone();
    assert!(!rendered.is_empty(), "the bootstrap leg never queried the stub");
    assert!(
        rendered.iter().all(|r| *r == token),
        "the configured host was not armed at its first use: {rendered:?}"
    );
    assert_eq!(
        util::redact::redact_str(&resolved.to_string()),
        token,
        "the resolved address must be armed through the handler"
    );
}

#[skuld::test]
async fn an_outgoing_error_carrying_the_address_is_redacted() {
    // Asserts on the **response**, not the log: `StartError::Failed`'s doc
    // claims a PII-free message and nothing enforced it. The bridge's
    // registry is armed by the same handler, so the claim becomes a property.
    let token = hole_common::logging::redact_arm::token_for(REDACT_ENTRY_ID);
    let proxy = Arc::new(Mutex::new(ProxyManager::new(
        MockProxy::failing_with(&format!("creating connection to {REDACT_ADDR}:443 failed")),
        MockRouting::new(tempfile::tempdir().unwrap().keep()),
        OwnGroup::unneeded(),
    )));

    let result = super::handle_start(
        axum::extract::State(ipc_state(proxy)),
        axum::http::HeaderMap::new(),
        Json(redaction_config()),
    )
    .await;

    let Err(super::StartHandlerError::Failed(e)) = result else {
        panic!("expected a typed start failure");
    };
    let wire = serde_json::to_string(&e).expect("serialize the outgoing error");
    assert!(
        !wire.contains(REDACT_ADDR),
        "the toast would have carried the address: {wire}"
    );
    assert!(wire.contains(&token), "the outgoing error lost its token: {wire}");
}

/// `handle_reload` must arm and redact exactly as `handle_start`
/// does. `reload`'s slow path (`stop()` + `start(config)`) runs precisely
/// when the incoming server differs from the running one — i.e. exactly
/// when the incoming host has never been armed in this process
/// (`start_inner` only arms the *resolved IP*, never the configured host).
/// Unarmed, a failure on that path would put the configured address in clear
/// into both `bridge.log` and this handler's error body.
#[skuld::test]
async fn reload_to_a_different_server_that_fails_is_redacted_in_log_and_response() {
    let (subscriber, writer) = redacting_capture();
    let token = hole_common::logging::redact_arm::token_for(REDACT_ENTRY_ID);

    let dir = tempfile::tempdir().unwrap().keep();
    let state = ipc_state_with_dir_and_proxy(
        dir,
        MockProxy::failing_from_second_start(&format!("creating connection to {REDACT_ADDR}:443 failed")),
    );

    // `redaction_config()`'s server (id `REDACT_ENTRY_ID`, address
    // `REDACT_ADDR`) differs from `sample_config()`'s, so `reload`'s
    // `structural_same` check is false and it takes the stop+start slow
    // path — the one `MockProxy::failing_from_second_start` is built to fail.
    let reloaded = redaction_config();

    let (status, body) = {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        let _ = handle_start(
            axum::extract::State(state.clone()),
            axum::http::HeaderMap::new(),
            Json(sample_config()),
        )
        .await
        .expect("initial start must succeed");

        let result = handle_reload(axum::extract::State(state.clone()), Json(reloaded)).await;
        emit_third_party_line(REDACT_ADDR);

        let Err((status, Json(body))) = result else {
            panic!("expected the stop+start reload to fail");
        };
        (status, body)
    };

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !body.message.contains(REDACT_ADDR),
        "the response body carried the address: {}",
        body.message
    );
    assert!(
        body.message.contains(&token),
        "the response body lost its token: {}",
        body.message
    );

    let log = writer.snapshot();
    assert!(!log.contains(REDACT_ADDR), "the address reached the log: {log}");
    assert!(log.contains(&token), "the token is missing from the log: {log}");
}

// Unblock vs post-start persist =======================================================================================

/// Holding the proxy lock across the persist closed the
/// Start-vs-Stop race, because `handle_stop` takes that same lock and simply
/// queues. It cannot close Start-vs-Unblock: `handle_unblock` takes NO proxy
/// lock by design (it must work while a wedged teardown holds one), so it runs
/// *inside* the start's persist window. The start's records must yield to the
/// unblock's `Off`, while its `on_startup` push (a preference, not a record of
/// what happened) still lands.
#[skuld::test]
async fn an_unblock_during_the_post_start_persist_is_not_reverted() {
    let dir = tempfile::tempdir().unwrap().keep();
    let (state, persist_gate, persist_entered) = ipc_state_with_persist_gate(dir.clone());

    let state_a = state.clone();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(ON_STARTUP_HEADER, "always_connect".parse().unwrap());
    let start =
        tokio::spawn(async move { handle_start(axum::extract::State(state_a), headers, Json(sample_config())).await });

    // Park until the start is known to be inside its persist window.
    persist_entered.await.expect("persist_after_start never entered");

    // Unblock needs no proxy lock, so unlike a Stop it does not queue behind
    // the start — it commits `Target::Off` while the start is still parked.
    let _ = handle_unblock(axum::extract::State(state.clone()), naming_none())
        .await
        .expect("unblock must succeed");

    persist_gate.notify_one();
    let _ = start.await.expect("start task panicked").expect("start must succeed");

    assert_eq!(
        target::load(&dir),
        Target::Off,
        "an Unblock that committed while Start was mid-persist was silently reverted to Connected"
    );
    let pref = target::load_startup_preference(&dir);
    assert!(
        pref.candidate.is_none(),
        "the declined target write still recorded an auto-connect candidate, leaving the two records disagreeing about what the user last asked for"
    );
    assert_eq!(
        pref.on_startup,
        StartupBehavior::AlwaysConnect,
        "the on_startup push is a preference and stands whatever the unblock did"
    );
}

/// An unblock that could not record `Off` has not unblocked anything a start should yield to: the counter a start
/// compares against moves only after the target write succeeded.
#[skuld::test]
async fn an_unblock_whose_target_save_fails_leaves_the_generation_alone() {
    // A state directory below a regular file cannot be opened.
    let blocker = tempfile::NamedTempFile::new().unwrap();
    let state = ipc_state(mock_proxy_in(blocker.path().join("state")));

    let result = handle_unblock(axum::extract::State(state.clone()), naming_none()).await;

    assert!(result.is_err(), "a failed save must be reported");
    assert_eq!(
        state.unblock_generation.load(Ordering::SeqCst),
        0,
        "a failed target save announced an unblock"
    );
}

#[skuld::test]
fn the_unblock_and_the_start_persist_run_under_the_cover_lock() {
    let src = include_str!("ipc.rs");
    assert!(
        !src.contains("intent_persist"),
        "the cover lock is the one ordering of these writers: no second mutex beside it"
    );
    let ordering_sites = regex::Regex::new(
        r"\block_covers\(|\btarget::apply\(|\bwrite_start_records\(|\bapply_startup_preference\(|\bset_enabled\(|\bgeneration\.load\(|\bgeneration\.fetch_add\(",
    )
    .unwrap();
    let sites = crate::reconciler::reconciler_tests::call_sites_by_function(src, &ordering_sites);
    let sites_of = |function: &str| -> Vec<&str> {
        sites
            .iter()
            .filter(|(name, line)| name == function && !line.starts_with("//"))
            .map(|(_, line)| line.as_str())
            .collect()
    };
    let position = |in_function: &[&str], needle: &str| {
        in_function
            .iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("no site contains `{needle}`: {in_function:?}"))
    };
    for function in ["handle_unblock", "persist_after_start"] {
        let in_function = sites_of(function);
        assert!(
            in_function.len() > 1,
            "{function} must hold the lock and write under it: {in_function:?}"
        );
        assert!(
            in_function[0].contains("lock_covers("),
            "{function} must take the cover lock before its first write or read of `unblock_generation`: {in_function:?}"
        );
    }

    // The start reads the counter under the lock, before its first write.
    let start = sites_of("persist_after_start");
    assert!(
        position(&start, "generation.load(") < position(&start, "write_start_records("),
        "the start must read `unblock_generation` before its writes: {start:?}"
    );
    // The unblock bumps under the lock, and only after the `Off` target write that succeeded.
    let unblock = sites_of("handle_unblock");
    assert!(
        position(&unblock, "target::apply(") < position(&unblock, "generation.fetch_add("),
        "the unblock must bump `unblock_generation` after its target write: {unblock:?}"
    );
}
// Status probe placement ==============================================================================================

/// `handle_status` must not reach cover presence through `pm.cover_presence()`
/// under the proxy lock. On macOS that probe forks
/// `pfctl -s labels`, and the GUI polls status periodically for the life of the
/// app, so every poll would run a subprocess inside the same critical section
/// `handle_start` and `stop_with` need.
///
/// Asserted structurally rather than by racing two tasks: the runtime version
/// can only conclude "still serialised" by waiting, and the only way to bound
/// that wait is a timeout, which this project forbids for synchronisation.
/// `IpcState` already carries the same `Arc<R>`, so the invariant is simply that this file never takes the manager's route.
#[skuld::test]
fn status_reads_presence_off_the_routing_handle_not_the_proxy_manager() {
    let ipc_rs = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("ipc.rs");
    let text = std::fs::read_to_string(&ipc_rs).expect("failed to read ipc.rs");
    // A literal `.` before the name, so `routing.lockdown_cover_presence()`
    // — the sanctioned route — does not match.
    let pattern = regex::Regex::new(r"\.cover_presence\s*\(").unwrap();
    let sites = crate::reconciler::reconciler_tests::call_sites_by_function(&text, &pattern);
    assert!(
        sites.is_empty(),
        "ipc.rs reaches cover presence through the ProxyManager, which means the OS probe runs \
         inside the proxy lock: {sites:?}. Read it from `state.routing` instead."
    );
}

// Lifecycle: starts, attachments and updates against an Exit; a Disconnect against a start ============================

/// A lifecycle under a process root of its own.
fn lifecycle() -> Lifecycle {
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    Lifecycle::new(CancellationToken::new())
}

async fn post_attach(client: &mut TestClient) -> http::Response<hyper::body::Incoming> {
    let req = http::Request::builder()
        .method("POST")
        .uri(ROUTE_ATTACH)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    client.send(req).await
}

/// Polls `future` once. A future that is not done stays where it is.
fn poll_once<F: std::future::Future + ?Sized>(future: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
    future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}

/// Holds a blocking thread of the runtime until the sender fires or is dropped. The receiver fires once it is held.
fn hold_blocking_thread() -> (std::sync::mpsc::Sender<()>, oneshot::Receiver<()>) {
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (entered_tx, entered) = oneshot::channel::<()>();
    tokio::task::spawn_blocking(move || {
        let _ = entered_tx.send(());
        let _ = released.recv();
    });
    (release, entered)
}

#[skuld::test]
fn a_start_during_exit_is_refused_as_exiting() {
    rt().block_on(async {
        let path = test_socket_path("start-during-exit");
        let proxy = mock_proxy();
        let lifecycle = lifecycle();
        let server = IpcServer::bind(&path, Arc::clone(&proxy), "test", lifecycle.clone()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });
        let mut client = TestClient::connect(&path).await;
        assert_eq!(consume(post_cancel(&mut client, "A").await).await, 200);
        lifecycle.begin_exit(|| false).unwrap();

        let refused = post_start(&mut client, &sample_config(), "A").await;

        assert_eq!(start_error_body(refused).await, StartError::Exiting);
        assert_eq!(proxy.lock().await.state(), ProxyState::Stopped);

        // The refused start consumed nothing: the cancel armed for its attempt still cancels it.
        lifecycle.abort_exit();
        let cancelled = post_start(&mut client, &sample_config(), "A").await;
        assert_eq!(start_error_body(cancelled).await, StartError::Cancelled);

        drop(client);
        handle.await.unwrap().unwrap();
    });
}

#[skuld::test]
fn a_reload_during_exit_is_refused() {
    rt().block_on(async {
        let path = test_socket_path("reload-during-exit");
        let proxy = mock_proxy();
        let lifecycle = lifecycle();
        let server = IpcServer::bind(&path, Arc::clone(&proxy), "test", lifecycle.clone()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });
        let mut client = TestClient::connect(&path).await;
        lifecycle.begin_exit(|| false).unwrap();

        let refused = post_reload(&mut client, &sample_config()).await;

        assert_eq!(refused.status(), 500);
        assert_eq!(parse_error_body(refused).await.message, "Hole is exiting");
        assert_eq!(proxy.lock().await.state(), ProxyState::Stopped);
        drop(client);
        handle.await.unwrap().unwrap();
    });
}

#[skuld::test]
fn an_update_during_exit_is_refused_and_claims_no_marker() {
    rt().block_on(async {
        let path = test_socket_path("update-during-exit");
        let log_dir = tempfile::tempdir().unwrap().keep();
        // macOS checks the destination before the claim.
        #[cfg(target_os = "macos")]
        let app_dest_dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "macos")]
        let app_dest = Some(make_valid_app_dest(app_dest_dir.path()).to_string_lossy().into_owned());
        #[cfg(not(target_os = "macos"))]
        let app_dest: Option<String> = None;
        let lifecycle = lifecycle();
        let state = IpcState::new(
            mock_proxy(),
            OWN_VERSION,
            log_dir.clone(),
            path.to_path_buf(),
            lifecycle.clone(),
        );
        let server = IpcServer::bind_state(as_the_service(state)).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });
        let mut client = TestClient::connect(&path).await;
        lifecycle.begin_exit(|| false).unwrap();

        let refused = post_update_apply_full(
            &mut client,
            "/tmp/x.msi",
            true,
            "sums",
            "sig",
            &archive_name("0.7.2"),
            app_dest.as_deref(),
        )
        .await;

        assert_eq!(refused.status(), 409);
        assert_eq!(parse_error_body(refused).await.message, "Hole is exiting");
        assert!(!hole_common::update_marker::is_present(&log_dir));
        drop(client);
        handle.await.unwrap().unwrap();
    });
}

/// The start is admitted, then waits for the proxy lock; the Exit comes before it gets the lock.
#[skuld::test]
async fn a_start_that_waits_for_the_proxy_is_cancelled_by_an_exit() {
    let proxy = mock_proxy();
    let state = ipc_state(Arc::clone(&proxy));
    let held = proxy.lock().await;
    let mut start = Box::pin(handle_start(
        axum::extract::State(Arc::clone(&state)),
        axum::http::HeaderMap::new(),
        Json(sample_config()),
    ));
    assert!(poll_once(start.as_mut()).is_pending());

    state.lifecycle.begin_exit(|| false).unwrap();
    drop(held);

    let Err(super::StartHandlerError::Failed(error)) = start.await else {
        panic!("the start outlived the Exit");
    };
    assert_eq!(error, StartError::Cancelled);
    assert_eq!(proxy.lock().await.state(), ProxyState::Stopped);
}

/// As [`a_start_that_waits_for_the_proxy_is_cancelled_by_an_exit`], for the start a reload makes.
#[skuld::test]
async fn a_reload_that_waits_for_the_proxy_is_cancelled_by_an_exit() {
    let (proxy, _fail_stop, _crashed) = started_proxy().await;
    let state = ipc_state(Arc::clone(&proxy));
    let held = proxy.lock().await;
    let mut reload = Box::pin(handle_reload(
        axum::extract::State(Arc::clone(&state)),
        Json(restarting_config()),
    ));
    assert!(poll_once(reload.as_mut()).is_pending());

    state.lifecycle.begin_exit(|| false).unwrap();
    drop(held);

    assert!(reload.await.is_err(), "the reload's start outlived the Exit");
    assert_eq!(proxy.lock().await.state(), ProxyState::Stopped);
}

#[skuld::test]
async fn a_disconnect_ends_a_running_start() {
    // The mock holds the start until its token is cancelled: nothing opens this gate.
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered_rx) = oneshot::channel();
    let proxy = gated_proxy(gate, entered_tx);
    let state = ipc_state(Arc::clone(&proxy));
    let other_start = state.lifecycle.admit_start().unwrap();
    let start = tokio::spawn(handle_start(
        axum::extract::State(Arc::clone(&state)),
        axum::http::HeaderMap::new(),
        Json(sample_config()),
    ));
    entered_rx.await.expect("MockProxy::start never entered");

    let mut stop = Box::pin(super::handle_stop(axum::extract::State(Arc::clone(&state))));
    assert!(poll_once(stop.as_mut()).is_pending(), "the start holds the proxy lock");
    // The Disconnect's own task runs until it needs the proxy.
    tokio::task::yield_now().await;
    // Asserted before the Disconnect is awaited: a start that is not cancelled never lets go of the lock.
    assert!(other_start.is_cancelled(), "the Disconnect cancelled no start");

    assert!(stop.await.is_ok());
    let Err(super::StartHandlerError::Failed(error)) = start.await.unwrap() else {
        panic!("the start outlived the Disconnect");
    };
    assert_eq!(error, StartError::Cancelled);
    let state_dir = state.routing.state_dir().to_path_buf();
    assert_eq!(target::load(&state_dir), Target::Off);
    assert_eq!(proxy.lock().await.state(), ProxyState::Stopped);
}

/// The client sends `/v1/stop` and closes its connection while a start still holds the proxy lock.
#[skuld::test]
async fn a_disconnect_outlives_the_client_that_asked_for_it() {
    let dir = tempfile::tempdir().unwrap().keep();
    let (state, persist_gate, persist_entered) = ipc_state_with_persist_gate(dir.clone());
    let start = tokio::spawn(handle_start(
        axum::extract::State(Arc::clone(&state)),
        axum::http::HeaderMap::new(),
        Json(sample_config()),
    ));
    // The start has a session and holds the lock; it saves `Connected` once the gate opens.
    persist_entered.await.expect("persist_after_start never entered");
    let other_start = state.lifecycle.admit_start().unwrap();

    let (client_end, server_end) = tokio::io::duplex(4096);
    let connection = tokio::spawn(serve_connection(
        TokioIo::new(server_end),
        build_router(Arc::clone(&state), "test"),
    ));
    let (sender, client_conn) = http1::handshake(TokioIo::new(client_end)).await.unwrap();
    let client_conn = tokio::spawn(client_conn);
    let mut client = TestClient {
        sender,
        _conn: tokio::spawn(async {}),
    };
    let asking = tokio::spawn(async move { post_stop(&mut client).await });

    // The Disconnect has begun; the client goes; its connection, and the handler with it, is gone.
    other_start.cancelled().await;
    asking.abort();
    assert!(asking.await.unwrap_err().is_cancelled(), "the stop is not answered yet");
    client_conn.abort();
    let _ = client_conn.await;
    let _ = connection.await.unwrap();

    persist_gate.notify_one();
    assert!(start.await.unwrap().is_ok(), "the start was past its last cancel point");
    state.detached.finish_proxy_work(|_| {}).await;

    assert_eq!(target::load(&dir), Target::Off);
    let proxy = state.proxy.run(|pm| async move { pm.state() });
    assert_eq!(proxy.await.unwrap(), ProxyState::Stopped);
}

/// What a stopping server learns from a Disconnect: first that it waits for the proxy, then the teardown's own phases.
#[skuld::test]
fn a_disconnect_says_which_phase_it_is_in() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let proxy = mock_proxy();
        let state = ipc_state(Arc::clone(&proxy));
        // Saving the target needs the runtime's one blocking thread, and this holds it.
        let (release, released) = std::sync::mpsc::channel::<()>();
        let held = tokio::task::spawn_blocking(move || released.recv());
        let (end, ended) = oneshot::channel::<()>();
        state.detached.spawn_proxy_work(ended);
        let phases = std::cell::RefCell::new(Vec::new());
        let mut finish = Box::pin(
            state
                .detached
                .finish_proxy_work(|phase| phases.borrow_mut().push(phase)),
        );

        let start = proxy.lock().await;
        let mut disconnect = Box::pin(super::handle_stop(axum::extract::State(Arc::clone(&state))));
        assert!(poll_once(disconnect.as_mut()).is_pending());
        // The Disconnect's own task runs until it needs the proxy, and after the drop until it needs the thread.
        tokio::task::yield_now().await;
        assert!(poll_once(finish.as_mut()).is_pending());
        assert_eq!(*phases.borrow(), [StopPhase::AcquireProxy]);

        drop(start);
        tokio::task::yield_now().await;
        assert!(poll_once(finish.as_mut()).is_pending());
        assert_eq!(*phases.borrow(), [StopPhase::AcquireProxy, StopPhase::PersistTarget]);

        release.send(()).unwrap();
        held.await.unwrap().unwrap();
        assert!(disconnect.await.is_ok());
        end.send(()).unwrap();
        finish.await;
    });
}

/// A Disconnect under way holds the proxy, so the server's stop waits for it.
#[skuld::test]
async fn a_stopping_server_waits_for_an_accepted_disconnect() {
    let path = test_socket_path("detached-work");
    let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
    let (finish_tx, finish_rx) = oneshot::channel::<()>();
    server.detached.spawn_proxy_work(finish_rx);

    let mut run = Box::pin(server.run_until(std::future::ready(()), |_| {}));
    assert!(
        poll_once(run.as_mut()).is_pending(),
        "the server stopped over unfinished work"
    );

    finish_tx.send(()).unwrap();
    run.await;
}

#[skuld::test]
fn an_attachment_is_open_until_its_client_closes() {
    rt().block_on(async {
        let path = test_socket_path("attach");
        let lifecycle = lifecycle();
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle.clone()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });

        let mut client = TestClient::connect(&path).await;
        let mut attached = post_attach(&mut client).await;
        assert_eq!(attached.status(), 200);
        assert_eq!(attached.headers()["content-type"], "application/x-ndjson");
        let line = attached.body_mut().frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        let hello: Hello = serde_json::from_slice(&line).unwrap();
        assert_eq!(
            hello.bridge,
            cosca::identity::ProcessId::current().to_record().unwrap(),
            "the server runs in this process"
        );
        assert_eq!(lifecycle.attachments(), 1);

        drop(attached);
        drop(client);

        // Returns once the server has seen the close.
        handle.await.unwrap().unwrap();
        assert_eq!(lifecycle.attachments(), 0);
    });
}

/// The client of a real socket sends a byte beyond its request, then closes.
#[skuld::test]
fn an_attachment_whose_client_sent_more_than_its_request_closes_with_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    rt().block_on(async {
        let path = test_socket_path("attach-extra");
        let lifecycle = lifecycle();
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle.clone()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });

        let mut client = LocalStream::connect(&path).await.unwrap();
        client.write_all(ATTACH_REQUEST).await.unwrap();
        client.write_all(b"x").await.unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"}\n\r\n") {
            assert_ne!(
                client.read_buf(&mut answer).await.unwrap(),
                0,
                "closed before the Hello"
            );
        }
        assert_eq!(lifecycle.attachments(), 1);

        drop(client);

        // Returns once the server has seen the close.
        handle.await.unwrap().unwrap();
        assert_eq!(lifecycle.attachments(), 0);
    });
}

const ATTACH_REQUEST: &[u8] = b"POST /v1/attach HTTP/1.1\r\nhost: localhost\r\n\r\n";

/// A connection in memory, polled by hand: the end of all progress on it is seen, not waited for.
struct PolledConnection {
    future: std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), hyper::Error>>>>,
    woken: Arc<Woken>,
    ended: bool,
}

#[derive(Default)]
struct Woken(AtomicBool);

impl std::task::Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl PolledConnection {
    /// The connection and its client's end.
    fn new(state: &Arc<IpcState<MockProxy, MockRouting>>) -> (Self, tokio::io::DuplexStream) {
        let (client, server_end) = tokio::io::duplex(4096);
        let router = build_router(Arc::clone(state), "test");
        let connection = Self {
            future: Box::pin(serve_connection(TokioIo::new(server_end), router)),
            woken: Arc::default(),
            ended: false,
        };
        (connection, client)
    }

    /// Polls until nothing more can happen.
    fn run(&mut self) {
        let waker = std::task::Waker::from(Arc::clone(&self.woken));
        self.woken.0.store(true, Ordering::SeqCst);
        while !self.ended && self.woken.0.swap(false, Ordering::SeqCst) {
            let mut cx = std::task::Context::from_waker(&waker);
            self.ended = self.future.as_mut().poll(&mut cx).is_ready();
        }
    }
}

/// Whatever a client sends with or after its attach request, its close ends the attachment.
#[skuld::test]
async fn an_attachment_closes_with_its_client_whatever_the_client_sent() {
    use tokio::io::AsyncWriteExt;

    let with_unsent_body: &[u8] = b"POST /v1/attach HTTP/1.1\r\nhost: localhost\r\ncontent-length: 5\r\n\r\n";
    for (case, request, later) in [
        ("nothing more", ATTACH_REQUEST.to_vec(), &b""[..]),
        ("a byte with the request", [ATTACH_REQUEST, b"x"].concat(), b""),
        ("a byte after the answer", ATTACH_REQUEST.to_vec(), b"x"),
        ("a second attach", [ATTACH_REQUEST, ATTACH_REQUEST].concat(), b""),
        ("a body announced and not sent", with_unsent_body.to_vec(), b""),
        ("a body sent in part", with_unsent_body.to_vec(), b"x"),
    ] {
        let state = ipc_state(mock_proxy());
        let (mut connection, mut client) = PolledConnection::new(&state);

        client.write_all(&request).await.unwrap();
        connection.run();
        assert_eq!(state.lifecycle.attachments(), 1, "{case}: attached");
        client.write_all(later).await.unwrap();
        connection.run();
        assert_eq!(state.lifecycle.attachments(), 1, "{case}: still attached");

        drop(client);
        connection.run();
        assert_eq!(state.lifecycle.attachments(), 0, "{case}: the client is gone");
    }
}

/// Requests sent in one packet with the attach are never run, neither while the attachment is open nor after it.
#[skuld::test]
async fn requests_that_follow_an_attach_never_run() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap().keep();
    target::apply(&dir, None, |_| Target::Connected {
        config: Box::new(sample_config()),
    })
    .unwrap();
    let state = ipc_state(mock_proxy_in(dir.clone()));
    let (mut connection, mut client) = PolledConnection::new(&state);
    let stop: &[u8] = b"POST /v1/stop HTTP/1.1\r\nhost: localhost\r\ncontent-length: 0\r\n\r\n";

    // Twice: hyper drops a request with nothing behind it once it sees the client's close, but not one with more bytes
    // behind it.
    client.write_all(&[ATTACH_REQUEST, stop, stop].concat()).await.unwrap();
    connection.run();
    assert_eq!(state.lifecycle.attachments(), 1);
    // The client can still read an answer to the second request.
    client.shutdown().await.unwrap();
    connection.run();
    assert_eq!(state.lifecycle.attachments(), 0);
    state.detached.finish_proxy_work(|_| {}).await;
    connection.run();

    assert_ne!(target::load(&dir), Target::Off, "the Disconnect ran");
    assert!(connection.ended, "the connection takes another request");
    drop(connection);
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    assert_eq!(answer.matches("HTTP/1.1").count(), 1, "{answer}");
    assert!(answer.contains("connection: close"), "{answer}");
}

/// The Disconnect is accepted, and its task has not run when the shutdown comes.
#[skuld::test]
async fn a_disconnect_accepted_just_before_the_shutdown_saves_off() {
    let path = test_socket_path("disconnect-then-shutdown");
    let dir = tempfile::tempdir().unwrap().keep();
    target::apply(&dir, None, |_| Target::Connected {
        config: Box::new(sample_config()),
    })
    .unwrap();
    let proxy = mock_proxy_in(dir.clone());
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let shutdown = CancellationToken::new();
    let server = IpcServer::bind(&path, Arc::clone(&proxy), "test", Lifecycle::new(shutdown.clone())).unwrap();
    let request = http::Request::post(ROUTE_STOP).body(axum::body::Body::empty()).unwrap();
    let mut accepted = Box::pin(server.router.clone().oneshot(request));
    assert!(poll_once(accepted.as_mut()).is_pending());
    assert_ne!(target::load(&dir), Target::Off, "the Disconnect has not run yet");

    // The connection task and its request end with the server.
    drop(accepted);
    shutdown.cancel();
    crate::foreground::serve_until_shutdown(server, &shutdown, &proxy, &dir, |_| {}).await;

    assert_eq!(target::load(&dir), Target::Off);
}

/// The user did not ask to be disconnected, so the next bridge connects again.
#[skuld::test]
async fn a_shutdown_leaves_the_target_connected() {
    let path = test_socket_path("shutdown-keeps-target");
    let dir = tempfile::tempdir().unwrap().keep();
    let connected = Target::Connected {
        config: Box::new(sample_config()),
    };
    target::apply(&dir, None, |_| connected.clone()).unwrap();
    let proxy = mock_proxy_in(dir.clone());
    proxy.lock().await.start(&sample_config()).await.unwrap();
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let shutdown = CancellationToken::new();
    let server = IpcServer::bind(&path, Arc::clone(&proxy), "test", Lifecycle::new(shutdown.clone())).unwrap();

    shutdown.cancel();
    crate::foreground::serve_until_shutdown(server, &shutdown, &proxy, &dir, |_| {}).await;

    assert_eq!(proxy.lock().await.state(), ProxyState::Stopped);
    assert_eq!(target::load(&dir), connected);
}

/// A Disconnect waits for a start that holds the proxy, and the shutdown waits for the Disconnect. The step is named
/// before the Disconnect's task has run, and a client that comes now gets an error at once.
#[skuld::test]
async fn a_shutdown_that_waits_for_a_disconnect_names_it_and_refuses_new_connections() {
    let path = test_socket_path("shutdown-waits");
    let dir = tempfile::tempdir().unwrap().keep();
    let proxy = mock_proxy_in(dir.clone());
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let shutdown = CancellationToken::new();
    let server = IpcServer::bind(&path, Arc::clone(&proxy), "test", Lifecycle::new(shutdown.clone())).unwrap();
    let start = proxy.lock().await;
    let request = http::Request::post(ROUTE_STOP).body(axum::body::Body::empty()).unwrap();
    let mut accepted = Box::pin(server.router.clone().oneshot(request));
    assert!(poll_once(accepted.as_mut()).is_pending());

    shutdown.cancel();
    let phases = std::cell::RefCell::new(Vec::new());
    let mut serve = Box::pin(crate::foreground::serve_until_shutdown(
        server,
        &shutdown,
        &proxy,
        &dir,
        |phase| phases.borrow_mut().push(phase),
    ));
    assert!(poll_once(serve.as_mut()).is_pending());

    let named = phases.borrow().clone();
    let let_in = LocalStream::connect(&path).await.is_ok();
    assert_eq!((named, let_in), (vec![StopPhase::AcquireProxy], false));
    drop(start);
    accepted.await.unwrap();
    serve.await;
}

/// Another bridge can take the socket's path while this one runs, and its socket is not this one's to remove.
#[skuld::test]
async fn a_stopping_server_leaves_the_socket_of_another_bridge() {
    let path = test_socket_path("taken-over");
    let old = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();
    let new = IpcServer::bind(&path, mock_proxy(), "test", lifecycle()).unwrap();

    old.run_until(std::future::ready(()), |_| {}).await;

    LocalStream::connect(&path)
        .await
        .expect("the new bridge's socket is gone");
    drop(new);
    assert!(
        LocalStream::connect(&path).await.is_err(),
        "its own socket still listens"
    );
}

/// The stop comes when the payload is copied and not yet verified. The runtime's one blocking thread takes its work in
/// order, so each step is held until the test lets it go.
#[skuld::test(labels = [UPDATE_PAYLOAD], serial = UPDATE_PAYLOAD)]
fn a_shutdown_stops_the_proxy_first_and_ends_an_update_that_is_being_staged() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let path = test_socket_path("shutdown-ends-update");
        let state_dir = tempfile::tempdir().unwrap();
        let log_dir = tempfile::tempdir().unwrap();
        let proxy = mock_proxy_in(state_dir.path().to_owned());
        #[allow(clippy::disallowed_methods)]
        // Test-side root token; production roots live at the three entry points.
        let shutdown = CancellationToken::new();
        let server = IpcServer::bind_with_log_dir(
            &path,
            Arc::clone(&proxy),
            OWN_VERSION,
            log_dir.path().to_owned(),
            Lifecycle::new(shutdown.clone()),
            Some(service_folder_at(state_dir.path())),
        )
        .unwrap();
        let folders = empty_staging_folders(state_dir.path());
        let source = tempfile::tempdir().unwrap();
        let payload = source.path().join("payload.bin");
        std::fs::write(&payload, b"payload").unwrap();
        let body = serde_json::to_vec(&update_request(&payload, source.path())).unwrap();
        let request = http::Request::post(hole_common::protocol::ROUTE_UPDATE_APPLY)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();

        // What the request does on the thread before the claim comes ahead of the hold.
        let mut accepted = Box::pin(server.router.clone().oneshot(request));
        poll_past_the_consent(accepted.as_mut()).await;
        let (release_copy, held) = hold_blocking_thread();
        held.await.unwrap();
        assert!(poll_once(accepted.as_mut()).is_pending());
        assert!(hole_common::update_marker::is_present(log_dir.path()), "claimed");
        // The update's own task runs until it needs the thread.
        tokio::task::yield_now().await;
        let (release_rest, copied) = hold_blocking_thread();
        release_copy.send(()).unwrap();
        copied.await.unwrap();
        assert!(folders.payload().exists(), "copied");

        shutdown.cancel();
        let phases = std::cell::RefCell::new(Vec::new());
        let mut serve = Box::pin(crate::foreground::serve_until_shutdown(
            server,
            &shutdown,
            &proxy,
            log_dir.path(),
            |phase| phases.borrow_mut().push(phase),
        ));
        assert!(poll_once(serve.as_mut()).is_pending());
        let first_phases = phases.borrow().clone();

        release_rest.send(()).unwrap();
        serve.await;

        let answer = accepted.await.unwrap();
        assert_eq!(
            answer.status(),
            StatusCode::CONFLICT,
            "ended by the stop, not by a step"
        );
        assert!(!folders.payload().exists());
        assert!(!hole_common::update_marker::is_present(log_dir.path()));
        assert_eq!(
            first_phases,
            [StopPhase::AcquireProxy, StopPhase::PersistTarget],
            "the proxy's stop does not wait for the update"
        );
    });
}

/// The shutdown ends only once the update has, and says that it waits for it.
#[skuld::test]
async fn a_shutdown_waits_for_the_update_after_the_proxy() {
    let path = test_socket_path("shutdown-update-last");
    let dir = tempfile::tempdir().unwrap().keep();
    let proxy = mock_proxy_in(dir.clone());
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let shutdown = CancellationToken::new();
    let server = IpcServer::bind(&path, Arc::clone(&proxy), "test", Lifecycle::new(shutdown.clone())).unwrap();
    let (end, ended) = oneshot::channel::<()>();
    server.detached.spawn_update(ended);
    shutdown.cancel();

    let (phase_tx, mut phases) = tokio::sync::mpsc::unbounded_channel();
    let mut serve = Box::pin(crate::foreground::serve_until_shutdown(
        server,
        &shutdown,
        &proxy,
        &dir,
        move |phase| phase_tx.send(phase).unwrap(),
    ));
    let mut seen = Vec::new();
    while seen.last() != Some(&StopPhase::EndUpdate) {
        tokio::select! {
            biased;
            Some(phase) = phases.recv() => seen.push(phase),
            () = &mut serve => panic!("the shutdown left the update behind"),
        }
    }
    assert_eq!(
        seen,
        [StopPhase::AcquireProxy, StopPhase::PersistTarget, StopPhase::EndUpdate]
    );

    end.send(()).unwrap();
    serve.await;
}

/// Runs an update request to where it has read the consent, which is work of its own, and has asked for the blocking
/// thread, if it needs it before the claim.
async fn poll_past_the_consent<F: std::future::Future + ?Sized>(mut update: std::pin::Pin<&mut F>) {
    assert!(poll_once(update.as_mut()).is_pending());
    tokio::task::yield_now().await;
    assert!(poll_once(update).is_pending());
}

/// An update of the payload at `payload`. On macOS it names a genuine bundle, made in `folder`.
fn update_request(payload: &Path, folder: &Path) -> UpdateApplyRequest {
    #[cfg(target_os = "macos")]
    let app_dest = Some(make_valid_app_dest(folder).to_string_lossy().into_owned());
    #[cfg(not(target_os = "macos"))]
    let app_dest = {
        let _ = folder;
        None
    };
    UpdateApplyRequest {
        payload_path: payload.to_string_lossy().into_owned(),
        target_version: "0.3.0".into(),
        consent: true,
        sha256sums: String::new(),
        sha256sums_minisig: String::new(),
        asset_name: archive_name("0.7.2"),
        app_dest,
    }
}

/// The caller names the payload. Every way the bridge cannot read it gets the one answer.
#[skuld::test(labels = [UPDATE_PAYLOAD], serial = UPDATE_PAYLOAD)]
async fn every_payload_the_bridge_cannot_read_gets_the_same_answer() {
    let folder = tempfile::tempdir().unwrap();
    let device = Path::new(if cfg!(windows) { r"\\.\NUL" } else { "/dev/zero" });
    let mut answers = Vec::new();
    for payload in [&folder.path().join("missing"), folder.path(), device] {
        let state = ipc_state(mock_proxy());
        let request = update_request(payload, folder.path());

        let refused = super::handle_update_apply(axum::extract::State(Arc::clone(&state)), Json(request)).await;

        let (status, message) = failure(refused);
        answers.push((status, message));
        assert!(!hole_common::update_marker::is_present(&state.log_dir), "{payload:?}");
    }
    assert_eq!(answers[1..], [answers[0].clone(), answers[0].clone()]);
}

#[skuld::test]
fn the_log_says_why_a_payload_was_not_read() {
    let writer = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(writer.clone())
        .with_ansi(false)
        .finish();
    let _g = garter::tracing_test::set_default_in_current_thread(subscriber);

    let (_, Json(ErrorResponse { message })) =
        super::staging_failure(StageError::Source(io::Error::other("the cause")));

    assert!(!message.contains("the cause"), "{message}");
    assert!(writer.snapshot().contains("the cause"), "{}", writer.snapshot());
}

/// The marker names this living process, so nothing but the update itself clears it. The update goes on to its end,
/// which here is a payload that is not there.
#[skuld::test(labels = [UPDATE_PAYLOAD], serial = UPDATE_PAYLOAD)]
fn an_update_whose_client_goes_away_while_it_is_staged_leaves_no_marker() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let state = ipc_state(mock_proxy());
        let folder = tempfile::tempdir().unwrap();
        let mut update = Box::pin(super::handle_update_apply(
            axum::extract::State(Arc::clone(&state)),
            Json(update_request(&folder.path().join("missing"), folder.path())),
        ));
        poll_past_the_consent(update.as_mut()).await;
        // Staging needs the runtime's one blocking thread, and this holds it, behind what the request does on it
        // before the claim.
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (entered_tx, entered) = oneshot::channel::<()>();
        let held = tokio::task::spawn_blocking(move || {
            entered_tx.send(()).unwrap();
            released.recv()
        });
        entered.await.unwrap();
        assert!(poll_once(update.as_mut()).is_pending());
        assert!(
            crate::lifecycle::update_is_live(&state.log_dir),
            "the update is claimed"
        );

        // What hyper does with the handler of a connection that closed.
        drop(update);
        // The update's own task runs until it needs the blocking thread.
        tokio::task::yield_now().await;
        let phases = std::cell::RefCell::new(Vec::new());
        let mut finish = Box::pin(state.detached.end_update(|phase| phases.borrow_mut().push(phase)));
        assert!(
            poll_once(finish.as_mut()).is_pending(),
            "a stopping server waits for it"
        );
        assert_eq!(*phases.borrow(), [StopPhase::EndUpdate]);
        release.send(()).unwrap();
        held.await.unwrap().unwrap();
        finish.await;

        assert!(!hole_common::update_marker::is_present(&state.log_dir));
        assert!(
            !crate::lifecycle::update_is_live(&state.log_dir),
            "an Exit is refused as updating"
        );
    });
}

#[skuld::test]
fn an_attach_during_exit_is_refused_with_the_process_that_refused() {
    rt().block_on(async {
        let path = test_socket_path("attach-during-exit");
        let lifecycle = lifecycle();
        let server = IpcServer::bind(&path, mock_proxy(), "test", lifecycle.clone()).unwrap();
        let handle = tokio::spawn(async move { server.run_once().await });
        let mut client = TestClient::connect(&path).await;
        lifecycle.begin_exit(|| false).unwrap();

        let refused = post_attach(&mut client).await;

        assert_eq!(refused.status(), 409);
        let body = refused.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Refused>(&body).unwrap(),
            Refused {
                reason: hole_common::protocol::Refusal::Exiting,
                bridge: cosca::identity::ProcessId::current().to_record().unwrap(),
            }
        );
        assert_eq!(lifecycle.attachments(), 0);
        drop(client);
        handle.await.unwrap().unwrap();
    });
}

#[path = "ipc_tests/access_refresh_tests.rs"]
mod access_refresh_tests;
#[path = "ipc_tests/boot_connect_tests.rs"]
mod boot_connect_tests;
#[path = "ipc_tests/busy_proxy_tests.rs"]
mod busy_proxy_tests;
#[path = "ipc_tests/disconnect_tests.rs"]
mod disconnect_tests;
#[path = "ipc_tests/late_request_tests.rs"]
mod late_request_tests;
#[path = "ipc_tests/ownership_tests.rs"]
mod ownership_tests;

#[path = "ipc_tests/settings_tests.rs"]
mod settings_tests;
