//! A Disconnect ends with no session, no target and no block, whatever was running, and says what it could not undo.

use super::ownership_tests::{connected, manager, request, send, server, until};
use super::*;
use crate::proxy_manager::proxy_manager_tests::{
    covered_now, test_config, MockProxy as ManagerProxy, MockProxyState, MockRouting as ManagerRouting,
    MockRoutingState,
};
use hole_common::protocol::ErrorResponse;

const NOT_SAVED: &str = "Hole could not save that you disconnected. It may connect again when it next starts.";
const SESSION_LEFT: &str = "The connection may still be running.";
const ROUTES_LEFT: &str = "Some network settings could not be put back. Restart the computer to reset them.";
const STILL_BLOCKED: &str = "The network is still blocked. Choose Unblock Network.";
const BLOCK_UNKNOWN: &str = "Hole could not check whether the network is still blocked. If you have no internet, \
     choose Unblock Network.";

/// A bridge over the manager's own mocks, whose block a release takes down.
struct Bridge {
    dir: tempfile::TempDir,
    manager: ProxyManager<ManagerProxy, ManagerRouting>,
    routing: Arc<MockRoutingState>,
    proxy: Arc<MockProxyState>,
}

impl Bridge {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let routing = ManagerRouting::new(dir.path().to_owned());
        let proxy = ManagerProxy::new();
        Self {
            routing: routing.state(),
            proxy: proxy.state_handle(),
            manager: ProxyManager::new(proxy, routing),
            dir,
        }
    }

    /// Lockdown is on, and the block of an earlier connection is in force.
    fn blocked() -> Self {
        let bridge = Self::new();
        lockdown_state::set_enabled(&CoverLock::acquire(bridge.dir.path()), true, None).unwrap();
        *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
        bridge
    }

    /// Lockdown is on, and a session with its block is up.
    async fn connected() -> Self {
        let mut bridge = Self::blocked();
        target::apply(bridge.dir.path(), None, |_| connected(test_config())).unwrap();
        bridge.manager.start(&test_config()).await.unwrap();
        bridge
    }

    /// Makes the target file unwritable: a folder takes its name.
    fn target_cannot_be_saved(&self) {
        let file = self.dir.path().join(target::STATE_FILE_NAME);
        let _ = std::fs::remove_file(&file);
        std::fs::create_dir(file).unwrap();
    }

    fn serve(self) -> Serving {
        let manager = Arc::new(Mutex::new(self.manager));
        let log_dir = self.dir.path().to_owned();
        let state = IpcState::new(manager, "test", log_dir, PathBuf::new(), lifecycle());
        Serving {
            router: build_router(Arc::new(state), "test"),
            dir: self.dir,
            routing: self.routing,
            proxy: self.proxy,
        }
    }
}

struct Serving {
    router: axum::Router,
    dir: tempfile::TempDir,
    routing: Arc<MockRoutingState>,
    proxy: Arc<MockProxyState>,
}

impl Serving {
    async fn send(&self, method: &str, route: &str) -> (StatusCode, Bytes) {
        let answer = send(&self.router, request(method, route, None)).await.unwrap();
        let status = answer.status();
        (status, answer.into_body().collect().await.unwrap().to_bytes())
    }

    /// The error a Disconnect answers with, or `None` if it undid everything.
    async fn disconnect(&self) -> Option<String> {
        match self.send("POST", ROUTE_STOP).await {
            (StatusCode::OK, _) => None,
            (StatusCode::INTERNAL_SERVER_ERROR, body) => {
                Some(serde_json::from_slice::<ErrorResponse>(&body).unwrap().message)
            }
            other => panic!("{other:?}"),
        }
    }

    async fn status(&self) -> StatusResponse {
        serde_json::from_slice(&self.send("GET", ROUTE_STATUS).await.1).unwrap()
    }

    /// Whether a proxy runs, whether a block is in force, and the target.
    async fn left(&self) -> (bool, bool, Target) {
        let status = self.status().await;
        let blocked = status.cover_presence.is_present() || status.blocked_until_connected;
        (status.running, blocked, target::load(self.dir.path()))
    }
}

#[skuld::test]
async fn a_disconnect_with_no_session_lifts_the_block() {
    let bridge = Bridge::blocked();
    target::apply(bridge.dir.path(), None, |_| connected(test_config())).unwrap();
    let bridge = bridge.serve();
    assert_eq!(bridge.left().await, (false, true, connected(test_config())));

    assert_eq!(bridge.disconnect().await, None);

    assert_eq!(bridge.left().await, (false, false, Target::Off));
}

#[skuld::test]
async fn a_disconnect_with_a_session_ends_it_and_lifts_its_block_once() {
    let bridge = Bridge::connected().await.serve();
    assert_eq!(bridge.left().await, (true, true, connected(test_config())));

    assert_eq!(bridge.disconnect().await, None);

    assert_eq!(bridge.left().await, (false, false, Target::Off));
    assert_eq!(bridge.routing.release_all_calls.load(Ordering::SeqCst), 1);
}

/// The host is blocked by a covered start that failed, and by the kill switch of an earlier connection.
#[skuld::test]
async fn a_disconnect_after_a_failed_covered_start_lifts_both_blocks() {
    let mut bridge = Bridge::new();
    let closed = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap()
    };
    // The start's DNS self-test fails.
    let mut config = test_config();
    config.server.server_port = closed.port();
    config.dns.enabled = true;
    config.dns.servers = vec![closed.ip()];
    let coverage = covered_now(&bridge.manager);
    let token = lifecycle().admit_start().unwrap();
    let failed = bridge.manager.start_cancellable(&config, coverage, token).await;
    assert!(failed.is_err() && bridge.manager.blocked_until_connected());
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
    let bridge = bridge.serve();

    assert_eq!(bridge.disconnect().await, None);

    assert_eq!(bridge.left().await, (false, false, Target::Off));
}

#[skuld::test]
async fn a_disconnect_keeps_the_lockdown_setting() {
    let bridge = Bridge::blocked();
    target::apply_startup_preference(bridge.dir.path(), None, |preference| {
        preference.on_startup = StartupBehavior::AlwaysConnect;
        preference.candidate = Some(Box::new(test_config()));
    })
    .unwrap();
    let before = target::load_startup_preference(bridge.dir.path());
    let bridge = bridge.serve();

    assert_eq!(bridge.disconnect().await, None);

    let status = bridge.status().await;
    assert!(!status.cover_presence.is_present() && status.lockdown_enabled);
    assert_eq!(target::load_startup_preference(bridge.dir.path()), before);
}

/// The setting has no record: only the block found at the start says that Lockdown is on.
#[skuld::test]
async fn a_disconnect_that_lifts_an_adopted_block_leaves_lockdown_on() {
    let mut bridge = Bridge::new();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
    bridge.manager.set_lockdown_adopted(true);
    bridge.routing.fail_release.store(true, Ordering::SeqCst);
    let bridge = bridge.serve();

    assert_eq!(bridge.disconnect().await.as_deref(), Some(STILL_BLOCKED));
    let status = bridge.status().await;
    assert!(status.lockdown_enabled && status.cover_presence.is_present());

    bridge.routing.fail_release.store(false, Ordering::SeqCst);
    assert_eq!(bridge.disconnect().await, None);
    let status = bridge.status().await;
    assert!(status.lockdown_enabled && !status.cover_presence.is_present());
}

/// The block was found at the start, the setting cannot be read, and the reconnect fails.
#[skuld::test]
async fn a_connect_after_a_disconnect_blocks_again_while_the_lockdown_setting_cannot_be_read() {
    let mut bridge = Bridge::new();
    std::fs::write(bridge.dir.path().join(lockdown_state::STATE_FILE_NAME), b"{corrupt").unwrap();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
    bridge.manager.set_lockdown_adopted(true);
    bridge.routing.fail_install.store(true, Ordering::SeqCst);
    let bridge = bridge.serve();
    let connect = || send(&bridge.router, request("POST", ROUTE_START, Some(&test_config())));
    assert_eq!(connect().await.unwrap().status(), 500);

    assert_eq!(bridge.disconnect().await, None);
    let status = bridge.status().await;
    assert!(status.lockdown_enabled && !status.cover_presence.is_present());

    bridge.routing.fail_install.store(false, Ordering::SeqCst);
    assert_eq!(connect().await.unwrap().status(), 200);
    assert!(bridge.status().await.cover_presence.is_present());
}

/// Unblock turns Lockdown off for this run also when it cannot save that.
#[skuld::test]
async fn a_connect_after_an_unblock_that_could_not_save_lockdown_off_installs_no_block() {
    let mut bridge = Bridge::new();
    // A folder takes the name of the setting's file.
    std::fs::create_dir(bridge.dir.path().join(lockdown_state::STATE_FILE_NAME)).unwrap();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
    bridge.manager.set_lockdown_adopted(true);
    let bridge = bridge.serve();

    assert_eq!(bridge.send("POST", ROUTE_UNBLOCK).await.0, 500);
    assert!(!bridge.status().await.cover_presence.is_present());

    let connect = request("POST", ROUTE_START, Some(&test_config()));
    assert_eq!(send(&bridge.router, connect).await.unwrap().status(), 200);
    assert!(!bridge.status().await.cover_presence.is_present());
}

/// The release answers an error, which it may do over an open network.
#[skuld::test]
async fn a_disconnect_whose_release_fails_says_what_was_measured_after_it() {
    let cases = [
        (CoverPresence::Live, Some(STILL_BLOCKED)),
        (CoverPresence::Recorded, Some(BLOCK_UNKNOWN)),
        (CoverPresence::Indeterminate, Some(BLOCK_UNKNOWN)),
        (CoverPresence::Unreachable, Some(BLOCK_UNKNOWN)),
        (CoverPresence::Absent, None),
    ];
    let mut wrong = Vec::new();
    for (presence, expected) in cases {
        let bridge = Bridge::new().serve();
        *bridge.routing.cover_presence.lock().unwrap() = presence;
        bridge.routing.fail_release.store(true, Ordering::SeqCst);
        let said = bridge.disconnect().await;
        if said.as_deref() != expected {
            wrong.push(format!("{presence:?}: expected {expected:?}, got {said:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[skuld::test]
async fn a_disconnect_that_cannot_lift_the_block_says_so() {
    let bridge = Bridge::blocked().serve();
    bridge.routing.fail_release.store(true, Ordering::SeqCst);

    assert_eq!(bridge.disconnect().await.as_deref(), Some(STILL_BLOCKED));
    assert_eq!(bridge.left().await, (false, true, Target::Off));

    bridge.routing.fail_release.store(false, Ordering::SeqCst);
    assert_eq!(bridge.send("POST", ROUTE_UNBLOCK).await.0, StatusCode::OK);
    assert_eq!(bridge.left().await, (false, false, Target::Off));
}

#[skuld::test]
async fn a_disconnect_that_cannot_save_off_says_so() {
    let bridge = Bridge::connected().await;
    bridge.target_cannot_be_saved();
    let bridge = bridge.serve();

    assert_eq!(bridge.disconnect().await.as_deref(), Some(NOT_SAVED));

    let (running, blocked, _) = bridge.left().await;
    assert_eq!((running, blocked), (false, false));
    assert_eq!(bridge.proxy.stop_calls.load(Ordering::SeqCst), 1);
}

#[skuld::test]
async fn a_disconnect_reports_a_route_record_that_stayed() {
    let bridge = Bridge::blocked().serve();
    let record = route_state::RouteState {
        tun_name: "hole-tun".into(),
        server_ip: "203.0.113.7".parse().unwrap(),
        interface_name: "Ethernet".into(),
        original_gateway: Some("192.168.1.1".parse().unwrap()),
        route_form: route_state::RouteForm::Via,
        installed: vec![tun_engine::routing::RouteId::ServerBypass],
        stale: Vec::new(),
    };
    route_state::write(&route_state::file(bridge.dir.path()), &record, None).unwrap();

    assert_eq!(bridge.disconnect().await.as_deref(), Some(ROUTES_LEFT));

    assert_eq!(bridge.left().await, (false, false, Target::Off));
}

#[skuld::test]
async fn a_disconnect_names_everything_it_could_not_undo() {
    let bridge = Bridge::connected().await;
    bridge.target_cannot_be_saved();
    bridge.proxy.fail_stop.store(true, Ordering::SeqCst);
    bridge.routing.fail_release.store(true, Ordering::SeqCst);
    bridge
        .routing
        .fail_lockdown_disengage_on_drop
        .store(true, Ordering::SeqCst);
    let bridge = bridge.serve();

    let expected = format!("{NOT_SAVED} {SESSION_LEFT} {STILL_BLOCKED}");
    assert_eq!(bridge.disconnect().await, Some(expected));
}

/// Lockdown is on, and the reload has stopped the session and kept its block when the Disconnect comes.
#[skuld::test]
async fn a_disconnect_during_a_reload_lifts_the_block() {
    let dir = tempfile::tempdir().unwrap();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    let held = Arc::new(HeldStop::default());
    let proxy = MockProxy {
        held_stop: Some(Arc::clone(&held)),
        ..MockProxy::new()
    };
    let routing = MockRouting::new(dir.path().to_owned()).with_cover_presence(CoverPresence::Live);
    let gone = Arc::clone(&routing.standing_cover_gone);
    let released = Arc::clone(&routing.release_all_calls);
    let manager = manager(proxy, routing);
    let (server, _shutdown) = server("disconnect-during-reload", &manager, dir.path());
    let started = send(&server.router, request("POST", ROUTE_START, Some(&sample_config()))).await;
    assert_eq!(started.unwrap().status(), 200);
    let mut other = sample_config();
    other.local_port += 1;
    let mut reload = send(&server.router, request("POST", ROUTE_RELOAD, Some(&other)));
    until(&mut reload, held.entered.notified()).await;

    let mut disconnect = send(&server.router, request("POST", ROUTE_STOP, None));
    assert!(poll_once(disconnect.as_mut()).is_pending());
    // The Disconnect's own task cancels the reload's start, and then waits for the proxy.
    tokio::task::yield_now().await;
    held.gate.notify_one();

    assert_eq!(reload.await.unwrap().status(), 500, "the reload is cancelled");
    assert!(!gone.load(Ordering::SeqCst), "the reload itself keeps the block");
    assert_eq!(disconnect.await.unwrap().status(), 200);
    assert_eq!(released.load(Ordering::SeqCst), 1);
    assert_eq!(target::load(dir.path()), Target::Off);
}
