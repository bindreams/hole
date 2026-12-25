//! A Disconnect ends with no session, no target and no block, whatever was running, and says what it could not undo.

use super::ownership_tests::{connected, manager, request, send, server, until};
use super::*;
use crate::proxy_manager::proxy_manager_tests::{
    covered_now, test_config, MockProxy as ManagerProxy, MockProxyState, MockRouting as ManagerRouting,
    MockRoutingState,
};
use hole_common::protocol::Leftover;
use tun_engine::routing::{CoverRecovery, Recovery, StartupRecovery};

/// A bridge over the manager's own mocks, whose block a release takes down.
struct Bridge {
    dir: tempfile::TempDir,
    manager: ProxyManager<ManagerProxy, ManagerRouting>,
    routing: Arc<MockRoutingState>,
    proxy: Arc<MockProxyState>,
}

impl Bridge {
    fn new() -> Self {
        Self::over(ManagerProxy::new())
    }

    fn over(proxy: ManagerProxy) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let routing = ManagerRouting::new(dir.path().to_owned());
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

    /// [`Self::blocked`], and a server is recorded: as the target, and for the next start of the bridge.
    fn blocked_with_records() -> Self {
        let bridge = Self::blocked();
        target::apply(bridge.dir.path(), None, |_| connected(test_config())).unwrap();
        target::apply_startup_preference(bridge.dir.path(), None, |preference| {
            preference.candidate = Some(Box::new(test_config()));
        })
        .unwrap();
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
        let state = IpcState::new(Arc::clone(&manager), "test", log_dir, PathBuf::new(), lifecycle());
        Serving {
            manager,
            router: build_router(Arc::new(state), "test"),
            dir: self.dir,
            routing: self.routing,
            proxy: self.proxy,
        }
    }
}

struct Serving {
    manager: Arc<Mutex<ProxyManager<ManagerProxy, ManagerRouting>>>,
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

    /// What a Disconnect answers that it could not undo.
    async fn disconnect(&self) -> Vec<Leftover> {
        match self.send("POST", ROUTE_STOP).await {
            (StatusCode::OK, _) => Vec::new(),
            (StatusCode::INTERNAL_SERVER_ERROR, body) => match serde_json::from_slice(&body).unwrap() {
                StopError::Incomplete { left } => left,
                StopError::Failed { message } => panic!("{message}"),
            },
            other => panic!("{other:?}"),
        }
    }

    async fn connect(&self) -> StatusCode {
        let start = request("POST", ROUTE_START, Some(&test_config()));
        send(&self.router, start).await.unwrap().status()
    }

    async fn set_lockdown(&self, enabled: bool) -> StatusCode {
        let mut change = request("POST", ROUTE_LOCKDOWN, None);
        *change.body_mut() = axum::body::Body::from(serde_json::to_vec(&LockdownRequest { enabled }).unwrap());
        send(&self.router, change).await.unwrap().status()
    }

    /// Asks for a release by one of the routes that make one, and ignores the answer.
    async fn release(&self, route: &str) {
        match route {
            ROUTE_LOCKDOWN => drop(self.set_lockdown(false).await),
            route => drop(self.send("POST", route).await),
        }
    }

    async fn turn_lockdown_off(&self, door: Door) -> StatusCode {
        match door {
            Door::Unblock => self.send("POST", ROUTE_UNBLOCK).await.0,
            Door::Setting => self.set_lockdown(false).await,
        }
    }

    async fn status(&self) -> StatusResponse {
        serde_json::from_slice(&self.send("GET", ROUTE_STATUS).await.1).unwrap()
    }

    /// What Status says of the standing cover, and whether a release was not confirmed.
    async fn reported_covers(&self) -> (hole_common::protocol::CoverPresence, bool) {
        let status = self.status().await;
        (status.cover_presence, status.release_unconfirmed)
    }

    /// Whether a proxy runs, whether a block is in force, and the target.
    async fn left(&self) -> (bool, bool, Target) {
        let status = self.status().await;
        let blocked =
            status.cover_presence.is_present() || status.release_unconfirmed || status.blocked_until_connected;
        (status.running, blocked, target::load(self.dir.path()))
    }
}

/// A file that can be read and not replaced, until this drops.
struct Irreplaceable {
    #[cfg(windows)]
    _held: std::fs::File,
    #[cfg(target_os = "macos")]
    path: PathBuf,
}

impl Irreplaceable {
    #[cfg(windows)]
    fn new(path: PathBuf) -> Self {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path);
        Self { _held: held.unwrap() }
    }

    #[cfg(target_os = "macos")]
    fn new(path: PathBuf) -> Self {
        assert!(chflags("uchg", &path));
        Self { path }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Irreplaceable {
    fn drop(&mut self) {
        assert!(chflags("nouchg", &self.path));
    }
}

#[cfg(target_os = "macos")]
fn chflags(flag: &str, path: &Path) -> bool {
    #[allow(clippy::disallowed_methods)] // a test on one file, by its absolute path
    let mut chflags = std::process::Command::new("/usr/bin/chflags");
    chflags.arg(flag).arg(path).status().unwrap().success()
}

#[skuld::test]
async fn a_disconnect_with_no_session_lifts_the_block() {
    let bridge = Bridge::blocked();
    target::apply(bridge.dir.path(), None, |_| connected(test_config())).unwrap();
    let bridge = bridge.serve();
    assert_eq!(bridge.left().await, (false, true, connected(test_config())));

    assert_eq!(bridge.disconnect().await, []);

    assert_eq!(bridge.left().await, (false, false, Target::Off));
}

#[skuld::test]
async fn a_disconnect_with_a_session_ends_it_and_lifts_its_block_once() {
    let bridge = Bridge::connected().await.serve();
    assert_eq!(bridge.left().await, (true, true, connected(test_config())));

    assert_eq!(bridge.disconnect().await, []);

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

    assert_eq!(bridge.disconnect().await, []);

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

    assert_eq!(bridge.disconnect().await, []);

    let status = bridge.status().await;
    assert!(!status.cover_presence.is_present() && status.lockdown_enabled);
    assert_eq!(target::load_startup_preference(bridge.dir.path()), before);
}

/// The setting has no record: only the block found at the start says that Lockdown is on.
#[skuld::test]
async fn a_disconnect_that_lifts_an_adopted_block_leaves_lockdown_on() {
    let bridge = Bridge::new();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
    bridge.manager.set_known_lockdown(KnownLockdown::SeenOn);
    bridge.routing.fail_release.store(true, Ordering::SeqCst);
    let bridge = bridge.serve();

    assert_eq!(bridge.disconnect().await, [Leftover::Cover]);
    let status = bridge.status().await;
    assert!(status.lockdown_enabled && status.cover_presence.is_present());

    bridge.routing.fail_release.store(false, Ordering::SeqCst);
    assert_eq!(bridge.disconnect().await, []);
    let status = bridge.status().await;
    assert!(status.lockdown_enabled && !status.cover_presence.is_present());
}

/// The block was found at the start, the setting cannot be read, and the reconnect fails.
#[skuld::test]
async fn a_connect_after_a_disconnect_blocks_again_while_the_lockdown_setting_cannot_be_read() {
    let bridge = Bridge::new();
    std::fs::write(bridge.dir.path().join(lockdown_state::STATE_FILE_NAME), b"{corrupt").unwrap();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
    bridge.manager.set_known_lockdown(KnownLockdown::SeenOn);
    bridge.routing.fail_install.store(true, Ordering::SeqCst);
    let bridge = bridge.serve();
    let connect = || send(&bridge.router, request("POST", ROUTE_START, Some(&test_config())));
    assert_eq!(connect().await.unwrap().status(), 500);

    assert_eq!(bridge.disconnect().await, []);
    let status = bridge.status().await;
    assert!(status.lockdown_enabled && !status.cover_presence.is_present());

    bridge.routing.fail_install.store(false, Ordering::SeqCst);
    assert_eq!(connect().await.unwrap().status(), 200);
    assert!(bridge.status().await.cover_presence.is_present());
}

/// The files a person's "off" is saved to.
const RECORDS: [&str; 3] = [
    target::STATE_FILE_NAME,
    lockdown_state::STATE_FILE_NAME,
    target::STARTUP_PREFERENCE_FILE_NAME,
];

/// The two ways to turn Lockdown off.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Door {
    Unblock,
    Setting,
}

/// Every record says to connect and to block, and one of them cannot be replaced.
#[skuld::test]
async fn turning_lockdown_off_holds_for_this_run_whichever_record_cannot_be_saved() {
    let mut wrong = Vec::new();
    for door in [Door::Unblock, Door::Setting] {
        for file in RECORDS {
            let bridge = Bridge::blocked_with_records();
            let kept = Irreplaceable::new(bridge.dir.path().join(file));
            let bridge = bridge.serve();
            let saved_everything = door == Door::Setting && file != lockdown_state::STATE_FILE_NAME;
            assert_eq!(
                bridge.turn_lockdown_off(door).await == 200,
                saved_everything,
                "{door:?}, {file}"
            );

            let off = !bridge.status().await.lockdown_enabled;
            assert_eq!(bridge.connect().await, 200);
            let open = !bridge.status().await.cover_presence.is_present();
            if !(off && open) {
                wrong.push(format!(
                    "{door:?}, {file}: Lockdown reads off: {off}, the next connection leaves the network open: {open}"
                ));
            }
            drop(kept);
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[skuld::test]
async fn an_unblock_saves_every_record_it_can() {
    let mut wrong = Vec::new();
    for file in RECORDS {
        let bridge = Bridge::blocked_with_records();
        let kept = Irreplaceable::new(bridge.dir.path().join(file));
        let bridge = bridge.serve();

        assert_eq!(bridge.turn_lockdown_off(Door::Unblock).await, 500);

        let dir = bridge.dir.path();
        let saved = [
            (target::STATE_FILE_NAME, target::load(dir) == Target::Off),
            (
                lockdown_state::STATE_FILE_NAME,
                lockdown_state::load_intent(dir) == lockdown_state::Intent::Off,
            ),
            (
                target::STARTUP_PREFERENCE_FILE_NAME,
                target::load_startup_preference(dir).candidate.is_none(),
            ),
        ];
        let unsaved: Vec<_> = saved
            .iter()
            .filter(|(_, saved)| !saved)
            .map(|(name, _)| *name)
            .collect();
        if unsaved != [file] {
            wrong.push(format!("{file} cannot be replaced, and not saved are {unsaved:?}"));
        }
        drop(kept);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The start has read that Lockdown is on, and has not come to the block, when the Unblock runs.
#[skuld::test]
async fn an_unblock_that_cannot_save_keeps_a_start_that_is_under_way_from_blocking() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered) = oneshot::channel();
    let proxy = ManagerProxy::with_start_gate(Arc::clone(&gate)).with_entered_signal(entered_tx);
    let bridge = Bridge::over(proxy);
    lockdown_state::set_enabled(&CoverLock::acquire(bridge.dir.path()), true, None).unwrap();
    let kept = Irreplaceable::new(bridge.dir.path().join(lockdown_state::STATE_FILE_NAME));
    let bridge = bridge.serve();
    let mut start = send(&bridge.router, request("POST", ROUTE_START, Some(&test_config())));
    until(&mut start, entered).await;

    assert_eq!(bridge.turn_lockdown_off(Door::Unblock).await, 500);
    gate.notify_one();

    assert_eq!(start.await.unwrap().status(), 200);
    assert!(!bridge.status().await.cover_presence.is_present());
    drop(kept);
}

#[skuld::test]
async fn lockdown_turned_on_after_an_off_that_could_not_be_saved_blocks_again() {
    for door in [Door::Unblock, Door::Setting] {
        let bridge = Bridge::blocked_with_records();
        let kept = Irreplaceable::new(bridge.dir.path().join(lockdown_state::STATE_FILE_NAME));
        let bridge = bridge.serve();
        assert_eq!(bridge.turn_lockdown_off(door).await, 500);
        drop(kept);

        assert_eq!(bridge.set_lockdown(true).await, 200);

        assert!(bridge.status().await.lockdown_enabled, "{door:?}");
        assert_eq!(bridge.connect().await, 200);
        assert!(bridge.status().await.cover_presence.is_present(), "{door:?}");
    }
}

/// The block was found at the start, and the setting cannot be read.
#[skuld::test]
async fn a_connect_after_an_unblock_that_could_not_save_lockdown_off_installs_no_block() {
    let bridge = Bridge::new();
    // A folder takes the name of the setting's file.
    std::fs::create_dir(bridge.dir.path().join(lockdown_state::STATE_FILE_NAME)).unwrap();
    *bridge.routing.cover_presence.lock().unwrap() = CoverPresence::Live;
    bridge.manager.set_known_lockdown(KnownLockdown::SeenOn);
    let bridge = bridge.serve();

    assert_eq!(bridge.turn_lockdown_off(Door::Unblock).await, 500);
    assert!(!bridge.status().await.cover_presence.is_present());

    assert_eq!(bridge.connect().await, 200);
    assert!(!bridge.status().await.cover_presence.is_present());
}

/// The release answers an error, which it may do over an open network.
#[skuld::test]
async fn a_disconnect_whose_release_fails_says_what_was_measured_after_it() {
    const STANDING: &[CoverKind] = &[CoverKind::Lockdown];
    const TRANSIENT: &[CoverKind] = &[CoverKind::Transient];
    const BOTH: &[CoverKind] = &[CoverKind::Transient, CoverKind::Lockdown];
    // The presence is the standing block's alone.
    let cases: [(&[CoverKind], CoverPresence, &[Leftover]); 12] = [
        (STANDING, CoverPresence::Live, &[Leftover::Cover]),
        (STANDING, CoverPresence::Recorded, &[Leftover::CoverUnknown]),
        (STANDING, CoverPresence::Indeterminate, &[Leftover::CoverUnknown]),
        (STANDING, CoverPresence::Unreachable, &[Leftover::CoverUnknown]),
        (STANDING, CoverPresence::Absent, &[]),
        (TRANSIENT, CoverPresence::Live, &[Leftover::Cover]),
        (TRANSIENT, CoverPresence::Recorded, &[Leftover::CoverUnknown]),
        (TRANSIENT, CoverPresence::Indeterminate, &[Leftover::CoverUnknown]),
        (TRANSIENT, CoverPresence::Unreachable, &[Leftover::CoverUnknown]),
        (TRANSIENT, CoverPresence::Absent, &[Leftover::CoverUnknown]),
        (BOTH, CoverPresence::Live, &[Leftover::Cover]),
        (BOTH, CoverPresence::Absent, &[Leftover::CoverUnknown]),
    ];
    let mut wrong = Vec::new();
    for (failed, presence, expected) in cases {
        let bridge = Bridge::new().serve();
        *bridge.routing.cover_presence.lock().unwrap() = presence;
        *bridge.routing.failed_release.lock().unwrap() = failed.to_vec();
        bridge.routing.fail_release.store(true, Ordering::SeqCst);
        let left = bridge.disconnect().await;
        if left != expected {
            wrong.push(format!(
                "{failed:?} not released over {presence:?}: expected {expected:?}, got {left:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

const RELEASES: [&str; 3] = [ROUTE_STOP, ROUTE_UNBLOCK, ROUTE_LOCKDOWN];

/// Status says that a release could not be confirmed, so the app offers a way out, until one is. The presence stays what
/// is measured, which is `Absent` throughout: it does not see a transient block.
#[skuld::test]
async fn status_counts_a_transient_block_that_would_not_go_until_a_release_confirms() {
    use hole_common::protocol::CoverPresence::Absent;
    let cases: [(&[CoverKind], bool); 3] = [
        (&[CoverKind::Transient], true),
        (&[CoverKind::Transient, CoverKind::Lockdown], true),
        (&[CoverKind::Lockdown], false),
    ];
    let mut wrong = Vec::new();
    for (kinds, expected) in cases {
        for fails in RELEASES {
            for confirms in RELEASES {
                let bridge = Bridge::new().serve();
                *bridge.routing.failed_release.lock().unwrap() = kinds.to_vec();
                bridge.routing.fail_release.store(true, Ordering::SeqCst);
                bridge.release(fails).await;
                let after_failure = bridge.reported_covers().await;
                bridge.routing.fail_release.store(false, Ordering::SeqCst);
                bridge.release(confirms).await;
                let after_release = bridge.reported_covers().await;
                if (after_failure, after_release) != ((Absent, expected), (Absent, false)) {
                    wrong.push(format!(
                        "{kinds:?} not released by {fails}: expected {expected}, got {after_failure:?}; \
                         then released by {confirms}: {after_release:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The block of an older bridge, which the sweep at the start of this one could not lift.
#[skuld::test]
async fn status_counts_a_transient_block_that_startup_could_not_lift_until_a_release_confirms() {
    use hole_common::protocol::CoverPresence::Absent;
    for confirms in RELEASES {
        let bridge = Bridge::new().serve();
        #[allow(clippy::disallowed_methods)]
        // Test-side root token; production roots live at the three entry points.
        let cancel = CancellationToken::new();
        let left_plugins = crate::boot::end_left_plugins(bridge.dir.path()).await;
        crate::boot::recover_then_reconcile_with(&bridge.manager, &cancel, left_plugins, |_, _| StartupRecovery {
            standing: Recovery {
                action: CoverRecovery::Noop,
                record_intent_on: false,
                presence: CoverPresence::Absent,
            },
            unreleased: vec![CoverKind::Transient],
        })
        .await;
        assert_eq!(bridge.reported_covers().await, (Absent, true));

        bridge.release(confirms).await;
        assert_eq!(bridge.reported_covers().await, (Absent, false), "{confirms}");
    }
}

#[skuld::test]
async fn a_disconnect_that_cannot_lift_the_block_says_so() {
    let bridge = Bridge::blocked().serve();
    bridge.routing.fail_release.store(true, Ordering::SeqCst);

    assert_eq!(bridge.disconnect().await, [Leftover::Cover]);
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

    assert_eq!(bridge.disconnect().await, [Leftover::Target]);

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

    assert_eq!(bridge.disconnect().await, [Leftover::Routes]);

    assert_eq!(bridge.left().await, (false, false, Target::Off));
}

/// The record may name routes that an earlier run left in place, and nothing can be read from it.
#[skuld::test]
async fn a_disconnect_says_that_a_route_record_cannot_be_read() {
    let bridge = Bridge::blocked().serve();
    std::fs::write(bridge.dir.path().join(route_state::STATE_FILE_NAME), b"{corrupt").unwrap();

    assert_eq!(bridge.disconnect().await, [Leftover::RoutesUnknown]);

    assert_eq!(bridge.left().await, (false, false, Target::Off));
}

/// The error tells how the proxy had ended: it is down once its stop returns.
#[skuld::test]
async fn a_disconnect_from_a_proxy_that_had_failed_leaves_nothing() {
    let bridge = Bridge::connected().await;
    bridge.proxy.fail_stop.store(true, Ordering::SeqCst);
    let bridge = bridge.serve();

    assert_eq!(bridge.disconnect().await, []);

    assert_eq!(bridge.left().await, (false, false, Target::Off));
    assert_eq!(bridge.proxy.stop_calls.load(Ordering::SeqCst), 1);
}

#[skuld::test]
async fn a_disconnect_names_everything_it_could_not_undo() {
    let bridge = Bridge::connected().await;
    bridge.target_cannot_be_saved();
    bridge.routing.fail_release.store(true, Ordering::SeqCst);
    bridge
        .routing
        .fail_lockdown_disengage_on_drop
        .store(true, Ordering::SeqCst);
    let bridge = bridge.serve();

    assert_eq!(bridge.disconnect().await, [Leftover::Target, Leftover::Cover]);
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
