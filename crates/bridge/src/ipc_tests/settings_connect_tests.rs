//! Connecting from the system-wide settings over the bridge's routes, and changing them while connected.

use super::*;

use std::future::Future;
use std::task::Poll;

use hole_common::config::{FilterAction, FilterRule, MatchType, StartupBehavior, ValidationState};
use hole_common::layout::FolderLayout;
use hole_common::protocol::{ServerTestOutcome, UnfinishedUpdate, LATENCY_VALIDATED_ON_CONNECT};
use hole_common::settings::RuleId;

use crate::connection::connection_tests::lasting_quiet;
use crate::proxy_manager::proxy_manager_tests::session_decides;
use crate::settings;
use crate::state_folder::StateFolder;
use crate::state_layout::StateLayout;
use crate::test_support::log_capture::VecWriter;
use crate::test_support::{old_records, state_lock};

const FROM_SETTINGS: Target = Target::Connected {
    source: SessionSource::Settings,
};

/// A bridge over a state dir of its own.
struct Bridge {
    manager: super::ownership_tests::Manager,
    state: Arc<IpcState<MockProxy, MockRouting>>,
    router: axum::Router,
    dir: tempfile::TempDir,
    start_calls: Arc<AtomicU32>,
    releases: Arc<AtomicU32>,
}

/// One server is listed and selected.
fn bridge(proxy: MockProxy) -> Bridge {
    let bridge = fresh_bridge(proxy);
    save_settings(bridge.dir.path(), one_server());
    bridge
}

/// A bridge with no settings yet.
fn fresh_bridge(proxy: MockProxy) -> Bridge {
    bridge_over(proxy, tempfile::tempdir().unwrap())
}

fn bridge_over(proxy: MockProxy, dir: tempfile::TempDir) -> Bridge {
    let start_calls = Arc::clone(&proxy.start_calls);
    let routing = MockRouting::new(dir.path().to_owned());
    let releases = Arc::clone(&routing.release_all_calls);
    let manager = super::ownership_tests::manager(proxy, routing);
    let state = ipc_state(Arc::clone(&manager));
    let router = build_router(Arc::clone(&state), "test");
    Bridge {
        manager,
        state,
        router,
        dir,
        start_calls,
        releases,
    }
}

pub(super) fn one_server() -> [SettingsChange; 3] {
    let server = sample_config().server;
    [
        SettingsChange::AddServers(vec![server.clone()]),
        SettingsChange::SelectServer { id: server.id },
        SettingsChange::SetDnsEnabled(false),
    ]
}

pub(super) fn block_example() -> SettingsChange {
    SettingsChange::AddRule {
        id: RuleId("r1".into()),
        rule: FilterRule {
            address: "example.com".into(),
            matching: MatchType::Exactly,
            action: FilterAction::Block,
        },
    }
}

fn post<T: serde::Serialize>(route: &str, body: &T) -> http::Request<axum::body::Body> {
    http::Request::post(route)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body).unwrap().into())
        .unwrap()
}

impl Bridge {
    async fn send(&self, request: http::Request<axum::body::Body>) -> (StatusCode, Bytes) {
        let answer = self.router.clone().oneshot(request).await.unwrap();
        let status = answer.status();
        (status, answer.into_body().collect().await.unwrap().to_bytes())
    }

    async fn start(&self, source: &SessionSource) -> Result<(), StartError> {
        match self.send(post(ROUTE_START, source)).await {
            (StatusCode::OK, _) => Ok(()),
            (_, body) => Err(serde_json::from_slice(&body).unwrap()),
        }
    }

    async fn change(&self, change: &SettingsChange) {
        let (status, body) = self.send(post(ROUTE_SETTINGS, change)).await;
        assert_eq!(status, 200, "{body:?}");
    }

    /// Asked once all work has ended: a change is answered before its filters are in the session. Nothing that has work to
    /// do can be asked of the bridge after it.
    async fn decides(&self, domain: &str) -> FilterAction {
        self.state.detached.finish(|_| {}).await;
        session_decides(&*self.manager.lock().await, domain)
    }

    async fn running(&self) -> bool {
        self.manager.lock().await.state() == ProxyState::Running
    }

    fn starts(&self) -> u32 {
        self.start_calls.load(Ordering::SeqCst)
    }

    /// The files of an earlier version that the settings are answered with as unused.
    async fn unused_records(&self) -> Vec<&'static str> {
        let request = http::Request::get(ROUTE_SETTINGS);
        let (_, body) = self.send(request.body(axum::body::Body::empty()).unwrap()).await;
        match serde_json::from_slice(&body).unwrap() {
            SettingsView::Read { unused_records, .. } => {
                Vec::from_iter(unused_records.iter().map(|record| record.file_name()))
            }
            view => panic!("{view:?}"),
        }
    }

    /// What the settings file says about the one server.
    fn validation(&self) -> Option<ServerTestOutcome> {
        match &*SettingsStore::new(self.dir.path(), None).settings() {
            Settings::Read { settings, .. } => settings.servers[0].validation.as_ref().map(|v| v.outcome.clone()),
            unread => panic!("{unread:?}"),
        }
    }
}

#[skuld::test]
async fn a_start_records_its_source() {
    let explicit = explicit(&sample_config());
    for source in [SessionSource::Settings, explicit] {
        let bridge = bridge(MockProxy::new());

        bridge.start(&source).await.unwrap();

        assert_eq!(target::load(bridge.dir.path()), Target::Connected { source });
    }
}

/// The running session stays, and so does the record of what it is.
#[skuld::test]
async fn a_start_over_a_running_session_changes_nothing() {
    let bridge = bridge(MockProxy::new());
    let explicit = explicit(&sample_config());
    bridge.start(&explicit).await.unwrap();

    let second = bridge.start(&SessionSource::Settings).await;

    assert_eq!(second, Err(StartError::AlreadyRunning));
    assert_eq!(bridge.starts(), 1);
    assert_eq!(target::load(bridge.dir.path()), Target::Connected { source: explicit });
}

/// The Unblock came after the Connect was clicked, so it is what the person asked for last.
#[skuld::test]
async fn a_start_over_a_running_session_leaves_the_off_of_an_unblock_that_came_after_it() {
    let bridge = bridge(MockProxy::new());
    bridge.start(&SessionSource::Settings).await.unwrap();
    let held = bridge.manager.lock().await;
    let mut second = Box::pin(bridge.start(&SessionSource::Settings));
    assert!(poll_once(second.as_mut()).is_pending());

    let unblock = http::Request::post(ROUTE_UNBLOCK);
    assert_eq!(
        bridge.send(unblock.body(axum::body::Body::empty()).unwrap()).await.0,
        200
    );
    drop(held);

    assert_eq!(second.await, Err(StartError::AlreadyRunning));
    assert_eq!(target::load(bridge.dir.path()), Target::Off);
}

/// Refused before anything is touched: the block of an earlier connection and the target stay as they were.
#[skuld::test]
async fn a_start_without_a_config_is_answered_and_changes_nothing() {
    let unreadable = fresh_bridge(MockProxy::new());
    std::fs::write(unreadable.dir.path().join(settings::STATE_FILE_NAME), "not json").unwrap();
    for (bridge, answer) in [
        (fresh_bridge(MockProxy::new()), StartError::NoServerSelected),
        (unreadable, StartError::SettingsUnreadable),
    ] {
        target::apply(bridge.dir.path(), &crate::test_support::OWN, |_| FROM_SETTINGS).unwrap();

        assert_eq!(bridge.start(&SessionSource::Settings).await, Err(answer.clone()));

        assert_eq!(
            (bridge.starts(), bridge.releases.load(Ordering::SeqCst)),
            (0, 0),
            "{answer:?}"
        );
        assert_eq!(target::load(bridge.dir.path()), FROM_SETTINGS, "{answer:?}");
        assert!(bridge.manager.lock().await.last_error().is_some(), "{answer:?}");
        // An own config needs no settings.
        bridge.start(&explicit(&sample_config())).await.unwrap();
    }
}

/// A folder has the target file's name.
#[skuld::test]
async fn a_failed_target_write_is_answered() {
    let bridge = bridge(MockProxy::new());
    std::fs::create_dir(bridge.dir.path().join(target::STATE_FILE_NAME)).unwrap();

    // The second finds the session of the first.
    for start in ["the first", "the second"] {
        let answer = bridge.start(&SessionSource::Settings).await;

        assert_eq!(answer, Err(StartError::TargetNotRecorded), "{start}");
        assert!(bridge.running().await, "{start}: the connection stays up");
    }
}

#[skuld::test]
async fn a_connect_from_the_settings_validates_the_server() {
    let bridge = bridge(MockProxy::new());

    bridge.start(&SessionSource::Settings).await.unwrap();

    let connected = ServerTestOutcome::Reachable {
        latency_ms: LATENCY_VALIDATED_ON_CONNECT,
    };
    assert_eq!(bridge.validation(), Some(connected));
}

#[skuld::test]
async fn a_connect_keeps_the_latency_a_test_measured() {
    let bridge = bridge(MockProxy::new());
    let measured = ServerTestOutcome::Reachable { latency_ms: 12 };
    let tested = ValidationState {
        outcome: measured.clone(),
        ..ValidationState::after_connect(None)
    };
    let id = sample_config().server.id;
    bridge
        .state
        .settings
        .record_validation(&id, tested, &lasting_quiet())
        .unwrap();

    bridge.start(&SessionSource::Settings).await.unwrap();

    assert_eq!(bridge.validation(), Some(measured));
}

#[skuld::test]
async fn a_connect_that_fails_or_has_its_own_config_validates_nothing() {
    let failing = bridge(MockProxy::failing());
    failing.start(&SessionSource::Settings).await.unwrap_err();
    let own = bridge(MockProxy::new());
    own.start(&explicit(&sample_config())).await.unwrap();

    assert_eq!((failing.validation(), own.validation()), (None, None));
}

#[skuld::test]
async fn a_filter_change_swaps_a_live_settings_session_and_starts_nothing() {
    let bridge = bridge(MockProxy::new());
    bridge.start(&SessionSource::Settings).await.unwrap();
    let before = session_decides(&*bridge.manager.lock().await, "example.com");
    assert_eq!(before, FilterAction::Proxy);

    bridge.change(&block_example()).await;

    assert_eq!(bridge.decides("example.com").await, FilterAction::Block);
    assert_eq!((bridge.starts(), bridge.releases.load(Ordering::SeqCst)), (1, 0));
    assert_eq!(target::load(bridge.dir.path()), FROM_SETTINGS);
}

#[skuld::test]
async fn a_filter_change_leaves_an_explicit_session_alone() {
    let bridge = bridge(MockProxy::new());
    bridge.start(&explicit(&sample_config())).await.unwrap();

    bridge.change(&block_example()).await;

    assert_eq!(bridge.decides("example.com").await, FilterAction::Proxy);
    assert_eq!(bridge.starts(), 1);
}

#[skuld::test]
async fn a_filter_change_with_no_session_starts_nothing() {
    let bridge = bridge(MockProxy::new());

    bridge.change(&block_example()).await;

    assert_eq!((bridge.starts(), bridge.running().await), (0, false));
    assert_eq!(target::load(bridge.dir.path()), Target::Off);
}

/// The start has read the settings, and is held by the test when they change. The change is answered meanwhile, and the
/// session gets its filters afterwards.
#[skuld::test]
async fn a_change_during_a_connect_is_answered_at_once_and_reaches_the_session() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let (entered_tx, entered) = oneshot::channel();
    let bridge = bridge(MockProxy::gated(Arc::clone(&gate)).with_entered_signal(entered_tx));
    let mut start = Box::pin(bridge.start(&SessionSource::Settings));
    tokio::select! {
        biased;
        entered = entered => entered.unwrap(),
        answer = &mut start => panic!("answered early: {answer:?}"),
    }

    let change = block_example();
    let mut change = Box::pin(bridge.change(&change));
    // The one wait of an answer is for the store, whose end wakes it. An answer that is not there at that wake waits for
    // something else, and the start is all that is left.
    let mut polls = 0;
    let answered = std::future::poll_fn(|cx| {
        polls += 1;
        match change.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(true),
            Poll::Pending if polls == 1 => Poll::Pending,
            Poll::Pending => Poll::Ready(false),
        }
    })
    .await;
    gate.notify_one();
    start.await.unwrap();

    assert!(answered, "the change waits for the start");
    assert_eq!(bridge.decides("example.com").await, FilterAction::Block);
}

/// The change is answered by then, so nothing else keeps the bridge from ending first.
#[skuld::test]
async fn a_stop_waits_for_the_filters_to_reach_the_session() {
    let bridge = bridge(MockProxy::new());
    bridge.start(&SessionSource::Settings).await.unwrap();
    let held = bridge.manager.lock().await;
    bridge.change(&block_example()).await;

    let mut stop = Box::pin(bridge.state.detached.finish(|_| {}));
    assert!(
        poll_once(stop.as_mut()).is_pending(),
        "the stop leaves the filters behind"
    );
    drop(held);
    stop.await;

    assert_eq!(
        session_decides(&*bridge.manager.lock().await, "example.com"),
        FilterAction::Block
    );
}

/// The change was answered, and the file was no longer good when its filters had their turn at the session.
#[skuld::test]
fn filters_that_cannot_be_read_again_are_warned_of() {
    // One thread, so that the log of all of it is captured.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let bridge = bridge(MockProxy::new());
        bridge.start(&SessionSource::Settings).await.unwrap();
        let held = bridge.manager.lock().await;
        bridge.change(&block_example()).await;
        std::fs::write(bridge.dir.path().join(settings::STATE_FILE_NAME), "not json").unwrap();
        let recorded = bridge.state.settings.record_connected(&sample_config().server.id);
        assert!(
            matches!(recorded, Err(settings::NotRecorded::Unreadable)),
            "{recorded:?}"
        );

        let log = VecWriter::new();
        let guard = garter::tracing_test::set_default_in_current_thread(
            tracing_subscriber::fmt()
                .with_writer(log.clone())
                .with_ansi(false)
                .finish(),
        );
        drop(held);
        let action = bridge.decides("example.com").await;
        drop(guard);

        assert_eq!(action, FilterAction::Proxy);
        let log = log.snapshot_string();
        assert!(log.contains("WARN") && log.contains("keeps its old filters"), "{log}");
    });
}

/// An Unblock holds the cover lock for as long as its release takes. A change does not wait for it, and in whichever
/// order the two come, the target stays off.
#[skuld::test]
async fn an_unblock_and_a_change_leave_off() {
    let unblock = || {
        http::Request::post(ROUTE_UNBLOCK)
            .body(axum::body::Body::empty())
            .unwrap()
    };

    let before = bridge(MockProxy::new());
    before.start(&SessionSource::Settings).await.unwrap();
    before.change(&block_example()).await;
    assert_eq!(before.send(unblock()).await.0, 200);
    assert_eq!(target::load(before.dir.path()), Target::Off, "the change came first");

    let after = bridge(MockProxy::new());
    after.start(&SessionSource::Settings).await.unwrap();
    assert_eq!(after.send(unblock()).await.0, 200);
    let held = CoverLock::acquire(after.dir.path());
    after.change(&block_example()).await;
    drop(held);
    assert_eq!(target::load(after.dir.path()), Target::Off, "the Unblock came first");
    assert_eq!(after.decides("example.com").await, FilterAction::Block);
}

// While an update of the settings is unfinished =======================================================================

/// The folder of Hole 0.7.2, connected to `home`, with something at the name `blocker` that stops the update there.
struct StoppedUpdate {
    bridge: Bridge,
    folder: StateFolder,
    unfinished: UnfinishedUpdate,
    blocker: &'static str,
}

/// This release's bridge, started over that folder.
async fn stopped_update(blocker: &'static str) -> StoppedUpdate {
    let bridge = fresh_bridge(MockProxy::new());
    old_records::write_connected(bridge.dir.path(), "home", "older");
    std::fs::create_dir(bridge.dir.path().join(blocker)).unwrap();
    let folder = crate::boot::open_state_folder(&bridge.manager, state_lock(bridge.dir.path()))
        .await
        .unwrap();
    let unfinished = folder.unfinished_update().expect("something is in the way");
    assert_eq!(unfinished.file, blocker);
    StoppedUpdate {
        bridge,
        folder,
        unfinished,
        blocker,
    }
}

impl StoppedUpdate {
    /// The bridge ends, what was in the way goes, and the next bridge starts.
    fn next_start(self) -> (tempfile::TempDir, StateFolder) {
        let Self {
            bridge,
            folder,
            unfinished: _,
            blocker,
        } = self;
        drop(folder);
        std::fs::remove_dir(bridge.dir.path().join(blocker)).unwrap();
        let folder = StateFolder::open(state_lock(bridge.dir.path()), None);
        assert_eq!(folder.unfinished_update(), None);
        (bridge.dir, folder)
    }
}

/// The content of every file of `dir` that the update reads or makes, if there is one.
fn contents(dir: &std::path::Path) -> [Option<Vec<u8>>; 4] {
    [
        StateLayout::STAMP_FILE,
        settings::STATE_FILE_NAME,
        old_records::TARGET_FILE,
        old_records::STARTUP_FILE,
    ]
    .map(|name| std::fs::read(dir.join(name)).ok())
}

/// The settings are seeded and their stamp is not stored, so the seed may run again: a change made now, or a target
/// that leaves the server to the settings, could be lost with it. Every answer says why nothing is saved.
#[skuld::test]
async fn below_layout_1_nothing_of_it_is_written() {
    let stopped = stopped_update(StateLayout::STAMP_FILE).await;
    let bridge = &stopped.bridge;
    let before = contents(bridge.dir.path());

    let (status, body) = bridge.send(post(ROUTE_SETTINGS, &block_example())).await;
    let from_settings = bridge.start(&SessionSource::Settings).await;
    let starts = bridge.starts();
    let explicit = bridge.start(&explicit(&sample_config())).await;
    let tested = ValidationState::after_connect(None);
    let recorded = bridge
        .state
        .settings
        .record_validation("home", tested, &lasting_quiet());
    let (_, shown) = bridge
        .send(
            http::Request::get(ROUTE_SETTINGS)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    let (tested_status, tested) = bridge
        .send(post(ROUTE_TEST_SERVER, &TestTarget::Stored { id: "home".into() }))
        .await;

    assert!(
        matches!(&recorded, Err(settings::NotRecorded::UpdateUnfinished(why)) if *why == stopped.unfinished),
        "{recorded:?}"
    );
    assert_eq!(
        serde_json::from_slice::<SettingsView>(&shown).unwrap(),
        SettingsView::UpdateUnfinished {
            unfinished: stopped.unfinished.clone()
        }
    );
    let tested: hole_common::protocol::ErrorResponse = serde_json::from_slice(&tested).unwrap();
    assert_eq!(
        (tested_status.as_u16(), tested.message),
        (500, stopped.unfinished.message())
    );
    let answer: hole_common::protocol::ErrorResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!((status.as_u16(), answer.message), (500, stopped.unfinished.message()));
    assert_eq!(
        from_settings,
        Err(StartError::UpdateUnfinished(stopped.unfinished.clone()))
    );
    assert_eq!(starts, 0);
    assert_eq!(explicit, Err(StartError::TargetNotRecorded));
    assert!(bridge.running().await, "the connection stays up");
    assert_eq!(contents(bridge.dir.path()), before);
}

/// The person turned Hole off while the update could not get at its files. The next start does not connect, and has
/// their server.
#[skuld::test]
async fn off_while_stopped_keeps_the_server() {
    for route in [ROUTE_STOP, ROUTE_UNBLOCK] {
        let stopped = stopped_update(settings::STATE_FILE_NAME).await;
        let request = http::Request::post(route).body(axum::body::Body::empty()).unwrap();

        let (status, body) = stopped.bridge.send(request).await;

        assert_eq!(status, 200, "{route}: {body:?}");
        let (dir, _folder) = stopped.next_start();
        assert_eq!(target::load(dir.path()), Target::Off, "{route}");
        let settings = SettingsStore::new(dir.path(), None).settings();
        let Settings::Read { settings, .. } = &*settings else {
            panic!("{route}: {settings:?}");
        };
        assert_eq!(
            *settings,
            old_records::settings("older", StartupBehavior::RestoreLastState),
            "{route}"
        );
    }
}

/// A folder is in the way of the settings, and one at the target's name keeps `Off` from being saved as well.
#[skuld::test]
async fn an_off_that_is_not_saved_while_stopped_is_answered() {
    for route in [ROUTE_STOP, ROUTE_UNBLOCK] {
        let stopped = stopped_update(settings::STATE_FILE_NAME).await;
        let target = stopped.bridge.dir.path().join(target::STATE_FILE_NAME);
        std::fs::remove_file(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        let request = http::Request::post(route).body(axum::body::Body::empty()).unwrap();

        let (status, body) = stopped.bridge.send(request).await;

        assert_eq!(status, 500, "{route}: {body:?}");
    }
}

// Records of 0.7 that cannot be used ==================================================================================

/// The person's server and startup choice were in the records. They are told which files, at this start and at every
/// later one, until they have a server and have chosen again.
#[skuld::test]
async fn unusable_old_records_are_told_until_what_they_held_is_set_again() {
    let first = fresh_bridge(MockProxy::new());
    let records = [old_records::TARGET_FILE, old_records::STARTUP_FILE];
    for name in records {
        std::fs::write(first.dir.path().join(name), "not json").unwrap();
    }

    let folder = crate::boot::open_state_folder(&first.manager, state_lock(first.dir.path()))
        .await
        .unwrap();
    assert_eq!(first.unused_records().await, records, "the first start");
    drop(folder);

    let second = bridge_over(MockProxy::new(), first.dir);
    let _folder = crate::boot::open_state_folder(&second.manager, state_lock(second.dir.path()))
        .await
        .unwrap();
    assert_eq!(second.unused_records().await, records, "the second start");
    for name in records {
        let kept = std::fs::read(second.dir.path().join(name)).unwrap();
        assert_eq!(kept, b"not json", "{name}");
    }

    let [add_server, ..] = one_server();
    second.change(&add_server).await;
    assert_eq!(
        second.unused_records().await,
        [old_records::STARTUP_FILE],
        "a server is listed"
    );
    let choice = SettingsChange::SetOnStartup(StartupBehavior::DoNotConnect);
    second.change(&choice).await;
    assert!(second.unused_records().await.is_empty(), "the startup choice is made");
}

/// The damaged startup file held the only copy of the server. The person chooses at startup first, and restarts the
/// computer before they import their servers.
#[skuld::test]
async fn a_lost_server_is_told_after_the_startup_choice_is_made() {
    let first = fresh_bridge(MockProxy::new());
    std::fs::write(first.dir.path().join(old_records::STARTUP_FILE), "not json").unwrap();
    let folder = crate::boot::open_state_folder(&first.manager, state_lock(first.dir.path()))
        .await
        .unwrap();

    let choice = SettingsChange::SetOnStartup(StartupBehavior::DoNotConnect);
    first.change(&choice).await;
    assert_eq!(first.unused_records().await, [old_records::STARTUP_FILE]);
    drop(folder);

    let second = bridge_over(MockProxy::new(), first.dir);
    let _folder = crate::boot::open_state_folder(&second.manager, state_lock(second.dir.path()))
        .await
        .unwrap();
    assert_eq!(second.unused_records().await, [old_records::STARTUP_FILE]);
    let [add_server, ..] = one_server();
    second.change(&add_server).await;
    assert!(second.unused_records().await.is_empty(), "the choice was made before");
}
