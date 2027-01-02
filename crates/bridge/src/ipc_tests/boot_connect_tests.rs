//! The connect at system startup runs while the bridge serves: a client reaches the bridge while that connect is held.

use super::ownership_tests::connected;
use super::settings_connect_tests::{block_example, one_server};
use super::*;
use crate::boot_session::{BootSession, EveryStart};
use crate::foreground::serve_until_shutdown;
use crate::proxy_manager::proxy_manager_tests::{
    session_decides, test_config, MockProxy as ManagerProxy, MockProxyState, MockRouting as ManagerRouting,
    MockRoutingState,
};
use crate::test_support::socket_path::TestSocketPath;
use hole_common::config::{FilterAction, StartupBehavior};

type Manager = Arc<Mutex<ProxyManager<ManagerProxy, ManagerRouting>>>;

/// A bridge whose saved target is a server, before it listens.
pub(super) struct Starting {
    pub(super) dir: tempfile::TempDir,
    socket: TestSocketPath,
    manager: Manager,
    proxy: Arc<MockProxyState>,
    pub(super) routing: Arc<MockRoutingState>,
    shutdown: CancellationToken,
}

/// A bridge that listens, before its boot sequence.
struct Bound {
    starting: Starting,
    server: IpcServer,
}

impl Starting {
    pub(super) fn new(name: &str, proxy: ManagerProxy) -> Self {
        let dir = tempfile::tempdir().unwrap();
        target::apply(dir.path(), &crate::test_support::OWN, |_| connected(test_config())).unwrap();
        Self::in_folder(name, proxy, dir)
    }

    /// With the state an earlier bridge left in `dir`.
    pub(super) fn in_folder(name: &str, proxy: ManagerProxy, dir: tempfile::TempDir) -> Self {
        let routing = ManagerRouting::new(dir.path().to_owned());
        let (proxy_state, routing_state) = (proxy.state_handle(), routing.state());
        let manager = Arc::new(Mutex::new(ProxyManager::new(
            proxy,
            routing,
            MockTun::new(),
            OwnGroup::unneeded(),
        )));
        #[allow(clippy::disallowed_methods)]
        // Test-side root token; production roots live at the three entry points.
        let shutdown = CancellationToken::new();
        let socket = test_socket_path(name);
        Self {
            socket,
            dir,
            manager,
            proxy: proxy_state,
            routing: routing_state,
            shutdown,
        }
    }

    pub(super) fn fails_to_start(&self, fails: bool) {
        self.proxy.fail_start.store(fails, Ordering::SeqCst);
    }

    /// Runs the boot sequence as an entry point does, until the shutdown.
    pub(super) fn boot(self) -> Booted {
        self.boot_in(EveryStart::default())
    }

    /// [`Self::boot`] under a clock that is paused from here on, and that moves only once the bridge has nothing else to do.
    pub(super) fn boot_on_a_paused_clock(self) -> Booted {
        self.boot_in_on_a_paused_clock(EveryStart::default())
    }

    /// [`Self::boot_in`] under a clock as in [`Self::boot_on_a_paused_clock`].
    pub(super) fn boot_in_on_a_paused_clock(self, boot: impl BootSession + 'static) -> Booted {
        tokio::time::pause();
        let network = self
            .manager
            .try_lock()
            .expect("nothing runs yet")
            .network_reader_handle();
        tokio::spawn(async move { network.keep_a_paused_clock().await });
        self.boot_in(boot)
    }

    pub(super) fn boot_in(self, boot: impl BootSession + 'static) -> Booted {
        self.bind(boot).boot()
    }

    fn bind(self, boot: impl BootSession + 'static) -> Bound {
        let lifecycle = Lifecycle::new(self.shutdown.clone(), Arc::new(boot));
        let server = IpcServer::bind(&self.socket, self.manager.clone(), "test", lifecycle).unwrap();
        Bound { starting: self, server }
    }
}

impl Bound {
    fn boot(self) -> Booted {
        let Self { starting, server } = self;
        let (serving_tx, serving) = oneshot::channel();
        let dir = starting.dir.path().to_owned();
        let (manager, shutdown) = (starting.manager.clone(), starting.shutdown.clone());
        let lifecycle = server.lifecycle.clone();
        let connection = manager.try_lock().expect("nothing runs yet").connection_handle();
        let router = server.router.clone();
        let task = tokio::spawn(async move {
            let left_plugins = crate::boot::end_left_plugins(&dir).await;
            let lifecycle = server.lifecycle.clone();
            let serve = async {
                // Not in the call: the lock is free again by the time the test hears of it.
                let taken = manager.try_lock().is_err();
                let _ = serving_tx.send(taken);
                serve_until_shutdown(server, &shutdown, &manager, &dir, |_| {}).await;
            };
            crate::boot::recover_then_reconcile(&manager, &lifecycle, left_plugins, serve).await;
        });
        Booted {
            dir: starting.dir,
            socket: starting.socket,
            manager: starting.manager,
            proxy: starting.proxy,
            routing: starting.routing,
            lifecycle,
            router,
            connection,
            shutdown: starting.shutdown,
            serving,
            task,
        }
    }
}

pub(super) struct Booted {
    pub(super) dir: tempfile::TempDir,
    pub(super) socket: TestSocketPath,
    pub(super) manager: Manager,
    pub(super) proxy: Arc<MockProxyState>,
    pub(super) routing: Arc<MockRoutingState>,
    pub(super) lifecycle: Lifecycle,
    pub(super) router: axum::Router,
    pub(super) connection: Connection,
    shutdown: CancellationToken,
    /// Fires as serving begins, and says whether the proxy is taken by then.
    pub(super) serving: oneshot::Receiver<bool>,
    task: JoinHandle<()>,
}

impl Booted {
    pub(super) fn target(&self) -> Target {
        target::load(self.dir.path())
    }

    pub(super) async fn stop(self) {
        drop(self.stop_and_keep().await);
    }

    /// Returns the state folder.
    pub(super) async fn stop_and_keep(self) -> tempfile::TempDir {
        self.shutdown.cancel();
        self.task.await.unwrap();
        self.dir
    }
}

/// On one thread, so that a boot which serves has begun to by the time its connect is seen.
pub(super) fn one_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A proxy whose start is held until the gate opens or it is cancelled, and what fires once that start is under way.
pub(super) fn held_proxy() -> (ManagerProxy, Arc<tokio::sync::Notify>, oneshot::Receiver<()>) {
    let (entered_tx, entered) = oneshot::channel();
    let gate = Arc::new(tokio::sync::Notify::new());
    let proxy = ManagerProxy::with_start_gate(Arc::clone(&gate)).with_entered_signal(entered_tx);
    (proxy, gate, entered)
}

/// `proxy`, whose first start panics.
pub(super) fn panics_once(proxy: ManagerProxy) -> ManagerProxy {
    panics_at(1, proxy)
}

/// `proxy`, whose start numbered `start` panics.
pub(super) fn panics_at(start: u32, proxy: ManagerProxy) -> ManagerProxy {
    let begun = AtomicU32::new(0);
    proxy.with_start_hook(move || assert_ne!(begun.fetch_add(1, Ordering::SeqCst) + 1, start, "a mock panic"))
}

/// A connect of the bridge's own has panicked, and a client hears of it. It has failed, and is tried again.
pub(super) async fn assert_told_of_a_panic(client: &mut TestClient) {
    let status = get_status(client).await;
    assert_eq!(
        (status.state, status.error.as_deref()),
        (
            ConnectionState::Reconnecting,
            Some(crate::boot::STARTUP_CONNECT_PANICKED)
        )
    );
    assert_eq!(get_diagnostics(client).await.bridge, "error");
}

/// No request is read before the connect at startup is decided: a command that came first would stand over it.
#[skuld::test]
fn the_boot_connect_has_the_proxy_and_is_told_before_the_bridge_serves() {
    one_thread().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let starting = Starting::new("boot-decided", proxy);
        let connection = starting.manager.lock().await.connection_handle();
        let mut booted = starting.boot();

        assert!((&mut booted.serving).await.unwrap(), "the proxy is free");
        assert_eq!(connection.report().state, ConnectionState::Connecting);

        connecting.await.expect("the saved target is connected at startup");
        gate.notify_one();
        booted.stop().await;
    });
}

#[skuld::test]
fn a_disconnect_ends_the_boot_connect() {
    one_thread().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let mut booted = Starting::new("boot-disconnect", proxy).boot();
        connecting.await.expect("the saved target is connected at startup");
        assert!(
            booted.serving.try_recv().is_ok(),
            "the connect is under way and the bridge does not serve"
        );

        let other_start = booted.lifecycle.admit_start().unwrap();
        let mut client = TestClient::connect(&booted.socket).await;
        let disconnect = tokio::spawn(async move { consume(post_stop(&mut client).await).await });
        other_start.cancelled().await;
        // A connect that the Disconnect did not end would now be made, and then stopped.
        gate.notify_one();

        assert_eq!(disconnect.await.unwrap(), 200);
        assert_eq!(
            booted.proxy.stop_calls.load(Ordering::SeqCst),
            0,
            "the connect was made"
        );
        assert_eq!(booted.target(), Target::Off);
        assert_eq!(booted.manager.lock().await.state(), ProxyState::Stopped);
        booted.stop().await;
    });
}

/// The start blocks its thread, as a route command that hangs does. The Unblock does not end it: it names no start of
/// the boot.
#[skuld::test]
fn an_unblock_is_answered_while_the_boot_connect_blocks_its_thread() {
    crate::boot::runtime().unwrap().block_on(async {
        let (entered_tx, connecting) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let held = std::sync::Mutex::new(Some((entered_tx, released)));
        let proxy = ManagerProxy::new().with_start_hook(move || {
            if let Some((entered, released)) = held.lock().unwrap().take() {
                let _ = entered.send(tokio::task::id());
                let _ = released.recv();
            }
        });
        let starting = Starting::new("boot-unblock", proxy);
        lockdown_state::set_enabled(&CoverLock::acquire(starting.dir.path()), true, None).unwrap();
        let booted = starting.boot();
        let connecting_task = connecting.await.expect("the saved target is connected at startup");
        // Asserted before the request: from the serving task the start would keep the bridge from ever reading it.
        assert_ne!(
            connecting_task,
            booted.task.id(),
            "the start blocks the task that serves"
        );

        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_unblock(&mut client).await).await, 200);
        assert_eq!(booted.target(), Target::Off);

        release.send(()).unwrap();
        assert_eq!(
            booted.manager.lock().await.state(),
            ProxyState::Running,
            "the start goes on"
        );
        assert_eq!(
            booted.routing.lockdown_engage_calls.load(Ordering::SeqCst),
            0,
            "the start brought back the block that the Unblock lifted"
        );
        assert_eq!(booted.target(), Target::Off, "the start recorded its connection");
        booted.stop().await;
    });
}

/// The kill switch's cover outlives the bridge, so it blocks the machine during this connect.
#[skuld::test]
fn a_client_is_answered_while_the_boot_connect_is_under_way() {
    rt().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let booted = Starting::new("boot-status", proxy).boot();
        connecting.await.expect("the saved target is connected at startup");
        *booted.routing.cover_presence.lock().unwrap() = tun_engine::routing::CoverPresence::Live;

        let mut client = TestClient::connect(&booted.socket).await;
        let status = get_status(&mut client).await;
        assert_eq!(
            (status.state, status.cover_presence),
            (ConnectionState::Connecting, hole_common::protocol::CoverPresence::Live)
        );
        assert_eq!(get_metrics(&mut client).await.uptime_secs, 0);
        assert_eq!(get_diagnostics(&mut client).await.bridge, "ok");

        assert_eq!(consume(post_unblock(&mut client).await).await, 200);
        let status = get_status(&mut client).await;
        assert_eq!(
            (status.state, status.cover_presence),
            (
                ConnectionState::Connecting,
                hole_common::protocol::CoverPresence::Absent
            )
        );
        assert!(booted.manager.try_lock().is_err(), "the connect is still under way");

        gate.notify_one();
        drop(booted.manager.lock().await);
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Connected);
        booted.stop().await;
    });
}

/// The start of the boot is known to come, and what comes before it is held. The settings that change meanwhile are the
/// ones it connects with.
#[skuld::test]
fn a_boot_connect_that_has_not_begun_is_told_as_connecting_and_takes_new_settings() {
    crate::boot::runtime().unwrap().block_on(async {
        let starting = Starting::new("boot-before", ManagerProxy::new());
        let from_settings = Target::Connected {
            source: SessionSource::Settings,
        };
        target::apply(starting.dir.path(), &crate::test_support::OWN, |_| {
            from_settings.clone()
        })
        .unwrap();
        save_settings(starting.dir.path(), one_server());
        let (probing_tx, probing) = oneshot::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        *starting.routing.on_presence_probe.lock().unwrap() = Some(Box::new(move || {
            probing_tx.send(()).unwrap();
            let _ = released.recv();
        }));
        let booted = starting.boot();
        probing.await.expect("the boot probes for a block before it connects");

        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(get_status(&mut client).await.state, ConnectionState::Connecting);
        let other = ServerEntry {
            id: "other".into(),
            server_port: 8399,
            ..sample_config().server
        };
        let select = SettingsChange::SelectServer { id: other.id.clone() };
        for change in [SettingsChange::AddServers(vec![other]), select, block_example()] {
            assert_eq!(consume(post_settings(&mut client, &change).await).await, 200);
        }
        assert_eq!(
            booted.proxy.start_calls.load(Ordering::SeqCst),
            0,
            "setup: it connects already"
        );
        release.send(()).unwrap();

        let session = booted.manager.lock().await;
        assert_eq!(session.state(), ProxyState::Running);
        assert_eq!(session_decides(&session, "example.com"), FilterAction::Block);
        let config = booted.proxy.last_config.lock().unwrap().take().unwrap();
        assert_eq!(config.server[0].config.addr().port(), 8399);
        drop(session);
        booted.stop().await;
    });
}

/// The person unblocks the network while the boot connect hangs, and then connects. The boot's session is the one they
/// get, and the next start of the bridge connects again.
#[skuld::test]
fn a_connect_after_an_unblock_during_the_boot_connect_is_saved() {
    rt().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let booted = Starting::new("boot-reconnect", proxy).boot();
        connecting.await.expect("the saved target is connected at startup");
        let mut client = TestClient::connect(&booted.socket).await;
        assert_eq!(consume(post_unblock(&mut client).await).await, 200);
        assert_eq!(booted.target(), Target::Off, "setup");

        let mut other = test_config();
        other.server.id = "another-server".into();
        let answer = tokio::spawn(async move { start_error_body(post_start(&mut client, &other, "A").await).await });
        gate.notify_one();

        assert_eq!(answer.await.unwrap(), StartError::AlreadyRunning);
        assert_eq!(booted.target(), connected(test_config()), "the session that runs");
        booted.stop().await;
    });
}

/// Read before the bridge stops: a client and the log know of the panic while the bridge serves.
#[skuld::test]
fn a_boot_connect_that_panics_is_told_and_the_bridge_serves_on() {
    let log = garter::test_utils::WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .finish();
    let _logged = garter::tracing_test::set_default_in_current_thread(subscriber);
    one_thread().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let booted = Starting::new("boot-panic", panics_once(proxy)).boot();
        connecting.await.expect("the saved target is connected at startup");
        gate.notify_one();
        drop(booted.manager.lock().await);

        let mut client = TestClient::connect(&booted.socket).await;
        assert_told_of_a_panic(&mut client).await;
        let logged = log.snapshot();
        assert!(logged.contains(crate::boot::STARTUP_CONNECT_PANICKED), "{logged}");

        assert_eq!(consume(post_unblock(&mut client).await).await, 200);
        assert_eq!(consume(post_stop(&mut client).await).await, 200);
        gate.notify_one();
        assert_eq!(consume(post_start(&mut client, &test_config(), "A").await).await, 200);
        let status = get_status(&mut client).await;
        assert_eq!((status.state, status.error), (ConnectionState::Connected, None));
        assert_eq!(get_diagnostics(&mut client).await.bridge, "ok");
        booted.stop().await;
    });
}

/// The client's Start is sent before the bridge serves.
#[skuld::test]
fn a_start_waits_for_the_boot_connect() {
    rt().block_on(async {
        let bound = Starting::new("boot-start", ManagerProxy::new()).bind(EveryStart::default());
        let mut client = TestClient::connect(&bound.starting.socket).await;
        let mut other = test_config();
        other.server.id = "another-server".into();
        let answer = tokio::spawn(async move { start_error_body(post_start(&mut client, &other, "A").await).await });

        let mut booted = bound.boot();

        assert!(
            (&mut booted.serving).await.unwrap(),
            "a request that comes first could have the proxy before the boot connect"
        );
        assert_eq!(answer.await.unwrap(), StartError::AlreadyRunning);
        assert_eq!(booted.target(), connected(test_config()));
        booted.stop().await;
    });
}

#[skuld::test]
fn a_shutdown_ends_the_boot_connect_and_the_serving() {
    rt().block_on(async {
        let (proxy, gate, connecting) = held_proxy();
        let booted = Starting::new("boot-shutdown", proxy).boot();
        connecting.await.expect("the saved target is connected at startup");

        booted.shutdown.cancel();
        // As in `a_disconnect_ends_the_boot_connect`.
        gate.notify_one();
        booted.task.await.unwrap();
        drop(booted.router);

        assert_eq!(
            booted.proxy.stop_calls.load(Ordering::SeqCst),
            0,
            "the connect was made"
        );
        assert_eq!(
            Arc::strong_count(&booted.manager),
            1,
            "the boot connect outlived the bridge"
        );
        assert_eq!(booted.manager.lock().await.state(), ProxyState::Stopped);
        assert_eq!(target::load(booted.dir.path()), connected(test_config()));
    });
}

#[skuld::test]
fn a_shutdown_before_the_boot_connect_starts_nothing() {
    rt().block_on(async {
        let (proxy, gate, mut connecting) = held_proxy();
        // A start that is made all the same ends too.
        gate.notify_one();
        let starting = Starting::new("boot-stopped", proxy);
        starting.shutdown.cancel();
        let booted = starting.boot();
        booted.task.await.unwrap();

        assert!(connecting.try_recv().is_err(), "the proxy was started");
        assert_eq!(target::load(booted.dir.path()), connected(test_config()));
    });
}

/// "Do not connect" is saved also when the stop comes first.
#[skuld::test]
fn a_shutdown_before_the_boot_connect_keeps_the_startup_choice() {
    rt().block_on(async {
        let starting = Starting::new("boot-stopped-off", ManagerProxy::new());
        let choice = SettingsChange::SetOnStartup(StartupBehavior::DoNotConnect);
        save_settings(starting.dir.path(), [choice]);
        starting.shutdown.cancel();
        let booted = starting.boot();
        booted.task.await.unwrap();

        assert_eq!(target::load(booted.dir.path()), Target::Off);
    });
}
