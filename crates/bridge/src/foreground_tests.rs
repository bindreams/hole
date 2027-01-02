use super::{serve_until_shutdown, IpcServer};
use crate::proxy::{Proxy, ProxyError, RunningProxy, TrafficCounters};
use crate::proxy_manager::ProxyManager;
use crate::test_support::mock_tun::MockTun;
use bytes::Bytes;
use hole_common::protocol::{ConnectionState, StatusResponse, ROUTE_STATUS};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use tokio::io::AsyncBufReadExt as _;
use tokio::task::JoinHandle;
use tun_engine::gateway::{GatewayInfo, NextHop, ServerRoute};
use tun_engine::routing::failclosed::{CoverKind, InstallStamp};
use tun_engine::routing::{InstallResult, InstalledRoutes, RoutedFamilies, RoutesInstalled, Routing};
use tun_engine::{RoutingError, TunIdentity};

#[skuld::test]
fn sweep_wiring_reports_and_deletes_bridge_marker() {
    // This test asserts that the bridge crate can reach `tombstone::sweep` and that
    // the sweep CONTRACT (breadcrumb + marker deletion) holds in the bridge's
    // tracing context. It does NOT assert that foreground.rs / macos.rs /
    // windows.rs actually CALL sweep at the right point in the startup sequence;
    // that PLACEMENT is verified by code review, exactly as the sibling
    // recover_dns_config call placement is likewise untested (the entry-point
    // bodies block on serving).
    //
    // Route recovery, the plugin reap and the boot reconcile are not in that
    // cohort: boot_tests.rs guards their callership and the
    // recovery-before-reconcile and reap-before-reconcile orders.
    use garter::test_utils::WaitableWriter;
    use garter::tracing_test::set_default_in_current_thread;

    let log_dir = tempfile::tempdir().expect("tempdir");
    let marker = log_dir.path().join("crash-bridge-123.marker");
    std::fs::write(
        &marker,
        "tombstone-marker v1\nkind=bridge\npid=123\ntid=0\ncode=0xc0000005\nfault_addr=0x0\ntime=1\n",
    )
    .unwrap();

    let writer = WaitableWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .with_target(true)
        .finish();
    let _g = set_default_in_current_thread(subscriber);
    let rx = writer.wait_for("native crash detected in previous run");

    // This is the exact call the foreground/service entry points make.
    tombstone::sweep(log_dir.path());

    rx.recv().expect("breadcrumb emitted");
    assert!(!marker.exists(), "marker deleted");
}

#[skuld::test]
fn shutdown_reason_keys_on_marker() {
    use crate::target::SessionEvent;
    assert_eq!(super::shutdown_reason(true), SessionEvent::CutoverRestart);
    assert_eq!(super::shutdown_reason(false), SessionEvent::ProcessExiting);
}

/// The marker is there from the claim on, and no successor comes before the cutover is launched.
#[skuld::test]
fn a_shutdown_is_a_cutover_only_once_the_cutover_is_launched() {
    use crate::target::SessionEvent;
    use util::versioned_file::CreateOutcome;

    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    let lifecycle = crate::lifecycle::Lifecycle::new(
        tokio_util::sync::CancellationToken::new(),
        crate::test_support::stated_boot::first_start(),
    );
    let dir = tempfile::tempdir().unwrap();
    let marker = hole_common::update_marker::MarkerInfo {
        driver: cosca::identity::ProcessId::current()
            .to_record()
            .expect("persist this process's identity"),
    };
    let claim = || {
        lifecycle
            .claim_update(|| hole_common::update_marker::claim(dir.path(), &marker, None))
            .unwrap()
            .unwrap()
    };
    let event = || super::shutdown_event(&lifecycle, dir.path());

    assert_eq!(event(), SessionEvent::ProcessExiting, "no update");
    assert_eq!(claim(), CreateOutcome::Created);
    assert_eq!(event(), SessionEvent::ProcessExiting, "claimed");
    let failed = lifecycle.launch_cutover(|| Err(io::Error::other("no child"))).unwrap();
    failed.unwrap_err();
    assert_eq!(event(), SessionEvent::ProcessExiting, "not launched");
    lifecycle.launch_cutover(|| Ok(())).unwrap().unwrap();
    assert_eq!(event(), SessionEvent::CutoverRestart, "launched");
    assert_eq!(claim(), CreateOutcome::Taken);
    assert_eq!(event(), SessionEvent::CutoverRestart, "a second update is refused");

    // That cutover failed before it restarted the bridge, and another update follows.
    hole_common::update_marker::clear(dir.path()).unwrap();
    assert_eq!(event(), SessionEvent::ProcessExiting, "failed");
    assert_eq!(claim(), CreateOutcome::Created);
    assert_eq!(event(), SessionEvent::ProcessExiting, "claimed again");
}

#[skuld::test]
fn post_bind_sweep_clears_marker() {
    // Marker parity with the macOS/Windows service paths: once a foreground
    // bridge binds the IPC socket it is authoritative, so any update-in-progress
    // marker is a completed cutover and is cleared unconditionally. Mirrors the
    // service-path `platform::{macos,windows}::sweep_marker` post-bind clear.
    let marker = hole_common::update_marker::MarkerInfo {
        driver: cosca::identity::ProcessId::current()
            .to_record()
            .expect("persist this process's identity"),
    };
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &marker, None).unwrap();
    super::sweep_marker(dir.path());
    assert!(!hole_common::update_marker::is_present(dir.path()));
    super::sweep_marker(dir.path()); // idempotent: absent marker is a no-op
}

// Minimal stub types used only for the foreground-run IPC smoke test.
// None of their methods are exercised by this test — we only construct
// the ProxyManager so `IpcServer::bind` can be bound and the status
// endpoint queried. A shared test-support module would be overkill for
// one use.

struct StubProxy;

impl Proxy for StubProxy {
    type Running = StubRunning;
    async fn start(&self, _config: shadowsocks_service::config::Config) -> Result<StubRunning, ProxyError> {
        let (task, ended) = crate::ended::watched(std::future::pending());
        Ok(StubRunning {
            handle: Some(tokio::spawn(task)),
            ended,
        })
    }
}

struct StubRunning {
    handle: Option<JoinHandle<io::Result<()>>>,
    ended: crate::ended::Ended,
}

impl RunningProxy for StubRunning {
    fn ended(&self) -> crate::ended::Ended {
        self.ended.clone()
    }
    async fn stop(mut self) -> Result<(), ProxyError> {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
        Ok(())
    }
    fn traffic_counters(&self) -> Arc<dyn TrafficCounters> {
        Arc::new(shadowsocks_service::net::FlowStat::new())
    }
}

impl Drop for StubRunning {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

struct StubRouting {
    state_dir: PathBuf,
}

impl StubRouting {
    fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }
}

impl Routing for StubRouting {
    type Splits = StubRoutes;
    type Bypass = ();
    type Cover = StubCover;
    fn install(&self, _: &Weak<TunIdentity>, _: IpAddr, _: &ServerRoute) -> InstallResult<StubRoutes, ()> {
        Ok(InstalledRoutes {
            splits: StubRoutes {
                _state_dir: self.state_dir.clone(),
            },
            bypass: Some(()),
        })
    }
    fn delete_leftover_routes(&self) -> Result<(), RoutingError> {
        Ok(())
    }
    fn default_gateway(&self, _dest: IpAddr) -> Result<ServerRoute, RoutingError> {
        Ok(ServerRoute::NeedsBypass(GatewayInfo {
            next_hop: NextHop::Via(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            interface_name: "StubIf".into(),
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
    fn upstream(&self) -> Result<tun_engine::gateway::Upstream, RoutingError> {
        Ok(crate::test_support::upstream::over_ipv4(1))
    }

    type NetChanges = crate::test_support::net_changes::StatedNetChanges;

    fn net_changes(&self) -> std::io::Result<Self::NetChanges> {
        Ok(crate::test_support::net_changes::StatedNetChanges::none())
    }
    fn has_default_route(&self) -> Result<bool, RoutingError> {
        unreachable!("only the diagnostics poll reads it")
    }
    fn enters_tun(&self, _dest: IpAddr) -> Result<bool, RoutingError> {
        unreachable!("the product does not read it yet")
    }
    fn install_failclosed_cover(
        &self,
        lock: &tun_engine::routing::failclosed::CoverLock,
        _: IpAddr,
        _: Option<IpAddr>,
    ) -> Result<StubCover, RoutingError> {
        Ok(StubCover(lock.stamp_install(CoverKind::Transient)))
    }
    fn install_lockdown(
        &self,
        lock: &tun_engine::routing::failclosed::CoverLock,
        _: IpAddr,
        _: &TunIdentity,
        _: Option<&tun_engine::routing::failclosed::OwnPrograms>,
    ) -> Result<StubCover, RoutingError> {
        Ok(StubCover(lock.stamp_install(CoverKind::Lockdown)))
    }
    fn admit_own_traffic(
        &self,
        _: &tun_engine::routing::failclosed::CoverLock,
        _: Option<&tun_engine::routing::failclosed::OwnPrograms>,
    ) -> Result<(), RoutingError> {
        Ok(())
    }
    fn release_all_covers(
        &self,
        _: &tun_engine::routing::failclosed::CoverLock,
    ) -> Result<(), tun_engine::routing::failclosed::ReleaseError> {
        Ok(())
    }
    fn lock_covers(&self) -> tun_engine::routing::failclosed::CoverLock {
        tun_engine::routing::failclosed::CoverLock::acquire(self.state_dir())
    }
    fn state_dir(&self) -> &std::path::Path {
        &self.state_dir
    }

    fn owner(&self) -> Option<(u32, u32)> {
        None
    }

    fn boot(&self) -> Option<&tun_engine::routing::state::BootId> {
        None
    }
    fn lockdown_cover_presence(&self) -> tun_engine::routing::CoverPresence {
        tun_engine::routing::CoverPresence::Absent
    }
}

struct StubRoutes {
    // Unused; held only to mirror production's state-dir-owning routes type.
    _state_dir: PathBuf,
}

impl RoutesInstalled for StubRoutes {
    // This stub carries no real route state to read a partial result from —
    // every real production/mock `Routing::install` in this codebase is
    // fail-closed (a narrowed `installed` is never returned `Ok`), so `Ok`
    // always means "everything planned landed".
    fn routed_families(&self) -> RoutedFamilies {
        RoutedFamilies { v4: true, v6: true }
    }

    fn blocked_ipv6(&self) -> Option<tun_engine::routing::BlockedIpv6> {
        None
    }
}

struct StubCover(InstallStamp);

impl Drop for StubCover {
    fn drop(&mut self) {}
}

impl tun_engine::routing::CoverGuard for StubCover {
    fn disarm(self) {}
    fn release(self, _: &tun_engine::routing::failclosed::CoverLock) {}
    fn stamp(&self) -> InstallStamp {
        self.0
    }
}

#[skuld::test]
fn foreground_run_accepts_ipc_and_shuts_down() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let path = crate::test_support::socket_path::test_socket_path("fg-ipc");
        let state_dir = tempfile::tempdir().unwrap().keep();

        // Cancelled by the shutdown signal in production.
        #[allow(clippy::disallowed_methods)]
        // Test-side root token; production roots live at the three entry points.
        let shutdown = tokio_util::sync::CancellationToken::new();
        // Signaled once IpcServer::bind has returned Ok — i.e. the socket
        // is listening and connects will succeed. No poll-retry needed.
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

        let path_clone = path.clone();
        let server_shutdown = shutdown.clone();
        let server_handle = tokio::spawn(async move {
            let proxy = std::sync::Arc::new(tokio::sync::Mutex::new(ProxyManager::new(
                StubProxy,
                StubRouting::new(state_dir),
                MockTun::new(),
                crate::own_group::OwnGroup::unneeded(),
            )));
            let proxy_shutdown = std::sync::Arc::clone(&proxy);
            let log_dir = tempfile::tempdir().unwrap();

            let lifecycle = crate::lifecycle::Lifecycle::new(
                server_shutdown.clone(),
                crate::test_support::stated_boot::first_start(),
            );
            let server = IpcServer::bind(&path_clone, proxy, "test", lifecycle).unwrap();
            // Server is bound; let the test side connect.
            let _ = ready_tx.send(());

            serve_until_shutdown(server, &server_shutdown, &proxy_shutdown, log_dir.path(), |_| {}).await;
        });

        // Park until the server task signals the IPC socket is bound.
        // Deterministic, no poll-retry.
        ready_rx.await.expect("server task dropped ready sender before bind");
        let stream = crate::socket::LocalStream::connect(&path)
            .await
            .expect("connect to freshly-bound IPC socket");
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io).await.unwrap();
        let _conn = tokio::spawn(async move {
            let _ = conn.await;
        });

        // Query status
        sender.ready().await.unwrap();
        #[allow(clippy::disallowed_methods)]
        let resp = sender
            .send_request(
                http::Request::builder()
                    .method("GET")
                    .uri(ROUTE_STATUS)
                    .header("host", "localhost")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let status: StatusResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(status.state, ConnectionState::Stopped);

        // Trigger graceful shutdown and verify the task completes cleanly
        shutdown.cancel();
        // Await the server task directly; deterministic, the framework
        // timeout surfaces a hang as "test took too long".
        server_handle.await.expect("server task panicked");
    });
}

#[skuld::test]
fn ready_notify_connects_and_writes_token() {
    // HONESTY NOTE: this pins `notify_ready`'s CONTRACT; the PLACEMENT
    // (called in `run_inner` right after `IpcServer::bind` returns, i.e.
    // after `apply_socket_permissions`) is verified by code review, like
    // the sibling recovery-call placements: no test here calls `run_inner`.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spec = format!("{}/sekrit-token", listener.local_addr().unwrap());
        super::notify_ready(&spec).await;
        let (conn, _) = listener.accept().await.unwrap();
        let mut lines = tokio::io::BufReader::new(conn).lines();
        let line = lines.next_line().await.unwrap();
        assert_eq!(line.as_deref(), Some("sekrit-token"));
    });
}

#[skuld::test]
fn ready_notify_tolerates_malformed_spec_and_dead_listener() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        // Best-effort contract: neither panics nor errors — the supervisor's
        // own deadline is the failure signal (spec §Bridge changes).
        super::notify_ready("no-slash-here").await;
        super::notify_ready("127.0.0.1:1/dead-listener-token").await;
    });
}

/// CTRL_BREAK must resolve shutdown_signal (the Windows analog of the
/// sigterm_resolves_shutdown_signal test below it). Runs the bridge test
/// binary as a contained child (=> CREATE_NEW_PROCESS_GROUP) and delivers
/// the real console signal.
#[cfg(windows)]
#[allow(clippy::disallowed_methods)] // re-execs the test binary itself, not an OS tool
#[skuld::test]
fn ctrl_break_resolves_shutdown_signal() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cmd = cosca::tokio::Command::new();
        cmd.executable(std::env::current_exe().unwrap());
        cmd.arg(std::env::current_exe().unwrap());
        cmd.env(crate::foreground_child_hook::MODE_ENV, "1");
        cmd.stdin(cosca::Stdio::null()).unwrap();
        cmd.stdout(cosca::Stdio::pipe()).unwrap();
        cmd.kill_on_drop(true)
            .contain()
            .nesting(cosca::containment::Nesting::Mark);
        let mut child = cmd.spawn().unwrap();
        let stdout = child.stdout().unwrap();
        let mut lines = tokio::io::BufReader::new(stdout).lines();
        // Rendezvous: the child prints only after handlers are installed.
        assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("HANDLER-READY"));
        child.terminate_tree().unwrap();
        let status = child.wait().await.unwrap();
        assert!(
            status.success(),
            "CTRL_BREAK must resolve shutdown_signal; got {status:?}"
        );
    });
}

// dev-console's SIGTERM (relayed by sudo) must trigger the graceful stop
// instead of an ungraceful default-disposition kill that leaks routes/DNS
// `shutdown_signal()` installs the SIGTERM handler SYNCHRONOUSLY when called,
// so raising the signal immediately after is non-fatal and is observed by the
// returned future — deterministic, no spawn/poll race (installing it in a
// spawned task would race, and SIGTERM's default disposition would kill the
// test process). macOS-gated to
// match libc's dependency gating; the Hole test lane's only POSIX hosts are macOS, and
// nextest isolates each test in its own process so the raise can't disturb
// siblings.
#[cfg(target_os = "macos")]
#[skuld::test]
fn sigterm_resolves_shutdown_signal() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        // Installs the SIGTERM handler NOW (eager, not on first poll).
        let fut = super::shutdown_signal();
        // SAFETY: raising a signal to our own process is sound.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        // Resolves on the delivered SIGTERM; bounded by the framework timeout
        // (allowed external-event failure-bound), not a self-chosen sleep.
        fut.await;
    });
}
