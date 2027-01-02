//! Foreground bridge runner for development.

use std::path::Path;

use tun_engine::routing::{Routing, SystemRouting};

use tokio_util::sync::CancellationToken;

use crate::ipc::IpcServer;
use crate::lifecycle::Lifecycle;
use crate::own_folders::JudgedState;
use crate::proxy::{PluginSource, Proxy, ShadowsocksProxy};
use crate::proxy_manager::ProxyManager;
use crate::service_stop::StopPhase;

/// Run the bridge in foreground mode (for development).
///
/// Bypasses the platform service manager and shuts down on Ctrl+C. Uses
/// the production `IpcServer::bind` + `apply_socket_permissions` path, so
/// dev exercises the real DACL/group/SDDL code — see the `dev-console` /
/// `bridge grant-access` orchestration. Requires elevation for TUN +
/// routing.
///
/// `log_dir` is the same directory that the global tracing subscriber
/// writes `bridge.log` into — so all bridge-owned files land in one
/// place and the CI artifact-upload step can glob for them.
///
/// `plugin_source` says where the plugins are: a foreground bridge is never
/// repaired, so it runs from a staged build directory or the folder an admin
/// named with `--plugin-dir`.
#[allow(clippy::too_many_arguments)]
pub fn run(
    socket_path: &Path,
    state: JudgedState,
    log_dir: &Path,
    ready_notify: Option<&str>,
    version: &str,
    owner: Option<(u32, u32)>,
    own_group: crate::own_group::OwnGroup,
    plugin_source: PluginSource,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = crate::boot::runtime()?;
    rt.block_on(run_inner(
        socket_path,
        state,
        log_dir,
        ready_notify,
        version,
        owner,
        own_group,
        plugin_source,
    ))
}

/// Resolve when a shutdown signal arrives: Ctrl+C (SIGINT) everywhere,
/// SIGTERM on Unix, or CTRL_BREAK on Windows. dev-console terminates the
/// bridge with SIGTERM (relayed through sudo); without a SIGTERM handler the
/// bridge would die on the default disposition and leak routes/DNS. The dev
/// supervisor's Windows graceful stop is CTRL_BREAK.
///
/// Returns a future but installs the SIGTERM/CTRL_BREAK handlers EAGERLY
/// when called (not lazily on first poll), so a caller that raises the
/// signal immediately after still observes it. Must be called within a
/// Tokio runtime — it is, from `run_inner`, the `lib.rs` test child hook,
/// and the test's `block_on`.
pub(crate) fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
    // Windows: Ctrl+C (interactive) or CTRL_BREAK (the dev supervisor's
    // graceful stop: `taskkill /F` gives the bridge no chance to tear down
    // routes, so CTRL_BREAK + this handler is the SIGTERM equivalent).
    // ctrl_break() registers eagerly here, matching the unix SIGTERM arm.
    #[cfg(not(unix))]
    let ctrl_break = tokio::signal::windows::ctrl_break();
    async move {
        #[cfg(unix)]
        match sigterm {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => tracing::info!("shutdown signal (SIGINT) received"),
                    _ = sigterm.recv() => tracing::info!("shutdown signal (SIGTERM) received"),
                }
            }
            Err(e) => {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "failed to install SIGTERM handler; Ctrl+C only"
                );
                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("shutdown signal (SIGINT) received");
            }
        }
        #[cfg(not(unix))]
        match ctrl_break {
            Ok(mut ctrl_break) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => tracing::info!("shutdown signal (Ctrl+C) received"),
                    _ = ctrl_break.recv() => tracing::info!("shutdown signal (CTRL_BREAK) received"),
                }
            }
            Err(e) => {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "failed to install CTRL_BREAK handler; Ctrl+C only"
                );
                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("shutdown signal (Ctrl+C) received");
            }
        }
    }
}

/// Connect to `spec` = `"<host:port>/<token>"` and write `<token>\n`.
/// Best-effort by contract: every failure is a warn — the supervisor's
/// bounded wait is the human-facing failure signal, and a bridge that runs
/// fine but cannot notify should not die for it.
async fn notify_ready(spec: &str) {
    let Some((addr, token)) = spec.rsplit_once('/') else {
        tracing::warn!(spec, "malformed --ready-notify (expected ADDR/TOKEN)");
        return;
    };
    match tokio::net::TcpStream::connect(addr).await {
        Ok(mut conn) => {
            use tokio::io::AsyncWriteExt as _;
            if let Err(e) = conn.write_all(format!("{token}\n").as_bytes()).await {
                tracing::warn!(error = &e as &dyn std::error::Error, "ready-notify write failed");
            }
            let _ = conn.shutdown().await;
        }
        Err(e) => tracing::warn!(
            error = &e as &dyn std::error::Error,
            addr,
            "ready-notify connect failed"
        ),
    }
}

/// `CutoverRestart` if a successor bridge is coming, else `ProcessExiting`. A shutdown is not
/// the user's Disconnect.
pub(crate) fn shutdown_reason(cutover_under_way: bool) -> crate::target::SessionEvent {
    if cutover_under_way {
        crate::target::SessionEvent::CutoverRestart
    } else {
        crate::target::SessionEvent::ProcessExiting
    }
}

/// The session event of this process's shutdown. An update that holds the marker and has not launched its cutover is
/// ended by the shutdown, so no successor comes. Ask only once the shutdown has begun.
pub(crate) fn shutdown_event(lifecycle: &Lifecycle, log_dir: &Path) -> crate::target::SessionEvent {
    shutdown_reason(lifecycle.cutover_launched() && hole_common::update_marker::is_present(log_dir))
}

/// Clear a stale update-in-progress marker on the new bridge's post-bind sweep.
/// The marker's presence is co-extensive with "a cutover during which no bridge
/// answered"; once this bridge binds, the cutover is done. Remove-by-path so a
/// from->to schema bump across the cutover cannot strand it. Mirrors the
/// service-path `platform::{macos,windows}::sweep_marker`.
fn sweep_marker(log_dir: &Path) {
    if let Err(e) = hole_common::update_marker::clear(log_dir) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            "failed to clear update-in-progress marker"
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_inner(
    socket_path: &Path,
    state: JudgedState,
    log_dir: &Path,
    ready_notify: Option<&str>,
    version: &str,
    owner: Option<(u32, u32)>,
    own_group: crate::own_group::OwnGroup,
    plugin_source: PluginSource,
) -> Result<(), Box<dyn std::error::Error>> {
    let state_dir = state.path().to_path_buf();
    let state_dir = state_dir.as_path();
    let proxy = std::sync::Arc::new(tokio::sync::Mutex::new(
        ProxyManager::new(
            ShadowsocksProxy::new(),
            SystemRouting::new(state_dir.to_path_buf(), owner, crate::boot_session::this_boot()),
            crate::dispatcher::SystemTun,
            own_group,
        )
        .with_plugin_source(plugin_source),
    ));
    let proxy_shutdown = std::sync::Arc::clone(&proxy);

    // Root cancellation token for this process; the server's starts descend
    // from it through the lifecycle.
    #[allow(clippy::disallowed_methods)]
    // Process entry point — the root every bridge cancel scope descends from.
    // See clippy.toml's CancellationToken::new sanctioned-sites list.
    let shutdown = CancellationToken::new();
    let lifecycle = Lifecycle::new(
        shutdown.clone(),
        std::sync::Arc::new(crate::boot_session::EveryStart::default()),
    );

    // The bind keeps no second bridge out: it takes the path over. The liveness
    // lock below does, before any recovery.
    let server = IpcServer::bind_with_log_dir(socket_path, proxy, version, log_dir.to_path_buf(), lifecycle, None)?;

    // Held for this bridge's entire run, from just after the socket bind to
    // process exit — see crate::liveness's module doc. Blocks (in
    // spawn_blocking, off the runtime worker) rather than failing, so a boot
    // racing an in-flight `hole bridge unlock` waits for it instead of
    // interleaving.
    let lock = tokio::task::spawn_blocking(move || state.lock(owner))
        .await?
        .map_err(|e| -> Box<dyn std::error::Error> { e })?;
    let state_folder = crate::boot::open_state_folder(&proxy_shutdown, lock).await?;

    // First-party readiness signal: the dev supervisor pre-binds a
    // localhost listener and passes `--ready-notify ADDR/TOKEN`; we connect
    // and echo the token only now — after IpcServer::bind, which also ran
    // apply_socket_permissions — so a waiter can never observe the socket
    // before its permissions are final.
    if let Some(spec) = ready_notify {
        notify_ready(spec).await;
    }

    // DNS recovery runs *before* route recovery. Rationale: mid-recovery
    // crash leaves the user with functional DNS + broken routes (easier
    // diagnosis path) instead of broken DNS + functional routes. See
    // crate::dns::recovery module docs.
    let state_dir_dns = state_dir.to_path_buf();
    if let Err(e) = tokio::task::spawn_blocking(move || crate::dns::recovery::recover_dns_config(&state_dir_dns)).await
    {
        tracing::warn!(error = &e as &dyn std::error::Error, "recover_dns_config task panicked");
    }

    // The root token is wired to the signal source BEFORE reconciliation:
    // `shutdown_signal()` registers its handlers eagerly, so installing the
    // bridge here (rather than at the `select!` below) is also what closes the
    // boot window in which a SIGTERM had nothing to reach.
    {
        // `shutdown_signal()` is called HERE, on the current task, not inside
        // the `async move` below. Its handler registration
        // (`signal(SignalKind::terminate())` / `ctrl_break()`) happens eagerly
        // when the function runs, but `tokio::spawn` only QUEUES a task — it
        // does not poll it. Constructing the future inside the spawn would
        // defer registration to the runtime's first poll, leaving exactly the
        // boot window this wiring exists to close: a SIGTERM arriving during
        // `recover_and_record`/`reconcile_once` would hit the default
        // disposition and kill the process with routes and cover half-installed.
        let signal = shutdown_signal();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            signal.await;
            shutdown.cancel();
        });
    }

    // Start the always-on ETW consumer, held for the lifetime of the
    // foreground bridge; Drop may abandon rather than join its processing
    // thread if reclaim can't be confirmed (see `EtwGuard`'s "Drain
    // on Drop"). Failure logs at error (not warn) — a silent ETW-broken
    // customer machine is the opposite of the diagnostic goal. See
    // diagnostics::etw.
    #[cfg(target_os = "windows")]
    let etw_guard = match crate::diagnostics::etw::start_consumer() {
        Ok(g) => Some(g),
        Err(e) => {
            tracing::error!(error = &e as &dyn std::error::Error, "etw consumer failed to start");
            None
        }
    };

    // Native-crash observability: report + delete any
    // crash marker a previously-crashed bridge left in log_dir. Offloaded to
    // a blocking thread to match the sibling recover_* calls (it is pure file
    // I/O — no netsh/route hazard — but spawn_blocking keeps the pattern
    // uniform and off the runtime worker). The marker is written next to
    // bridge.log, NOT in state_dir.
    let log_dir_sweep = log_dir.to_path_buf();
    if let Err(e) = tokio::task::spawn_blocking(move || tombstone::sweep(&log_dir_sweep)).await {
        tracing::warn!(error = &e as &dyn std::error::Error, "crash sweep task panicked");
    }

    // Cutover-marker parity with the service paths: once this bridge has bound it
    // is authoritative, so any update-in-progress marker is a completed cutover.
    // DISTINCT from the crash-marker sweep above (tombstone) — this is the
    // GUI-readable cutover marker (`hole_common::update_marker`). Before the serving,
    // since a later sweep could remove the claim of a new update.
    let log_dir_marker = log_dir.to_path_buf();
    if let Err(e) = tokio::task::spawn_blocking(move || sweep_marker(&log_dir_marker)).await {
        tracing::warn!(error = &e as &dyn std::error::Error, "marker sweep task panicked");
    }

    let left_plugins = crate::boot::end_left_plugins(state_dir).await;
    let lifecycle = server.lifecycle.clone();
    let serve = serve_until_shutdown(server, &shutdown, &proxy_shutdown, log_dir, |_| {});
    crate::boot::recover_then_reconcile(&proxy_shutdown, &lifecycle, left_plugins, serve).await;
    // The lock last: the next bridge on this folder ends every ETW session it finds, and the proxy manager uses files
    // there.
    #[cfg(target_os = "windows")]
    drop(etw_guard);
    crate::service_stop::drop_last_handle(proxy_shutdown);
    drop(state_folder);

    Ok(())
}

/// Serves until `shutdown`, then ends what the bridge has under way: the last step of every bridge. `shutdown` is the
/// root token of the server's lifecycle.
///
/// The order is a contract. New clients are refused first, then every request that has the proxy, or waits for it, runs to
/// its end, then the proxy is stopped, which puts the network back, and only then is an update waited for. An update that
/// has not launched its cutover ends itself at its next step. `on_phase` gets the stop's `StopPhase`s as they begin.
pub(crate) async fn serve_until_shutdown<P: Proxy, R: Routing>(
    server: IpcServer,
    shutdown: &CancellationToken,
    proxy: &tokio::sync::Mutex<ProxyManager<P, R>>,
    log_dir: &Path,
    mut on_phase: impl FnMut(StopPhase),
) {
    let lifecycle = server.lifecycle.clone();
    let detached = server.detached.clone();
    server.run_until(shutdown.cancelled(), &mut on_phase).await;

    // Neither event `shutdown_event` can produce is a user's Disconnect: a
    // plain SIGTERM/Ctrl+C (e.g. from a machine shutdown or dev-console relay)
    // leaves the target, and with it a standing lockdown cover, as it is.
    // Read before `AcquireProxy`, so that phase covers only the wait for the
    // lock, not the filesystem probe.
    let event = shutdown_event(&lifecycle, log_dir);
    on_phase(StopPhase::AcquireProxy);
    let mut pm = proxy.lock().await;
    if let Err(e) = pm.stop_with_progress(event, &mut on_phase).await {
        tracing::error!(
            error = &e as &dyn std::error::Error,
            "error stopping proxy during shutdown"
        );
    }
    drop(pm);

    detached.end_update(on_phase).await;
}

#[cfg(test)]
#[path = "foreground_tests.rs"]
mod foreground_tests;
