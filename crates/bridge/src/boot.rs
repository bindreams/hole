//! The bridge's boot sequence, in the one order all three entry points share.

use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, Mutex};
use tun_engine::routing::{Recovery, Routing};

use crate::boot_session::{BootSession, SharedBootSession, SystemStartup};
use crate::dns::system::Dns;
use crate::lifecycle::Lifecycle;
use crate::own_folders::JudgedLock;
use crate::proxy::Proxy;
use crate::proxy_manager::ProxyManager;
use crate::state_folder::StateFolder;

/// Opens the state folder of `proxy`, whose lock is `lock`, for this bridge, which holds it until its process exits.
/// Runs once, after the IPC socket is bound and before anything reads a file of the folder.
pub async fn open_state_folder<P, R, D>(
    proxy: &Mutex<ProxyManager<P, R, D>>,
    lock: JudgedLock,
) -> io::Result<StateFolder>
where
    P: Proxy,
    R: Routing,
    D: Dns,
{
    let (owner, settings) = {
        let pm = proxy.lock().await;
        (pm.routing_handle().owner(), pm.settings_handle())
    };
    let folder = tokio::task::spawn_blocking(move || StateFolder::open(lock, owner))
        .await
        .map_err(io::Error::other)?;
    if let Some(unfinished) = folder.unfinished_update() {
        settings.hold_back(unfinished);
    }
    Ok(folder)
}

/// The runtime of a bridge process.
pub(crate) fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers(cpus))
        .enable_all()
        .build()
}

/// A start can block its thread (a route command), and holds the proxy lock, so no two do at once. The bridge reads
/// requests on another one meanwhile, also on a computer with one CPU.
fn workers(cpus: usize) -> usize {
    cpus.max(2)
}

/// Proof that this start reaped a previous bridge's recorded plugins (best effort). Required by what must not run
/// beside them: the plugin-folder preparation and the reconcile.
pub struct LeftPluginsEnded(());

/// Ends the plugins a previous bridge left recorded under `state_dir`. Runs once, after this bridge took the liveness
/// lock: the reap kills every plugin the state file records and cannot tell a previous bridge's from this one's.
pub async fn end_left_plugins(state_dir: &Path) -> LeftPluginsEnded {
    crate::plugin_recovery::reap_recorded_plugins_blocking(state_dir).await;
    LeftPluginsEnded(())
}

/// Recover the routes a previous bridge left behind, then run `serve` and, in a task of its own, the reconcile of the
/// persisted target. Runs once, after the IPC socket is bound, and returns when both have ended.
///
/// Whatever must be done before a client is answered comes before this call. `serve` ends with the root token of
/// `lifecycle`, which also ends the reconcile's start.
///
/// `boot` says whether the startup choice applies to this start. After the reconcile, the same task applies it at each
/// start of the computer that this process lives through.
pub async fn recover_then_reconcile<P, R, D>(
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
    lifecycle: &Lifecycle,
    left_plugins: LeftPluginsEnded,
    boot: impl BootSession + 'static,
    serve: impl Future<Output = ()>,
) where
    P: Proxy + 'static,
    R: Routing + 'static,
    D: Dns + 'static,
{
    recover_then_reconcile_with(
        proxy,
        lifecycle,
        left_plugins,
        boot,
        serve,
        crate::route_recovery::recover_bridge_routes,
    )
    .await;
}

/// [`recover_then_reconcile`] with the route-recovery verdict injected, for
/// tests: the real one finds a live cover only with elevation.
pub(crate) async fn recover_then_reconcile_with<P, R, D, F>(
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
    lifecycle: &Lifecycle,
    _left_plugins: LeftPluginsEnded,
    boot: impl BootSession + 'static,
    serve: impl Future<Output = ()>,
    recover: F,
) where
    P: Proxy + 'static,
    R: Routing + 'static,
    D: Dns + 'static,
    F: FnOnce(&Path, Option<(u32, u32)>) -> Recovery + Send + 'static,
{
    crate::route_recovery::recover_and_record(proxy, recover).await;
    let boot: SharedBootSession = Arc::new(boot);
    // All before the first request can be read: every command comes after this reading and is recorded, and a Disconnect
    // finds the start admitted.
    let began = boot.time_asleep();
    lifecycle.commands_are_given_in(Arc::clone(&boot));
    let start = lifecycle
        .admit_boot_start()
        // No Exit can have begun, so the process has been asked to stop, and this token is cancelled too. The startup
        // choice is still saved.
        .unwrap_or_else(|_stopping| lifecycle.shutdown_token());
    // A start can block its thread (a route command), and `serve` must go on reading requests then.
    let reconcile = tokio::spawn({
        let (proxy, lifecycle) = (Arc::clone(proxy), lifecycle.clone());
        async move {
            let Some(startups) = watch_startups(&boot, &lifecycle).await else {
                return;
            };
            {
                let mut pm = proxy.lock().await;
                crate::reconciler::reconcile_once(&mut pm, &boot, &lifecycle, began, start).await;
            }
            follow_startups(&proxy, &lifecycle, &boot, startups).await;
        }
    });
    serve.await;
    if let Err(e) = reconcile.await {
        tracing::error!(error = &e as &dyn std::error::Error, "the boot reconcile panicked");
    }
}

/// The starts of the computer that `boot` sends from now on, once it is known which boot this is. `None` if the process
/// is asked to stop first.
///
/// The system can take for ever to say it, so the proxy must not be held meanwhile: a command and the stop need it.
async fn watch_startups(
    boot: &SharedBootSession,
    lifecycle: &Lifecycle,
) -> Option<mpsc::UnboundedReceiver<SystemStartup>> {
    let (startups_tx, startups) = mpsc::unbounded_channel();
    let (ready_tx, ready) = oneshot::channel();
    boot.watch(startups_tx, ready_tx);
    let stop = lifecycle.shutdown_token();
    tokio::select! {
        // A start that can save the startup choice does, also when it is asked to stop.
        biased;
        _said_or_failed = ready => Some(startups),
        () = stop.cancelled() => None,
    }
}

/// Applies the startup choice at each of `startups`, until the process is asked to stop or no more can come.
async fn follow_startups<P, R, D>(
    proxy: &Mutex<ProxyManager<P, R, D>>,
    lifecycle: &Lifecycle,
    boot: &SharedBootSession,
    mut startups: mpsc::UnboundedReceiver<SystemStartup>,
) where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    let stop = lifecycle.shutdown_token();
    loop {
        let startup = tokio::select! {
            biased;
            () = stop.cancelled() => return,
            startup = startups.recv() => startup,
        };
        let Some(startup) = startup else { return };
        tracing::info!("the computer started, and this process had been kept for it");
        let mut pm = proxy.lock().await;
        // Admitted with the proxy taken: the process's last stop waits for it, and nothing starts after that.
        let start = lifecycle.admit_boot_start();
        crate::reconciler::reconcile_system_startup(&mut pm, boot, startup, lifecycle, start).await;
    }
}

#[cfg(test)]
#[path = "boot_tests.rs"]
mod boot_tests;
