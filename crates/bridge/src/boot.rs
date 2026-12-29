//! The bridge's boot sequence, in the one order all three entry points share.

use std::io;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tun_engine::routing::{Recovery, Routing};

use crate::dns::system::Dns;
use crate::proxy::Proxy;
use crate::proxy_manager::ProxyManager;
use crate::state_folder::StateFolder;

/// Opens the state folder of `proxy` for this bridge, which holds it until its process exits. Runs once, after the IPC
/// socket is bound and before anything reads a file of the folder. Waits while another bridge or an `unlock` has it; the
/// wait is on the blocking pool, so the runtime goes on.
pub async fn open_state_folder<P, R, D>(proxy: &Mutex<ProxyManager<P, R, D>>) -> io::Result<StateFolder>
where
    P: Proxy,
    R: Routing,
    D: Dns,
{
    let (state_dir, owner, settings) = {
        let pm = proxy.lock().await;
        let routing = pm.routing_handle();
        (routing.state_dir().to_path_buf(), routing.owner(), pm.settings_handle())
    };
    let folder = tokio::task::spawn_blocking(move || StateFolder::open(&state_dir, owner))
        .await
        .map_err(io::Error::other)??;
    if let Some(unfinished) = folder.unfinished_update() {
        settings.hold_back(unfinished);
    }
    Ok(folder)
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

/// Recover the routes a previous bridge left behind, then reconcile the persisted
/// target. Runs once, after the IPC socket is bound and before it is served.
pub async fn recover_then_reconcile<P, R, D>(
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
    cancel: &CancellationToken,
    left_plugins: LeftPluginsEnded,
) where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    recover_then_reconcile_with(
        proxy,
        cancel,
        left_plugins,
        crate::route_recovery::recover_bridge_routes,
    )
    .await;
}

/// [`recover_then_reconcile`] with the route-recovery verdict injected, for
/// tests: the real one finds a live cover only with elevation.
pub(crate) async fn recover_then_reconcile_with<P, R, D, F>(
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
    cancel: &CancellationToken,
    _left_plugins: LeftPluginsEnded,
    recover: F,
) where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
    F: FnOnce(&Path, Option<(u32, u32)>) -> Recovery + Send + 'static,
{
    crate::route_recovery::recover_and_record(proxy, recover).await;
    crate::reconciler::reconcile_once(proxy, cancel).await;
}

#[cfg(test)]
#[path = "boot_tests.rs"]
mod boot_tests;
