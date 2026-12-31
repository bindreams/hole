//! Startup route + standing-cover recovery, and the one place its verdict is
//! recorded on the [`ProxyManager`].
//!
//! `tun_engine::routing::recover_routes` returns a decision the bridge must not
//! discard: an `Adopt` decision paired with a MEASURED-LIVE presence means a
//! standing kill-switch cover is live right now, which the tray's escape and
//! the connect path both need to know regardless of what `bridge-lockdown.json`
//! says (it may be missing, corrupt, or a different install's). `Adopt` alone
//! is not that evidence — it also covers `CoverPresence::Recorded` and
//! `::Indeterminate`, neither of which the OS confirmed — so recording the
//! claim additionally checks `recovery.presence == CoverPresence::Live`.
//! Routing every entry point through this one function is what stops a third
//! caller from recovering without recording.

use std::path::Path;
use std::sync::Arc;

use tokio::sync::Mutex;
use tun_engine::routing::{CoverRecovery, Recovery, Routing};

use crate::dns::system::Dns;
use crate::known_lockdown::KnownLockdown;
use crate::proxy::Proxy;
use crate::proxy_manager::{admit, ProxyManager};

/// The bridge's route and standing-cover recovery: the one call to
/// `tun_engine::routing::recover_routes`.
pub(crate) fn recover_bridge_routes(state_dir: &Path, owner: Option<(u32, u32)>) -> Recovery {
    // The reclaim's compile-time fallback name — `Some` where the platform
    // has a fixed constant to offer (Windows), `None` where the real device
    // name is kernel-assigned and unknowable ahead of opening it (macOS);
    // see `tun_engine::routing::recover_routes`'s doc.
    #[cfg(target_os = "windows")]
    let tun_name_fallback = Some(crate::proxy::config::WINDOWS_TUN_ALIAS);
    #[cfg(not(target_os = "windows"))]
    let tun_name_fallback = None;
    tun_engine::routing::recover_routes(state_dir, owner, tun_name_fallback)
}

/// Run crash recovery for routes and the standing lockdown cover through
/// `recover` (production passes [`recover_bridge_routes`]; the parameter lets a
/// test inject the verdict, which the real one only reaches with elevation),
/// then record on `proxy` whether this run adopted a live standing cover, and let Hole's own traffic through such a one.
/// That admission is tried once, and a failed one is logged only: the bridge answers an Unblock after this.
///
/// Offloaded to a blocking thread so a hung `netsh`/`route`/`pfctl` cannot
/// wedge the runtime while the IPC socket is bound but not yet serving. A
/// panicked task is logged and leaves the claim false — the conservative
/// direction for the connect path, and the intent file still carries the tray's
/// answer.
pub async fn recover_and_record<P, R, D, F>(proxy: &Arc<Mutex<ProxyManager<P, R, D>>>, recover: F)
where
    P: Proxy,
    R: Routing,
    D: Dns,
    F: FnOnce(&Path, Option<(u32, u32)>) -> Recovery + Send + 'static,
{
    let (dir, owner) = {
        let routing = proxy.lock().await.routing_handle();
        (routing.state_dir().to_path_buf(), routing.owner())
    };
    let outcome = tokio::task::spawn_blocking(move || recover(&dir, owner)).await;
    record_recovery_outcome(outcome, proxy).await;

    let (routing, own_group) = {
        let pm = proxy.lock().await;
        if pm.known_lockdown_handle().get() != KnownLockdown::SeenOn {
            return;
        }
        (pm.routing_handle(), pm.own_group_handle())
    };
    if let Err(e) = admit(&routing, &own_group, None).await {
        tracing::error!(
            error = &e as &dyn std::error::Error,
            "could not let Hole's own traffic through the block that an earlier run left; the next start tries again"
        );
    }
}

/// Apply a `recover_routes` outcome to `proxy`. Split out of
/// [`recover_and_record`] so tests can drive the claim's logic — including the
/// panicking-task branch, with a REAL [`tokio::task::JoinError`] — without a
/// live OS-level `recover_routes` call, which the WFP/pf presence probe makes
/// impossible to control outside elevation.
pub(crate) async fn record_recovery_outcome<P, R, D>(
    outcome: Result<Recovery, tokio::task::JoinError>,
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
) where
    P: Proxy,
    R: Routing,
    D: Dns,
{
    match outcome {
        Ok(recovery) => {
            // Gate it on the measured presence too: an unconfirmed cover is no evidence that Lockdown was on.
            let live = recovery.action == CoverRecovery::Adopt && recovery.presence.is_confirmed_live();
            let known = if live {
                KnownLockdown::SeenOn
            } else {
                KnownLockdown::ByRecord
            };
            proxy.lock().await.set_known_lockdown(known);
        }
        Err(e) => {
            // Actively cleared, not merely left at whatever `proxy` started
            // with: `recover_and_record` runs once per bridge startup before
            // anything else could have set the claim, so in practice this is
            // always a no-op — but the guarantee this doc promises ("leaves
            // the claim false") should not rest on that call-ordering
            // invariant holding forever.
            tracing::warn!(error = &e as &dyn std::error::Error, "recover_routes task panicked");
            proxy.lock().await.set_known_lockdown(KnownLockdown::ByRecord);
        }
    }
}

#[cfg(test)]
#[path = "route_recovery_tests.rs"]
mod route_recovery_tests;
