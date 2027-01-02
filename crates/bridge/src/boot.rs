//! The bridge's boot sequence, in the one order all three entry points share.

use std::future::Future;
use std::io;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::Arc;

use futures_util::FutureExt;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::sync::{mpsc, oneshot, Mutex, OwnedMutexGuard};
use tokio_util::sync::CancellationToken;
use tun_engine::routing::state::BootId;
use tun_engine::routing::{Recovery, Routing};

use crate::boot_session::{SharedBootSession, SystemStartup};
use crate::connection::{Connection, PendingStartupChoice};
use crate::dns::system::Dns;
use crate::lifecycle::{AdmissionError, Lifecycle};
use crate::own_folders::JudgedLock;
use crate::proxy::Proxy;
use crate::proxy_manager::ProxyManager;
use crate::reconciler::driver::Driver;
use crate::reconciler::{Occasion, Plan};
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
/// persisted target. Runs once, after the IPC socket is bound, and returns what `serve` did once both have ended.
///
/// Whatever must be done before a client is answered comes before this call. `serve` ends with the root token of
/// `lifecycle`, which also ends the reconcile's start.
///
/// The boot session of `lifecycle` says whether the startup choice is due at this start. If the system has told by then
/// which start of the computer this is, the reconcile has the proxy and has decided before `serve` runs. Otherwise `serve`
/// runs at once, and the reconcile takes the proxy when the system tells. The same task applies the choice at each start
/// of the computer that this process lives through, and from the moment the bridge serves tries again a connection that
/// failed to start: no two starts of the bridge's own begin at once.
pub async fn recover_then_reconcile<P, R, D, T>(
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
    lifecycle: &Lifecycle,
    left_plugins: LeftPluginsEnded,
    serve: impl Future<Output = T>,
) -> T
where
    P: Proxy + 'static,
    R: Routing + 'static,
    D: Dns + 'static,
{
    recover_then_reconcile_with(
        proxy,
        lifecycle,
        left_plugins,
        serve,
        crate::route_recovery::recover_bridge_routes,
    )
    .await
}

/// [`recover_then_reconcile`] with the route-recovery verdict injected, for
/// tests: the real one finds a live cover only with elevation.
pub(crate) async fn recover_then_reconcile_with<P, R, D, F, T>(
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
    lifecycle: &Lifecycle,
    _left_plugins: LeftPluginsEnded,
    serve: impl Future<Output = T>,
    recover: F,
) -> T
where
    P: Proxy + 'static,
    R: Routing + 'static,
    D: Dns + 'static,
    F: FnOnce(&Path, Option<(u32, u32)>, Option<&BootId>) -> Recovery + Send + 'static,
{
    crate::route_recovery::recover_and_record(proxy, recover).await;
    let boot = Arc::clone(lifecycle.boot_session());
    let (startups_tx, startups) = mpsc::unbounded_channel();
    let (answered_tx, mut answered) = oneshot::channel();
    boot.watch(startups_tx, answered_tx);
    let driver = Driver::new(proxy, lifecycle).await;
    let pending = driver.connection().await_startup_choice();
    let ready = match answered.try_recv() {
        // Decided before the first request can be read, so that none comes before this start.
        Ok(()) | Err(TryRecvError::Closed) => {
            let start = OwnStart::before_serving(proxy, lifecycle).await;
            Ok(start.plan(&boot, Occasion::BridgeStart, pending).await)
        }
        // The system can take for ever to answer, and a command and the stop need the proxy.
        Err(TryRecvError::Empty) => Err(pending),
    };
    // Its own task: see `workers`.
    let reconcile = tokio::spawn({
        let (proxy, lifecycle) = (Arc::clone(proxy), lifecycle.clone());
        async move {
            let (unanswered, pending) = match ready {
                Ok((planned, pending)) => {
                    planned.carry_out().await;
                    (None, pending)
                }
                Err(pending) => {
                    tracing::info!(
                        "waiting for the system to tell which start of the computer this is; \"On system startup\" is not \
                         decided before that"
                    );
                    (Some(answered), Some(pending))
                }
            };
            keep_connected(&proxy, &lifecycle, &boot, driver, unanswered, startups, pending).await;
        }
    });
    let served = serve.await;
    reconcile.await.expect("it catches the panic of each reconcile");
    served
}

/// What Status tells when a start of the bridge's own has panicked and no session runs.
pub(crate) const STARTUP_CONNECT_PANICKED: &str = "the connect at startup ended unexpectedly";

/// A start that the bridge makes by itself, at its own start or at one of the computer. It has the proxy until it is over.
struct OwnStart<P: Proxy, R: Routing, D: Dns> {
    pm: OwnedMutexGuard<ProxyManager<P, R, D>>,
    admitted: Result<CancellationToken, AdmissionError>,
}

impl<P, R, D> OwnStart<P, R, D>
where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    /// Admitted with the proxy taken: a Disconnect before that is found as a command, and one after it ends this start.
    async fn take(proxy: &Arc<Mutex<ProxyManager<P, R, D>>>, lifecycle: &Lifecycle) -> Self {
        let pm = Arc::clone(proxy).lock_owned().await;
        let admitted = admit(lifecycle);
        Self { pm, admitted }
    }

    /// [`Self::take`] while no request can be read.
    async fn before_serving(proxy: &Arc<Mutex<ProxyManager<P, R, D>>>, lifecycle: &Lifecycle) -> Self {
        let pm = Arc::clone(proxy).lock_owned().await;
        let admitted = admit_before_serving(lifecycle);
        Self { pm, admitted }
    }

    /// Returns `pending` if the system has still to tell of the latest power-on.
    async fn plan(
        self,
        boot: &SharedBootSession,
        occasion: Occasion,
        pending: PendingStartupChoice,
    ) -> (PlannedStart<P, R, D>, Option<PendingStartupChoice>) {
        let Self { mut pm, admitted } = self;
        // Asked before the plan: if the system tells meanwhile, the startup that it then sends ends this.
        let awaits_the_system = boot.awaits_the_system();
        let connection = pm.connection_handle();
        let plan = crate::reconciler::plan_reconcile(&mut pm, boot, occasion, admitted);
        let plan = told_if_it_panics(&connection, STARTUP_CONNECT_PANICKED, plan)
            .await
            .flatten();
        (PlannedStart { pm, plan }, awaits_the_system.then_some(pending))
    }
}

/// An [`OwnStart`] that is decided, which Status tells.
struct PlannedStart<P: Proxy, R: Routing, D: Dns> {
    pm: OwnedMutexGuard<ProxyManager<P, R, D>>,
    /// None if there is nothing to do.
    plan: Option<Plan>,
}

impl<P, R, D> PlannedStart<P, R, D>
where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    async fn carry_out(self) {
        let Self { mut pm, plan } = self;
        let Some(plan) = plan else { return };
        let connection = pm.connection_handle();
        let done = crate::reconciler::reconcile_once(&mut pm, plan);
        told_if_it_panics(&connection, STARTUP_CONNECT_PANICKED, done).await;
    }
}

/// Runs `step` of a start that has the proxy. If it panics, the bridge serves on, so that the person keeps Unblock, and
/// Status tells `told`. That is recorded before the proxy is let go: the next start forgets it.
pub(crate) async fn told_if_it_panics<T>(
    connection: &Connection,
    told: &'static str,
    step: impl Future<Output = T>,
) -> Option<T> {
    let done = AssertUnwindSafe(step).catch_unwind().await;
    if done.is_err() {
        tracing::error!("{told}: it panicked");
        connection.record_broken_start(told);
    }
    done.ok()
}

/// The token of a start of the bridge's own. In a process that is asked to stop it is cancelled: the startup choice is
/// still saved then, and nothing connects. Refused during an Exit, which leaves the choice to the next bridge.
fn admit(lifecycle: &Lifecycle) -> Result<CancellationToken, AdmissionError> {
    lifecycle.admit_start().or_else(|refused| {
        let stop = lifecycle.shutdown_token();
        match stop.is_cancelled() {
            true => Ok(stop),
            false => Err(refused),
        }
    })
}

/// [`admit`] before the bridge serves, when no Exit can have begun.
fn admit_before_serving(lifecycle: &Lifecycle) -> Result<CancellationToken, AdmissionError> {
    let admitted = admit(lifecycle);
    if admitted.is_err() {
        tracing::error!("the boot start was refused, and the process was not asked to stop");
        debug_assert!(false, "only a stop of the process refuses the boot start");
    }
    admitted
}

/// Makes every later start of the bridge's own, until the process is asked to stop: applies the startup choice once the
/// system has answered what was `unanswered`, and at each of `startups`, and tries again a connection that failed to start.
/// `pending`: the choice that an earlier start could not decide.
async fn keep_connected<P, R, D>(
    proxy: &Arc<Mutex<ProxyManager<P, R, D>>>,
    lifecycle: &Lifecycle,
    boot: &SharedBootSession,
    mut driver: Driver<P, R, D>,
    mut unanswered: Option<oneshot::Receiver<()>>,
    mut startups: mpsc::UnboundedReceiver<SystemStartup>,
    mut pending: Option<PendingStartupChoice>,
) where
    P: Proxy,
    R: Routing + 'static,
    D: Dns,
{
    let stop = lifecycle.shutdown_token();
    loop {
        let occasion = tokio::select! {
            // A start that can save the startup choice does, also when it is asked to stop.
            biased;
            () = said_or_failed(&mut unanswered) => {
                unanswered = None;
                tracing::info!("the system has answered, or failed to");
                Occasion::BridgeStart
            }
            () = stop.cancelled() => return,
            // A closed channel disables this branch; the tries go on.
            Some(SystemStartup) = startups.recv(), if unanswered.is_none() => Occasion::SystemStartup,
            look = driver.due() => {
                driver.act(look).await;
                continue;
            }
        };
        let choice = pending.take();
        let choice = choice.unwrap_or_else(|| driver.connection().await_startup_choice());
        let start = OwnStart::take(proxy, lifecycle).await;
        let (planned, still_pending) = start.plan(boot, occasion, choice).await;
        pending = still_pending;
        planned.carry_out().await;
    }
}

/// Waits until the system has answered or failed to. Never ends if nothing is `unanswered`.
async fn said_or_failed(unanswered: &mut Option<oneshot::Receiver<()>>) {
    match unanswered {
        Some(answer) => {
            let _said_or_failed = answer.await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
#[path = "boot_tests.rs"]
mod boot_tests;
