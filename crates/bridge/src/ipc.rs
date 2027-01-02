//! IPC server — HTTP/1.1 REST API over local Unix domain socket.

use tun_engine::routing::failclosed::{lockdown_state, ReleaseError};
use tun_engine::routing::Routing;

use crate::connection::{Connection, Quiet};
use crate::coverage::Coverage;
use crate::cutover::apply::{AcceptedUpdate, ConsentError};
use crate::cutover::claimed::ClaimedUpdate;
use crate::cutover::extract::{ServiceFolder, StagingFolders};
use crate::cutover::failure::{UpdateApplyError, UpdateFailure};
use crate::detached::DetachedWork;
use crate::host_reading::{BlockMeasurements, Host};
use crate::known_lockdown::{KnownLockdown, KnownLockdownCell};
use crate::lifecycle::{Attachment, Lifecycle};
use crate::own_group::OwnGroup;
use crate::proxy::{Proxy, ProxyError};
use crate::proxy_manager::{admit, LockdownOffError, LockdownOnError, ProxyManager, TargetNotRecorded};
use crate::public_status::StatusWriter;
use crate::server_test::{run_server_test, Ipv6Blocked, TestConfig};
use crate::server_turns::{ServerTurn, ServerTurns};
use crate::service_stop::StopPhase;
use crate::session_config::NoConfig;
use crate::settings::{ChangeError, NotRecorded, RecordValidationOutcome, Settings, SettingsStore};
use crate::shared_proxy::{ProxyGuard, SharedProxy};
use crate::socket::LocalListener;
use crate::state_folder::StateFolder;
use crate::state_placement::SecretStatePlacement;
use crate::status_publisher::{self, LinePlace, RunningPublisher, StatusPublisher};
use crate::target::{self, Target};
use crate::unreleased_covers::UnreleasedCovers;
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use futures_util::FutureExt;
use hole_common::attempt_id::AttemptId;
use hole_common::config::{DnsConfig, ServerEntry, ValidationState};
use hole_common::edition::Edition;
use hole_common::protocol::{
    ConnectionState, DiagnosticsResponse, EmptyResponse, ErrorResponse, FailedStart, FolderRepair, Hello, Leftover,
    LockdownRequest, MetricsResponse, Refused, ServerTestOutcome, SessionSource, StartError, StatusResponse, StopError,
    StopRequest, TestServerResponse, TestTarget, UnblockRequest, UpdateApplyRequest, VersionResponse, ROUTE_ATTACH,
    ROUTE_DIAGNOSTICS, ROUTE_LOCKDOWN, ROUTE_METRICS, ROUTE_REFRESH_ACCESS, ROUTE_SETTINGS, ROUTE_START, ROUTE_STATUS,
    ROUTE_STOP, ROUTE_TEST_SERVER, ROUTE_UNBLOCK, ROUTE_UPDATE_APPLY, ROUTE_VERSION, SUPERSEDED_HEADER,
};
use hole_common::settings::{LiveEffect, SettingsChange, SettingsView};
use hole_common::update_asset::{PlatformKind, UpdateAsset};
use hole_common::version::BuildVersion;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::collections::HashSet;
use std::convert::Infallible;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
#[allow(unused_imports)]
use tracing::warn;
use tracing::{debug, error, info};
use util::versioned_file::CreateOutcome;

// IPC state ===========================================================================================================

/// The `X-Hole-Attempt-Id` request header carrying the per-attempt idempotency
/// key on `POST /v1/start` and `POST /v1/lockdown`.
const ATTEMPT_ID_HEADER: &str = "x-hole-attempt-id";

/// Read the attempt id from a request's `X-Hole-Attempt-Id` header. `None` when the header is absent or holds no
/// usable id: nothing can take such a request back.
fn attempt_id_from(headers: &axum::http::HeaderMap) -> Option<AttemptId> {
    headers.get(ATTEMPT_ID_HEADER)?.to_str().ok()?.parse().ok()
}

/// The in-flight start, and the requests a Disconnect or an Unblock has withdrawn, by client-minted id. A
/// `std::sync::Mutex`: never held across `.await`.
#[derive(Default)]
pub(crate) struct WithdrawableRequests {
    /// Id + token of the currently in-flight start, if any. Single-occupancy:
    /// a concurrent second start is rejected (409) rather than overwriting.
    in_flight: Option<(Option<AttemptId>, CancellationToken)>,
    /// The requests to refuse when they come: those a Disconnect or an Unblock named before they came.
    /// An id leaves with the request it names. One whose request had already been answered stays, and is inert:
    /// ids are never reused.
    withdrawn: HashSet<AttemptId>,
}

impl WithdrawableRequests {
    /// Take the request of this id back: cancel it if it is the start in flight, else refuse it when it comes.
    fn withdraw(&mut self, id: AttemptId) {
        match &self.in_flight {
            Some((Some(current), token)) if *current == id => {
                info!("cancelling the start in flight: a request named it");
                token.cancel();
            }
            _ => {
                info!("the named request is not in flight: it is refused if it comes");
                self.withdrawn.insert(id);
            }
        }
    }

    /// Whether the request of this id, which has come, must be refused.
    fn take_withdrawn(&mut self, id: Option<&AttemptId>) -> bool {
        id.is_some_and(|id| self.withdrawn.remove(id))
    }
}

/// The in-flight slot of one start, from its registration to the end of its task. Dropped, it empties the slot.
struct InFlightStart {
    withdrawable: Arc<std::sync::Mutex<WithdrawableRequests>>,
    attempt_id: Option<AttemptId>,
}

impl Drop for InFlightStart {
    fn drop(&mut self) {
        let mut cs = self.withdrawable.lock().expect("withdrawable poisoned");
        // No other start registers while the slot is taken, and neither a Disconnect nor an Unblock empties it.
        debug_assert!(
            matches!(&cs.in_flight, Some((cur, _)) if *cur == self.attempt_id),
            "in_flight slot must still hold this attempt at clear"
        );
        cs.in_flight = None;
    }
}

/// Shared state for IPC handlers, holding the proxy manager and the
/// requests that can be taken back.
pub(crate) struct IpcState<P: Proxy, R: Routing> {
    /// Where a cover-lock section runs. A section that holds the proxy lock is single-flight, so at most one worker waits
    /// on the cover lock for it and it may run inline on the runtime worker (`handle_lockdown`). Using
    /// `spawn_blocking` under that lock is allowed, not required (`persist_after_start`, the boot reconcile). A
    /// section that does not hold it (`handle_unblock`) is not single-flight: concurrent requests could each park a
    /// worker, so it runs in `spawn_blocking`.
    pub(crate) proxy: SharedProxy<P, R>,
    /// Admits every start, attachment and update, and gives a start its token.
    pub(crate) lifecycle: Lifecycle,
    /// Work that outlives the request that asked for it. A shutdown waits for it
    /// ([`serve_until_shutdown`](crate::foreground::serve_until_shutdown)).
    pub(crate) detached: DetachedWork,
    /// The SAME `Arc<R>` `proxy`'s `ProxyManager` holds internally, cloned
    /// once at bind time via `ProxyManager::routing_handle`. Lets
    /// `handle_unblock` act on routing (read presence, release covers)
    /// WITHOUT taking the proxy lock — the escape must work even while a
    /// teardown wedges that lock.
    pub(crate) routing: Arc<R>,
    /// The system-wide settings: the manager's own store, through which every handler reads and changes them.
    pub(crate) settings: Arc<SettingsStore>,
    /// Held over a test of a listed server and the store of its result, so that the result kept last is of the test
    /// that began last.
    pub(crate) server_turns: ServerTurns,
    /// Bumped by `handle_unblock` right after its `Off` save succeeds, under the cover lock, so a failed save never
    /// announces an unblock. `handle_start` snapshots it before touching the proxy; `persist_after_start` re-reads it
    /// under the cover lock and declines the start's record if it moved. Every read is a pre-persist snapshot or sits
    /// under that lock.
    ///
    /// The compare-and-set the proxy lock cannot give, because `handle_unblock` deliberately takes no proxy lock.
    /// It is the persisted `Off` the start reads: it decides whether a start may record `Connected`, and only the
    /// tray's Unblock moves it.
    pub(crate) unblock_generation: Arc<std::sync::atomic::AtomicU64>,
    /// The manager's [`KnownLockdown`]. `handle_unblock` sets it under the cover lock once its release confirmed.
    pub(crate) known_lockdown: KnownLockdownCell,
    /// The manager's [`Connection`].
    connection: Connection,
    /// The manager's [`UnreleasedCovers`].
    pub(crate) unreleased_covers: UnreleasedCovers,
    /// The manager's [`OwnGroup`].
    pub(crate) own_group: OwnGroup,
    pub(crate) withdrawable: Arc<std::sync::Mutex<WithdrawableRequests>>,
    /// This bridge's build version, stamped on every response
    /// (`X-Hole-Bridge-Version`) and served at `/v1/version` so a
    /// freshly-updated GUI can detect a still-old bridge.
    pub(crate) version: String,
    /// `version` as the version an update is compared with; `None` if it does not parse, and then no update is taken.
    installed: Option<BuildVersion>,
    /// Service log dir — where the cutover marker is written (GUI-readable).
    pub(crate) log_dir: PathBuf,
    /// The socket this server listens on: the file whose access list a refresh request rebuilds.
    pub(crate) socket_path: PathBuf,
    /// Held across a refresh's read of the group and its write of the list, so two refreshes in flight cannot interleave
    /// them and leave the list of the one that read first.
    pub(crate) access_refresh: Mutex<()>,
    /// Test-only rendezvous, mirroring `MockProxy`'s `start_gate`/
    /// `start_entered`: if set, `handle_start` fires `persist_entered`,
    /// then awaits `persist_gate`, before it has the target written. Lets a
    /// test park a second request exactly inside the persist window
    /// `handle_start`'s lock spans, instead of racing scheduler timing.
    #[cfg(test)]
    pub(crate) persist_gate: Option<Arc<tokio::sync::Notify>>,
    #[cfg(test)]
    pub(crate) persist_entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// What each `/v1/test-server` run starts from: production's, except where a test supplies one.
    pub(crate) test_server_config: TestConfig,
    /// The state folder of the installed service when this bridge is it: the only one an update stages in on macOS.
    pub(crate) service_folder: Option<ServiceFolder>,
    /// [`IpcServer::report_folders`]
    pub(crate) folders_at_start: Arc<OnceLock<FoldersAtStart>>,
    pub(crate) measurements: BlockMeasurements,
    /// Names no edition in a bridge that does not [`Self::publish_status`].
    pub(crate) publisher: StatusPublisher,
}

/// What a start of the service found of its folders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FoldersAtStart {
    /// What `Status` says. It tells only the worse of two things, so an unusable log folder may be missing from it.
    pub(crate) repair: FolderRepair,
    pub(crate) logs_unusable: bool,
}

impl<P: Proxy + 'static, R: Routing + 'static> IpcState<P, R> {
    /// The state a server shares across its handlers, derived from `proxy`. The state directory is not a parameter:
    /// handlers read it from `routing`, the one place it lives.
    ///
    /// `try_lock` is safe here: `proxy` is freshly constructed and not yet shared with any other task at this call
    /// site, in every production and test caller, so it is uncontended by construction.
    pub(crate) fn new(
        proxy: Arc<Mutex<ProxyManager<P, R>>>,
        version: &str,
        log_dir: PathBuf,
        socket_path: PathBuf,
        lifecycle: Lifecycle,
    ) -> Self {
        let (
            routing,
            connection,
            settings,
            unblock_generation,
            known_lockdown,
            unreleased_covers,
            own_group,
            plugin_source,
        ) = {
            let pm = proxy.try_lock().expect("proxy mutex must be uncontended at bind time");
            (
                pm.routing_handle(),
                pm.connection_handle(),
                pm.settings_handle(),
                pm.unblock_generation_handle(),
                pm.known_lockdown_handle(),
                pm.unreleased_covers_handle(),
                pm.own_group_handle(),
                pm.plugin_source_handle(),
            )
        };
        let detached = DetachedWork::default();
        Self {
            proxy: SharedProxy::new(proxy, detached.clone()),
            lifecycle,
            detached,
            settings,
            server_turns: ServerTurns::default(),
            routing,
            connection,
            unblock_generation,
            known_lockdown,
            unreleased_covers,
            own_group,
            withdrawable: Arc::new(std::sync::Mutex::new(WithdrawableRequests::default())),
            version: version.to_owned(),
            installed: BuildVersion::parse(version)
                .inspect_err(|e| {
                    error!(
                        version,
                        error = e as &dyn std::error::Error,
                        "the bridge cannot read its own version, so it takes no update"
                    );
                })
                .ok(),
            log_dir,
            socket_path,
            access_refresh: Mutex::new(()),
            #[cfg(test)]
            persist_gate: None,
            #[cfg(test)]
            persist_entered: std::sync::Mutex::new(None),
            test_server_config: TestConfig::production(plugin_source),
            service_folder: None,
            folders_at_start: Arc::default(),
            measurements: BlockMeasurements::default(),
            publisher: StatusPublisher::default(),
        }
    }

    #[cfg(test)]
    async fn pass_persist_gate(&self) {
        if let Some(tx) = self.persist_entered.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(gate) = self.persist_gate.as_ref() {
            gate.notified().await;
        }
    }

    fn host(&self) -> Host<R> {
        Host {
            connection: self.connection.clone(),
            routing: Arc::clone(&self.routing),
            known_lockdown: self.known_lockdown.clone(),
            unreleased_covers: self.unreleased_covers.clone(),
            measurements: self.measurements.clone(),
        }
    }

    /// [`IpcServer::publish_status`]
    pub(crate) fn publish_status(&self, place: impl LinePlace) -> RunningPublisher {
        status_publisher::start(self.publisher.clone(), self.host(), place)
    }
}

// Server ==============================================================================================================

/// HTTP/1.1 REST server over a local Unix domain socket.
///
/// Stale socket files from previous runs are removed before binding.
pub struct IpcServer {
    listener: LocalListener,
    router: axum::Router,
    /// The handlers' [`IpcState::lifecycle`].
    pub(crate) lifecycle: Lifecycle,
    /// The handlers' [`IpcState::detached`].
    pub(crate) detached: DetachedWork,
    /// The handlers' [`IpcState::folders_at_start`].
    folders_at_start: Arc<OnceLock<FoldersAtStart>>,
    /// The handlers' [`IpcState::publish_status`].
    publish_status: Box<dyn Fn(StatusWriter) -> RunningPublisher + Send + Sync>,
}

impl IpcServer {
    /// Bind to the given Unix domain socket path.
    ///
    /// Removes any stale socket file, creates parent directories, binds with
    /// restrictive initial permissions (mode 0600 on macOS, DACL on Windows), and
    /// then applies the final OS-level access control (adding the `hole` group).
    ///
    /// The order is a contract. The socket listens with the restrictive permissions already set; only then is the
    /// `hole` group read and the final permissions written; and nothing is served before this returns. So a
    /// `hole bridge grant-access` that adds a user to the group and then fails to connect ran before the listen, and
    /// the read here sees the user; one that connects is served after the write here. That is why the bridge is the
    /// only writer of its socket's permissions and no lock between processes is needed.
    ///
    /// `service_folder` is `None` for a bridge that is not the installed service.
    pub fn bind_with_log_dir<P: Proxy + 'static, R: Routing + 'static>(
        path: &Path,
        proxy: Arc<Mutex<ProxyManager<P, R>>>,
        version: &str,
        log_dir: PathBuf,
        lifecycle: Lifecycle,
        service_folder: Option<ServiceFolder>,
    ) -> std::io::Result<Self> {
        let mut state = IpcState::new(proxy, version, log_dir, path.to_owned(), lifecycle);
        state.service_folder = service_folder;
        Self::bind_state(state)
    }

    /// [`Self::bind_with_log_dir`] for the installed service, with the `listener` it has at `path` already. Its
    /// permissions are set as after a bind.
    #[cfg(target_os = "macos")]
    pub(crate) fn of_the_service<P: Proxy + 'static, R: Routing + 'static>(
        listener: LocalListener,
        path: &Path,
        proxy: Arc<Mutex<ProxyManager<P, R>>>,
        version: &str,
        log_dir: PathBuf,
        lifecycle: Lifecycle,
        service_folder: ServiceFolder,
    ) -> Self {
        let mut state = IpcState::new(proxy, version, log_dir, path.to_owned(), lifecycle);
        state.service_folder = Some(service_folder);
        Self::on_listener(listener, state)
    }

    /// As [`Self::bind_with_log_dir`], from a `state` already built, at its socket path.
    pub(crate) fn bind_state<P: Proxy + 'static, R: Routing + 'static>(state: IpcState<P, R>) -> std::io::Result<Self> {
        let listener = LocalListener::bind_restricted(&state.socket_path).map_err(crate::socket::NotBound::wrap)?;
        Ok(Self::on_listener(listener, state))
    }

    /// The server of `state` on `listener`, which is at its socket path. Sets the socket's final permissions.
    fn on_listener<P: Proxy + 'static, R: Routing + 'static>(listener: LocalListener, state: IpcState<P, R>) -> Self {
        if let Err(e) = apply_socket_permissions(&state.socket_path) {
            warn!(error = &e as &dyn std::error::Error, "failed to set socket permissions");
        }

        let lifecycle = state.lifecycle.clone();
        let detached = state.detached.clone();
        let folders_at_start = Arc::clone(&state.folders_at_start);
        let version = state.version.clone();
        let state = Arc::new(state);
        let router = build_router(Arc::clone(&state), &version);
        Self {
            listener,
            router,
            lifecycle,
            detached,
            folders_at_start,
            publish_status: Box::new(move |writer| {
                // Before the first reading.
                let covers = state.routing.lock_covers();
                state.unreleased_covers.count_an_earlier_runs(&covers);
                drop(covers);
                state.publish_status(writer)
            }),
        }
    }

    /// Makes `Status` say what was repaired of the service's folders, and an update be refused if the log folder cannot be
    /// used, for as long as this bridge runs. The start calls it once, before anything is served.
    pub(crate) fn report_folders(&self, found: FoldersAtStart) {
        let first = self.folders_at_start.set(found);
        debug_assert!(first.is_ok(), "a service starts once");
    }

    /// Publishes the connection and the block with `writer`, for as long as the returned publisher runs. The start of the
    /// service calls it once, and waits for nothing it does. That is before the recovery that sweeps what an earlier run
    /// left: until then a cover of that run counts as unreleased. It takes the opened state folder since the first reading
    /// reads files there.
    pub(crate) fn publish_status(&self, _opened: &StateFolder, writer: StatusWriter) -> RunningPublisher {
        (self.publish_status)(writer)
    }

    /// Test-only shim: production calls `bind_with_log_dir`. The log dir defaults to a fresh temp dir so per-test
    /// markers don't collide across the shared skuld process.
    #[cfg(test)]
    pub fn bind<P: Proxy + 'static, R: Routing + 'static>(
        path: &Path,
        proxy: Arc<Mutex<ProxyManager<P, R>>>,
        version: &str,
        lifecycle: Lifecycle,
    ) -> std::io::Result<Self> {
        let tmp = tempfile::tempdir()?.keep();
        Self::bind_with_log_dir(path, proxy, version, tmp, lifecycle, None)
    }

    /// Accept and handle one client connection, then return.
    /// Useful for testing.
    pub async fn run_once(self) -> std::io::Result<()> {
        let stream = self.listener.accept().await?;
        // Connection errors (client disconnect, shutdown) are non-fatal.
        let _ = serve_connection(TokioIo::new(stream), self.router.clone()).await;
        Ok(())
    }

    /// Accept exactly `n` client connections (in parallel), then return when
    /// all have finished. Test-only: a server that never stops adds accept-poll
    /// churn on Windows (a 50 ms loop), which can starve parallel tests.
    #[cfg(test)]
    pub async fn run_n(self, n: usize) -> std::io::Result<()> {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..n {
            let stream = self.listener.accept().await?;
            let router = self.router.clone();
            tasks.spawn(async move {
                let _ = serve_connection(TokioIo::new(stream), router).await;
            });
        }
        while tasks.join_next().await.is_some() {}
        Ok(())
    }

    /// Accept connections, each handled in a task of its own, until `stop`
    /// completes. Then, in this order: close the socket, so that a new client
    /// gets an error and not a wait (its file stays), or, where launchd holds
    /// the socket too, waits for the next bridge; abort the connection
    /// tasks and wait for them to finish; wait for the settings changes
    /// ([`DetachedWork::finish_settings_changes`]), then for the work that has
    /// the proxy ([`DetachedWork::finish_proxy_work`]), then for the writes of
    /// Unblocks ([`DetachedWork::finish_unblock_writes`]) and the access
    /// refreshes ([`DetachedWork::finish_access_refreshes`]). On return only an
    /// update under way ([`DetachedWork::end_update`]) still holds this
    /// server's state (the proxy manager among it).
    pub async fn run_until(self, stop: impl std::future::Future<Output = ()>, on_phase: impl FnMut(StopPhase)) {
        let Self {
            listener,
            router,
            lifecycle: _,
            detached,
            folders_at_start: _,
            publish_status: _,
        } = self;
        info!("IPC server listening");
        let mut tasks = tokio::task::JoinSet::new();
        tokio::pin!(stop);
        loop {
            // Reap completed tasks to avoid unbounded memory growth
            while let Some(result) = tasks.try_join_next() {
                if let Err(e) = result {
                    error!(error = &e as &dyn std::error::Error, "connection handler panicked");
                }
            }

            tokio::select! {
                biased;
                () = &mut stop => break,
                accepted = listener.accept() => match accepted {
                    Ok(stream) => {
                        info!("IPC client connected");
                        let router = router.clone();
                        tasks.spawn(async move {
                            if let Err(e) = serve_connection(TokioIo::new(stream), router).await {
                                debug!(error = &e as &dyn std::error::Error, "HTTP connection ended");
                            }
                            info!("IPC client disconnected");
                        });
                    }
                    Err(e) => {
                        error!(error = &e as &dyn std::error::Error, "failed to accept IPC connection");
                        // Out of file descriptors, `accept` fails at once until one is closed, and nothing says when.
                        // A paced re-check: the next `accept` asks again.
                        tokio::select! {
                            biased;
                            () = &mut stop => break,
                            () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                        }
                    }
                },
            }
        }
        info!("IPC server stopping");
        drop(listener);
        drop(router);
        tasks.shutdown().await;
        detached.finish_settings_changes().await;
        detached.finish_proxy_work(on_phase).await;
        // After that work, which can hold the cover lock they wait for and tells its steps.
        detached.finish_unblock_writes().await;
        detached.finish_access_refreshes().await;
    }
}

/// A connection's stream, shared by hyper and the [`AttachmentBody`] it carries. Both run in the connection's one task,
/// so neither ever waits for the lock.
struct ClientStream<I: ?Sized>(Arc<std::sync::Mutex<I>>);

impl<I: ?Sized> ClientStream<I> {
    fn lock(&self) -> std::sync::MutexGuard<'_, I> {
        self.0.lock().expect("client stream poisoned")
    }
}

impl<I: ?Sized> Clone for ClientStream<I> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<I: AsyncRead + Unpin + ?Sized> AsyncRead for ClientStream<I> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin + ?Sized> AsyncWrite for ClientStream<I> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.lock()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_shutdown(cx)
    }
}

/// The read side of a request's connection, as a request extension.
type ClientReader = ClientStream<dyn AsyncRead + Send + Unpin>;

/// Serve HTTP/1.1 on a single connection using the given axum router.
async fn serve_connection<I>(io: TokioIo<I>, router: axum::Router) -> Result<(), hyper::Error>
where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let stream = Arc::new(std::sync::Mutex::new(io.into_inner()));
    let reader: ClientReader = ClientStream(Arc::clone(&stream) as _);
    let service = hyper::service::service_fn(move |mut req: http::Request<Incoming>| {
        let router = router.clone();
        req.extensions_mut().insert(reader.clone());
        async move {
            let resp = match router.oneshot(req.map(axum::body::Body::new)).await {
                Ok(resp) => resp,
                Err(e) => match e {},
            };
            Ok::<_, Infallible>(resp)
        }
    });
    hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(ClientStream(stream)), service)
        .await
}

// Router ==============================================================================================================

fn build_router<P: Proxy + 'static, R: Routing + 'static>(state: Arc<IpcState<P, R>>, version: &str) -> axum::Router {
    // Stamped on every response — including handler errors and routing 404s,
    // which axum has already converted to a `Response` before this layer runs.
    let header_val =
        axum::http::HeaderValue::from_str(version).unwrap_or_else(|_| axum::http::HeaderValue::from_static("unknown"));
    // The routes that change the connection or the block.
    let changes = axum::Router::new()
        .route(ROUTE_START, axum::routing::post(handle_start::<P, R>))
        .route(ROUTE_STOP, axum::routing::post(handle_stop::<P, R>))
        .route(ROUTE_UNBLOCK, axum::routing::post(handle_unblock::<P, R>))
        .route(ROUTE_LOCKDOWN, axum::routing::post(handle_lockdown::<P, R>))
        .layer(axum::middleware::map_response_with_state(
            Arc::clone(&state),
            name_superseded::<P, R>,
        ));
    axum::Router::new()
        .merge(changes)
        .route(ROUTE_STATUS, axum::routing::get(handle_status::<P, R>))
        .route(ROUTE_ATTACH, axum::routing::post(handle_attach::<P, R>))
        .route(ROUTE_METRICS, axum::routing::get(handle_metrics::<P, R>))
        .route(ROUTE_DIAGNOSTICS, axum::routing::get(handle_diagnostics::<P, R>))
        .route(ROUTE_TEST_SERVER, axum::routing::post(handle_test_server::<P, R>))
        .route(ROUTE_VERSION, axum::routing::get(handle_version::<P, R>))
        .route(
            ROUTE_SETTINGS,
            axum::routing::post(handle_change_settings::<P, R>)
                // One import is one change, of as many servers as the user has.
                .layer(axum::extract::DefaultBodyLimit::disable())
                .get(handle_get_settings::<P, R>),
        )
        .route(ROUTE_REFRESH_ACCESS, axum::routing::post(handle_refresh_access::<P, R>))
        .route(ROUTE_UPDATE_APPLY, axum::routing::post(handle_update_apply::<P, R>))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::map_response(
            move |mut resp: axum::response::Response| {
                let header_val = header_val.clone();
                async move {
                    resp.headers_mut().insert("x-hole-bridge-version", header_val);
                    resp
                }
            },
        ))
        .with_state(state)
}

/// Names, on an answer, the editions of the public status from before it ([`SUPERSEDED_HEADER`]).
async fn name_superseded<P: Proxy, R: Routing>(
    State(state): State<Arc<IpcState<P, R>>>,
    mut answer: axum::response::Response,
) -> axum::response::Response {
    let editions = state.publisher.supersede();
    if !editions.is_empty() {
        let named: Vec<&str> = editions.iter().map(Edition::as_str).collect();
        let named = axum::http::HeaderValue::from_str(&named.join(","));
        let headers = answer.headers_mut();
        headers.insert(SUPERSEDED_HEADER, named.expect("an edition is visible ASCII"));
    }
    answer
}

// Handlers ============================================================================================================

async fn handle_status<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
) -> Json<StatusResponse> {
    state.proxy.end_dead_session();
    let host = state.host().read().await;
    let report = host.report;
    Json(StatusResponse {
        state: report.state,
        uptime_secs: report.uptime_secs,
        // The death reason only, never the error of a failed start, which can carry a filesystem path or a hostname.
        // Redacted at the boundary alongside `StartError::Failed`, so "no
        // outgoing error string carries the server address" holds for the
        // whole response surface rather than for one variant.
        startup_choice_pending: report.startup_choice_pending,
        error: report.death_reason.map(|s| util::redact::redact_str(s).into_owned()),
        invalid_filters: report.invalid_filters,
        udp_proxy_available: report.udp_proxy_available,
        ipv6_bypass_available: report.ipv6_bypass_available,
        lockdown_enabled: host.measured.lockdown_enabled,
        standing_cover_expected: host.measured.standing_cover_expected,
        cover_presence: wire_cover_presence(host.measured.presence),
        release_unconfirmed: host.release_unconfirmed,
        blocked_until_connected: host.blocked_until_connected,
        settings_revision: state.settings.settings_async().await.revision(),
        folder_repair: state
            .folders_at_start
            .get()
            .map_or(FolderRepair::None, |found| found.repair),
    })
}

/// Waits for `task`, which goes on if this is dropped. If it panicked, the answer is `sentence`, and the panic goes to
/// bridge.log.
async fn answer_or<T>(task: tokio::task::JoinHandle<T>, sentence: &'static str) -> Result<T, String> {
    task.await.map_err(|e| {
        error!(error = &e as &dyn std::error::Error, "{sentence}");
        sentence.to_owned()
    })
}

// The 500 bodies of a request whose work panicked.
const START_PANICKED: &str = "the start did not finish";
const DISCONNECT_PANICKED: &str = "the disconnect did not finish";
const LOCKDOWN_PANICKED: &str = "the kill-switch change did not finish";
/// The app shows it.
const SETTINGS_CHANGE_PANICKED: &str = "Hole could not finish the change.";

/// Wire-level form of `tun_engine::routing::CoverPresence`; `NotPermitted` goes over as `Unreachable`. `crates/hole`
/// and `crates/common` do not depend on `tun-engine`, so the measured probe result needs a crate-local type to cross
/// the wire.
/// A free function, not a `From` impl: both types are foreign to this crate,
/// so the orphan rule forbids the trait.
fn wire_cover_presence(p: tun_engine::routing::CoverPresence) -> hole_common::protocol::CoverPresence {
    use hole_common::protocol::CoverPresence as Wire;
    use tun_engine::routing::CoverPresence as Probed;
    match p {
        Probed::Live => Wire::Live,
        Probed::Recorded { .. } => Wire::Recorded,
        Probed::Absent => Wire::Absent,
        Probed::Indeterminate => Wire::Indeterminate,
        Probed::Unreachable => Wire::Unreachable,
        Probed::NotPermitted => Wire::Unreachable,
    }
}

/// The body of an attachment: one [`Hello`] line, then nothing until the client closes. It holds the [`Attachment`], so
/// the attachment is open for as long as the connection carries this body.
///
/// It watches for the close itself. Hyper does so only while it has read nothing beyond the request. What Hyper did
/// read would run as the next request once the body ends, so the answer that carries this body is the connection's
/// last (`Connection: close`).
struct AttachmentBody {
    hello: Option<bytes::Bytes>,
    client: ClientReader,
    _attachment: Attachment,
}

impl hyper::body::Body for AttachmentBody {
    type Data = bytes::Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, Infallible>>> {
        if let Some(line) = self.hello.take() {
            return Poll::Ready(Some(Ok(hyper::body::Frame::data(line))));
        }
        loop {
            let mut discarded = [0; 256];
            let mut buf = ReadBuf::new(&mut discarded);
            match Pin::new(&mut self.client).poll_read(cx, &mut buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {}
                Poll::Ready(Ok(())) => return Poll::Ready(None),
                Poll::Ready(Err(e)) => {
                    debug!(
                        error = &e as &dyn std::error::Error,
                        "an attached client's connection failed"
                    );
                    return Poll::Ready(None);
                }
            }
        }
    }
}

/// The 500 body of an attach whose [`Hello`] could not be made. The error's chain goes to bridge.log.
const PROCESS_NOT_NAMED: &str = "the bridge could not name its own process";

/// Opens an attachment: the app stays connected for as long as it runs, and the stream says which process it is
/// attached to.
async fn handle_attach<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    axum::Extension(client): axum::Extension<ClientReader>,
) -> axum::response::Response {
    let not_named = |e: &(dyn std::error::Error + 'static)| {
        error!(error = e, "attach failed");
        let message = PROCESS_NOT_NAMED.to_owned();
        (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { message })).into_response()
    };
    let bridge = match cosca::identity::ProcessId::current().to_record() {
        Ok(record) => record,
        Err(e) => return not_named(&e),
    };
    let mut hello = match serde_json::to_vec(&Hello { bridge: bridge.clone() }) {
        Ok(line) => line,
        Err(e) => return not_named(&e),
    };
    hello.push(b'\n');
    match state.lifecycle.attach() {
        Ok(attachment) => (
            [
                (http::header::CONTENT_TYPE, "application/x-ndjson"),
                (http::header::CONNECTION, "close"),
            ],
            axum::body::Body::new(AttachmentBody {
                hello: Some(hello.into()),
                client,
                _attachment: attachment,
            }),
        )
            .into_response(),
        Err(refused) => {
            let reason = refused.into();
            (StatusCode::CONFLICT, Json(Refused { reason, bridge })).into_response()
        }
    }
}

/// Enforce [`StartError::Failed`]'s "PII-free message" claim at the response
/// boundary, where it is one call rather than an audit of every producer.
///
/// The address can arrive from outside Hole: garter formats a chain's
/// `remote_host` — the resolved server — into the error that becomes
/// `ProxyError::Plugin`, and that string reaches a GUI toast. The registry is
/// armed by `ProxyManager::start_cancellable` before anything can fail with the
/// address, so a toast reading `<server:8f2a1c04>` is what the user sees instead.
fn redact_outgoing(error: StartError) -> StartError {
    match error {
        StartError::Failed { message } => StartError::Failed {
            message: util::redact::redact_str(&message).into_owned(),
        },
        other => other,
    }
}

/// Error side of `handle_start`: a control-plane 409 carries a generic
/// `ErrorResponse`; an actual start failure (500) carries the typed `FailedStart`.
#[derive(Debug)]
enum StartHandlerError {
    Concurrent,
    Failed(FailedStart),
}

/// The answer of a start that made no connection for `error`, or could not record it. Call it with the proxy taken, if the
/// start took it: whether the connection is tried again is then the doing of this start.
fn failed_start(connection: &Connection, error: StartError) -> FailedStart {
    FailedStart {
        error,
        tried_again: connection.report().state == ConnectionState::Reconnecting,
    }
}

impl IntoResponse for StartHandlerError {
    fn into_response(self) -> axum::response::Response {
        match self {
            StartHandlerError::Concurrent => (
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    message: "start already in progress".to_string(),
                }),
            )
                .into_response(),
            StartHandlerError::Failed(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e)).into_response(),
        }
    }
}

async fn handle_start<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    headers: axum::http::HeaderMap,
    Json(source): Json<SessionSource>,
) -> Result<Json<EmptyResponse>, StartHandlerError> {
    let attempt_id = attempt_id_from(&headers);
    // No wire signal for "covered" reaches this handler (see
    // `hole_common::protocol::BridgeRequest::Start`'s doc for why the GUI stopped
    // asserting it). Every start this HTTP handler sees is client-initiated (a
    // manual connect, or the elevation re-exec of one). The bridge's boot-time
    // reconciliation (`reconcile_once`) calls `ProxyManager`
    // directly and starts `Uncovered` too, so no production path builds
    // `Coverage::Covered`.
    let coverage = Coverage::Uncovered;
    // Before the cancel slot below: a refused start leaves its id withdrawn.
    let token = state
        .lifecycle
        .admit_start()
        .map_err(|refused| StartHandlerError::Failed(failed_start(&state.connection, refused.into())))?;
    // Read before the start begins: an Unblock that commits after this read keeps the start from recording its
    // connection.
    let unblock_snapshot = state.unblock_generation.load(std::sync::atomic::Ordering::SeqCst);
    let in_flight = {
        let mut cs = state.withdrawable.lock().expect("withdrawable poisoned");
        if cs.take_withdrawn(attempt_id.as_ref()) {
            info!("start request refused: a disconnect or an unblock that names it came first");
            let refused = failed_start(&state.connection, StartError::Cancelled);
            return Err(StartHandlerError::Failed(refused));
        }
        // Single-occupancy: overwriting the slot would orphan the in-flight
        // start from a later Disconnect or Unblock.
        if cs.in_flight.is_some() {
            warn!("concurrent start request rejected — another start is already in flight");
            return Err(StartHandlerError::Concurrent);
        }
        cs.in_flight = Some((attempt_id.clone(), token.clone()));
        InFlightStart {
            withdrawable: Arc::clone(&state.withdrawable),
            attempt_id,
        }
    };
    // One that is refused is no command. From here on a start is made, or finds that the connection it asks for is there
    // or is being tried.
    let command = state.lifecycle.note_command();

    // Persist while still holding the proxy lock: `handle_stop`/`stop_with`
    // holds this same lock across its own target write
    // (`persist_session_event`), so keeping the two critical sections under
    // one lock makes the writers mutually exclusive instead of racing — an
    // explicit Stop landing between this attempt's start and its own
    // persist cannot be silently reverted back to `Connected` by this
    // handler's unconditional overwrite.
    let connection = state.connection.clone();
    let start = state.proxy.run_command(command, {
        #[cfg(test)]
        let state = Arc::clone(&state);
        move |mut pm| async move {
            let _in_flight = in_flight;
            let start = async {
                let result = pm.start_cancellable(&source, coverage, token.clone()).await;
                // Logged here, since the client may be gone.
                if let Err(e) = &result {
                    // AlreadyRunning is success-equivalent GUI-side; Cancelled is user-asked; the tries log their own failures.
                    if !matches!(
                        e,
                        ProxyError::Cancelled | ProxyError::AlreadyRunning | ProxyError::Reconnecting
                    ) {
                        error!(error = e as &dyn std::error::Error, "proxy start failed");
                    }
                }
                if matches!(result, Err(ProxyError::Reconnecting)) && !token.is_cancelled() {
                    pm.save_later_success(unblock_snapshot);
                }
                let connected = match &result {
                    // The session is not of this start, which the user has taken back.
                    Err(ProxyError::AlreadyRunning) if token.is_cancelled() => None,
                    Ok(()) | Err(ProxyError::AlreadyRunning) => {
                        Some(pm.session_source().expect("a session runs").clone())
                    }
                    Err(_) => None,
                };
                if let Some(source) = connected {
                    #[cfg(test)]
                    state.pass_persist_gate().await;
                    pm.persist_after_start(source, unblock_snapshot)
                        .await
                        .map_err(|TargetNotRecorded| StartError::TargetNotRecorded)?;
                }
                result.map_err(|e| redact_outgoing((&e).into()))
            };
            let ended = AssertUnwindSafe(start).catch_unwind().await.unwrap_or_else(|_panic| {
                error!("{START_PANICKED}: it panicked");
                let message = START_PANICKED.to_owned();
                Err(StartError::Failed { message })
            });
            ended.map_err(|error| failed_start(&connection, error))
        }
    });
    match start.await.expect("it catches the panic of the start") {
        Ok(()) => Ok(Json(EmptyResponse {})),
        Err(failed) => Err(StartHandlerError::Failed(failed)),
    }
}

/// Set the standing kill switch intent (last-writer-wins absolute set). Any
/// authorized caller may toggle it. The bridge is the authority; the GUI only
/// sends intent.
///
/// Turning the intent OFF reroutes through [`ProxyManager::turn_lockdown_off`]
/// — releasing the cover whenever `cover_step` calls for it — so the effect
/// is immediate rather than deferred to the next start. This is a branch on
/// the REQUEST's own payload (`enabled`), not on inspected proxy state.
/// Turning the intent ON only persists, unless an Unblock has withdrawn the request: then 409.
async fn handle_lockdown<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LockdownRequest>,
) -> Result<Json<EmptyResponse>, (StatusCode, Json<ErrorResponse>)> {
    let attempt_id = attempt_id_from(&headers);
    let withdrawable = Arc::clone(&state.withdrawable);
    let change = state.proxy.run(move |mut pm| async move {
        let withdrawn = || {
            let mut cs = withdrawable.lock().expect("withdrawable poisoned");
            cs.take_withdrawn(attempt_id.as_ref())
        };
        set_lockdown(&mut pm, req.enabled, withdrawn)
    });
    let (status, message) = match answer_or(change, LOCKDOWN_PANICKED).await {
        Ok(Ok(())) => return Ok(Json(EmptyResponse {})),
        Ok(Err((status, sentence))) => (status, sentence.to_owned()),
        Err(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
    };
    Err((status, Json(ErrorResponse { message })))
}

/// The work of [`handle_lockdown`]: a cover-lock section under the proxy lock, so inline (see `IpcState::proxy`). An
/// error is the answer's status and body. `withdrawn`: see [`ProxyManager::turn_lockdown_on`].
fn set_lockdown<P: Proxy, R: Routing>(
    pm: &mut ProxyManager<P, R>,
    enabled: bool,
    withdrawn: impl FnOnce() -> bool,
) -> Result<(), (StatusCode, &'static str)> {
    if !enabled {
        return match pm.turn_lockdown_off() {
            Ok(()) => {
                info!("lockdown intent set to off; released the cover if the target/presence pair called for it");
                Ok(())
            }
            Err(e) => {
                error!(
                    error = &e as &dyn std::error::Error,
                    "failed to turn the kill switch off"
                );
                Err((StatusCode::INTERNAL_SERVER_ERROR, lockdown_off_error_message(&e)))
            }
        };
    }
    match pm.turn_lockdown_on(withdrawn) {
        Ok(()) => {
            info!(enabled = true, "lockdown intent set");
            Ok(())
        }
        Err(LockdownOnError::Withdrawn) => {
            info!("lockdown stays off: an unblock that names the request came first");
            Err((StatusCode::CONFLICT, LOCKDOWN_ON_WITHDRAWN))
        }
        Err(LockdownOnError::IntentNotSaved(e)) => {
            error!(error = &e as &dyn std::error::Error, "failed to set lockdown intent");
            Err((StatusCode::INTERNAL_SERVER_ERROR, KILL_SWITCH_NOT_SAVED))
        }
    }
}

/// Answers the settings as they are now.
async fn handle_get_settings<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
) -> Json<SettingsView> {
    Json(state.settings.settings_async().await.view())
}

/// The 500 body of a settings change that was not stored, as the app shows it. The error's chain goes to bridge.log.
const SETTINGS_NOT_SAVED: &str = "Hole could not save the change.";

/// The answer to a settings change whose body is no [`SettingsChange`].
const SETTINGS_CHANGE_UNPARSABLE: &str = "the settings change could not be read";

/// Why a request's body is no [`SettingsChange`], for the log. The rejection's own text is not for it: it quotes the
/// request, which can hold a password.
fn why_unparsable(rejection: &JsonRejection) -> &'static str {
    match rejection {
        JsonRejection::JsonDataError(_) => "not a settings change",
        JsonRejection::JsonSyntaxError(_) => "JSON that does not parse",
        JsonRejection::MissingJsonContentType(_) => "not sent as JSON",
        JsonRejection::BytesRejection(_) => "not received whole",
        // The enum is `non_exhaustive`.
        _ => "of an unknown kind",
    }
}

/// Applies one change to the settings file and answers what the settings are then. The write takes no proxy lock, so
/// neither it nor the answer waits for a connect. New filters reach the running session after the answer
/// ([`swap_session_filters`]). Asks the lifecycle nothing: it starts nothing, so an Exit does not refuse it.
async fn handle_change_settings<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    change: Result<Json<SettingsChange>, JsonRejection>,
) -> Result<Json<SettingsView>, (StatusCode, Json<ErrorResponse>)> {
    let refuse = |status, message: String| Err((status, Json(ErrorResponse { message })));
    let Json(change) = match change {
        Ok(change) => change,
        Err(rejection) => {
            let status = rejection.status().as_u16();
            warn!(status, reason = why_unparsable(&rejection), "settings change refused");
            // Not `status`: a client takes 400 alone for a refused change.
            return refuse(StatusCode::BAD_REQUEST, SETTINGS_CHANGE_UNPARSABLE.to_owned());
        }
    };
    hole_common::logging::redact_arm::arm_settings_change(&change);
    let effect = change.live_effect();
    let change = state.detached.spawn_settings_change({
        let state = Arc::clone(&state);
        move || {
            let changed = state.settings.apply_change(change);
            // Logged here, since the client may be gone.
            match &changed {
                Ok(_) => info!("settings change applied"),
                Err(ChangeError::Rejected(e)) => info!(error = e as &dyn std::error::Error, "settings change refused"),
                Err(ChangeError::Store(e)) => error!(error = e as &dyn std::error::Error, "settings change not stored"),
                Err(ChangeError::UpdateUnfinished(unfinished)) => {
                    error!(
                        ?unfinished,
                        "settings change not stored: an update of the settings is unfinished"
                    );
                }
            }
            if changed.is_ok() {
                match effect {
                    // Begun before this change counts as finished, so a shutdown that has waited for the change waits
                    // for it too.
                    LiveEffect::SwapFilters => swap_session_filters(&state),
                    LiveEffect::NextConnect => retry_with_new_settings(&state),
                }
            }
            changed
        }
    });
    match answer_or(change, SETTINGS_CHANGE_PANICKED).await {
        Ok(Ok(view)) => Ok(Json(view)),
        Ok(Err(ChangeError::Rejected(e))) => refuse(StatusCode::BAD_REQUEST, e.to_string()),
        Ok(Err(ChangeError::Store(_))) => refuse(StatusCode::INTERNAL_SERVER_ERROR, SETTINGS_NOT_SAVED.to_owned()),
        Ok(Err(ChangeError::UpdateUnfinished(unfinished))) => {
            refuse(StatusCode::INTERNAL_SERVER_ERROR, unfinished.message())
        }
        Err(message) => refuse(StatusCode::INTERNAL_SERVER_ERROR, message),
    }
}

/// Begins to give the running session the filters that the settings hold once it is this work's turn for the proxy, so a
/// session that was still starting gets them too. Nobody waits for it but a shutdown. A panic in it is in bridge.log,
/// through the panic hook.
fn swap_session_filters<P: Proxy + 'static, R: Routing + 'static>(state: &IpcState<P, R>) {
    let store = Arc::clone(&state.settings);
    let swap = state.proxy.run(move |mut pm| async move {
        match &*store.settings_async().await {
            Settings::Read { settings, .. } => {
                let filters: Vec<_> = settings.filters.iter().map(|stored| stored.rule.clone()).collect();
                pm.swap_filters(&filters);
            }
            Settings::Unreadable => {
                warn!("the running session keeps its old filters: the settings can no longer be read");
            }
            // The change before this one read or stored them, and they are held in memory since.
            Settings::ReadFailed { kind } => {
                error!(
                    ?kind,
                    "the running session keeps its old filters: the settings are not held"
                );
                debug_assert!(false, "settings that were changed are held in memory");
            }
            // It refuses every change.
            Settings::UpdateUnfinished(unfinished) => {
                error!(
                    ?unfinished,
                    "the running session keeps its old filters: the settings are held back"
                );
                debug_assert!(false, "a change was made while an update is unfinished");
            }
        }
    });
    drop(swap);
}

/// Lets a connection that is tried again try the settings as they are now, once it is this work's turn for the proxy.
/// Nobody waits for it but a shutdown.
fn retry_with_new_settings<P: Proxy + 'static, R: Routing + 'static>(state: &IpcState<P, R>) {
    drop(state.proxy.run(|mut pm| async move { pm.retry_with_new_settings() }));
}

/// Withdraws the requests that the body of a Disconnect or an Unblock names. One that cannot be read names none.
fn withdraw_named<P: Proxy, R: Routing>(state: &IpcState<P, R>, named: Result<Vec<AttemptId>, JsonRejection>) {
    let named = named.unwrap_or_else(|e| {
        debug!(
            error = &e as &dyn std::error::Error,
            "the request names none that it takes back"
        );
        Vec::new()
    });
    let mut cs = state.withdrawable.lock().expect("withdrawable poisoned");
    named.into_iter().for_each(|id| cs.withdraw(id));
}

/// The tray's escape from a fail-closed cover stranded by an unclean exit:
/// release the cover, then (only once that's confirmed) record the target
/// and kill-switch intent off. Deliberately reads no session posture and
/// takes NO proxy lock — this must work even while a teardown
/// wedges that lock (the circular dependency this design resolves: the
/// escape can't depend on a lock a stuck teardown holds). `target::apply`
/// and `lockdown_state::set_enabled` are sync, so they run in
/// `spawn_blocking`, the same pattern `ProxyManager::persist_session_event`
/// uses.
///
/// Release-then-persist, mirroring `ProxyManager::turn_lockdown_off`: a
/// FAILED release must not also record the target/intent off, or the host
/// stays blocked while every record says it isn't and the user's only retry
/// affordance (the tray still offering Unblock) is gone.
///
/// The release is UNCONDITIONAL: no presence probe gates it. A probe would be
/// check-then-act in front of an operation documented idempotent, and at the
/// escape hatch a stale `Absent` is the one wrong answer that matters: it
/// reports success while the host stays blocked. `turn_lockdown_off` shares the rule.
///
/// The requests in `body` were made before this one, so they must not act after it. Nothing else depends on the body: an
/// Unblock without one, or with one that cannot be read, unblocks all the same.
async fn handle_unblock<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    body: Result<Json<UnblockRequest>, JsonRejection>,
) -> Result<Json<EmptyResponse>, (StatusCode, Json<ErrorResponse>)> {
    // Noted before the section below: a system startup that is carried out late looks for it under the cover lock, so it
    // stands back or its target is the one replaced there. The section does not wait for the record, and the answer does: a
    // disk that stalls must not keep the network blocked.
    let record = state.lifecycle.note_command();
    let recording = state.detached.spawn_unblock_writes(|| record.write());
    // Before the section below, so that nothing named here acts after the release: a start that comes is refused, one
    // under way is cancelled, and turning Lockdown on looks here under the cover lock, so it is refused or ends
    // before the section. A start past its last checkpoint has connected, and its session stays.
    withdraw_named(&state, body.map(|Json(request)| request.supersedes));
    // One section under the cover lock: the release and the records that say so, release first. A start that
    // begins meanwhile waits for it and then decides from the persisted `Off`; an engage in flight finishes before
    // the release deletes. A failed release returns before any record is written, and the lock is dropped with
    // the closure. It takes no proxy lock, so requests are not single-flight and the section runs on the blocking
    // pool (see `IpcState::proxy`).
    let routing = Arc::clone(&state.routing);
    let owner = routing.owner();
    let generation = Arc::clone(&state.unblock_generation);
    let known_lockdown = state.known_lockdown.clone();
    let unreleased_covers = state.unreleased_covers.clone();
    let released = state
        .detached
        .spawn_unblock_writes(move || -> Result<(), UnblockFailure> {
            let lock = routing.lock_covers();
            let state_dir = lock.state_dir();
            // Unconditional, with no presence probe in front of it. `release_all_covers` is documented idempotent,
            // so a check here would be check-then-act on an operation that needs none — and at the escape hatch a
            // stale `Absent` is the one wrong answer that matters.
            unreleased_covers
                .release_all(&*routing, &lock)
                .map_err(UnblockFailure::Release)?;
            // As in `ProxyManager::turn_lockdown_off`, before the writes.
            known_lockdown.set(&lock, KnownLockdown::TurnedOff);

            // Only once the release above is confirmed (or confirmed unneeded) does the record move: recording
            // target/intent off before a FAILED release would delete the user's only retry affordance — the tray
            // still offering Unblock — while the host stays held closed. Each write is tried whatever became of the
            // others.
            let target = target::apply(state_dir, &SecretStatePlacement::of_this_process(owner), |_current| {
                Target::Off
            })
            .map(|_| {
                // After the save, so a failed one never announces an unblock.
                generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
            let lockdown = lockdown_state::set_enabled(&lock, false, owner);
            let mut failed = Ok(());
            for saved in [target, lockdown] {
                if let Err(e) = saved {
                    error!(
                        error = &e as &dyn std::error::Error,
                        "unblock: a record could not be saved"
                    );
                    failed = failed.and(Err(UnblockFailure::Persist));
                }
            }
            failed
        });
    match released.await {
        Ok(Ok(())) => {}
        Ok(Err(UnblockFailure::Release(e))) => {
            error!(error = &e as &dyn std::error::Error, "unblock: release failed");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    message: NOT_FULLY_UNBLOCKED.into(),
                }),
            ));
        }
        Ok(Err(UnblockFailure::Persist)) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    message: NOT_FULLY_UNBLOCKED.into(),
                }),
            ));
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "unblock: persist task panicked");
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    message: NOT_FULLY_UNBLOCKED.into(),
                }),
            ));
        }
    }

    info!("unblock: cover released if the presence called for it, target off, intent off");
    crate::lifecycle::finished(recording).await;
    Ok(Json(EmptyResponse {}))
}

/// Why an Unblock did not complete, in the order its steps run.
enum UnblockFailure {
    /// The release did not confirm; the target and intent are unchanged.
    Release(ReleaseError),
    /// The release was confirmed, but a record write failed, and is logged.
    Persist,
}

// The error bodies of the kill-switch handlers. The GUI shows an IPC message verbatim, so each is a fixed sentence,
// never formatted from an error; the error's chain goes to bridge.log.

/// A release did not confirm, or the Unblock's own records could not be written.
const NOT_FULLY_UNBLOCKED: &str = "the network could not be fully unblocked";
/// Turning the switch off: the cover is released, the setting is not saved.
const UNBLOCKED_BUT_NOT_SAVED: &str = "the network was unblocked, but the kill-switch setting could not be saved";
/// Turning the switch on, asked for before an Unblock. The Unblock may have failed.
const LOCKDOWN_ON_WITHDRAWN: &str = "Unblock Network was asked for after this";
/// Turning the switch on: the setting is not saved.
const KILL_SWITCH_NOT_SAVED: &str = "the kill-switch setting could not be saved";

/// The 500 body for a failed kill-switch OFF: an exhaustive match, so a new way to fail must choose its sentence.
fn lockdown_off_error_message(e: &LockdownOffError) -> &'static str {
    match e {
        LockdownOffError::Release(_) => NOT_FULLY_UNBLOCKED,
        LockdownOffError::IntentNotSaved(_) => UNBLOCKED_BUT_NOT_SAVED,
    }
}

/// The 500 body of a refresh that did not set the socket's access list. The error's chain goes to bridge.log.
const ACCESS_NOT_REFRESHED: &str = "the bridge could not set its socket's access list from the hole group";

/// Rebuild the socket's access list from the `hole` group as the account database holds it now: what the bind did,
/// done again. Sent by `hole bridge grant-access` after it adds a user to the group, and answered only once the list
/// is set. Takes nothing from the client, so any client the socket admits may send it.
///
/// The group may be new, so before the answer the bridge's own traffic is admitted too ([`admit_after_refresh`]).
async fn handle_refresh_access<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
) -> Result<Json<EmptyResponse>, (StatusCode, Json<ErrorResponse>)> {
    let refresh = state.detached.spawn_access_refresh(refresh_access(Arc::clone(&state)));
    match answer_or(refresh, ACCESS_NOT_REFRESHED).await.flatten() {
        Ok(()) => Ok(Json(EmptyResponse {})),
        Err(message) => Err((StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { message }))),
    }
}

/// The work of [`handle_refresh_access`]. An error is the 500 body.
async fn refresh_access<P: Proxy, R: Routing + 'static>(state: Arc<IpcState<P, R>>) -> Result<(), String> {
    let list_set = {
        let _one_at_a_time = state.access_refresh.lock().await;
        let path = state.socket_path.clone();
        let is_the_service = state.service_folder.is_some();
        // Blocking OS calls: the group's members, the lists.
        let set = tokio::task::spawn_blocking(move || {
            if is_the_service {
                if let Err(e) = crate::platform::os::let_the_group_start_the_service() {
                    warn!(
                        error = &e as &dyn std::error::Error,
                        "could not let the hole group start the service"
                    );
                }
            }
            apply_socket_permissions(&path)
        });
        set.await.map_err(std::io::Error::from).flatten()
    };
    // Logged here, since the client may be gone.
    match &list_set {
        Ok(()) => info!("socket access list set again"),
        Err(e) => error!(
            error = e as &dyn std::error::Error,
            "failed to refresh the socket's access list"
        ),
    }
    admit_after_refresh(&state).await;
    list_set.map_err(|_| ACCESS_NOT_REFRESHED.to_owned())
}

/// Let the bridge's own traffic through a block that is up already. On macOS a bridge that started before there was a
/// `hole` group takes it here ([`OwnGroup::gid`]).
///
/// The access list alone decides the request's answer, so a failure is only logged: the next start admits its traffic
/// again, and fails if it cannot.
async fn admit_after_refresh<P: Proxy, R: Routing + 'static>(state: &IpcState<P, R>) {
    let shutdown = state.lifecycle.shutdown_token();
    // Without the proxy lock, since it waits for the cover lock (see `IpcState::proxy`).
    let admitted = admit(&state.routing, &state.own_group, Some(&shutdown)).await;
    match admitted {
        Ok(()) => {}
        Err(ProxyError::Cancelled) => info!("the bridge is stopping, so its own traffic was not admitted"),
        Err(e) => error!(
            error = &e as &dyn std::error::Error,
            "could not let Hole's own traffic through the kill switch's block"
        ),
    }
}

/// A request that launches no cutover leaves one line in bridge.log: its failure becomes the answer as an
/// [`UpdateApplyError`].
async fn handle_update_apply<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    request: Result<Json<UpdateApplyRequest>, JsonRejection>,
) -> Result<Json<EmptyResponse>, UpdateApplyError> {
    let Json(req) = request.map_err(UpdateFailure::Request)?;
    let log_dir = &state.log_dir;

    // Before anything is read or written there.
    if state.folders_at_start.get().is_some_and(|found| found.logs_unusable) {
        return Err(UpdateFailure::LogFolder.into());
    }

    // Single-occupancy: refuse a second cutover.
    if crate::cutover::apply::cutover_in_progress(log_dir) {
        return Err(UpdateFailure::CutoverInProgress.into());
    }

    // Refused early; `reverify` checks the signed list under this same name before anything is installed.
    let installed = state.installed.as_ref().ok_or(UpdateFailure::OwnVersion)?;
    let asset =
        UpdateAsset::installable(&req.asset_name, installed, PlatformKind::HOST).map_err(UpdateFailure::Archive)?;

    // `standing_cover_expected`, NOT the tray's `lockdown_enabled`: the gate
    // asks whether a standing cover holds the update gap. An unreadable intent
    // reads armed for the tray but installs no standing cover, and passing the
    // tray's answer here would suppress the brief-leak disclosure exactly when
    // the leak is real.
    let expected = state.proxy.run(|pm| async move { pm.standing_cover_expected() });
    let standing_cover_expected = expected.await.map_err(UpdateFailure::Panicked)?;
    crate::cutover::apply::consent_gate(standing_cover_expected, req.consent)
        .map_err(|ConsentError::Required| UpdateFailure::Consent)?;

    // Before the marker, so that a refusal here is no claimed cutover. The destination that the app supplies is a hint,
    // never a trust anchor. The staging folders too: once the marker is claimed, a failing update removes what is in
    // them.
    let named = req.app_dest.as_ref().map(PathBuf::from);
    let checked = state.detached.spawn_update(check_places(Arc::clone(&state), named));
    let (app_dest, folders) = checked.await.map_err(UpdateFailure::Panicked)??;

    // Marker FIRST — the atomic single-occupancy CLAIM, BEFORE writing in or
    // clearing the shared private staging dir. `claim` is `create-new`: two
    // concurrent requests cannot both win (the 409 read-check above is only a
    // fast-path; this is the race-free guard), so ONLY the marker-winner ever
    // stages a payload. A loser 409s here and never touches the shared staging
    // dir — otherwise its `stage_payload` (which clears+rewrites the fixed dir)
    // could clobber the winner's already-verified copy mid-extract, reopening the
    // verify/use TOCTOU via a privileged write on the loser's behalf.
    // `current()` is infallible; only PERSISTING it can fail, and only where
    // this host cannot describe its own boot session (Linux with /proc
    // unmounted). Fail BEFORE `claim`, so a failure leaves no claimed
    // cutover.
    let driver = cosca::identity::ProcessId::current()
        .to_record()
        .map_err(|e| UpdateFailure::Driver(std::io::Error::other(e)))?;
    let marker = build_cutover_marker(driver);
    // The log dir belongs to the same user as the state dir.
    // Under the lifecycle's lock, so an Exit and an update cannot both win.
    let claimed = state
        .lifecycle
        .claim_update(|| hole_common::update_marker::claim(log_dir, &marker, state.routing.owner()))
        .map_err(UpdateFailure::Stopping)?
        .map_err(UpdateFailure::Marker)?;
    match claimed {
        CreateOutcome::Created => {}
        CreateOutcome::Taken => return Err(UpdateFailure::CutoverInProgress.into()),
    }

    let claimed = ClaimedUpdate::new(log_dir.clone(), folders);
    // In a task of its own: a client that goes away drops this handler, which ends the waiting, not the update. The
    // marker names this living process, so an update dropped half-way would refuse every later update and Exit.
    let detached = state.detached.clone();
    let accepted = AcceptedUpdate::new(req, asset);
    let update = detached.spawn_update(finish_claimed_update(state, claimed, accepted, app_dest));
    update.await.map_err(UpdateFailure::Panicked)?
}

/// The app folder an update replaces, and the folders it is staged in.
async fn check_places<P: Proxy + 'static, R: Routing + 'static>(
    state: Arc<IpcState<P, R>>,
    app_dest: Option<PathBuf>,
) -> Result<(Option<PathBuf>, StagingFolders), UpdateApplyError> {
    let check = move || {
        let dest =
            crate::cutover::apply::preflight_app_dest(app_dest.as_deref()).map_err(UpdateFailure::Destination)?;
        let folders = StagingFolders::new(state.routing.state_dir(), state.service_folder.as_ref())
            .map_err(UpdateFailure::StagingFolders)?;
        Ok::<_, UpdateFailure>((dest, folders))
    };
    let checked = tokio::task::spawn_blocking(check).await;
    // Made the answer, and so logged, here: the client may be gone.
    Ok(checked.map_err(UpdateFailure::Panicked)??)
}

/// Takes an update whose marker is claimed to the launch of its cutover.
async fn finish_claimed_update<P: Proxy + 'static, R: Routing + 'static>(
    state: Arc<IpcState<P, R>>,
    claimed: ClaimedUpdate,
    update: AcceptedUpdate,
    app_dest: Option<PathBuf>,
) -> Result<Json<EmptyResponse>, UpdateApplyError> {
    // Made the answer, and so logged, here: the client may be gone.
    launch_update(&state, claimed.folders(), update, app_dest).await?;
    claimed.launched();
    Ok(Json(EmptyResponse {}))
}

/// Stages the update in `folders` and launches its cutover.
async fn launch_update<P: Proxy + 'static, R: Routing + 'static>(
    state: &IpcState<P, R>,
    folders: &StagingFolders,
    update: AcceptedUpdate,
    app_dest: Option<PathBuf>,
) -> Result<(), UpdateFailure> {
    let staged = stage_update(state, &update, folders).await?;
    // The images are extracted. Not after the launch: a cutover that fails clears the marker, and another update may
    // then use this folder.
    folders.remove_payload();

    // Kick off the actor and return 200 BEFORE any self-restart. Windows spawns
    // a detached child (returns naturally); macOS runs the actor as detached work
    // of its own, which SIGTERMs THIS process.
    state
        .lifecycle
        .launch_cutover(|| {
            crate::cutover::apply::spawn_actor(staged, &update, app_dest.as_deref(), &state.log_dir, &state.detached)
        })
        .map_err(UpdateFailure::Stopping)?
        .map_err(UpdateFailure::Launch)?;
    info!(target_version = %update.asset.version(), "update cutover kicked off");
    Ok(())
}

/// Copies the payload into `folders`, verifies the copy and extracts it.
///
/// Only the copy is verified and extracted, never `update.payload_path` again ([`StagingFolders::payload`] has why).
/// The claimed marker guarantees a single occupant, so the fixed staging path is never raced.
async fn stage_update<P: Proxy + 'static, R: Routing + 'static>(
    state: &IpcState<P, R>,
    update: &AcceptedUpdate,
    folders: &StagingFolders,
) -> Result<crate::cutover::extract::ExtractedImages, UpdateFailure> {
    let source = update.payload_path.clone();
    let private_dir = folders.payload().to_owned();
    let lifecycle = state.lifecycle.clone();
    let copy = move || {
        crate::cutover::extract::stage_payload(&source, &private_dir, || lifecycle.update_may_go_on())
            .map_err(UpdateFailure::from)
    };
    let payload = update_step(&state.lifecycle, copy).await?;

    let named = update.asset.clone();
    let sha256sums = update.sha256sums.clone();
    let sha256sums_minisig = update.sha256sums_minisig.clone();
    let verify = move || {
        crate::cutover::extract::reverify(&payload, &named, &sha256sums, &sha256sums_minisig)
            .map(|()| payload)
            .map_err(UpdateFailure::Verification)
    };
    let payload = update_step(&state.lifecycle, verify).await?;

    let images = folders.images().to_owned();
    let extract = move || crate::cutover::extract::extract(&payload, &images).map_err(UpdateFailure::Extraction);
    info!(target_version = %update.asset.version(), "extracting update payload...");
    let staged = update_step(&state.lifecycle, extract).await?;
    info!(target_version = %update.asset.version(), "update payload extracted");
    Ok(staged)
}

/// Runs one step of an update on the blocking pool, unless the bridge has been asked to stop by then.
async fn update_step<T: Send + 'static>(
    lifecycle: &Lifecycle,
    step: impl FnOnce() -> Result<T, UpdateFailure> + Send + 'static,
) -> Result<T, UpdateFailure> {
    let lifecycle = lifecycle.clone();
    tokio::task::spawn_blocking(move || {
        lifecycle.update_may_go_on().map_err(UpdateFailure::Stopping)?;
        step()
    })
    .await
    .map_err(UpdateFailure::Panicked)?
}

/// The starts in `body` were asked for before this Disconnect, so they must not connect after it. Nothing else depends on
/// the body.
async fn handle_stop<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    body: Result<Json<StopRequest>, JsonRejection>,
) -> Result<Json<EmptyResponse>, (StatusCode, Json<StopError>)> {
    withdraw_named(&state, body.map(|Json(request)| request.supersedes));
    let detached = state.detached.clone();
    let disconnect = state
        .proxy
        .run_ending_starts(&state.lifecycle, |pm| disconnect(pm, detached));
    let error = match answer_or(disconnect, DISCONNECT_PANICKED).await {
        Ok(Ok(())) => return Ok(Json(EmptyResponse {})),
        Ok(Err(left)) => StopError::Incomplete { left },
        Err(message) => StopError::Failed { message },
    };
    Err((StatusCode::INTERNAL_SERVER_ERROR, Json(error)))
}

/// Its failures are logged where they happen, since the client may be gone.
async fn disconnect<P: Proxy, R: Routing>(
    mut pm: ProxyGuard<P, R>,
    detached: DetachedWork,
) -> Result<(), Vec<Leftover>> {
    let steps = detached.disconnect();
    pm.disconnect_and_open(|phase| steps.enter(phase)).await
}

// Metrics and diagnostics =============================================================================================

async fn handle_metrics<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
) -> Json<MetricsResponse> {
    state.proxy.end_dead_session();
    Json(match state.connection.sample_traffic() {
        Some((traffic, uptime_secs)) => MetricsResponse {
            bytes_in: traffic.totals.bytes_in,
            bytes_out: traffic.totals.bytes_out,
            speed_in_bps: traffic.speed_in_bps,
            speed_out_bps: traffic.speed_out_bps,
            uptime_secs,
            filter: Some(hole_common::protocol::FilterMetrics::default()),
        },
        None => MetricsResponse {
            bytes_in: 0,
            bytes_out: 0,
            speed_in_bps: 0,
            speed_out_bps: 0,
            uptime_secs: 0,
            filter: None,
        },
    })
}

async fn handle_diagnostics<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
) -> Json<DiagnosticsResponse> {
    // App is "ok" by convention: the bridge cannot directly observe the GUI
    // process, but if it weren't running we wouldn't have received this
    // request either. The GUI's fallback path (map_diagnostics_response) is
    // the only place this can be non-ok, and it sets it when the IPC call
    // itself fails.
    let app = "ok".to_string();

    // Bridge is "error" when the last start failed or the last session died, and
    // "ok" otherwise. The IPC server itself is
    // alive (we got here), but the *bridge work* may have failed silently
    // before; reporting "ok" unconditionally would mask a bridge-work
    // failure the live IPC server cannot otherwise reveal.
    let bridge = if state.connection.last_failed() {
        "error".to_string()
    } else {
        "ok".to_string()
    };

    // Network: does the host have a default route of its own, in either
    // address family? Best-effort local check; does not actually probe the
    // gateway. Destination-independent by design — this poll runs whether or
    // not a session (and so a `server_ip`) exists. It can block.
    let routing = Arc::clone(&state.routing);
    let probe = tokio::task::spawn_blocking(move || routing.has_default_route());
    let network = match probe.await {
        Ok(Ok(true)) => "ok".to_string(),
        Ok(Ok(false)) => {
            warn!("diagnostics: the machine has no default route");
            "error".to_string()
        }
        Ok(Err(e)) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "diagnostics: the default-route probe failed"
            );
            "error".to_string()
        }
        Err(e) => {
            error!(
                error = &e as &dyn std::error::Error,
                "diagnostics: the default-route probe did not finish"
            );
            "error".to_string()
        }
    };

    // vpn_server and internet are computed by the GUI from the selected
    // ServerEntry's persisted validation state (see ui/diagnostics.ts). The
    // wire fields are kept for backward compat but always "unknown" here.
    let vpn_server = "unknown".to_string();
    let internet = "unknown".to_string();

    Json(DiagnosticsResponse {
        app,
        bridge,
        network,
        vpn_server,
        internet,
    })
}

/// Tests a server. A run that a start or a stop of the session overlapped answers nothing: the test runs again, for as
/// long as its client waits. A run whose failure the session's block of IPv6 can have caused is an error, and nothing of
/// it is kept.
async fn handle_test_server<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
    Json(target): Json<TestTarget>,
) -> Result<Json<TestServerResponse>, (StatusCode, Json<ErrorResponse>)> {
    let run = async |entry: &ServerEntry, dns: DnsConfig| {
        let mut cfg = state.test_server_config.clone();
        cfg.dns = dns;
        cfg.blocked_ipv6 = state.connection.blocked_ipv6();
        run_server_test(entry, &cfg).await
    };
    let refuse = |message| (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { message }));
    let refuse_blocked = |Ipv6Blocked| {
        info!("a server was not tested: the session blocks IPv6");
        refuse(TEST_NEEDS_IPV6.to_owned())
    };
    let outcome = match target {
        TestTarget::Explicit { entry, dns } => {
            hole_common::logging::redact_arm::arm_server(&entry);
            loop {
                let quiet = state.connection.quiet().await;
                let tested = run(&entry, dns.clone()).await;
                if quiet.lasts() {
                    break tested.map_err(refuse_blocked)?;
                }
                info!("{TEST_OVERLAPPED}");
            }
        }
        TestTarget::Stored { id } => {
            let mut turn = state.server_turns.take(&id).await;
            loop {
                let quiet = state.connection.quiet().await;
                let settings = state.settings.settings_async().await;
                let (entry, dns) = stored_server(&settings, &id).map_err(refuse)?;
                let outcome = match run(&entry, dns).await {
                    Ok(outcome) => outcome,
                    Err(blocked) if quiet.lasts() => return Err(refuse_blocked(blocked)),
                    Err(Ipv6Blocked) => {
                        info!("{TEST_OVERLAPPED}");
                        continue;
                    }
                };
                let kept = keep_test_result(&state, turn, outcome.clone(), quiet).await;
                turn = match kept.map_err(refuse)? {
                    KeepTestResultOutcome::Kept => break outcome,
                    KeepTestResultOutcome::Overlapped(turn) => turn,
                };
                info!("{TEST_OVERLAPPED}");
            }
        }
    };
    Ok(Json(TestServerResponse { outcome }))
}

/// The 500 body of a test whose store panicked.
const TEST_RESULT_PANICKED: &str = "Hole could not keep the result of the test.";

/// The 500 body of a test that the session's block of IPv6 left nothing to find out. The app puts "Server test failed: "
/// before it.
const TEST_NEEDS_IPV6: &str = concat!(
    "Hole blocks IPv6 on this computer while it is connected, so this server was not tested. ",
    "Disconnect, then test again.",
);

const TEST_OVERLAPPED: &str = "a start or a stop of the session overlapped a server test: it runs again";

enum KeepTestResultOutcome {
    Kept,
    /// See [`RecordValidationOutcome::Overlapped`]. The test has its turn still.
    Overlapped(ServerTurn),
}

/// Keeps what a run that began in `quiet` found, with the server whose `turn` its test has. The turn ends with the store.
/// The error is what a person is told of a result that is not kept.
async fn keep_test_result<P: Proxy + 'static, R: Routing + 'static>(
    state: &Arc<IpcState<P, R>>,
    turn: ServerTurn,
    outcome: ServerTestOutcome,
    quiet: Quiet,
) -> Result<KeepTestResultOutcome, String> {
    let settings = Arc::clone(&state.settings);
    let kept = state.detached.spawn_settings_change(move || {
        let kept = settings.record_validation(turn.server_id(), ValidationState::tested_now(outcome), &quiet);
        // Logged here, since the client may be gone.
        if let Err(e) = &kept {
            warn!(
                error = e as &dyn std::error::Error,
                "a server's test result was not kept"
            );
        }
        kept.map(|outcome| match outcome {
            RecordValidationOutcome::Kept => KeepTestResultOutcome::Kept,
            RecordValidationOutcome::Overlapped => KeepTestResultOutcome::Overlapped(turn),
        })
    });
    let kept = answer_or(kept, TEST_RESULT_PANICKED).await?;
    kept.map_err(|e| match e {
        NotRecorded::NoSuchServer => {
            "The server was deleted while it was tested, so the result is not kept.".to_owned()
        }
        NotRecorded::Unreadable => {
            "Hole could not keep the result of the test: its settings cannot be read.".to_owned()
        }
        NotRecorded::UpdateUnfinished(unfinished) => unfinished.message(),
        NotRecorded::Store(_) => {
            "Hole could not keep the result of the test: its settings could not be saved.".to_owned()
        }
    })
}

/// The 500 body of a test of a server that the settings do not hold.
const NO_SUCH_SERVER: &str = "the settings hold no such server";

/// The server `id` and the DNS resolver of the settings, or why there is none.
fn stored_server(settings: &Settings, id: &str) -> Result<(ServerEntry, DnsConfig), String> {
    match settings {
        Settings::Read { settings, .. } => {
            let server = settings.servers.iter().find(|server| server.id == id);
            let server = server.ok_or_else(|| NO_SUCH_SERVER.to_owned())?;
            Ok((server.clone(), settings.dns.clone()))
        }
        Settings::Unreadable => Err(NoConfig::SettingsUnreadable.to_string()),
        Settings::ReadFailed { .. } => Err(NoConfig::SettingsUnreadable.to_string()),
        Settings::UpdateUnfinished(unfinished) => Err(unfinished.message()),
    }
}

async fn handle_version<P: Proxy + 'static, R: Routing + 'static>(
    State(state): State<Arc<IpcState<P, R>>>,
) -> Json<VersionResponse> {
    Json(VersionResponse {
        version: state.version.clone(),
    })
}

// Security ============================================================================================================

/// Base SDDL for socket access control: SYSTEM + Administrators only.
/// Used as the restrictive initial DACL (with `P` flag) in `socket.rs`,
/// and as the base for the final DACL (the `hole` group and its members appended) here.
#[cfg(target_os = "windows")]
pub(crate) const SDDL_BASE: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

/// Apply a DACL defined by an SDDL string to a filesystem object.
///
/// When `protect` is true, the DACL is set as protected, blocking inherited
/// ACEs from the parent directory. This is used for the initial restrictive
/// DACL in `socket.rs` (SYSTEM + Administrators only, before `listen()`).
///
/// When `protect` is false, inherited ACEs are preserved. This is used for
/// the final DACL in [`apply_socket_permissions`] (adding the `hole` group).
#[cfg(target_os = "windows")]
pub(crate) fn set_dacl_from_sddl(path: &Path, sddl: &str, protect: bool) -> std::io::Result<()> {
    use windows::core::HSTRING;
    use windows::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};

    let path_wide = HSTRING::from(path.as_os_str());
    with_sddl_dacl(sddl, protect, |dacl, security_info| {
        // SAFETY: `path_wide` is alive for the call. `dacl` points into the still-live
        // security descriptor `with_sddl_dacl` holds. Owner/group pointers are correctly None.
        unsafe { SetNamedSecurityInfoW(&path_wide, SE_FILE_OBJECT, security_info, None, None, Some(dacl), None) }
    })
}

/// [`set_dacl_from_sddl`] on an open file or directory instead of a path: nothing is resolved by name,
/// so a path swapped for a symlink cannot redirect it. The handle needs `WRITE_DAC`.
#[cfg(target_os = "windows")]
pub fn set_dacl_from_sddl_on_handle(handle: &std::fs::File, sddl: &str, protect: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::Authorization::{SetSecurityInfo, SE_FILE_OBJECT};

    with_sddl_dacl(sddl, protect, |dacl, security_info| {
        // SAFETY: `handle` is open for the call. `dacl` points into the still-live security
        // descriptor `with_sddl_dacl` holds. Owner/group pointers are correctly None.
        unsafe {
            SetSecurityInfo(
                HANDLE(handle.as_raw_handle()),
                SE_FILE_OBJECT,
                security_info,
                None,
                None,
                Some(dacl),
                None,
            )
        }
    })
}

/// Parses `sddl`, hands its DACL and the `SECURITY_INFORMATION` for `protect` to `apply`, and frees
/// the descriptor on every path.
#[cfg(target_os = "windows")]
fn with_sddl_dacl(
    sddl: &str,
    protect: bool,
    apply: impl FnOnce(
        *const windows::Win32::Security::ACL,
        windows::Win32::Security::OBJECT_SECURITY_INFORMATION,
    ) -> windows::Win32::Foundation::WIN32_ERROR,
) -> std::io::Result<()> {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };

    let sddl_wide = HSTRING::from(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is a valid HSTRING kept alive for the call.
    // `sd` is an out-parameter that Windows allocates via LocalAlloc on success;
    // we free it with LocalFree at the end of this function on all paths.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &sddl_wide, 1, // SDDL_REVISION_1
            &mut sd, None,
        )
    }
    .map_err(|e| std::io::Error::other(format!("failed to parse SDDL: {e}")))?;

    let mut dacl_present = false.into();
    let mut dacl = std::ptr::null_mut();
    let mut dacl_defaulted = false.into();
    // SAFETY: `sd` was successfully returned by ConvertStringSecurityDescriptorToSecurityDescriptorW
    // and has not been freed. The out-parameters are stack locals with correct types.
    // `dacl` points into `sd`'s memory and remains valid until `sd` is freed.
    let result = unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };

    if let Err(e) = result {
        // SAFETY: `sd.0` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        // via LocalAlloc. Transmute converts the opaque PSECURITY_DESCRIPTOR pointer to
        // HLOCAL, which is the same pointer type — no bits change.
        unsafe {
            let _ = LocalFree(Some(std::mem::transmute::<
                *mut std::ffi::c_void,
                windows::Win32::Foundation::HLOCAL,
            >(sd.0)));
        }
        return Err(std::io::Error::other(format!("failed to extract DACL: {e}")));
    }

    if !bool::from(dacl_present) {
        // SAFETY: same LocalFree pattern as above.
        unsafe {
            let _ = LocalFree(Some(std::mem::transmute::<
                *mut std::ffi::c_void,
                windows::Win32::Foundation::HLOCAL,
            >(sd.0)));
        }
        return Err(std::io::Error::other("SDDL security descriptor has no DACL"));
    }

    // When protect is true, block inherited ACEs from the parent directory.
    // When false, explicitly re-enable inheritance (needed to undo a prior
    // protected DACL set during socket creation).
    let security_info = DACL_SECURITY_INFORMATION
        | if protect {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };

    let result = apply(dacl.cast(), security_info);

    // SAFETY: same as the early-return LocalFree above — `sd.0` was allocated by
    // Windows via LocalAlloc and is freed exactly once here.
    unsafe {
        let _ = LocalFree(Some(std::mem::transmute::<
            *mut std::ffi::c_void,
            windows::Win32::Foundation::HLOCAL,
        >(sd.0)));
    }

    result
        .ok()
        .map_err(|e| std::io::Error::other(format!("failed to set ACL: {e}")))
}

/// Sets the access list of the bridge's socket at `path`: SYSTEM, Administrators, the `hole` group, and each member of
/// the group by its own SID, as the account database holds them now.
///
/// This is the second phase of socket permission setup. The first phase (in `socket.rs`) restricts the socket right
/// after the bind. Only the bridge calls this, on its own socket: at each bind, and when a client asks it to refresh
/// ([`handle_refresh_access`]; `hole bridge grant-access` does, after it adds a user to the group). A member added or
/// removed while a bridge runs is therefore picked up by its next start or by a refresh, not at once.
///
/// A member's own entry is what admits a user who has not signed in since joining the group. Windows fixes a token's
/// groups at sign-in, so such a user's processes do not carry the group, but a token always carries its user's SID.
///
/// Without a `hole` group the socket admits SYSTEM and Administrators only, and that is `Ok`. A group that cannot be
/// looked up is an error and the socket is left as it was. If the group's members cannot be read, or the list with
/// them cannot be set, the group's own entry is set alone ([`set_access_list`]) and the error is returned.
#[cfg(target_os = "windows")]
fn apply_socket_permissions(path: &Path) -> std::io::Result<()> {
    let Some(accounts) = GroupAccounts::read()? else {
        warn!("'hole' group not found, IPC restricted to admin-only");
        return set_dacl_from_sddl(path, SDDL_BASE, false);
    };
    set_access_list(path, &accounts.group_sid, &accounts.member_sids)?;
    info!(
        group = %accounts.group_sid,
        members = ?accounts.member_sids,
        "IPC restricted to SYSTEM + Administrators + the hole group and its members"
    );
    accounts.members_unread.map_or(Ok(()), Err)
}

/// The `hole` group and its members as the account database holds them now, as SIDs.
#[cfg(target_os = "windows")]
pub(crate) struct GroupAccounts {
    pub(crate) group_sid: String,
    pub(crate) member_sids: Vec<String>,
    /// Why the members could not be read. `member_sids` is empty then.
    pub(crate) members_unread: Option<std::io::Error>,
}

#[cfg(target_os = "windows")]
impl GroupAccounts {
    /// `None` without a `hole` group. A group that cannot be looked up is an error.
    pub(crate) fn read() -> std::io::Result<Option<Self>> {
        let Some(group_sid) = crate::group::group_sid()? else {
            return Ok(None);
        };
        let (member_sids, members_unread) = match crate::group::member_sids() {
            Ok(sids) => (sids, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        Ok(Some(Self {
            group_sid,
            member_sids,
            members_unread,
        }))
    }
}

/// Sets the access list of the socket at `path` for a group with these members ([`build_sddl`]), or for the group alone
/// if the list with them cannot be set ([`with_members_or_group_alone`]).
#[cfg(target_os = "windows")]
pub(crate) fn set_access_list(path: &Path, group_sid: &str, member_sids: &[String]) -> std::io::Result<()> {
    with_members_or_group_alone(member_sids, |members| {
        set_dacl_from_sddl(path, &build_sddl(group_sid, members), false)
    })
}

/// Has `set` set an access list for the group with these members.
///
/// If that list cannot be set, `set` is called again without the members, and the error says so. An access list
/// holds 64 KB, about 1800 members, and a group with more must not lose the entry that admits the members whose
/// tokens carry it.
#[cfg(target_os = "windows")]
pub(crate) fn with_members_or_group_alone<T>(
    member_sids: &[String],
    set: impl Fn(&[String]) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let with_members = match set(member_sids) {
        Ok(done) => return Ok(done),
        Err(e) if member_sids.is_empty() => return Err(e),
        Err(e) => e,
    };
    let members = member_sids.len();
    Err(std::io::Error::other(match set(&[]) {
        Ok(_) => format!(
            "the access list could not be set with the group's {members} members ({with_members}); the group \
             alone is admitted, so a member who has not signed in since joining is refused"
        ),
        Err(group_alone) => format!(
            "the access list could not be set with the group's {members} members ({with_members}), nor for the \
             group alone ({group_alone})"
        ),
    }))
}

/// Set up IPC access control so that the current interactive user can
/// talk to the bridge once it's running. Idempotent.
///
/// Creates the `hole` group if missing and adds the current interactive user
/// to it. The bridge reads the group when it binds its socket, so this must run
/// before the bridge starts; a bridge already running is told to read it again
/// (`handle_refresh_access`).
///
/// # Testing
///
/// This function is not covered by a unit test. Its idempotence is a
/// property of the primitives it composes: `group::create_group` is
/// idempotent (macOS: verifies post-failure with `group_exists`;
/// Windows: detects error code 1379) and `group::add_user_to_group`
/// is idempotent (macOS: `dseditgroup -o edit -a` is naturally
/// idempotent; Windows: detects error code 1378). It runs end to end in the
/// installer lanes, where the Windows member-access test asserts its effect.
pub fn prepare_ipc_access() -> std::io::Result<()> {
    crate::group::create_group()?;
    let user = crate::group::installing_username()?;
    crate::group::add_user_to_group(&user)?;
    info!(user = %user, group = %crate::group::GROUP_NAME, "prepared IPC access");
    Ok(())
}

/// Check that a string looks like a valid Windows SID (e.g. `S-1-5-21-...`).
///
/// Only allows the pattern `S-` followed by dash-separated decimal numbers. This prevents
/// SDDL injection via crafted strings containing `)` or other SDDL metacharacters.
#[cfg(target_os = "windows")]
pub(crate) fn is_valid_sid_string(s: &str) -> bool {
    s.starts_with("S-") && s.len() > 3 && s[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

/// The socket's access list as SDDL: SYSTEM and Administrators ([`SDDL_BASE`]), then full control for each of the
/// [`admitted_sids`].
#[cfg(target_os = "windows")]
pub(crate) fn build_sddl(group_sid: &str, member_sids: &[String]) -> String {
    let mut sddl = SDDL_BASE.to_owned();
    for sid in admitted_sids(group_sid, member_sids) {
        sddl.push_str(&format!("(A;;GA;;;{sid})"));
    }
    sddl
}

/// The accounts that the access lists of the socket and of the service name for the group: the group and each of its
/// members, in the order given. A string that is not a SID is left out and reported without its text, so nothing passed
/// here can add an entry of its own.
#[cfg(target_os = "windows")]
pub(crate) fn admitted_sids<'a>(group_sid: &'a str, member_sids: &'a [String]) -> Vec<&'a str> {
    let mut sids = Vec::new();
    for sid in std::iter::once(group_sid).chain(member_sids.iter().map(String::as_str)) {
        if is_valid_sid_string(sid) {
            sids.push(sid);
        } else {
            warn!("ignoring malformed SID string in DACL");
        }
    }
    sids
}

/// Set socket file ownership to root:hole and mode 0660 on macOS.
///
/// This is the second phase of socket permission setup. The first phase
/// (`bind_restricted` in `socket.rs`) leaves the socket with mode 0600; one
/// that launchd made has the permissions of the plist. This function then sets ownership to root:hole and widens the mode to 0660. Only
/// the bridge calls it, on its own socket: at each bind, and when a client asks
/// it to refresh ([`handle_refresh_access`]). A socket left root-only is an error, except where there is no `hole` group:
/// then it is set to mode 0600 and that is `Ok`. A group that cannot be looked up is an error and the socket is left as
/// it was.
#[cfg(target_os = "macos")]
fn apply_socket_permissions(path: &Path) -> std::io::Result<()> {
    use std::ffi::CString;

    let path_str = path
        .to_str()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket path is not valid UTF-8"))?;
    let c_path = CString::new(path_str).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid socket path for permissions: {e}"),
        )
    })?;

    let Some(gid) = crate::group::group_gid(crate::group::GROUP_NAME)? else {
        warn!("'hole' group not found, restricting socket to root-only");
        // SAFETY: `c_path` is a valid null-terminated CString. chmod on a valid
        // path is always safe to call.
        if unsafe { libc::chmod(c_path.as_ptr(), 0o600) } != 0 {
            return Err(std::io::Error::other(format!(
                "chmod 0600 failed ({}); the socket may have incorrect permissions",
                std::io::Error::last_os_error()
            )));
        }
        return Ok(());
    };
    info!(gid = gid, "setting socket ownership to root:hole, mode 0660");

    // SAFETY: `c_path` is a valid null-terminated CString for the path argument.
    // `gid` is a valid group ID obtained from `group_gid`. chown/chmod return 0 on
    // success and -1 on failure; we check the return value.
    unsafe {
        if libc::chown(c_path.as_ptr(), 0, gid) != 0 {
            let chown = std::io::Error::last_os_error();
            let left = if libc::chmod(c_path.as_ptr(), 0o600) == 0 {
                "the socket is left root-only".to_owned()
            } else {
                format!(
                    "chmod 0600 failed too ({}); the socket may have incorrect permissions",
                    std::io::Error::last_os_error()
                )
            };
            return Err(std::io::Error::other(format!(
                "chown to root:hole failed ({chown}); {left}"
            )));
        }
        if libc::chmod(c_path.as_ptr(), 0o660) != 0 {
            return Err(std::io::Error::other(format!(
                "chmod 0660 failed ({}); the socket may have incorrect permissions",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

/// Build the cutover marker; extracted so the driver-identity mapping is
/// unit-testable.
fn build_cutover_marker(driver: cosca::identity::ProcessIdRecord) -> hole_common::update_marker::MarkerInfo {
    hole_common::update_marker::MarkerInfo { driver }
}

#[cfg(test)]
#[path = "ipc_tests.rs"]
mod ipc_tests;
