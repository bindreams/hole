// Application state management.

use crate::bridge_client::{BridgeClient, ClientError};
use crate::bridge_state::{BridgeState, NoAnswer, ServiceState};
use hole_common::config::AppConfig;
use hole_common::config_store::ConfigStore;
use hole_common::protocol::{BridgeRequest, BridgeResponse, CoverPresence, StartError, StopError};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tracing::warn;

/// Shared application state managed by Tauri.
pub struct AppState {
    pub config_store: ConfigStore,
    pub config: Mutex<AppConfig>,
    /// Tauri app handle, used by commands that need to emit events
    /// (currently `test_server` → `validation-changed`).
    pub app_handle: tauri::AppHandle,
    pub(crate) link: BridgeLink,
    /// Per-entry test serialization. Acquired for the entire duration of a
    /// `test_server` call so a slower test cannot overwrite a faster newer
    /// one. Different entries do NOT contend.
    test_locks: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Whether the bridge is externally supervised — the GUI was pointed at a
    /// caller-provided socket via `HOLE_BRIDGE_SOCKET` (dev-console / manual dev
    /// run) instead of the platform default. In that mode the GUI does NOT own
    /// the bridge lifecycle: it must not prompt to install the production service
    /// nor elevate, since the elevated helper and the post-install reachability
    /// poll both target the default production socket, not this one.
    bridge_externally_supervised: bool,
}

// Loading (with quarantine, logging, and the recovery dialog data)
// lives in `ConfigStore::load`; main.rs calls it and hands the results here.

impl AppState {
    pub fn new(config_store: ConfigStore, config: AppConfig, app_handle: tauri::AppHandle) -> Self {
        // The self-heal hook captures the AppHandle (BridgeLink has none of
        // its own). `hole::selfheal` resolves in both the lib and bin units.
        let hook_app = app_handle.clone();
        let self_heal: SelfHealHook = std::sync::Arc::new(move |bridge| hole::selfheal::trigger(&hook_app, bridge));
        let (socket_path, externally_supervised) =
            resolve_bridge_socket(std::env::var_os("HOLE_BRIDGE_SOCKET").map(PathBuf::from));
        Self {
            config_store,
            config: Mutex::new(config),
            app_handle,
            link: BridgeLink::new(socket_path, self_heal, service_status_probe(externally_supervised)),
            test_locks: tokio::sync::Mutex::new(HashMap::new()),
            bridge_externally_supervised: externally_supervised,
        }
    }

    /// Fetch (or create on first access) the per-entry async mutex used to
    /// serialize concurrent `test_server` calls on the same entry. The
    /// outer mutex around the HashMap is held only for the lookup; the
    /// inner per-entry mutex is what serializes the test runs.
    pub async fn entry_test_lock(&self, entry_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.test_locks.lock().await;
        locks
            .entry(entry_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub async fn bridge_send(&self, req: BridgeRequest) -> Result<BridgeResponse, ClientError> {
        self.link.send(req).await
    }

    pub async fn bridge_send_oneshot(&self, req: BridgeRequest) -> Result<BridgeResponse, ClientError> {
        self.link.send_oneshot(req).await
    }

    pub fn proxy_snapshot(&self) -> ProxySnapshot {
        self.link.cell().snapshot()
    }

    /// True when the GUI was pointed at a caller-provided bridge socket via
    /// `HOLE_BRIDGE_SOCKET` (dev-console / manual dev run); see the field doc.
    pub fn bridge_is_externally_supervised(&self) -> bool {
        self.bridge_externally_supervised
    }

    pub fn subscribe_proxy_state(&self) -> tokio::sync::watch::Receiver<ProxySnapshot> {
        self.link.cell().subscribe()
    }
}

/// Resolve the bridge socket path and whether it was externally provided.
/// `override_path` is the `HOLE_BRIDGE_SOCKET` value (read once at `AppState`
/// construction; the env var is process-global and skuld tests share a process,
/// so this takes the value as a parameter to stay purely testable). A non-empty
/// value ⇒ externally supervised (dev-console / manual dev run); absent or empty
/// ⇒ the platform default production socket (an empty `HOLE_BRIDGE_SOCKET=` is
/// malformed and conventionally means unset — never an external "" socket).
fn resolve_bridge_socket(override_path: Option<PathBuf>) -> (PathBuf, bool) {
    match override_path.filter(|path| !path.as_os_str().is_empty()) {
        Some(path) => (path, true),
        None => (hole_common::protocol::default_bridge_socket_path(), false),
    }
}

/// The service-manager probe for a bridge that did not answer. An externally supervised bridge is no service, so
/// the production service is not asked about it.
fn service_status_probe(externally_supervised: bool) -> ServiceStatusProbe {
    if externally_supervised {
        return std::sync::Arc::new(|| ServiceState::Unmanaged);
    }
    std::sync::Arc::new(|| ServiceState::of(crate::setup::bridge_install_status()))
}

// BridgeLink ==========================================================================================================

/// Asks the service manager for the bridge service's state when the bridge did not answer. Injected so tests state
/// the answer instead of reading this machine's service.
pub type ServiceStatusProbe = std::sync::Arc<dyn Fn() -> ServiceState + Send + Sync>;

/// Fired (off the reactor) whenever a bridge exchange reveals a version
/// mismatch, to drive the GUI self-heal. Injected so `BridgeLink` stays
/// testable and holds no `AppHandle` of its own.
pub type SelfHealHook = std::sync::Arc<dyn Fn(Option<String>) + Send + Sync>;

/// The path-free failure reason surfaced when a Windows update cutover wedges —
/// its driver died mid-swap with the marker still present — and, on every
/// platform, when [a marker whose driver cannot be identified] is present and an
/// exchange shows the proxy not running (the bridge unreachable, or reporting
/// it stopped). GUI-set (not a bridge death reason), so it flows through
/// `map_status_response` unchanged and cannot leak PII.
///
/// [a marker whose driver cannot be identified]: hole_common::update_marker::Marker::Unreadable
pub(crate) const UPDATE_FAILED: &str = "The update didn't finish and the connection was lost.";

/// Resolves the cutover DRIVER's liveness from its restored identity. Injected so
/// `BridgeLink` stays testable and the masking decision stays `#[cfg]`-free.
pub type DriverLiveness = std::sync::Arc<dyn Fn(cosca::identity::ProcessId) -> cosca::identity::Liveness + Send + Sync>;

/// Windows: the driver is alive iff its identity names a running process; an
/// ambiguous probe is `Unknown`, never confirmed-dead.
///
/// **Off Windows this stays unassessed, deliberately.** cosca's probe works on
/// all three platforms, so dropping the `cfg` is tempting — do not. On macOS the
/// cutover driver IS the bridge process, which SIGTERMs itself mid-cutover, so a
/// working probe would raise UPDATE_FAILED on every healthy macOS update.
fn production_driver_liveness() -> DriverLiveness {
    #[cfg(target_os = "windows")]
    {
        std::sync::Arc::new(|id: cosca::identity::ProcessId| id.is_alive())
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::sync::Arc::new(|_id| cosca::identity::Liveness::Unknown)
    }
}

/// The GUI's bridge channel plus the runtime-state cell it feeds.
///
/// All pooled requests flow through `send`, which commits what the exchange showed ([`observe`]) before releasing
/// the client lock, so commits follow the order the bridge processed the exchanges. There are two exceptions:
///
/// - An [`unblock`](Self::unblock) cannot wait for that lock. The Status sent after it settles the order.
/// - For a bridge that could not be reached, the service manager is asked after the lock is released, and the answer is
///   committed only if no later exchange has sighted the bridge meanwhile.
pub struct BridgeLink {
    socket_path: PathBuf,
    /// SERVICE log dir where the privileged bridge writes the update-in-progress
    /// marker. Cached at construction; overridable for tests (skuld shares a
    /// process, so per-test markers must not collide on the real system dir).
    service_log_dir: PathBuf,
    client: tokio::sync::Mutex<Option<BridgeClient>>,
    cell: ProxyStateCell,
    self_heal: SelfHealHook,
    /// Resolves the cutover driver's liveness. Production self-wires
    /// `production_driver_liveness`; tests inject a stub.
    driver_liveness: DriverLiveness,
    service_status: ServiceStatusProbe,
    /// How many exchanges have been later sightings of the bridge ([`record`](Self::record)); held while one
    /// commits.
    exchanges: std::sync::Mutex<u64>,
    /// Never held across an exchange.
    asks: std::sync::Mutex<Asks>,
}

/// What the person has asked for. One lock covers both fields: a request is let out and noted in one step, so an
/// Unblock is either counted before that, and holds the request back, or counted after it, and names the request.
#[derive(Debug, Default)]
struct Asks {
    /// How many Unblocks they have asked for ([`BridgeLink::ask_unblock`]).
    unblocks: u64,
    /// The [ids](BridgeRequest::supersedable_id) of the requests that were let out and that the bridge may still have
    /// to read.
    unanswered: std::collections::BTreeSet<String>,
}

/// When the person asked for something, counted in the Unblocks they had asked for by then.
#[derive(Debug, Clone, Copy)]
pub struct AskedAt(u64);

/// An Unblock that has been counted, for [`BridgeLink::unblock`] to send.
#[derive(Debug)]
#[must_use = "it is counted and not sent yet"]
pub struct AskedUnblock {
    /// See [`UnblockRequest::supersedes`](hole_common::protocol::UnblockRequest::supersedes).
    pub(crate) supersedes: Vec<String>,
}

/// A tracked exchange that could not reach the bridge, waiting for the service manager's answer.
#[derive(Debug)]
#[must_use = "finish it once the client lock is released"]
struct Unreached {
    /// The exchange's number in [`BridgeLink::exchanges`].
    exchange: u64,
    decision: CutoverDecision,
}

impl BridgeLink {
    pub fn new(socket_path: PathBuf, self_heal: SelfHealHook, service_status: ServiceStatusProbe) -> Self {
        Self::with_service_log_dir(
            socket_path,
            hole_common::update_marker::service_log_dir(),
            self_heal,
            service_status,
        )
    }

    /// Construct with an explicit service log dir (tests inject a temp dir so
    /// per-test markers don't collide across the shared skuld process).
    pub fn with_service_log_dir(
        socket_path: PathBuf,
        service_log_dir: PathBuf,
        self_heal: SelfHealHook,
        service_status: ServiceStatusProbe,
    ) -> Self {
        Self::with_service_log_dir_and_liveness(
            socket_path,
            service_log_dir,
            self_heal,
            production_driver_liveness(),
            service_status,
        )
    }

    /// Construct with an explicit service log dir AND driver-liveness resolver.
    /// Tests inject a stub liveness so the mask/unmask/failure arms are driven
    /// without a real process to probe.
    pub fn with_service_log_dir_and_liveness(
        socket_path: PathBuf,
        service_log_dir: PathBuf,
        self_heal: SelfHealHook,
        driver_liveness: DriverLiveness,
        service_status: ServiceStatusProbe,
    ) -> Self {
        Self {
            socket_path,
            service_log_dir,
            client: tokio::sync::Mutex::new(None),
            cell: ProxyStateCell::new(),
            self_heal,
            driver_liveness,
            service_status,
            exchanges: std::sync::Mutex::new(0),
            asks: std::sync::Mutex::default(),
        }
    }

    /// Take this where the person asks, before anything is awaited or spawned: an Unblock asked for later supersedes
    /// the request ([`send_asked`](Self::send_asked)).
    pub fn asked_now(&self) -> AskedAt {
        AskedAt(self.asks().unblocks)
    }

    /// Count an Unblock and list what it supersedes, where the person asks for it as with
    /// [`asked_now`](Self::asked_now).
    pub fn ask_unblock(&self) -> AskedUnblock {
        let mut asks = self.asks();
        asks.unblocks += 1;
        AskedUnblock {
            supersedes: asks.unanswered.iter().cloned().collect(),
        }
    }

    /// Whether `req`, asked for at `asked`, must not be sent any more.
    pub fn superseded(&self, req: &BridgeRequest, asked: AskedAt) -> bool {
        req.supersedable_id().is_some() && self.asks().unblocks != asked.0
    }

    /// Let `req`, asked for at `asked`, out of the app: from here an Unblock names it. Fails with
    /// [`ClientError::Superseded`] if one was asked for already. [`settle`](Self::settle) ends it.
    pub fn let_out(&self, req: &BridgeRequest, asked: AskedAt) -> Result<(), ClientError> {
        let Some(id) = req.supersedable_id() else {
            return Ok(());
        };
        let mut asks = self.asks();
        if asks.unblocks != asked.0 {
            return Err(ClientError::Superseded);
        }
        asks.unanswered.insert(id.to_owned());
        Ok(())
    }

    /// `req` was [let out](Self::let_out) and has ended. Where it `may_still_arrive` at the bridge, an Unblock goes on
    /// naming it.
    pub fn settle(&self, req: &BridgeRequest, may_still_arrive: bool) {
        if let Some(id) = req.supersedable_id().filter(|_| !may_still_arrive) {
            self.asks().unanswered.remove(id);
        }
    }

    fn asks(&self) -> std::sync::MutexGuard<'_, Asks> {
        self.asks.lock().expect("nothing panics under it")
    }

    pub fn cell(&self) -> &ProxyStateCell {
        &self.cell
    }

    /// Read the cutover marker and (if present) resolve its driver's liveness,
    /// fresh per exchange so the masking window opens and closes with the marker.
    fn cutover_state(&self) -> (hole_common::update_marker::Marker, cosca::identity::Liveness) {
        let marker = hole_common::update_marker::read(&self.service_log_dir);
        // Only `Present` has a driver to name; every other marker state has no
        // identity to resolve.
        let driver = match &marker {
            hole_common::update_marker::Marker::Present(id) => (self.driver_liveness)(*id),
            _ => cosca::identity::Liveness::Unknown,
        };
        (marker, driver)
    }

    /// Commit what a resolved observation says, under the cutover decision. On a wedged cutover (`UnmaskFailed` + not
    /// running) surface `UPDATE_FAILED`, but only if the marker FILE is still present at commit: a swept marker means
    /// the successor won (a completed cutover), so pass through. Any other resolved observation retracts a stale
    /// `UPDATE_FAILED`. `status` is what a Status answer carried: its error and lockdown fields.
    fn commit_resolved(
        &self,
        decision: CutoverDecision,
        resolved: Resolved,
        status: Option<(Option<String>, (bool, CoverReport, bool))>,
    ) {
        let lockdown = status.as_ref().map(|(_, lockdown)| *lockdown);
        if let (Resolved::Stopped(stopped), CutoverDecision::UnmaskFailed) = (resolved, decision) {
            // "Successor won" ⇒ the marker is gone. Presence, not a parse: the
            // wedge test is "did a cutover complete", which is the claim's
            // existence, not a schema this build can read.
            if hole_common::update_marker::is_present(&self.service_log_dir) {
                // Carry any lockdown fields the triggering Status revealed so a
                // reachable running:false wedge does not drop a fresh lockdown edge.
                self.cell.commit_update_failed(UPDATE_FAILED, stopped, lockdown);
                return;
            }
            tracing::debug!("cutover marker file gone before commit; treating as a completed cutover");
        }
        // A resolved observation retracts any stale wedge failure.
        self.cell.clear_update_failed(UPDATE_FAILED);
        let running = match resolved {
            Resolved::Running => true,
            Resolved::Stopped(Stopped::Answered) => false,
            Resolved::Stopped(Stopped::Disconnected) => return self.cell.commit_disconnected(),
            Resolved::Stopped(Stopped::Unreachable(service)) => return self.cell.commit_unanswered(service),
        };
        match status {
            Some((error, (le, cover, blk))) => self.cell.commit_status(running, error, le, cover, blk),
            None => self.cell.commit(running),
        }
    }

    /// Under the client lock, except in [`send_oneshot`](Self::send_oneshot): count the exchange and commit what it showed about the bridge ([`observe`]) under the
    /// cutover decision taken before it was sent. A refusal commits only the no-access state. A bridge that could not
    /// be reached is returned, for [`finish_unreached`](Self::finish_unreached) once the lock is released.
    fn record(
        &self,
        kind: ReqKind,
        decision: CutoverDecision,
        result: &Result<BridgeResponse, ClientError>,
    ) -> Option<Unreached> {
        let mut exchanges = self.exchanges.lock().expect("no commit panics");
        let masked = matches!(decision, CutoverDecision::Mask);
        let observation = observe(kind, result, masked);
        // A later sighting for `finish_unreached`: the bridge answered, the exchange showed something, or an update
        // was under way. A failed exchange that shows nothing agrees with the pending answer.
        let reached = result.as_ref().map_or_else(ClientError::reached_bridge, |_| true);
        if reached || masked || observation.is_some() {
            *exchanges += 1;
        }
        let resolved = match observation? {
            Observation::Answered { running: true } => Resolved::Running,
            Observation::Answered { running: false } => Resolved::Stopped(Stopped::Answered),
            Observation::Disconnected => Resolved::Stopped(Stopped::Disconnected),
            // A refusal says nothing about the tunnel: no wedge, and the bridge's last report stands.
            Observation::Refused => {
                self.cell.commit_refused();
                return None;
            }
            // It says nothing about the tunnel either.
            Observation::Unblocked => {
                self.cell.commit_unblocked();
                return None;
            }
            Observation::Unreachable => {
                return Some(Unreached {
                    exchange: *exchanges,
                    decision,
                })
            }
        };
        let status = observed_lockdown(result).map(|lockdown| (observed_error(result), lockdown));
        self.commit_resolved(decision, resolved, status);
        None
    }

    /// Name a bridge that could not be reached by asking the service manager, on a blocking thread (the probe
    /// spawns processes and waits on them), and commit the answer unless a later exchange has sighted the bridge meanwhile:
    /// that one saw the bridge more recently.
    async fn finish_unreached(&self, unreached: Unreached) {
        let probe = self.service_status.clone();
        let service = match tokio::task::spawn_blocking(move || probe()).await {
            Ok(service) => service,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            // The runtime is shutting down: nobody is left to show the answer to.
            Err(e) => {
                tracing::debug!(
                    error = &e as &dyn std::error::Error,
                    "the service-manager probe was cancelled"
                );
                return;
            }
        };
        let exchanges = self.exchanges.lock().expect("no commit panics");
        if *exchanges != unreached.exchange {
            return;
        }
        self.commit_resolved(
            unreached.decision,
            Resolved::Stopped(Stopped::Unreachable(service)),
            None,
        );
    }

    /// Commit the bridge's `answer` to the Stop of an elevated run of Hole, as this link's own would be. Takes
    /// the client lock, so an exchange that came before it cannot commit after it.
    pub async fn stop_answered_to_elevated_run(&self, answer: BridgeResponse) {
        let _client = self.client.lock().await;
        let (marker, driver) = self.cutover_state();
        let unreached = self.record(ReqKind::Stop, cutover_decision(&marker, driver), &Ok(answer));
        debug_assert!(unreached.is_none(), "an answer comes from a bridge that was reached");
    }

    /// Drive the self-heal hook if the exchange revealed a version mismatch.
    /// Covers every send path (pooled, oneshot, reload) since all funnel here.
    fn note_mismatch(&self, result: &Result<BridgeResponse, ClientError>) {
        if let Err(ClientError::VersionMismatch { bridge }) = result {
            (self.self_heal)(bridge.clone());
        }
    }

    /// Send a request to the bridge, lazily connecting on first use.
    /// On connection failure, clears the cached client so the next call
    /// reconnects.
    ///
    /// Not for a request an Unblock supersedes: [`send_asked`](Self::send_asked) sends that.
    pub async fn send(&self, req: BridgeRequest) -> Result<BridgeResponse, ClientError> {
        debug_assert!(req.supersedable_id().is_none(), "send_asked sends it");
        self.exchange(req, None).await
    }

    /// [`send`](Self::send) a request the person made at `asked`. One that an Unblock
    /// [supersedes](BridgeRequest::supersedable_id) is not sent if an Unblock was asked for since: it may have waited for
    /// the client all that time, and the bridge would undo the Unblock. Then this fails with
    /// [`ClientError::Superseded`]. An Unblock asked for later names the request, for the bridge to refuse.
    pub async fn send_asked(&self, req: BridgeRequest, asked: AskedAt) -> Result<BridgeResponse, ClientError> {
        self.exchange(req, Some(asked)).await
    }

    async fn exchange(&self, req: BridgeRequest, asked: Option<AskedAt>) -> Result<BridgeResponse, ClientError> {
        let kind = ReqKind::of(&req);
        let (result, unreached) = {
            let mut guard = self.client.lock().await;
            let (marker, driver) = self.cutover_state();
            let decision = cutover_decision(&marker, driver);
            let result = match asked {
                Some(asked) => self.send_out(&mut guard, req, asked).await,
                None => self.send_locked(&mut guard, req, None).await,
            };
            let unreached = self.record(kind, decision, &result);
            (result, unreached)
        };
        if let Some(unreached) = unreached {
            self.finish_unreached(unreached).await;
        }
        self.note_mismatch(&result);
        result
    }

    async fn send_out(
        &self,
        guard: &mut Option<BridgeClient>,
        req: BridgeRequest,
        asked: AskedAt,
    ) -> Result<BridgeResponse, ClientError> {
        self.let_out(&req, asked)?;
        let result = self.send_locked(guard, req.clone(), Some(asked)).await;
        self.settle(&req, result.as_ref().is_err_and(ClientError::may_still_arrive));
        result
    }

    /// The transport body, operating on the already-held client guard so
    /// every exit path stays inside the lock until the caller has
    /// committed its observation.
    ///
    /// A pooled connection the bridge closed while it sat idle (a restart) proves nothing about the bridge: a request
    /// it was never written to goes once over a fresh connection instead, and so does one written to it that got no
    /// answer, if [`ReqKind::resent_after_no_answer`]. So a [`ClientError::Closed`] this returns is from a connection
    /// opened for this exchange.
    ///
    /// The caller has [let the request out](Self::let_out). Whether an Unblock since `asked` supersedes it is read again
    /// once a new connection is open: the bridge behind it may have been started after the Unblock, and know nothing of it.
    async fn send_locked(
        &self,
        guard: &mut Option<BridgeClient>,
        req: BridgeRequest,
        asked: Option<AskedAt>,
    ) -> Result<BridgeResponse, ClientError> {
        if let Some(pooled) = guard.as_mut() {
            match pooled.send(req.clone()).await {
                Err(ClientError::Closed(e)) => {
                    tracing::debug!(
                        error = &e as &dyn std::error::Error,
                        "pooled bridge connection had closed"
                    );
                    *guard = None;
                }
                Err(ClientError::Transport(e)) if ReqKind::of(&req).resent_after_no_answer() => {
                    tracing::debug!(
                        error = &e as &dyn std::error::Error,
                        "pooled bridge connection closed without an answer; sending again on a fresh one"
                    );
                    *guard = None;
                }
                result => return Self::keep_or_drop(guard, result),
            }
        }
        let client = match BridgeClient::connect(&self.socket_path).await {
            Ok(client) => guard.insert(client),
            Err(e) => {
                warn!(error = &e as &dyn std::error::Error, "failed to connect to bridge");
                return Err(e);
            }
        };
        if asked.is_some_and(|asked| self.superseded(&req, asked)) {
            return Err(ClientError::Superseded);
        }
        let result = client.send(req).await;
        Self::keep_or_drop(guard, result)
    }

    /// Keep the pooled client after `result`, or drop it so the next exchange reconnects.
    fn keep_or_drop(
        guard: &mut Option<BridgeClient>,
        result: Result<BridgeResponse, ClientError>,
    ) -> Result<BridgeResponse, ClientError> {
        match result {
            Ok(resp) => Ok(resp),
            // A version mismatch is not a broken connection — keep the pooled
            // client (reconnecting cannot fix a version skew). `ClientError`
            // is not `Clone`, so bind-and-move the error out of the match.
            Err(e @ ClientError::VersionMismatch { .. }) => Err(e),
            Err(e) => {
                // Connection broken — clear so next call reconnects
                warn!(
                    error = &e as &dyn std::error::Error,
                    "bridge communication error, will reconnect"
                );
                *guard = None;
                Err(e)
            }
        }
    }

    /// Send a request over a fresh, single-use bridge connection that
    /// bypasses the pooled client. This exists specifically so
    /// `BridgeRequest::Cancel` and [`unblock`](Self::unblock) can race an in-flight request on the main
    /// connection: `send` holds the client lock for the entire duration of
    /// each request, which would otherwise block them until that request
    /// finishes, if it ever does.
    ///
    /// Not for Status, Start or Stop: what they show is committed in the order of the client lock, which this does
    /// not take. A Cancel commits nothing: the raced Start's own outcome carries the truth.
    ///
    /// Use sparingly — the pooled client is the right choice for normal
    /// request traffic.
    pub async fn send_oneshot(&self, req: BridgeRequest) -> Result<BridgeResponse, ClientError> {
        let kind = ReqKind::of(&req);
        let mut client = BridgeClient::connect(&self.socket_path).await?;
        let (marker, driver) = self.cutover_state();
        let decision = cutover_decision(&marker, driver);
        let result = client.send(req).await;
        let unreached = self.record(kind, decision, &result);
        debug_assert!(unreached.is_none(), "{kind:?} must go through the shared client");
        self.note_mismatch(&result);
        result
    }

    /// Send an Unblock on a connection of its own: it is the way out when another request is never answered.
    pub async fn unblock(&self, asked: AskedUnblock) -> Result<BridgeResponse, ClientError> {
        let AskedUnblock { supersedes } = asked;
        self.send_oneshot(BridgeRequest::Unblock { supersedes }).await
    }

    /// Send Reload iff the proxy is running, decided at the linearization
    /// point: Status and Reload ride ONE client-lock acquisition, so the
    /// check cannot go stale against a concurrent Start/Stop (they queue
    /// behind this lock). The check is load-bearing: bridge-side `reload`
    /// on a stopped proxy STARTS it, so an unguarded Reload queued behind
    /// a failed Start would resurrect the tunnel.
    ///
    /// Returns Ok(false) when skipped (the bridge said the proxy is not running, or nothing listens), Ok(true) on a
    /// successful reload, and Err for every other Status outcome ([`reload_gate`]).
    pub async fn reload_if_running(&self, config: hole_common::protocol::ProxyConfig) -> Result<bool, String> {
        let mut guard = self.client.lock().await;
        let (marker, driver) = self.cutover_state();
        let decision = cutover_decision(&marker, driver);
        let status = self.send_locked(&mut guard, BridgeRequest::Status, None).await;
        self.note_mismatch(&status);
        let unreached = self.record(ReqKind::Status, decision, &status);
        let outcome = match reload_gate(&status) {
            ReloadGate::Send => {
                let reload = self
                    .send_locked(&mut guard, BridgeRequest::Reload { config }, None)
                    .await;
                self.note_mismatch(&reload);
                match reload {
                    Ok(BridgeResponse::Ack) => Ok(true),
                    Ok(BridgeResponse::Error { message }) => Err(message),
                    Ok(_) => Err("unexpected response from bridge".into()),
                    Err(e) => Err(e.to_string()),
                }
            }
            ReloadGate::NotRunning => Ok(false), // Changes apply on next start.
            ReloadGate::Fail(message) => Err(message),
        };
        drop(guard);
        if let Some(unreached) = unreached {
            self.finish_unreached(unreached).await;
        }
        outcome
    }
}

/// What a Status exchange allows [`BridgeLink::reload_if_running`] to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReloadGate {
    /// The proxy runs: send the Reload.
    Send,
    /// No proxy runs: skip the Reload (bridge-side it would start one).
    NotRunning,
    /// The exchange does not say whether the proxy runs; the rules cannot be applied.
    Fail(String),
}

/// The bridge's own `running: false` and a failed connect (`Connection`) skip a reload; every other outcome fails it,
/// so the caller reports that the rules were not applied. A failed connect is not proof that no proxy runs: a busy
/// bridge, or one its service manager restarts with its persisted filters, keeps the old rules.
pub(crate) fn reload_gate(status: &Result<BridgeResponse, ClientError>) -> ReloadGate {
    use BridgeResponse as R;
    use ClientError as E;
    let unexpected = || ReloadGate::Fail("unexpected response from bridge".into());
    let failed = |e: &ClientError| ReloadGate::Fail(e.to_string());
    match status {
        Ok(R::Status { running: true, .. }) => ReloadGate::Send,
        Ok(R::Status { running: false, .. }) => ReloadGate::NotRunning,
        Ok(R::Error { message }) => ReloadGate::Fail(message.clone()),
        Ok(R::Ack) => unexpected(),
        Ok(R::StartFailed(_)) => unexpected(),
        Ok(R::StopFailed(_)) => unexpected(),
        Ok(R::Metrics { .. }) => unexpected(),
        Ok(R::Diagnostics { .. }) => unexpected(),
        Ok(R::TestServerResult { .. }) => unexpected(),
        Ok(R::Settings(_)) => unexpected(),
        Err(E::Connection(_)) => ReloadGate::NotRunning,
        Err(e @ E::Closed(_)) => failed(e),
        Err(e @ E::PermissionDenied) => failed(e),
        Err(e @ E::NotSent(_)) => failed(e),
        Err(e @ E::Transport(_)) => failed(e),
        Err(e @ E::UnusableReply(_)) => failed(e),
        Err(e @ E::VersionMismatch { .. }) => failed(e),
        Err(e @ E::ConsentRequired { .. }) => failed(e),
        Err(e @ E::CutoverInProgress { .. }) => failed(e),
        Err(e @ E::PayloadVerificationFailed { .. }) => failed(e),
        Err(e @ E::UpdateRefused(_)) => failed(e),
        Err(e @ E::InvalidUpdateDestination { .. }) => failed(e),
        Err(e @ E::ConcurrentStart) => failed(e),
        Err(e @ E::ChangeRejected { .. }) => failed(e),
        Err(e @ E::Superseded) => failed(e),
        Err(e @ E::Withdrawn) => failed(e),
    }
}

// Proxy runtime state =================================================================================================

/// A versioned observation of the proxy's runtime state. `seq` increases
/// only when `bridge` changes; consumers (tray watcher, webview) discard
/// observations whose seq is not newer than the last applied, which makes
/// application monotone across the unordered event/poll channels.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(into = "ProxySnapshotWire")]
pub struct ProxySnapshot {
    pub seq: u64,
    /// What the last tracked exchange showed about the bridge, and so whether the proxy runs.
    pub bridge: BridgeState,
    /// Reason for the most recent running transition, when the bridge reported
    /// one. Carried on BOTH the poll and the `proxy-state-changed` event
    /// so whichever channel wins the death-seq race surfaces the same string.
    /// Only ever a path-free sentinel or `None`: the bridge's out-of-band-death
    /// reason (set by `commit_status`; cleared by `commit`) OR the GUI-set
    /// `UPDATE_FAILED` for a wedged update cutover (set by `commit_update_failed`;
    /// cleared by `clear_update_failed`). A toast of this value cannot leak PII —
    /// see `commands::map_status_response`.
    pub error: Option<String>,
    /// Standing kill-switch intent, from the bridge's StatusResponse.
    pub lockdown_enabled: bool,
    pub cover: CoverReport,
    /// Whether a covered start (auto-connect) failed and left the host
    /// fail-closed (blocked, not leaked) while not running — a distinct blocked
    /// state (Retry / Disconnect), never silent Disconnected.
    pub blocked_until_connected: bool,
}

impl ProxySnapshot {
    pub fn running(&self) -> bool {
        self.bridge.running()
    }

    /// The block on the network, as of the bridge's last report.
    pub fn block(&self) -> HostBlock {
        if self.blocked_until_connected {
            HostBlock::ConnectFailed
        } else if self.cover.may_block() {
            HostBlock::KillSwitch
        } else {
            HostBlock::Open
        }
    }
}

/// What the bridge reports about its covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverReport {
    /// The standing kill-switch cover, as measured. `Absent` with Lockdown on is a tray warning state, never silent
    /// green.
    pub standing: CoverPresence,
    /// The bridge could not confirm the release of a cover that `standing` does not measure.
    pub release_unconfirmed: bool,
}

impl CoverReport {
    pub const NONE: Self = Self {
        standing: CoverPresence::Absent,
        release_unconfirmed: false,
    };

    /// Whether a cover may block the network. One that could not be ruled out counts.
    pub fn may_block(self) -> bool {
        self.standing.is_present() || self.release_unconfirmed
    }

    /// The report a confirmed Disconnect leaves until the next Status. No release is left unconfirmed: a success rules
    /// that out.
    pub fn after_disconnect(self) -> Self {
        Self {
            standing: self.standing.after_disconnect(),
            release_unconfirmed: false,
        }
    }
}

/// Whether Hole blocks the network, and what for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostBlock {
    Open,
    /// A covered start failed, and the bridge holds its block until a connect succeeds.
    ConnectFailed,
    /// The kill switch blocks. A block that could not be ruled out counts.
    KillSwitch,
}

impl HostBlock {
    pub fn in_force(self) -> bool {
        match self {
            Self::Open => false,
            Self::ConnectFailed => true,
            Self::KillSwitch => true,
        }
    }
}

/// The snapshot as the webview reads it (`proxy-state-changed`): `bridge` flattened to `running` and
/// `bridge_notice`, the text naming a bridge that did not answer.
#[derive(serde::Serialize)]
struct ProxySnapshotWire {
    seq: u64,
    running: bool,
    bridge_notice: Option<&'static str>,
    error: Option<String>,
    lockdown_enabled: bool,
    cover_presence: CoverPresence,
    blocked_until_connected: bool,
    block_in_force: bool,
}

impl From<ProxySnapshot> for ProxySnapshotWire {
    fn from(snap: ProxySnapshot) -> Self {
        Self {
            block_in_force: snap.block().in_force(),
            seq: snap.seq,
            running: snap.bridge.running(),
            bridge_notice: snap.bridge.notice(),
            error: snap.error,
            lockdown_enabled: snap.lockdown_enabled,
            cover_presence: snap.cover.standing,
            blocked_until_connected: snap.blocked_until_connected,
        }
    }
}

/// Single owner of the GUI's view of "is the proxy running".
pub struct ProxyStateCell {
    tx: tokio::sync::watch::Sender<ProxySnapshot>,
}

impl Default for ProxyStateCell {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyStateCell {
    pub fn new() -> Self {
        let (tx, _) = tokio::sync::watch::channel(ProxySnapshot {
            seq: 0,
            bridge: BridgeState::Answered { running: false },
            error: None,
            lockdown_enabled: false,
            cover: CoverReport::NONE,
            blocked_until_connected: false,
        });
        Self { tx }
    }

    /// Commit an observed running state. Bumps `seq` (and wakes watchers) only when
    /// something changes. Preserves the lockdown fields (the non-Status paths that
    /// call this only know `running`); clears `error` on a running edge (user-initiated,
    /// no death reason) and keeps it otherwise, so a death still reaches a watcher that
    /// wakes after a later commit; and clears `blocked_until_connected`. The
    /// callers are settled non-Status answers (Start/Cancel) — the bridge has
    /// dropped the transient cover — so one that leaves `running` as it was
    /// must still clear the flag and repaint, not
    /// short-circuit and leave the tray showing "Blocked".
    pub fn commit(&self, running: bool) {
        self.commit_bridge(BridgeState::Answered { running }, std::convert::identity);
    }

    /// Commit a confirmed Disconnect, as [`commit`](Self::commit) commits a stopped proxy, with the cover report
    /// [`after_disconnect`](CoverReport::after_disconnect).
    pub fn commit_disconnected(&self) {
        self.commit_bridge(BridgeState::Answered { running: false }, CoverReport::after_disconnect);
    }

    /// Commit a confirmed Unblock: Lockdown is off, and the cover report is
    /// [`after_disconnect`](CoverReport::after_disconnect), since both release every cover. The tunnel is as it was.
    pub fn commit_unblocked(&self) {
        self.tx.send_if_modified(|snap| {
            let cover = snap.cover.after_disconnect();
            if !snap.lockdown_enabled && snap.cover == cover && !snap.blocked_until_connected {
                return false;
            }
            snap.seq += 1;
            snap.lockdown_enabled = false;
            snap.cover = cover;
            snap.blocked_until_connected = false;
            true
        });
    }

    /// Commit a bridge that could not be reached, as [`commit`](Self::commit) commits a running state.
    pub fn commit_unanswered(&self, service: ServiceState) {
        self.commit_bridge(
            BridgeState::Unanswered(NoAnswer::Unreachable(service)),
            std::convert::identity,
        );
    }

    /// Commit a refused connection. It says nothing about the tunnel or the host, so the bridge's last report
    /// (`error`, the lockdown fields, `blocked_until_connected`) stays.
    pub fn commit_refused(&self) {
        let bridge = BridgeState::Unanswered(NoAnswer::NoAccess);
        self.tx.send_if_modified(|snap| {
            if snap.bridge == bridge {
                return false;
            }
            snap.seq += 1;
            snap.bridge = bridge;
            true
        });
    }

    /// `cover` makes the new report from the last one: [`identity`](std::convert::identity) where the exchange does not
    /// tell it.
    fn commit_bridge(&self, bridge: BridgeState, cover: fn(CoverReport) -> CoverReport) {
        self.tx.send_if_modified(|snap| {
            let cover = cover(snap.cover);
            if snap.bridge == bridge && !snap.blocked_until_connected && snap.cover == cover {
                return false;
            }
            *snap = ProxySnapshot {
                seq: snap.seq + 1,
                bridge,
                error: if snap.bridge.running() == bridge.running() {
                    snap.error.take()
                } else {
                    None
                },
                lockdown_enabled: snap.lockdown_enabled,
                cover,
                blocked_until_connected: false,
            };
            true
        });
    }

    /// Commit a full Status observation (running + error + lockdown). Bumps
    /// `seq` (waking watchers) when `running` or a lockdown field changes. Used
    /// by the `Status` arm so all commit atomically under the one client lock.
    /// `error` rides the same write — it is meaningful only alongside a running
    /// edge (a death), so it is not part of the change check.
    pub fn commit_status(
        &self,
        running: bool,
        error: Option<String>,
        lockdown_enabled: bool,
        cover: CoverReport,
        blocked_until_connected: bool,
    ) {
        let bridge = BridgeState::Answered { running };
        self.tx.send_if_modified(|snap| {
            if snap.bridge == bridge
                && snap.lockdown_enabled == lockdown_enabled
                && snap.cover == cover
                && snap.blocked_until_connected == blocked_until_connected
            {
                return false;
            }
            *snap = ProxySnapshot {
                seq: snap.seq + 1,
                bridge,
                error,
                lockdown_enabled,
                cover,
                blocked_until_connected,
            };
            true
        });
    }

    /// `lockdown` is `Some((enabled, cover, blocked))` when the
    /// triggering Status carried fresh values (apply them) and `None`
    /// otherwise (what `stopped` tells, else preserve prior). Idempotent — bumps `seq` only when
    /// the bridge state, error, or one of those values actually changes.
    pub fn commit_update_failed(
        &self,
        reason: &'static str,
        stopped: Stopped,
        lockdown: Option<(bool, CoverReport, bool)>,
    ) {
        let bridge = stopped.state();
        self.tx.send_if_modified(|snap| {
            let (le, cover, blk) = lockdown.unwrap_or(match stopped {
                Stopped::Disconnected => (snap.lockdown_enabled, snap.cover.after_disconnect(), false),
                Stopped::Answered => (snap.lockdown_enabled, snap.cover, snap.blocked_until_connected),
                Stopped::Unreachable(_) => (snap.lockdown_enabled, snap.cover, snap.blocked_until_connected),
            });
            if snap.bridge == bridge
                && snap.error.as_deref() == Some(reason)
                && snap.lockdown_enabled == le
                && snap.cover == cover
                && snap.blocked_until_connected == blk
            {
                return false;
            }
            *snap = ProxySnapshot {
                seq: snap.seq + 1,
                bridge,
                error: Some(reason.to_string()),
                lockdown_enabled: le,
                cover,
                blocked_until_connected: blk,
            };
            true
        });
    }

    /// Clear the sticky wedge reason from the backend snapshot once the cutover
    /// resolves, even if `running` is unchanged, so subsequent `get_proxy_status`
    /// polls no longer carry the stale error. The toast itself is transient (fired
    /// once on the true→false death edge and faded); this is snapshot hygiene, not
    /// a toast-dismiss. `commit`/`commit_status` don't key change-detection on
    /// `error`, so this dedicated clear is what retracts it.
    pub fn clear_update_failed(&self, reason: &'static str) {
        self.tx.send_if_modified(|snap| {
            if snap.error.as_deref() != Some(reason) {
                return false;
            }
            snap.seq += 1;
            snap.error = None;
            true
        });
    }

    pub fn snapshot(&self) -> ProxySnapshot {
        self.tx.borrow().clone()
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<ProxySnapshot> {
        self.tx.subscribe()
    }
}

// Cutover masking decision ============================================================================================

/// What the GUI should do with an exchange's observation while a cutover marker
/// is (or is not) present, given the cutover DRIVER's liveness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutoverDecision {
    /// No cutover in flight (or it resolved) — commit the observation as usual.
    PassThrough,
    /// A cutover is in flight and the driver is alive (or unassessed) — hold the
    /// last snapshot so the restart gap is not a surprise Disconnected.
    Mask,
    /// A cutover marker is present but the driver is CONFIRMED dead — the cutover
    /// is abandoned; unmask and surface the wedged-update failure.
    UnmaskFailed,
}

/// Single source of truth for the cutover masking decision. No marker ⇒
/// PassThrough regardless of liveness, and so does an INDETERMINATE read: it is
/// no evidence a cutover was ever claimed.
///
/// An UNREADABLE marker unmasks. Masking it would be a state with no exit: the
/// mask commits nothing for either a transport error or a reachable
/// `running: false`, and the only things that end it are a bridge start
/// sweeping the marker — which never happens in the wedge the marker exists to
/// catch — and confirming a driver this build could not identify.
///
/// `Unreadable` leaves the retraction path OPEN, which is why it may report: the
/// probe found a regular FILE, so `clear` — remove-by-path and version-agnostic —
/// addresses a reachable target, and the next bridge start ends the report with
/// no user action. `Indeterminate` closes that path: the probe either failed
/// outright or found a non-file, and `clear`'s remove_file fails on both for the
/// same reason every time, so a report raised here would be permanent. Hence
/// PassThrough.
pub(crate) fn cutover_decision(
    marker: &hole_common::update_marker::Marker,
    driver: cosca::identity::Liveness,
) -> CutoverDecision {
    use hole_common::update_marker::Marker;
    match (marker, driver) {
        (Marker::Absent | Marker::Indeterminate, _) => CutoverDecision::PassThrough,
        (Marker::Unreadable, _) => CutoverDecision::UnmaskFailed,
        (Marker::Present(_), cosca::identity::Liveness::Dead) => CutoverDecision::UnmaskFailed,
        (Marker::Present(_), _) => CutoverDecision::Mask,
    }
}

/// The request kinds that reveal something about the proxy or its block, and the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReqKind {
    Status,
    Start,
    Stop,
    Unblock,
    Other,
}

impl ReqKind {
    fn of(req: &BridgeRequest) -> Self {
        match req {
            BridgeRequest::Status => Self::Status,
            BridgeRequest::Start { .. } => Self::Start,
            BridgeRequest::Stop => Self::Stop,
            BridgeRequest::Unblock { .. } => Self::Unblock,
            BridgeRequest::Cancel { .. }
            | BridgeRequest::Reload { .. }
            | BridgeRequest::Metrics
            | BridgeRequest::Diagnostics
            | BridgeRequest::TestServer { .. }
            | BridgeRequest::SetLockdown { .. }
            | BridgeRequest::GetSettings
            | BridgeRequest::ChangeSettings(_)
            | BridgeRequest::RefreshAccess
            | BridgeRequest::ApplyUpdate { .. } => Self::Other,
        }
    }

    /// Whether a request written to a pooled connection that then closed without an answer goes again over a fresh
    /// one. The bridge may have closed the idle connection as the request went out, so only a request that changes
    /// nothing does: one that acts may have been carried out.
    fn resent_after_no_answer(self) -> bool {
        match self {
            Self::Status => true,
            Self::Start => false,
            Self::Stop => false,
            Self::Unblock => false,
            Self::Other => false,
        }
    }
}

/// A bridge whose proxy does not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// The bridge said so.
    Answered,
    /// The bridge confirmed a Disconnect, so every block it could see is gone too.
    Disconnected,
    /// The bridge could not be reached.
    Unreachable(ServiceState),
}

impl Stopped {
    fn state(self) -> BridgeState {
        match self {
            Stopped::Answered => BridgeState::Answered { running: false },
            Stopped::Disconnected => BridgeState::Answered { running: false },
            Stopped::Unreachable(service) => BridgeState::Unanswered(NoAnswer::Unreachable(service)),
        }
    }
}

/// What a resolved observation, other than a refusal, says about the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolved {
    Running,
    Stopped(Stopped),
}

/// What a tracked exchange showed about the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observation {
    Answered {
        running: bool,
    },
    /// The bridge carried out a Disconnect: nothing runs, and every block it could see is gone.
    Disconnected,
    /// The bridge carried out an Unblock: Lockdown is off, and every block it could see is gone.
    Unblocked,
    /// The bridge refused the connection: this account is not admitted to it.
    Refused,
    /// The exchange broke off before a reply arrived.
    Unreachable,
}

/// What a completed bridge exchange proves about the bridge, if anything. The app commits only what the bridge said:
///
/// - A request that was never sent, and a reply that arrived but could not be used, prove nothing.
/// - A refused connection is `Refused`: this account has no access, which says nothing about the tunnel.
/// - A transport failure, or a connection opened for the exchange that closed before the request was written, is
///   `Unreachable`: an unreachable bridge tunnels nothing for this account.
/// - An answer is taken as the bridge gave it, except a Stop that did not run to its end: that says nothing, and the
///   caller follows up with a Status.
/// - While the cutover mask is active (a marker present with a live/unassessed driver) a transport failure and a
///   running:false Status prove nothing: the bridge is mid-restart, so the gap is expected, not a Disconnected. The
///   mask is dropped (decision PassThrough) once the marker is swept or the driver is confirmed dead.
/// - A pair `BridgeClient::send` never produces is a contract breach.
pub(crate) fn observe(
    kind: ReqKind,
    result: &Result<BridgeResponse, ClientError>,
    update_in_progress: bool,
) -> Option<Observation> {
    use BridgeResponse as R;
    use ClientError as E;
    use ReqKind::*;
    let unreachable = (!update_in_progress).then_some(Observation::Unreachable);
    let answered = |running| Some(Observation::Answered { running });
    match (kind, result) {
        (Other, _) => None,

        (Unblock, Ok(R::Ack)) => Some(Observation::Unblocked),
        // The block may still be there, so the way out stays in the menu.
        (Unblock, _) => None,

        (Status | Start | Stop, Err(E::NotSent(_))) => None,
        (Status | Start | Stop, Err(E::UnusableReply(_))) => None,
        (Status | Start | Stop, Err(E::PermissionDenied)) => Some(Observation::Refused),
        (Status | Start | Stop, Err(E::Connection(_))) => unreachable,
        // `send_locked` replaced a pooled connection that had closed, so this one was opened for the exchange.
        (Status | Start | Stop, Err(E::Closed(_))) => unreachable,
        (Status | Start | Stop, Err(E::Transport(_))) => unreachable,
        // A version mismatch triggers self-heal; do not flip `running` during the self-heal window.
        (Status | Start | Stop, Err(E::VersionMismatch { .. })) => None,
        // Another start owns the running slot.
        (Start, Err(E::ConcurrentStart)) => None,
        // Only Start answers with this.
        (Status | Stop, Err(E::ConcurrentStart)) => contract_breach(kind, result),
        // Only the update route answers with these.
        (Status | Start | Stop, Err(E::ConsentRequired { .. })) => contract_breach(kind, result),
        (Status | Start | Stop, Err(E::CutoverInProgress { .. })) => contract_breach(kind, result),
        (Status | Start | Stop, Err(E::PayloadVerificationFailed { .. })) => contract_breach(kind, result),
        (Status | Start | Stop, Err(E::UpdateRefused(_))) => contract_breach(kind, result),
        (Status | Start | Stop, Err(E::InvalidUpdateDestination { .. })) => contract_breach(kind, result),
        // Only a settings change is answered with this.
        (Status | Start | Stop, Err(E::ChangeRejected { .. })) => contract_breach(kind, result),
        (Start, Err(E::Superseded)) => None,
        // An Unblock supersedes neither.
        (Status | Stop, Err(E::Superseded)) => contract_breach(kind, result),
        // Only a change of Lockdown is answered with this.
        (Status | Start | Stop, Err(E::Withdrawn)) => contract_breach(kind, result),

        // E.g. the proxy self-dies via `check_health` while the old bridge still serves.
        (Status, Ok(R::Status { running: false, .. })) if update_in_progress => None,
        (Status, Ok(R::Status { running, .. })) => answered(*running),
        // The bridge's own failure to report.
        (Status, Ok(R::Error { .. })) => None,
        (Status, Ok(R::Ack)) => contract_breach(kind, result),
        (Status, Ok(R::StartFailed(_))) => contract_breach(kind, result),
        (Status, Ok(R::StopFailed(_))) => contract_breach(kind, result),
        (Status, Ok(R::Metrics { .. })) => contract_breach(kind, result),
        (Status, Ok(R::Diagnostics { .. })) => contract_breach(kind, result),
        (Status, Ok(R::TestServerResult { .. })) => contract_breach(kind, result),
        (Status, Ok(R::Settings(_))) => contract_breach(kind, result),

        (Start, Ok(R::Ack)) => answered(true),
        // A failed start is rolled back bridge-side.
        (Start, Ok(R::StartFailed(StartError::Cancelled))) => answered(false),
        (Start, Ok(R::StartFailed(StartError::NetworkBlocked))) => answered(false),
        // An Exit ends the session.
        (Start, Ok(R::StartFailed(StartError::Exiting))) => answered(false),
        (Start, Ok(R::StartFailed(StartError::Failed { .. }))) => answered(false),
        (Start, Ok(R::StartFailed(StartError::AlreadyRunning))) => answered(true),
        (Start, Ok(R::Status { .. })) => contract_breach(kind, result),
        (Start, Ok(R::StopFailed(_))) => contract_breach(kind, result),
        (Start, Ok(R::Error { .. })) => contract_breach(kind, result),
        (Start, Ok(R::Metrics { .. })) => contract_breach(kind, result),
        (Start, Ok(R::Diagnostics { .. })) => contract_breach(kind, result),
        (Start, Ok(R::TestServerResult { .. })) => contract_breach(kind, result),
        (Start, Ok(R::Settings(_))) => contract_breach(kind, result),

        (Stop, Ok(R::Ack)) => Some(Observation::Disconnected),
        // What it left may be a block: only a Status says.
        (Stop, Ok(R::StopFailed(StopError::Incomplete { .. }))) => answered(false),
        // It did not run to its end.
        (Stop, Ok(R::StopFailed(StopError::Failed { .. }))) => None,
        (Stop, Ok(R::Error { .. })) => contract_breach(kind, result),
        (Stop, Ok(R::Status { .. })) => contract_breach(kind, result),
        (Stop, Ok(R::StartFailed(_))) => contract_breach(kind, result),
        (Stop, Ok(R::Metrics { .. })) => contract_breach(kind, result),
        (Stop, Ok(R::Diagnostics { .. })) => contract_breach(kind, result),
        (Stop, Ok(R::TestServerResult { .. })) => contract_breach(kind, result),
        (Stop, Ok(R::Settings(_))) => contract_breach(kind, result),
    }
}

fn contract_breach(kind: ReqKind, result: &Result<BridgeResponse, ClientError>) -> Option<Observation> {
    tracing::error!(
        ?kind,
        ?result,
        "BridgeClient::send never answers this request with this result"
    );
    debug_assert!(false, "BridgeClient::send never answers {kind:?} with {result:?}");
    None
}

/// The error a Status exchange revealed, if any. Only a `Status` Ok carries it;
/// every other exchange yields None. `StatusResponse.error` is the
/// bridge's path-free `death_reason` (NOT the PII-bearing `last_error`; see
/// `ProxyManager::DEATH_REASON`), so this can never carry PII to the toast.
pub(crate) fn observed_error(result: &Result<BridgeResponse, ClientError>) -> Option<String> {
    match result {
        Ok(BridgeResponse::Status { error, .. }) => error.clone(),
        _ => None,
    }
}

/// Advisory read of the bridge's lockdown intent: decides which dialog/copy and
/// consent value to offer. The bridge's `consent_gate` 403 is the authoritative gate;
/// `Unreadable`/`WrongReply` fail closed to require-consent.
#[derive(Debug, PartialEq, Eq)]
pub enum LockdownRead {
    Known { enabled: bool, active: bool },
    Unreadable,
    WrongReply,
}

pub fn classify_lockdown(result: &Result<BridgeResponse, ClientError>) -> LockdownRead {
    match result {
        Ok(BridgeResponse::Status {
            lockdown_enabled,
            cover_presence,
            ..
        }) => LockdownRead::Known {
            enabled: *lockdown_enabled,
            active: cover_presence.is_present(),
        },
        Ok(_) => LockdownRead::WrongReply,
        Err(_) => LockdownRead::Unreadable,
    }
}

/// The Lockdown intent, the covers and the blocked-until-connected flag a Status
/// exchange revealed, if any. Only a `Status` Ok carries them; every other
/// exchange yields None (leave the snapshot's prior fields untouched).
pub(crate) fn observed_lockdown(result: &Result<BridgeResponse, ClientError>) -> Option<(bool, CoverReport, bool)> {
    match result {
        Ok(BridgeResponse::Status {
            lockdown_enabled,
            cover_presence,
            release_unconfirmed,
            blocked_until_connected,
            ..
        }) => {
            let cover = CoverReport {
                standing: *cover_presence,
                release_unconfirmed: *release_unconfirmed,
            };
            Some((*lockdown_enabled, cover, *blocked_until_connected))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
pub(crate) mod state_tests;
