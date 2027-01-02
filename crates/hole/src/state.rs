// Application state management.

use crate::asked::{Asked, Asks, SendEnd};
use crate::bridge_client::{BridgeClient, BridgeReply, ClientError, SendFailureKind};
use crate::bridge_state::{BridgeState, NoAnswer, PublicReading, ServiceState};
use crate::lockdown_setting::{ChangeEnd, LockdownSetting};
use crate::questions::Questions;
use hole::user_store::UserStore;
use hole_bridge::public_status::{PublicBlock, Publication};
use hole_common::attempt_id::AttemptId;
use hole_common::edition::Edition;
use hole_common::logging::redact_arm::arm_settings_view;
use hole_common::protocol::{
    BridgeRequest, BridgeResponse, ConnectionKind, ConnectionState, CoverPresence, FailedStart, PlainRequest,
    StartError, StopError, UnblockRequest,
};
use hole_common::settings::SettingsView;
use std::future::Future;
use std::ops::DerefMut;
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::Emitter;
use tracing::warn;

/// Shared application state managed by Tauri.
pub struct AppState {
    pub user_store: UserStore,
    pub(crate) link: BridgeLink,
    pub settings: SettingsCell,
    pub questions: Questions,
    /// Whether the bridge is externally supervised — the GUI was pointed at a
    /// caller-provided socket via `HOLE_BRIDGE_SOCKET` (dev-console / manual dev
    /// run) instead of the platform default. In that mode the GUI does NOT own
    /// the bridge lifecycle: it must not prompt to install the production service
    /// nor elevate, since the elevated helper and the post-install reachability
    /// poll both target the default production socket, not this one.
    bridge_externally_supervised: bool,
}

impl AppState {
    pub fn new(user_store: UserStore, app_handle: tauri::AppHandle) -> Self {
        // The self-heal hook captures the AppHandle (BridgeLink has none of
        // its own). `hole::selfheal` resolves in both the lib and bin units.
        let hook_app = app_handle.clone();
        let self_heal: SelfHealHook =
            std::sync::Arc::new(move |bridge, asks| hole::selfheal::trigger(&hook_app, bridge, asks.clone()));
        let events = app_handle;
        let on_settings_changed = Box::new(move || announce(&events, EVENT_SETTINGS_CHANGED));
        let (socket_path, externally_supervised) =
            resolve_bridge_socket(std::env::var_os("HOLE_BRIDGE_SOCKET").map(PathBuf::from));
        Self {
            user_store,
            link: BridgeLink::new(
                socket_path,
                self_heal,
                service_status_probe(externally_supervised),
                public_status_reader(
                    externally_supervised,
                    std::sync::Arc::new(hole_bridge::public_status::read),
                ),
            ),
            settings: SettingsCell::new(on_settings_changed),
            questions: Questions::default(),
            bridge_externally_supervised: externally_supervised,
        }
    }

    pub async fn bridge_send(&self, req: PlainRequest) -> Result<BridgeResponse, ClientError> {
        self.link.send(req).await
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

/// Emitted when a theme was stored. Every dashboard then reads the theme again.
pub const EVENT_THEME_CHANGED: &str = "theme-changed";

/// Tells every dashboard `event`, which carries nothing: it reads for itself what changed.
pub(crate) fn announce(app: &tauri::AppHandle, event: &str) {
    if let Err(e) = app.emit(event, ()) {
        warn!(
            error = &e as &dyn std::error::Error,
            event, "failed to announce a change of the settings"
        );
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

/// The reader of the public status. Only the installed service publishes one, which `installed` reads, so there is none of
/// a bridge that is externally supervised.
fn public_status_reader(externally_supervised: bool, installed: PublicStatusReader) -> PublicStatusReader {
    match externally_supervised {
        true => std::sync::Arc::new(|| None),
        false => installed,
    }
}

// BridgeLink ==========================================================================================================

/// Asks the service manager for the bridge service's state when the bridge did not answer. Injected so tests state
/// the answer instead of reading this machine's service.
pub type ServiceStatusProbe = std::sync::Arc<dyn Fn() -> ServiceState + Send + Sync>;

/// Reads what the bridge has published for every account, `None` if that is not current. Asked when the bridge refused
/// this account.
pub type PublicStatusReader = std::sync::Arc<dyn Fn() -> Option<Publication> + Send + Sync>;

/// Fired (off the reactor) whenever a bridge exchange reveals a version
/// mismatch, to drive the GUI self-heal. Injected so `BridgeLink` stays
/// testable and holds no `AppHandle` of its own.
pub type SelfHealHook = std::sync::Arc<dyn Fn(Option<String>, &Asks) + Send + Sync>;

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
/// Requests are answered on several connections, so an answer can be recorded after that of a request the bridge carried
/// out later. An exchange commits what it showed ([`observe`]) unless one that was recorded meanwhile knows better
/// ([`Sightings`]). For a bridge that could not be reached, the service manager is asked first, and its answer is
/// committed only if no later exchange has sighted the bridge meanwhile.
///
/// The shared client is for requests that the bridge answers at once ([`PlainRequest::connection`]).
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
    public_status: PublicStatusReader,
    /// Held while an exchange commits.
    seen: std::sync::Mutex<Sightings>,
    asks: Asks,
}

/// How long the bridge, the connection to it included, may leave a request unanswered before the person is told so.
/// Nothing else follows from it: the request stays open.
pub const ANSWER_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// Waits for `answer`, however late it comes. Until then runs `meanwhile`, which tells the person that there is none yet,
/// and drops it when the answer comes.
pub(crate) async fn tell_while_unanswered<T>(
    answer: impl Future<Output = T>,
    meanwhile: impl Future<Output = ()>,
) -> T {
    let mut answer = std::pin::pin!(answer);
    tokio::select! {
        biased;
        answer = &mut answer => return answer,
        () = meanwhile => {}
    }
    answer.await
}

/// What a Status says of Lockdown and the block: the setting, the covers, and whether the block of a connect that failed is
/// there.
type LockdownReport = (bool, CoverReport, bool);

/// What the exchanges have shown so far, counted to tell which of two came later.
#[derive(Debug, Default)]
struct Sightings {
    /// How many exchanges have been later sightings of the bridge ([`BridgeLink::record`]).
    exchanges: u64,
    /// How many events may have changed Lockdown at the bridge ([`happened`](Self::happened)).
    lockdown_events: u64,
    /// How many may have changed the connection.
    connection_events: u64,
    /// How often the bridge has refused this account.
    refusals: u64,
    /// [`Self::connection_events`] when the bridge last told of its connection.
    told_at: u64,
    /// Whether the bridge refused this account when it last asked. An answer to an administrator does not change that.
    is_refused: bool,
    /// Whether the newest word that nothing blocks is the answer to a request of this account's own. That may be from
    /// before the bridge refused it.
    is_own_release: bool,
    /// The editions of the public status that are older than an answer and may still be read, each with
    /// [`Self::exchanges`] as it was once the answer was taken note of.
    superseded: Vec<(u64, Edition)>,
}

impl Sightings {
    /// Count an event that may have changed what it `touched` at the bridge, be it shown or not: what the bridge told
    /// before is old, and so is the answer to a Status that was sent before.
    fn happened(&mut self, touched: Touched, cell: &ProxyStateCell) {
        match touched {
            Touched::Lockdown => self.lockdown_events += 1,
            Touched::Connection => self.connection_events += 1,
            Touched::Access => {
                self.refusals += 1;
                self.lockdown_events += 1;
                self.connection_events += 1;
                // To an account that was refused before, this is nothing new.
                if self.is_refused && !self.is_own_release {
                    return;
                }
            }
        }
        cell.commit_block_possible();
    }

    /// Whether the connection that the bridge last told of is still current, as far as this app knows.
    fn is_told_current(&self) -> bool {
        self.told_at == self.connection_events
    }
}

/// What an event may have changed at the bridge. Either may have changed the block too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Touched {
    /// The connection is as it was: a change of Lockdown while connected leaves it alone.
    Lockdown,
    Connection,
    /// The bridge refuses this account, which it then tells nothing of what becomes of either.
    Access,
}

/// What was so when an exchange began.
#[derive(Debug, Clone, Copy)]
pub struct ExchangeStart {
    asker: Asker,
    decision: CutoverDecision,
    /// See [`Sightings::exchanges`].
    exchanges: u64,
    /// See [`Sightings::lockdown_events`].
    lockdown_events: u64,
    /// See [`Sightings::connection_events`].
    connection_events: u64,
    /// See [`Sightings::refusals`].
    refusals: u64,
}

/// Whom the bridge answers in an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asker {
    ThisAccount,
    /// The elevated run of Hole.
    Administrator,
}

/// How an exchange with the bridge ended. What the bridge showed is committed.
#[must_use = "conclude it once the client is released"]
struct Exchanged {
    result: Result<BridgeResponse, ClientError>,
    unreached: Option<Unreached>,
}

/// A bridge that could not be reached, until the service manager has named its state.
#[derive(Debug)]
#[must_use = "finish it once the client is released"]
struct Unreached {
    /// [`Sightings::exchanges`] when this was found.
    exchange: u64,
    why: UnreachedKind,
}

#[derive(Debug, Clone, Copy)]
enum UnreachedKind {
    /// The bridge refused this account.
    Refused,
    /// Nobody answered.
    Gone(CutoverDecision),
}

impl BridgeLink {
    pub fn new(
        socket_path: PathBuf,
        self_heal: SelfHealHook,
        service_status: ServiceStatusProbe,
        public_status: PublicStatusReader,
    ) -> Self {
        Self::with_service_log_dir(
            socket_path,
            hole_common::update_marker::service_log_dir(),
            self_heal,
            service_status,
            public_status,
        )
    }

    /// Construct with an explicit service log dir (tests inject a temp dir so
    /// per-test markers don't collide across the shared skuld process).
    pub fn with_service_log_dir(
        socket_path: PathBuf,
        service_log_dir: PathBuf,
        self_heal: SelfHealHook,
        service_status: ServiceStatusProbe,
        public_status: PublicStatusReader,
    ) -> Self {
        Self::with_service_log_dir_and_liveness(
            socket_path,
            service_log_dir,
            self_heal,
            production_driver_liveness(),
            service_status,
            public_status,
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
        public_status: PublicStatusReader,
    ) -> Self {
        let cell = ProxyStateCell::new();
        Self {
            socket_path,
            service_log_dir,
            client: tokio::sync::Mutex::new(None),
            asks: Asks::shown_in(cell.clone()),
            cell,
            self_heal,
            driver_liveness,
            service_status,
            public_status,
            seen: std::sync::Mutex::default(),
        }
    }

    pub fn asks(&self) -> &Asks {
        &self.asks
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

    fn cutover_decision(&self) -> CutoverDecision {
        let (marker, driver) = self.cutover_state();
        cutover_decision(&marker, driver)
    }

    /// Call before a request of this `kind` is sent. That changes nothing that the bridge told: what a command under way may
    /// make follows from [`LockdownSetting::Asked`] and from this app's [`own`](ProxySnapshot::own) request.
    fn begin(&self, kind: ReqKind) -> ExchangeStart {
        self.begin_under(kind, self.cutover_decision())
    }

    fn begin_under(&self, kind: ReqKind, decision: CutoverDecision) -> ExchangeStart {
        let seen = self.seen.lock().expect("no commit panics");
        if let Some(enabled) = kind.turns_lockdown() {
            self.cell
                .commit_at_once(false, |cell| cell.commit_lockdown(|now| now.once_asked(enabled)));
        }
        ExchangeStart {
            asker: Asker::ThisAccount,
            decision,
            exchanges: seen.exchanges,
            lockdown_events: seen.lockdown_events,
            connection_events: seen.connection_events,
            refusals: seen.refusals,
        }
    }

    /// As [`begin`](Self::begin), for a request that an elevated run of Hole sends.
    fn begin_elevated(&self, kind: ReqKind) -> ExchangeStart {
        ExchangeStart {
            asker: Asker::Administrator,
            ..self.begin(kind)
        }
    }

    /// Commit what a resolved observation says, under the cutover decision. On a wedged cutover (`UnmaskFailed`, and the
    /// bridge tells by itself that nothing runs, or is gone) `UPDATE_FAILED` is why a connection ended that was there, but
    /// only if the marker FILE is still present at commit: a swept marker means the successor won (a completed cutover), so
    /// pass through. Any other resolved observation retracts a stale `UPDATE_FAILED`. `status` is what a
    /// Status answer carried: its error and lockdown fields.
    fn commit_resolved(
        &self,
        cell: &ProxyStateCell,
        decision: CutoverDecision,
        resolved: Resolved,
        status: Option<(Option<String>, Option<LockdownReport>)>,
    ) {
        let wedged = match resolved {
            _ if decision != CutoverDecision::UnmaskFailed => None,
            Resolved::Connected | Resolved::Connecting | Resolved::Reconnecting | Resolved::Disconnecting => None,
            // The answer to a Start or a Stop tells what that request made.
            Resolved::Stopped(Stopped::Answered) => status.is_some().then_some(Stopped::Answered),
            Resolved::Stopped(Stopped::Disconnected) => None,
            Resolved::Stopped(stopped @ Stopped::Unreachable(_)) => Some(stopped),
        };
        if let Some(stopped) = wedged {
            // "Successor won" ⇒ the marker is gone. Presence, not a parse: the
            // wedge test is "did a cutover complete", which is the claim's
            // existence, not a schema this build can read.
            if hole_common::update_marker::is_present(&self.service_log_dir) {
                // Carry any lockdown fields the triggering Status revealed so a
                // reachable stopped wedge does not drop a fresh lockdown edge.
                let (told, lockdown) = status.unzip();
                cell.commit_update_failed(UPDATE_FAILED, stopped, told.flatten(), lockdown.flatten());
                return;
            }
            tracing::debug!("cutover marker file gone before commit; treating as a completed cutover");
        }
        // A resolved observation retracts any stale wedge failure.
        cell.clear_update_failed(UPDATE_FAILED);
        let connection = match resolved {
            Resolved::Connected => ConnectionState::Connected,
            Resolved::Connecting => ConnectionState::Connecting,
            Resolved::Reconnecting => ConnectionState::Reconnecting,
            Resolved::Disconnecting => ConnectionState::Disconnecting,
            Resolved::Stopped(Stopped::Answered) => ConnectionState::Stopped,
            Resolved::Stopped(Stopped::Disconnected) => return cell.commit_disconnected(),
            Resolved::Stopped(Stopped::Unreachable(service)) => return cell.commit_unanswered(service),
        };
        match status {
            Some((error, Some((enabled, cover, blocked)))) => {
                cell.commit_status(connection, error, enabled, cover, blocked)
            }
            Some((error, None)) => cell.commit_told(BridgeState::Answered(connection), error, None, None),
            None => cell.commit(connection),
        }
    }

    /// Count the exchange and commit what it showed about the bridge ([`observe`]) under the cutover decision taken before
    /// it was sent. The bridge may have answered a Status before an [event](Sightings::happened) that was committed since the
    /// Status was sent, so only [what still holds](ProxySnapshot::once_overtaken) is taken of it. Nor is the answer to a
    /// Start that was taken back: the Stop may have ended what it made, which a Status is to tell. A refusal commits only
    /// the no-access state. Any answer ends a silence, whatever it is worth. A bridge that could not be reached is returned,
    /// for [`finish_unreached`](Self::finish_unreached) once the client is released.
    ///
    /// All of it is one commit, so nobody is told of a Disconnect or an Unblock without what it left, nor of a connection
    /// while this app still seems to make it. A Connect that has made none goes on until it is settled or dropped.
    fn record(
        &self,
        kind: ReqKind,
        start: ExchangeStart,
        result: &Result<BridgeResponse, ClientError>,
        asked: Option<&Asked>,
    ) -> Option<Unreached> {
        let decision = start.decision;
        let mut seen = self.seen.lock().expect("no commit panics");
        let masked = matches!(decision, CutoverDecision::Mask);
        let observed = observe(kind, result, masked);
        // A later sighting for `finish_unreached`: the bridge answered, the exchange showed something, or an update
        // was under way. A failed exchange that shows nothing agrees with the pending answer.
        let reached = result.as_ref().map_or_else(ClientError::reached_bridge, |_| true);
        if reached || masked || observed.is_some() {
            seen.exchanges += 1;
        }
        let is_connected = observed == Some(Observation::Answered(ConnectionState::Connected));
        // The answer to a Connect that stands is newer than any break during it.
        let overtaken = kind.can_be_overtaken()
            && seen.connection_events != start.connection_events
            && asked.is_none_or(Asked::is_withdrawn);
        // That nobody is there, or that this account is refused, is news, whatever came before.
        let observation = observed.filter(|shown| !overtaken || !shown.is_answer());
        let failure = result.as_ref().err().and_then(ClientError::send_failure);
        let may_be_carried_out = reached || failure == Some(SendFailureKind::Unanswered);
        // `None` if this exchange does not show whether the bridge refuses this account. An answer may be from before a
        // refusal that came since the request was sent.
        let is_account_refused = match (start.asker, result) {
            (Asker::Administrator, _) => None,
            (Asker::ThisAccount, Err(ClientError::PermissionDenied)) => Some(true),
            (Asker::ThisAccount, _) => (reached && seen.refusals == start.refusals).then_some(false),
        };
        // The bridge says that it refused the request.
        let is_refused = matches!(result, Err(ClientError::Withdrawn));
        let change_end = match observed {
            _ if is_refused || !may_be_carried_out => ChangeEnd::NotCarriedOut,
            Some(_) => ChangeEnd::CarriedOut,
            None if reached => ChangeEnd::Unclear,
            None => ChangeEnd::Unanswered,
        };
        // The bridge may have started again by the next answer.
        let has_broken = match failure {
            Some(SendFailureKind::NotReached) => true,
            Some(SendFailureKind::Unanswered) => true,
            Some(SendFailureKind::NotSent) => false,
            Some(SendFailureKind::UnusableAnswer) | None => false,
        };
        let may_have_connected = match kind {
            // No answer that counts says what became of it.
            ReqKind::Start => {
                may_be_carried_out
                    && observed != Some(Observation::Answered(ConnectionState::Stopped))
                    && !observation.is_some_and(Observation::is_answer)
            }
            // It told of a connection, and nothing newer has told of its end.
            ReqKind::Status => {
                overtaken
                    && observed.is_some_and(Observation::is_of_a_connection)
                    && seen.told_at <= start.connection_events
            }
            ReqKind::Stop | ReqKind::Unblock | ReqKind::LockdownOn | ReqKind::LockdownOff | ReqKind::Other => false,
        };
        self.asks.commit(asked.filter(|_| is_connected), |registry, own| {
            if observation == Some(Observation::Disconnected) {
                registry.disconnect_carried_out();
            }
            let is_stopped = asked.is_some_and(|asked| registry.is_stopped(asked));
            let released = kind.releases() && observation.is_some_and(Observation::is_answer);
            self.cell.commit_at_once(released, |cell| {
                let is_void = kind.turns_lockdown().is_some() && !cell.snapshot().lockdown.is_asked();
                let touches_lockdown =
                    kind.touches() == Some(Touched::Lockdown) && change_end != ChangeEnd::NotCarriedOut && !is_void;
                cell.commit_lockdown(|now| kind.lockdown_after(now, change_end));
                // An answer that says what is known already makes no older word doubtful.
                let is_known = overtaken
                    && kind == ReqKind::Start
                    && seen.is_told_current()
                    && observed.and_then(Observation::connection) == cell.snapshot().told;
                let touches_connection =
                    reached && kind.touches() == Some(Touched::Connection) && !(is_known && is_stopped);
                if touches_lockdown {
                    seen.happened(Touched::Lockdown, cell);
                }
                if is_account_refused == Some(true) {
                    seen.happened(Touched::Access, cell);
                } else if has_broken || touches_connection {
                    seen.happened(Touched::Connection, cell);
                }
                if is_known {
                    seen.told_at = seen.connection_events;
                }
                if may_have_connected {
                    cell.commit_may_have_connected();
                }
                let unreached = observation.and_then(|observation| {
                    cell.show_own_request(own, None);
                    self.commit_observation(cell, &mut seen, start, observation, result)
                });
                if kind == ReqKind::Start && is_connected && !is_stopped {
                    cell.commit_connect_succeeded();
                }
                let is_lockdown_current = seen.lockdown_events == start.lockdown_events;
                match result {
                    _ if kind != ReqKind::Status => {}
                    Ok(answer) if overtaken || !is_lockdown_current => {
                        let is_changed = seen.connection_events != start.connection_events;
                        let has_connected = is_changed && seen.is_told_current() && cell.snapshot().running();
                        cell.commit_overtaken(answer, is_lockdown_current, has_connected);
                    }
                    // During an update no end of the connection is taken from it, but the block is as it says.
                    _ if observed.is_none() => {
                        if let Some(lockdown) = observed_lockdown(result) {
                            cell.commit_lockdown_report(lockdown);
                        }
                    }
                    _ => {}
                }
                if matches!(observation, Some(Observation::Disconnected | Observation::Unblocked)) {
                    seen.is_own_release = start.asker == Asker::ThisAccount;
                }
                // After the observation, which may tell how what the bridge told of before has ended.
                if reached {
                    cell.commit_heard(seen.is_told_current(), kind == ReqKind::Status);
                }
                seen.is_refused = is_account_refused.unwrap_or(seen.is_refused);
                cell.commit_refusal(seen.is_refused);
                unreached
            })
        })
    }

    /// The part of [`record`](Self::record) that commits `observation` to `cell`.
    fn commit_observation(
        &self,
        cell: &ProxyStateCell,
        seen: &mut Sightings,
        start: ExchangeStart,
        observation: Observation,
        result: &Result<BridgeResponse, ClientError>,
    ) -> Option<Unreached> {
        let resolved = match observation {
            Observation::Answered(ConnectionState::Stopped) => Resolved::Stopped(Stopped::Answered),
            Observation::Answered(ConnectionState::Connecting) => Resolved::Connecting,
            Observation::Answered(ConnectionState::Reconnecting) => Resolved::Reconnecting,
            Observation::Answered(ConnectionState::Connected) => Resolved::Connected,
            Observation::Answered(ConnectionState::Disconnecting) => Resolved::Disconnecting,
            Observation::Disconnected => Resolved::Stopped(Stopped::Disconnected),
            // A refusal says nothing about the tunnel: no wedge, and the bridge's last report stands.
            Observation::Refused => {
                return Some(Unreached {
                    exchange: seen.exchanges,
                    why: UnreachedKind::Refused,
                });
            }
            // It says nothing about the tunnel either.
            Observation::Unblocked => {
                cell.commit_unblocked();
                return None;
            }
            // See `ReqKind::lockdown_after`.
            Observation::LockdownOn => return None,
            Observation::Unreachable => {
                return Some(Unreached {
                    exchange: seen.exchanges,
                    why: UnreachedKind::Gone(start.decision),
                });
            }
        };
        seen.told_at = seen.connection_events;
        let status = observed_lockdown(result).map(|lockdown| {
            let overtaken = seen.lockdown_events != start.lockdown_events;
            (observed_error(result), (!overtaken).then_some(lockdown))
        });
        self.commit_resolved(cell, start.decision, resolved, status);
        if let Ok(BridgeResponse::Status {
            startup_choice_pending, ..
        }) = result
        {
            cell.commit_startup_choice(*startup_choice_pending);
        }
        if let Ok(BridgeResponse::StopFailed(StopError::Incomplete { .. })) = result {
            if observation != Observation::Disconnected {
                cell.commit_block_left();
            }
        }
        None
    }

    /// Find out without the bridge what is so, and commit it unless a later exchange has sighted the bridge meanwhile:
    /// that one saw the bridge more recently. The service manager names a bridge that could not be reached. The public
    /// status tells an account that was refused what the bridge does.
    async fn finish_unreached(&self, unreached: Unreached) {
        match unreached.why {
            UnreachedKind::Refused => {
                let Some(published) = ask_off_thread(&self.public_status).await else {
                    return;
                };
                self.finish_refused(unreached.exchange, published);
            }
            UnreachedKind::Gone(decision) => {
                let Some(service) = ask_off_thread(&self.service_status).await else {
                    return;
                };
                self.finish_gone(unreached.exchange, decision, service);
            }
        }
    }

    /// Commit the state of the `service`, as it was asked for after the `exchange` in which nobody answered.
    fn finish_gone(&self, exchange: u64, decision: CutoverDecision, service: ServiceState) {
        self.commit_unreached(exchange, |_seen, cell| {
            let stopped = Resolved::Stopped(Stopped::Unreachable(service));
            self.commit_resolved(cell, decision, stopped, None);
        });
    }

    /// Commit what the service has `published`, as it was read after the `exchange` in which the bridge refused this
    /// account. What an answer [superseded](Self::supersede) is not shown after it: the answer stays, or if that is no
    /// longer what is shown, only the refusal is known.
    fn finish_refused(&self, exchange: u64, published: Option<Publication>) {
        self.commit_unreached(exchange, |seen, cell| {
            let reading = match published {
                // That says nothing of the superseded ones: the service may still be making one.
                None => PublicReading::NothingCurrent,
                Some(now) if seen.superseded.iter().any(|(_, old)| *old == now.edition) => {
                    if cell.snapshot().bridge.stays_over_an_old_publication() {
                        return;
                    }
                    PublicReading::OnlyOld
                }
                Some(now) => {
                    // Each publication replaces the last, so none of these comes back.
                    seen.superseded.clear();
                    seen.is_own_release = false;
                    PublicReading::Current(now.status)
                }
            };
            cell.commit_refused(reading);
        });
    }

    /// Commit what was found out after the `exchange`, unless a later one has sighted the bridge.
    fn commit_unreached(&self, exchange: u64, commit: impl FnOnce(&mut Sightings, &ProxyStateCell)) {
        let mut seen = self.seen.lock().expect("no commit panics");
        if seen.exchanges == exchange {
            self.cell.commit_at_once(false, |cell| commit(&mut seen, cell));
        }
    }

    /// Ask the bridge for its Status. Each time `bound` ends before the bridge has answered, and no other exchange has
    /// sighted the bridge since it began, commit a silent bridge.
    async fn send_status<F: Future<Output = ()>>(&self, bound: &impl Fn() -> F) -> Result<BridgeResponse, ClientError> {
        let notice_silence = async {
            loop {
                let exchange = self.seen.lock().expect("no commit panics").exchanges;
                bound().await;
                // An update stops the bridge for a while.
                if self.cutover_decision() == CutoverDecision::Mask {
                    tracing::debug!("the bridge leaves a request unanswered, during an update");
                    continue;
                }
                let seen = self.seen.lock().expect("no commit panics");
                if seen.exchanges == exchange {
                    self.cell.commit_at_once(false, ProxyStateCell::commit_silent);
                }
            }
        };
        let exchanged = tell_while_unanswered(self.ask(PlainRequest::Status), notice_silence).await;
        self.conclude(exchanged).await
    }

    /// Call before an elevated run of Hole, for [`supersede`](Self::supersede) and, if the run sends a Start,
    /// [`start_answered_to_elevated_run`](Self::start_answered_to_elevated_run).
    pub fn begin_elevated_run(&self) -> ExchangeStart {
        self.begin_elevated(ReqKind::Start)
    }

    /// Commit the bridge's `answer` to the Start of an elevated run of Hole, as this link's own would be.
    pub fn start_answered_to_elevated_run(
        &self,
        start: ExchangeStart,
        asked: &Asked,
        answer: &Result<BridgeResponse, ClientError>,
    ) {
        let unreached = self.record(ReqKind::Start, start, answer, Some(asked));
        debug_assert!(unreached.is_none(), "an answer comes from a bridge that was reached");
    }

    /// Commit the bridge's `answer` to the Stop of an elevated run of Hole, as this link's own would be.
    pub fn stop_answered_to_elevated_run(&self, answer: BridgeResponse) {
        let unreached = self.record(ReqKind::Stop, self.begin_elevated(ReqKind::Stop), &Ok(answer), None);
        debug_assert!(unreached.is_none(), "an answer comes from a bridge that was reached");
    }

    /// Commit the bridge's `answer` to the Unblock of an elevated run of Hole, as this link's own would be.
    pub fn unblock_answered_to_elevated_run(&self, answer: BridgeResponse) {
        let unreached = self.record(
            ReqKind::Unblock,
            self.begin_elevated(ReqKind::Unblock),
            &Ok(answer),
            None,
        );
        debug_assert!(unreached.is_none(), "an answer comes from a bridge that was reached");
    }

    /// Take note that what has one of these `editions` of the public status is older than an answer that the caller is
    /// about to commit. It may still be read after that. `start` is that of the exchange that brought the answer.
    pub fn supersede(&self, start: ExchangeStart, editions: Vec<Edition>) {
        if editions.is_empty() {
            return;
        }
        let mut seen = self.seen.lock().expect("no commit panics");
        // The answer names all that can still be read, so nothing that was noted before its request was sent is missed.
        seen.superseded
            .retain(|(noted, edition)| *noted > start.exchanges && !editions.contains(edition));
        // A reading that is under way may be of a publication older still.
        seen.exchanges += 1;
        let noted = seen.exchanges;
        seen.superseded
            .extend(editions.into_iter().map(|edition| (noted, edition)));
    }

    /// Drive the self-heal hook if the exchange revealed a version mismatch.
    fn note_mismatch(&self, result: &Result<BridgeResponse, ClientError>) {
        if let Err(ClientError::VersionMismatch { bridge }) = result {
            (self.self_heal)(bridge.clone(), &self.asks);
        }
    }

    /// Send a request to the bridge, over the connection its [`PlainRequest::connection`] names.
    ///
    /// A Connect and a change of Lockdown go through [`send_asked`](Self::send_asked), a Stop through
    /// [`stop`](Self::stop) and an Unblock through [`unblock`](Self::unblock).
    pub async fn send(&self, req: PlainRequest) -> Result<BridgeResponse, ClientError> {
        let exchanged = self.ask(req).await;
        self.conclude(exchanged).await
    }

    /// The part of [`send`](Self::send) that waits for the bridge.
    async fn ask(&self, req: PlainRequest) -> Exchanged {
        match req.connection() {
            ConnectionKind::Shared => self.exchange(self.client.lock().await, req.into(), None).await,
            ConnectionKind::Own => self.exchange(&mut None, req.into(), None).await,
        }
    }

    /// Send what the person asked for, over a connection of its own, once the [earlier requests](Asked::earlier_over) it
    /// waits for are over. Fails with [`ClientError::WithdrawnUnsent`] as soon as they take the request back, unless it has
    /// been let out.
    pub async fn send_asked(&self, asked: &mut Asked) -> Result<BridgeResponse, ClientError> {
        tokio::select! {
            biased;
            () = asked.withdrawn() => return Err(ClientError::WithdrawnUnsent),
            () = asked.earlier_over() => {}
        }
        let exchanged = self.exchange(&mut None, asked.request(), Some(asked)).await;
        self.conclude(exchanged).await
    }

    /// Exchange `req` over `client`, and commit what the bridge showed. [`conclude`](Self::conclude) has the rest.
    async fn exchange(
        &self,
        mut client: impl DerefMut<Target = Option<BridgeClient>>,
        req: BridgeRequest,
        mut asked: Option<&mut Asked>,
    ) -> Exchanged {
        // What waits for `asked` begins only once it is over, so after this exchange has been recorded.
        if let Some(Err(_withdrawn)) = asked.as_deref_mut().map(Asked::let_out) {
            return Exchanged {
                result: Err(ClientError::WithdrawnUnsent),
                unreached: None,
            };
        }
        let kind = ReqKind::of(&req);
        let mut start = self.begin(kind);
        let result = self.send_over(&mut client, req, asked.as_deref(), &mut start).await;
        let unreached = self.record(kind, start, &result, asked.as_deref());
        if let Some(asked) = asked {
            asked.came_back(SendEnd::of(&result));
        }
        Exchanged { result, unreached }
    }

    /// What follows from an exchange without the bridge: the service manager is asked about one that could not be reached,
    /// and one of another version is healed.
    async fn conclude(&self, exchanged: Exchanged) -> Result<BridgeResponse, ClientError> {
        let Exchanged { result, unreached } = exchanged;
        if let Some(unreached) = unreached {
            self.finish_unreached(unreached).await;
        }
        self.note_mismatch(&result);
        result
    }

    /// The transport body. `guard` is the shared client, or `None` for a connection of the request's own.
    ///
    /// A pooled connection the bridge closed while it sat idle does not say that the bridge is gone: a request it was never
    /// written to goes once over a fresh connection instead, and so does one written to it that got no answer, if
    /// [`ReqKind::resent_after_no_answer`]. But the bridge may have restarted, so the exchange [starts anew](Self::drop_pooled)
    /// after that event. So a [`ClientError::Closed`] this returns is from a connection
    /// opened for this exchange.
    ///
    /// The caller has [let `asked` out](Asked::let_out). Whether it has been withdrawn since is read again once a new
    /// connection is open: the bridge behind it may have been started after the Unblock, and know nothing of it.
    async fn send_over(
        &self,
        guard: &mut Option<BridgeClient>,
        req: BridgeRequest,
        asked: Option<&Asked>,
        start: &mut ExchangeStart,
    ) -> Result<BridgeResponse, ClientError> {
        let kind = ReqKind::of(&req);
        if let Some(pooled) = guard.as_mut() {
            let BridgeReply { answer, superseded } = pooled.send(req.clone()).await;
            match answer {
                Err(ClientError::Closed(e)) => {
                    tracing::debug!(
                        error = &e as &dyn std::error::Error,
                        "pooled bridge connection had closed"
                    );
                    *start = self.drop_pooled(guard, kind);
                }
                Err(ClientError::Transport(e)) if kind.resent_after_no_answer() => {
                    tracing::debug!(
                        error = &e as &dyn std::error::Error,
                        "pooled bridge connection closed without an answer; sending again on a fresh one"
                    );
                    *start = self.drop_pooled(guard, kind);
                }
                answer => return self.keep_or_drop(guard, *start, BridgeReply { answer, superseded }),
            }
        }
        let client = match BridgeClient::connect(&self.socket_path).await {
            Ok(client) => guard.insert(client),
            Err(e) => {
                warn!(error = &e as &dyn std::error::Error, "failed to connect to bridge");
                return Err(e);
            }
        };
        if asked.is_some_and(Asked::is_withdrawn) {
            return Err(ClientError::WithdrawnUnsent);
        }
        let reply = client.send(req).await;
        self.keep_or_drop(guard, *start, reply)
    }

    /// Drop the pooled client, whose connection the bridge has closed. Returns the start of the exchange after that.
    fn drop_pooled(&self, guard: &mut Option<BridgeClient>, kind: ReqKind) -> ExchangeStart {
        *guard = None;
        let mut seen = self.seen.lock().expect("no commit panics");
        self.cell
            .commit_at_once(false, |cell| seen.happened(Touched::Connection, cell));
        drop(seen);
        self.begin(kind)
    }

    /// Keep the pooled client after `reply`, or drop it so the next exchange reconnects. Takes note of what the answer
    /// [supersedes](Self::supersede).
    fn keep_or_drop(
        &self,
        guard: &mut Option<BridgeClient>,
        start: ExchangeStart,
        reply: BridgeReply,
    ) -> Result<BridgeResponse, ClientError> {
        self.supersede(start, reply.superseded);
        match reply.answer {
            Ok(resp) => Ok(resp),
            // A version mismatch is not a broken connection — keep the pooled
            // client (reconnecting cannot fix a version skew). `ClientError`
            // is not `Clone`, so bind-and-move the error out of the match.
            Err(e @ ClientError::VersionMismatch { .. }) => Err(e),
            // The bridge's answer to a request that an Unblock took back.
            Err(e @ ClientError::Withdrawn) => Err(e),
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

    /// Send an Unblock on a connection of its own: it is the way out when another request is never answered.
    pub async fn unblock(&self, request: &UnblockRequest) -> Result<BridgeResponse, ClientError> {
        let exchanged = self.exchange(&mut None, request.clone().into(), None).await;
        self.conclude(exchanged).await
    }

    /// Send the Stop of a Disconnect, or of an Exit that has [begun](Asks::begin_exit). `let_out` are the Connects the
    /// bridge may have. The Stop names them: the bridge ends at a Stop what it is connecting, and would still carry out a
    /// Start that it reads after that.
    ///
    /// Nothing here bounds the wait. A request to the bridge ends at the latest when the bridge does, since its
    /// connection then breaks.
    pub async fn stop(&self, let_out: &[AttemptId]) -> Result<BridgeResponse, ClientError> {
        let supersedes = let_out.to_vec();
        let exchanged = self.exchange(&mut None, BridgeRequest::Stop { supersedes }, None).await;
        self.conclude(exchanged).await
    }
}

/// Asks `source` on a blocking thread: it may spawn processes and wait on them. `None` if the runtime is shutting down:
/// nobody is left to show the answer to.
async fn ask_off_thread<T: Send + 'static>(source: &std::sync::Arc<dyn Fn() -> T + Send + Sync>) -> Option<T> {
    let source = source.clone();
    match tokio::task::spawn_blocking(move || source()).await {
        Ok(answer) => Some(answer),
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => {
            tracing::debug!(
                error = &e as &dyn std::error::Error,
                "what is known of the bridge without it was not asked for"
            );
            None
        }
    }
}

// System-wide settings ================================================================================================

/// Emitted when [`SettingsCell::view`] answers something else than before.
pub const EVENT_SETTINGS_CHANGED: &str = "settings-changed";

/// The system-wide settings as the bridge last showed them to this app.
pub struct SettingsCell {
    /// Held from a request until its answer is kept, so the view kept last is the one the bridge answered last.
    turn: tokio::sync::Mutex<()>,
    view: Mutex<Option<SettingsView>>,
    sign: tokio::sync::watch::Sender<Option<SettingsSign>>,
    on_change: Box<dyn Fn() + Send + Sync>,
}

/// What the answer to the last Status said of the settings.
enum SettingsSign {
    Revision(hole_common::settings::Revision),
    /// The bridge does not admit this account.
    Refused,
}

impl SettingsCell {
    /// `on_change` runs each time [`Self::view`] has come to answer something else.
    pub fn new(on_change: Box<dyn Fn() + Send + Sync>) -> Self {
        Self {
            turn: tokio::sync::Mutex::new(()),
            view: Mutex::new(None),
            sign: tokio::sync::watch::Sender::new(None),
            on_change,
        }
    }

    /// `None` until the bridge has shown the settings, and while it does not admit this account.
    pub fn view(&self) -> Option<SettingsView> {
        self.view.lock().unwrap().clone()
    }

    /// Sends a request that is answered with the settings, and keeps them.
    pub async fn send(&self, link: &BridgeLink, request: PlainRequest) -> Result<BridgeResponse, ClientError> {
        let _turn = self.turn.lock().await;
        let result = link.send(request).await;
        match &result {
            Ok(BridgeResponse::Settings(view)) => self.keep(Some(view)),
            Err(ClientError::PermissionDenied) => self.keep(None),
            _ => {}
        }
        result
    }

    /// Asks the bridge for the settings. `None` when it did not show them.
    pub async fn fetch(&self, link: &BridgeLink) -> Option<SettingsView> {
        match self.send(link, PlainRequest::GetSettings).await {
            Ok(BridgeResponse::Settings(view)) => Some(view),
            Ok(other) => {
                warn!(?other, "the bridge did not answer its settings");
                None
            }
            Err(e) => {
                warn!(
                    error = &e as &dyn std::error::Error,
                    "could not fetch the bridge's settings"
                );
                None
            }
        }
    }

    /// Keeps up with the bridge: fetches the settings when the last Status names others than the ones held. It fetches one
    /// at a time, and then looks at what the last Status says by then. Run it once, beside [`poll_status`].
    pub async fn follow(&self, link: &BridgeLink) -> std::convert::Infallible {
        let mut sign = self.sign.subscribe();
        sign.mark_changed();
        loop {
            sign.changed().await.expect("this cell has the sender");
            let held = self.view();
            let is_behind = match &*sign.borrow_and_update() {
                None => false,
                Some(SettingsSign::Revision(now)) => held.as_ref().map(SettingsView::revision).as_ref() != Some(now),
                // Asked again: the account may have been admitted since.
                Some(SettingsSign::Refused) => held.is_some(),
            };
            if is_behind {
                self.fetch(link).await;
            }
        }
    }

    /// Takes what `status` says of the settings, for [`follow`](Self::follow). The same again counts too, since the fetch
    /// after it may have failed.
    fn note(&self, status: &Result<BridgeResponse, ClientError>) {
        let sign = match status {
            Ok(BridgeResponse::Status { settings_revision, .. }) => SettingsSign::Revision(settings_revision.clone()),
            Err(ClientError::PermissionDenied) => SettingsSign::Refused,
            _ => return,
        };
        self.sign.send_replace(Some(sign));
    }

    /// Call with `turn` held.
    fn keep(&self, view: Option<&SettingsView>) {
        // It lists servers that another account imported, and this process never saw.
        if let Some(view) = view {
            arm_settings_view(view);
        }
        let changed = {
            let mut held = self.view.lock().unwrap();
            let changed = held.as_ref() != view;
            *held = view.cloned();
            changed
        };
        if changed {
            (self.on_change)();
        }
    }
}

/// One tick of the app's status poll: asks the bridge for its status, which the exchange commits to `link`'s cell.
/// `settings` [follows](SettingsCell::follow) it. `bound` is how long it waits for an answer before it shows that there is
/// none ([`ANSWER_BOUND`]).
pub async fn poll_status<F: Future<Output = ()>>(link: &BridgeLink, settings: &SettingsCell, bound: impl Fn() -> F) {
    settings.note(&link.send_status(&bound).await);
}

// Proxy runtime state =================================================================================================

/// The requests of this app that are to change the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnRequest {
    /// A Connect that has not left the app: it waits for the person or for an earlier request.
    ConnectNotOut,
    /// A Connect that the bridge may carry out.
    Connect,
    Disconnect,
    /// A Disconnect, while the bridge may still carry out the Connect that it took back.
    DisconnectOverConnect,
}

impl OwnRequest {
    pub fn change(self) -> OwnChange {
        match self {
            Self::ConnectNotOut => OwnChange::Connecting,
            Self::Connect => OwnChange::Connecting,
            Self::Disconnect => OwnChange::Disconnecting,
            Self::DisconnectOverConnect => OwnChange::Disconnecting,
        }
    }

    /// Whether the bridge may be connecting for it, which brings the block of Lockdown.
    fn may_connect(self) -> bool {
        match self {
            Self::ConnectNotOut => false,
            Self::Connect => true,
            Self::Disconnect => false,
            Self::DisconnectOverConnect => true,
        }
    }
}

/// What this app is doing to the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnChange {
    Connecting,
    Disconnecting,
}

impl OwnChange {
    /// As the bridge would tell of it.
    pub fn connection(self) -> ConnectionState {
        match self {
            Self::Connecting => ConnectionState::Connecting,
            Self::Disconnecting => ConnectionState::Disconnecting,
        }
    }

    /// Whether it is still to be told that this failed once the bridge is in this state. It is where nothing tells what
    /// the bridge does.
    fn failure_outlasts(self, bridge: BridgeState) -> bool {
        let Some(connection) = bridge.known_connection() else {
            return true;
        };
        match self {
            Self::Connecting => connection == ConnectionState::Stopped,
            Self::Disconnecting => connection == ConnectionState::Connected,
        }
    }
}

/// The connection as every dashboard shows it. Mirrored by `ConnectionState` in `ui/types.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShownConnection {
    Stopped,
    Connecting,
    Reconnecting,
    Connected,
    Disconnecting,
    /// Nothing runs, and the last thing this app did was a Connect that failed.
    ConnectFailed,
    /// The connection runs, and the last thing this app did was a Disconnect that failed.
    DisconnectFailed,
    /// The bridge has fallen silent, and last told of a connection, or of one that it was making or ending.
    Silent,
    /// What the bridge does is [not known yet](NoAnswer::NotYet).
    Checking,
}

impl ShownConnection {
    /// What this app does comes first, since the bridge may not know of it yet; then a bridge that did not answer, which
    /// is [named](BridgeState::notice) beside this, so that here it only says whether there is a connection to end; then
    /// the last of this app's own requests, if it has `failed`.
    fn of(bridge: BridgeState, own: Option<OwnChange>, failed: Option<OwnChange>) -> Self {
        let connection = match (own, bridge) {
            (Some(OwnChange::Connecting), _) => return Self::Connecting,
            (Some(OwnChange::Disconnecting), _) => return Self::Disconnecting,
            (None, BridgeState::Unanswered(why)) => match why {
                NoAnswer::NotYet(_) => return Self::Checking,
                NoAnswer::NoAccess(PublicReading::Current(status)) => status.connection.into(),
                NoAnswer::NoAccess(PublicReading::NothingCurrent) => return Self::Stopped,
                NoAnswer::NoAccess(PublicReading::OnlyOld) => return Self::Stopped,
                NoAnswer::Unreachable(_) => return Self::Stopped,
                NoAnswer::Silent(ConnectionState::Stopped) => return Self::Stopped,
                NoAnswer::Silent(ConnectionState::Connecting) => return Self::Silent,
                NoAnswer::Silent(ConnectionState::Reconnecting) => return Self::Silent,
                NoAnswer::Silent(ConnectionState::Connected) => return Self::Silent,
                NoAnswer::Silent(ConnectionState::Disconnecting) => return Self::Silent,
            },
            (None, BridgeState::Answered(connection)) => connection,
            (None, BridgeState::AnsweredWhileRefused(connection)) => connection,
        };
        match (connection, failed) {
            (ConnectionState::Stopped, Some(OwnChange::Connecting)) => Self::ConnectFailed,
            (ConnectionState::Stopped, Some(OwnChange::Disconnecting) | None) => Self::Stopped,
            (ConnectionState::Connecting, _) => Self::Connecting,
            (ConnectionState::Reconnecting, _) => Self::Reconnecting,
            (ConnectionState::Connected, Some(OwnChange::Disconnecting)) => Self::DisconnectFailed,
            (ConnectionState::Connected, Some(OwnChange::Connecting) | None) => Self::Connected,
            (ConnectionState::Disconnecting, _) => Self::Disconnecting,
        }
    }
}

/// Why no connection runs, if nobody asked for that. [`ProxySnapshot::breakdown_at`] decides it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Breakdown {
    /// The number of the snapshot it came with. Whoever has seen that snapshot or a later one has been told.
    pub seq: u64,
    /// Path-free, so a toast of it cannot leak PII: the bridge's own fixed sentence, or [`UPDATE_FAILED`].
    pub reason: String,
}

/// A versioned observation of the proxy's runtime state. `seq` increases
/// with every change of it; consumers (tray watcher, webview) discard
/// observations whose seq is not newer than the last applied, which makes
/// application monotone across the unordered event/poll channels.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(into = "ProxySnapshotWire")]
pub struct ProxySnapshot {
    pub seq: u64,
    /// What the last tracked exchange showed about the bridge, and so whether the proxy runs.
    pub bridge: BridgeState,
    /// The connection that the bridge last told this app of, or `Connecting` once it may have made one that no
    /// current answer tells of. It may have ended, or come back, while the bridge does not answer. `None` until the first
    /// answer.
    pub told: Option<ConnectionState>,
    /// Whether the bridge, when last asked, could still connect by itself. Not shown.
    pub startup_choice_pending: bool,
    /// Kept until the next connection.
    pub breakdown: Option<Breakdown>,
    pub lockdown: LockdownSetting,
    /// The last report of the covers. `None` until the bridge has made one. Each event after which a block may have come
    /// ends a report of none, and the bridge's next report follows it. See also [`current_cover`](Self::current_cover).
    pub cover: Option<CoverReport>,
    /// Whether a covered start (auto-connect) failed and left the host
    /// fail-closed (blocked, not leaked) while not running — a distinct blocked
    /// state (Retry / Disconnect), never silent Disconnected.
    pub blocked_until_connected: bool,
    /// See [`Registry::own_request`](crate::asked::Registry::own_request).
    pub own: Option<OwnRequest>,
    /// The last Connect or Disconnect of this app, if it has failed and nothing newer is known: nothing was asked for since,
    /// and the bridge [is as it left it](OwnChange::failure_outlasts).
    pub failed: Option<OwnChange>,
}

impl ProxySnapshot {
    pub fn connection(&self) -> ShownConnection {
        ShownConnection::of(self.bridge, self.own_change(), self.failed)
    }

    pub fn own_change(&self) -> Option<OwnChange> {
        self.own.map(OwnRequest::change)
    }

    pub fn running(&self) -> bool {
        self.bridge.running()
    }

    /// [`Self::breakdown`] once the bridge is in the state `now`. `told` is why nothing runs, as the bridge says, and
    /// `update` the text for an update that broke off, if one did.
    ///
    /// Nothing else decides that something ended by itself.
    fn breakdown_at(&self, now: BridgeState, told: Option<String>, update: Option<&'static str>) -> Option<Breakdown> {
        match now.connection() {
            ConnectionState::Connecting => return None,
            ConnectionState::Reconnecting => return None,
            ConnectionState::Connected => return None,
            ConnectionState::Disconnecting => {}
            ConnectionState::Stopped => {}
        }
        // Cleared at the next connection, so while one is held, this end has been told already.
        if self.breakdown.is_some() {
            return self.breakdown.clone();
        }
        let reason = match (self.bridge.untold_end(), self.own) {
            // Nothing was there to end.
            (ConnectionState::Stopped, _) => None,
            (ConnectionState::Disconnecting, _) => None,
            // This app asked for the end, or its Connect tells its own failure.
            (ConnectionState::Connecting, Some(_)) => None,
            (ConnectionState::Reconnecting, Some(_)) => None,
            (ConnectionState::Connected, Some(_)) => None,
            // Only the bridge knows whether its own connect broke off, or had connected before it ended.
            (ConnectionState::Connecting, None) => told,
            (ConnectionState::Reconnecting, None) => told,
            (ConnectionState::Connected, None) => update.map(str::to_owned).or(told),
        };
        reason.map(|reason| Breakdown {
            seq: self.seq + 1,
            reason,
        })
    }

    /// [`Self::told`] once the bridge is in the state `now`.
    fn told_after(&self, now: BridgeState) -> Option<ConnectionState> {
        match now {
            BridgeState::Answered(connection) => Some(connection),
            BridgeState::AnsweredWhileRefused(connection) => Some(connection),
            BridgeState::Unanswered(_) => self.told,
        }
    }

    /// Whether the bridge has told of a connection, a block or a startup choice that may still connect, since when nothing
    /// told of its end. A bridge that is gone may come back and connect again, even one whose service is not installed: an
    /// upgrade removes the service for a while.
    pub fn has_what_a_stop_ends(&self) -> bool {
        self.told_of_a_connection() || self.told_block().escapes().disconnect || self.startup_choice_pending
    }

    fn told_of_a_connection(&self) -> bool {
        self.told.is_some_and(|told| told != ConnectionState::Stopped)
    }

    /// Whether [`Self::told`] is a connection that may still run while none is shown. Then Disconnect is offered beside
    /// Connect.
    pub fn may_still_run(&self) -> bool {
        self.own.is_none() && self.told_of_a_connection() && self.bridge.may_keep_a_connection()
    }

    /// [`Self::cover`], as far as it holds while a command that has left the app may make a block.
    pub fn current_cover(&self) -> Option<CoverReport> {
        let may_connect = self.own.is_some_and(OwnRequest::may_connect);
        match self.lockdown.may_bring_a_block(may_connect) {
            true => self.cover.and_then(CoverReport::once_a_block_may_have_come),
            false => self.cover,
        }
    }

    fn cover_after_disconnect(&self) -> Option<CoverReport> {
        Some(self.cover.unwrap_or(CoverReport::NONE).after_disconnect())
    }

    /// This snapshot once the bridge has answered a Status with `answer`, and that is old: the bridge may have answered it
    /// before something that may have changed what it tells. That something may block is taken, unless a block was released
    /// since. That nothing blocks is not: what came since may have brought a block, or may have told of one.
    /// `is_lockdown_current`: nothing since may have changed Lockdown. `has_connected`: a connect has succeeded since.
    fn once_overtaken(&self, answer: &BridgeResponse, is_lockdown_current: bool, has_connected: bool) -> Option<Self> {
        // Each field of the answer is taken or is not. So name them all.
        let BridgeResponse::Status {
            lockdown_enabled,
            cover_presence,
            release_unconfirmed,
            blocked_until_connected,
            startup_choice_pending,
            // What the connection is now, only a current answer tells.
            state: _,
            error: _,
            uptime_secs: _,
            udp_proxy_available: _,
            ipv6_bypass_available: _,
            invalid_filters: _,
            // No snapshot has these.
            standing_cover_expected: _,
            settings_revision: _,
            folder_repair: _,
        } = answer
        else {
            return None;
        };
        let told = CoverReport {
            standing: *cover_presence,
            release_unconfirmed: *release_unconfirmed,
        };
        // Every event ends a report of none, so the release that made this one is the newest.
        let is_released = self.cover.is_some_and(|cover| !cover.may_block());
        let told = match is_released {
            true => Some(told.after_disconnect()),
            false => told.once_a_block_may_have_come(),
        };
        let is_block_over = is_released || has_connected;
        Some(Self {
            lockdown: match is_lockdown_current {
                true => self.lockdown.once_told(*lockdown_enabled),
                false => self.lockdown.once_told_before(),
            },
            cover: told.filter(|told| told.may_block()).or(self.cover),
            blocked_until_connected: self.blocked_until_connected || (*blocked_until_connected && !is_block_over),
            startup_choice_pending: self.startup_choice_pending || *startup_choice_pending,
            ..self.clone()
        })
    }

    /// The block on the network, as far as this account knows. What is published now is newer than what the bridge has
    /// told.
    pub fn block(&self) -> HostBlock {
        match self.bridge.published_block() {
            Some(PublicBlock::On) => HostBlock::KillSwitch,
            // It could not be ruled out.
            Some(PublicBlock::Unknown) => HostBlock::KillSwitch,
            Some(PublicBlock::Off) => HostBlock::Open,
            None => self.told_block(),
        }
    }

    /// What is known of a block once the bridge is in the state `now`: the setting of Lockdown, the covers, and whether the
    /// block of a connect that failed is there. A block that was published or had to be assumed stays possible until
    /// something newer says that there is none, as a published status without one does.
    fn block_known_at(&self, now: BridgeState) -> (LockdownSetting, Option<CoverReport>, bool) {
        let before = (self.lockdown, self.cover, self.blocked_until_connected);
        let possible = (
            self.lockdown.once_told_before(),
            self.cover.and_then(CoverReport::once_a_block_may_have_come),
            self.blocked_until_connected,
        );
        match (now.published_block(), now) {
            (Some(PublicBlock::On), _) => possible,
            (Some(PublicBlock::Unknown), _) => possible,
            (Some(PublicBlock::Off), _) => (self.lockdown, Some(CoverReport::NONE), false),
            // The next Status is to tell.
            (None, BridgeState::Unanswered(NoAnswer::NotYet(_))) => before,
            // What the bridge has told is remembered as that.
            (None, _) if self.told_after(now).is_some() => before,
            (None, _) if now.may_keep_a_block() => (self.lockdown.once_told_before(), self.cover, before.2),
            (None, _) => before,
        }
    }

    /// The block on the network, as of the last report that this account knows.
    fn told_block(&self) -> HostBlock {
        if self.blocked_until_connected {
            return HostBlock::ConnectFailed;
        }
        let has_told = self.told.is_some() || self.cover.is_some() || self.lockdown != LockdownSetting::Untold;
        match self.current_cover() {
            Some(cover) if cover.may_block() => HostBlock::KillSwitch,
            Some(_) => HostBlock::Open,
            None if !self.lockdown.may_bring_a_block(true) => HostBlock::Open,
            None if has_told || self.bridge.may_keep_a_block() => HostBlock::Untold,
            None => HostBlock::Open,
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

    /// What holds of the report once a block may have come: that something blocks, and no more that Lockdown is not engaged.
    fn once_a_block_may_have_come(self) -> Option<Self> {
        self.may_block().then_some(Self {
            standing: self.standing.once_one_may_have_come(),
            ..self
        })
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
    /// There is [no current report](ProxySnapshot::current_cover), and the bridge has told of something or
    /// [may keep a block](BridgeState::may_keep_a_block).
    Untold,
}

/// The ways out of a block: both release every cover. `disconnect` leaves Lockdown on, `unblock` turns it off. A person
/// must never be unable to release a cover, so more are offered rather than fewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscapeItems {
    pub disconnect: bool,
    pub unblock: bool,
}

impl HostBlock {
    /// What is offered over this block while nothing runs.
    pub fn escapes(self) -> EscapeItems {
        let (disconnect, unblock) = match self {
            Self::Open => (false, false),
            Self::ConnectFailed => (true, true),
            Self::KillSwitch => (true, true),
            // A Disconnect ends only what the bridge told of, and a failed one, unlike a failed Unblock, names no way out.
            Self::Untold => (false, true),
        };
        EscapeItems { disconnect, unblock }
    }
}

/// The snapshot as the webview reads it, from every channel. Mirrored by `Snapshot` in `ui/types.ts`.
#[derive(serde::Serialize)]
struct ProxySnapshotWire {
    seq: u64,
    state: ShownConnection,
    /// The text naming a bridge that did not answer.
    bridge_notice: Option<&'static str>,
    /// See [`BridgeState::answers_this_account`].
    bridge_answers: bool,
    breakdown: Option<Breakdown>,
    /// Whether a Disconnect lifts a block that the bridge told of.
    disconnect_lifts_block: bool,
    /// See [`ProxySnapshot::may_still_run`].
    may_still_run: bool,
}

impl From<ProxySnapshot> for ProxySnapshotWire {
    fn from(snap: ProxySnapshot) -> Self {
        Self {
            disconnect_lifts_block: snap.block().escapes().disconnect,
            may_still_run: snap.may_still_run(),
            seq: snap.seq,
            state: snap.connection(),
            bridge_notice: snap.bridge.notice(),
            bridge_answers: snap.bridge.answers_this_account(),
            breakdown: snap.breakdown,
        }
    }
}

/// Single owner of the GUI's view of the bridge's connection. A clone is the same cell.
#[derive(Debug, Clone)]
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
            bridge: BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Stopped)),
            told: None,
            startup_choice_pending: false,
            breakdown: None,
            lockdown: LockdownSetting::Untold,
            cover: None,
            blocked_until_connected: false,
            own: None,
            failed: None,
        });
        Self { tx }
    }

    /// Commit what `commits` commits to the cell it is handed, in one step that bumps `seq` once, and log a silence of the
    /// bridge that begins or ends with it. `released`: the
    /// exchange was a Disconnect or an Unblock that was carried out, so what failed before it is told no more.
    ///
    /// `commits` must not touch this cell: it is locked meanwhile, so no other commit is lost.
    fn commit_at_once<T>(&self, released: bool, commits: impl FnOnce(&Self) -> T) -> T {
        let mut result = None;
        let mut was_silent = false;
        let mut bridge = BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Stopped));
        self.tx.send_if_modified(|snap| {
            was_silent = snap.bridge.is_silent();
            let staged = Self {
                tx: tokio::sync::watch::channel(snap.clone()).0,
            };
            result = Some(commits(&staged));
            let mut staged = staged.snapshot();
            bridge = staged.bridge;
            if released {
                staged.failed = None;
            }
            staged.seq = snap.seq;
            if staged == *snap {
                return false;
            }
            staged.seq += 1;
            if let Some(new) = staged
                .breakdown
                .as_mut()
                .filter(|new| Some(&**new) != snap.breakdown.as_ref())
            {
                new.seq = staged.seq;
            }
            *snap = staged;
            true
        });
        match (was_silent, bridge.is_silent()) {
            (false, true) => warn!("the bridge leaves a request unanswered"),
            (true, false) => tracing::info!(?bridge, "the silence of the bridge has ended"),
            (false, false) | (true, true) => {}
        }
        result.expect("send_if_modified runs it")
    }

    /// Shows what this app is doing to the connection, and which request of it has `failed` in this step. What it does now
    /// is newer than any failure.
    pub fn show_own_request(&self, own: Option<OwnRequest>, failed: Option<OwnChange>) {
        self.tx.send_if_modified(|snap| {
            let failed = match own {
                Some(_) => None,
                None => failed.or(snap.failed),
            };
            let failed = failed.filter(|failed| failed.failure_outlasts(snap.bridge));
            if (snap.own, snap.failed) == (own, failed) {
                return false;
            }
            snap.seq += 1;
            snap.own = own;
            snap.failed = failed;
            true
        });
    }

    /// Commit an observed connection. Bumps `seq` (and wakes watchers) only when
    /// something changes. Preserves the lockdown fields: the non-Status paths that
    /// call this only know the connection, and no [`Breakdown`]. Only a connection ends the block of a connect that
    /// failed: a Start that fails early leaves it.
    pub fn commit(&self, connection: ConnectionState) {
        self.commit_bridge(BridgeState::Answered(connection), |snap| {
            (snap.cover, snap.blocked_until_connected && !connection.is_connected())
        });
    }

    /// Commit that a block may have come, unless Lockdown [rules it out](LockdownSetting::may_bring_a_block). The next
    /// Status is to report it.
    fn commit_block_possible(&self) {
        self.tx.send_if_modified(|snap| {
            let cover = snap.cover.and_then(CoverReport::once_a_block_may_have_come);
            if snap.cover == cover {
                return false;
            }
            snap.seq += 1;
            snap.cover = cover;
            true
        });
    }

    /// Commit what has become of the Lockdown setting.
    fn commit_lockdown(&self, once: impl FnOnce(LockdownSetting) -> LockdownSetting) {
        self.tx.send_if_modified(|snap| {
            let lockdown = once(snap.lockdown);
            if snap.lockdown == lockdown {
                return false;
            }
            snap.seq += 1;
            snap.lockdown = lockdown;
            true
        });
    }

    /// Commit that there may be a connection, though nothing current says so.
    fn commit_may_have_connected(&self) {
        self.tx.send_if_modified(|snap| {
            if snap.told_of_a_connection() {
                return false;
            }
            snap.seq += 1;
            snap.told = Some(ConnectionState::Connecting);
            true
        });
    }

    /// Commit [what still holds](ProxySnapshot::once_overtaken) of the answer to a Status.
    fn commit_overtaken(&self, answer: &BridgeResponse, is_lockdown_current: bool, has_connected: bool) {
        self.tx.send_if_modified(|snap| {
            let new = snap.once_overtaken(answer, is_lockdown_current, has_connected);
            let Some(new) = new.filter(|new| new != snap) else {
                return false;
            };
            *snap = ProxySnapshot {
                seq: snap.seq + 1,
                ..new
            };
            true
        });
    }

    /// Commit what a Status told of Lockdown and the block.
    fn commit_lockdown_report(&self, (enabled, cover, blocked): LockdownReport) {
        self.tx.send_if_modified(|snap| {
            let new = (snap.lockdown.once_told(enabled), Some(cover), blocked);
            if (snap.lockdown, snap.cover, snap.blocked_until_connected) == new {
                return false;
            }
            snap.seq += 1;
            (snap.lockdown, snap.cover, snap.blocked_until_connected) = new;
            true
        });
    }

    /// Commit that a Connect has succeeded, whatever has become of its connection: it ends the block of one that failed.
    fn commit_connect_succeeded(&self) {
        self.tx.send_if_modified(|snap| {
            let was_blocked = std::mem::take(&mut snap.blocked_until_connected);
            snap.seq += u64::from(was_blocked);
            was_blocked
        });
    }

    /// Commit what a Status told of the startup choice.
    pub(crate) fn commit_startup_choice(&self, pending: bool) {
        self.tx.send_if_modified(|snap| {
            if snap.startup_choice_pending == pending {
                return false;
            }
            snap.seq += 1;
            snap.startup_choice_pending = pending;
            true
        });
    }

    /// Commit a confirmed Disconnect, as [`commit`](Self::commit) commits a stopped proxy, with the cover report
    /// [`after_disconnect`](CoverReport::after_disconnect).
    pub fn commit_disconnected(&self) {
        self.commit_bridge(BridgeState::Answered(ConnectionState::Stopped), |snap| {
            (snap.cover_after_disconnect(), false)
        });
    }

    /// Commit that a Disconnect may have left a block. Which one is the next Status's to report.
    pub fn commit_block_left(&self) {
        self.tx.send_if_modified(|snap| {
            if snap.cover.is_some_and(CoverReport::may_block) {
                return false;
            }
            snap.seq += 1;
            snap.cover = Some(CoverReport {
                standing: CoverPresence::Indeterminate,
                release_unconfirmed: false,
            });
            true
        });
    }

    /// Commit that an Unblock or the turning off of Lockdown has released every block: the cover report is
    /// [`after_disconnect`](CoverReport::after_disconnect). The tunnel is as it was, and
    /// [`ReqKind::lockdown_after`] has the setting.
    fn commit_unblocked(&self) {
        self.tx.send_if_modified(|snap| {
            let (bridge, cover) = (snap.bridge.once_unblocked(), snap.cover_after_disconnect());
            if (snap.bridge, snap.cover) == (bridge, cover) && !snap.blocked_until_connected {
                return false;
            }
            snap.seq += 1;
            snap.bridge = bridge;
            snap.cover = cover;
            snap.blocked_until_connected = false;
            true
        });
    }

    /// Commit a bridge that could not be reached. What it told of a block stays: a block outlives the bridge.
    pub fn commit_unanswered(&self, service: ServiceState) {
        self.commit_bridge(BridgeState::Unanswered(NoAnswer::Unreachable(service)), |snap| {
            (snap.cover, snap.blocked_until_connected)
        });
    }

    /// Commit a refused connection.
    pub fn commit_refused(&self, reading: PublicReading) {
        self.commit_bridge_state(|_| BridgeState::Unanswered(NoAnswer::NoAccess(reading)));
    }

    /// Commit whether the bridge refuses this account. No setting of Lockdown outlives a refusal, nor does one come from
    /// what an administrator was told since.
    fn commit_refusal(&self, is_refused: bool) {
        self.tx.send_if_modified(|snap| {
            let bridge = snap.bridge.for_an_account(is_refused);
            let lockdown = match is_refused {
                true => snap.lockdown.once_refused(),
                false => snap.lockdown,
            };
            if (snap.bridge, snap.lockdown) == (bridge, lockdown) {
                return false;
            }
            snap.seq += 1;
            snap.bridge = bridge;
            snap.lockdown = lockdown;
            true
        });
    }

    /// Commit a bridge that leaves a request unanswered.
    ///
    /// That is no [event](Sightings::happened): the answer that is still to come is newer than the silence. But the bridge may
    /// have connected by itself meanwhile.
    pub fn commit_silent(&self) {
        self.commit_block_possible();
        self.commit_bridge_state(|snap| {
            BridgeState::Unanswered(NoAnswer::Silent(snap.told.unwrap_or(ConnectionState::Stopped)))
        });
    }

    /// Commit that the bridge has answered, whatever it said. `is_told_current`: see [`Sightings::is_told_current`].
    fn commit_heard(&self, is_told_current: bool, to_a_status: bool) {
        self.commit_bridge_state(|snap| snap.bridge.once_heard(snap.told, is_told_current, to_a_status));
    }

    /// Commit what says nothing about the tunnel: the bridge's last report (the connection, `breakdown`) stays. Of the block
    /// it may say [something](ProxySnapshot::block_known_at).
    fn commit_bridge_state(&self, now: impl FnOnce(&ProxySnapshot) -> BridgeState) {
        self.tx.send_if_modified(|snap| {
            let bridge = now(snap);
            let block = snap.block_known_at(bridge);
            if snap.bridge == bridge && (snap.lockdown, snap.cover, snap.blocked_until_connected) == block {
                return false;
            }
            snap.seq += 1;
            snap.bridge = bridge;
            (snap.lockdown, snap.cover, snap.blocked_until_connected) = block;
            true
        });
    }

    /// `block` makes the new [`cover`](ProxySnapshot::cover) and
    /// [`blocked_until_connected`](ProxySnapshot::blocked_until_connected) from the last snapshot.
    fn commit_bridge(&self, bridge: BridgeState, block: impl FnOnce(&ProxySnapshot) -> (Option<CoverReport>, bool)) {
        self.tx.send_if_modified(|snap| {
            let told = snap.told_after(bridge);
            let (lockdown, ..) = snap.block_known_at(bridge);
            let (cover, blocked_until_connected) = block(snap);
            let before = (snap.lockdown, snap.cover, snap.blocked_until_connected);
            if (snap.bridge, snap.told) == (bridge, told) && before == (lockdown, cover, blocked_until_connected) {
                return false;
            }
            *snap = ProxySnapshot {
                seq: snap.seq + 1,
                own: snap.own,
                failed: snap.failed,
                bridge,
                told,
                startup_choice_pending: snap.startup_choice_pending,
                breakdown: snap.breakdown_at(bridge, None, None),
                lockdown,
                cover,
                blocked_until_connected,
            };
            true
        });
    }

    /// Commit a full Status observation: the connection, why none runs as the bridge has `told`, and the lockdown fields.
    /// Bumps `seq` (waking watchers) when the connection or a lockdown field changes. A [`Breakdown`] comes only with a
    /// change of the connection.
    pub fn commit_status(
        &self,
        connection: ConnectionState,
        told: Option<String>,
        lockdown_enabled: bool,
        cover: CoverReport,
        blocked_until_connected: bool,
    ) {
        let lockdown = (lockdown_enabled, cover, blocked_until_connected);
        self.commit_told(BridgeState::Answered(connection), told, None, Some(lockdown));
    }

    /// Commit a bridge whose proxy does not run while an update has broken off: `reason` is why, if a connection was there.
    /// `told` and `lockdown` are what the Status said, if it was one: its reason, and `(enabled, cover, blocked)`. Without
    /// one the lockdown fields stay.
    pub fn commit_update_failed(
        &self,
        reason: &'static str,
        stopped: Stopped,
        told: Option<String>,
        lockdown: Option<LockdownReport>,
    ) {
        self.commit_told(stopped.state(), told, Some(reason), lockdown);
    }

    /// Commit the state of the bridge, and why nothing runs: see [`ProxySnapshot::breakdown_at`] for `told` and `update`.
    /// Without `lockdown` the lockdown fields stay.
    fn commit_told(
        &self,
        bridge: BridgeState,
        told: Option<String>,
        update: Option<&'static str>,
        lockdown: Option<LockdownReport>,
    ) {
        self.tx.send_if_modified(|snap| {
            let (le, cover, blk) = match lockdown {
                Some((le, cover, blk)) => (snap.lockdown.once_told(le), Some(cover), blk),
                None => (snap.lockdown, snap.cover, snap.blocked_until_connected),
            };
            let told_after = snap.told_after(bridge);
            if (snap.bridge, snap.told) == (bridge, told_after)
                && snap.lockdown == le
                && snap.cover == cover
                && snap.blocked_until_connected == blk
            {
                return false;
            }
            *snap = ProxySnapshot {
                seq: snap.seq + 1,
                own: snap.own,
                failed: snap.failed,
                bridge,
                told: told_after,
                startup_choice_pending: snap.startup_choice_pending,
                breakdown: snap.breakdown_at(bridge, told, update),
                lockdown: le,
                cover,
                blocked_until_connected: blk,
            };
            true
        });
    }

    /// Forget the breakdown by `reason` once the cutover resolves, even if the connection is unchanged. A toast of it has
    /// faded by itself.
    pub fn clear_update_failed(&self, reason: &'static str) {
        self.tx.send_if_modified(|snap| {
            if snap
                .breakdown
                .as_ref()
                .is_none_or(|breakdown| breakdown.reason != reason)
            {
                return false;
            }
            snap.seq += 1;
            snap.breakdown = None;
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
/// `stopped`, and the only things that end it are a bridge start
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

/// Request kinds, told apart by what their answers reveal about the proxy and its block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReqKind {
    Status,
    Start,
    Stop,
    Unblock,
    LockdownOn,
    LockdownOff,
    Other,
}

impl ReqKind {
    fn of(req: &BridgeRequest) -> Self {
        match req {
            BridgeRequest::Status => Self::Status,
            BridgeRequest::Start { .. } => Self::Start,
            BridgeRequest::Stop { .. } => Self::Stop,
            BridgeRequest::Unblock { .. } => Self::Unblock,
            BridgeRequest::LockdownOn { .. } => Self::LockdownOn,
            BridgeRequest::LockdownOff => Self::LockdownOff,
            BridgeRequest::Metrics
            | BridgeRequest::Diagnostics
            | BridgeRequest::TestServer { .. }
            | BridgeRequest::GetSettings
            | BridgeRequest::ChangeSettings(_)
            | BridgeRequest::RefreshAccess
            | BridgeRequest::ApplyUpdate { .. } => Self::Other,
        }
    }

    /// Whether the request is a Disconnect or an Unblock.
    fn releases(self) -> bool {
        match self {
            Self::Status => false,
            Self::Start => false,
            Self::Stop => true,
            Self::Unblock => true,
            Self::LockdownOn => false,
            Self::LockdownOff => false,
            Self::Other => false,
        }
    }

    /// What may be another at the bridge once it has answered this, whatever the answer.
    fn touches(self) -> Option<Touched> {
        match self {
            Self::Status => None,
            Self::Start => Some(Touched::Connection),
            Self::Stop => Some(Touched::Connection),
            Self::Unblock => Some(Touched::Lockdown),
            Self::LockdownOn => Some(Touched::Lockdown),
            Self::LockdownOff => Some(Touched::Lockdown),
            Self::Other => None,
        }
    }

    /// What a change of Lockdown turns it to. An Unblock is none: it does not wait for one that is under way.
    fn turns_lockdown(self) -> Option<bool> {
        match self {
            Self::Status => None,
            Self::Start => None,
            Self::Stop => None,
            Self::Unblock => None,
            Self::LockdownOn => Some(true),
            Self::LockdownOff => Some(false),
            Self::Other => None,
        }
    }

    /// What is known of Lockdown, which was `before`, once this request has come to its `end`.
    fn lockdown_after(self, before: LockdownSetting, end: ChangeEnd) -> LockdownSetting {
        match self {
            Self::Status => before,
            Self::Start => before,
            Self::Stop => before,
            Self::Unblock => before.once_unblocked(end),
            Self::LockdownOn => before.once_changed(end),
            Self::LockdownOff => before.once_changed(end),
            Self::Other => before,
        }
    }

    /// Whether what it shows of the connection may be older than what was committed since it began. Nothing overtakes a
    /// Stop: a Connect waits for it.
    fn can_be_overtaken(self) -> bool {
        match self {
            Self::Status => true,
            Self::Start => true,
            Self::Stop => false,
            Self::Unblock => false,
            Self::LockdownOn => false,
            Self::LockdownOff => false,
            Self::Other => false,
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
            Self::LockdownOn => false,
            Self::LockdownOff => false,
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
            Stopped::Answered => BridgeState::Answered(ConnectionState::Stopped),
            Stopped::Disconnected => BridgeState::Answered(ConnectionState::Stopped),
            Stopped::Unreachable(service) => BridgeState::Unanswered(NoAnswer::Unreachable(service)),
        }
    }
}

/// What a resolved observation, other than a refusal, says about the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolved {
    Connected,
    Connecting,
    Reconnecting,
    Disconnecting,
    Stopped(Stopped),
}

/// What a tracked exchange showed about the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observation {
    Answered(ConnectionState),
    /// The bridge carried out a Disconnect: nothing runs, and every block it could see is gone.
    Disconnected,
    /// The bridge carried out an Unblock, or turned Lockdown off: Lockdown is off, and every block it could see is gone.
    Unblocked,
    /// The bridge turned Lockdown on.
    LockdownOn,
    /// The bridge refused the connection: this account is not admitted to it.
    Refused,
    /// The exchange broke off before a reply arrived.
    Unreachable,
}

impl Observation {
    /// The state of its connection, if the bridge told of it.
    fn connection(self) -> Option<ConnectionState> {
        match self {
            Self::Answered(connection) => Some(connection),
            Self::Disconnected => Some(ConnectionState::Stopped),
            Self::Unblocked => None,
            Self::LockdownOn => None,
            Self::Refused => None,
            Self::Unreachable => None,
        }
    }

    /// Whether the bridge told of a connection, or of one that it was making.
    fn is_of_a_connection(self) -> bool {
        match self {
            Self::Answered(ConnectionState::Connecting) => true,
            Self::Answered(ConnectionState::Reconnecting) => true,
            Self::Answered(ConnectionState::Connected) => true,
            Self::Answered(ConnectionState::Stopped) => false,
            Self::Answered(ConnectionState::Disconnecting) => false,
            Self::Disconnected => false,
            Self::Unblocked => false,
            Self::LockdownOn => false,
            Self::Refused => false,
            Self::Unreachable => false,
        }
    }

    /// Whether the bridge answered the request.
    fn is_answer(self) -> bool {
        match self {
            Self::Answered(_) => true,
            Self::Disconnected => true,
            Self::Unblocked => true,
            Self::LockdownOn => true,
            Self::Refused => false,
            Self::Unreachable => false,
        }
    }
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
///   Status of no session prove nothing: the bridge is mid-restart, so the gap is expected, not a Disconnected. The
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
    let answered = |connection| Some(Observation::Answered(connection));
    match (kind, result) {
        (Other, _) => None,

        (Unblock, Ok(R::Ack)) => Some(Observation::Unblocked),
        // The block may still be there, so the way out stays in the menu.
        (Unblock, _) => None,

        (LockdownOn, Ok(R::Ack)) => Some(Observation::LockdownOn),
        (LockdownOn, _) => None,
        (LockdownOff, Ok(R::Ack)) => Some(Observation::Unblocked),
        // It may have released the block and not saved the setting: only a Status says.
        (LockdownOff, _) => None,

        (Status | Start | Stop, Err(E::NotSent(_))) => None,
        (Status | Start | Stop, Err(E::UnusableReply(_))) => None,
        (Status | Start | Stop, Err(E::PermissionDenied)) => Some(Observation::Refused),
        (Status | Start | Stop, Err(E::Connection(_))) => unreachable,
        // `send_over` replaced a pooled connection that had closed, so this one was opened for the exchange.
        (Status | Start | Stop, Err(E::Closed(_))) => unreachable,
        (Status | Start | Stop, Err(E::Transport(_))) => unreachable,
        // A version mismatch triggers self-heal; do not change the connection during the self-heal window.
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
        (Start, Err(E::WithdrawnUnsent)) => None,
        // An Unblock supersedes neither.
        (Status | Stop, Err(E::WithdrawnUnsent)) => contract_breach(kind, result),
        // Only a change of Lockdown is answered with this.
        (Status | Start | Stop, Err(E::Withdrawn)) => contract_breach(kind, result),

        // E.g. the proxy self-dies via `check_health` while the old bridge still serves.
        (Status, Ok(R::Status { state, .. })) if update_in_progress && !state.is_connected() => None,
        (Status, Ok(R::Status { state, .. })) => answered(*state),
        // The bridge's own failure to report.
        (Status, Ok(R::Error { .. })) => None,
        (Status, Ok(R::Ack)) => contract_breach(kind, result),
        (Status, Ok(R::StartFailed(_))) => contract_breach(kind, result),
        (Status, Ok(R::StopFailed(_))) => contract_breach(kind, result),
        (Status, Ok(R::Metrics { .. })) => contract_breach(kind, result),
        (Status, Ok(R::Diagnostics { .. })) => contract_breach(kind, result),
        (Status, Ok(R::TestServerResult { .. })) => contract_breach(kind, result),
        (Status, Ok(R::Settings(_))) => contract_breach(kind, result),

        (Start, Ok(R::Ack)) => answered(ConnectionState::Connected),
        (Start, Ok(R::StartFailed(failed))) => answered(connection_after(failed)),
        (Start, Ok(R::Status { .. })) => contract_breach(kind, result),
        (Start, Ok(R::StopFailed(_))) => contract_breach(kind, result),
        (Start, Ok(R::Error { .. })) => contract_breach(kind, result),
        (Start, Ok(R::Metrics { .. })) => contract_breach(kind, result),
        (Start, Ok(R::Diagnostics { .. })) => contract_breach(kind, result),
        (Start, Ok(R::TestServerResult { .. })) => contract_breach(kind, result),
        (Start, Ok(R::Settings(_))) => contract_breach(kind, result),

        (Stop, Ok(R::Ack)) => Some(Observation::Disconnected),
        // What stayed is no block, so every one was released.
        (Stop, Ok(R::StopFailed(StopError::Incomplete { left }))) if !left.iter().any(|left| left.may_block()) => {
            Some(Observation::Disconnected)
        }
        // `commit_observation` commits the block that it may have left.
        (Stop, Ok(R::StopFailed(StopError::Incomplete { .. }))) => answered(ConnectionState::Stopped),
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

/// What a Start that was answered with `failed` has left.
fn connection_after(failed: &FailedStart) -> ConnectionState {
    if failed.tried_again {
        return ConnectionState::Reconnecting;
    }
    match failed.error {
        // A failed start is rolled back bridge-side.
        StartError::Cancelled => ConnectionState::Stopped,
        StartError::NetworkBlocked => ConnectionState::Stopped,
        // An Exit ends the session.
        StartError::Exiting => ConnectionState::Stopped,
        StartError::NoServerSelected => ConnectionState::Stopped,
        StartError::SettingsUnreadable => ConnectionState::Stopped,
        StartError::UpdateUnfinished(_) => ConnectionState::Stopped,
        // Only the record of the connection failed.
        StartError::TargetNotRecorded => ConnectionState::Connected,
        StartError::Failed { .. } => ConnectionState::Stopped,
        StartError::AlreadyRunning => ConnectionState::Connected,
        StartError::Reconnecting => ConnectionState::Reconnecting,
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

/// Whether the bridge expects a standing cover, going by `status`, its answer to a Status: what its `consent_gate` for an
/// update goes by. Any other answer is logged and reads as `false`, so the person is asked for consent. The gate's 403 is
/// the authority.
pub fn standing_cover_expected(status: &Result<BridgeResponse, ClientError>) -> bool {
    match status {
        Ok(BridgeResponse::Status {
            standing_cover_expected,
            ..
        }) => *standing_cover_expected,
        Ok(other) => {
            warn!("consent gate: Status returned an unexpected reply ({other:?}); assuming no standing cover");
            false
        }
        Err(e) => {
            warn!(
                error = e as &dyn std::error::Error,
                "consent gate: Status read failed; assuming no standing cover"
            );
            false
        }
    }
}

/// The Lockdown intent, the covers and the blocked-until-connected flag a Status
/// exchange revealed, if any. Only a `Status` Ok carries them; every other
/// exchange yields None (leave the snapshot's prior fields untouched).
pub(crate) fn observed_lockdown(result: &Result<BridgeResponse, ClientError>) -> Option<LockdownReport> {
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
