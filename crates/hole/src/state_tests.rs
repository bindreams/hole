use super::*;
use crate::asked::asked_tests::{ask_as, names, taken_back};
use crate::asked::Ask;
use crate::bridge_client::ClientError;
use crate::setup::BridgeInstallStatus;
use hole_bridge::public_status::{PublicBlock, PublicConnection, PublicStatus};
use hole_common::protocol::{BridgeResponse, FailedStart, SessionSource, StartError};
use hole_common::update_marker::{Marker, MarkerInfo};

/// Why the connection ended, if it ended by itself.
fn reason(snap: &ProxySnapshot) -> Option<&str> {
    snap.breakdown.as_ref().map(|breakdown| breakdown.reason.as_str())
}

/// A report of the standing cover alone.
pub(crate) fn standing(standing: CoverPresence) -> CoverReport {
    CoverReport {
        standing,
        release_unconfirmed: false,
    }
}

fn sample_marker() -> MarkerInfo {
    marker_naming(
        cosca::identity::ProcessId::current()
            .to_record()
            .expect("persist this process's identity"),
    )
}

fn marker_naming(driver: cosca::identity::ProcessIdRecord) -> MarkerInfo {
    MarkerInfo { driver }
}

// CutoverDecision =====================================================================================================

fn present() -> Marker {
    Marker::Present(cosca::identity::ProcessId::current())
}

#[skuld::test]
fn an_absent_marker_passes_through() {
    use cosca::identity::Liveness::*;
    for driver in [Alive, Dead, Unknown] {
        assert_eq!(
            super::cutover_decision(&Marker::Absent, driver),
            super::CutoverDecision::PassThrough,
            "no cutover in flight, whatever the driver probe says"
        );
    }
}

#[skuld::test]
fn a_present_marker_with_a_live_driver_masks() {
    assert_eq!(
        super::cutover_decision(&present(), cosca::identity::Liveness::Alive),
        super::CutoverDecision::Mask
    );
}

#[skuld::test]
fn a_present_marker_with_an_unknown_driver_masks() {
    assert_eq!(
        super::cutover_decision(&present(), cosca::identity::Liveness::Unknown),
        super::CutoverDecision::Mask
    );
}

#[skuld::test]
fn a_present_marker_with_a_dead_driver_unmasks_failed() {
    assert_eq!(
        super::cutover_decision(&present(), cosca::identity::Liveness::Dead),
        super::CutoverDecision::UnmaskFailed
    );
}

#[skuld::test]
fn an_unreadable_marker_unmasks_failed() {
    // A marker whose driver cannot be identified is a claim that cannot be
    // verified. Masking it is a state with no exit: the mask suppresses both a
    // transport error and a reachable stopped, and only a bridge start
    // sweeping the marker ends it — which never happens in the wedge the marker
    // exists to catch.
    assert_eq!(
        super::cutover_decision(&Marker::Unreadable, cosca::identity::Liveness::Unknown),
        super::CutoverDecision::UnmaskFailed
    );
}

#[skuld::test]
fn an_indeterminate_marker_passes_through() {
    // Nothing established that a marker is there, so there is no cutover to
    // report — and a report would be permanent: the same io failure that
    // defeated the read defeats `clear`, so no sweep could ever retract it.
    use cosca::identity::Liveness::*;
    for driver in [Alive, Dead, Unknown] {
        assert_eq!(
            super::cutover_decision(&Marker::Indeterminate, driver),
            super::CutoverDecision::PassThrough,
            "an undetermined presence is not a cutover claim"
        );
    }
}

// ProxyStateCell ======================================================================================================

#[skuld::test]
fn cell_bumps_seq_only_on_change() {
    let cell = ProxyStateCell::new();
    assert_eq!(
        cell.snapshot(),
        ProxySnapshot {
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
        }
    );
    cell.commit(ConnectionState::Stopped);
    assert_eq!(cell.snapshot().seq, 1);
    cell.commit(ConnectionState::Stopped);
    assert_eq!(cell.snapshot().seq, 1, "no-change commit must not bump seq");
    cell.commit(ConnectionState::Connected);
    assert_eq!(
        cell.snapshot(),
        ProxySnapshot {
            seq: 2,
            bridge: BridgeState::Answered(ConnectionState::Connected),
            told: Some(ConnectionState::Connected),
            startup_choice_pending: false,
            breakdown: None,
            lockdown: LockdownSetting::Untold,
            cover: None,
            blocked_until_connected: false,
            own: None,
            failed: None,
        }
    );
    cell.commit(ConnectionState::Stopped);
    assert_eq!(
        cell.snapshot(),
        ProxySnapshot {
            seq: 3,
            bridge: BridgeState::Answered(ConnectionState::Stopped),
            told: Some(ConnectionState::Stopped),
            startup_choice_pending: false,
            breakdown: None,
            lockdown: LockdownSetting::Untold,
            cover: None,
            blocked_until_connected: false,
            own: None,
            failed: None,
        }
    );
}

#[skuld::test]
async fn cell_wakes_watchers_only_on_change() {
    let cell = ProxyStateCell::new();
    cell.commit(ConnectionState::Stopped);
    let mut rx = cell.subscribe();
    cell.commit(ConnectionState::Stopped); // no change
    assert!(!rx.has_changed().unwrap());
    cell.commit(ConnectionState::Connected);
    assert!(rx.has_changed().unwrap());
    assert_eq!(
        rx.borrow_and_update().clone(),
        ProxySnapshot {
            seq: 2,
            bridge: BridgeState::Answered(ConnectionState::Connected),
            told: Some(ConnectionState::Connected),
            startup_choice_pending: false,
            breakdown: None,
            lockdown: LockdownSetting::Untold,
            cover: None,
            blocked_until_connected: false,
            own: None,
            failed: None,
        }
    );
}

#[skuld::test]
fn commit_status_carries_lockdown_fields() {
    let cell = ProxyStateCell::new();
    // Nobody has told of them.
    let s0 = cell.snapshot();
    assert_eq!((s0.lockdown, s0.cover), (LockdownSetting::Untold, None));
    // A Status commit threads both lockdown bools alongside the state.
    cell.commit_status(
        ConnectionState::Connected,
        None,
        true,
        standing(CoverPresence::Absent),
        false,
    );
    let s1 = cell.snapshot();
    assert!(s1.running() && s1.lockdown.shown() == Some(true) && s1.cover.unwrap().standing == CoverPresence::Absent);
    assert_eq!(s1.seq, 1, "seq bumped on change");
}

#[skuld::test]
fn commit_preserves_lockdown_fields() {
    // Every Start/Stop/reconciler exchange goes through `commit` (not
    // `commit_status`); its `..*snap` must NOT clobber the lockdown warning state
    // a prior Status established (`enabled && !active` is the tray warning state).
    let cell = ProxyStateCell::new();
    cell.commit_status(
        ConnectionState::Connected,
        None,
        true,
        standing(CoverPresence::Absent),
        false,
    ); // running + lockdown enabled, not active
    let before = cell.snapshot();
    assert!(before.lockdown.shown() == Some(true) && before.cover.unwrap().standing == CoverPresence::Absent);

    cell.commit(ConnectionState::Stopped); // a Stop/transport observation knows only the state
    let after = cell.snapshot();
    assert!(!after.running(), "running flipped to false");
    assert!(
        after.lockdown.shown() == Some(true) && after.cover.unwrap().standing == CoverPresence::Absent,
        "commit must preserve the lockdown fields, got {after:?}"
    );
    assert_eq!(after.seq, before.seq + 1, "running change bumps seq");
}

#[skuld::test]
fn only_a_connection_or_a_release_ends_the_block_of_a_connect_that_failed() {
    let cell = ProxyStateCell::new();
    cell.commit_status(
        ConnectionState::Stopped,
        None,
        false,
        standing(CoverPresence::Absent),
        true,
    ); // enter the blocked state
    let before = cell.snapshot();
    assert!(before.blocked_until_connected, "precondition: blocked");

    cell.commit(ConnectionState::Stopped);
    cell.commit_unanswered(ServiceState::Unmanaged);
    assert!(cell.snapshot().blocked_until_connected, "a Start that failed early");

    let is_ended_by = |commit: fn(&ProxyStateCell)| {
        let cell = ProxyStateCell::new();
        cell.commit_status(ConnectionState::Stopped, None, false, CoverReport::NONE, true);
        let before = cell.snapshot().seq;
        commit(&cell);
        let after = cell.snapshot();
        (after.blocked_until_connected, after.seq) == (false, before + 1)
    };
    assert!(is_ended_by(|cell| cell.commit(ConnectionState::Connected)));
    assert!(is_ended_by(ProxyStateCell::commit_disconnected));
}

// error field =========================================================================================================

#[skuld::test]
fn commit_status_carries_error_on_death() {
    let cell = ProxyStateCell::new();
    cell.commit(ConnectionState::Connected); // connected
    cell.commit_status(
        ConnectionState::Stopped,
        Some("proxy task exited unexpectedly".into()),
        false,
        standing(CoverPresence::Absent),
        false,
    );
    let snap = cell.snapshot();
    assert!(!snap.running());
    assert_eq!(reason(&snap), Some("proxy task exited unexpectedly"));
    assert_eq!(snap.seq, 2, "running change bumps seq");
}

#[skuld::test]
fn reconnect_clears_death_error() {
    let cell = ProxyStateCell::new();
    cell.commit(ConnectionState::Connected);
    cell.commit_status(
        ConnectionState::Stopped,
        Some("proxy task exited unexpectedly".into()),
        false,
        standing(CoverPresence::Absent),
        false,
    );
    cell.commit(ConnectionState::Connected); // reconnect via a Start Ack
    assert_eq!(cell.snapshot().breakdown, None);
}

#[skuld::test]
fn a_death_reason_survives_a_coalesced_unreachable_bridge() {
    // The tray watcher reads only the newest snapshot. A death the reconciler saw, followed at once by a poll that
    // finds the bridge gone, must still reach it with its reason: the toast fires on that reason.
    let cell = ProxyStateCell::new();
    let mut rx = cell.subscribe();
    cell.commit(ConnectionState::Connected);
    rx.borrow_and_update();
    cell.commit_status(
        ConnectionState::Stopped,
        Some("proxy task exited unexpectedly".into()),
        false,
        standing(CoverPresence::Absent),
        false,
    );
    cell.commit_unanswered(ServiceState::Managed(BridgeInstallStatus::Installed));
    let seen = rx.borrow_and_update().clone();
    assert_eq!(
        seen.bridge,
        BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(
            BridgeInstallStatus::Installed
        )))
    );
    assert_eq!(reason(&seen), Some("proxy task exited unexpectedly"));
}

#[skuld::test]
fn proxy_snapshot_serializes_a_breakdown() {
    // The proxy-state-changed event emits the snapshot; the webview reads
    // `event.payload.breakdown`. Some -> object, None -> null (no skip).
    let some = serde_json::to_value(ProxySnapshot {
        seq: 1,
        bridge: BridgeState::Answered(ConnectionState::Stopped),
        told: Some(ConnectionState::Stopped),
        startup_choice_pending: false,
        breakdown: Some(Breakdown {
            seq: 1,
            reason: "boom".into(),
        }),
        lockdown: LockdownSetting::Told(false),
        cover: Some(CoverReport::NONE),
        blocked_until_connected: false,
        own: None,
        failed: None,
    })
    .unwrap();
    assert_eq!(some["breakdown"], serde_json::json!({ "seq": 1, "reason": "boom" }));
    let none = serde_json::to_value(ProxySnapshot {
        seq: 0,
        bridge: BridgeState::Answered(ConnectionState::Stopped),
        told: Some(ConnectionState::Stopped),
        startup_choice_pending: false,
        breakdown: None,
        lockdown: LockdownSetting::Told(false),
        cover: Some(CoverReport::NONE),
        blocked_until_connected: false,
        own: None,
        failed: None,
    })
    .unwrap();
    assert!(
        none["breakdown"].is_null(),
        "None serializes as null for the TS payload"
    );
    assert_eq!(none["state"], "stopped");
    assert!(none["bridge_notice"].is_null());
    let refused = serde_json::to_value(ProxySnapshot {
        seq: 2,
        bridge: BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::NothingCurrent)),
        told: Some(ConnectionState::Connected),
        startup_choice_pending: false,
        breakdown: None,
        lockdown: LockdownSetting::Told(false),
        cover: Some(CoverReport::NONE),
        blocked_until_connected: false,
        own: None,
        failed: None,
    })
    .unwrap();
    assert_eq!(refused["state"], "stopped");
    assert_eq!(refused["bridge_notice"], "No access to the bridge");
}

#[skuld::test]
fn observed_error_only_from_status_ok() {
    let status = Ok(BridgeResponse::Status {
        state: ConnectionState::Stopped,
        uptime_secs: 0,
        error: Some("proxy task exited unexpectedly".into()),
        invalid_filters: vec![],
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    });
    assert_eq!(
        observed_error(&status).as_deref(),
        Some("proxy task exited unexpectedly")
    );
    assert_eq!(observed_error(&Ok(BridgeResponse::Ack)), None);
    assert_eq!(observed_error(&Err(ClientError::PermissionDenied)), None);
}

// observe =============================================================================================================

fn status_resp(state: ConnectionState) -> BridgeResponse {
    BridgeResponse::Status {
        state,
        uptime_secs: 0,
        error: None,
        invalid_filters: vec![],
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    }
}

/// A Status that tells of this.
pub(crate) fn status_of(
    connection: ConnectionState,
    lockdown: bool,
    cover: CoverPresence,
    connect_failed: bool,
) -> BridgeResponse {
    let mut answer = status_resp(connection);
    let BridgeResponse::Status {
        lockdown_enabled,
        cover_presence,
        blocked_until_connected,
        ..
    } = &mut answer
    else {
        unreachable!("it is a Status");
    };
    (*lockdown_enabled, *cover_presence, *blocked_until_connected) = (lockdown, cover, connect_failed);
    answer
}

fn err_resp(msg: &str) -> BridgeResponse {
    BridgeResponse::Error { message: msg.into() }
}

pub(crate) fn transport_err() -> ClientError {
    ClientError::Connection(std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused"))
}

// BridgeLink ==========================================================================================================

use axum::routing::{get, post};
use axum::Json;
use hole_common::protocol::{
    EmptyResponse, Leftover, ServerTestOutcome, StatusResponse, TestTarget, ROUTE_START, ROUTE_STATUS, ROUTE_STOP,
};
use hyper::body::Incoming;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A socket's path that no other run has used: one may have left a file there that this run cannot open. Process ids come
/// back, so the time is in the name too. Short, as macOS takes 103 bytes.
pub(crate) fn test_socket_path(suffix: &str) -> PathBuf {
    static STARTED: std::sync::LazyLock<u128> =
        std::sync::LazyLock::new(|| std::time::UNIX_EPOCH.elapsed().unwrap().as_micros());
    std::env::temp_dir().join(format!("h{:x}-{:x}-{suffix}.sock", std::process::id(), *STARTED))
}

/// For a future that is awaited later, or dropped: the wake-up this poll asks for goes nowhere.
pub(crate) fn poll_once<F: std::future::Future + ?Sized>(future: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
    future.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}

/// An Unblock clicked now.
fn unblock(link: &BridgeLink) -> impl std::future::Future<Output = Result<BridgeResponse, ClientError>> + '_ {
    let asked = link.asks().ask_unblock();
    async move { link.unblock(&asked.request().unwrap()).await }
}

/// An Exit clicked now, to its end, with the bridge's answer to its Stop.
fn exit(link: &BridgeLink) -> impl std::future::Future<Output = Result<BridgeResponse, ClientError>> + '_ {
    let let_out = link.asks().begin_exit(|| {}).expect("no exit is under way");
    async move {
        let answer = link.stop(&let_out).await;
        let _ = link.asks().exit_ended(|| panic!("given up"), || ()).await;
        answer
    }
}

/// A Connect as it is sent under the id "x".
pub(crate) fn test_start() -> BridgeRequest {
    BridgeRequest::Start {
        attempt_id: "x".parse().unwrap(),
        source: SessionSource::Settings,
    }
}

pub(crate) fn status_response(state: ConnectionState) -> StatusResponse {
    StatusResponse {
        state,
        uptime_secs: 0,
        error: None,
        invalid_filters: Vec::new(),
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: false,
        standing_cover_expected: false,
        cover_presence: CoverPresence::Absent,
        release_unconfirmed: false,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    }
}

/// A no-op self-heal hook for `BridgeLink` tests that don't exercise a
/// version mismatch.
pub(crate) fn noop_hook() -> SelfHealHook {
    std::sync::Arc::new(|_, _| {})
}

/// Build a `BridgeLink` whose update-marker dir is a unique, never-created temp
/// path. `BridgeLink::new` would otherwise read the real system service log dir,
/// where a stray cutover marker would make the cutover decision `Mask` and hold
/// the snapshot, breaking these transport-error assertions. A non-existent dir
/// reads as "no marker" (the `read` ENOENT path), keeping every test hermetic.
pub(crate) fn test_link(socket_path: PathBuf, self_heal: SelfHealHook) -> BridgeLink {
    let marker_dir = std::env::temp_dir().join(format!(
        "hole-link-marker-{}-{}",
        std::process::id(),
        socket_path.file_name().and_then(|s| s.to_str()).unwrap_or("x")
    ));
    BridgeLink::with_service_log_dir(
        socket_path,
        marker_dir,
        self_heal,
        stopped_service(),
        nothing_published(),
    )
}

/// A service-status stub stating `status` for every read.
fn service_stub(status: BridgeInstallStatus) -> ServiceStatusProbe {
    std::sync::Arc::new(move || ServiceState::Managed(status))
}

/// For a link whose test does not turn on the public status.
pub(crate) fn nothing_published() -> PublicStatusReader {
    std::sync::Arc::new(|| None)
}

/// The place of the public status, which holds what the test publishes.
#[allow(dead_code)] // The library has no tray, whose tests use it.
#[derive(Default)]
pub(crate) struct PublicPlace(std::sync::Mutex<Option<Publication>>);

#[allow(dead_code)] // As above.
impl PublicPlace {
    pub(crate) fn publish(&self, edition: &str, status: PublicStatus) {
        *self.0.lock().unwrap() = Some(Publication {
            status,
            edition: edition.parse().unwrap(),
        });
    }

    /// The process that published has ended, or its line was taken away.
    pub(crate) fn clear(&self) {
        *self.0.lock().unwrap() = None;
    }

    pub(crate) fn reader(self: &std::sync::Arc<Self>) -> PublicStatusReader {
        let place = std::sync::Arc::clone(self);
        std::sync::Arc::new(move || place.0.lock().unwrap().clone())
    }
}

/// [`test_link`] with this reader of the public status.
#[allow(dead_code)] // As above.
pub(crate) fn test_link_reading(socket_path: PathBuf, public_status: PublicStatusReader) -> BridgeLink {
    BridgeLink {
        public_status,
        ..test_link(socket_path, noop_hook())
    }
}

/// The service manager's answer for a link whose test does not turn on it: installed, not running.
fn stopped_service() -> ServiceStatusProbe {
    service_stub(BridgeInstallStatus::Installed)
}

/// A driver-liveness stub reporting a fixed `Liveness` regardless of the marker.
fn liveness_stub(a: cosca::identity::Liveness) -> DriverLiveness {
    std::sync::Arc::new(move |_id| a)
}

/// A `BridgeLink` with an explicit service-log dir AND a stubbed driver liveness.
fn link_with(path: PathBuf, dir: &std::path::Path, a: cosca::identity::Liveness) -> BridgeLink {
    BridgeLink::with_service_log_dir_and_liveness(
        path,
        dir.to_path_buf(),
        noop_hook(),
        liveness_stub(a),
        stopped_service(),
        nothing_published(),
    )
}

/// Write the sample cutover marker into `dir`.
pub(crate) fn marker_in(dir: &std::path::Path) {
    hole_common::update_marker::claim(dir, &sample_marker(), None).unwrap();
}

/// A liveness stub that reports the driver dead AND sweeps the marker as a side
/// effect — simulating the successor sweeping the marker between the decision
/// read and the commit re-read (the "successor won" race the re-read guard covers).
fn sweeping_dead_stub(dir: PathBuf) -> DriverLiveness {
    std::sync::Arc::new(move |_m| {
        let _ = hole_common::update_marker::clear(&dir);
        cosca::identity::Liveness::Dead
    })
}

/// Serve `router` on `path`, accepting connections in a loop (BridgeLink
/// reconnects after transport errors, and a request on a connection of its own dials
/// fresh). Each connection is served on its own task so a parked handler
/// cannot block later accepts.
pub(crate) async fn serve_router(path: &std::path::Path, router: axum::Router) -> tokio::task::JoinHandle<()> {
    serve_router_on(hole_bridge::socket::LocalListener::bind(path).unwrap(), router)
}

/// [`serve_router`] on a listener the test already bound.
fn serve_router_on(listener: hole_bridge::socket::LocalListener, router: axum::Router) -> tokio::task::JoinHandle<()> {
    // Stamp the matching version unless the test already set one (mismatch
    // tests do) — otherwise the client's per-response check rejects every reply.
    let router = router.layer(axum::middleware::map_response(
        |mut resp: axum::response::Response| async move {
            if !resp.headers().contains_key("x-hole-bridge-version") {
                resp.headers_mut().insert(
                    "x-hole-bridge-version",
                    axum::http::HeaderValue::from_static(hole::version::VERSION),
                );
            }
            resp
        },
    ));
    tokio::spawn(async move {
        loop {
            let Ok(stream) = listener.accept().await else { return };
            let io = hyper_util::rt::TokioIo::new(stream);
            let router = router.clone();
            let service = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                let router = router.clone();
                async move {
                    use tower::ServiceExt;
                    let resp = router.oneshot(req.map(axum::body::Body::new)).await.unwrap();
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await;
            });
        }
    })
}

#[skuld::test]
async fn start_ack_commits_true() {
    let path = test_socket_path("start-ack");
    let router = axum::Router::new().route(ROUTE_START, post(|| async { Json(EmptyResponse {}) }));
    let _mock = serve_router(&path, router).await;

    let link = test_link(path, noop_hook());
    assert!(!link.cell().snapshot().running());
    let resp = link.send_asked(&mut link.asks().ask(Ask::Connect)).await.unwrap();
    assert!(matches!(resp, BridgeResponse::Ack));
    assert_eq!(
        link.cell().snapshot(),
        ProxySnapshot {
            seq: 3,
            bridge: BridgeState::Answered(ConnectionState::Connected),
            told: Some(ConnectionState::Connected),
            startup_choice_pending: false,
            breakdown: None,
            lockdown: LockdownSetting::Untold,
            cover: None,
            blocked_until_connected: false,
            own: None,
            failed: None,
        }
    );
}

#[skuld::test]
async fn version_mismatch_fires_hook_and_does_not_flip_running() {
    let path = test_socket_path("ver-mismatch-link");
    // Mock stamps a mismatching version (overrides serve_router's default).
    let router = axum::Router::new()
        .route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Connected)) }),
        )
        .layer(axum::middleware::map_response(
            |mut resp: axum::response::Response| async move {
                resp.headers_mut().insert(
                    "x-hole-bridge-version",
                    axum::http::HeaderValue::from_static("0.0.0-mismatch"),
                );
                resp
            },
        ));
    let _mock = serve_router(&path, router).await;

    let fired = Arc::new(AtomicUsize::new(0));
    let fired2 = fired.clone();
    let link = test_link(
        path,
        Arc::new(move |_, _| {
            fired2.fetch_add(1, Ordering::SeqCst);
        }),
    );

    link.cell().commit(ConnectionState::Connecting);
    let before = link.cell().snapshot();
    let result = link.send(PlainRequest::Status).await;
    assert!(matches!(result, Err(ClientError::VersionMismatch { .. })));
    assert_eq!(fired.load(Ordering::SeqCst), 1, "self-heal hook fires once");
    assert_eq!(link.cell().snapshot(), before, "running must not flip during self-heal");
}

#[skuld::test]
async fn transport_error_names_the_service_state() {
    use crate::setup::BridgeInstallStatus::*;
    use hole_bridge::disable_record::DisabledBy;
    for (i, status) in [
        NotInstalled,
        Installed,
        Running,
        Disabled(DisabledBy::InterruptedChange),
        Disabled(DisabledBy::Elsewhere),
        ChangeInProgress,
    ]
    .into_iter()
    .enumerate()
    {
        let path = test_socket_path(&format!("dead-{i}"));
        let _ = std::fs::remove_file(&path);
        let marker_dir = tempfile::tempdir().unwrap();
        let link = BridgeLink::with_service_log_dir(
            path,
            marker_dir.path().to_path_buf(),
            noop_hook(),
            service_stub(status),
            nothing_published(),
        );
        link.cell().commit(ConnectionState::Connected); // pretend we believed it was running
        let _ = link.send(PlainRequest::Status).await.unwrap_err();
        assert_eq!(
            link.cell().snapshot(),
            ProxySnapshot {
                seq: 2,
                bridge: BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(status))),
                told: Some(ConnectionState::Connected),
                startup_choice_pending: false,
                breakdown: None,
                lockdown: LockdownSetting::Untold,
                cover: None,
                blocked_until_connected: false,
                own: None,
                failed: None,
            },
            "{status:?}"
        );
    }
}

/// A link to `path` whose service probe counts its reads and answers "running": a bridge whose service runs.
fn link_counting_probe(path: PathBuf, marker_dir: &std::path::Path) -> (BridgeLink, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let asked2 = asked.clone();
    let link = BridgeLink::with_service_log_dir(
        path,
        marker_dir.to_path_buf(),
        noop_hook(),
        std::sync::Arc::new(move || {
            asked2.fetch_add(1, Ordering::SeqCst);
            ServiceState::Managed(BridgeInstallStatus::Running)
        }),
        nothing_published(),
    );
    (link, asked)
}

#[skuld::test]
fn the_service_manager_is_asked_off_the_async_thread() {
    // The probe spawns processes and reads the service manager: on the one thread of a current-thread runtime it
    // would stall every other task, the tray and the dashboard's commands included.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let async_thread = std::thread::current().id();
    let probe_thread = Arc::new(Mutex::new(None));
    let probe_thread2 = probe_thread.clone();
    let path = test_socket_path("probe-thread");
    let _ = std::fs::remove_file(&path);
    let marker_dir = tempfile::tempdir().unwrap();
    let link = BridgeLink::with_service_log_dir(
        path,
        marker_dir.path().to_path_buf(),
        noop_hook(),
        std::sync::Arc::new(move || {
            *probe_thread2.lock().unwrap() = Some(std::thread::current().id());
            ServiceState::Managed(BridgeInstallStatus::Installed)
        }),
        nothing_published(),
    );
    runtime.block_on(async {
        let _ = link.send(PlainRequest::Status).await.unwrap_err();
    });
    let asked_on = probe_thread.lock().unwrap().expect("the probe was asked");
    assert_ne!(asked_on, async_thread);
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(
            BridgeInstallStatus::Installed
        )))
    );
}

#[skuld::test]
async fn a_bridge_that_drops_the_connection_is_unreachable() {
    let path = test_socket_path("drops");
    let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
    let _server = tokio::spawn(async move {
        while let Ok(stream) = listener.accept().await {
            drop(stream);
        }
    });
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, asked) = link_counting_probe(path, marker_dir.path());
    let _ = link.send(PlainRequest::Status).await.unwrap_err();
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(
            BridgeInstallStatus::Running
        )))
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[skuld::test]
async fn an_answering_bridge_is_not_looked_up_in_the_service_manager() {
    let path = test_socket_path("answers");
    let router = axum::Router::new().route(
        ROUTE_STATUS,
        get(|| async { Json(status_response(ConnectionState::Stopped)) }),
    );
    let _mock = serve_router(&path, router).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let asked2 = asked.clone();
    let marker_dir = tempfile::tempdir().unwrap();
    let link = BridgeLink::with_service_log_dir(
        path,
        marker_dir.path().to_path_buf(),
        noop_hook(),
        std::sync::Arc::new(move || {
            asked2.fetch_add(1, Ordering::SeqCst);
            ServiceState::Managed(BridgeInstallStatus::Installed)
        }),
        nothing_published(),
    );
    link.send(PlainRequest::Status).await.unwrap();
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Answered(ConnectionState::Stopped)
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

#[skuld::test]
async fn a_refused_connection_commits_no_access() {
    let link = test_link(test_socket_path("refused"), noop_hook());
    link.cell().commit(ConnectionState::Connected); // believed Connected before the refusal
    record_all(&link, None, vec![(ReqKind::Status, Err(ClientError::PermissionDenied))]).await;
    let snap = link.cell().snapshot();
    assert_eq!(
        snap.bridge,
        BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::NothingCurrent))
    );
}

/// A Status answer over a stopped proxy with `cover` over the host.
fn status_with(cover: CoverReport) -> Result<BridgeResponse, ClientError> {
    Ok(BridgeResponse::Status {
        state: ConnectionState::Stopped,
        uptime_secs: 0,
        error: None,
        invalid_filters: Vec::new(),
        udp_proxy_available: true,
        ipv6_bypass_available: true,
        lockdown_enabled: true,
        standing_cover_expected: false,
        cover_presence: cover.standing,
        release_unconfirmed: cover.release_unconfirmed,
        blocked_until_connected: false,
        startup_choice_pending: false,
        settings_revision: hole_common::settings::Revision::absent(),
        folder_repair: hole_common::protocol::FolderRepair::None,
    })
}

#[skuld::test]
async fn after_a_confirmed_disconnect_a_block_is_possible_again_once_the_bridge_does_not_answer() {
    let covers = [
        standing(CoverPresence::Live),
        CoverReport {
            standing: CoverPresence::Absent,
            release_unconfirmed: true,
        },
    ];
    for (cover, elevated) in covers.into_iter().flat_map(|cover| [(cover, false), (cover, true)]) {
        let case = format!("{cover:?}, elevated: {elevated}");
        let link = test_link(test_socket_path("disconnect-then-refused"), noop_hook());
        let record = |kind, result| {
            assert!(link
                .record(
                    kind,
                    link.begin_under(kind, CutoverDecision::PassThrough),
                    &result,
                    None
                )
                .is_none())
        };
        record(ReqKind::Status, status_with(cover));
        assert_eq!(link.cell().snapshot().block(), super::HostBlock::KillSwitch, "{case}");

        if elevated {
            link.stop_answered_to_elevated_run(BridgeResponse::Ack);
        } else {
            record(ReqKind::Stop, Ok(BridgeResponse::Ack));
        }
        let snap = link.cell().snapshot();
        assert_eq!(
            (snap.block(), snap.lockdown.shown()),
            (super::HostBlock::Open, Some(true)),
            "{case}"
        );

        let refused = vec![(ReqKind::Status, Err(ClientError::PermissionDenied))];
        record_all(&link, None, refused).await;
        assert_eq!(link.cell().snapshot().block(), super::HostBlock::Untold, "{case}");

        record(ReqKind::Status, status_with(cover));
        assert_eq!(link.cell().snapshot().block(), super::HostBlock::KillSwitch, "{case}");
    }
}

/// A success proves that every block the bridge could see is gone. One it could not ask about stays in the report
/// until the next Status.
#[skuld::test]
fn a_confirmed_disconnect_keeps_only_a_presence_the_bridge_could_not_ask_about() {
    // (the standing presence before, after)
    let table = [
        (CoverPresence::Live, CoverPresence::Absent),
        (CoverPresence::Recorded, CoverPresence::Absent),
        (CoverPresence::Absent, CoverPresence::Absent),
        (CoverPresence::Indeterminate, CoverPresence::Absent),
        (CoverPresence::Unreachable, CoverPresence::Unreachable),
    ];
    for (before, after) in table {
        let cell = ProxyStateCell::new();
        let cover = CoverReport {
            standing: before,
            release_unconfirmed: true,
        };
        cell.commit_status(ConnectionState::Stopped, None, true, cover, true);

        cell.commit_disconnected();

        let snap = cell.snapshot();
        assert_eq!(snap.cover.unwrap(), standing(after), "{before:?}");
        assert!(!snap.blocked_until_connected, "{before:?}");
    }
}

#[skuld::test]
async fn a_refusal_during_an_abandoned_cutover_is_not_a_failed_update() {
    // A refusal says nothing about the tunnel, so it is no evidence the cutover wedged.
    let dir = tempfile::tempdir().unwrap();
    marker_in(dir.path());
    let link = link_with(
        test_socket_path("refused-wedge"),
        dir.path(),
        cosca::identity::Liveness::Dead,
    );
    link.cell().commit(ConnectionState::Connected);
    let start = link.begin_under(ReqKind::Status, CutoverDecision::UnmaskFailed);
    let refused = link.record(ReqKind::Status, start, &Err(ClientError::PermissionDenied), None);
    link.finish_unreached(refused.unwrap()).await;
    let snap = link.cell().snapshot();
    assert_eq!(
        snap.bridge,
        BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::NothingCurrent))
    );
    assert_eq!(snap.breakdown, None);
}

#[skuld::test]
async fn a_refusal_keeps_what_the_last_answer_said_about_the_host() {
    // Blocked-until-connected and the death reason are the bridge's own report; a refusal does not retract them. Lockdown
    // is a setting, which another account may change.
    let link = test_link(test_socket_path("refused-blocked"), noop_hook());
    link.cell().commit(ConnectionState::Connected);
    link.cell().commit_status(
        ConnectionState::Stopped,
        Some("proxy task exited unexpectedly".into()),
        true,
        standing(CoverPresence::Live),
        true,
    );
    record_all(&link, None, vec![(ReqKind::Status, Err(ClientError::PermissionDenied))]).await;
    let snap = link.cell().snapshot();
    assert_eq!(
        snap,
        ProxySnapshot {
            seq: 4,
            bridge: BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::NothingCurrent)),
            told: Some(ConnectionState::Stopped),
            startup_choice_pending: false,
            breakdown: Some(Breakdown {
                seq: 2,
                reason: "proxy task exited unexpectedly".into(),
            }),
            lockdown: LockdownSetting::Open,
            cover: Some(standing(CoverPresence::Live)),
            blocked_until_connected: true,
            own: None,
            failed: None,
        }
    );
}

#[skuld::test]
async fn transport_error_holds_snapshot_while_marker_present() {
    // End-to-end wiring: a cutover marker in the link's service log dir must make
    // a transport error hold the last snapshot (no surprise Disconnected),
    // unlike `transport_error_commits_false` above.
    let path = test_socket_path("dead-marker");
    let _ = std::fs::remove_file(&path);
    let marker_dir = tempfile::tempdir().unwrap();
    marker_in(marker_dir.path());
    let link = link_with(path, marker_dir.path(), cosca::identity::Liveness::Alive);
    link.cell().commit(ConnectionState::Connected); // believed running before the cutover gap
    let _ = link.send(PlainRequest::Status).await.unwrap_err();
    assert_eq!(
        link.cell().snapshot(),
        ProxySnapshot {
            seq: 1,
            bridge: BridgeState::Answered(ConnectionState::Connected),
            told: Some(ConnectionState::Connected),
            startup_choice_pending: false,
            breakdown: None,
            lockdown: LockdownSetting::Untold,
            cover: None,
            blocked_until_connected: false,
            own: None,
            failed: None,
        },
        "marker present => transport error holds the last snapshot"
    );
}

#[skuld::test]
async fn cutover_marker_suppresses_then_resumes_disconnected_flash() {
    // End-to-end: while the cutover marker is present, a failing Status (the
    // expected restart gap) must NOT flip the cell to Disconnected — no seq bump.
    // Once the new bridge clears the marker, the same failing Status commits
    // Disconnected. Proves the marker read flows through `observed_running`,
    // opening and closing the no-flash window with the marker.
    let path = test_socket_path("cutover-flash");
    let _ = std::fs::remove_file(&path); // dead socket: every send is a transport error
    let marker_dir = tempfile::tempdir().unwrap();
    let link = link_with(path, marker_dir.path(), cosca::identity::Liveness::Alive);
    link.cell().commit(ConnectionState::Connected); // believed Connected before the cutover
    let seq_connected = link.cell().snapshot().seq;

    // Marker SET: the failing Status must hold the Connected snapshot.
    marker_in(marker_dir.path());
    let _ = link.send(PlainRequest::Status).await.unwrap_err();
    assert_eq!(
        link.cell().snapshot().seq,
        seq_connected,
        "no Disconnected flash while the marker is set"
    );
    assert!(
        link.cell().snapshot().running(),
        "snapshot still Connected during the gap"
    );

    // Marker CLEAR: the same failing Status now commits Disconnected.
    hole_common::update_marker::clear(marker_dir.path()).unwrap();
    let _ = link.send(PlainRequest::Status).await.unwrap_err();
    assert!(
        !link.cell().snapshot().running(),
        "Disconnected commits once the marker is gone"
    );
}

// Wedged-cutover surface + clear path =================================================================================

// Wedge via transport error → UPDATE_FAILED.
#[skuld::test]
async fn wedge_transport_error_surfaces_failure() {
    let dir = tempfile::tempdir().unwrap();
    marker_in(dir.path());
    let link = link_with(
        "/nonexistent/socket".into(),
        dir.path(),
        cosca::identity::Liveness::Dead,
    );
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    let s = link.cell().snapshot();
    assert!(!s.running() && reason(&s) == Some(super::UPDATE_FAILED));
}

// Reachable a stopped Status, driver dead, marker STILL PRESENT → UPDATE_FAILED.
#[skuld::test]
async fn wedge_reachable_not_running_surfaces_failure() {
    let path = test_socket_path("wedge-reachable");
    let _m = serve_router(
        &path,
        axum::Router::new().route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Stopped)) }),
        ),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    marker_in(dir.path());
    let link = link_with(path, dir.path(), cosca::identity::Liveness::Dead);
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    let s = link.cell().snapshot();
    assert!(!s.running() && reason(&s) == Some(super::UPDATE_FAILED));
}

// A reachable stopped wedge whose Status reports a lockdown change must
// surface UPDATE_FAILED AND the new lockdown fields (not the stale prior ones).
#[skuld::test]
async fn wedge_reachable_carries_lockdown_change() {
    let path = test_socket_path("wedge-lockdown");
    let _m = serve_router(
        &path,
        axum::Router::new().route(
            ROUTE_STATUS,
            get(|| async {
                Json(StatusResponse {
                    state: ConnectionState::Stopped,
                    lockdown_enabled: true,
                    standing_cover_expected: false,
                    cover_presence: CoverPresence::Absent,
                    ..status_response(ConnectionState::Stopped)
                })
            }),
        ),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    marker_in(dir.path());
    let link = link_with(path, dir.path(), cosca::identity::Liveness::Dead);
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    let s = link.cell().snapshot();
    assert!(!s.running() && reason(&s) == Some(super::UPDATE_FAILED));
    assert!(
        s.lockdown.shown() == Some(true) && s.cover.unwrap().standing == CoverPresence::Absent,
        "the wedge Status's lockdown fields must apply, not the stale prior ones"
    );
}

// HEALTHY re-read race: marker PRESENT at decision (→ UnmaskFailed) but the
// successor sweeps it before commit → the commit-time re-read finds it gone →
// PassThrough, NO UPDATE_FAILED. Exercises the "successor won" guard: a transport
// error (dead socket) reaches the failure branch, and a stub that clears the
// marker when consulted.
#[skuld::test]
async fn healthy_swept_before_commit_no_false_failure() {
    let dir = tempfile::tempdir().unwrap();
    marker_in(dir.path());
    let link = super::BridgeLink::with_service_log_dir_and_liveness(
        "/nonexistent/socket".into(),
        dir.path().to_path_buf(),
        noop_hook(),
        sweeping_dead_stub(dir.path().to_path_buf()),
        stopped_service(),
        nothing_published(),
    );
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    let s = link.cell().snapshot();
    assert!(
        !s.running() && s.breakdown.is_none(),
        "swept marker at commit → no UPDATE_FAILED"
    );
}

// Reachable stopped DURING a cutover with a live driver → HELD (masked),
// no Disconnected flash (`observe` masks a stopped Status under Mask).
#[skuld::test]
async fn reachable_not_running_during_cutover_holds() {
    let path = test_socket_path("reachable-live");
    let _m = serve_router(
        &path,
        axum::Router::new().route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Stopped)) }),
        ),
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    marker_in(dir.path());
    let link = link_with(path, dir.path(), cosca::identity::Liveness::Alive);
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    let s = link.cell().snapshot();
    assert!(s.running(), "reachable stopped is held during a cutover");
}

// Healthy gap, driver alive → hold, no commit.
#[skuld::test]
async fn healthy_gap_holds_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    marker_in(dir.path());
    let link = link_with(
        "/nonexistent/socket".into(),
        dir.path(),
        cosca::identity::Liveness::Alive,
    );
    link.cell().commit(ConnectionState::Connected);
    let before = link.cell().snapshot().seq;
    let _ = link.send(PlainRequest::Status).await;
    assert!(link.cell().snapshot().running() && link.cell().snapshot().seq == before);
}

// A stale UPDATE_FAILED is retracted once the cutover resolves (marker gone).
#[skuld::test]
async fn update_failed_clears_when_marker_gone() {
    let path = test_socket_path("failed-clears");
    let _m = serve_router(
        &path,
        axum::Router::new().route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Stopped)) }),
        ),
    )
    .await;
    let swept = std::env::temp_dir().join(format!("hole-616-clears-nonexistent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&swept);
    let link = super::BridgeLink::with_service_log_dir_and_liveness(
        path,
        swept,
        noop_hook(),
        liveness_stub(cosca::identity::Liveness::Unknown),
        stopped_service(),
        nothing_published(),
    );
    link.cell().commit(ConnectionState::Connected);
    link.cell()
        .commit_update_failed(super::UPDATE_FAILED, Stopped::Answered, None, None); // seed a prior wedge
    assert_eq!(reason(&link.cell().snapshot()), Some(super::UPDATE_FAILED));
    let _ = link.send(PlainRequest::Status).await;
    assert!(
        link.cell().snapshot().breakdown.is_none(),
        "resolved cutover retracts the failure"
    );
}

/// A wedged cutover (bridge unreachable) under a marker whose driver record cosca refuses, read through the production
/// driver liveness: a driver nothing can assess would hold the mask for good, so the failure must surface instead.
async fn assert_wedge_surfaces_failure(case: &str, dir: &std::path::Path) {
    let link = super::BridgeLink::with_service_log_dir_and_liveness(
        "/nonexistent/socket".into(),
        dir.to_path_buf(),
        noop_hook(),
        super::production_driver_liveness(),
        stopped_service(),
        nothing_published(),
    );
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    let s = link.cell().snapshot();
    assert!(
        !s.running() && reason(&s) == Some(super::UPDATE_FAILED),
        "{case}: a wedged cutover whose driver this build cannot read must report the failed update; got {s:?}"
    );
}

// The previous release stamps its driver at an identity-record version this build refuses.
#[skuld::test]
async fn wedge_with_a_driver_record_of_another_version_surfaces_failure() {
    let dir = tempfile::tempdir().unwrap();
    let previous = r#"{"version":3,"driver":{"v":1,"platform":"windows","pid":4242,"token":"133700000000000000"}}"#;
    std::fs::write(dir.path().join(hole_common::update_marker::MARKER_FILE), previous).unwrap();
    assert_wedge_surfaces_failure("record v1", dir.path()).await;
}

#[skuld::test]
async fn wedge_with_a_driver_record_whose_pid_names_no_process_surfaces_failure() {
    let mut driver = cosca::identity::ProcessId::current()
        .to_record()
        .expect("persist this process's identity");
    driver.pid = 0;
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &marker_naming(driver), None).unwrap();
    assert_wedge_surfaces_failure("pid 0", dir.path()).await;
}

#[skuld::test]
fn commit_update_failed_is_idempotent() {
    let cell = super::ProxyStateCell::new();
    cell.commit(ConnectionState::Connected);
    cell.commit_update_failed(super::UPDATE_FAILED, Stopped::Answered, None, None);
    let a = cell.snapshot();
    assert!(!a.running() && reason(&a) == Some(super::UPDATE_FAILED));
    cell.commit_update_failed(super::UPDATE_FAILED, Stopped::Answered, None, None);
    assert_eq!(cell.snapshot().seq, a.seq);
}

#[skuld::test]
fn commit_update_failed_applies_a_lockdown_change() {
    // A wedge whose Status carried a lockdown change must surface UPDATE_FAILED
    // AND the new lockdown fields — not preserve the stale prior ones.
    let cell = super::ProxyStateCell::new();
    cell.commit_status(
        ConnectionState::Connected,
        None,
        false,
        standing(CoverPresence::Absent),
        false,
    ); // connected, no lockdown
    cell.commit_update_failed(
        super::UPDATE_FAILED,
        Stopped::Answered,
        None,
        Some((true, standing(CoverPresence::Absent), false)),
    );
    let s = cell.snapshot();
    assert!(!s.running() && reason(&s) == Some(super::UPDATE_FAILED));
    assert!(
        s.lockdown.shown() == Some(true) && s.cover.unwrap().standing == CoverPresence::Absent,
        "the wedge's lockdown fields apply"
    );
    // Re-committing the same wedge + lockdown is idempotent.
    let seq = s.seq;
    cell.commit_update_failed(
        super::UPDATE_FAILED,
        Stopped::Answered,
        None,
        Some((true, standing(CoverPresence::Absent), false)),
    );
    assert_eq!(cell.snapshot().seq, seq);
    // A lockdown change bumps seq even though running/error are unchanged.
    cell.commit_update_failed(
        super::UPDATE_FAILED,
        Stopped::Answered,
        None,
        Some((true, standing(CoverPresence::Live), false)),
    );
    let s2 = cell.snapshot();
    assert!(s2.cover.unwrap().standing != CoverPresence::Absent && s2.seq == seq + 1);
}

// Real seam, alive, through send(): held.
#[cfg(target_os = "windows")]
#[skuld::test]
async fn real_live_driver_holds_via_send() {
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &sample_marker(), None).unwrap();
    let link = super::BridgeLink::with_service_log_dir_and_liveness(
        "/nonexistent/socket".into(),
        dir.path().to_path_buf(),
        noop_hook(),
        super::production_driver_liveness(),
        stopped_service(),
        nothing_published(),
    );
    link.cell().commit(ConnectionState::Connected);
    let before = link.cell().snapshot().seq;
    let _ = link.send(PlainRequest::Status).await;
    assert!(link.cell().snapshot().running() && link.cell().snapshot().seq == before);
}

// Real seam, dead (zombie handle retained), through send(): UnmaskFailed once.
#[cfg(target_os = "windows")]
#[skuld::test]
async fn real_dead_driver_unmasks_once() {
    #[allow(clippy::disallowed_methods)] // test spawns a throwaway shell (attended)
    let mut child = std::process::Command::new("cmd").args(["/c", "exit"]).spawn().unwrap();
    // Resolve BEFORE reaping: a record can only be built from a resolvable
    // identity, and the retained handle is what keeps it resolvable afterwards.
    let cosca::identity::Resolved::Found(id) = cosca::identity::ProcessId::of(child.id()) else {
        panic!("the child must resolve while it is alive");
    };
    let record = id.to_record().expect("persist the child's identity");
    child.wait().unwrap(); // dead; `child` (handle) kept in scope below → zombie
    let dir = tempfile::tempdir().unwrap();
    hole_common::update_marker::claim(dir.path(), &marker_naming(record), None).unwrap();
    let link = super::BridgeLink::with_service_log_dir_and_liveness(
        "/nonexistent/socket".into(),
        dir.path().to_path_buf(),
        noop_hook(),
        super::production_driver_liveness(),
        stopped_service(),
        nothing_published(),
    );
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    let first = link.cell().snapshot();
    assert!(!first.running() && reason(&first) == Some(super::UPDATE_FAILED));
    let _ = link.send(PlainRequest::Status).await;
    assert_eq!(link.cell().snapshot().seq, first.seq);
    drop(child);
}

/// A link that believes the kill switch blocks, to a bridge that never answers a Start. Beside it, the Start under way: it
/// has reached the bridge.
async fn link_with_a_hung_start(name: &str) -> (Arc<BridgeLink>, impl std::future::Future + Unpin) {
    let path = test_socket_path(name);
    let arrived = Arc::new(tokio::sync::Notify::new());
    let start_arrived = Arc::clone(&arrived);
    let hang = move || async move {
        start_arrived.notify_one();
        std::future::pending::<Json<EmptyResponse>>().await
    };
    let router = axum::Router::new()
        .route(ROUTE_START, post(hang))
        .route(
            hole_common::protocol::ROUTE_UNBLOCK,
            post(|| async { Json(EmptyResponse {}) }),
        )
        .route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Connecting)) }),
        );
    let _server = serve_router(&path, router).await;
    let link = Arc::new(test_link(path, noop_hook()));
    link.cell().commit_status(
        ConnectionState::Stopped,
        None,
        true,
        standing(CoverPresence::Live),
        false,
    );
    let starting = Arc::clone(&link);
    let mut start = Box::pin(async move { starting.send_asked(&mut starting.asks().ask(Ask::Connect)).await });
    tokio::select! {
        answer = &mut start => panic!("the Start was answered: {answer:?}"),
        () = arrived.notified() => {}
    }
    (link, start)
}

/// What the dashboard polls goes over the shared client.
#[skuld::test]
async fn a_connect_that_hangs_holds_up_no_question_to_the_bridge() {
    let (link, _start) = link_with_a_hung_start("hung-connect").await;
    assert!(link.client.try_lock().is_ok(), "the Connect holds the shared client");

    let status = link.send(PlainRequest::Status).await;

    assert!(matches!(status, Ok(BridgeResponse::Status { .. })), "{status:?}");
}

/// A tokio mutex hands a released lock to whoever queued for it, so `try_lock` then fails. The lock is let go for a
/// moment at each step of the Unblock.
#[skuld::test]
async fn an_unblock_does_not_queue_for_the_shared_client() {
    let (link, _start) = link_with_a_hung_start("unblock-queue").await;
    let mut held = link.client.try_lock().expect("the Start does not hold it");
    let clicked = Arc::clone(&link);
    let click = tokio::spawn(async move { unblock(&clicked).await });

    while !click.is_finished() {
        tokio::task::yield_now().await;
        drop(held);
        held = link
            .client
            .try_lock()
            .expect("the Unblock does not wait for the shared client");
    }

    let answer = click.await.unwrap();
    assert!(matches!(answer, Ok(BridgeResponse::Ack)), "{answer:?}");
}

#[skuld::test]
async fn lockdown_on_refused_after_an_unblock_ends_as_taken_back() {
    let path = test_socket_path("withdrawn-keeps");
    let refused = post(|| async {
        let message = "Unblock Network was asked for after this".to_owned();
        (
            http::StatusCode::CONFLICT,
            Json(hole_common::protocol::ErrorResponse { message }),
        )
    });
    let router = axum::Router::new().route(hole_common::protocol::ROUTE_LOCKDOWN, refused);
    let _server = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());

    let answer = link.send_asked(&mut link.asks().ask(Ask::LockdownOn)).await;

    assert!(matches!(answer, Err(ClientError::Withdrawn)), "{answer:?}");
}

/// Another client's start is under way, and the bridge carries out each of these once it has ended. The Stop ends it.
#[skuld::test]
async fn a_request_that_waits_for_a_start_keeps_no_stop_and_no_status_waiting() {
    let update = PlainRequest::ApplyUpdate {
        payload_path: "/tmp/x.msi".into(),
        target_version: "9.9.9".into(),
        consent: true,
        sha256sums: "sums".into(),
        sha256sums_minisig: "sig".into(),
        asset_name: "x.msi".into(),
        app_dest: None,
    };
    let change = PlainRequest::ChangeSettings(hole_common::settings::SettingsChange::SetProxyHttp(true));
    for request in [Ok(change), Err(Ask::LockdownOn), Err(Ask::LockdownOff), Ok(update)] {
        let case = format!("{request:?}");
        let path = test_socket_path("waits-for-a-start");
        let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
        let ended = Arc::new(tokio::sync::Notify::new());
        let end = Arc::clone(&ended);
        let router = axum::Router::new()
            .route(
                ROUTE_STATUS,
                get(|| async { Json(status_response(ConnectionState::Connecting)) }),
            )
            .route(
                ROUTE_STOP,
                post(move || async move {
                    end.notify_one();
                    Json(EmptyResponse {})
                }),
            )
            .fallback(move || async move {
                arrived_tx.send(()).unwrap();
                ended.notified().await;
                Json(EmptyResponse {})
            });
        let _server = serve_router(&path, router).await;
        let link = Arc::new(test_link(path, noop_hook()));
        let sending = Arc::clone(&link);
        let waits = tokio::spawn(async move {
            match request {
                Ok(request) => sending.send(request).await,
                Err(ask) => sending.send_asked(&mut sending.asks().ask(ask)).await,
            }
        });
        arrived.recv().await.expect("the request arrives");

        assert!(link.client.try_lock().is_ok(), "{case}: a Status would wait behind it");
        let status = link.send(PlainRequest::Status).await;
        assert!(
            matches!(status, Ok(BridgeResponse::Status { .. })),
            "{case}: {status:?}"
        );
        assert!(!waits.is_finished(), "{case}: setup");
        let stop = link.stop(&[]).await;
        assert!(matches!(stop, Ok(BridgeResponse::Ack)), "{case}: {stop:?}");
        let _ = waits.await.unwrap();
    }
}

/// The Stop names the Connect that the bridge has, and no other. A "Lockdown on" that waits
/// behind the Connect is kept, and a Connect whose page has not sent it yet is not sent after the Stop.
#[skuld::test]
async fn an_exit_takes_back_the_connects_and_keeps_a_lockdown_on() {
    use hole_common::protocol::{StopRequest, ROUTE_LOCKDOWN};
    let path = test_socket_path("exit-connects");
    let log = Arc::new(Mutex::new(Vec::new()));
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let cancelled = Arc::new(tokio::sync::Notify::new());
    let cancel = Arc::clone(&cancelled);
    let (lockdowns, stops) = (Arc::clone(&log), Arc::clone(&log));
    let router = axum::Router::new()
        .route(
            ROUTE_START,
            post(move || async move {
                arrived_tx.send(()).unwrap();
                cancelled.notified().await;
                (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    Json(StartError::Cancelled.not_tried_again()),
                )
            }),
        )
        .route(
            ROUTE_STOP,
            post(move |Json(stop): Json<StopRequest>| async move {
                let ids: Vec<_> = stop.supersedes.iter().map(ToString::to_string).collect();
                stops.lock().unwrap().push(format!("stop {ids:?}"));
                cancel.notify_one();
                Json(EmptyResponse {})
            }),
        )
        .route(
            ROUTE_LOCKDOWN,
            post(move || async move {
                lockdowns.lock().unwrap().push("lockdown".to_owned());
                Json(EmptyResponse {})
            }),
        );
    let _server = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    let mut asked = ask_as(link.asks(), Ask::Connect, "sent");
    let mut start = Box::pin(link.send_asked(&mut asked));
    tokio::select! {
        answer = &mut start => panic!("the Start was answered: {answer:?}"),
        _ = arrived.recv() => {}
    }
    let lockdown_on = ask_as(link.asks(), Ask::LockdownOn, "lockdown");
    let mut toggle = Box::pin(async {
        let mut lockdown_on = lockdown_on;
        link.send_asked(&mut lockdown_on).await
    });
    assert!(poll_once(toggle.as_mut()).is_pending());
    let mut exit = Box::pin(exit(&link));

    assert!(poll_once(exit.as_mut()).is_pending());
    assert_eq!(taken_back(link.asks()), ["sent"]);
    let (start, toggle, exit) = tokio::join!(start, toggle, exit);
    assert!(
        matches!(&start, Ok(BridgeResponse::StartFailed(failed)) if failed.error == StartError::Cancelled),
        "{start:?}"
    );
    assert!(matches!(toggle, Ok(BridgeResponse::Ack)), "{toggle:?}");
    assert!(matches!(exit, Ok(BridgeResponse::Ack)), "{exit:?}");
    assert_eq!(*log.lock().unwrap(), [r#"stop ["sent"]"#, "lockdown"]);
}

/// A link that shows a connection, to a bridge that carries out a Stop at once.
async fn link_to_exit(name: &str) -> BridgeLink {
    let path = test_socket_path(name);
    let router = axum::Router::new().route(ROUTE_STOP, post(|| async { Json(EmptyResponse {}) }));
    let _server = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    link.cell().commit(ConnectionState::Connected);
    link
}

/// The process ends when the Exit returns, and what was clicked before that and has not been sent is lost. Each request
/// is held where its task has not run yet.
#[skuld::test]
async fn an_exit_waits_for_what_was_clicked_before_and_during_it() {
    type Click = fn(&Asks) -> Box<dyn std::any::Any>;
    let clicks: [(&str, Click); 3] = [
        ("Lockdown on", |asks| Box::new(asks.ask(Ask::LockdownOn))),
        ("Lockdown off", |asks| Box::new(asks.ask(Ask::LockdownOff))),
        ("Unblock", |asks| Box::new(asks.ask_unblock())),
    ];
    let mut lost = Vec::new();
    for (what, click) in clicks {
        let link = link_to_exit("exit-waits").await;
        let mut told = link.cell().subscribe();
        let before = click(link.asks());
        let mut exit = Box::pin(exit(&link));

        // The Stop is committed in the poll of `exit` in which it would return.
        tokio::select! {
            biased;
            _ = &mut exit => {
                lost.push(what);
                continue;
            }
            told = told.changed() => told.unwrap(),
        }
        assert!(!link.cell().snapshot().running(), "{what}: the Stop is not held up");

        let during = click(link.asks());
        drop(before);
        assert!(
            poll_once(exit.as_mut()).is_pending(),
            "{what}: one clicked during the Exit is lost"
        );
        drop(during);
        let answer = exit.await;
        assert!(matches!(answer, Ok(BridgeResponse::Ack)), "{what}: {answer:?}");
    }
    assert!(lost.is_empty(), "lost: {lost:?}");
}

/// A Connect may wait for an answer of the person, or for a bridge that never gives one.
#[skuld::test]
async fn an_exit_does_not_wait_for_a_connect() {
    let link = link_to_exit("exit-connect").await;
    let connect = link.asks().ask(Ask::Connect);
    let exit = exit(&link);
    let mut told = link.cell().subscribe();

    tokio::select! {
        biased;
        answer = exit => assert!(matches!(answer, Ok(BridgeResponse::Ack)), "{answer:?}"),
        _ = told.changed() => panic!("the Stop was answered, and the Exit waits for the Connect"),
    }
    assert!(connect.is_withdrawn());
}

/// The bridge holds the Exit's Stop when the person clicks Connect, in the tray and in the dashboard.
#[skuld::test]
async fn a_connect_clicked_during_an_exit_is_not_carried_out() {
    let path = test_socket_path("exit-late-connect");
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let answer = Arc::new(tokio::sync::Notify::new());
    let answered = Arc::clone(&answer);
    let starts = Arc::new(AtomicUsize::new(0));
    let started = Arc::clone(&starts);
    let router = axum::Router::new()
        .route(
            ROUTE_STOP,
            post(move || async move {
                arrived_tx.send(()).unwrap();
                answered.notified().await;
                Json(EmptyResponse {})
            }),
        )
        .route(
            ROUTE_START,
            post(move || async move {
                started.fetch_add(1, Ordering::SeqCst);
                Json(EmptyResponse {})
            }),
        );
    let _server = serve_router(&path, router).await;
    let link = Arc::new(test_link(path, noop_hook()));
    let mut exit = Box::pin(exit(&link));
    tokio::select! {
        answer = &mut exit => panic!("the Stop was answered: {answer:?}"),
        _ = arrived.recv() => {}
    }

    let mut asked = link.asks().ask(Ask::Connect);
    let mut connect = Box::pin(link.send_asked(&mut asked));
    // It may not wait in line behind the Stop.
    let waits = poll_once(connect.as_mut());
    answer.notify_one();
    let exit = match waits {
        std::task::Poll::Ready(connect) => {
            assert!(matches!(connect, Err(ClientError::WithdrawnUnsent)), "{connect:?}");
            exit.await
        }
        std::task::Poll::Pending => tokio::join!(exit, connect).0,
    };

    assert!(matches!(exit, Ok(BridgeResponse::Ack)), "{exit:?}");
    assert_eq!(starts.load(Ordering::SeqCst), 0, "Hole connects while it exits");
    assert!(!link.cell().snapshot().running());
}

/// What bounds an Exit's wait: the bridge ends with the change of Lockdown it was sent, whose connection then breaks.
#[skuld::test]
async fn an_exit_ends_when_the_bridge_goes_with_a_change_of_lockdown() {
    use tokio::io::AsyncReadExt;
    let path = test_socket_path("exit-bridge-gone");
    let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
    let link = Arc::new(test_link(path, noop_hook()));
    let mut asked = link.asks().ask(Ask::LockdownOff);
    let sending = Arc::clone(&link);
    let change = tokio::spawn(async move { sending.send_asked(&mut asked).await });
    let mut stream = listener.accept().await.unwrap();
    stream.read_u8().await.unwrap();
    drop(listener);
    let mut exit = Box::pin(exit(&link));
    assert!(poll_once(exit.as_mut()).is_pending());

    drop(stream);

    let (change, exit) = tokio::join!(change, exit);
    let change = change.unwrap();
    assert!(matches!(change, Err(ClientError::Transport(_))), "{change:?}");
    assert!(exit.is_err(), "{exit:?}");
}

#[skuld::test]
async fn unblocks_are_answered_and_shown_while_another_request_hangs() {
    let (link, _start) = link_with_a_hung_start("unblock-hung").await;

    let clicks = tokio::join!(unblock(&link), unblock(&link));

    assert!(
        matches!(clicks, (Ok(BridgeResponse::Ack), Ok(BridgeResponse::Ack))),
        "{clicks:?}"
    );
    let snap = link.cell().snapshot();
    assert_eq!(
        (snap.lockdown.shown() == Some(true), snap.cover.unwrap(), snap.block()),
        (false, CoverReport::NONE, HostBlock::Open)
    );
}

/// The Unblock names the hung Start, on the wire, and so does every Unblock until the Start is answered.
#[skuld::test]
async fn an_unblock_names_the_request_that_hangs() {
    let path = test_socket_path("unblock-names");
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let answer = Arc::new(tokio::sync::Notify::new());
    let answered = Arc::clone(&answer);
    let named = Arc::new(Mutex::new(Vec::new()));
    let names = Arc::clone(&named);
    let router = axum::Router::new()
        .route(
            ROUTE_START,
            post(move || async move {
                arrived_tx.send(()).unwrap();
                answered.notified().await;
                Json(EmptyResponse {})
            }),
        )
        .route(
            hole_common::protocol::ROUTE_UNBLOCK,
            post(
                move |Json(body): Json<hole_common::protocol::UnblockRequest>| async move {
                    names.lock().unwrap().push(body.supersedes);
                    Json(EmptyResponse {})
                },
            ),
        );
    let _server = serve_router(&path, router).await;
    let link = Arc::new(test_link(path, noop_hook()));
    let starting = Arc::clone(&link);
    let mut asked = ask_as(link.asks(), Ask::Connect, "x");
    let start = tokio::spawn(async move { starting.send_asked(&mut asked).await });
    arrived.recv().await.expect("the Start arrives");

    unblock(&link).await.unwrap();
    unblock(&link).await.unwrap();
    answer.notify_one();
    start.await.unwrap().unwrap();
    unblock(&link).await.unwrap();

    let named = named.lock().unwrap();
    let named: Vec<Vec<&str>> = named
        .iter()
        .map(|ids| ids.iter().map(AttemptId::as_str).collect())
        .collect();
    assert_eq!(named, [vec!["x"], vec!["x"], vec![]]);
}

/// The bridge may read a request whose connection broke, so the Unblock names it. One that never left is not named.
#[skuld::test]
async fn an_unblock_names_a_request_whose_answer_was_lost_and_none_that_never_left() {
    use tokio::io::AsyncReadExt;
    for ask in [Ask::Connect, Ask::LockdownOn] {
        let path = test_socket_path("unblock-names-lost");
        let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
        let bridge = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            stream.read_u8().await.unwrap();
        });
        let link = test_link(path, noop_hook());
        let lost = link.send_asked(&mut ask_as(link.asks(), ask, "x")).await;
        bridge.await.unwrap();
        assert!(matches!(lost, Err(ClientError::Transport(_))), "{lost:?}");
        assert_eq!(names(link.asks()), ["x"]);

        let link = test_link(test_socket_path("unblock-names-nobody"), noop_hook());
        let unsent = link.send_asked(&mut link.asks().ask(ask)).await;
        assert!(matches!(unsent, Err(ClientError::Connection(_))), "{unsent:?}");
        assert!(names(link.asks()).is_empty());
    }
}

/// Of what waits for a Connect past an Unblock, turning Lockdown on is held back, and turning it off is not.
#[skuld::test]
async fn only_lockdown_on_is_not_sent_past_an_unblock() {
    let (link, connects) = link_to_a_running_bridge("lockdown-withdrawn").await;
    let _connect = link.asks().ask(Ask::Connect);
    let mut asked = link.asks().ask(Ask::LockdownOn);
    let mut on = Box::pin(link.send_asked(&mut asked));
    assert!(poll_once(on.as_mut()).is_pending());
    let mut asked_off = link.asks().ask(Ask::LockdownOff);
    let mut off = Box::pin(link.send_asked(&mut asked_off));
    assert!(poll_once(off.as_mut()).is_pending());

    unblock(&link).await.unwrap();
    let (on, off) = tokio::join!(on, off);

    assert_eq!(*connects.lockdowns.lock().unwrap(), [false], "{on:?}");
    assert!(matches!(on, Err(ClientError::WithdrawnUnsent)), "{on:?}");
    assert!(matches!(off, Ok(BridgeResponse::Ack)), "{off:?}");
}

/// What the bridge of [`link_to_a_running_bridge`] was sent: how many Starts, and each change of Lockdown.
#[derive(Default)]
struct Connects {
    starts: AtomicUsize,
    lockdowns: Mutex<Vec<bool>>,
}

/// A link to a bridge whose proxy runs.
async fn link_to_a_running_bridge(name: &str) -> (BridgeLink, Arc<Connects>) {
    let path = test_socket_path(name);
    let connects = Arc::new(Connects::default());
    let (starts, lockdowns) = (Arc::clone(&connects), Arc::clone(&connects));
    let router = axum::Router::new()
        .route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Connected)) }),
        )
        .route(
            hole_common::protocol::ROUTE_UNBLOCK,
            post(|| async { Json(EmptyResponse {}) }),
        )
        .route(
            ROUTE_START,
            post(move || async move {
                starts.starts.fetch_add(1, Ordering::SeqCst);
                Json(EmptyResponse {})
            }),
        )
        .route(
            hole_common::protocol::ROUTE_LOCKDOWN,
            post(
                move |Json(change): Json<hole_common::protocol::LockdownRequest>| async move {
                    lockdowns.lockdowns.lock().unwrap().push(change.enabled);
                    Json(EmptyResponse {})
                },
            ),
        );
    let _server = serve_router(&path, router).await;
    (test_link(path, noop_hook()), connects)
}

/// Connect is clicked, waits for a change of the settings, and Unblock is clicked after it.
#[skuld::test]
async fn a_start_that_waited_past_an_unblock_is_not_sent() {
    let (link, connects) = link_to_a_running_bridge("start-withdrawn").await;
    let change = link.asks().ask_change(crate::asked::Change::Settings, None);
    let mut asked = link.asks().ask(Ask::Connect);
    let mut start = Box::pin(link.send_asked(&mut asked));
    assert!(poll_once(start.as_mut()).is_pending());

    let answer = unblock(&link).await;
    assert!(matches!(answer, Ok(BridgeResponse::Ack)), "{answer:?}");
    let before = link.cell().snapshot();
    drop(change);
    let start = start.await;

    assert_eq!(
        connects.starts.load(Ordering::SeqCst),
        0,
        "the bridge was sent a Start: {start:?}"
    );
    assert!(matches!(start, Err(ClientError::WithdrawnUnsent)), "{start:?}");
    assert_eq!(link.cell().snapshot(), before, "nothing was exchanged");
}

/// A link to a bridge that logs each request it answers, and answers an Unblock once `answer` fires.
struct HeldUnblock {
    link: BridgeLink,
    log: Arc<Mutex<Vec<&'static str>>>,
    arrived: Arc<tokio::sync::Notify>,
    answer: tokio::sync::oneshot::Sender<()>,
}

async fn link_with_a_held_unblock(name: &str) -> HeldUnblock {
    use hole_common::protocol::{ROUTE_LOCKDOWN, ROUTE_UNBLOCK};
    let path = test_socket_path(name);
    let log = Arc::new(Mutex::new(Vec::new()));
    let (answer, answered) = tokio::sync::oneshot::channel::<()>();
    let answered = Arc::new(Mutex::new(Some(answered)));
    let logging = |what: &'static str| {
        let log = Arc::clone(&log);
        move || async move {
            log.lock().unwrap().push(what);
            Json(EmptyResponse {})
        }
    };
    let arrived = Arc::new(tokio::sync::Notify::new());
    let (unblocks, unblock_arrived) = (Arc::clone(&log), Arc::clone(&arrived));
    let unblock = move || async move {
        unblock_arrived.notify_one();
        let answered = answered.lock().unwrap().take().expect("one Unblock is sent");
        answered.await.unwrap();
        unblocks.lock().unwrap().push("unblocked");
        Json(EmptyResponse {})
    };
    let statuses = Arc::clone(&log);
    let status = move || async move {
        statuses.lock().unwrap().push("status");
        Json(status_response(ConnectionState::Stopped))
    };
    let router = axum::Router::new()
        .route(ROUTE_UNBLOCK, post(unblock))
        .route(ROUTE_START, post(logging("start")))
        .route(ROUTE_LOCKDOWN, post(logging("lockdown")))
        .route(ROUTE_STATUS, get(status));
    let _server = serve_router(&path, router).await;
    HeldUnblock {
        link: test_link(path, noop_hook()),
        log,
        arrived,
        answer,
    }
}

/// Unblock is clicked, then Connect or "Lockdown on", then the other of the two.
#[skuld::test]
async fn a_request_asked_for_during_an_unblock_is_sent_after_it_and_before_later_ones() {
    for (name, ask, then, order) in [
        (
            "order-start",
            Ask::Connect,
            Ask::LockdownOn,
            ["unblocked", "start", "lockdown"],
        ),
        (
            "order-lockdown",
            Ask::LockdownOn,
            Ask::Connect,
            ["unblocked", "lockdown", "start"],
        ),
    ] {
        let HeldUnblock {
            link,
            log,
            arrived,
            answer,
        } = link_with_a_held_unblock(name).await;
        let mut unblock = Box::pin(unblock(&link));
        tokio::select! {
            answer = &mut unblock => panic!("it was answered: {answer:?}"),
            () = arrived.notified() => {}
        }
        let link = &link;
        let send = |mut asked: Asked| async move { link.send_asked(&mut asked).await };
        let mut request = Box::pin(send(ask_as(link.asks(), ask, "x")));
        assert!(poll_once(request.as_mut()).is_pending());
        let mut later = Box::pin(send(link.asks().ask(then)));
        assert!(poll_once(later.as_mut()).is_pending());

        answer.send(()).unwrap();
        let (unblock, request, later) = tokio::join!(unblock, request, later);

        assert!(matches!(unblock, Ok(BridgeResponse::Ack)), "{unblock:?}");
        assert!(matches!(request, Ok(BridgeResponse::Ack)), "{request:?}");
        assert!(matches!(later, Ok(BridgeResponse::Ack)), "{later:?}");
        assert_eq!(*log.lock().unwrap(), order);
    }
}

#[derive(Debug, Clone, Copy)]
enum TakeBack {
    Disconnect,
    Unblock,
}

/// A Connect is taken back while it waits for an Unblock that is never answered, or for a change of the settings.
#[skuld::test]
async fn a_connect_that_waits_ends_at_once_when_it_is_taken_back_and_the_bridge_hears_of_neither() {
    for take_back in [TakeBack::Disconnect, TakeBack::Unblock] {
        for waits_for in ["unblock", "change"] {
            let case = format!("{take_back:?} while it waits for the {waits_for}");
            let HeldUnblock { link, log, .. } = link_with_a_held_unblock("take-back").await;
            let _open = (waits_for == "unblock").then(|| link.asks().ask_unblock());
            let _busy = (waits_for == "change").then(|| link.asks().ask_change(crate::asked::Change::Settings, None));
            let mut asked = ask_as(link.asks(), Ask::Connect, "x");
            let mut start = Box::pin(link.send_asked(&mut asked));
            assert!(poll_once(start.as_mut()).is_pending(), "{case}");

            let _second: Box<dyn std::any::Any> = match take_back {
                TakeBack::Disconnect => Box::new(link.asks().ask_disconnect()),
                TakeBack::Unblock => Box::new(link.asks().ask_unblock()),
            };

            let ended = poll_once(start.as_mut());
            assert!(
                matches!(ended, std::task::Poll::Ready(Err(ClientError::WithdrawnUnsent))),
                "{case}: {ended:?}"
            );
            assert!(log.lock().unwrap().is_empty(), "{case}");
        }
    }
}

/// The bridge behind a new connection may have started after the Unblock, and refuses nothing for it.
#[skuld::test]
async fn a_connect_taken_back_while_a_connection_opens_is_not_sent_on_it() {
    let HeldUnblock { link, log, .. } = link_with_a_held_unblock("take-back-dial").await;
    let mut asked = ask_as(link.asks(), Ask::Connect, "x");
    asked.let_out().unwrap();
    let _unblock = link.asks().ask_unblock();

    let mut start = link.begin(ReqKind::Start);
    let sent = link.send_over(&mut None, test_start(), Some(&asked), &mut start).await;

    assert!(matches!(sent, Err(ClientError::WithdrawnUnsent)), "{sent:?}");
    assert!(log.lock().unwrap().is_empty());
}

/// However it ends: what was asked for after it goes on.
#[skuld::test]
async fn an_unblock_that_reaches_nobody_holds_nothing_up() {
    let link = test_link(test_socket_path("unblock-nobody-order"), noop_hook());
    let unblock = link.asks().ask_unblock();
    let later = link.asks().ask(Ask::Connect);
    assert!(poll_once(Box::pin(later.earlier_over()).as_mut()).is_pending());

    let answer = link.unblock(&unblock.request().unwrap()).await;
    drop(unblock);

    assert!(matches!(answer, Err(ClientError::Connection(_))), "{answer:?}");
    assert!(poll_once(Box::pin(later.earlier_over()).as_mut()).is_ready());
}

/// A success says that Lockdown is off and every block the bridge could see is gone, and nothing about the tunnel.
/// Every other outcome leaves the way out in the menu. Lockdown is not known to be on once the bridge may have turned it off.
#[skuld::test]
async fn an_unblock_commits_only_its_success() {
    for outcome in EVERY_OUTCOME {
        for decision in [
            CutoverDecision::PassThrough,
            CutoverDecision::Mask,
            CutoverDecision::UnmaskFailed,
        ] {
            let link = test_link(test_socket_path("unblock-table"), noop_hook());
            let s0 = before();
            link.cell().commit_status(
                ConnectionState::Connected,
                None,
                s0.lockdown.shown() == Some(true),
                s0.cover.unwrap(),
                s0.blocked_until_connected,
            );
            let unreached = link.record(
                ReqKind::of(&BridgeRequest::Unblock { supersedes: vec![] }),
                link.begin_under(ReqKind::Unblock, decision),
                &outcome.make().await,
                None,
            );
            assert!(unreached.is_none(), "{outcome:?} / {decision:?}");
            let expected = match outcome {
                Outcome::Ack => ProxySnapshot {
                    seq: 2,
                    own: None,
                    lockdown: LockdownSetting::Told(false),
                    cover: Some(CoverReport::NONE),
                    blocked_until_connected: false,
                    ..s0
                },
                Outcome::PermissionDenied => ProxySnapshot {
                    seq: 2,
                    lockdown: LockdownSetting::Open,
                    bridge: BridgeState::AnsweredWhileRefused(ConnectionState::Connected),
                    ..s0
                },
                _ if outcome.is_not_carried_out() => s0,
                _ => ProxySnapshot {
                    seq: 2,
                    lockdown: LockdownSetting::Open,
                    ..s0
                },
            };
            assert_eq!(link.cell().snapshot(), expected, "{outcome:?} / {decision:?}");
        }
    }
}

/// Every other outcome leaves Lockdown as it was last reported, or open once the bridge may have changed it.
#[skuld::test]
async fn a_change_of_lockdown_commits_only_its_success() {
    let on = BridgeRequest::LockdownOn {
        attempt_id: AttemptId::mint(),
    };
    for (request, enabled) in [(on, true), (BridgeRequest::LockdownOff, false)] {
        for outcome in EVERY_OUTCOME {
            for decision in [
                CutoverDecision::PassThrough,
                CutoverDecision::Mask,
                CutoverDecision::UnmaskFailed,
            ] {
                let link = test_link(test_socket_path("lockdown-table"), noop_hook());
                let s0 = ProxySnapshot {
                    lockdown: LockdownSetting::Told(!enabled),
                    ..before()
                };
                link.cell().commit_status(
                    ConnectionState::Connected,
                    None,
                    s0.lockdown.shown() == Some(true),
                    s0.cover.unwrap(),
                    s0.blocked_until_connected,
                );
                let unreached = link.record(
                    ReqKind::of(&request),
                    link.begin_under(ReqKind::of(&request), decision),
                    &outcome.make().await,
                    None,
                );
                assert!(unreached.is_none(), "{request:?} / {outcome:?} / {decision:?}");
                // That it was asked is a snapshot of its own.
                let s0 = ProxySnapshot { seq: 3, ..s0 };
                let expected = match (outcome, enabled) {
                    (Outcome::Ack, true) => ProxySnapshot {
                        lockdown: LockdownSetting::Told(true),
                        ..s0
                    },
                    // It releases every block, as an Unblock does.
                    (Outcome::Ack, false) => ProxySnapshot {
                        lockdown: LockdownSetting::Told(false),
                        cover: Some(CoverReport::NONE),
                        blocked_until_connected: false,
                        ..s0
                    },
                    (Outcome::PermissionDenied, _) => ProxySnapshot {
                        lockdown: LockdownSetting::Open,
                        bridge: BridgeState::AnsweredWhileRefused(ConnectionState::Connected),
                        ..s0
                    },
                    _ if outcome.is_not_carried_out() => s0,
                    _ => ProxySnapshot {
                        lockdown: LockdownSetting::Open,
                        ..s0
                    },
                };
                assert_eq!(
                    link.cell().snapshot(),
                    expected,
                    "{request:?} / {outcome:?} / {decision:?}"
                );
            }
        }
    }
}

/// The bridge may have answered it before the refusal, so it says neither that the account has access now nor, if it tells
/// of Lockdown, what that is now.
#[skuld::test]
fn an_answer_to_a_request_from_before_a_refusal_brings_back_nothing_that_it_ended() {
    let ack = || Ok(BridgeResponse::Ack);
    let status = || status_of(ConnectionState::Connected, false, CoverPresence::Absent, false);
    let late: [(ReqKind, Result<BridgeResponse, ClientError>); 4] = [
        (ReqKind::Status, Ok(status())),
        (ReqKind::Other, ack()),
        (ReqKind::LockdownOn, ack()),
        (ReqKind::Unblock, ack()),
    ];
    for (kind, answer) in late {
        let link = test_link(test_socket_path("late"), noop_hook());
        record_status(&link, Ok(status()));
        let sent = link.begin(kind);
        let refused = Err(ClientError::PermissionDenied);
        let _unread = link.record(ReqKind::Start, link.begin(ReqKind::Start), &refused, None);

        assert!(link.record(kind, sent, &answer, None).is_none(), "{kind:?}");

        let snap = link.cell().snapshot();
        assert_eq!(
            (snap.bridge.answers_this_account(), snap.lockdown.shown()),
            (false, None),
            "{kind:?}"
        );

        // A request from after it does.
        record_status(&link, Ok(status()));
        let snap = link.cell().snapshot();
        assert_eq!(
            (snap.bridge.answers_this_account(), snap.lockdown.shown()),
            (true, Some(false)),
            "{kind:?}"
        );
    }
}

/// The service publishes a line for each Disconnect, and names on the answer the one before it and the one it is making.
/// This account is never refused, so none is ever read.
#[skuld::test]
async fn the_app_forgets_the_editions_that_can_no_longer_be_read() {
    use hole_common::protocol::{EmptyResponse, ROUTE_STOP, SUPERSEDED_HEADER};
    let path = test_socket_path("editions");
    let count = Arc::new(AtomicUsize::new(0));
    let stop = move || {
        let now = count.fetch_add(1, Ordering::SeqCst);
        async move {
            (
                [(SUPERSEDED_HEADER, format!("e{now},e{}", now + 1))],
                Json(EmptyResponse {}),
            )
        }
    };
    let router = axum::Router::new().route(ROUTE_STOP, axum::routing::post(stop));
    let _bridge = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    for _ in 0..5 {
        link.stop(&[]).await.unwrap();
    }
    let kept = link.seen.lock().unwrap().superseded.len();
    assert_eq!(kept, 2);
}

/// The bridge reads its state for a Status, and answers a change of the kill switch before that Status arrives. The Status
/// says what was so before the change, and a Connect can keep the next one waiting for as long as it takes.
#[skuld::test]
async fn a_status_from_before_a_change_of_the_kill_switch_does_not_take_it_back() {
    use hole_common::protocol::{ROUTE_LOCKDOWN, ROUTE_UNBLOCK};
    #[derive(Debug, Clone, Copy)]
    enum Change {
        On,
        Off,
        Unblock,
    }
    let mut wrong = Vec::new();
    for change in [Change::On, Change::Off, Change::Unblock] {
        let enabled_before = match change {
            Change::On => false,
            Change::Off => true,
            Change::Unblock => true,
        };
        let path = test_socket_path("status-overtaken");
        let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
        let answer = Arc::new(tokio::sync::Notify::new());
        let answered = Arc::clone(&answer);
        let ack = || post(|| async { Json(EmptyResponse {}) });
        let router = axum::Router::new()
            .route(ROUTE_LOCKDOWN, ack())
            .route(ROUTE_UNBLOCK, ack())
            .route(
                ROUTE_STATUS,
                get(move || async move {
                    arrived_tx.send(()).unwrap();
                    answered.notified().await;
                    let mut status = status_response(ConnectionState::Connected);
                    status.lockdown_enabled = enabled_before;
                    if enabled_before {
                        status.cover_presence = CoverPresence::Live;
                    }
                    Json(status)
                }),
            );
        let _server = serve_router(&path, router).await;
        let link = test_link(path, noop_hook());
        answer.notify_one();
        link.send(PlainRequest::Status).await.unwrap();
        arrived.recv().await.unwrap();
        let shown = || {
            let snap = link.cell().snapshot();
            (
                snap.lockdown.shown() == Some(true),
                snap.cover.is_some_and(CoverReport::may_block),
            )
        };
        assert_eq!(shown(), (enabled_before, enabled_before), "{change:?}: setup");

        let mut poll = Box::pin(link.send(PlainRequest::Status));
        tokio::select! {
            status = &mut poll => panic!("{change:?}: the Status was answered: {status:?}"),
            _ = arrived.recv() => {}
        }
        let changed = match change {
            Change::On => link.send_asked(&mut link.asks().ask(Ask::LockdownOn)).await,
            Change::Off => link.send_asked(&mut link.asks().ask(Ask::LockdownOff)).await,
            Change::Unblock => unblock(&link).await,
        };
        assert!(matches!(changed, Ok(BridgeResponse::Ack)), "{change:?}: {changed:?}");
        let after = shown();
        assert_eq!(after, (!enabled_before, false), "{change:?}");
        answer.notify_one();
        poll.await.unwrap();
        if shown() != after {
            wrong.push(format!("{change:?}: {:?} became {:?}", after, shown()));
        }

        // One that begins after the change is believed. This bridge says what it said before.
        answer.notify_one();
        link.send(PlainRequest::Status).await.unwrap();
        assert_eq!(shown(), (enabled_before, enabled_before), "{change:?}");
    }
    assert!(wrong.is_empty(), "taken back: {wrong:#?}");
}

/// Whoever is told between two commits would take the old connection and block for what the Disconnect or Unblock left.
#[skuld::test]
fn a_disconnect_and_an_unblock_are_told_with_what_they_left() {
    use BridgeResponse::{Ack, StopFailed};
    let incomplete = StopFailed(StopError::Incomplete { left: vec![] });
    let table = [
        (ReqKind::Stop, Ack, false),
        (ReqKind::Stop, incomplete, false),
        (ReqKind::Stop, Ack, true),
        (ReqKind::Unblock, Ack, false),
    ];
    for (kind, answer, after_failed_update) in table {
        let case = format!("{kind:?} / {answer:?}, after a failed update: {after_failed_update}");
        let link = test_link(test_socket_path("released-once"), noop_hook());
        link.cell().commit_status(
            ConnectionState::Connected,
            after_failed_update.then(|| super::UPDATE_FAILED.to_owned()),
            true,
            standing(CoverPresence::Live),
            false,
        );
        let before = link.cell().snapshot();

        let unreached = link.record(
            kind,
            link.begin_under(kind, CutoverDecision::PassThrough),
            &Ok(answer),
            None,
        );

        assert!(unreached.is_none(), "{case}");
        let after = link.cell().snapshot();
        assert_eq!(after.seq, before.seq + 1, "{case}");
        assert!(!after.running() || kind == ReqKind::Unblock, "{case}");
        assert!(after.lockdown.shown() != Some(true) || kind == ReqKind::Stop, "{case}");
    }
}

/// The Unblock answers on a connection of its own, so an earlier change can be recorded after it.
#[skuld::test]
fn lockdown_on_recorded_after_the_unblock_that_took_it_back_stays_off() {
    let link = test_link(test_socket_path("lockdown-late"), noop_hook());
    let mut asked = link.asks().ask(Ask::LockdownOn);
    asked.let_out().unwrap();
    let turned_on = link.begin(ReqKind::LockdownOn);
    let _unblock = link.asks().ask_unblock();
    let unblock = link.begin(ReqKind::Unblock);
    for (kind, start, asked) in [
        (ReqKind::Unblock, unblock, None),
        (ReqKind::LockdownOn, turned_on, Some(&asked)),
    ] {
        assert!(link.record(kind, start, &Ok(BridgeResponse::Ack), asked).is_none());
    }
    assert_eq!(link.cell().snapshot().lockdown, LockdownSetting::Told(false));
}

/// After one that failed, nobody knows which of the two the bridge carried out last.
#[skuld::test]
fn lockdown_on_is_recorded_while_the_unblock_that_took_it_back_has_not_succeeded() {
    for (failed, expected) in [(false, LockdownSetting::Told(true)), (true, LockdownSetting::Open)] {
        let link = test_link(test_socket_path("lockdown-failed-unblock"), noop_hook());
        let mut asked = link.asks().ask(Ask::LockdownOn);
        asked.let_out().unwrap();
        let turned_on = link.begin(ReqKind::LockdownOn);
        let _unblock = link.asks().ask_unblock();
        let record = |kind, start, response, asked| {
            assert!(link.record(kind, start, &Ok(response), asked).is_none());
        };
        if failed {
            let message = "the network could not be fully unblocked".into();
            let start = link.begin(ReqKind::Unblock);
            record(ReqKind::Unblock, start, BridgeResponse::Error { message }, None);
        }
        record(ReqKind::LockdownOn, turned_on, BridgeResponse::Ack, Some(&asked));
        assert_eq!(link.cell().snapshot().lockdown, expected, "failed: {failed}");
        record(
            ReqKind::Unblock,
            link.begin(ReqKind::Unblock),
            BridgeResponse::Ack,
            None,
        );
        assert_eq!(
            link.cell().snapshot().lockdown,
            LockdownSetting::Told(false),
            "failed: {failed}"
        );
    }
}

/// A Mac bridge without root answers success without having been able to ask pf.
#[skuld::test]
fn an_unblock_keeps_a_block_the_bridge_could_not_see() {
    let link = test_link(test_socket_path("unblock-unseen"), noop_hook());
    link.cell().commit_status(
        ConnectionState::Stopped,
        None,
        true,
        standing(CoverPresence::Unreachable),
        false,
    );
    let unblock = ReqKind::of(&BridgeRequest::Unblock { supersedes: vec![] });
    let unreached = link.record(
        unblock,
        link.begin_under(unblock, CutoverDecision::PassThrough),
        &Ok(BridgeResponse::Ack),
        None,
    );
    assert!(unreached.is_none());
    let snap = link.cell().snapshot();
    assert_eq!(
        (snap.lockdown.shown() == Some(true), snap.block()),
        (false, HostBlock::KillSwitch)
    );
}

/// The bridge may have answered it before it turned Lockdown on.
#[skuld::test]
fn a_status_that_a_change_of_lockdown_overtook_does_not_rule_a_block_out() {
    let link = test_link(test_socket_path("lockdown-overtakes"), noop_hook());
    let record = |kind, start, answer| assert!(link.record(kind, start, &Ok(answer), None).is_none());
    let status = link.begin_under(ReqKind::Status, CutoverDecision::PassThrough);
    let lockdown = link.begin_under(ReqKind::LockdownOn, CutoverDecision::PassThrough);
    record(ReqKind::LockdownOn, lockdown, BridgeResponse::Ack);

    record(ReqKind::Status, status, status_resp(ConnectionState::Stopped));

    let snap = link.cell().snapshot();
    assert_eq!(snap.bridge, BridgeState::Answered(ConnectionState::Stopped));
    assert_eq!((snap.lockdown.shown(), snap.block()), (Some(true), HostBlock::Untold));
}

/// A Disconnect or an Exit is then to end it.
#[skuld::test]
fn an_overtaken_status_still_tells_of_a_startup_choice_to_come() {
    let link = test_link(test_socket_path("choice-overtaken"), noop_hook());
    let status = link.begin_under(ReqKind::Status, CutoverDecision::PassThrough);
    let unreached = link.record(
        ReqKind::Other,
        link.begin_under(ReqKind::Other, CutoverDecision::PassThrough),
        &Err(ClientError::Connection(std::io::ErrorKind::NotFound.into())),
        None,
    );
    assert!(unreached.is_none());
    let mut answer = status_resp(ConnectionState::Stopped);
    let BridgeResponse::Status {
        startup_choice_pending, ..
    } = &mut answer
    else {
        unreachable!("it is a Status");
    };
    *startup_choice_pending = true;

    assert!(link.record(ReqKind::Status, status, &Ok(answer), None).is_none());

    assert!(link.cell().snapshot().has_what_a_stop_ends());
}

/// An Unblock is offered over a bridge that refuses this account only if it has told anything: that may be a computer that
/// works well.
#[skuld::test]
async fn only_an_unblock_that_the_bridge_answered_tells_of_the_bridge() {
    let failed = BridgeResponse::Error {
        message: "could not unblock".to_owned(),
    };
    for (unblocked, block) in [
        (Err(ClientError::Transport(a_broken_exchange().await)), HostBlock::Open),
        (Ok(failed), HostBlock::Untold),
        (Err(ClientError::VersionMismatch { bridge: None }), HostBlock::Untold),
    ] {
        let link = test_link(test_socket_path("unblock-untold"), noop_hook());
        let record = |kind, result: &_| {
            let start = link.begin_under(kind, CutoverDecision::PassThrough);
            assert!(link.record(kind, start, result, None).is_none());
        };
        record(ReqKind::Unblock, &unblocked);

        let refused = vec![(ReqKind::Status, Err(ClientError::PermissionDenied))];
        record_all(&link, None, refused).await;

        assert_eq!(link.cell().snapshot().block(), block, "{unblocked:?}");
    }
}

#[skuld::test]
async fn untracked_requests_never_commit() {
    let path = test_socket_path("untracked");
    let router = axum::Router::new().route(
        hole_common::protocol::ROUTE_METRICS,
        get(|| async {
            Json(hole_common::protocol::MetricsResponse {
                bytes_in: 0,
                bytes_out: 0,
                speed_in_bps: 0,
                speed_out_bps: 0,
                uptime_secs: 0,
                filter: None,
            })
        }),
    );
    let _mock = serve_router(&path, router).await;

    let link = test_link(path, noop_hook());
    link.send(PlainRequest::Metrics).await.unwrap();
    assert_eq!(
        link.cell().snapshot(),
        ProxySnapshot {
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
        }
    );
}

/// A bridge that answers each request once its sender fires: a Start with an Ack, and a Status with "stopped", as if it had
/// read it before the Start.
struct LateAnswers {
    link: BridgeLink,
    arrived: tokio::sync::mpsc::UnboundedReceiver<()>,
    start: Arc<tokio::sync::Notify>,
    status: Arc<tokio::sync::Notify>,
}

async fn link_with_late_answers(name: &str) -> LateAnswers {
    let path = test_socket_path(name);
    let (arrived_tx, arrived) = tokio::sync::mpsc::unbounded_channel();
    let (start, status) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let hold = |answer: &Arc<tokio::sync::Notify>| {
        let (arrived, answer) = (arrived_tx.clone(), Arc::clone(answer));
        move || async move {
            arrived.send(()).unwrap();
            answer.notified().await;
        }
    };
    let (start_answer, status_answer) = (hold(&start), hold(&status));
    let router = axum::Router::new()
        .route(
            ROUTE_START,
            post(move || async move {
                start_answer().await;
                Json(EmptyResponse {})
            }),
        )
        .route(
            ROUTE_STATUS,
            get(move || async move {
                status_answer().await;
                Json(status_response(ConnectionState::Stopped))
            }),
        )
        .route(ROUTE_STOP, post(|| async { Json(EmptyResponse {}) }));
    let _server = serve_router(&path, router).await;
    LateAnswers {
        link: test_link(path, noop_hook()),
        arrived,
        start,
        status,
    }
}

/// Runs `request` until the bridge has it.
async fn until_arrived<T: std::fmt::Debug>(
    request: impl std::future::Future<Output = T>,
    arrived: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    tokio::select! {
        answer = request => panic!("it was answered: {answer:?}"),
        _ = arrived.recv() => {}
    }
}

/// The dashboard would say that nothing runs, over a connection.
#[skuld::test]
async fn a_status_that_a_connect_overtook_does_not_undo_it() {
    let mut bridge = link_with_late_answers("late-status").await;
    let mut status = Box::pin(bridge.link.send(PlainRequest::Status));
    until_arrived(status.as_mut(), &mut bridge.arrived).await;

    bridge.start.notify_one();
    let start = bridge.link.send_asked(&mut bridge.link.asks().ask(Ask::Connect)).await;
    assert!(matches!(start, Ok(BridgeResponse::Ack)), "{start:?}");
    bridge.status.notify_one();
    let status = status.await;

    assert!(matches!(status, Ok(BridgeResponse::Status { .. })), "{status:?}");
    assert!(bridge.link.cell().snapshot().running());
}

/// The bridge has connected and then ended that, and its first answer comes last.
#[skuld::test]
async fn a_connect_that_a_stop_overtook_is_not_shown_as_connected() {
    let mut bridge = link_with_late_answers("late-start").await;
    let mut asked = ask_as(bridge.link.asks(), Ask::Connect, "x");
    let mut start = Box::pin(bridge.link.send_asked(&mut asked));
    until_arrived(start.as_mut(), &mut bridge.arrived).await;

    let disconnect = bridge.link.asks().ask_disconnect();
    let stop = bridge.link.stop(&[]).await;
    assert!(matches!(stop, Ok(BridgeResponse::Ack)), "{stop:?}");
    drop(disconnect);
    bridge.start.notify_one();
    let start = start.await;

    assert!(matches!(start, Ok(BridgeResponse::Ack)), "{start:?}");
    let snap = bridge.link.cell().snapshot();
    assert_eq!((snap.bridge.connection(), snap.own), (ConnectionState::Stopped, None));
}

// What the dashboards show ============================================================================================

fn every_unanswered() -> [BridgeState; 6] {
    [
        NoAnswer::Silent(ConnectionState::Stopped),
        NoAnswer::NoAccess(PublicReading::NothingCurrent),
        NoAnswer::NoAccess(PublicReading::OnlyOld),
        NoAnswer::Unreachable(ServiceState::Managed(BridgeInstallStatus::Running)),
        NoAnswer::Unreachable(ServiceState::Unmanaged),
        NoAnswer::Unreachable(ServiceState::Unreadable),
    ]
    .map(BridgeState::Unanswered)
}

#[skuld::test]
fn every_state_that_a_dashboard_shows() {
    use ConnectionState as C;
    use ShownConnection::*;
    let columns = [
        (Some(OwnChange::Connecting), None),
        (Some(OwnChange::Disconnecting), None),
        (None, None),
        (None, Some(OwnChange::Connecting)),
        (None, Some(OwnChange::Disconnecting)),
    ];
    let answered = BridgeState::Answered;
    let mut table = vec![
        (
            answered(C::Stopped),
            [Connecting, Disconnecting, Stopped, ConnectFailed, Stopped],
        ),
        (
            answered(C::Connecting),
            [Connecting, Disconnecting, Connecting, Connecting, Connecting],
        ),
        (
            answered(C::Reconnecting),
            [Connecting, Disconnecting, Reconnecting, Reconnecting, Reconnecting],
        ),
        (
            answered(C::Connected),
            [Connecting, Disconnecting, Connected, Connected, DisconnectFailed],
        ),
        (
            answered(C::Disconnecting),
            [Connecting, Disconnecting, Disconnecting, Disconnecting, Disconnecting],
        ),
    ];
    for bridge in every_unanswered() {
        table.push((bridge, [Connecting, Disconnecting, Stopped, Stopped, Stopped]));
    }
    for told in [C::Connecting, C::Reconnecting, C::Connected, C::Disconnecting] {
        let bridge = BridgeState::Unanswered(NoAnswer::Silent(told));
        table.push((bridge, [Connecting, Disconnecting, Silent, Silent, Silent]));
    }
    for (bridge, expected) in table {
        let shown = columns.map(|(own, failed)| ShownConnection::of(bridge, own, failed));
        assert_eq!(shown, expected, "{bridge:?}, over {columns:?}");
    }
}

/// What it told of last holds again, as if it had never been silent, unless it has not said what became of a Connect or a
/// Disconnect. Of a connection these answers say nothing.
#[skuld::test]
async fn any_answer_ends_a_silence() {
    use ConnectionState::{Connected, Connecting, Disconnecting, Reconnecting, Stopped};
    let answers = [
        (ReqKind::Status, Outcome::BridgeError),
        (ReqKind::Status, Outcome::UnexpectedStatus),
        (ReqKind::Status, Outcome::Undecodable),
        (ReqKind::Status, Outcome::OverLimit),
        (ReqKind::Status, Outcome::VersionMismatch),
        (ReqKind::Start, Outcome::ConcurrentStart),
        (ReqKind::Stop, Outcome::StopFailed),
        (ReqKind::Unblock, Outcome::BridgeError),
        (ReqKind::LockdownOn, Outcome::Withdrawn),
        (ReqKind::LockdownOff, Outcome::BridgeError),
        (ReqKind::Other, Outcome::Metrics),
        (ReqKind::Other, Outcome::ChangeRejected),
    ];
    let mut wrong = Vec::new();
    for told in [
        None,
        Some(Stopped),
        Some(Connecting),
        Some(Reconnecting),
        Some(Connected),
        Some(Disconnecting),
    ] {
        for silent in [false, true] {
            for (kind, outcome) in answers {
                let link = test_link(test_socket_path("silence-ends"), noop_hook());
                if let Some(told) = told {
                    link.cell().commit(told);
                }
                if silent {
                    link.cell().commit_silent();
                }
                let start = link.begin_under(kind, CutoverDecision::PassThrough);
                assert!(link.record(kind, start, &outcome.make().await, None).is_none());
                let bridge = link.cell().snapshot().bridge;
                let expected = match (told, kind) {
                    (told, ReqKind::Start | ReqKind::Stop) => {
                        BridgeState::Unanswered(NoAnswer::NotYet(told.unwrap_or(Stopped)))
                    }
                    (Some(told), _) => BridgeState::Answered(told),
                    (None, ReqKind::Status) => BridgeState::Answered(Stopped),
                    // The Status is still to be answered.
                    (None, _) => BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Stopped)),
                };
                if bridge != expected {
                    wrong.push(format!("{told:?}, silent {silent}, {kind:?} {outcome:?}: {bridge:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    let link = test_link(test_socket_path("silence-stays"), noop_hook());
    link.cell().commit_silent();
    let start = link.begin_under(ReqKind::Start, CutoverDecision::PassThrough);
    let not_sent = Outcome::WithdrawnUnsent.make().await;
    assert!(link.record(ReqKind::Start, start, &not_sent, None).is_none());
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::Silent(Stopped)),
        "the bridge was not asked"
    );
}

#[skuld::test]
fn a_stop_ends_what_the_bridge_last_told_of() {
    use ConnectionState::{Connected, Connecting, Disconnecting, Reconnecting, Stopped};
    for told in [Stopped, Connecting, Reconnecting, Connected, Disconnecting] {
        for (block, ends) in [
            (HostBlock::Open, false),
            (HostBlock::ConnectFailed, true),
            (HostBlock::KillSwitch, true),
            (HostBlock::Untold, false),
        ] {
            for startup_choice_pending in [false, true] {
                let snap = ProxySnapshot {
                    told: Some(told),
                    startup_choice_pending,
                    bridge: BridgeState::Unanswered(NoAnswer::Silent(told)),
                    cover: match block {
                        HostBlock::KillSwitch => Some(standing(CoverPresence::Live)),
                        HostBlock::ConnectFailed | HostBlock::Open => Some(CoverReport::NONE),
                        HostBlock::Untold => None,
                    },
                    blocked_until_connected: block == HostBlock::ConnectFailed,
                    lockdown: match block {
                        HostBlock::Untold => LockdownSetting::Open,
                        HostBlock::Open | HostBlock::ConnectFailed | HostBlock::KillSwitch => {
                            LockdownSetting::Told(false)
                        }
                    },
                    ..ProxyStateCell::new().snapshot()
                };
                assert_eq!(snap.block(), block);
                let expected = told != Stopped || ends || startup_choice_pending;
                assert_eq!(
                    snap.has_what_a_stop_ends(),
                    expected,
                    "{told:?} {block:?} {startup_choice_pending}"
                );
            }
        }
    }
}

/// A bridge whose process died starts again and connects again.
#[skuld::test]
fn a_bridge_that_does_not_answer_keeps_the_connection_that_it_told_of() {
    type Commit = fn(&ProxyStateCell);
    let commits: [(&str, Commit); 4] = [
        ("refused", |cell| cell.commit_refused(PublicReading::NothingCurrent)),
        ("silent", ProxyStateCell::commit_silent),
        ("unreachable", |cell| cell.commit_unanswered(ServiceState::Unmanaged)),
        ("unreachable, update broken off", |cell| {
            let unreachable = crate::state::Stopped::Unreachable(ServiceState::Unmanaged);
            cell.commit_update_failed(UPDATE_FAILED, unreachable, None, None)
        }),
    ];
    for (first, commit_first) in commits {
        for (second, commit_second) in commits {
            let cell = ProxyStateCell::new();
            cell.commit(ConnectionState::Connected);
            commit_first(&cell);
            commit_second(&cell);
            let snap = cell.snapshot();
            assert_eq!(snap.told, Some(ConnectionState::Connected), "{first}, then {second}");
            assert!(!snap.running(), "{first}, then {second}: it is not shown");

            cell.commit(ConnectionState::Stopped);
            commit_second(&cell);
            assert_eq!(
                cell.snapshot().told,
                Some(ConnectionState::Stopped),
                "{second}, after a Stopped"
            );
        }
    }
}

/// A second refusal is no news.
#[skuld::test]
fn a_second_refusal_wakes_nobody() {
    let cell = ProxyStateCell::new();
    cell.commit_refused(PublicReading::NothingCurrent);
    let seq = cell.snapshot().seq;
    cell.commit_refused(PublicReading::NothingCurrent);
    assert_eq!(cell.snapshot().seq, seq);
}

/// Records the results of these exchanges, in turn, before the service manager is asked about any of them.
pub(crate) async fn record_all(
    link: &BridgeLink,
    asked: Option<&Asked>,
    results: Vec<(ReqKind, Result<BridgeResponse, ClientError>)>,
) {
    let mut unreached = Vec::new();
    for (kind, result) in results {
        unreached.extend(link.record(kind, link.begin(kind), &result, asked));
    }
    for unreached in unreached {
        link.finish_unreached(unreached).await;
    }
}

/// Records a Status that ends with `result` now. The service manager is not asked about a bridge that was not reached.
pub(crate) fn record_status(link: &BridgeLink, result: Result<BridgeResponse, ClientError>) {
    let _unnamed = link.record(ReqKind::Status, link.begin(ReqKind::Status), &result, None);
}

/// What the app learns after a request of its own has failed.
#[derive(Debug, Clone, Copy)]
enum News {
    Status(ConnectionState),
    Refused,
    Unreachable,
    LockdownOn,
    LockdownOff,
    Disconnected,
    DisconnectedWithARest,
    Unblocked,
    /// The Unblock failed.
    NotUnblocked,
}

impl News {
    fn reaches(self, link: &BridgeLink) {
        let ok = |response| Ok(response);
        let (kind, result) = match self {
            Self::Status(state) => (ReqKind::Status, ok(status_resp(state))),
            Self::Refused => {
                record_status(link, Err(ClientError::PermissionDenied));
                return link.cell().commit_refused(PublicReading::NothingCurrent);
            }
            Self::Unreachable => return link.cell().commit_unanswered(ServiceState::Unmanaged),
            Self::LockdownOn => (ReqKind::LockdownOn, ok(BridgeResponse::Ack)),
            Self::LockdownOff => (ReqKind::LockdownOff, ok(BridgeResponse::Ack)),
            Self::Disconnected => (ReqKind::Stop, ok(BridgeResponse::Ack)),
            Self::DisconnectedWithARest => {
                let incomplete = StopError::Incomplete { left: vec![] };
                (ReqKind::Stop, ok(BridgeResponse::StopFailed(incomplete)))
            }
            Self::Unblocked => (ReqKind::Unblock, ok(BridgeResponse::Ack)),
            Self::NotUnblocked => (ReqKind::Unblock, ok(BridgeResponse::Error { message: "no".into() })),
        };
        let unreached = link.record(
            kind,
            link.begin_under(kind, CutoverDecision::PassThrough),
            &result,
            None,
        );
        assert!(unreached.is_none());
    }
}

/// "Connection failed" and "Disconnect failed" stay until something newer is known: what the bridge does, or what this app
/// had carried out.
#[skuld::test]
fn a_failure_is_shown_until_something_newer() {
    use ConnectionState as C;
    use News::*;
    use ShownConnection as S;
    let connect_fails = |link: &BridgeLink| drop(link.asks().ask(Ask::Connect));
    let disconnect_fails = |link: &BridgeLink| drop(link.asks().ask_disconnect());
    let after_a_connect: [(&[News], S); 14] = [
        (&[], S::ConnectFailed),
        (&[Status(C::Stopped)], S::ConnectFailed),
        (&[LockdownOn], S::ConnectFailed),
        (&[LockdownOff], S::ConnectFailed),
        (&[NotUnblocked], S::ConnectFailed),
        // A bridge that did not answer is named first.
        (&[Unreachable], S::Stopped),
        (&[Unreachable, Status(C::Stopped)], S::ConnectFailed),
        (&[Refused, Status(C::Stopped)], S::ConnectFailed),
        (&[Status(C::Connecting), Status(C::Stopped)], S::Stopped),
        (&[Status(C::Connected)], S::Connected),
        (&[Disconnected], S::Stopped),
        (&[DisconnectedWithARest], S::Stopped),
        (&[Unblocked], S::Stopped),
        (&[Refused, Unblocked, Status(C::Stopped)], S::Stopped),
    ];
    let after_a_disconnect: [(&[News], S); 7] = [
        (&[], S::DisconnectFailed),
        (&[Status(C::Connected)], S::DisconnectFailed),
        (&[Unreachable], S::Stopped),
        (&[Unreachable, Status(C::Connected)], S::DisconnectFailed),
        (&[Status(C::Stopped)], S::Stopped),
        (&[Status(C::Disconnecting), Status(C::Connected)], S::Connected),
        (&[Unblocked], S::Connected),
    ];
    type Fails<'a> = &'a dyn Fn(&BridgeLink);
    let rows = after_a_connect
        .iter()
        .map(|row| (C::Stopped, &connect_fails as Fails, row))
        .chain(
            after_a_disconnect
                .iter()
                .map(|row| (C::Connected, &disconnect_fails as Fails, row)),
        );
    for (before, fails, (news, expected)) in rows {
        let link = test_link(test_socket_path("failure-shown"), noop_hook());
        link.cell().commit(before);
        fails(&link);
        for news in *news {
            news.reaches(&link);
        }
        let shown = link.cell().snapshot().connection();
        assert_eq!(shown, *expected, "over {before:?}, after {news:?}");

        // The next click is newer than any failure.
        let connect = link.asks().ask(Ask::Connect);
        assert_eq!(link.cell().snapshot().connection(), S::Connecting);
        connect.settle();
        assert_ne!(link.cell().snapshot().connection(), S::ConnectFailed);
        assert_ne!(link.cell().snapshot().connection(), S::DisconnectFailed);
    }
}

/// Each page takes a snapshot for news only if its number is higher.
#[skuld::test]
fn what_ends_a_failure_is_news() {
    let link = test_link(test_socket_path("failure-news"), noop_hook());
    drop(link.asks().ask(Ask::Connect));
    let failed = link.cell().snapshot();

    News::Disconnected.reaches(&link);

    let after = link.cell().snapshot();
    assert_eq!(
        (after.seq, after.connection()),
        (failed.seq + 1, ShownConnection::Stopped)
    );
}

/// What ends a connection, or a connect, in [`only_a_connection_that_was_there_is_told_to_have_ended`].
#[derive(Debug, Clone, Copy)]
enum Ending {
    /// A Status tells this state, and this reason.
    Status(ConnectionState, Option<&'static str>),
    StartFails,
    StopSucceeds,
    StopLeavesSomething,
    /// The bridge cannot be reached for a request of this kind.
    Unreachable(ReqKind),
}

impl Ending {
    async fn reaches(self, link: &BridgeLink, asked: Option<&Asked>) {
        let (kind, result) = match self {
            Self::Status(state, reason) => {
                let mut answer = status_resp(state);
                let BridgeResponse::Status { error, .. } = &mut answer else {
                    unreachable!("it is a Status");
                };
                *error = reason.map(Into::into);
                (ReqKind::Status, Ok(answer))
            }
            Self::StartFails => {
                let failed = StartError::Failed { message: "no".into() };
                (
                    ReqKind::Start,
                    Ok(BridgeResponse::StartFailed(failed.not_tried_again())),
                )
            }
            Self::StopSucceeds => (ReqKind::Stop, Ok(BridgeResponse::Ack)),
            Self::StopLeavesSomething => {
                let incomplete = StopError::Incomplete { left: vec![] };
                (ReqKind::Stop, Ok(BridgeResponse::StopFailed(incomplete)))
            }
            Self::Unreachable(kind) => {
                let refused = std::io::ErrorKind::ConnectionRefused.into();
                (kind, Err(ClientError::Connection(refused)))
            }
        };
        record_all(link, asked, vec![(kind, result)]).await;
    }
}

/// An update that broke off leaves its marker, and each later end of anything is seen beside it.
#[skuld::test]
async fn only_a_connection_that_was_there_is_told_to_have_ended() {
    use ConnectionState::{Connected, Connecting, Disconnecting, Reconnecting, Stopped};
    use Ending::*;
    use OwnChange::{Connecting as OurConnect, Disconnecting as OurDisconnect};
    const DIED: Option<&str> = Some("it died");
    const UPDATE: Option<&str> = Some(super::UPDATE_FAILED);
    type Row = (ConnectionState, Option<OwnChange>, Ending, [Option<&'static str>; 2]);
    // (what the bridge told, what this app does, how it ends, the reason told: without the marker, with it)
    let table: [Row; 30] = [
        (Connected, None, Status(Stopped, None), [None, UPDATE]),
        (Connected, None, Status(Stopped, DIED), [DIED, UPDATE]),
        (Connected, None, Status(Disconnecting, DIED), [DIED, DIED]),
        (Connected, None, Unreachable(ReqKind::Status), [None, UPDATE]),
        // Somebody ended it: this account as an administrator, or an Exit that was given up.
        (Connected, None, StopSucceeds, [None, None]),
        (Connected, None, StopLeavesSomething, [None, None]),
        (Connected, Some(OurDisconnect), StopSucceeds, [None, None]),
        (Connected, Some(OurDisconnect), StopLeavesSomething, [None, None]),
        (Connected, Some(OurDisconnect), Status(Stopped, DIED), [None, None]),
        (Connected, Some(OurDisconnect), Unreachable(ReqKind::Stop), [None, None]),
        // The Connect tells its own failure.
        (Stopped, Some(OurConnect), StartFails, [None, None]),
        (Stopped, Some(OurConnect), Unreachable(ReqKind::Start), [None, None]),
        (Stopped, Some(OurConnect), Unreachable(ReqKind::Status), [None, None]),
        (Stopped, Some(OurConnect), Status(Stopped, None), [None, None]),
        (Stopped, Some(OurConnect), Status(Stopped, DIED), [None, None]),
        (Connecting, Some(OurConnect), StartFails, [None, None]),
        (Connecting, Some(OurConnect), Status(Stopped, DIED), [None, None]),
        // The bridge's own connect at its start. Only the bridge knows whether it broke off, or had connected by then.
        (Connecting, None, Status(Stopped, None), [None, None]),
        (Connecting, None, Status(Stopped, DIED), [DIED, DIED]),
        (Connecting, None, Unreachable(ReqKind::Status), [None, None]),
        // A later try of its own, over a start that failed. While the bridge goes on trying nothing has ended.
        (Connecting, None, Status(Reconnecting, DIED), [None, None]),
        (Connecting, Some(OurConnect), Status(Reconnecting, DIED), [None, None]),
        (Reconnecting, None, Status(Reconnecting, DIED), [None, None]),
        (Reconnecting, None, Status(Stopped, None), [None, None]),
        (Reconnecting, None, Status(Stopped, DIED), [DIED, DIED]),
        (Reconnecting, None, Unreachable(ReqKind::Status), [None, None]),
        (Reconnecting, Some(OurConnect), Status(Stopped, DIED), [None, None]),
        (Stopped, None, Status(Stopped, None), [None, None]),
        (Stopped, None, Status(Stopped, DIED), [None, None]),
        (Stopped, None, Unreachable(ReqKind::Status), [None, None]),
    ];
    let mut wrong = Vec::new();
    for (before, own, ending, expected) in table {
        for (marker, expected) in [false, true].into_iter().zip(expected) {
            let dir = tempfile::tempdir().unwrap();
            if marker {
                marker_in(dir.path());
            }
            let link = link_with(test_socket_path("endings"), dir.path(), cosca::identity::Liveness::Dead);
            link.cell().commit(before);
            let connect = (own == Some(OurConnect)).then(|| link.asks().ask(Ask::Connect));
            let disconnect = (own == Some(OurDisconnect)).then(|| link.asks().ask_disconnect());
            let told = || reason(&link.cell().snapshot()).map(str::to_owned);

            ending.reaches(&link, connect.as_ref()).await;
            let first = told();
            drop((connect, disconnect));
            // The app goes on asking, and the bridge goes on telling the reason.
            let goes_on = match ending {
                Status(Reconnecting, reason) => Status(Reconnecting, reason),
                Status(_, reason) => Status(Stopped, reason),
                Unreachable(_) => Unreachable(ReqKind::Status),
                StartFails | StopSucceeds | StopLeavesSomething => Status(Stopped, None),
            };
            goes_on.reaches(&link, None).await;
            News::LockdownOn.reaches(&link);
            goes_on.reaches(&link, None).await;

            let told = [first, told()];
            if told.iter().any(|told| told.as_deref() != expected) {
                wrong.push(format!("{before:?}, {own:?}, {ending:?}, marker {marker}: {told:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The bridge goes on telling how the last session ended until it connects again. Whoever has seen the snapshot that a
/// breakdown names has been told of it.
#[skuld::test]
async fn a_breakdown_names_the_snapshot_it_came_with_until_the_next_connection() {
    let died = Ending::Status(ConnectionState::Stopped, Some("it died"));
    let link = test_link(test_socket_path("breakdown"), noop_hook());
    let told = || link.cell().snapshot().breakdown.map(|breakdown| breakdown.seq);
    for _ in ["first", "second"] {
        link.cell().commit(ConnectionState::Connected);
        assert_eq!(told(), None);
        died.reaches(&link, None).await;
        let came_with = link.cell().snapshot().seq;
        assert_eq!(told(), Some(came_with));

        drop(link.asks().ask(Ask::Connect));
        News::LockdownOn.reaches(&link);
        died.reaches(&link, None).await;
        News::Refused.reaches(&link);
        died.reaches(&link, None).await;
        News::Unreachable.reaches(&link);

        assert!(link.cell().snapshot().seq > came_with + 3);
        assert_eq!(told(), Some(came_with));
    }

    // In one step with another change.
    link.cell().commit(ConnectionState::Connected);
    let before = link.cell().snapshot().seq;
    link.cell().commit_at_once(false, |cell| {
        cell.commit_lockdown(|_| LockdownSetting::Told(true));
        cell.commit_status(
            ConnectionState::Stopped,
            Some("it died".into()),
            true,
            CoverReport::NONE,
            false,
        );
    });
    assert_eq!((link.cell().snapshot().seq, told()), (before + 1, Some(before + 1)));
}

// SettingsCell ========================================================================================================

/// A view of settings that hold one server, at `address`.
fn view_of_a_server(address: &str) -> SettingsView {
    let entry = hole_common::config::ServerEntry {
        id: "5e771465-0000-4000-8000-000000000000".into(),
        server: address.into(),
        ..hole_common::config::ServerEntry::default_placeholder()
    };
    let settings = hole_common::settings::SystemSettings {
        servers: vec![entry],
        ..Default::default()
    };
    SettingsView::of(&hole_common::settings::Revision::fresh(), &settings, &[])
}

/// Runs `follow` until `changed`, which the cell's `on_change` tells.
async fn until_changed(
    mut follow: std::pin::Pin<&mut impl std::future::Future<Output = std::convert::Infallible>>,
    changed: &tokio::sync::Notify,
) {
    tokio::select! {
        never = follow.as_mut() => match never {},
        () = changed.notified() => {}
    }
}

/// A cell, and what its `on_change` tells.
fn cell_telling_changes() -> (SettingsCell, Arc<tokio::sync::Notify>) {
    let changed = Arc::<tokio::sync::Notify>::default();
    let tells = Arc::clone(&changed);
    (SettingsCell::new(Box::new(move || tells.notify_one())), changed)
}

/// Another account, or another app, changed the settings.
#[skuld::test]
async fn a_new_revision_is_fetched() {
    let path = test_socket_path("settings-follow");
    let shown = Arc::new(Mutex::new(view_of_a_server("192.0.2.1")));
    let fetches = Arc::new(AtomicUsize::new(0));
    let status = {
        let shown = Arc::clone(&shown);
        move || async move {
            let settings_revision = shown.lock().unwrap().revision();
            Json(StatusResponse {
                settings_revision,
                ..status_response(ConnectionState::Stopped)
            })
        }
    };
    let settings = {
        let (shown, fetches) = (Arc::clone(&shown), Arc::clone(&fetches));
        move || async move {
            fetches.fetch_add(1, Ordering::SeqCst);
            Json(shown.lock().unwrap().clone())
        }
    };
    let router = axum::Router::new()
        .route(ROUTE_STATUS, get(status))
        .route(hole_common::protocol::ROUTE_SETTINGS, get(settings));
    let _mock = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    let (cell, changed) = cell_telling_changes();
    let mut follow = Box::pin(cell.follow(&link));

    for changes in 1..=2 {
        let now = shown.lock().unwrap().clone();

        poll_status(&link, &cell, std::future::pending).await;
        until_changed(follow.as_mut(), &changed).await;
        assert_eq!(cell.view(), Some(now));
        assert_eq!(fetches.load(Ordering::SeqCst), changes);

        poll_status(&link, &cell, std::future::pending).await;
        assert!(poll_once(follow.as_mut()).is_pending());
        assert!(cell.turn.try_lock().is_ok(), "the revision is the one held");

        *shown.lock().unwrap() = view_of_a_server("192.0.2.2");
    }
}

/// The bridge tells of two changes while it has not shown the settings of before.
#[skuld::test]
async fn a_revision_that_comes_during_a_fetch_is_fetched_after_it() {
    let path = test_socket_path("settings-newer");
    let first = view_of_a_server("192.0.2.1");
    let shown = Arc::new(Mutex::new(first.clone()));
    let release = Arc::new(tokio::sync::Notify::new());
    let (arrives, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let status = {
        let shown = Arc::clone(&shown);
        move || async move {
            let settings_revision = shown.lock().unwrap().revision();
            Json(StatusResponse {
                settings_revision,
                ..status_response(ConnectionState::Stopped)
            })
        }
    };
    let settings = {
        let (shown, release) = (Arc::clone(&shown), Arc::clone(&release));
        move || async move {
            let view = shown.lock().unwrap().clone();
            arrives.send(()).unwrap();
            release.notified().await;
            Json(view)
        }
    };
    let router = axum::Router::new()
        .route(ROUTE_STATUS, get(status))
        .route(hole_common::protocol::ROUTE_SETTINGS, get(settings));
    let _mock = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    let (cell, changed) = cell_telling_changes();
    let mut follow = Box::pin(cell.follow(&link));
    poll_status(&link, &cell, std::future::pending).await;
    until_arrived(follow.as_mut(), &mut arrived).await;

    for address in ["192.0.2.2", "192.0.2.3"] {
        *shown.lock().unwrap() = view_of_a_server(address);
        poll_status(&link, &cell, std::future::pending).await;
        assert!(poll_once(follow.as_mut()).is_pending());
    }
    release.notify_one();
    until_changed(follow.as_mut(), &changed).await;
    assert_eq!(cell.view(), Some(first));
    assert!(cell.turn.try_lock().is_err(), "the newer one is not asked for");
    until_arrived(follow.as_mut(), &mut arrived).await;
    release.notify_one();
    until_changed(follow.as_mut(), &changed).await;

    assert_eq!(cell.view(), Some(shown.lock().unwrap().clone()));
    assert!(arrived.try_recv().is_err(), "the settings in between were fetched too");
}

/// The view brings servers that another account imported.
#[skuld::test]
async fn a_fetched_view_arms_its_addresses() {
    let path = test_socket_path("settings-arm");
    let view = view_of_a_server("fetched.settings-cell.example");
    let router = axum::Router::new().route(
        hole_common::protocol::ROUTE_SETTINGS,
        get(move || async move { Json(view) }),
    );
    let _mock = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());

    SettingsCell::new(Box::new(|| {})).fetch(&link).await.unwrap();

    let logged = util::redact::redact_str("dialing fetched.settings-cell.example").into_owned();
    assert_eq!(logged, "dialing <server:5e771465>");
}

/// `BridgeLink::send` holds the pooled client for a whole Start.
#[skuld::test]
async fn a_change_does_not_wait_for_a_connect() {
    let path = test_socket_path("settings-while-connecting");
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let start = {
        let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
        move || async move {
            entered.notify_one();
            release.notified().await;
            Json(EmptyResponse {})
        }
    };
    let view = view_of_a_server("192.0.2.3");
    let changed = view.clone();
    let router = axum::Router::new().route(ROUTE_START, post(start)).route(
        hole_common::protocol::ROUTE_SETTINGS,
        post(move || async move { Json(changed) }),
    );
    let _mock = serve_router(&path, router).await;
    let link = Arc::new(test_link(path, noop_hook()));
    let cell = SettingsCell::new(Box::new(|| {}));
    let change = || PlainRequest::ChangeSettings(hole_common::settings::SettingsChange::SetProxyHttp(true));

    // The client goes to those who wait for it, in turn. A change that waited would have it now.
    let connecting = link.client.lock().await;
    let mut sent = Box::pin(cell.send(&link, change()));
    let first_poll =
        std::future::poll_fn(|cx| std::task::Poll::Ready(std::future::Future::poll(sent.as_mut(), cx))).await;
    assert!(first_poll.is_pending());
    drop(connecting);
    assert!(link.client.try_lock().is_ok(), "the change waits for the pooled client");
    sent.await.unwrap();

    let connect = tokio::spawn({
        let link = Arc::clone(&link);
        async move { link.send_asked(&mut link.asks().ask(Ask::Connect)).await }
    });
    entered.notified().await;
    let answered = cell.send(&link, change()).await;
    release.notify_one();

    assert!(matches!(answered, Ok(BridgeResponse::Settings(v)) if v == view));
    connect.await.unwrap().unwrap();
}

/// A test of a dead server is long, and Disconnect must not wait for it.
#[skuld::test]
async fn a_server_test_holds_up_no_other_request() {
    let path = test_socket_path("server-test");
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let test = {
        let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
        move || async move {
            entered.notify_one();
            release.notified().await;
            Json(hole_common::protocol::TestServerResponse {
                outcome: ServerTestOutcome::TcpRefused,
            })
        }
    };
    let router = axum::Router::new()
        .route(hole_common::protocol::ROUTE_TEST_SERVER, post(test))
        .route(ROUTE_STOP, post(|| async { Json(EmptyResponse {}) }));
    let _mock = serve_router(&path, router).await;
    let link = Arc::new(test_link(path, noop_hook()));

    let testing = tokio::spawn({
        let link = Arc::clone(&link);
        let target = TestTarget::Stored { id: "a".into() };
        async move { link.send(PlainRequest::TestServer { target }).await }
    });
    entered.notified().await;
    assert!(link.client.try_lock().is_ok(), "the test holds the shared client");
    let stopped = link.stop(&[]).await;
    release.notify_one();

    assert!(matches!(stopped, Ok(BridgeResponse::Ack)), "{stopped:?}");
    let tested = testing.await.unwrap();
    assert!(
        matches!(
            tested,
            Ok(BridgeResponse::TestServerResult {
                outcome: ServerTestOutcome::TcpRefused
            })
        ),
        "{tested:?}"
    );
}

/// Lets this account connect to the socket at `path`, or not.
pub(crate) fn admit(path: &std::path::Path, admitted: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if admitted { 0o600 } else { 0 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        util::dir::testing::obey_access_lists();
        let everyone = "*S-1-1-0";
        let change = match admitted {
            true => ["/remove:d".to_owned(), everyone.to_owned()],
            false => ["/deny".to_owned(), format!("{everyone}:(W)")],
        };
        #[allow(clippy::disallowed_methods)] // attended test: bare-name host tool
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(change)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
}

/// An account the bridge no longer admits is shown nothing of the settings. A refusal that is out of date by then takes
/// nothing away.
#[skuld::test]
async fn settings_are_dropped_when_the_account_is_refused() {
    let path = test_socket_path("settings-refused");
    let shown = view_of_a_server("192.0.2.5");
    let settings = {
        let shown = shown.clone();
        move || async move { Json(shown) }
    };
    let router = axum::Router::new().route(hole_common::protocol::ROUTE_SETTINGS, get(settings));
    let _mock = serve_router(&path, router).await;
    let link = test_link(path.clone(), noop_hook());
    let (cell, changed) = cell_telling_changes();
    let held = view_of_a_server("192.0.2.4");
    cell.keep(Some(&held));
    changed.notified().await;
    let mut follow = Box::pin(cell.follow(&link));

    cell.note(&Err(transport_err()));
    assert!(poll_once(follow.as_mut()).is_pending());
    assert!(
        cell.turn.try_lock().is_ok(),
        "a bridge that does not answer says nothing of the account"
    );
    assert_eq!(cell.view(), Some(held));

    cell.note(&Err(ClientError::PermissionDenied));
    until_changed(follow.as_mut(), &changed).await;
    assert_eq!(cell.view(), Some(shown), "the account is admitted by now");

    admit(&path, false);
    cell.note(&Err(ClientError::PermissionDenied));
    until_changed(follow.as_mut(), &changed).await;
    assert_eq!(cell.view(), None);
}

/// A connect to a dead server is long, and the person may open Hole to choose another one.
#[skuld::test]
async fn an_app_opened_during_a_connect_shows_the_settings() {
    let path = test_socket_path("settings-first");
    let shown = view_of_a_server("192.0.2.6");
    let settings = {
        let shown = shown.clone();
        move || async move { Json(shown) }
    };
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let hang = move || async move {
        arrived_tx.send(()).unwrap();
        std::future::pending::<Json<EmptyResponse>>().await
    };
    let router = axum::Router::new()
        .route(ROUTE_START, post(hang))
        .route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Connecting)) }),
        )
        .route(hole_common::protocol::ROUTE_SETTINGS, get(settings));
    let _mock = serve_router(&path, router).await;
    let link = test_link(path, noop_hook());
    let mut asked = link.asks().ask(Ask::Connect);
    let mut start = Box::pin(link.send_asked(&mut asked));
    until_arrived(start.as_mut(), &mut arrived).await;
    assert!(link.client.try_lock().is_ok(), "the settings wait for the Connect");
    let (cell, changed) = cell_telling_changes();
    let mut follow = Box::pin(cell.follow(&link));

    poll_status(&link, &cell, std::future::pending).await;
    until_changed(follow.as_mut(), &changed).await;

    assert_eq!(cell.view(), Some(shown));
}

// resolve_bridge_socket ===============================================================================================

#[skuld::test]
fn resolve_bridge_socket_override_is_external() {
    let custom = std::path::PathBuf::from("/tmp/hole-dev.sock");
    let (path, external) = resolve_bridge_socket(Some(custom.clone()));
    assert_eq!(path, custom);
    assert!(external, "an explicit HOLE_BRIDGE_SOCKET ⇒ externally supervised");
}

#[skuld::test]
fn resolve_bridge_socket_default_is_not_external() {
    let (path, external) = resolve_bridge_socket(None);
    assert_eq!(path, hole_common::protocol::default_bridge_socket_path());
    assert!(!external, "the platform default ⇒ GUI owns the bridge lifecycle");
}

#[skuld::test]
fn resolve_bridge_socket_empty_override_is_not_external() {
    // An empty HOLE_BRIDGE_SOCKET= is malformed; treat it as unset (production
    // default, GUI owns the bridge) rather than an external "" socket — otherwise
    // an empty env var would wrongly skip the install gate.
    let (path, external) = resolve_bridge_socket(Some(std::path::PathBuf::from("")));
    assert_eq!(path, hole_common::protocol::default_bridge_socket_path());
    assert!(!external, "an empty override ⇒ not externally supervised");
}

#[skuld::test]
fn what_a_status_says_of_lockdown_is_read_from_a_status_alone() {
    let status = |lockdown_enabled: bool| {
        Ok(BridgeResponse::Status {
            state: ConnectionState::Connected,
            uptime_secs: 0,
            error: None,
            invalid_filters: Vec::new(),
            udp_proxy_available: true,
            ipv6_bypass_available: true,
            lockdown_enabled,
            standing_cover_expected: lockdown_enabled,
            cover_presence: if lockdown_enabled {
                CoverPresence::Live
            } else {
                CoverPresence::Absent
            },
            release_unconfirmed: false,
            blocked_until_connected: false,
            startup_choice_pending: false,
            settings_revision: hole_common::settings::Revision::absent(),
            folder_repair: hole_common::protocol::FolderRepair::None,
        })
    };
    let read = |answer| {
        let mut expected = None;
        let log = garter::tracing_test::captured(|| expected = Some(super::standing_cover_expected(&answer)));
        (expected.unwrap(), log)
    };
    assert_eq!(read(status(true)), (true, String::new()));
    assert_eq!(read(status(false)), (false, String::new()));
    for unread in [Ok(BridgeResponse::Ack), Err(ClientError::PermissionDenied)] {
        let what = format!("{unread:?}");
        let (expected, log) = read(unread);
        assert!(!expected, "{what}");
        assert!(
            log.contains("WARN") && log.contains("assuming no standing cover"),
            "{what}: {log}"
        );
    }
    assert_eq!(
        super::observed_lockdown(&status(true)),
        Some((true, standing(CoverPresence::Live), false))
    );
    assert_eq!(super::observed_lockdown(&Ok(BridgeResponse::Ack)), None);
    assert_eq!(super::observed_lockdown(&Err(ClientError::PermissionDenied)), None);
}

// An unreadable marker: the wedge that must not be masked =============================================================

/// Garbage at the marker path — present, but naming no identifiable driver.
fn unreadable_marker_in(dir: &std::path::Path) {
    std::fs::write(dir.join(hole_common::update_marker::MARKER_FILE), b"not json").unwrap();
}

#[skuld::test]
async fn an_unreadable_marker_reports_the_failed_update_through_send() {
    // Under masking this snapshot would still read running:true / error:None —
    // and nothing would ever end the mask, because in a wedge nothing is
    // reachable and no bridge start ever sweeps the marker.
    let dir = tempfile::tempdir().unwrap();
    unreadable_marker_in(dir.path());
    let link = link_with(
        "/nonexistent/socket".into(),
        dir.path(),
        cosca::identity::Liveness::Unknown,
    );
    link.cell().commit(ConnectionState::Connected);

    let _ = link.send(PlainRequest::Status).await;

    let s = link.cell().snapshot();
    assert!(
        !s.running() && reason(&s) == Some(super::UPDATE_FAILED),
        "an unverifiable cutover claim must surface the failed update; got {s:?}"
    );
}

#[skuld::test]
async fn a_swept_marker_retracts_the_failed_update() {
    // The self-retraction the decision rests on: `clear` is remove-by-path and
    // version-agnostic, so the first bridge to bind ends the report with no
    // user action.
    let dir = tempfile::tempdir().unwrap();
    unreadable_marker_in(dir.path());
    let link = link_with(
        "/nonexistent/socket".into(),
        dir.path(),
        cosca::identity::Liveness::Unknown,
    );
    link.cell().commit(ConnectionState::Connected);
    let _ = link.send(PlainRequest::Status).await;
    assert_eq!(
        reason(&link.cell().snapshot()),
        Some(super::UPDATE_FAILED),
        "precondition: the failed update is reported"
    );

    hole_common::update_marker::clear(dir.path()).unwrap();
    let _ = link.send(PlainRequest::Status).await;

    assert!(
        link.cell().snapshot().breakdown.is_none(),
        "a swept marker retracts the failure with no user action"
    );
}

// The driver-liveness resolver ========================================================================================

#[cfg(not(target_os = "windows"))]
#[skuld::test]
fn off_windows_the_driver_is_always_unassessed() {
    // The identity names a certainly-alive process, which
    // is what makes this falsifiable: drop the `cfg` and the resolver answers
    // Alive. The cfg must stay — on macOS the cutover driver IS the bridge
    // process, which SIGTERMs itself, so a working probe would raise
    // UPDATE_FAILED on every healthy update.
    assert_eq!(
        (super::production_driver_liveness())(cosca::identity::ProcessId::current()),
        cosca::identity::Liveness::Unknown
    );
}

// Every exchange outcome ==============================================================================================

/// One outcome `BridgeClient::send` can return. [`Outcome::of`] maps every result onto one, so a new
/// `ClientError` or `BridgeResponse` variant fails to compile here until the table has a row for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ack,
    StatusRunning,
    StatusStopped,
    StatusConnecting,
    StatusReconnecting,
    StatusDisconnecting,
    BridgeError,
    StopIncomplete,
    StopFailed,
    StartCancelled,
    StartNetworkBlocked,
    StartExiting,
    StartNoServerSelected,
    StartSettingsUnreadable,
    StartUpdateUnfinished,
    StartTargetNotRecorded,
    StartFailed,
    StartTriedAgain,
    StartAlreadyRunning,
    StartReconnecting,
    Metrics,
    Diagnostics,
    TestServerResult,
    Settings,
    PermissionDenied,
    Connection,
    Closed,
    Transport,
    NotEncoded,
    NotBuilt,
    UnexpectedStatus,
    Undecodable,
    OverLimit,
    VersionMismatch,
    ConsentRequired,
    CutoverInProgress,
    PayloadVerificationFailed,
    UpdateRefused,
    InvalidUpdateDestination,
    ConcurrentStart,
    ChangeRejected,
    WithdrawnUnsent,
    Withdrawn,
}

pub(crate) const EVERY_OUTCOME: [Outcome; 43] = {
    use Outcome::*;
    [
        Ack,
        StatusRunning,
        StatusStopped,
        StatusConnecting,
        StatusReconnecting,
        StatusDisconnecting,
        BridgeError,
        StopIncomplete,
        StopFailed,
        StartCancelled,
        StartNetworkBlocked,
        StartExiting,
        StartNoServerSelected,
        StartSettingsUnreadable,
        StartUpdateUnfinished,
        StartTargetNotRecorded,
        StartFailed,
        StartTriedAgain,
        StartAlreadyRunning,
        StartReconnecting,
        Metrics,
        Diagnostics,
        TestServerResult,
        Settings,
        PermissionDenied,
        Connection,
        Closed,
        Transport,
        NotEncoded,
        NotBuilt,
        UnexpectedStatus,
        Undecodable,
        OverLimit,
        VersionMismatch,
        ConsentRequired,
        CutoverInProgress,
        PayloadVerificationFailed,
        UpdateRefused,
        InvalidUpdateDestination,
        ConcurrentStart,
        ChangeRejected,
        WithdrawnUnsent,
        Withdrawn,
    ]
};

impl Outcome {
    /// Whether the bridge has certainly not carried out a request that ended so: it never read it, or it refused it.
    fn is_not_carried_out(self) -> bool {
        matches!(
            self,
            Self::PermissionDenied
                | Self::Connection
                | Self::Closed
                | Self::NotEncoded
                | Self::NotBuilt
                | Self::WithdrawnUnsent
                | Self::Withdrawn
        )
    }

    fn of(result: &Result<BridgeResponse, ClientError>) -> Self {
        use crate::bridge_client::{ReplyError, RequestError};
        match result {
            Ok(BridgeResponse::Ack) => Self::Ack,
            Ok(BridgeResponse::Status { state, .. }) => match state {
                ConnectionState::Stopped => Self::StatusStopped,
                ConnectionState::Connecting => Self::StatusConnecting,
                ConnectionState::Reconnecting => Self::StatusReconnecting,
                ConnectionState::Connected => Self::StatusRunning,
                ConnectionState::Disconnecting => Self::StatusDisconnecting,
            },
            Ok(BridgeResponse::Error { .. }) => Self::BridgeError,
            Ok(BridgeResponse::StopFailed(StopError::Incomplete { .. })) => Self::StopIncomplete,
            Ok(BridgeResponse::StopFailed(StopError::Failed { .. })) => Self::StopFailed,
            Ok(BridgeResponse::StartFailed(FailedStart { error, tried_again })) => match (error, tried_again) {
                (StartError::Reconnecting, _) => Self::StartReconnecting,
                (_, true) => Self::StartTriedAgain,
                (StartError::Cancelled, false) => Self::StartCancelled,
                (StartError::NetworkBlocked, false) => Self::StartNetworkBlocked,
                (StartError::Exiting, false) => Self::StartExiting,
                (StartError::NoServerSelected, false) => Self::StartNoServerSelected,
                (StartError::SettingsUnreadable, false) => Self::StartSettingsUnreadable,
                (StartError::UpdateUnfinished(_), false) => Self::StartUpdateUnfinished,
                (StartError::TargetNotRecorded, false) => Self::StartTargetNotRecorded,
                (StartError::Failed { .. }, false) => Self::StartFailed,
                (StartError::AlreadyRunning, false) => Self::StartAlreadyRunning,
            },
            Ok(BridgeResponse::Metrics { .. }) => Self::Metrics,
            Ok(BridgeResponse::Diagnostics { .. }) => Self::Diagnostics,
            Ok(BridgeResponse::TestServerResult { .. }) => Self::TestServerResult,
            Ok(BridgeResponse::Settings(_)) => Self::Settings,
            Err(ClientError::PermissionDenied) => Self::PermissionDenied,
            Err(ClientError::Connection(_)) => Self::Connection,
            Err(ClientError::Closed(_)) => Self::Closed,
            Err(ClientError::Transport(_)) => Self::Transport,
            Err(ClientError::NotSent(RequestError::Encode(_))) => Self::NotEncoded,
            Err(ClientError::NotSent(RequestError::Build(_))) => Self::NotBuilt,
            Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(_))) => Self::UnexpectedStatus,
            Err(ClientError::UnusableReply(ReplyError::Undecodable(_))) => Self::Undecodable,
            Err(ClientError::UnusableReply(ReplyError::OverLimit(_))) => Self::OverLimit,
            Err(ClientError::VersionMismatch { .. }) => Self::VersionMismatch,
            Err(ClientError::ConsentRequired { .. }) => Self::ConsentRequired,
            Err(ClientError::CutoverInProgress { .. }) => Self::CutoverInProgress,
            Err(ClientError::PayloadVerificationFailed { .. }) => Self::PayloadVerificationFailed,
            Err(ClientError::UpdateRefused(_)) => Self::UpdateRefused,
            Err(ClientError::InvalidUpdateDestination { .. }) => Self::InvalidUpdateDestination,
            Err(ClientError::ConcurrentStart) => Self::ConcurrentStart,
            Err(ClientError::ChangeRejected { .. }) => Self::ChangeRejected,
            Err(ClientError::WithdrawnUnsent) => Self::WithdrawnUnsent,
            Err(ClientError::Withdrawn) => Self::Withdrawn,
        }
    }

    pub(crate) async fn make(self) -> Result<BridgeResponse, ClientError> {
        use crate::bridge_client::{ReplyError, RequestError};
        let message = || "m".to_string();
        match self {
            Self::Ack => Ok(BridgeResponse::Ack),
            Self::StatusRunning => Ok(status_resp(ConnectionState::Connected)),
            Self::StatusStopped => Ok(status_resp(ConnectionState::Stopped)),
            Self::StatusConnecting => Ok(status_resp(ConnectionState::Connecting)),
            Self::StatusReconnecting => Ok(status_resp(ConnectionState::Reconnecting)),
            Self::StatusDisconnecting => Ok(status_resp(ConnectionState::Disconnecting)),
            Self::BridgeError => Ok(err_resp("teardown failed")),
            Self::StopIncomplete => Ok(BridgeResponse::StopFailed(StopError::Incomplete {
                left: vec![Leftover::Cover],
            })),
            Self::StopFailed => Ok(BridgeResponse::StopFailed(StopError::Failed { message: message() })),
            Self::StartCancelled => Ok(BridgeResponse::StartFailed(StartError::Cancelled.not_tried_again())),
            Self::StartNetworkBlocked => Ok(BridgeResponse::StartFailed(
                StartError::NetworkBlocked.not_tried_again(),
            )),
            Self::StartExiting => Ok(BridgeResponse::StartFailed(StartError::Exiting.not_tried_again())),
            Self::StartNoServerSelected => Ok(BridgeResponse::StartFailed(
                StartError::NoServerSelected.not_tried_again(),
            )),
            Self::StartSettingsUnreadable => Ok(BridgeResponse::StartFailed(
                StartError::SettingsUnreadable.not_tried_again(),
            )),
            Self::StartUpdateUnfinished => Ok(BridgeResponse::StartFailed(
                StartError::UpdateUnfinished(hole_common::protocol::UnfinishedUpdate {
                    file: "bridge-target.json".into(),
                    problem: hole_common::protocol::FileProblem::NotRead,
                })
                .not_tried_again(),
            )),
            Self::StartTargetNotRecorded => Ok(BridgeResponse::StartFailed(
                StartError::TargetNotRecorded.not_tried_again(),
            )),
            Self::StartFailed => Ok(BridgeResponse::StartFailed(
                StartError::Failed { message: message() }.not_tried_again(),
            )),
            Self::StartAlreadyRunning => Ok(BridgeResponse::StartFailed(
                StartError::AlreadyRunning.not_tried_again(),
            )),
            Self::StartTriedAgain => Ok(BridgeResponse::StartFailed(FailedStart {
                error: StartError::Failed { message: message() },
                tried_again: true,
            })),
            Self::StartReconnecting => Ok(BridgeResponse::StartFailed(FailedStart {
                error: StartError::Reconnecting,
                tried_again: true,
            })),
            Self::Metrics => Ok(BridgeResponse::Metrics {
                bytes_in: 0,
                bytes_out: 0,
                speed_in_bps: 0,
                speed_out_bps: 0,
                uptime_secs: 0,
                filter: None,
            }),
            Self::Diagnostics => Ok(BridgeResponse::Diagnostics {
                app: message(),
                bridge: message(),
                network: message(),
                vpn_server: message(),
                internet: message(),
            }),
            Self::Settings => Ok(BridgeResponse::Settings(
                hole_common::settings::SettingsView::Unreadable,
            )),
            Self::TestServerResult => Ok(BridgeResponse::TestServerResult {
                outcome: hole_common::protocol::ServerTestOutcome::Reachable { latency_ms: 1 },
            }),
            Self::PermissionDenied => Err(ClientError::PermissionDenied),
            Self::Connection => Err(transport_err()),
            Self::Closed => Err(ClientError::Closed(a_broken_exchange().await)),
            Self::Transport => Err(ClientError::Transport(a_broken_exchange().await)),
            Self::NotEncoded => Err(ClientError::NotSent(RequestError::Encode(a_json_error()))),
            Self::NotBuilt => Err(ClientError::NotSent(RequestError::Build(
                http::Request::builder().header("bad header", "v").body(()).unwrap_err(),
            ))),
            Self::UnexpectedStatus => Err(ClientError::UnusableReply(ReplyError::UnexpectedStatus(
                http::StatusCode::CONFLICT,
            ))),
            Self::Undecodable => Err(ClientError::UnusableReply(ReplyError::Undecodable(a_json_error()))),
            Self::OverLimit => Err(ClientError::UnusableReply(ReplyError::OverLimit(
                a_body_over_limit().await,
            ))),
            Self::VersionMismatch => Err(ClientError::VersionMismatch {
                bridge: Some("9.9.9".into()),
            }),
            Self::ConsentRequired => Err(ClientError::ConsentRequired { message: message() }),
            Self::CutoverInProgress => Err(ClientError::CutoverInProgress { message: message() }),
            Self::PayloadVerificationFailed => Err(ClientError::PayloadVerificationFailed { message: message() }),
            Self::UpdateRefused => Err(ClientError::UpdateRefused(
                hole_common::update_asset::UpdateRefusal::NotAnArchive,
            )),
            Self::InvalidUpdateDestination => Err(ClientError::InvalidUpdateDestination { message: message() }),
            Self::ConcurrentStart => Err(ClientError::ConcurrentStart),
            Self::ChangeRejected => Err(ClientError::ChangeRejected { message: "no".into() }),
            Self::WithdrawnUnsent => Err(ClientError::WithdrawnUnsent),
            Self::Withdrawn => Err(ClientError::Withdrawn),
        }
    }
}

fn a_json_error() -> serde_json::Error {
    serde_json::from_str::<StatusResponse>("{}").unwrap_err()
}

pub(crate) async fn a_broken_exchange() -> hyper::Error {
    use http_body_util::Full;
    let (client, server) = tokio::io::duplex(64);
    drop(server);
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Full<bytes::Bytes>>(hyper_util::rt::TokioIo::new(client))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = http::Request::get("/").body(Full::default()).unwrap();
    #[allow(clippy::disallowed_methods)] // the failed exchange is the point; ready() would fail first
    sender.send_request(req).await.unwrap_err()
}

async fn a_body_over_limit() -> http_body_util::LengthLimitError {
    use http_body_util::{BodyExt, Full, Limited};
    let body = Limited::new(Full::new(bytes::Bytes::from_static(b"ab")), 1);
    *body.collect().await.unwrap_err().downcast().unwrap()
}

/// What an exchange leaves in the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// Nothing is committed.
    Nothing,
    /// The connection is in this state.
    In(ConnectionState),
    /// The proxy does not run, and no block is in force.
    Disconnected,
    /// The bridge left open what became of a Start or a Stop.
    Unclear,
    /// This account has no access.
    NoAccess,
    /// The bridge did not answer; the service manager names its state.
    Unreachable,
    /// `BridgeClient::send` never returns this for the request: a contract breach.
    Breach,
}

/// What an exchange of each tracked kind (Status, Start, Stop, an untracked one) leaves, with no cutover running
/// and while the cutover mask holds.
fn seen_after(outcome: Outcome) -> ([Seen; 4], [Seen; 4]) {
    use Seen::*;
    const N: Seen = Nothing;
    const T: Seen = In(ConnectionState::Connected);
    const F: Seen = In(ConnectionState::Stopped);
    const C: Seen = Unclear;
    const R: Seen = NoAccess;
    const U: Seen = Unreachable;
    const X: Seen = Breach;
    let same = |row: [Seen; 4]| (row, row);
    match outcome {
        Outcome::Ack => same([X, T, Disconnected, N]),
        Outcome::StatusRunning => same([T, X, X, N]),
        // The restart gap of a cutover is no Disconnected.
        Outcome::StatusStopped => ([F, X, X, N], [N, X, X, N]),
        Outcome::StatusConnecting => ([In(ConnectionState::Connecting), X, X, N], [N, X, X, N]),
        Outcome::StatusReconnecting => ([In(ConnectionState::Reconnecting), X, X, N], [N, X, X, N]),
        Outcome::StatusDisconnecting => ([In(ConnectionState::Disconnecting), X, X, N], [N, X, X, N]),
        Outcome::BridgeError => same([N, X, X, N]),
        // It may have left the block that was told of before.
        Outcome::StopIncomplete => same([X, X, F, N]),
        // The follow-up Status settles it.
        Outcome::StopFailed => same([X, X, C, N]),
        Outcome::StartCancelled => same([X, F, X, N]),
        Outcome::StartNetworkBlocked => same([X, F, X, N]),
        Outcome::StartExiting => same([X, F, X, N]),
        Outcome::StartNoServerSelected => same([X, F, X, N]),
        Outcome::StartSettingsUnreadable => same([X, F, X, N]),
        Outcome::StartUpdateUnfinished => same([X, F, X, N]),
        Outcome::StartTargetNotRecorded => same([X, T, X, N]),
        Outcome::StartFailed => same([X, F, X, N]),
        Outcome::StartAlreadyRunning => same([X, T, X, N]),
        Outcome::StartTriedAgain => same([X, In(ConnectionState::Reconnecting), X, N]),
        Outcome::StartReconnecting => same([X, In(ConnectionState::Reconnecting), X, N]),
        Outcome::Metrics => same([X, X, X, N]),
        Outcome::Diagnostics => same([X, X, X, N]),
        Outcome::TestServerResult => same([X, X, X, N]),
        Outcome::Settings => same([X, X, X, N]),
        Outcome::PermissionDenied => same([R, R, R, N]),
        Outcome::Connection => ([U, U, U, N], [N, N, N, N]),
        // A connection opened for the exchange; a stale pooled one is replaced first.
        Outcome::Closed => ([U, U, U, N], [N, N, N, N]),
        Outcome::Transport => ([U, U, U, N], [N, N, N, N]),
        Outcome::NotEncoded => same([N, N, N, N]),
        Outcome::NotBuilt => same([N, N, N, N]),
        Outcome::UnexpectedStatus => same([N, C, C, N]),
        Outcome::Undecodable => same([N, C, C, N]),
        Outcome::OverLimit => same([N, C, C, N]),
        Outcome::VersionMismatch => same([N, C, C, N]),
        Outcome::ConsentRequired => same([X, X, X, N]),
        Outcome::CutoverInProgress => same([X, X, X, N]),
        Outcome::PayloadVerificationFailed => same([X, X, X, N]),
        Outcome::UpdateRefused => same([X, X, X, N]),
        Outcome::InvalidUpdateDestination => same([X, X, X, N]),
        Outcome::ConcurrentStart => same([X, C, X, N]),
        Outcome::ChangeRejected => same([X, X, X, N]),
        Outcome::WithdrawnUnsent => same([X, N, X, N]),
        Outcome::Withdrawn => same([X, X, X, N]),
    }
}

/// The snapshot before every exchange: running, a standing cover, and the host blocked, so each field a commit
/// may change differs from what a Status answer (`status_resp`) carries.
fn before() -> ProxySnapshot {
    ProxySnapshot {
        seq: 1,
        bridge: BridgeState::Answered(ConnectionState::Connected),
        told: Some(ConnectionState::Connected),
        startup_choice_pending: false,
        breakdown: None,
        lockdown: LockdownSetting::Told(true),
        cover: Some(CoverReport {
            standing: CoverPresence::Live,
            release_unconfirmed: true,
        }),
        blocked_until_connected: true,
        own: None,
        failed: None,
    }
}

/// The snapshot `seen` leaves after [`before`], under `decision`. A Status answer carries `status_resp`'s
/// lockdown fields (off, absent, not blocked).
fn snapshot_after(seen: Seen, decision: CutoverDecision, status_answer: bool) -> ProxySnapshot {
    let s0 = before();
    let changed = ProxySnapshot { seq: 2, ..s0.clone() };
    let (lockdown_enabled, cover, answered_blocked) = if status_answer {
        (false, CoverReport::NONE, false)
    } else {
        (
            s0.lockdown.shown() == Some(true),
            s0.cover.unwrap(),
            s0.blocked_until_connected,
        )
    };
    let wedged = decision == CutoverDecision::UnmaskFailed;
    let update_failed = Some(Breakdown {
        seq: 2,
        reason: UPDATE_FAILED.to_string(),
    });
    match seen {
        // During an update the connection is held. Lockdown and the block are as it says.
        Seen::Nothing if status_answer => ProxySnapshot {
            lockdown: LockdownSetting::Told(lockdown_enabled),
            cover: Some(cover),
            blocked_until_connected: answered_blocked,
            ..changed
        },
        Seen::Nothing => s0,
        Seen::Unclear => ProxySnapshot {
            bridge: BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Connected)),
            ..changed
        },
        Seen::NoAccess => ProxySnapshot {
            bridge: BridgeState::Unanswered(NoAnswer::NoAccess(PublicReading::NothingCurrent)),
            ..changed
        },
        Seen::In(ConnectionState::Stopped) if wedged && status_answer => ProxySnapshot {
            bridge: BridgeState::Answered(ConnectionState::Stopped),
            told: Some(ConnectionState::Stopped),
            startup_choice_pending: false,
            breakdown: update_failed,
            lockdown: LockdownSetting::Told(lockdown_enabled),
            cover: Some(cover),
            blocked_until_connected: answered_blocked,
            ..changed
        },
        Seen::Disconnected => ProxySnapshot {
            bridge: BridgeState::Answered(ConnectionState::Stopped),
            told: Some(ConnectionState::Stopped),
            cover: Some(CoverReport::NONE),
            blocked_until_connected: false,
            ..changed
        },
        Seen::In(connection) => ProxySnapshot {
            bridge: BridgeState::Answered(connection),
            told: Some(connection),
            lockdown: LockdownSetting::Told(lockdown_enabled),
            cover: Some(cover),
            // Only a Start or a Stop says so without a Status, and only a connection ends the block.
            blocked_until_connected: answered_blocked && !connection.is_connected(),
            ..changed
        },
        Seen::Unreachable if wedged => ProxySnapshot {
            bridge: BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(
                BridgeInstallStatus::Running,
            ))),
            breakdown: update_failed,
            ..changed
        },
        Seen::Unreachable => ProxySnapshot {
            bridge: BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(
                BridgeInstallStatus::Running,
            ))),
            ..changed
        },
        Seen::Breach => unreachable!("a breach commits nothing to compare"),
    }
}

#[skuld::test]
async fn every_exchange_outcome_commits_only_what_the_bridge_said() {
    let kinds = [ReqKind::Status, ReqKind::Start, ReqKind::Stop, ReqKind::Other];
    let decisions = [
        CutoverDecision::PassThrough,
        CutoverDecision::Mask,
        CutoverDecision::UnmaskFailed,
    ];
    let mut wrong = Vec::new();
    for outcome in EVERY_OUTCOME {
        assert_eq!(Outcome::of(&outcome.make().await), outcome);
        let (unmasked, masked) = seen_after(outcome);
        for (i, kind) in kinds.into_iter().enumerate() {
            for decision in decisions {
                let seen = if decision == CutoverDecision::Mask {
                    masked[i]
                } else {
                    unmasked[i]
                };
                let result = outcome.make().await;
                let case = format!("{kind:?} / {outcome:?} / {decision:?}");
                if seen == Seen::Breach {
                    let mask = decision == CutoverDecision::Mask;
                    let observed =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observe(kind, &result, mask)));
                    if observed.is_ok() {
                        wrong.push(format!("{case}: expected a contract breach, got {observed:?}"));
                    }
                    continue;
                }
                let marker_dir = tempfile::tempdir().unwrap();
                if decision == CutoverDecision::UnmaskFailed {
                    marker_in(marker_dir.path());
                }
                let link = BridgeLink::with_service_log_dir(
                    test_socket_path("table"),
                    marker_dir.path().to_path_buf(),
                    noop_hook(),
                    service_stub(BridgeInstallStatus::Running),
                    nothing_published(),
                );
                let s0 = before();
                link.cell().commit_at_once(false, |cell| {
                    cell.commit_status(
                        ConnectionState::Connected,
                        None,
                        s0.lockdown.shown() == Some(true),
                        s0.cover.unwrap(),
                        s0.blocked_until_connected,
                    );
                    cell.commit_startup_choice(true);
                });
                let s0 = ProxySnapshot {
                    startup_choice_pending: true,
                    ..s0
                };
                assert_eq!(link.cell().snapshot(), s0);
                if let Some(unreached) = link.record(kind, link.begin_under(kind, decision), &result, None) {
                    link.finish_unreached(unreached).await;
                }
                let status_answer = kind == ReqKind::Status && matches!(result, Ok(BridgeResponse::Status { .. }));
                let expected = ProxySnapshot {
                    // Only a Status that is believed tells of it.
                    startup_choice_pending: !status_answer || matches!(seen, Seen::Nothing),
                    ..snapshot_after(seen, decision, status_answer)
                };
                // The public status is read after the refusal is committed.
                let expected = match result {
                    Err(ClientError::PermissionDenied) => ProxySnapshot {
                        seq: expected.seq + 1,
                        bridge: match expected.bridge {
                            BridgeState::Answered(told) => BridgeState::AnsweredWhileRefused(told),
                            other => other,
                        },
                        lockdown: LockdownSetting::Open,
                        ..expected
                    },
                    _ => expected,
                };
                let actual = link.cell().snapshot();
                if actual != expected {
                    wrong.push(format!("{case}: expected {expected:?}, got {actual:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// A Disconnect or an Exit then asks the bridge, though nothing is connected.
#[skuld::test]
async fn a_startup_choice_the_bridge_has_still_to_make_is_something_a_stop_ends() {
    for pending in [true, false] {
        let path = test_socket_path("startup-pending");
        let status = move || async move {
            Json(StatusResponse {
                startup_choice_pending: pending,
                ..status_response(ConnectionState::Stopped)
            })
        };
        let _mock = serve_router(&path, axum::Router::new().route(ROUTE_STATUS, get(status))).await;
        let marker_dir = tempfile::tempdir().unwrap();
        let (link, _) = link_counting_probe(path, marker_dir.path());

        link.send(PlainRequest::Status).await.unwrap();

        let snapshot = link.cell().snapshot();
        assert_eq!(snapshot.startup_choice_pending, pending);
        assert_eq!(snapshot.has_what_a_stop_ends(), pending);
    }
}

#[skuld::test]
async fn a_reply_the_app_cannot_read_says_nothing_of_the_host() {
    // A reply that arrived but cannot be used says nothing about the host: Blocked stays. Connected stays
    // too, unless the reply was to tell what became of it.
    let cases = [
        ("status-404", axum::Router::new(), Some(PlainRequest::Status)),
        (
            "status-garbled",
            axum::Router::new().route(ROUTE_STATUS, get(|| async { Json(serde_json::json!({ "bogus": 1 })) })),
            Some(PlainRequest::Status),
        ),
        (
            "stop-409",
            axum::Router::new().route(ROUTE_STOP, post(|| async { axum::http::StatusCode::CONFLICT })),
            None,
        ),
    ];
    for (name, router, request_or_stop) in cases {
        let path = test_socket_path(name);
        let _mock = serve_router(&path, router).await;
        let marker_dir = tempfile::tempdir().unwrap();
        let (link, asked) = link_counting_probe(path, marker_dir.path());
        link.cell().commit_status(
            ConnectionState::Connected,
            None,
            true,
            standing(CoverPresence::Live),
            true,
        );
        let before = link.cell().snapshot();
        let (result, expected) = match request_or_stop {
            Some(request) => (link.send(request).await, before),
            None => {
                let unclear = ProxySnapshot {
                    seq: before.seq + 1,
                    bridge: BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Connected)),
                    ..before
                };
                (link.stop(&[]).await, unclear)
            }
        };
        assert!(
            matches!(result, Err(ClientError::UnusableReply(_))),
            "{name}: {result:?}"
        );
        assert_eq!(link.cell().snapshot(), expected, "{name}");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "{name}");
    }
}

fn published(edition: &str) -> Publication {
    Publication {
        status: PublicStatus {
            connection: PublicConnection::Connected,
            block: PublicBlock::On,
        },
        edition: edition.parse().unwrap(),
    }
}

/// The answers of two Disconnects come back in the other order. The one that was sent before the other was taken note of
/// does not name what the other does.
#[skuld::test]
fn an_older_answer_does_not_make_the_app_forget_what_a_newer_one_names() {
    let link = test_link(test_socket_path("answers-crossed"), noop_hook());
    let older = link.begin(ReqKind::Stop);
    let newer = link.begin(ReqKind::Stop);
    let named = |names: [&str; 2]| names.map(|name| name.parse().unwrap()).to_vec();
    link.supersede(newer, named(["middle", "new"]));
    link.supersede(older, named(["old", "middle"]));
    link.record(ReqKind::Stop, older, &Ok(BridgeResponse::Ack), None);

    let refused = link.record(
        ReqKind::Status,
        link.begin(ReqKind::Status),
        &Err(ClientError::PermissionDenied),
        None,
    );
    link.finish_refused(refused.unwrap().exchange, Some(published("new")));

    assert_eq!(link.cell().snapshot().bridge.status_text(), "Disconnected");
}

/// What the installed service publishes says nothing of a bridge that is started by hand.
#[skuld::test]
fn the_public_status_is_read_only_for_the_installed_service() {
    for (externally_supervised, expected) in [(false, Some(published("e"))), (true, None)] {
        let read = public_status_reader(externally_supervised, Arc::new(|| Some(published("e"))));
        assert_eq!(read(), expected, "externally supervised: {externally_supervised}");
    }
}

// service_status_probe ================================================================================================

#[skuld::test]
fn a_bridge_that_is_no_service_and_does_not_answer_is_not_responding() {
    // `HOLE_BRIDGE_SOCKET` names a bridge the service manager does not run, so it cannot say why it is silent.
    let service = service_status_probe(true)();
    assert_eq!(service, ServiceState::Unmanaged);
    assert_eq!(
        BridgeState::Unanswered(NoAnswer::Unreachable(service)).status_text(),
        "Bridge not responding"
    );
}

#[skuld::test]
fn a_bridge_the_app_supervises_is_looked_up_in_the_service_manager() {
    // Reads this machine's service manager, as `hole bridge status` does; the state it holds does not matter here.
    assert!(matches!(service_status_probe(false)(), ServiceState::Managed(_)));
}

// A pooled connection the bridge closed ===============================================================================

/// Answer the Status request on `stream` with `running: false`, close the connection, and return once the app's end
/// of it has closed too: the app's pooled client to it is then stale, as after a bridge restart.
async fn answer_once_and_close(mut stream: hole_bridge::socket::LocalStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        assert_eq!(
            stream.read(&mut byte).await.unwrap(),
            1,
            "the request ends with its header block"
        );
        request.push(byte[0]);
    }
    let body = serde_json::to_vec(&status_response(ConnectionState::Stopped)).unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-hole-bridge-version: {}\r\ncontent-length: {}\r\n\r\n",
        hole::version::VERSION,
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "the app sent nothing more on the closed connection");
}

#[skuld::test]
async fn a_pooled_connection_the_bridge_closed_is_replaced_not_reported_unreachable() {
    let path = test_socket_path("stale-pool");
    let _ = std::fs::remove_file(&path);
    let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, asked) = link_counting_probe(path, marker_dir.path());

    let first = link.send(PlainRequest::Status);
    let serve_first = async { answer_once_and_close(listener.accept().await.unwrap()).await };
    let (first, ()) = tokio::join!(first, serve_first);
    assert!(
        matches!(
            first,
            Ok(BridgeResponse::Status {
                state: ConnectionState::Stopped,
                ..
            })
        ),
        "{first:?}"
    );

    // The bridge is back and its proxy runs.
    let router = axum::Router::new().route(
        ROUTE_STATUS,
        get(|| async { Json(status_response(ConnectionState::Connected)) }),
    );
    let _mock = serve_router_on(listener, router);
    let second = link.send(PlainRequest::Status).await;
    assert!(
        matches!(
            second,
            Ok(BridgeResponse::Status {
                state: ConnectionState::Connected,
                ..
            })
        ),
        "{second:?}"
    );
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Answered(ConnectionState::Connected)
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "a stale pooled connection is no news of the bridge"
    );
}

/// Read one request off `stream`: its header block and the body its `content-length` names.
async fn read_request(stream: &mut hole_bridge::socket::LocalStream) {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        assert_eq!(
            stream.read(&mut byte).await.unwrap(),
            1,
            "the request ends with its header block"
        );
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |n| n.trim().parse::<usize>().unwrap());
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.unwrap();
}

/// Make `request` on a pooled connection that the bridge closes after reading it, without an answer, as a bridge
/// that closes an idle connection at the moment the app writes to it. A fresh connection is answered by `router`.
async fn send_on_a_pooled_connection_closed_under_it(
    name: &str,
    request: impl AsyncFnOnce(&BridgeLink) -> Result<BridgeResponse, ClientError>,
    router: axum::Router,
) -> (Result<BridgeResponse, ClientError>, BridgeLink, Arc<AtomicUsize>) {
    use tokio::io::AsyncWriteExt;
    let path = test_socket_path(name);
    let _ = std::fs::remove_file(&path);
    let listener = hole_bridge::socket::LocalListener::bind(&path).unwrap();
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, asked) = link_counting_probe(path, marker_dir.path());

    // The first Status opens the pooled connection, and the bridge keeps it open.
    let open = async {
        let mut stream = listener.accept().await.unwrap();
        read_request(&mut stream).await;
        let body = serde_json::to_vec(&status_response(ConnectionState::Stopped)).unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-hole-bridge-version: {}\r\ncontent-length: {}\r\n\r\n",
            hole::version::VERSION,
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        stream
    };
    let (first, mut stream) = tokio::join!(link.send(PlainRequest::Status), open);
    assert!(
        matches!(
            first,
            Ok(BridgeResponse::Status {
                state: ConnectionState::Stopped,
                ..
            })
        ),
        "{first:?}"
    );

    let _close_under_it = tokio::spawn(async move {
        read_request(&mut stream).await;
        drop(stream);
        let _mock = serve_router_on(listener, router);
    });
    let result = request(&link).await;
    (result, link, asked)
}

#[skuld::test]
async fn a_status_written_to_a_pooled_connection_the_bridge_closed_is_sent_again_on_a_fresh_one() {
    let router = axum::Router::new().route(
        ROUTE_STATUS,
        get(|| async { Json(status_response(ConnectionState::Connected)) }),
    );
    let (result, link, asked) = send_on_a_pooled_connection_closed_under_it(
        "redial-status",
        async |link| link.send(PlainRequest::Status).await,
        router,
    )
    .await;
    assert!(
        matches!(
            result,
            Ok(BridgeResponse::Status {
                state: ConnectionState::Connected,
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Answered(ConnectionState::Connected)
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0, "the bridge answered");
}

// The service-manager probe and the client lock =======================================================================

/// A link to `path` whose service probe reports "running" once the test releases it. `entered` fires each time the
/// probe is asked; each send on the returned sender releases one read.
fn link_with_held_probe(
    path: PathBuf,
    marker_dir: &std::path::Path,
) -> (
    BridgeLink,
    tokio::sync::mpsc::UnboundedReceiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (entered_tx, entered_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    // A cutover driver reads alive, so a marker the test writes masks the exchanges after it.
    let link = BridgeLink::with_service_log_dir_and_liveness(
        path,
        marker_dir.to_path_buf(),
        noop_hook(),
        liveness_stub(cosca::identity::Liveness::Alive),
        std::sync::Arc::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
            ServiceState::Managed(BridgeInstallStatus::Running)
        }),
        nothing_published(),
    );
    (link, entered_rx, release_tx)
}

#[skuld::test]
async fn other_requests_do_not_wait_for_the_service_manager() {
    let path = test_socket_path("probe-unlocked");
    let _ = std::fs::remove_file(&path);
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, mut entered, release) = link_with_held_probe(path, marker_dir.path());
    let first = link.send(PlainRequest::Status);
    let while_asked = async {
        entered.recv().await.unwrap();
        let free = link.client.try_lock().is_ok();
        release.send(()).unwrap();
        free
    };
    let (first, free) = tokio::join!(first, while_asked);
    assert!(first.is_err(), "{first:?}");
    assert!(free, "the client lock is held while the service manager is asked");
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(
            BridgeInstallStatus::Running
        )))
    );
}

#[skuld::test]
async fn an_answer_that_arrives_while_the_service_manager_is_asked_is_not_overwritten() {
    let path = test_socket_path("probe-superseded");
    let _ = std::fs::remove_file(&path);
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, mut entered, release) = link_with_held_probe(path.clone(), marker_dir.path());
    let first = link.send(PlainRequest::Status);
    let meanwhile = async {
        entered.recv().await.unwrap();
        // The bridge comes up while the service manager is asked about its silence.
        let router = axum::Router::new().route(
            ROUTE_STATUS,
            get(|| async { Json(status_response(ConnectionState::Connected)) }),
        );
        let mock = serve_router(&path, router).await;
        assert!(
            link.client.try_lock().is_ok(),
            "the client lock is held while the service manager is asked"
        );
        let second = link.send(PlainRequest::Status).await;
        release.send(()).unwrap();
        (second, mock)
    };
    let (first, (second, _mock)) = tokio::join!(first, meanwhile);
    assert!(first.is_err(), "{first:?}");
    assert!(
        matches!(
            second,
            Ok(BridgeResponse::Status {
                state: ConnectionState::Connected,
                ..
            })
        ),
        "{second:?}"
    );
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Answered(ConnectionState::Connected)
    );
}

#[skuld::test]
async fn an_exchange_that_shows_nothing_does_not_discard_the_service_managers_answer() {
    // A Metrics poll that fails while the service manager is asked says nothing about the bridge, so it is no later
    // sighting: the unreachable answer still commits.
    let path = test_socket_path("probe-not-superseded");
    let _ = std::fs::remove_file(&path);
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, mut entered, release) = link_with_held_probe(path, marker_dir.path());
    link.cell().commit(ConnectionState::Connected); // believed Connected before the bridge died
    let first = link.send(PlainRequest::Status);
    let meanwhile = async {
        entered.recv().await.unwrap();
        let metrics = link.send(PlainRequest::Metrics).await;
        release.send(()).unwrap();
        metrics
    };
    let (first, metrics) = tokio::join!(first, meanwhile);
    assert!(first.is_err(), "{first:?}");
    assert!(metrics.is_err(), "{metrics:?}");
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::Unreachable(ServiceState::Managed(
            BridgeInstallStatus::Running
        )))
    );
}

#[skuld::test]
async fn a_reply_that_shows_nothing_still_discards_the_service_managers_older_answer() {
    // The bridge came back and answered a Metrics poll while the service manager was asked about its silence.
    let path = test_socket_path("probe-metrics-superseded");
    let _ = std::fs::remove_file(&path);
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, mut entered, release) = link_with_held_probe(path.clone(), marker_dir.path());
    link.cell().commit(ConnectionState::Connected);
    let first = link.send(PlainRequest::Status);
    let meanwhile = async {
        entered.recv().await.unwrap();
        let router = axum::Router::new().route(
            hole_common::protocol::ROUTE_METRICS,
            get(|| async {
                Json(hole_common::protocol::MetricsResponse {
                    bytes_in: 0,
                    bytes_out: 0,
                    speed_in_bps: 0,
                    speed_out_bps: 0,
                    uptime_secs: 0,
                    filter: None,
                })
            }),
        );
        let mock = serve_router(&path, router).await;
        let metrics = link.send(PlainRequest::Metrics).await;
        release.send(()).unwrap();
        (metrics, mock)
    };
    let (first, (metrics, _mock)) = tokio::join!(first, meanwhile);
    assert!(first.is_err(), "{first:?}");
    assert!(matches!(metrics, Ok(BridgeResponse::Metrics { .. })), "{metrics:?}");
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Unanswered(NoAnswer::NotYet(ConnectionState::Connected))
    );
}

#[skuld::test]
async fn an_exchange_under_the_cutover_mask_discards_the_service_managers_older_answer() {
    // An update began while the service manager was asked; the masked exchange after it is the newer sighting.
    let path = test_socket_path("probe-masked-superseded");
    let _ = std::fs::remove_file(&path);
    let marker_dir = tempfile::tempdir().unwrap();
    let (link, mut entered, release) = link_with_held_probe(path, marker_dir.path());
    link.cell().commit(ConnectionState::Connected);
    let first = link.send(PlainRequest::Status);
    let meanwhile = async {
        entered.recv().await.unwrap();
        marker_in(marker_dir.path());
        let masked = link.send(PlainRequest::Status).await;
        release.send(()).unwrap();
        masked
    };
    let (first, masked) = tokio::join!(first, meanwhile);
    assert!(first.is_err(), "{first:?}");
    assert!(masked.is_err(), "{masked:?}");
    assert_eq!(
        link.cell().snapshot().bridge,
        BridgeState::Answered(ConnectionState::Connected)
    );
}

// HostBlock ===========================================================================================================

#[skuld::test]
fn every_block_the_bridge_reports_reaches_the_tray_and_the_dashboard() {
    use HostBlock::*;
    // (standing cover, a release that was not confirmed, blocked until connected, the block)
    let table = [
        (CoverPresence::Absent, false, false, Open),
        (CoverPresence::Absent, false, true, ConnectFailed),
        (CoverPresence::Absent, true, false, KillSwitch),
        (CoverPresence::Absent, true, true, ConnectFailed),
        (CoverPresence::Live, false, false, KillSwitch),
        (CoverPresence::Live, false, true, ConnectFailed),
        (CoverPresence::Live, true, false, KillSwitch),
        (CoverPresence::Recorded, false, false, KillSwitch),
        (CoverPresence::Indeterminate, false, false, KillSwitch),
        (CoverPresence::Unreachable, false, false, KillSwitch),
    ];
    for (standing, release_unconfirmed, until_connected, block) in table {
        let cover = CoverReport {
            standing,
            release_unconfirmed,
        };
        let cell = ProxyStateCell::new();
        cell.commit_status(ConnectionState::Stopped, None, true, cover, until_connected);
        let snap = cell.snapshot();
        let case = format!("{cover:?} until_connected={until_connected}");
        assert_eq!(snap.block(), block, "{case}");
        let event = serde_json::to_value(&snap).unwrap();
        assert_eq!(
            event["disconnect_lifts_block"],
            serde_json::json!(block != Open),
            "{case}"
        );
    }
}

#[skuld::test]
fn the_event_names_match_the_frontend() {
    let main_ts = include_str!("../../../ui/main.ts");
    for event in [EVENT_SETTINGS_CHANGED, EVENT_THEME_CHANGED] {
        assert!(
            main_ts.contains(&format!("\"{event}\"")),
            "ui/main.ts must listen for {event:?}"
        );
    }
}

#[allow(dead_code)] // The library has no tray, whose tests use it.
#[path = "state_tests/public_order_tests.rs"]
pub(crate) mod public_orders;
#[path = "state_tests/report_order_tests.rs"]
mod report_order_tests;
#[allow(dead_code)] // As above.
#[path = "state_tests/every_order_tests.rs"]
pub(crate) mod report_orders;
