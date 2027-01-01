// System tray icon and menu.

use crate::asked::{Ask, Asked, AskedUnblock, AskedUpdate, Message};
use crate::bridge_client::ClientError;
use crate::bridge_state::BridgeState;
use crate::elevation::report::{StartReply, StopReply};
use crate::elevation::{prompt_elevation, ElevatedStart, ElevatedStop, ElevationResult};
use crate::questions::{InstallStop, Panicked, Questions};
use crate::setup::{InstallGate, CHANGE_IN_PROGRESS_ERROR};
use crate::state::{AppState, BridgeLink, CoverReport, HostBlock};
use hole::tray_icons;
use hole_common::attempt_id::AttemptId;
use hole_common::protocol::{
    BridgeResponse, ConnectionState, CoverPresence, Leftover, PlainRequest, StartError, StopError,
};
use hole_common::version::ReleaseVersion;
use serde::Serialize;
use tauri::menu::{CheckMenuItem, MenuEvent, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use tracing::{debug, error, info, warn};

// ToggleOutcome =======================================================================================================

/// Result of a `set_proxy_enabled` call, distinguishing an ordinary
/// state transition from a user-initiated cancellation of a Start.
/// The frontend maps these variants to its own state machine (see
/// `ui/connection-state.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ToggleOutcome {
    /// Proxy is now running.
    Running,
    /// Proxy is now stopped.
    Stopped,
    /// The Start was cancelled via `cancel_proxy` before it could finish;
    /// proxy is back in the Stopped state. Never returned by
    /// `set_proxy_enabled(false)` — stop is not cancellable.
    Cancelled,
    /// Proxy is now stopped, and the Disconnect could not undo everything: the text says what is left.
    Incomplete(String),
    /// Proxy is now running, and the bridge could not save that it is wanted: the text says so.
    Unrecorded(String),
}

/// Why a connect or a disconnect failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToggleFailure {
    /// What the person is told.
    message: String,
    /// The snapshot's [`seq`](crate::state::ProxySnapshot::seq) when the app came to know of the failure. The dashboard
    /// compares it with what it is told on other channels, which may arrive in any order: a Disconnect or an Unblock
    /// with a higher one came after the failure.
    state_seq: u64,
}

impl ToggleFailure {
    /// A failure the app has come to know of just now.
    fn now(link: &BridgeLink, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            state_seq: link.cell().snapshot().seq,
        }
    }
}

/// Marks a connect/disconnect operation as in flight. One transition at a
/// time: a concurrent opposite toggle is rejected instead of queuing a
/// contradictory Start/Stop behind the bridge lock (a user's cancel must
/// not be overtaken by a queued second Start). The target also drives the
/// tray's Connecting…/Disconnecting… rendering. Tauri-managed state,
/// registered in `main.rs` setup.
pub(crate) struct TransitionSlot {
    target: std::sync::Mutex<Option<bool>>,
}

impl TransitionSlot {
    pub(crate) fn new() -> Self {
        Self {
            target: std::sync::Mutex::new(None),
        }
    }

    /// Claim the slot for a transition toward `target`. False if another
    /// transition is already in flight.
    pub(crate) fn try_begin(&self, target: bool) -> bool {
        let mut slot = self.target.lock().unwrap();
        if slot.is_some() {
            return false;
        }
        *slot = Some(target);
        true
    }

    pub(crate) fn end(&self) {
        *self.target.lock().unwrap() = None;
    }

    pub(crate) fn target(&self) -> Option<bool> {
        *self.target.lock().unwrap()
    }
}

/// Decision derived from a Start/Stop exchange. Pure — the dialog and
/// elevation glue in `set_proxy_enabled` interprets `NeedsElevation`.
pub(crate) enum StartDecision {
    Outcome(ToggleOutcome),
    NeedsElevation,
    Fail(String),
}

/// Single producer of the user-facing bridge-error string, shared by the elevated
/// and non-elevated paths so they read identically. The bridge message is shown
/// raw: it is authored by the bridge running as a system account (LocalSystem /
/// root) with system-scoped paths, and `ProxyConfig` carries no path field, so it
/// cannot contain user PII. A future change that threads a user path into a
/// bridge request and echoes it here must revisit this.
pub(crate) fn bridge_error_toast(message: &str) -> String {
    format!("Bridge error: {message}")
}

/// Toast shown for a concurrent-start rejection (409). Shared by the live-Connect
/// (`outcome_for_start_response`) and elevated (`settle_elevated_start`) paths so the
/// two surfaces read identically.
pub(crate) const CONCURRENT_START_MESSAGE: &str = "Another start is already in progress.";

/// The outcome of a typed start error, shared by the live-Connect and elevated paths. `Failed` carries the bridge's own
/// text and is wrapped by [`bridge_error_toast`]; every other failure has its own sentence.
fn outcome_for_start_error(e: &StartError) -> Result<ToggleOutcome, String> {
    match e {
        StartError::Cancelled => Ok(ToggleOutcome::Cancelled),
        StartError::AlreadyRunning => Ok(ToggleOutcome::Running),
        StartError::TargetNotRecorded => Ok(ToggleOutcome::Unrecorded(
            hole_common::protocol::TARGET_NOT_RECORDED_MESSAGE.to_string(),
        )),
        StartError::NetworkBlocked => Err(hole_common::protocol::NETWORK_BLOCKED_MESSAGE.to_string()),
        StartError::Exiting => Err(hole_common::protocol::EXITING_MESSAGE.to_string()),
        StartError::NoServerSelected => Err("Import a server first, or select one in the list.".to_string()),
        StartError::SettingsUnreadable => Err(
            "Hole's settings file could not be read. Change any setting to start a new one; the old file is kept."
                .to_string(),
        ),
        StartError::UpdateUnfinished(unfinished) => Err(unfinished.message()),
        StartError::Failed { message } => Err(bridge_error_toast(message)),
    }
}

/// What a Disconnect left, for someone at the app.
fn leftover_text(left: Leftover) -> &'static str {
    match left {
        Leftover::Target => "Hole could not save that you disconnected. It may connect again when it next starts.",
        Leftover::Routes => "Some network settings could not be put back. Restart the computer to reset them.",
        Leftover::RoutesUnknown => {
            "Hole could not read its record of the network routes it added. Some of them may still be in place."
        }
        Leftover::Cover => "The network is still blocked. Choose Unblock Network.",
        Leftover::CoverUnknown => {
            "Hole could not check whether the network is still blocked. If you have no internet, choose Unblock Network."
        }
    }
}

/// The outcome of a typed stop failure, shared by the live-Disconnect and elevated paths.
fn outcome_for_stop_error(e: &StopError) -> Result<ToggleOutcome, String> {
    match e {
        StopError::Incomplete { left } => {
            let texts: Vec<_> = left.iter().map(|&left| leftover_text(left)).collect();
            Ok(ToggleOutcome::Incomplete(texts.join(" ")))
        }
        StopError::Failed { message } => Err(bridge_error_toast(message)),
    }
}

/// What the person is told of a connect or a disconnect without a usable answer, whoever sent it.
fn send_failed_text(detail: impl std::fmt::Display) -> String {
    format!("Failed to connect to bridge: {detail}")
}

/// Toast shown when an externally-supervised bridge (`HOLE_BRIDGE_SOCKET`)
/// denies the connection. Hole will not elevate in this mode: the elevated
/// `hole bridge ipc-send` helper connects to the default production socket, not
/// this caller-provided one, so elevation would mis-target. The
/// underlying permission error still lands in `gui.log`.
pub(crate) fn external_bridge_denied_toast() -> String {
    "Permission denied by the bridge. Hole does not elevate an externally-supervised bridge \
     (HOLE_BRIDGE_SOCKET); ensure your user was granted access to its socket. See gui.log for details."
        .into()
}

/// Resolution of a bridge `NeedsElevation` signal, before any UI. Pure so the
/// matrix (externally-supervised × prompts × disconnect) is unit-tested.
pub(crate) enum ElevationDecision {
    /// Run the elevated helper (interactive UAC/osascript).
    Elevate,
    /// Do not elevate; fail with this toast.
    Decline(String),
}

/// Decide whether a `NeedsElevation` should actually elevate.
/// - Externally supervised (`HOLE_BRIDGE_SOCKET`): never — the elevated helper
///   targets the default production socket, not this one. Checked first,
///   so it overrides the disconnect/prompts rules below.
/// - Disconnect (when GUI-owned) is always interactive, so it may elevate.
/// - Connect may elevate only when prompts are allowed; a no-prompt connect
///   (the blocked-state Retry, `connect_silently`) fails passively instead of
///   prompting.
pub(crate) fn decide_elevation(
    externally_supervised: bool,
    prompts: Prompts,
    is_disconnect: bool,
) -> ElevationDecision {
    if externally_supervised {
        return ElevationDecision::Decline(external_bridge_denied_toast());
    }
    if is_disconnect {
        return ElevationDecision::Elevate;
    }
    match prompts {
        Prompts::Allowed => ElevationDecision::Elevate,
        Prompts::Forbidden => {
            ElevationDecision::Decline("Connecting requires elevation, which is unavailable at startup.".into())
        }
    }
}

pub(crate) fn outcome_for_start_response(
    result: &Result<BridgeResponse, crate::bridge_client::ClientError>,
) -> StartDecision {
    use crate::bridge_client::ClientError;
    match result {
        Ok(BridgeResponse::Ack) => StartDecision::Outcome(ToggleOutcome::Running),
        Ok(BridgeResponse::StartFailed(e)) => {
            outcome_for_start_error(e).map_or_else(StartDecision::Fail, StartDecision::Outcome)
        }
        // An unexpected variant on the Start path is a same-build contract breach —
        // warn and fail gracefully (no panic), never silently treat it as success.
        Ok(other) => {
            warn!(?other, "unexpected bridge response on the start path");
            StartDecision::Fail("Unexpected response from bridge".into())
        }
        Err(ClientError::PermissionDenied) => StartDecision::NeedsElevation,
        Err(ClientError::ConcurrentStart) => StartDecision::Fail(CONCURRENT_START_MESSAGE.into()),
        Err(ClientError::WithdrawnUnsent) => StartDecision::Outcome(ToggleOutcome::Cancelled),
        Err(e) => StartDecision::Fail(send_failed_text(e)),
    }
}

pub(crate) fn outcome_for_stop_response(
    result: &Result<BridgeResponse, crate::bridge_client::ClientError>,
) -> StartDecision {
    match result {
        Ok(BridgeResponse::Ack) => StartDecision::Outcome(ToggleOutcome::Stopped),
        Ok(BridgeResponse::StopFailed(e)) => {
            outcome_for_stop_error(e).map_or_else(StartDecision::Fail, StartDecision::Outcome)
        }
        Ok(other) => {
            warn!(?other, "unexpected bridge response on the stop path");
            StartDecision::Fail("Unexpected response from bridge".into())
        }
        Err(crate::bridge_client::ClientError::PermissionDenied) => StartDecision::NeedsElevation,
        Err(e) => StartDecision::Fail(send_failed_text(e)),
    }
}

/// Install-gate decision. The GUI prompts to install the production bridge
/// service only when it OWNS the bridge lifecycle. When the bridge is externally
/// supervised (`HOLE_BRIDGE_SOCKET` — dev-console / manual dev run) a live bridge
/// is already reachable on that socket and the production install state (launchd
/// plist / SCM service) is irrelevant, so the gate must never fire — otherwise
/// dev mode demands admin to install a service over an already-running bridge.
/// `status_fn` is lazy so the production status probe (a stat, and on macOS a
/// `launchctl` subprocess) is skipped entirely when externally supervised.
///
/// What the gate does depends on the status: an install for a missing
/// service, a repair or an enable for a disabled one, a refusal that says so
/// for one whose start type is being changed.
pub(crate) fn install_gate_for(
    externally_supervised: bool,
    status_fn: impl FnOnce() -> std::io::Result<crate::setup::BridgeInstallStatus>,
) -> InstallGate {
    if externally_supervised {
        return InstallGate::Proceed;
    }
    match status_fn() {
        Ok(status) => status.install_gate(),
        // Nothing says the service is missing: the connect goes on, and the bridge's own answer says what is wrong.
        Err(e) => {
            tracing::warn!(
                error = &e as &dyn std::error::Error,
                "could not read the bridge service's state; connecting without the install check"
            );
            InstallGate::Proceed
        }
    }
}

// Menu IDs ============================================================================================================

// Tray menu -----------------------------------------------------------------------------------------------------------
const ID_STATUS: &str = "status";
const ID_CONNECT: &str = "connect";
const ID_DISCONNECT: &str = "disconnect";
const ID_AUTOSTART: &str = "autostart";
const ID_SETTINGS: &str = "settings";
const ID_EXIT: &str = "exit";
const ID_VERSION_WITHDRAWN: &str = "version_withdrawn";
const ID_LOCKDOWN: &str = "lockdown";
const ID_BLOCKED_RETRY: &str = "blocked_retry";
const ID_UNBLOCK: &str = "unblock";

const UNBLOCK_ITEM_LABEL: &str = "Unblock Network (disconnects, turns Lockdown off)";

/// What the person is told of the answer to a change of Lockdown: `None` where there is nothing to say.
///
/// A 5xx from the bridge (e.g. turning the switch off failed to release a cover) is an `Ok(BridgeResponse::Error)`, not
/// an `Err`. It must be shown: the checkmark snaps back while the host may still be blocked.
fn lockdown_dialog_message(response: &Result<BridgeResponse, ClientError>) -> Option<String> {
    match response {
        Ok(BridgeResponse::Ack) => None,
        Ok(BridgeResponse::Error { message }) => {
            error!(%message, "tray: the change of Lockdown reported a failure");
            Some(bridge_error_toast(message))
        }
        Ok(other) => {
            warn!(?other, "tray: the change of Lockdown got an unexpected response shape");
            Some("Unexpected response from bridge".to_string())
        }
        // The Unblock is what the person wanted last.
        Err(ClientError::WithdrawnUnsent) => {
            info!("tray: Lockdown was not turned on: Unblock Network was chosen after it");
            None
        }
        Err(ClientError::Withdrawn) => {
            info!("tray: the bridge did not turn Lockdown on: Unblock Network came before it");
            None
        }
        Err(e) => {
            error!(
                error = e as &dyn std::error::Error,
                "tray: the change of Lockdown failed"
            );
            Some(format!("Failed to connect to bridge: {e}"))
        }
    }
}

/// How long an Unblock, its connection included, may go unanswered before the person is told so. Nothing else follows
/// from it: the request stays open.
const UNBLOCK_ANSWER_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// Why an Unblock has not, or not yet, lifted the block.
#[derive(Debug, PartialEq, Eq)]
enum UnblockProblem {
    /// No answer within [`UNBLOCK_ANSWER_BOUND`]. It may still come.
    NoAnswerYet,
    /// The bridge could not be reached, or its answer could not be used.
    Unreachable,
    /// This account may not connect to the bridge.
    Refused,
    /// The bridge's own words for what it could not do.
    Failed(String),
}

impl UnblockProblem {
    fn message(&self) -> String {
        match self {
            Self::NoAnswerYet => unblock_advice("Hole has not answered"),
            Self::Unreachable => unblock_advice("Hole's background service could not be reached"),
            Self::Refused => unblock_advice("Your account is not allowed to use Hole's background service"),
            Self::Failed(message) => message.clone(),
        }
    }
}

/// `what` happened, and what the person can do when the bridge does not lift the block.
fn unblock_advice(what: &str) -> String {
    format!(
        "{what}, so the network may still be blocked.\n\n\
         Restart the computer. If the network is still blocked after that, choose Unblock Network again.\n\n\
         Without a restart, run these as an administrator. {}",
        crate::platform::unlock_by_hand()
    )
}

/// Send an Unblock and `tell` the person what they need to know of it, which is that no answer has come if `bound` ends
/// first. Returns once the answer has come, however late. `tell` holds the [`Message`] until the person has closed it.
async fn unblock_telling(
    link: &BridgeLink,
    asked: AskedUnblock,
    bound: impl std::future::Future<Output = ()>,
    tell: impl Fn(String, Message),
) {
    let mut answer = std::pin::pin!(link.unblock(&asked));
    let in_time = tokio::select! {
        biased;
        response = &mut answer => Some(response),
        () = bound => None,
    };
    if let Some(response) = in_time {
        if let Err(problem) = unblock_outcome(&response) {
            tell(problem.message(), asked.failed());
        }
        return;
    }
    warn!("tray: unblock has no answer yet");
    tell(UnblockProblem::NoAnswerYet.message(), asked.unanswered());
    let Err(problem) = unblock_outcome(&answer.await) else {
        return;
    };
    let failed = asked.failed();
    // The advice has been given: only the bridge's own words are news, and that Hole did not exit after all.
    if matches!(problem, UnblockProblem::Failed(_)) || failed.ends_exit() {
        tell(problem.message(), failed);
    }
}

/// Send a change of Lockdown, and `tell` the person if it failed. `repaint` shows in the tray what is known by then.
async fn change_lockdown(link: &BridgeLink, mut asked: Asked, repaint: impl Fn(), tell: impl FnOnce(String, Message)) {
    let response = link.send_asked(&mut asked).await;
    let failure = lockdown_dialog_message(&response).map(|message| (message, asked.failed()));
    drop(asked);
    repaint();
    let _ = link.send(PlainRequest::Status).await;
    repaint();
    if let Some((message, failed)) = failure {
        tell(message, failed);
    }
}

/// Shows `text` until the person has closed it, on a thread of its own.
pub(crate) fn show_message(app: &AppHandle, title: &'static str, text: String, told: Message) {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        app.dialog().message(text).title(title).blocking_show();
        drop(told);
    });
}

/// What a `BridgeRequest::Unblock` response says.
fn unblock_outcome(response: &Result<BridgeResponse, ClientError>) -> Result<(), UnblockProblem> {
    match response {
        Ok(BridgeResponse::Ack) => {
            info!("tray: unblock succeeded");
            Ok(())
        }
        Ok(BridgeResponse::Error { message }) => {
            error!(%message, "tray: unblock reported a failure");
            Err(UnblockProblem::Failed(message.clone()))
        }
        Err(ClientError::WithdrawnUnsent) => {
            info!("tray: unblock was clicked as the app went");
            Ok(())
        }
        Err(ClientError::PermissionDenied) => {
            error!("tray: unblock was refused: this account may not connect to the bridge");
            Err(UnblockProblem::Refused)
        }
        Err(e) => {
            error!(
                error = e as &dyn std::error::Error,
                "tray: unblock could not reach or understand the bridge"
            );
            Err(UnblockProblem::Unreachable)
        }
        Ok(other) => {
            error!(?other, "tray: unblock got an unexpected response shape");
            Err(UnblockProblem::Unreachable)
        }
    }
}

// Tray creation =======================================================================================================

/// Tray label for the lockdown toggle from the intent and the measured
/// standing cover. `enabled && standing == Absent` is a warning state, never
/// silent green. Every non-`Absent` reading — including
/// `Indeterminate`/`Unreachable`, an uncertain probe — renders as engaged: an
/// uncertain probe must never resolve toward "nothing is blocking".
fn lockdown_menu_label(enabled: bool, standing: CoverPresence) -> String {
    match (enabled, !standing.is_present()) {
        (true, false) => "Lockdown: On".into(),
        (true, true) => "Lockdown: On (warning: not engaged)".into(),
        (false, _) => "Lockdown".into(),
    }
}

/// The status line + primary action a tray menu should render, from the observed
/// state. Pure so `tray_tests` cover the blocked-state UX without Tauri. `block`
/// applies only while nothing runs and nothing is under way.
struct TrayActions {
    status: &'static str,
    action_id: &'static str,
    action_text: &'static str,
    /// Offer Disconnect beside the primary action: nothing runs, and it lifts the block.
    show_disconnect: bool,
    /// A connect or a disconnect is under way: this app's own, or one that the bridge tells of.
    under_way: bool,
}

fn tray_actions(bridge: BridgeState, transition: Option<bool>, block: HostBlock) -> TrayActions {
    let connection = bridge.connection();
    let under_way = transition.is_some() || connection.is_under_way();
    let idle = !under_way && !connection.is_connected();
    if block == HostBlock::ConnectFailed && idle {
        return TrayActions {
            status: "Blocked — connect failed",
            action_id: ID_BLOCKED_RETRY,
            action_text: "Retry",
            show_disconnect: true,
            under_way,
        };
    }
    let status = match transition {
        Some(true) => "Connecting...",
        Some(false) => "Disconnecting...",
        None => bridge.status_text(),
    };
    let (action_id, action_text) = match connection {
        ConnectionState::Stopped => (ID_CONNECT, "Connect"),
        // A Disconnect ends a connect that is under way.
        ConnectionState::Connecting => (ID_DISCONNECT, "Disconnect"),
        ConnectionState::Connected => (ID_DISCONNECT, "Disconnect"),
        // A Connect waits for the disconnect that is under way.
        ConnectionState::Disconnecting => (ID_CONNECT, "Connect"),
    };
    TrayActions {
        status,
        action_id,
        action_text,
        show_disconnect: idle && block.in_force(),
        under_way,
    }
}

/// The tray icon's tooltip: the app's name and the menu's status line.
fn tray_tooltip(acts: &TrayActions) -> String {
    format!("Hole: {}", acts.status)
}

/// Which escape items from a fail-closed cover the menu should render — both
/// are independent and may apply at once. Both release every cover;
/// `disconnect` leaves Lockdown on, `unblock` turns it off. Both are shown when both apply.
/// A user must never be unable to release a cover, so the menu favours more escapes over fewer, never fewer
/// for the sake of a tidier menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EscapeItems {
    disconnect: bool,
    unblock: bool,
}

/// Resolve which escape items to show. The two conditions are independent.
/// `unblock` follows what may block, whatever the connection does. While a connect or a disconnect is under way under
/// Lockdown that is more than the last report says: a connect installs the block before it ends, and one of this app's
/// own keeps its one client busy, so no Status reports the block.
fn escape_items(block: HostBlock, under_way: bool, lockdown_enabled: bool, offers_disconnect: bool) -> EscapeItems {
    EscapeItems {
        disconnect: offers_disconnect,
        unblock: block.in_force() || (under_way && lockdown_enabled),
    }
}

/// A menu item that acts on the connection or the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionItem {
    id: &'static str,
    text: &'static str,
    enabled: bool,
}

/// The primary action, then the escapes on offer, in menu order.
fn connection_items(
    acts: &TrayActions,
    transition: Option<bool>,
    lockdown_enabled: bool,
    block: HostBlock,
) -> Vec<ConnectionItem> {
    let escapes = escape_items(block, acts.under_way, lockdown_enabled, acts.show_disconnect);
    let mut items = vec![ConnectionItem {
        id: acts.action_id,
        text: acts.action_text,
        enabled: transition.is_none(),
    }];
    if escapes.disconnect {
        items.push(ConnectionItem {
            id: ID_DISCONNECT,
            text: "Disconnect (lifts the block)",
            enabled: transition.is_none(),
        });
    }
    if escapes.unblock {
        items.push(ConnectionItem {
            id: ID_UNBLOCK,
            text: UNBLOCK_ITEM_LABEL,
            // The way out of a connect or disconnect that hangs.
            enabled: true,
        });
    }
    items
}

/// An update menu item's id. The two kinds carry the version their label shows, so a click acts on
/// what the person was shown, not on the update state at click time.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UpdateItemId {
    Install(ReleaseVersion),
    WhatsNew(ReleaseVersion),
}

impl UpdateItemId {
    const INSTALL_PREFIX: &'static str = "install_update:";
    const WHATS_NEW_PREFIX: &'static str = "whats_new:";

    fn id(&self) -> String {
        match self {
            Self::Install(version) => format!("{}{version}", Self::INSTALL_PREFIX),
            Self::WhatsNew(version) => format!("{}{version}", Self::WHATS_NEW_PREFIX),
        }
    }

    /// `None` for an id that is not an update item's.
    fn parse(id: &str) -> Option<Self> {
        if let Some(version) = id.strip_prefix(Self::INSTALL_PREFIX) {
            return ReleaseVersion::parse(version).ok().map(Self::Install);
        }
        let version = id.strip_prefix(Self::WHATS_NEW_PREFIX)?;
        ReleaseVersion::parse(version).ok().map(Self::WhatsNew)
    }
}

/// An update-related menu item: the id its click arrives under, and its label.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpdateItem {
    id: String,
    label: String,
}

/// The update-related menu items, `None` where an item is absent. Only a version number is taken from
/// the update state: text from the withdrawal list never sizes a menu item.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpdateItems {
    /// Present while the running version is withdrawn.
    withdrawn: Option<UpdateItem>,
    install: Option<UpdateItem>,
    /// Present with `install`, directly under it, when the offer has a release page to open.
    whats_new: Option<UpdateItem>,
}

fn update_items(update: &hole::update::UpdateCheck) -> UpdateItems {
    UpdateItems {
        withdrawn: update.running_withdrawn.as_ref().map(|w| UpdateItem {
            id: ID_VERSION_WITHDRAWN.to_string(),
            label: format!("Version {} Was Withdrawn...", w.version),
        }),
        install: update.offer.as_ref().map(|o| UpdateItem {
            id: UpdateItemId::Install(o.version()).id(),
            label: format!("Install Update (v{})", o.version()),
        }),
        whats_new: update
            .offer
            .as_ref()
            .filter(|o| o.html_url.is_some())
            .map(|o| UpdateItem {
                id: UpdateItemId::WhatsNew(o.version()).id(),
                label: format!("What's New in v{}...", o.version()),
            }),
    }
}

/// What a "What's New" click opens: the page of the version its label showed, if that version is
/// still the stored offer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WhatsNewTarget {
    Page(String),
    /// The shown version is no longer the stored offer.
    NotOffered,
    /// The shown version is the stored offer, and it has no release page.
    NoPage,
}

fn whats_new_target(shown: &ReleaseVersion, stored: &hole::update::UpdateCheck) -> WhatsNewTarget {
    match &stored.offer {
        Some(offer) if offer.version() == *shown => match &offer.html_url {
            Some(page) => WhatsNewTarget::Page(page.clone()),
            None => WhatsNewTarget::NoPage,
        },
        _ => WhatsNewTarget::NotOffered,
    }
}

/// Build the tray menu, including an "Install Update" item when `update` carries an offer, and the icon's tooltip.
///
/// `bridge` is the bridge's actual state (from the `ProxyStateCell`,
/// never persisted config); `transition` is an in-flight
/// connect/disconnect target, rendered as Connecting…/Disconnecting…
/// with the action item disabled. `lockdown_enabled`/`cover` render
/// the standing kill-switch toggle.
fn build_tray_menu(
    app: &AppHandle,
    update: &hole::update::UpdateCheck,
    bridge: BridgeState,
    transition: Option<bool>,
    lockdown_enabled: bool,
    cover: CoverReport,
    block: HostBlock,
) -> Result<(tauri::menu::Menu<tauri::Wry>, String), tauri::Error> {
    // The action item carries the intent its label displays: a click dispatches
    // on the item ID, with no state read at click time.
    let acts = tray_actions(bridge, transition, block);

    let status = MenuItem::with_id(app, ID_STATUS, acts.status, false, None::<&str>)?;
    let connection = connection_items(&acts, transition, lockdown_enabled, block)
        .into_iter()
        .map(|item| MenuItem::with_id(app, item.id, item.text, item.enabled, None::<&str>))
        .collect::<Result<Vec<_>, _>>()?;
    let autostart = CheckMenuItem::with_id(app, ID_AUTOSTART, "Start at Login", true, false, None::<&str>)?;
    // Checked tracks intent; the warning label covers the enabled-but-inactive
    // state since a checkmark alone can't signal "armed but not engaged".
    let lockdown = CheckMenuItem::with_id(
        app,
        ID_LOCKDOWN,
        lockdown_menu_label(lockdown_enabled, cover.standing),
        true,
        lockdown_enabled,
        None::<&str>,
    )?;
    let settings = MenuItem::with_id(app, ID_SETTINGS, "Dashboard...", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let exit = MenuItem::with_id(app, ID_EXIT, "Exit", true, None::<&str>)?;
    let labels = update_items(update);
    let update_menu_item = |item: Option<UpdateItem>| -> Result<Option<MenuItem<tauri::Wry>>, tauri::Error> {
        item.map(|item| MenuItem::with_id(app, item.id, item.label, true, None::<&str>))
            .transpose()
    };
    let withdrawn_item = update_menu_item(labels.withdrawn)?;
    let install_item = update_menu_item(labels.install)?;
    let whats_new_item = update_menu_item(labels.whats_new)?;

    let mut items: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = vec![&status];
    items.extend(connection.iter().map(|i| i as &dyn tauri::menu::IsMenuItem<tauri::Wry>));
    items.extend([
        &sep1 as &dyn tauri::menu::IsMenuItem<tauri::Wry>,
        &autostart,
        &lockdown,
        &settings,
        &sep2,
    ]);
    let update_group: Vec<&MenuItem<tauri::Wry>> = [&withdrawn_item, &install_item, &whats_new_item]
        .into_iter()
        .flatten()
        .collect();
    if !update_group.is_empty() {
        items.extend(
            update_group
                .into_iter()
                .map(|i| i as &dyn tauri::menu::IsMenuItem<tauri::Wry>),
        );
        items.push(&sep3);
    }
    items.push(&exit);
    Ok((tauri::menu::Menu::with_items(app, &items)?, tray_tooltip(&acts)))
}

/// Sync the autostart checkbox from the OS autostart registration. Status
/// and connect/disconnect text are baked into the menu at build time.
///
/// Must run on the main thread: the menu-item setters dispatch to the main
/// thread and block when called from anywhere else, so a caller holding a
/// lock here can deadlock the app.
fn sync_autostart_state(app: &AppHandle, menu: &tauri::menu::Menu<tauri::Wry>) {
    if let Some(item) = menu.get(ID_AUTOSTART) {
        if let Some(check) = item.as_check_menuitem() {
            use tauri_plugin_autostart::ManagerExt;
            let is_enabled = match app.autolaunch().is_enabled() {
                Ok(enabled) => enabled,
                Err(e) => {
                    // Unreadable state renders as unchecked; detail to gui.log.
                    warn!(
                        error = &e as &dyn std::error::Error,
                        "failed to check autostart state during menu sync"
                    );
                    false
                }
            };
            if let Err(e) = check.set_checked(is_enabled) {
                warn!(
                    error = &e as &dyn std::error::Error,
                    "failed to sync autostart checkmark"
                );
            }
        }
    }
}

/// Create and register the system tray icon with its menu.
///
/// Renders from the `ProxyStateCell` (false until the first Status lands),
/// never from persisted config, so a relaunch cannot show "Connected" over no
/// tunnel; the status reconciler's immediate first tick corrects the
/// bridge-survived-a-GUI-crash case.
pub fn create_tray(app: &tauri::App) -> Result<TrayIcon, tauri::Error> {
    let snap = app.state::<AppState>().proxy_snapshot();
    let (menu, tooltip) = build_tray_menu(
        app.handle(),
        &hole::update::UpdateCheck::default(),
        snap.bridge,
        None,
        snap.lockdown_enabled,
        snap.cover,
        snap.block(),
    )?;
    let icon = tray_icons::tray_image(snap.running().into());

    #[allow(unused_mut)]
    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .tooltip(tooltip)
        .icon(icon)
        .show_menu_on_left_click(false)
        .on_menu_event(handle_tray_event)
        .on_tray_icon_event(handle_tray_icon_event);

    #[cfg(target_os = "macos")]
    {
        builder = builder.icon_as_template(true);
    }

    let tray = builder.build(app)?;

    sync_autostart_state(app.handle(), &menu);

    Ok(tray)
}

// Proxy state management ==============================================================================================

/// Rebuild the tray menu and icon to sync with the actual proxy state.
///
/// Preserves the "Install Update" item if an update is available.
///
/// The whole rebuild (state reads included) is dispatched to the main
/// thread: worker-thread callers would otherwise read state on one
/// thread and commit the menu later via a queued `set_menu`, letting a
/// stale menu overwrite a newer one. The icon is committed inside the same
/// ordered closure for the same reason: a worker-thread read paired with a
/// queued `set_icon` can commit a stale icon.
/// `run_on_main_thread` executes inline when already on the main thread.
pub fn rebuild_tray_menu(app: &AppHandle) {
    let handle = app.clone();
    let dispatched = app.run_on_main_thread(move || {
        let Some(tray) = handle.tray_by_id("main") else {
            warn!("tray not found, skipping menu rebuild");
            return;
        };
        let update_state = handle.state::<hole::update::UpdateState>();
        let update = update_state.rx.borrow().clone();
        let snap = handle.state::<AppState>().proxy_snapshot();
        let transition = handle.state::<TransitionSlot>().target();
        match build_tray_menu(
            &handle,
            &update,
            snap.bridge,
            transition,
            snap.lockdown_enabled,
            snap.cover,
            snap.block(),
        ) {
            Ok((menu, tooltip)) => {
                sync_autostart_state(&handle, &menu);
                if let Err(e) = tray.set_tooltip(Some(tooltip)) {
                    warn!(error = &e as &dyn std::error::Error, "failed to set tray tooltip");
                }
                // Sanctioned `set_menu` site: the one ordered commit point
                // (clippy.toml bans it everywhere else).
                #[allow(clippy::disallowed_methods)]
                if let Err(e) = tray.set_menu(Some(menu)) {
                    warn!(error = &e as &dyn std::error::Error, "failed to set tray menu");
                }
            }
            Err(e) => warn!(error = &e as &dyn std::error::Error, "failed to rebuild tray menu"),
        }
        // `true` mirrors the build-time `icon_as_template(true)`; on
        // non-macOS this falls back to plain `set_icon`.
        if let Err(e) = tray.set_icon_with_as_template(Some(tray_icons::tray_image(snap.running().into())), true) {
            warn!(error = &e as &dyn std::error::Error, "failed to set tray icon");
        }
    });
    if let Err(e) = dispatched {
        warn!(
            error = &e as &dyn std::error::Error,
            "failed to dispatch tray menu rebuild"
        );
    }
}

/// RAII transition marker: registers the target so the tray renders
/// Connecting…/Disconnecting… (action item disabled), and a concurrent
/// opposite toggle is rejected instead of queuing a contradictory
/// Start/Stop behind the bridge lock (a user's cancel must not be
/// overtaken by a queued second Start).
struct TransitionGuard {
    app: AppHandle,
}

impl TransitionGuard {
    fn begin(app: &AppHandle, target: bool) -> Option<Self> {
        if !app.state::<TransitionSlot>().try_begin(target) {
            return None;
        }
        let guard = Self { app: app.clone() };
        rebuild_tray_menu(&guard.app);
        Some(guard)
    }
}

impl Drop for TransitionGuard {
    fn drop(&mut self) {
        self.app.state::<TransitionSlot>().end();
        rebuild_tray_menu(&self.app);
    }
}

/// Sends the Start `asked`, once the settings changes before it are over: the bridge connects to what its settings say.
async fn send_start(link: &BridgeLink, asked: &mut Asked) -> StartDecision {
    tokio::select! {
        biased;
        () = asked.withdrawn() => return StartDecision::Outcome(ToggleOutcome::Cancelled),
        () = asked.earlier_changes_over() => {}
    }
    outcome_for_start_response(&link.send_asked(asked).await)
}

/// The outcome of an elevated run. This app's pooled channel saw none of it, so `settle` commits what the bridge
/// answered. Each failure is told as what it was: only a run that the person declined was cancelled.
async fn settle_elevated_run<R>(
    link: &BridgeLink,
    run: ElevationResult<R>,
    settle: impl AsyncFnOnce(R) -> Result<ToggleOutcome, String>,
) -> Result<ToggleOutcome, ToggleFailure> {
    let state_seq = link.cell().snapshot().seq;
    let outcome = match run {
        ElevationResult::Answered(reply) => settle(reply).await,
        ElevationResult::Failed(failure) => {
            error!(?failure, "the bridge gave the elevated helper no answer");
            Err(send_failed_text(failure.detail))
        }
        ElevationResult::Silent => Err(crate::elevation::SILENT_MESSAGE.into()),
        ElevationResult::Cancelled => Err("Elevation was cancelled.".into()),
        ElevationResult::Withdrawn => Ok(ToggleOutcome::Cancelled),
        ElevationResult::GrantFailed => Err(crate::elevation::GRANT_FAILED_MESSAGE.into()),
        ElevationResult::LaunchFailure => Err(crate::elevation::LAUNCH_FAILURE_MESSAGE.into()),
    };
    outcome.map_err(|message| ToggleFailure { message, state_seq })
}

async fn settle_elevated_start(link: &BridgeLink, reply: StartReply) -> Result<ToggleOutcome, String> {
    match reply {
        StartReply::Started => Ok(settle_elevated_success(link, false).await),
        StartReply::Error(error) => {
            let outcome = outcome_for_start_error(&error);
            if outcome.is_ok() {
                let _ = link.send(PlainRequest::Status).await;
            }
            outcome
        }
        StartReply::Concurrent => Err(CONCURRENT_START_MESSAGE.into()),
    }
}

async fn settle_elevated_stop(link: &BridgeLink, reply: StopReply) -> Result<ToggleOutcome, String> {
    match reply {
        StopReply::Stopped => Ok(settle_elevated_success(link, true).await),
        StopReply::Error(error) => {
            let outcome = outcome_for_stop_error(&error);
            let answer = BridgeResponse::StopFailed(error);
            link.stop_answered_to_elevated_run(answer).await;
            outcome
        }
    }
}

/// On success, elevation bypassed the pooled bridge channel. A Disconnect is committed from the helper's success, as
/// this app's own Ack would be, because the Status after it may be refused. A tracked Status then refreshes the
/// snapshot, and the returned outcome is read from that snapshot.
async fn settle_elevated_success(link: &BridgeLink, is_stop: bool) -> ToggleOutcome {
    if is_stop {
        link.stop_answered_to_elevated_run(BridgeResponse::Ack).await;
    }
    let _ = link.send(PlainRequest::Status).await;
    if link.cell().snapshot().running() {
        ToggleOutcome::Running
    } else {
        ToggleOutcome::Stopped
    }
}

/// Whether a connect attempt may surface UI that demands a decision: the
/// bridge-install prompt, the UAC/elevation prompt, an error modal.
/// `Forbidden` fails passively, with no install prompt, UAC or modal; the
/// resulting state is whatever the bridge reports (see [`connect_silently`]).
/// Its one caller is the blocked-state
/// Retry ([`connect_silently`]); the blocked state is not reachable today
/// (bindreams/hole#1270).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Prompts {
    Allowed,
    Forbidden,
}

/// What a click asks of the connection.
#[derive(Debug)]
pub enum Toggle {
    Connect(Asked),
    Disconnect,
}

/// Interactive connect/disconnect entry — the tray menu items and the
/// `start_proxy`/`stop_proxy` commands. Delegates with prompts allowed.
pub async fn set_proxy_enabled(app: &AppHandle, toggle: Toggle) -> Result<ToggleOutcome, ToggleFailure> {
    set_proxy_enabled_inner(app, toggle, Prompts::Allowed).await
}

/// The blocked-state Retry entry (`ID_BLOCKED_RETRY`): a reattempt the tray
/// fires on a click, deliberately without a prompt. Connect-only by
/// construction.
///
/// The retry is not covered: no wire signal makes an IPC-driven start covered
/// (`handle_start` always uses `Coverage::Uncovered`), so a failed retry fails
/// open, like any other manual connect attempted while blocked
/// (`proxy_manager.rs`'s documented "uncovered start while blocked" behaviour).
async fn connect_silently(app: &AppHandle, asked: Asked) -> Result<ToggleOutcome, ToggleFailure> {
    set_proxy_enabled_inner(app, Toggle::Connect(asked), Prompts::Forbidden).await
}

/// Set the proxy to the given enabled state. Returns a `ToggleOutcome`
/// describing whether the proxy ended up Running, Running with nothing
/// recorded (Unrecorded, only for a Connect), Stopped, Stopped with
/// something left (Incomplete, only for a Disconnect), or the Start was
/// Cancelled, by a Cancel or by an Unblock (only for a Connect).
///
/// There is no optimistic state flip and no revert: the bridge exchange
/// itself commits the observed truth to the `ProxyStateCell` (inside the
/// client lock), and the state-sync watcher repaints the tray and notifies
/// the webview. On failure, one follow-up Status commits
/// reality — a failed Disconnect cannot re-assert "Connected"
/// over a stopped tunnel. Used by the tray menu items and the
/// `start_proxy`/`stop_proxy` commands.
///
/// `prompts` is consulted only on the enable path's two prompt sites (the
/// bridge-install gate and the elevation fallback): `Allowed` shows the UI;
/// `Forbidden` suppresses both and fails passively. The disconnect path is
/// always interactive.
async fn set_proxy_enabled_inner(
    app: &AppHandle,
    toggle: Toggle,
    prompts: Prompts,
) -> Result<ToggleOutcome, ToggleFailure> {
    let state = app.state::<AppState>();
    let fail = |message: &str| Err(ToggleFailure::now(&state.link, message));

    // Bridge install gate: when the GUI owns the bridge lifecycle and the
    // production service is missing or disabled, prompt BEFORE anything else.
    // An externally-supervised bridge (HOLE_BRIDGE_SOCKET, dev) skips this
    // entirely — it is already reachable on its own socket.
    let enable = matches!(toggle, Toggle::Connect(_));
    if let Toggle::Connect(asked) = &toggle {
        let supervised = state.bridge_is_externally_supervised();
        let gate = || install_gate_for(supervised, crate::setup::bridge_install_status);
        match gate() {
            InstallGate::Proceed => {}
            InstallGate::Prompt(prompt) => match prompts {
                Prompts::Allowed => {
                    let install = |offer, prompt| crate::setup::prompt_bridge_install(app.clone(), offer, prompt);
                    match state.questions.offer_install(asked.ticket(), gate, install).await {
                        Ok(()) => {}
                        Err(InstallStop::Withdrawn) => return Ok(ToggleOutcome::Cancelled),
                        Err(InstallStop::NotInstalled(prompt)) => return fail(prompt.declined_error()),
                        Err(InstallStop::ChangeInProgress) => return fail(CHANGE_IN_PROGRESS_ERROR),
                    }
                }
                // A no-prompt connect must not throw an admin install wizard.
                Prompts::Forbidden => return fail(prompt.unattended_error()),
            },
            InstallGate::ChangeInProgress => return fail(CHANGE_IN_PROGRESS_ERROR),
        }
    }

    let Some(_transition) = TransitionGuard::begin(app, enable) else {
        return fail("Another connect or disconnect is already in progress.");
    };

    carry_out(
        &state.link,
        toggle,
        state.bridge_is_externally_supervised(),
        prompts,
        async |start: ElevatedStart<'_>| prompt_elevation(app, start).await,
        async |stop| prompt_elevation(app, stop).await,
    )
    .await
}

/// The part of [`set_proxy_enabled_inner`] that its transition is held over. `elevate_start` and `elevate_stop` ask an
/// administrator to send the request.
async fn carry_out(
    link: &BridgeLink,
    toggle: Toggle,
    externally_supervised: bool,
    prompts: Prompts,
    elevate_start: impl AsyncFnOnce(ElevatedStart<'_>) -> ElevationResult<StartReply>,
    elevate_stop: impl AsyncFnOnce(ElevatedStop) -> ElevationResult<StopReply>,
) -> Result<ToggleOutcome, ToggleFailure> {
    let result: Result<ToggleOutcome, ToggleFailure> = if let Toggle::Connect(mut asked) = toggle {
        let decision = send_start(link, &mut asked).await;
        // Another connection may have shown more since the answer to a Start was recorded.
        let failure = |message, asked: &Asked| {
            let now = ToggleFailure::now(link, message);
            ToggleFailure {
                state_seq: asked.answered_at().unwrap_or(now.state_seq),
                ..now
            }
        };
        match decision {
            StartDecision::Outcome(outcome) => {
                info!(?outcome, "proxy start settled");
                Ok(outcome)
            }
            StartDecision::NeedsElevation => {
                match decide_elevation(externally_supervised, prompts, false) {
                    ElevationDecision::Elevate => {
                        let run = elevate_start(ElevatedStart(&asked)).await;
                        settle_elevated_run(link, run, async |reply| settle_elevated_start(link, reply).await).await
                    }
                    // Externally-supervised bridge, or a no-prompt Retry
                    // (`connect_silently`): no UAC; fail into Disconnected.
                    ElevationDecision::Decline(msg) => {
                        debug!("proxy start needs elevation but declining: {msg}");
                        Err(failure(msg, &asked))
                    }
                }
            }
            StartDecision::Fail(msg) => {
                error!("proxy start failed: {msg}");
                Err(failure(msg, &asked))
            }
        }
    } else {
        let response = link.send(PlainRequest::Stop).await;
        match outcome_for_stop_response(&response) {
            StartDecision::Outcome(outcome) => {
                info!(?outcome, "proxy stop settled");
                Ok(outcome)
            }
            StartDecision::NeedsElevation => match decide_elevation(externally_supervised, prompts, true) {
                ElevationDecision::Elevate => {
                    let run = elevate_stop(ElevatedStop).await;
                    settle_elevated_run(link, run, async |reply| settle_elevated_stop(link, reply).await).await
                }
                ElevationDecision::Decline(msg) => Err(ToggleFailure::now(link, msg)),
            },
            StartDecision::Fail(msg) => {
                error!("proxy stop failed: {msg}");
                Err(ToggleFailure::now(link, msg))
            }
        }
    };

    // One linearized Status commits truth: a failed exchange may have committed nothing (a Stop that did not run to
    // its end) or a pessimistic false, and what a Disconnect left may be a block.
    if matches!(result, Err(_) | Ok(ToggleOutcome::Incomplete(_))) {
        let _ = link.send(PlainRequest::Status).await;
    }

    result
}

// Tray event handler ==================================================================================================

/// Handle clicks on the tray icon itself (not menu items).
///
/// Left-click opens the dashboard. Right-click is left to the platform default,
/// which opens the context menu (we set `show_menu_on_left_click(false)` so
/// left-click does not also open the menu).
fn handle_tray_icon_event(tray: &TrayIcon, event: TrayIconEvent) {
    if let TrayIconEvent::Click {
        button: MouseButton::Left,
        button_state: MouseButtonState::Up,
        ..
    } = event
    {
        open_settings_window(tray.app_handle());
    }
}

/// Handle events from the tray menu.
///
/// Separated from `handle_window_menu_event` because Tauri v2 dispatches menu events globally
/// to all registered `on_menu_event` handlers. Without the split, clicking a tray item would
/// also invoke the window's handler (and vice versa), causing actions to fire twice.
fn handle_tray_event(app: &AppHandle, event: MenuEvent) {
    let id = event.id().as_ref();
    if let Some(item) = UpdateItemId::parse(id) {
        handle_update_item_click(app, item);
        return;
    }
    match id {
        // The clicked item's ID carries the user's intent — the intent the
        // displayed label offered, not a flip of any state read now.
        id @ (ID_CONNECT | ID_DISCONNECT) => {
            let enable = id == ID_CONNECT;
            info!(enable, "tray: connect/disconnect clicked");
            let toggle = if enable {
                Toggle::Connect(app.state::<AppState>().link.asks().ask(Ask::Connect))
            } else {
                Toggle::Disconnect
            };
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let handle = app_handle.clone();
                let show = move |title: &'static str, msg: String| {
                    // blocking_show would park a core async worker here;
                    // use the blocking pool.
                    tauri::async_runtime::spawn_blocking(move || {
                        use tauri_plugin_dialog::DialogExt;
                        app_handle.dialog().message(msg).title(title).blocking_show();
                    });
                };
                match set_proxy_enabled(&handle, toggle).await {
                    Ok(ToggleOutcome::Running) | Ok(ToggleOutcome::Stopped) => { /* watcher repaints */ }
                    Ok(ToggleOutcome::Incomplete(msg)) => show("Disconnected", msg),
                    Ok(ToggleOutcome::Unrecorded(msg)) => show("Connected", msg),
                    Ok(ToggleOutcome::Cancelled) => {
                        info!("tray: the start was withdrawn by an Unblock");
                    }
                    Err(failure) => show("Error", failure.message),
                }
            });
        }
        ID_BLOCKED_RETRY => {
            info!("tray: retry clicked from the blocked state");
            let asked = app.state::<AppState>().link.asks().ask(Ask::Connect);
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                // See `connect_silently`'s doc for how a failed retry ends.
                match connect_silently(&app_handle, asked).await {
                    Ok(outcome) => info!(?outcome, "blocked-state retry settled"),
                    Err(failure) => info!(reason = %failure.message, "blocked-state retry did not connect"),
                }
            });
        }
        ID_AUTOSTART => {
            info!("tray: autostart toggled");
            use tauri_plugin_autostart::ManagerExt;
            let result = crate::autostart::toggle(&*app.autolaunch());
            // muda flipped the checkmark before this handler ran; rebuilding
            // re-syncs it from the real autostart state — required on failure,
            // and on success too when the menu was stale.
            rebuild_tray_menu(app);
            match result {
                Ok(enabled) => info!("autostart {}", if enabled { "enabled" } else { "disabled" }),
                Err(e) => {
                    // Full detail (may embed the executable path) goes to
                    // gui.log; the dialog gets the PII-free summary.
                    error!(error = &e as &dyn std::error::Error, "autostart toggle failed");
                    let message = e.user_message();
                    let app_handle = app.clone();
                    // spawn_blocking: blocking_show must not run on the main
                    // thread and would park a core async worker if spawned.
                    tauri::async_runtime::spawn_blocking(move || {
                        use tauri_plugin_dialog::DialogExt;
                        app_handle.dialog().message(message).title("Error").blocking_show();
                    });
                }
            }
        }
        ID_SETTINGS => {
            info!("tray: opening settings");
            open_settings_window(app);
        }
        ID_EXIT => {
            info!("tray: exit requested");
            crate::exit::begin(app);
        }
        ID_VERSION_WITHDRAWN => {
            let withdrawal = app
                .state::<hole::update::UpdateState>()
                .rx
                .borrow()
                .running_withdrawn
                .clone();
            match withdrawal {
                Some(withdrawal) => {
                    let app_handle = app.clone();
                    tauri::async_runtime::spawn(show_withdrawn_dialog(app_handle, withdrawal));
                }
                None => warn!("version withdrawn clicked but no withdrawal available"),
            }
        }
        ID_UNBLOCK => {
            info!("tray: unblock clicked");
            let asked = app.state::<AppState>().link.asks().ask_unblock();
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<AppState>();
                let bound = tokio::time::sleep(UNBLOCK_ANSWER_BOUND);
                unblock_telling(&state.link, asked, bound, |text, told| {
                    show_message(&app_handle, "Unblock Network", text, told)
                })
                .await;
                rebuild_tray_menu(&app_handle);
                // Last, because it waits for a request that hangs. It shows what the Unblock left.
                let _ = state.bridge_send(PlainRequest::Status).await;
                rebuild_tray_menu(&app_handle);
            });
        }
        ID_LOCKDOWN => {
            // muda flipped the checkmark before this handler ran. The desired
            // intent is the inverse of the snapshot we rendered from. The
            // bridge is the authority (last-writer-wins); its answer commits the
            // new intent, and the Status after it the rest.
            let desired = !app.state::<AppState>().proxy_snapshot().lockdown_enabled;
            info!(desired, "tray: lockdown toggled");
            let ask = if desired { Ask::LockdownOn } else { Ask::LockdownOff };
            let asked = app.state::<AppState>().link.asks().ask(ask);
            // Takes the flipped checkmark back until the bridge has answered, which can wait for an Unblock.
            rebuild_tray_menu(app);
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<AppState>();
                change_lockdown(
                    &state.link,
                    asked,
                    || rebuild_tray_menu(&app_handle),
                    |text, told| show_message(&app_handle, "Lockdown", text, told),
                )
                .await;
            });
        }
        _ => {}
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn handle_uninstall_helper(app: AppHandle) {
    use crate::setup::SetupError;
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

    let asker = app.clone();
    let question = move || {
        let confirmed = asker
            .dialog()
            .message("This will stop and remove the Hole bridge service.\n\nContinue?")
            .title("Uninstall Helper")
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Uninstall".into(),
                "Cancel".into(),
            ))
            .blocking_show();
        confirmed.then(|| -> Result<_, SetupError> {
            crate::setup::start_elevated(&crate::setup::bridge_binary_path()?, &["bridge", "uninstall"])
        })
    };
    let uninstall = async |started| match started {
        Some(started) => Some(crate::setup::wait_elevated(started, crate::setup::ElevatedChild::wait).await),
        None => None,
    };
    let offer = app.state::<AppState>().questions.offer_uninstall().await;
    let Ok(Some(uninstalled)) = offer.show(question, uninstall).await else {
        return;
    };

    match uninstalled {
        Ok(()) => {
            app.dialog()
                .message("Bridge helper has been uninstalled.")
                .title("Uninstall Helper")
                .blocking_show();
        }
        Err(SetupError::Cancelled) => {
            info!("user cancelled uninstall elevation");
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "uninstall failed");
            app.dialog()
                .message(format!("Uninstall failed: {e}"))
                .title("Error")
                .blocking_show();
        }
    }
}

/// Read the bridge's lockdown intent fresh, failing closed to `false` (⇒ require
/// consent) on any unreadable reply.
async fn read_lockdown_fresh(app: &AppHandle) -> bool {
    let status = app.state::<AppState>().bridge_send(PlainRequest::Status).await;
    match crate::state::classify_lockdown(&status) {
        crate::state::LockdownRead::Known { enabled, .. } => enabled,
        crate::state::LockdownRead::WrongReply => {
            warn!("consent gate: Status returned an unexpected reply ({status:?}); treating lockdown as off");
            false
        }
        crate::state::LockdownRead::Unreadable => {
            warn!("consent gate: Status read failed ({status:?}); treating lockdown as off");
            false
        }
    }
}

/// Open `url` in the default browser. Callers pass only validated `https` URLs; anything else is a bug.
fn open_url(app: &AppHandle, url: &str) {
    use tauri_plugin_opener::OpenerExt;

    if !hole_common::withdrawals::is_https_url(url) {
        debug_assert!(false, "a URL that is not https reached the opener");
        warn!("refusing to open a URL that is not https");
        return;
    }

    if let Err(e) = app.opener().open_url(url, None::<&str>) {
        warn!(error = &e as &dyn std::error::Error, "failed to open a link");
    }
}

/// Show the withdrawal's reason, with a button that opens its link.
async fn show_withdrawn_dialog(app: AppHandle, withdrawal: hole::update::Withdrawal) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

    let dialog = app
        .dialog()
        .message(hole::update::withdrawn_dialog_body(&withdrawal))
        .title(hole::update::WITHDRAWN_DIALOG_TITLE)
        .buttons(MessageDialogButtons::OkCancelCustom("Details".into(), "Close".into()));
    let questions = &app.state::<AppState>().questions;
    ask_about_withdrawal(questions, || dialog.blocking_show(), || open_url(&app, &withdrawal.url)).await;
}

/// Asks with `ask` whether the person wants to read more, and then does `open`, after the question's turn.
async fn ask_about_withdrawal(questions: &Questions, ask: impl FnOnce() -> bool + Send + 'static, open: impl FnOnce()) {
    if let Ok(true) = questions.turn().await.show(ask).await {
        open();
    }
}

/// A click on an update menu item, acting on the version its label showed.
fn handle_update_item_click(app: &AppHandle, item: UpdateItemId) {
    match item {
        UpdateItemId::Install(shown) => {
            info!(version = %shown, "tray: install update requested");
            let asked = app.state::<AppState>().link.asks().ask_update();
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                install_update(&app_handle, asked, &shown, None).await;
            });
        }
        UpdateItemId::WhatsNew(shown) => {
            let stored = app.state::<hole::update::UpdateState>().rx.borrow().clone();
            let (title, body) = match whats_new_target(&shown, &stored) {
                WhatsNewTarget::Page(page) => return open_url(app, &page),
                WhatsNewTarget::NotOffered => (
                    hole::update::STALE_OFFER_DIALOG_TITLE,
                    hole::update::stale_offer_dialog_body(&shown, &stored),
                ),
                WhatsNewTarget::NoPage => {
                    warn!(version = %shown, "what's new clicked but the offer has no release page");
                    ("What's New", format!("There is no release page for version {shown}."))
                }
            };
            let app_handle = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                use tauri_plugin_dialog::DialogExt;
                app_handle.dialog().message(body).title(title).blocking_show();
            });
        }
    }
}

const UPDATE_BROKE_OFF: &str = "Hole could not finish the update. See gui.log for details.";

/// Why an update did not get as far as the bridge.
enum UpdateStop {
    /// The person chose not to install it.
    Declined,
    /// The person is to be told.
    Told { title: &'static str, text: String },
}

impl UpdateStop {
    fn error(text: impl Into<String>) -> Self {
        Self::Told {
            title: "Update Error",
            text: text.into(),
        }
    }
}

/// Check again, after the last wait on the person, and return the offer when it is still `shown`, the
/// version they were shown.
async fn still_offered(app: &AppHandle, shown: &ReleaseVersion) -> Result<hole::update::UpdateInfo, UpdateStop> {
    let result = app
        .state::<hole::update::UpdateState>()
        .check_and_store(hole::update::check_for_update)
        .await;
    let stored = result.map_err(|e| {
        error!(error = &e as &dyn std::error::Error, "update re-check task panicked");
        UpdateStop::error(UPDATE_BROKE_OFF)
    })?;
    if stored.changed {
        rebuild_tray_menu(app);
    }
    let checked = stored.checked.map_err(|e| {
        error!(error = &e as &dyn std::error::Error, "update re-check failed");
        UpdateStop::error(format!("Failed to check for updates: {e}"))
    })?;

    match hole::update::recheck_offer(shown, checked) {
        hole::update::StaleOffer::Install(info) => Ok(info),
        hole::update::StaleOffer::Replaced { offered, now } => {
            info!(version = %offered, "the offered update is no longer offered; not installing");
            Err(UpdateStop::Told {
                title: hole::update::STALE_OFFER_DIALOG_TITLE,
                text: hole::update::stale_offer_dialog_body(&offered, &now),
            })
        }
    }
}

/// Install the update the person chose, `shown` to them as this version, and tell them if that fails. `consent` is what
/// a dialog already obtained; `None` asks here when Lockdown is off.
///
/// An Exit takes the update back until the bridge is asked to install it, and then waits for the bridge's answer. A
/// relaunch does not wait for the message: it comes only when an update went in after all.
async fn install_update(app: &AppHandle, asked: AskedUpdate, shown: &ReleaseVersion, consent: Option<bool>) {
    let link = &app.state::<AppState>().link;
    let Err(UpdateStop::Told { title, text }) =
        hand_over_update(link, asked, prepare_update(app, shown, consent)).await
    else {
        return;
    };
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        app.dialog().message(text).title(title).blocking_show();
    });
}

/// Ask the bridge to install the update that `prepare` makes ready. `prepare` ends with an Exit, so it must not block.
async fn hand_over_update(
    link: &BridgeLink,
    mut asked: AskedUpdate,
    prepare: impl std::future::Future<Output = Result<ReadyUpdate, UpdateStop>>,
) -> Result<(), UpdateStop> {
    let prepared = tokio::select! {
        biased;
        () = asked.withdrawn() => return Err(update_taken_back()),
        prepared = prepare => prepared,
    };
    let ended = match prepared {
        Ok(ReadyUpdate { request, download }) => {
            asked.let_out().map_err(|_withdrawn| update_taken_back())?;
            let answer = link.send(request).await;
            drop(download);
            update_outcome(answer)
        }
        Err(stop) => Err(stop),
    };
    let failed = match &ended {
        Ok(()) => None,
        Err(UpdateStop::Declined) => None,
        Err(UpdateStop::Told { title: _, text }) => Some(text.as_str()),
    };
    match asked.came_back(failed) {
        true => ended,
        false => ended.or(Err(UpdateStop::Declined)),
    }
}

fn update_taken_back() -> UpdateStop {
    info!("an exit took the update back");
    UpdateStop::Declined
}

/// What the bridge's answer to an update means for the person.
fn update_outcome(answer: Result<BridgeResponse, ClientError>) -> Result<(), UpdateStop> {
    match answer {
        Ok(BridgeResponse::Ack) => Ok(()),
        Ok(BridgeResponse::Error { message }) => {
            error!("bridge rejected update: {message}");
            Err(UpdateStop::error(format!("Update failed: {message}")))
        }
        Ok(other) => {
            error!("unexpected bridge response to update apply: {other:?}");
            Err(UpdateStop::error(UPDATE_BROKE_OFF))
        }
        Err(ClientError::ConsentRequired { message }) => {
            warn!("bridge 403 on update apply (lockdown raced off): {message}");
            Err(UpdateStop::error(hole::update::CONSENT_LOCKDOWN_RACED_OFF))
        }
        Err(ClientError::UpdateRefused(refusal)) => {
            error!(reason = %refusal, "the bridge refused the update");
            Err(UpdateStop::error(hole::update::update_refused_text(&refusal)))
        }
        Err(e) if e.may_still_arrive() => {
            error!(
                error = &e as &dyn std::error::Error,
                "the bridge gave no answer to the update: it is not known whether it is installed"
            );
            Err(UpdateStop::error(format!("Update failed: {e}")))
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "update apply failed");
            Err(UpdateStop::error(format!("Update failed: {e}")))
        }
    }
}

/// A verified update, for the bridge to install.
struct ReadyUpdate {
    request: PlainRequest,
    /// The folder of the downloaded file. Dropping it deletes both.
    download: tempfile::TempDir,
}

/// Download and verify the update that the person was shown as `shown`. With no `consent`, asks for it when Lockdown is
/// off, and checks again that the update is still offered once the person has answered.
///
/// Every step that blocks runs on a thread of its own, so this can be dropped at any time.
async fn prepare_update(
    app: &AppHandle,
    shown: &ReleaseVersion,
    precomputed_consent: Option<bool>,
) -> Result<ReadyUpdate, UpdateStop> {
    let info = still_offered(app, shown).await?;
    let download_dir = tempfile::TempDir::with_prefix(crate::orphan_sweep::UPDATE_PREFIX).map_err(|e| {
        error!(error = &e as &dyn std::error::Error, "failed to create temp dir");
        UpdateStop::error(UPDATE_BROKE_OFF)
    })?;
    let asset_name = info.asset.to_string();
    let dest = download_dir.path().join(&asset_name);

    let asset_url = info.asset_url.clone();
    let dest_for_download = dest.clone();
    update_step(
        "download",
        move || hole::update::download_asset(&asset_url, &dest_for_download),
        |e| format!("Download failed: {e}"),
    )
    .await?;

    // Fetch the manifest + signature once; they feed BOTH the local verify and
    // the bridge's offline re-verify (the bridge must not re-fetch).
    let sha256sums_url = info.sha256sums_url.clone();
    let sha256sums_minisig_url = info.sha256sums_minisig_url.clone();
    let (sha256sums, sha256sums_minisig) = update_step(
        "manifest fetch",
        move || hole::update::fetch_manifest(&sha256sums_url, &sha256sums_minisig_url),
        |e| format!("Update verification failed: {e}"),
    )
    .await?;

    // Verify integrity and authenticity locally before handing it to the bridge.
    let dest_for_verify = dest.clone();
    let name_for_verify = asset_name.clone();
    let sums_for_verify = sha256sums.clone();
    let minisig_for_verify = sha256sums_minisig.clone();
    update_step(
        "verification",
        move || {
            hole_common::verify::verify_payload_offline(
                &dest_for_verify,
                &name_for_verify,
                &sums_for_verify,
                &minisig_for_verify,
            )
        },
        |e| format!("Update verification failed: {e}"),
    )
    .await?;

    let consent = match precomputed_consent {
        Some(consent) => consent,
        None => match hole::update::tray_consent_decision(read_lockdown_fresh(app).await) {
            hole::update::TrayConsent::Proceed { consent } => consent,
            hole::update::TrayConsent::AskUser => {
                if !ask_update_consent(app).await? {
                    info!("user declined lockdown-off update consent");
                    return Err(UpdateStop::Declined);
                }
                still_offered(app, &info.version()).await?;
                true
            }
        },
    };

    // The privileged bridge owns the cutover (binary swap + service restart); the
    // GUI does not exit but self-heals onto the new image via version-lockstep relaunch.
    let request = hole::update::build_apply_update(
        dest,
        info.version().to_string(),
        sha256sums,
        sha256sums_minisig,
        asset_name,
        hole::update::app_dest_hint(),
        consent,
    );
    Ok(ReadyUpdate {
        request,
        download: download_dir,
    })
}

/// Run one blocking `step` of an update on a thread of its own. `text` words its failure for the person.
async fn update_step<T: Send + 'static, E: std::error::Error + Send + 'static>(
    name: &'static str,
    step: impl FnOnce() -> Result<T, E> + Send + 'static,
    text: impl FnOnce(&E) -> String,
) -> Result<T, UpdateStop> {
    match tokio::task::spawn_blocking(step).await {
        Ok(Ok(done)) => Ok(done),
        Ok(Err(e)) => {
            error!(
                error = &e as &dyn std::error::Error,
                step = name,
                "a step of the update failed"
            );
            Err(UpdateStop::error(text(&e)))
        }
        Err(e) => {
            error!(
                error = &e as &dyn std::error::Error,
                step = name,
                "a step of the update panicked"
            );
            Err(UpdateStop::error(UPDATE_BROKE_OFF))
        }
    }
}

/// Whether the person agrees to an update while Lockdown is off.
async fn ask_update_consent(app: &AppHandle) -> Result<bool, UpdateStop> {
    let asker = app.clone();
    let question = move || {
        use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
        asker
            .dialog()
            .message(hole::update::CONSENT_DIALOG_BODY)
            .title(hole::update::CONSENT_DIALOG_TITLE)
            .buttons(MessageDialogButtons::OkCancelCustom("Install".into(), "Cancel".into()))
            .blocking_show()
    };
    let turn = app.state::<AppState>().questions.turn().await;
    let answer = turn.show(question).await;
    answer.map_err(|Panicked| UpdateStop::error(UPDATE_BROKE_OFF))
}

/// Asks the person with `ask` whether to install an update. Answers the consent they give with that, or `None` if they
/// decline. `ask` is told whether Lockdown is on. The bridge checks the consent again, in case that changes meanwhile.
async fn offer_update(
    questions: &Questions,
    lockdown_enabled: impl std::future::Future<Output = bool>,
    ask: impl FnOnce(bool) -> bool + Send + 'static,
) -> Option<bool> {
    // Before the turn: it asks the bridge, behind a Connect that may be under way.
    let lockdown_enabled = lockdown_enabled.await;
    let answer = questions.turn().await.show(move || ask(lockdown_enabled)).await;
    let confirmed = answer.unwrap_or(false);
    confirmed.then(|| hole::update::check_update_consent(lockdown_enabled))
}

pub(crate) async fn handle_collect_logs(app: AppHandle) {
    use tauri_plugin_dialog::DialogExt;

    let zip_result = tokio::task::spawn_blocking(crate::log_collector::collect_logs_to_zip).await;

    let zip_path = match zip_result {
        Ok(Ok(path)) => path,
        Ok(Err(e)) => {
            app.dialog().message(e).title("Collect Logs").blocking_show();
            return;
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "collect logs task panicked");
            return;
        }
    };

    // Show a save dialog so the user can choose where to save
    let dest = app
        .dialog()
        .file()
        .set_file_name("hole-logs.zip")
        .add_filter("ZIP Archive", &["zip"])
        .blocking_save_file();

    if let Some(dest) = dest {
        if let Err(e) = std::fs::copy(&zip_path, dest.as_path().unwrap()) {
            app.dialog()
                .message(format!("Failed to save: {e}"))
                .title("Collect Logs")
                .blocking_show();
        }
    }

    // Clean up temp file
    let _ = std::fs::remove_file(&zip_path);
    if let Some(parent) = zip_path.parent() {
        let _ = std::fs::remove_dir(parent);
    }
}

pub(crate) async fn handle_check_for_updates(app: AppHandle) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

    let result = app
        .state::<hole::update::UpdateState>()
        .check_and_store(hole::update::check_for_update)
        .await;
    let stored = match result {
        Ok(stored) => stored,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "update check task panicked");
            return;
        }
    };
    // The tray shows what the latest check found, whoever ran it.
    if stored.changed {
        rebuild_tray_menu(&app);
    }

    match stored.checked {
        Ok(hole::update::UpdateCheck {
            offer: Some(info),
            running_withdrawn,
        }) => {
            let (asker, version) = (app.clone(), info.version().to_string());
            let ask = move |lockdown_enabled| {
                asker
                    .dialog()
                    .message(hole::update::check_update_dialog_body(
                        &version,
                        lockdown_enabled,
                        running_withdrawn.as_ref(),
                    ))
                    .title("Update Available")
                    .buttons(MessageDialogButtons::OkCancelCustom("Install".into(), "Later".into()))
                    .blocking_show()
            };
            let state = app.state::<AppState>();
            match offer_update(&state.questions, read_lockdown_fresh(&app), ask).await {
                Some(consent) => {
                    let asked = state.link.asks().ask_update();
                    install_update(&app, asked, &info.version(), Some(consent)).await;
                }
                None => info!("user declined the available update at the check dialog"),
            }
        }
        Ok(hole::update::UpdateCheck {
            offer: None,
            running_withdrawn,
        }) => {
            let dialog = hole::update::no_update_dialog(hole::version::VERSION, running_withdrawn.as_ref());
            app.dialog().message(dialog.body).title(dialog.title).blocking_show();
        }
        Err(e) => {
            app.dialog()
                .message(format!("Failed to check for updates: {e}"))
                .title("Update Error")
                .blocking_show();
        }
    }
}

/// Proof that the launch-time dashboard decision has been applied. The status
/// reconciler drives the self-heal probe, which reads live dashboard state, so
/// it must not run before the launch has had its say.
#[must_use]
pub struct LaunchWindowsSettled(());

/// Apply the launch-time dashboard decision.
pub fn apply_launch_window(app: &AppHandle, show_dashboard: bool) -> LaunchWindowsSettled {
    if show_dashboard {
        open_settings_window(app);
    }
    LaunchWindowsSettled(())
}

/// Reveal the dashboard if one is open, otherwise build a fresh one. Called
/// by the tray click, the tray "Dashboard…" item, the launch-time decision, and
/// the single-instance callback.
pub(crate) fn open_settings_window(app: &AppHandle) {
    let dashboard = app.state::<hole::dashboard::DashboardWindow>();
    if let Some(label) = dashboard.current_label() {
        if let Some(window) = app.get_webview_window(&label) {
            reveal(&window);
            #[cfg(target_os = "macos")]
            crate::platform::show_dock_icon(app);
            return;
        }
        // `current` named a window that no longer exists; build a fresh one.
        // `allocate` below overwrites the stale generation.
    }
    build_dashboard(app, &dashboard);
}

/// Bring an existing dashboard to the foreground. Best-effort: the window is
/// known to exist and these calls are cosmetic.
fn reveal(window: &tauri::WebviewWindow) {
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
}

/// Build a fresh dashboard window with a unique label and wire its close
/// handler.
fn build_dashboard(app: &AppHandle, dashboard: &hole::dashboard::DashboardWindow) {
    let (generation, label) = dashboard.allocate();

    let builder = WebviewWindowBuilder::new(app, &label, WebviewUrl::default())
        .title("Hole Dashboard")
        .inner_size(800.0, 600.0)
        .min_inner_size(800.0, 200.0)
        .max_inner_size(800.0, 4096.0)
        .resizable(true)
        .maximizable(false)
        // Devtools enabled unconditionally (incl. release) so users can
        // self-diagnose webview issues. F12 opens it on Windows; macOS via
        // Safari → Develop. Adds an "Inspect" context-menu item.
        .devtools(true)
        .on_page_load(|window, page| {
            if page.event() == tauri::webview::PageLoadEvent::Started {
                page_gone(&window);
            }
        });

    match builder.build() {
        Ok(window) => {
            // Stop tracking this generation on close; don't prevent the close,
            // so the webview is destroyed and freed. The generation tag stops a
            // late close from forgetting a newer dashboard.
            //
            // `remove_menu`: on Windows, muda keys its per-HWND menu install
            // by HWND and rejects a second `SetMenu` on one it already knows
            // (`Error::AlreadyInitialized`, swallowed by tauri) — without
            // this, a HWND recycled for the next dashboard would silently
            // get no menu bar at all. No-op on macOS (app-wide menu) and a
            // clean no-prior-menu no-op on the very first dashboard.
            let close_handle = app.clone();
            let close_window = window.clone();
            window.on_window_event(move |event| {
                if let tauri::WindowEvent::Destroyed = event {
                    page_gone(&close_window);
                }
                if let tauri::WindowEvent::CloseRequested { .. } = event {
                    close_handle
                        .state::<hole::dashboard::DashboardWindow>()
                        .forget(generation);
                    if let Err(e) = close_window.remove_menu() {
                        warn!(
                            error = &e as &dyn std::error::Error,
                            "failed to remove dashboard window menu on close"
                        );
                    }
                }
            });
            #[cfg(target_os = "macos")]
            crate::platform::show_dock_icon(app);
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "failed to open dashboard window");
            dashboard.forget(generation);
        }
    }
}

/// See [`Asks::page_gone`](crate::asked::Asks::page_gone).
fn page_gone(dashboard: &tauri::WebviewWindow) {
    let app = dashboard.app_handle();
    for (text, told) in app.state::<AppState>().link.asks().page_gone(dashboard.label()) {
        show_message(app, "Settings", text, told);
    }
}

// Tauri commands ======================================================================================================

/// Start the proxy. The caller transmits explicit intent — direction is
/// decided by the state the user SAW, never re-derived backend-side from
/// possibly-stale state; the bridge's idempotence ("already
/// running" → Running) absorbs a stale view instead of inverting the
/// user's intent. Returns a `ToggleOutcome`, whose cases the frontend
/// distinguishes in its connection state machine.
///
/// It sends what [`ask_connect`] recorded at the click, unless that was withdrawn since.
#[tauri::command]
pub async fn start_proxy(app: AppHandle, attempt_id: AttemptId) -> Result<ToggleOutcome, ToggleFailure> {
    match app.state::<AppState>().link.asks().claim(&attempt_id) {
        Some(asked) => set_proxy_enabled(&app, Toggle::Connect(asked)).await,
        None => {
            info!("the start was withdrawn before the dashboard sent it");
            Ok(ToggleOutcome::Cancelled)
        }
    }
}

/// Record a click on Connect, under the id that [`start_proxy`] and [`cancel_proxy`] then take. Not `async`: Tauri runs
/// the whole of an async command in a task of its own, and a later click could overtake that.
#[tauri::command]
pub fn ask_connect(window: tauri::WebviewWindow, state: tauri::State<'_, AppState>, attempt_id: AttemptId) {
    state.link.asks().ask_in_window(attempt_id, window.label());
}

/// Stop the proxy. See [`start_proxy`].
#[tauri::command]
pub async fn stop_proxy(app: AppHandle) -> Result<ToggleOutcome, String> {
    set_proxy_enabled(&app, Toggle::Disconnect)
        .await
        .map_err(|failure| failure.message)
}

/// Withdraw the connect attempt of this id ([`BridgeLink::cancel`]).
#[tauri::command]
pub async fn cancel_proxy(state: tauri::State<'_, AppState>, attempt_id: AttemptId) -> Result<(), String> {
    match state.link.cancel(attempt_id).await {
        Ok(BridgeResponse::Ack) => Ok(()),
        Ok(other) => {
            warn!("unexpected response to Cancel: {other:?}");
            Err("Unexpected response from bridge".into())
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "failed to send cancel");
            Err(format!("Failed to cancel: {e}"))
        }
    }
}

// Autostart (OS login-item) ===========================================================================================

/// Read whether the GUI is registered to start at OS login. The OS registration
/// (Windows Run key / macOS LaunchAgent) is the single source of truth; the
/// dashboard renders this live rather than from config.
#[tauri::command]
pub fn get_autostart(app: AppHandle) -> Result<bool, String> {
    use tauri_plugin_autostart::ManagerExt;
    crate::autostart::is_enabled(&*app.autolaunch()).map_err(|e| {
        // Full detail (may embed the executable path) → gui.log; the dashboard
        // toast gets only the PII-free summary.
        error!(error = &e as &dyn std::error::Error, "autostart state read failed");
        e.user_message().to_string()
    })
}

/// Register or unregister GUI start-at-login through the same `crate::autostart`
/// seam this tray uses, then re-sync the tray checkmark from the new OS state.
/// Returns the live OS state.
#[tauri::command]
pub fn set_autostart(app: AppHandle, enabled: bool) -> Result<bool, String> {
    use tauri_plugin_autostart::ManagerExt;
    let manager = app.autolaunch();
    crate::autostart::set(&*manager, enabled).map_err(|e| {
        error!(error = &e as &dyn std::error::Error, "autostart set failed");
        e.user_message().to_string()
    })?;
    // A successful flip must re-derive the tray checkmark from live OS state, or
    // the two surfaces disagree (the inverse of the bug). rebuild_tray_menu
    // marshals onto the main thread itself.
    rebuild_tray_menu(&app);
    // Report live OS state, not the intent — the OS is the single source of truth.
    // A successful set establishes `enabled` (enable()/disable()'s post-condition),
    // so a failed read-back falls back to it rather than lying.
    Ok(crate::autostart::is_enabled(&*manager).unwrap_or_else(|e| {
        warn!(
            error = &e as &dyn std::error::Error,
            "autostart read-back after set failed"
        );
        enabled
    }))
}

// Proxy state sync ====================================================================================================

/// Forward every committed proxy-state change to the tray and the
/// webview. Single sequential consumer of the `ProxyStateCell` watch
/// channel, so emit order equals commit order; the rebuild re-reads the
/// cell inside its main-thread closure, so the last queued rebuild always
/// renders the newest state.
pub fn spawn_proxy_state_sync(app: &AppHandle) {
    use tauri::Emitter;
    let app = app.clone();
    let mut rx = app.state::<AppState>().subscribe_proxy_state();
    tauri::async_runtime::spawn(async move {
        loop {
            if rx.changed().await.is_err() {
                return; // cell dropped — app teardown
            }
            // `watch` coalesces to the latest snapshot. A death (running=false,
            // error=sentinel) loses its error before this wakes only if a later
            // commit overwrites it AND flips running back to true — which comes
            // solely from a Start (slow, user/startup I/O; there is no
            // auto-reconnect on death), so it cannot land in the wake window. A
            // coalesced lockdown-only re-commit keeps running=false and the
            // sticky error, so the death still reaches the webview.
            // clone: ProxySnapshot owns a String, so it is not Copy.
            let snap = rx.borrow_and_update().clone();
            rebuild_tray_menu(&app);
            if let Err(e) = app.emit("proxy-state-changed", snap) {
                warn!(
                    error = &e as &dyn std::error::Error,
                    "failed to emit proxy-state-changed"
                );
            }
        }
    });
}

/// Keep the GUI's view of the bridge honest when the dashboard is closed
/// (no webview poll): an external stop, a bridge crash, or `hole proxy
/// stop` must reach the tray.
///
/// Paced re-check (testing.md class 3): the bridge's state changes with no
/// event reaching this process, so every tick re-reads it. No code waits on
/// this loop (`BridgeLink::send` commits synchronously). The immediate first
/// tick doubles as the startup reconcile.
///
/// Startup auto-connect is not this loop's concern: it is the bridge's own
/// decision, applied at each bridge boot. Each tick only shows what the bridge has: its status, and its settings when
/// another app or account changed them.
pub fn spawn_status_reconciler(app: &AppHandle, _settled: LaunchWindowsSettled) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let state = app.state::<AppState>();
            crate::state::poll_status(&state.link, &state.settings).await;
        }
    });
}

#[cfg(test)]
#[path = "tray_tests.rs"]
mod tray_tests;
