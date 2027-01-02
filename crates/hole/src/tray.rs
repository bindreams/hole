// System tray icon and menu.

use crate::asked::{Ask, Asked, AskedDisconnect, AskedUnblock, AskedUpdate, Message, OpenDisconnect, SendEnd};
use crate::bridge_client::ClientError;
use crate::bridge_state::BridgeState;
use crate::elevation::report::{StartReply, StopReply, UnblockReply};
use crate::elevation::{prompt_elevation, ElevatedStart, ElevatedStop, ElevatedUnblock, ElevationResult};
use crate::lockdown_setting::LockdownSetting;
use crate::questions::{InstallStop, Panicked, Questions};
use crate::setup::{InstallGate, CHANGE_IN_PROGRESS_ERROR};
use crate::state::{
    AppState, BridgeLink, CoverReport, EscapeItems, ExchangeStart, HostBlock, OwnChange, ProxySnapshot,
};
use crate::toggle::{ToggleOutcome, ToggleResult};
use hole::tray_icons;
use hole_common::protocol::{BridgeResponse, ConnectionState, Leftover, PlainRequest, StartError, StopError};
use hole_common::version::ReleaseVersion;
use tauri::ipc::Channel;
use tauri::menu::{CheckMenuItem, MenuEvent, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use tracing::{debug, error, info, warn};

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
fn outcome_for_start_error(e: &StartError) -> ToggleResult {
    match e {
        StartError::Cancelled => Ok(ToggleOutcome::Cancelled),
        StartError::AlreadyRunning => Ok(ToggleOutcome::Running),
        StartError::Reconnecting => Err(hole_common::protocol::RECONNECTING_MESSAGE.to_string()),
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
fn outcome_for_stop_error(e: &StopError) -> ToggleResult {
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
            outcome_for_start_error(&e.error).map_or_else(StartDecision::Fail, StartDecision::Outcome)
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
/// A click on it turns Lockdown on.
const ID_LOCKDOWN_ON: &str = "lockdown_on";
/// A click on it turns Lockdown off.
const ID_LOCKDOWN_OFF: &str = "lockdown_off";
/// It cannot be clicked.
const ID_LOCKDOWN_UNKNOWN: &str = "lockdown_unknown";
const ID_BLOCKED_RETRY: &str = "blocked_retry";
const ID_UNBLOCK: &str = "unblock";

const UNBLOCK_ITEM_LABEL: &str = "Unblock Network (disconnects, turns Lockdown off)";

/// What the person is told of the answer to a change of Lockdown: `None` where there is nothing to say.
///
/// A 5xx from the bridge (e.g. turning the switch off failed to release a cover) is an `Ok(BridgeResponse::Error)`, not
/// an `Err`. It must be shown: the host may still be blocked.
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
        // What the person wanted last is an Unblock, or an Exit that tells of it itself.
        Err(ClientError::WithdrawnUnsent) => {
            info!("tray: the change of Lockdown was taken back before it was sent");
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

/// Why an Unblock has not, or not yet, lifted the block.
#[derive(Debug, PartialEq, Eq)]
enum UnblockProblem {
    /// No answer within [`ANSWER_BOUND`](crate::state::ANSWER_BOUND). It may still come.
    NoAnswerYet,
    /// The bridge could not be reached, or its answer could not be used.
    Unreachable,
    /// The bridge refuses this account, and no answer has come through an administrator, as `why` says. `is_news`: see
    /// [`is_news_after_the_advice`](Self::is_news_after_the_advice).
    NotElevated { why: String, is_news: bool },
    /// The bridge's own words for what it could not do.
    Failed(String),
}

impl UnblockProblem {
    fn message(&self) -> String {
        match self {
            Self::NoAnswerYet => unblock_advice("Hole has not answered, so the network may still be blocked."),
            Self::Unreachable => {
                unblock_advice("Hole's background service could not be reached, so the network may still be blocked.")
            }
            Self::NotElevated { why, .. } => unblock_advice(&format!("{why}\n\nThe network may still be blocked.")),
            Self::Failed(message) => message.clone(),
        }
    }

    /// Whether the person is told of it even when they have been told that [no answer](Self::NoAnswerYet) had come.
    fn is_news_after_the_advice(&self) -> bool {
        match self {
            Self::NoAnswerYet => false,
            Self::Unreachable => false,
            Self::NotElevated { is_news, .. } => *is_news,
            Self::Failed(_) => true,
        }
    }
}

/// `what` happened, and what the person can do when the bridge does not lift the block.
///
/// The steps are the same in every state of the bridge service, which can change while the message is read. Their order
/// matters: a restart during a change of the service can leave it disabled. A restart also closes the message, and the
/// app started then may offer no Unblock Network.
fn unblock_advice(what: &str) -> String {
    let by_hand = crate::platform::unlock_by_hand();
    format!(
        "{what}\n\n\
         1. If an uninstall, a repair or an update of Hole is in progress, let it finish. Then choose Unblock Network \
         again.\n\
         2. If none is in progress, or it does not finish, write down the commands of step 3, because a restart closes \
         this message. Then restart the computer and choose Unblock Network again.\n\
         3. If you still have no internet after that, or you cannot restart, run these as \
         an administrator. {by_hand}"
    )
}

/// Send an Unblock and `tell` the person what they need to know of it, which is that no answer has come if `bound` ends
/// first. An account that the bridge refuses has an administrator asked by `elevate`, and how long the person takes
/// over that prompt does not count. Returns once the answer has come, however late. `tell` holds the [`Message`] until
/// the person has closed it.
async fn unblock_telling<F: std::future::Future<Output = ()>>(
    link: &BridgeLink,
    asked: AskedUnblock,
    externally_supervised: bool,
    bound: impl Fn() -> F,
    elevate: impl AsyncFnOnce(ElevatedUnblock<'_>) -> ElevationResult<UnblockReply>,
    tell: impl Fn(String, Message),
) {
    let Some(request) = asked.request() else {
        info!("tray: unblock was clicked as the app went");
        return;
    };
    let advised = std::sync::atomic::AtomicBool::new(false);
    let advise = async || {
        if advised.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        bound().await;
        warn!("tray: unblock has no answer yet");
        tell(UnblockProblem::NoAnswerYet.message(), asked.unanswered());
        advised.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    let outcome = match crate::state::tell_while_unanswered(link.unblock(&request), advise()).await {
        Err(ClientError::PermissionDenied) => match decide_elevation(externally_supervised, Prompts::Allowed, true) {
            ElevationDecision::Elevate => {
                let began = link.begin_elevated_run();
                let helper_runs = tokio::sync::Notify::new();
                let unblock = ElevatedUnblock {
                    request: &request,
                    helper_runs: &helper_runs,
                };
                let advise = async {
                    helper_runs.notified().await;
                    advise().await;
                };
                settle_elevated_unblock(
                    link,
                    began,
                    crate::state::tell_while_unanswered(elevate(unblock), advise).await,
                )
            }
            ElevationDecision::Decline(why) => Err(UnblockProblem::NotElevated { why, is_news: true }),
        },
        answer => unblock_outcome(&answer),
    };
    let Err(problem) = outcome else {
        return;
    };
    // No await from here on: an Exit begun during one would quit the app before the person is told.
    let failed = asked.failed();
    // That Hole did not exit after all is news too.
    if !advised.into_inner() || problem.is_news_after_the_advice() || failed.ends_exit() {
        tell(problem.message(), failed);
    }
}

/// The outcome of an Unblock that an elevated run has sent, as [`settle_elevated_run`] has that of the others.
fn settle_elevated_unblock(
    link: &BridgeLink,
    began: ExchangeStart,
    run: ElevationResult<UnblockReply>,
) -> Result<(), UnblockProblem> {
    match reply_of_elevated_run(link, began, run) {
        Ok(reply) => {
            link.unblock_answered_to_elevated_run(reply.clone().into_response());
            unblock_outcome(&Ok(reply.into_response()))
        }
        Err(NoReply::Failed { why, is_news }) => Err(UnblockProblem::NotElevated { why, is_news }),
        Err(NoReply::TakenBack) => unreachable!("nothing takes an Unblock back"),
    }
}

/// Send a change of Lockdown, and `tell` the person if it failed. `repaint` shows in the tray what is known by then.
async fn change_lockdown(link: &BridgeLink, mut asked: Asked, repaint: impl Fn(), tell: impl FnOnce(String, Message)) {
    let response = link.send_asked(&mut asked).await;
    let failure = lockdown_dialog_message(&response).map(|message| (message, asked.failed()));
    drop(asked);
    repaint();
    if let Some((message, failed)) = failure {
        tell(message, failed);
    }
    let _ = link.send(PlainRequest::Status).await;
    repaint();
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

/// The Lockdown item of the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LockdownItem {
    /// What a click asks for.
    id: &'static str,
    text: &'static str,
    ticked: bool,
    clickable: bool,
}

/// The Lockdown item from the intent and the measured
/// standing cover. `enabled && standing == Absent` is a warning state, never
/// silent green. Every non-`Absent` reading — including
/// `Indeterminate`/`Unreachable`, an uncertain probe — renders as engaged: an
/// uncertain probe must never resolve toward "nothing is blocking".
///
/// A click asks for the opposite of what is shown, so a setting that nobody told of cannot be clicked.
fn lockdown_item(enabled: Option<bool>, cover: Option<CoverReport>) -> LockdownItem {
    let is_absent = cover.is_some_and(|cover| !cover.standing.is_present());
    let (id, text, ticked, clickable) = match enabled {
        None => (ID_LOCKDOWN_UNKNOWN, "Lockdown: Unknown", false, false),
        Some(false) => (ID_LOCKDOWN_ON, "Lockdown", false, true),
        Some(true) if is_absent => (ID_LOCKDOWN_OFF, "Lockdown: On (warning: not engaged)", true, true),
        Some(true) => (ID_LOCKDOWN_OFF, "Lockdown: On", true, true),
    };
    LockdownItem {
        id,
        text,
        ticked,
        clickable,
    }
}

/// The status line + primary action a tray menu should render, from the observed
/// state. Pure so `tray_tests` cover the blocked-state UX without Tauri. `block`
/// applies only while nothing runs and nothing is under way.
#[derive(Debug)]
struct TrayActions {
    status: &'static str,
    action_id: &'static str,
    action_text: &'static str,
    /// Offer Disconnect beside a primary action that connects: nothing runs and it lifts the block, the bridge fell
    /// silent while it disconnected, or a connection [may still run](ProxySnapshot::may_still_run).
    show_disconnect: bool,
    /// A connect or a disconnect is under way: this app's own, or one that the bridge tells of.
    under_way: bool,
}

fn tray_actions(bridge: BridgeState, own: Option<OwnChange>, block: HostBlock, may_still_run: bool) -> TrayActions {
    let connection = own.map_or(bridge.connection(), OwnChange::connection);
    let under_way = connection.is_under_way();
    let idle = !under_way && !connection.is_connected();
    if block == HostBlock::ConnectFailed && idle {
        return TrayActions {
            status: match bridge.is_named_over_a_failed_connect() {
                true => bridge.status_text(),
                false => "Blocked — connect failed",
            },
            action_id: ID_BLOCKED_RETRY,
            action_text: "Retry",
            show_disconnect: true,
            under_way,
        };
    }
    let status = match own {
        Some(OwnChange::Connecting) => "Connecting...",
        Some(OwnChange::Disconnecting) => "Disconnecting...",
        None => bridge.status_text(),
    };
    let (action_id, action_text) = match connection {
        ConnectionState::Stopped => (ID_CONNECT, "Connect"),
        // A Disconnect ends a connect that is under way.
        ConnectionState::Connecting => (ID_DISCONNECT, "Disconnect"),
        ConnectionState::Reconnecting => (ID_DISCONNECT, "Disconnect"),
        ConnectionState::Connected => (ID_DISCONNECT, "Disconnect"),
        // A Connect waits for the disconnect that is under way.
        ConnectionState::Disconnecting => (ID_CONNECT, "Connect"),
    };
    TrayActions {
        status,
        action_id,
        action_text,
        show_disconnect: (idle && block.escapes().disconnect)
            || (own.is_none() && bridge.fell_silent_while_disconnecting())
            || may_still_run,
        under_way,
    }
}

/// The tray icon's tooltip: the app's name and the menu's status line.
fn tray_tooltip(acts: &TrayActions) -> String {
    format!("Hole: {}", acts.status)
}

/// The items to show beside the primary action: Disconnect where `offers_disconnect`, and Unblock
/// [over a block](HostBlock::escapes), whatever the connection does. `unblock` is also offered while a connect or
/// disconnect is under way, whatever the last report or the published status says, unless Lockdown is known to be off: a
/// connect installs the block before it ends.
fn escape_items(block: HostBlock, under_way: bool, lockdown: LockdownSetting, offers_disconnect: bool) -> EscapeItems {
    EscapeItems {
        disconnect: offers_disconnect,
        unblock: block.escapes().unblock || (under_way && lockdown.may_bring_a_block(true)),
    }
}

/// A menu item that acts on the connection or the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionItem {
    id: &'static str,
    text: &'static str,
}

/// The primary action, then the escapes on offer, in menu order. Each can be used: what is under way gives way to it, or
/// it waits for that.
fn connection_items(acts: &TrayActions, lockdown: LockdownSetting, block: HostBlock) -> Vec<ConnectionItem> {
    let escapes = escape_items(block, acts.under_way, lockdown, acts.show_disconnect);
    let mut items = vec![ConnectionItem {
        id: acts.action_id,
        text: acts.action_text,
    }];
    if escapes.disconnect {
        items.push(ConnectionItem {
            id: ID_DISCONNECT,
            text: match block.escapes().disconnect {
                true => "Disconnect (lifts the block)",
                false => "Disconnect",
            },
        });
    }
    if escapes.unblock {
        items.push(ConnectionItem {
            id: ID_UNBLOCK,
            text: UNBLOCK_ITEM_LABEL,
        });
    }
    items
}

/// What the menu and the tooltip show of a snapshot.
#[derive(Debug)]
struct TrayView {
    acts: TrayActions,
    connection: Vec<ConnectionItem>,
    lockdown: LockdownItem,
}

impl TrayView {
    fn of(snap: &ProxySnapshot) -> Self {
        let block = snap.block();
        let acts = tray_actions(snap.bridge, snap.own_change(), block, snap.may_still_run());
        Self {
            connection: connection_items(&acts, snap.lockdown, block),
            lockdown: lockdown_item(snap.lockdown.shown(), snap.current_cover()),
            acts,
        }
    }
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
/// `snap` is from the `ProxyStateCell`, never persisted config.
fn build_tray_menu(
    app: &AppHandle,
    update: &hole::update::UpdateCheck,
    snap: &ProxySnapshot,
) -> Result<(tauri::menu::Menu<tauri::Wry>, String), tauri::Error> {
    // The action item carries the intent its label displays: a click dispatches
    // on the item ID, with no state read at click time.
    let TrayView {
        acts,
        connection,
        lockdown: item,
    } = TrayView::of(snap);

    let status = MenuItem::with_id(app, ID_STATUS, acts.status, false, None::<&str>)?;
    let connection = connection
        .into_iter()
        .map(|item| MenuItem::with_id(app, item.id, item.text, true, None::<&str>))
        .collect::<Result<Vec<_>, _>>()?;
    let autostart = CheckMenuItem::with_id(app, ID_AUTOSTART, "Start at Login", true, false, None::<&str>)?;
    let lockdown = CheckMenuItem::with_id(app, item.id, item.text, item.clickable, item.ticked, None::<&str>)?;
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
    let (menu, tooltip) = build_tray_menu(app.handle(), &hole::update::UpdateCheck::default(), &snap)?;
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
        match build_tray_menu(&handle, &update, &snap) {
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

/// Why an elevated run of Hole brought no reply of the bridge.
enum NoReply {
    /// The request was taken back.
    TakenBack,
    Failed {
        /// What the person is told.
        why: String,
        /// Whether it says more than that no answer has come.
        is_news: bool,
    },
}

/// The bridge's reply that an elevated `run` brought, or why there is none: each failure is told as what it was. `began`:
/// see [`BridgeLink::begin_elevated_run`]. The caller commits the reply, since this app's own connections saw none of it.
fn reply_of_elevated_run<R>(link: &BridgeLink, began: ExchangeStart, run: ElevationResult<R>) -> Result<R, NoReply> {
    let (why, is_news) = match run {
        ElevationResult::Answered { reply, superseded } => {
            link.supersede(began, superseded);
            return Ok(reply);
        }
        ElevationResult::Withdrawn => return Err(NoReply::TakenBack),
        ElevationResult::Failed(failure) => {
            error!(?failure, "the bridge gave the elevated helper no answer");
            (send_failed_text(failure.detail), false)
        }
        ElevationResult::Silent => (crate::elevation::SILENT_MESSAGE.into(), false),
        ElevationResult::Cancelled => ("Elevation was cancelled.".into(), true),
        ElevationResult::GrantFailed => (crate::elevation::GRANT_FAILED_MESSAGE.into(), true),
        ElevationResult::LaunchFailure => (crate::elevation::LAUNCH_FAILURE_MESSAGE.into(), true),
    };
    Err(NoReply::Failed { why, is_news })
}

/// The outcome of the elevated run of a Connect or a Disconnect. `settle` commits the reply. See
/// [`reply_of_elevated_run`].
fn settle_elevated_run<R>(
    link: &BridgeLink,
    began: ExchangeStart,
    run: ElevationResult<R>,
    settle: impl FnOnce(R) -> ToggleResult,
) -> ToggleResult {
    match reply_of_elevated_run(link, began, run) {
        Ok(reply) => settle(reply),
        Err(NoReply::TakenBack) => Ok(ToggleOutcome::Cancelled),
        Err(NoReply::Failed { why, .. }) => Err(why),
    }
}

/// `began`: see [`BridgeLink::begin_elevated_run`]. `recheck`: see [`carry_out`].
fn settle_elevated_start(
    link: &BridgeLink,
    began: ExchangeStart,
    asked: &Asked,
    reply: StartReply,
    recheck: &impl Fn(),
) -> ToggleResult {
    let outcome = match &reply {
        StartReply::Started => Ok(ToggleOutcome::Running),
        StartReply::Error(failed) => outcome_for_start_error(&failed.error),
        StartReply::Concurrent => Err(CONCURRENT_START_MESSAGE.into()),
    };
    link.start_answered_to_elevated_run(began, asked, &reply.into_answer());
    if outcome.is_ok() {
        recheck();
    }
    outcome
}

fn settle_elevated_stop(link: &BridgeLink, reply: StopReply, recheck: &impl Fn()) -> ToggleResult {
    match reply {
        StopReply::Stopped => {
            link.stop_answered_to_elevated_run(BridgeResponse::Ack);
            recheck();
            Ok(ToggleOutcome::Stopped)
        }
        StopReply::Error(error) => {
            let outcome = outcome_for_stop_error(&error);
            let answer = BridgeResponse::StopFailed(error);
            link.stop_answered_to_elevated_run(answer);
            outcome
        }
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
    Disconnect(AskedDisconnect),
}

/// Interactive connect/disconnect entry — the tray menu items and the
/// `start_proxy`/`stop_proxy` commands. Delegates with prompts allowed.
pub async fn set_proxy_enabled(app: &AppHandle, toggle: Toggle) -> ToggleResult {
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
async fn connect_silently(app: &AppHandle, asked: Asked) -> ToggleResult {
    set_proxy_enabled_inner(app, Toggle::Connect(asked), Prompts::Forbidden).await
}

/// Set the proxy to the given enabled state. Returns a `ToggleOutcome`
/// describing whether the proxy ended up Running, Running with nothing
/// recorded (Unrecorded, only for a Connect), Stopped, Stopped with
/// something left (Incomplete, only for a Disconnect), or the Start was
/// Cancelled by what the person asked for next.
///
/// There is no optimistic state flip and no revert: the bridge exchange
/// itself commits the observed truth to the `ProxyStateCell`, and the state-sync watcher repaints the tray and notifies
/// the webview. On failure, a Status that nobody waits for commits
/// reality — a failed Disconnect cannot re-assert "Connected"
/// over a stopped tunnel. What is under way meanwhile is shown from the
/// registry of what the person asked for ([`OwnChange`]). Used by the tray menu items and the
/// `start_proxy`/`stop_proxy` commands.
///
/// `prompts` is consulted only on the enable path's two prompt sites (the
/// bridge-install gate and the elevation fallback): `Allowed` shows the UI;
/// `Forbidden` suppresses both and fails passively. The disconnect path is
/// always interactive.
async fn set_proxy_enabled_inner(app: &AppHandle, toggle: Toggle, prompts: Prompts) -> ToggleResult {
    let state = app.state::<AppState>();
    let externally_supervised = state.bridge_is_externally_supervised();
    let errand = match toggle {
        Toggle::Connect(asked) => {
            // When the GUI owns the bridge lifecycle and the production service is missing or disabled, prompt BEFORE
            // anything else. An externally-supervised bridge (HOLE_BRIDGE_SOCKET, dev) skips this entirely — it is
            // already reachable on its own socket.
            let gate = || install_gate_for(externally_supervised, crate::setup::bridge_install_status);
            let stop = match gate() {
                InstallGate::Proceed => None,
                InstallGate::Prompt(prompt) => match prompts {
                    Prompts::Allowed => {
                        let install = |offer, prompt| crate::setup::prompt_bridge_install(app.clone(), offer, prompt);
                        match state.questions.offer_install(asked.ticket(), gate, install).await {
                            Ok(()) => None,
                            Err(InstallStop::Withdrawn) => return Ok(ToggleOutcome::Cancelled),
                            Err(InstallStop::NotInstalled(prompt)) => Some(prompt.declined_error()),
                            Err(InstallStop::ChangeInProgress) => Some(CHANGE_IN_PROGRESS_ERROR),
                        }
                    }
                    // A no-prompt connect must not throw an admin install wizard.
                    Prompts::Forbidden => Some(prompt.unattended_error()),
                },
                InstallGate::ChangeInProgress => Some(CHANGE_IN_PROGRESS_ERROR),
            };
            if let Some(message) = stop {
                return Err(message.into());
            }
            Errand::Connect(asked)
        }
        Toggle::Disconnect(AskedDisconnect::Sent(open)) => Errand::Disconnect(open),
        Toggle::Disconnect(AskedDisconnect::Joined(joined)) => {
            return joined
                .ended()
                .await
                .unwrap_or_else(|| Err("Hole could not finish the disconnect. See gui.log for details.".into()));
        }
        Toggle::Disconnect(AskedDisconnect::NotTaken) => return Ok(ToggleOutcome::Cancelled),
    };
    carry_out(
        &state.link,
        errand,
        externally_supervised,
        prompts,
        async |start: ElevatedStart<'_>| prompt_elevation(app, start).await,
        async |stop: ElevatedStop<'_>| prompt_elevation(app, stop).await,
        || {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = app.state::<AppState>().bridge_send(PlainRequest::Status).await;
            });
        },
    )
    .await
}

/// What is left to do of a [`Toggle`] once the service is there.
#[derive(Debug)]
enum Errand {
    Connect(Asked),
    Disconnect(OpenDisconnect),
}

/// Sends the request of `errand` to the bridge, to its end. `elevate_start` and `elevate_stop` ask an administrator to
/// send it.
///
/// `recheck` asks the bridge for a Status without waiting for it. It is called where this link did not see all that the
/// bridge did: a failed exchange may have committed nothing (a Stop that did not run to its end) or a pessimistic false, a
/// Disconnect may have left something, and the answer to an elevated run says nothing of the block. The person is told
/// first, since the bridge may never answer.
async fn carry_out(
    link: &BridgeLink,
    errand: Errand,
    externally_supervised: bool,
    prompts: Prompts,
    elevate_start: impl AsyncFnOnce(ElevatedStart<'_>) -> ElevationResult<StartReply>,
    elevate_stop: impl AsyncFnOnce(ElevatedStop<'_>) -> ElevationResult<StopReply>,
    recheck: impl Fn(),
) -> ToggleResult {
    let result = match errand {
        Errand::Connect(mut asked) => {
            carry_out_connect(
                link,
                &mut asked,
                externally_supervised,
                prompts,
                elevate_start,
                &recheck,
            )
            .await
        }
        Errand::Disconnect(open) => {
            let result =
                carry_out_disconnect(link, &open, externally_supervised, prompts, elevate_stop, &recheck).await;
            open.end(&result);
            result
        }
    };
    if matches!(result, Err(_) | Ok(ToggleOutcome::Incomplete(_))) {
        recheck();
    }
    result
}

async fn carry_out_connect(
    link: &BridgeLink,
    asked: &mut Asked,
    externally_supervised: bool,
    prompts: Prompts,
    elevate: impl AsyncFnOnce(ElevatedStart<'_>) -> ElevationResult<StartReply>,
    recheck: &impl Fn(),
) -> ToggleResult {
    let outcome = match outcome_for_start_response(&link.send_asked(asked).await) {
        StartDecision::Outcome(outcome) => {
            info!(?outcome, "proxy start settled");
            Ok(outcome)
        }
        StartDecision::NeedsElevation => match decide_elevation(externally_supervised, prompts, false) {
            ElevationDecision::Elevate => {
                let began = link.begin_elevated_run();
                let run = elevate(ElevatedStart(asked)).await;
                settle_elevated_run(link, began, run, |reply| {
                    settle_elevated_start(link, began, asked, reply, recheck)
                })
            }
            // Externally-supervised bridge, or a no-prompt Retry
            // (`connect_silently`): no UAC; fail into Disconnected.
            ElevationDecision::Decline(msg) => {
                debug!("proxy start needs elevation but declining: {msg}");
                Err(msg)
            }
        },
        StartDecision::Fail(msg) => {
            error!("proxy start failed: {msg}");
            Err(msg)
        }
    };
    let outcome = match outcome? {
        // The Disconnect ends it.
        ToggleOutcome::Running | ToggleOutcome::Unrecorded(_) if asked.is_disconnected() => ToggleOutcome::Cancelled,
        outcome => outcome,
    };
    asked.settle();
    Ok(outcome)
}

async fn carry_out_disconnect(
    link: &BridgeLink,
    open: &OpenDisconnect,
    externally_supervised: bool,
    prompts: Prompts,
    elevate: impl AsyncFnOnce(ElevatedStop<'_>) -> ElevationResult<StopReply>,
    recheck: &impl Fn(),
) -> ToggleResult {
    let answer = link.stop(open.let_out()).await;
    if open.is_done_after(&answer) {
        info!("the disconnect has ended what it was for, without the bridge");
        return Ok(ToggleOutcome::Cancelled);
    }
    match outcome_for_stop_response(&answer) {
        StartDecision::Outcome(outcome) => {
            info!(?outcome, "proxy stop settled");
            Ok(outcome)
        }
        StartDecision::NeedsElevation => match decide_elevation(externally_supervised, prompts, true) {
            ElevationDecision::Elevate => {
                let began = link.begin_elevated_run();
                let run = elevate(ElevatedStop(open)).await;
                settle_elevated_run(link, began, run, |reply| settle_elevated_stop(link, reply, recheck))
            }
            ElevationDecision::Decline(msg) => Err(msg),
        },
        StartDecision::Fail(msg) => {
            error!("proxy stop failed: {msg}");
            Err(msg)
        }
    }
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
            let state = app.state::<AppState>();
            let asks = state.link.asks();
            let toggle = if enable {
                Toggle::Connect(asks.ask(Ask::Connect))
            } else {
                Toggle::Disconnect(asks.ask_disconnect())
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
                        info!("tray: it was withdrawn by what was clicked after it, or as the app went");
                    }
                    Err(message) => show("Error", message),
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
                    Err(reason) => info!(%reason, "blocked-state retry did not connect"),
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
                unblock_telling(
                    &state.link,
                    asked,
                    state.bridge_is_externally_supervised(),
                    || tokio::time::sleep(crate::state::ANSWER_BOUND),
                    async |unblock: ElevatedUnblock<'_>| prompt_elevation(&app_handle, unblock).await,
                    |text, told| show_message(&app_handle, "Unblock Network", text, told),
                )
                .await;
                rebuild_tray_menu(&app_handle);
                // It shows what the Unblock left.
                let _ = state.bridge_send(PlainRequest::Status).await;
                rebuild_tray_menu(&app_handle);
            });
        }
        id @ (ID_LOCKDOWN_ON | ID_LOCKDOWN_OFF) => {
            // The bridge is the authority (last-writer-wins); its answer commits
            // the new intent, and the Status after it the rest.
            let ask = match id == ID_LOCKDOWN_ON {
                true => Ask::LockdownOn,
                false => Ask::LockdownOff,
            };
            info!(?ask, "tray: lockdown toggled");
            let asked = app.state::<AppState>().link.asks().ask(ask);
            // muda flipped the checkmark before this handler ran. Takes it back until the bridge has answered, which can wait for an Unblock.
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

/// Ask the bridge now whether it expects a standing cover.
async fn read_standing_cover_expected(link: &BridgeLink) -> bool {
    crate::state::standing_cover_expected(&link.send(PlainRequest::Status).await)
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
/// a dialog already obtained; `None` asks here unless the bridge expects a standing cover.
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
        Err(e) if SendEnd::of_error(&e) == SendEnd::MayStillArrive => {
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
        None => {
            let expected = read_standing_cover_expected(&app.state::<AppState>().link).await;
            match hole::update::tray_consent_decision(expected) {
                hole::update::TrayConsent::Proceed { consent } => consent,
                hole::update::TrayConsent::AskUser => {
                    if !ask_update_consent(app).await? {
                        info!("user declined consent to an update with no standing cover expected");
                        return Err(UpdateStop::Declined);
                    }
                    still_offered(app, &info.version()).await?;
                    true
                }
            }
        }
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

/// Whether the person agrees to an update with no standing cover expected.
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
/// decline. `ask` is told whether the bridge expects a standing cover. The bridge checks the consent again, in case that
/// changes meanwhile.
async fn offer_update(
    questions: &Questions,
    standing_cover_expected: impl std::future::Future<Output = bool>,
    ask: impl FnOnce(bool) -> bool + Send + 'static,
) -> Option<bool> {
    // Before the turn: it asks the bridge.
    let expected = standing_cover_expected.await;
    let answer = questions.turn().await.show(move || ask(expected)).await;
    let confirmed = answer.unwrap_or(false);
    confirmed.then(|| hole::update::check_update_consent(expected))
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
            let ask = move |standing_cover_expected| {
                asker
                    .dialog()
                    .message(hole::update::check_update_dialog_body(
                        &version,
                        standing_cover_expected,
                        running_withdrawn.as_ref(),
                    ))
                    .title("Update Available")
                    .buttons(MessageDialogButtons::OkCancelCustom("Install".into(), "Later".into()))
                    .blocking_show()
            };
            let state = app.state::<AppState>();
            match offer_update(&state.questions, read_standing_cover_expected(&state.link), ask).await {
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

/// A click on Connect in the dashboard. Answers what the app shows from the click on. `done` gets what the person is to be
/// told once the connect has ended, or `None`.
///
/// Not `async`: Tauri runs the whole of an async command in a task of its own, and a later click could overtake that.
#[tauri::command]
pub fn start_proxy(app: AppHandle, state: tauri::State<'_, AppState>, done: Channel<Option<String>>) -> ProxySnapshot {
    toggle_for_page(&app, Toggle::Connect(state.link.asks().ask(Ask::Connect)), done);
    state.proxy_snapshot()
}

/// A click on Disconnect in the dashboard, as [`start_proxy`] is one on Connect.
#[tauri::command]
pub fn stop_proxy(app: AppHandle, state: tauri::State<'_, AppState>, done: Channel<Option<String>>) -> ProxySnapshot {
    toggle_for_page(&app, Toggle::Disconnect(state.link.asks().ask_disconnect()), done);
    state.proxy_snapshot()
}

fn toggle_for_page(app: &AppHandle, toggle: Toggle, done: Channel<Option<String>>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let text = told_in_page(set_proxy_enabled(&app, toggle).await);
        if let Err(e) = done.send(text) {
            debug!(
                error = &e as &dyn std::error::Error,
                "the dashboard is gone before its click was carried out"
            );
        }
    });
}

/// What the person is told besides what the dashboard shows.
fn told_in_page(result: ToggleResult) -> Option<String> {
    match result {
        Ok(ToggleOutcome::Running) => None,
        Ok(ToggleOutcome::Stopped) => None,
        Ok(ToggleOutcome::Cancelled) => None,
        Ok(ToggleOutcome::Incomplete(text)) => Some(text),
        Ok(ToggleOutcome::Unrecorded(text)) => Some(text),
        Err(text) => Some(text),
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
            // `watch` coalesces to the latest snapshot, which keeps a breakdown until the next connection.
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
/// decision, applied at each bridge boot. Each tick only shows what the bridge has: its status, and, in a task of their
/// own, its settings when another app or account changed them.
pub fn spawn_status_reconciler(app: &AppHandle, _settled: LaunchWindowsSettled) {
    let follower = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = follower.state::<AppState>();
        match state.settings.follow(&state.link).await {}
    });
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let state = app.state::<AppState>();
            let bound = || tokio::time::sleep(crate::state::ANSWER_BOUND);
            crate::state::poll_status(&state.link, &state.settings, bound).await;
        }
    });
}

#[cfg(test)]
#[path = "tray_tests.rs"]
mod tray_tests;
