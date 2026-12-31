// System tray icon and menu.

use crate::bridge_client::ClientError;
use crate::bridge_state::BridgeState;
use crate::setup::{InstallGate, CHANGE_IN_PROGRESS_ERROR};
use crate::state::{AppState, BridgeLink, CancelledConnects, CoverReport, HostBlock, SettingsCell};
use hole::tray_icons;
use hole_common::protocol::{
    BridgeRequest, BridgeResponse, CoverPresence, Leftover, SessionSource, StartError, StopError,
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
/// (`outcome_for_start_response`) and elevated (`elevate_and_confirm`) paths so the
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

/// Toast for a transport failure observed AFTER a successful elevation — the
/// bridge is unreachable, which is not an elevation denial.
pub(crate) fn transport_after_elevation_toast(detail: &str) -> String {
    format!("Could not reach the Hole bridge after elevation. {detail} See gui.log for details.")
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
        Err(e) => StartDecision::Fail(format!("Failed to connect to bridge: {e}")),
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
        Err(e) => StartDecision::Fail(format!("Failed to connect to bridge: {e}")),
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

/// Shown when `BridgeRequest::Unblock` could not be reached or answered
/// unintelligibly — the case the CLI door exists for. Must name the CLI
/// command AND the disconnect caveat: "the bridge did not answer" is fully
/// compatible with "a session is running" (a cutover restart, a dropped
/// socket), and the CLI has no running-session check of its own — stripping
/// the cover from under a live tunnel if the user runs it while connected.
const UNBLOCK_UNREACHABLE_MESSAGE: &str =
    "Could not reach the Hole bridge. If you are currently connected, disconnect first, then run \
     \"hole bridge unlock\" as an administrator (use sudo on macOS).";

/// Map a `BridgeRequest::Unblock` response to the dialog the tray should
/// show, or `None` for a silent success. Pure (aside from logging), table-tested
/// directly, mirroring `outcome_for_start_response`'s pattern. The escape's
/// handler reads no session posture and always either releases the
/// cover or reports a bridge-authored failure, so there is no "session was
/// running" case to map here.
fn unblock_dialog_message(response: &Result<BridgeResponse, crate::bridge_client::ClientError>) -> Option<String> {
    match response {
        Ok(BridgeResponse::Ack) => {
            info!("tray: unblock succeeded");
            None
        }
        Ok(BridgeResponse::Error { message }) => {
            error!(%message, "tray: unblock reported a failure");
            Some(message.clone())
        }
        Err(e) => {
            error!(
                error = e as &dyn std::error::Error,
                "tray: unblock could not reach or understand the bridge"
            );
            Some(UNBLOCK_UNREACHABLE_MESSAGE.to_string())
        }
        Ok(other) => {
            error!(?other, "tray: unblock got an unexpected response shape");
            Some(UNBLOCK_UNREACHABLE_MESSAGE.to_string())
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
/// applies only when not running and not mid-transition (a live transition or a
/// running proxy takes precedence).
struct TrayActions {
    status: &'static str,
    action_id: &'static str,
    action_text: &'static str,
    /// Offer Disconnect beside the primary action: nothing runs, and it lifts the block.
    show_disconnect: bool,
}

fn tray_actions(bridge: BridgeState, transition: Option<bool>, block: HostBlock) -> TrayActions {
    let running = bridge.running();
    let idle = !running && transition.is_none();
    if block == HostBlock::ConnectFailed && idle {
        return TrayActions {
            status: "Blocked — connect failed",
            action_id: ID_BLOCKED_RETRY,
            action_text: "Retry",
            show_disconnect: true,
        };
    }
    let status = match (transition, running) {
        (Some(true), _) => "Connecting...",
        (Some(false), _) => "Disconnecting...",
        (None, _) => bridge.status_text(),
    };
    let (action_id, action_text) = if running {
        (ID_DISCONNECT, "Disconnect")
    } else {
        (ID_CONNECT, "Connect")
    };
    TrayActions {
        status,
        action_id,
        action_text,
        show_disconnect: idle && block.in_force(),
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

/// Resolve which escape items to show. The two conditions are independent;
/// a table test covers every `(cover, offers_disconnect)`
/// pair. `unblock` keys on `cover` alone: the escape's handler
/// (`ipc::handle_unblock`) reads no session posture, so the affordance must
/// not pretend one exists and this signature carries no input it does not
/// read.
fn escape_items(cover: CoverReport, offers_disconnect: bool) -> EscapeItems {
    EscapeItems {
        disconnect: offers_disconnect,
        unblock: cover.may_block(),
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
    let connect = MenuItem::with_id(
        app,
        acts.action_id,
        acts.action_text,
        transition.is_none(),
        None::<&str>,
    )?;
    let disconnect = MenuItem::with_id(
        app,
        ID_DISCONNECT,
        "Disconnect (lifts the block)",
        transition.is_none(),
        None::<&str>,
    )?;
    // Built unconditionally; `escape_items` decides whether it is shown.
    let unblock = MenuItem::with_id(app, ID_UNBLOCK, UNBLOCK_ITEM_LABEL, transition.is_none(), None::<&str>)?;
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

    let mut items: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = vec![&status, &connect];
    let escapes = escape_items(cover, acts.show_disconnect);
    if escapes.disconnect {
        items.push(&disconnect);
    }
    if escapes.unblock {
        items.push(&unblock);
    }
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

/// Send a best-effort Stop to the bridge and exit the application.
///
/// Persisted `config.enabled` is deliberately untouched: it is the record of
/// the last honored intent; the startup-connect decision is the bridge's own,
/// and the tray renders from bridge Status, never from that flag.
pub(crate) fn exit_app(app: &AppHandle) {
    let sender = app.clone();
    let stop = async move {
        // A task of its own: a panic in it must not keep an app that takes no more launches from exiting.
        let stop =
            tauri::async_runtime::spawn(
                async move { sender.state::<AppState>().bridge_send(BridgeRequest::Stop).await },
            );
        match stop.await {
            Ok(answer) => log_stop_before_exit(&answer),
            Err(e) => error!(
                error = &e as &dyn std::error::Error,
                "the Stop before the exit did not finish"
            ),
        }
    };
    let intake = app.state::<hole::single_instance::LaunchIntake>();
    let exiting = app.clone();
    tauri::async_runtime::spawn(hole::selfheal::exit_by_choice(&intake, stop, move || exiting.exit(0)));
}

fn log_stop_before_exit(answer: &Result<BridgeResponse, ClientError>) {
    match answer {
        Ok(BridgeResponse::Ack) => {}
        Ok(other) => error!(answer = ?other, "the Stop before the exit did not undo everything"),
        Err(e) => error!(error = e as &dyn std::error::Error, "the Stop before the exit failed"),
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

/// Translate an elevated send into the final outcome, attributing failure
/// honestly: a propagated bridge error reads identically to the non-elevated
/// path, a post-elevation transport failure is not a denial, and only a real
/// `Cancelled`/`LaunchFailure` keeps the elevation framing.
///
/// A success is settled by [`settle_elevated_success`]. A connect that was cancelled while its explanation was shown
/// runs nothing.
async fn elevate_and_confirm(app: &AppHandle, request: BridgeRequest) -> Result<ToggleOutcome, String> {
    use crate::elevation::{elevate_unless_cancelled, explain_elevation, run_elevated_request};
    let state = app.state::<AppState>();
    let cancelled = || match &request {
        BridgeRequest::Start { attempt_id, .. } => state.cancelled_connects.contains(attempt_id),
        _ => false,
    };
    let run = |kind| run_elevated_request(kind, &request);
    match elevate_unless_cancelled(explain_elevation(app), cancelled, run).await {
        Some(run) => settle_elevated_run(&state.link, &request, run).await,
        None => Ok(ToggleOutcome::Cancelled),
    }
}

/// Sends the Start of the attempt `attempt_id`, unless it was cancelled before that. A cancelled one asks for no
/// elevation either.
async fn send_start(
    link: &BridgeLink,
    settings: &SettingsCell,
    cancelled: &CancelledConnects,
    attempt_id: &str,
    start: BridgeRequest,
) -> StartDecision {
    // The bridge connects to what its settings say, so a change under way is stored first.
    drop(settings.change_turn().await);
    if cancelled.contains(attempt_id) {
        return StartDecision::Outcome(ToggleOutcome::Cancelled);
    }
    match outcome_for_start_response(&link.send(start).await) {
        StartDecision::NeedsElevation if cancelled.contains(attempt_id) => {
            StartDecision::Outcome(ToggleOutcome::Cancelled)
        }
        decision => decision,
    }
}

/// Cancels the connect `attempt_id`, in this app and in the bridge.
async fn cancel_connect(
    link: &BridgeLink,
    cancelled: &CancelledConnects,
    attempt_id: String,
) -> Result<BridgeResponse, ClientError> {
    cancelled.add(&attempt_id);
    link.send_oneshot(BridgeRequest::Cancel { attempt_id }).await
}

/// The outcome of an elevated run. This app's pooled channel saw none of it, so what the bridge answered is committed
/// here.
async fn settle_elevated_run(
    link: &BridgeLink,
    request: &BridgeRequest,
    run: crate::elevation::ElevationResult,
) -> Result<ToggleOutcome, String> {
    use crate::elevation::ElevationResult;
    match run {
        ElevationResult::Success => Ok(settle_elevated_success(link, request).await),
        ElevationResult::StartFailed(error) => {
            let outcome = outcome_for_start_error(&error);
            if outcome.is_ok() {
                let _ = link.send(BridgeRequest::Status).await;
            }
            outcome
        }
        ElevationResult::StopFailed(error) => {
            let outcome = outcome_for_stop_error(&error);
            let answer = BridgeResponse::StopFailed(error);
            link.stop_answered_to_elevated_run(answer).await;
            outcome
        }
        ElevationResult::ConcurrentStart => Err(CONCURRENT_START_MESSAGE.into()),
        // An answer to a settings change only.
        ElevationResult::ChangeRejected(message) => {
            debug_assert!(
                false,
                "a connect or a disconnect was refused as a settings change: {message}"
            );
            Err(bridge_error_toast(&message))
        }
        ElevationResult::BridgeError(message) => Err(bridge_error_toast(&message)),
        ElevationResult::Transport(detail) => Err(transport_after_elevation_toast(&detail)),
        ElevationResult::Cancelled => Err("Elevation was cancelled.".into()),
        ElevationResult::LaunchFailure => Err("The elevated helper could not start. See gui.log for details.".into()),
    }
}

/// On success, elevation bypassed the pooled bridge channel. A Disconnect is committed from the helper's success, as
/// this app's own Ack would be, because the Status after it may be refused. A tracked Status then refreshes the
/// snapshot, and the returned outcome is read from that snapshot.
async fn settle_elevated_success(link: &BridgeLink, request: &BridgeRequest) -> ToggleOutcome {
    if matches!(request, BridgeRequest::Stop) {
        link.stop_answered_to_elevated_run(BridgeResponse::Ack).await;
    }
    let _ = link.send(BridgeRequest::Status).await;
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

/// Interactive connect/disconnect entry — the tray menu items and the
/// `start_proxy`/`stop_proxy` commands. Delegates with prompts allowed.
pub async fn set_proxy_enabled(app: &AppHandle, enable: bool, attempt_id: String) -> Result<ToggleOutcome, String> {
    set_proxy_enabled_inner(app, enable, Prompts::Allowed, attempt_id).await
}

/// The blocked-state Retry entry (`ID_BLOCKED_RETRY`): a reattempt the tray
/// fires on a click, deliberately without a prompt. Connect-only by
/// construction.
///
/// The retry is not covered: no wire signal makes an IPC-driven start covered
/// (`handle_start` always uses `Coverage::Uncovered`), so a failed retry fails
/// open, like any other manual connect attempted while blocked
/// (`proxy_manager.rs`'s documented "uncovered start while blocked" behaviour).
async fn connect_silently(app: &AppHandle) -> Result<ToggleOutcome, String> {
    set_proxy_enabled_inner(app, true, Prompts::Forbidden, uuid::Uuid::new_v4().to_string()).await
}

/// Set the proxy to the given enabled state. Returns a `ToggleOutcome`
/// describing whether the proxy ended up Running, Running with nothing
/// recorded (Unrecorded, only when `enable == true`), Stopped, Stopped with
/// something left (Incomplete, only when `enable == false`), or the Start
/// was Cancelled before it could complete (only when `enable == true`).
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
    enable: bool,
    prompts: Prompts,
    attempt_id: String,
) -> Result<ToggleOutcome, String> {
    let state = app.state::<AppState>();

    // Bridge install gate: when the GUI owns the bridge lifecycle and the
    // production service is missing or disabled, prompt BEFORE anything else.
    // An externally-supervised bridge (HOLE_BRIDGE_SOCKET, dev) skips this
    // entirely — it is already reachable on its own socket.
    if enable {
        match install_gate_for(
            state.bridge_is_externally_supervised(),
            crate::setup::bridge_install_status,
        ) {
            InstallGate::Proceed => {}
            InstallGate::Prompt(prompt) => match prompts {
                Prompts::Allowed => {
                    if !crate::setup::prompt_bridge_install(app.clone(), prompt).await {
                        return Err(prompt.declined_error().into());
                    }
                }
                // A no-prompt connect must not throw an admin install wizard.
                Prompts::Forbidden => return Err(prompt.unattended_error().into()),
            },
            InstallGate::ChangeInProgress => return Err(CHANGE_IN_PROGRESS_ERROR.into()),
        }
    }

    let Some(_transition) = TransitionGuard::begin(app, enable) else {
        return Err("Another connect or disconnect is already in progress.".into());
    };

    let result: Result<ToggleOutcome, String> = if enable {
        let request = BridgeRequest::Start {
            source: SessionSource::Settings,
            attempt_id: attempt_id.clone(),
        };
        let (settings, cancelled) = (&state.settings, &state.cancelled_connects);
        match send_start(&state.link, settings, cancelled, &attempt_id, request.clone()).await {
            StartDecision::Outcome(outcome) => {
                info!(?outcome, "proxy start settled");
                Ok(outcome)
            }
            StartDecision::NeedsElevation => {
                match decide_elevation(state.bridge_is_externally_supervised(), prompts, false) {
                    ElevationDecision::Elevate => elevate_and_confirm(app, request).await,
                    // Externally-supervised bridge, or a no-prompt Retry
                    // (`connect_silently`): no UAC; fail into Disconnected.
                    ElevationDecision::Decline(msg) => {
                        debug!("proxy start needs elevation but declining: {msg}");
                        Err(msg)
                    }
                }
            }
            StartDecision::Fail(msg) => {
                error!("proxy start failed: {msg}");
                Err(msg)
            }
        }
    } else {
        let request = BridgeRequest::Stop;
        let response = state.bridge_send(request.clone()).await;
        match outcome_for_stop_response(&response) {
            StartDecision::Outcome(outcome) => {
                info!(?outcome, "proxy stop settled");
                Ok(outcome)
            }
            StartDecision::NeedsElevation => {
                match decide_elevation(state.bridge_is_externally_supervised(), prompts, true) {
                    ElevationDecision::Elevate => elevate_and_confirm(app, request).await,
                    ElevationDecision::Decline(msg) => Err(msg),
                }
            }
            StartDecision::Fail(msg) => {
                error!("proxy stop failed: {msg}");
                Err(msg)
            }
        }
    };

    // One linearized Status commits truth: a failed exchange may have committed nothing (a Stop that did not run to
    // its end) or a pessimistic false, and what a Disconnect left may be a block.
    if matches!(result, Err(_) | Ok(ToggleOutcome::Incomplete(_))) {
        let _ = state.bridge_send(BridgeRequest::Status).await;
    }

    // A connect records in the settings that it reached the server.
    if enable && result.is_ok() {
        state.settings.fetch(&state.link).await;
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
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                // Tray-initiated connect has no paired user Cancel, so a fresh
                // per-attempt id suffices (it will never be matched by a cancel).
                let attempt_id = uuid::Uuid::new_v4().to_string();
                let handle = app_handle.clone();
                let show = move |title: &'static str, msg: String| {
                    // blocking_show would park a core async worker here;
                    // use the blocking pool.
                    tauri::async_runtime::spawn_blocking(move || {
                        use tauri_plugin_dialog::DialogExt;
                        app_handle.dialog().message(msg).title(title).blocking_show();
                    });
                };
                match set_proxy_enabled(&handle, enable, attempt_id).await {
                    Ok(ToggleOutcome::Running) | Ok(ToggleOutcome::Stopped) => { /* watcher repaints */ }
                    Ok(ToggleOutcome::Incomplete(msg)) => show("Disconnected", msg),
                    Ok(ToggleOutcome::Unrecorded(msg)) => show("Connected", msg),
                    Ok(ToggleOutcome::Cancelled) => {
                        // Tray never initiates Cancel itself, so this is an
                        // observer effect: the frontend cancelled while the
                        // tray-triggered Start was still in flight. The
                        // cancelled exchange already committed not-running.
                        info!("tray: start was cancelled externally");
                    }
                    Err(msg) => show("Error", msg),
                }
            });
        }
        ID_BLOCKED_RETRY => {
            info!("tray: retry clicked from the blocked state");
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                // See `connect_silently`'s doc for how a failed retry ends.
                match connect_silently(&app_handle).await {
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
            exit_app(app);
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
                    tauri::async_runtime::spawn_blocking(move || show_withdrawn_dialog(&app_handle, &withdrawal));
                }
                None => warn!("version withdrawn clicked but no withdrawal available"),
            }
        }
        ID_UNBLOCK => {
            info!("tray: unblock clicked");
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<AppState>();
                let response = state.bridge_send(BridgeRequest::Unblock).await;
                let dialog_message = unblock_dialog_message(&response);
                // Re-fetch Status and rebuild on every branch so the escape
                // stays available for a retry.
                let _ = state.bridge_send(BridgeRequest::Status).await;
                rebuild_tray_menu(&app_handle);
                if let Some(message) = dialog_message {
                    tauri::async_runtime::spawn_blocking(move || {
                        use tauri_plugin_dialog::DialogExt;
                        app_handle
                            .dialog()
                            .message(message)
                            .title("Unblock Network")
                            .blocking_show();
                    });
                }
            });
        }
        ID_LOCKDOWN => {
            // muda flipped the checkmark before this handler ran. The desired
            // intent is the inverse of the snapshot we rendered from. The
            // bridge is the authority (last-writer-wins); send intent, re-fetch
            // Status (which commits the new lockdown fields into the snapshot),
            // then rebuild from the authoritative reply.
            let desired = !app.state::<AppState>().proxy_snapshot().lockdown_enabled;
            info!(desired, "tray: lockdown toggled");
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_handle.state::<AppState>();
                let response = state.bridge_send(BridgeRequest::SetLockdown { enabled: desired }).await;
                // A 5xx from the bridge (e.g. turning the switch off failed to
                // release a cover) surfaces as `Ok(BridgeResponse::Error)`, not
                // `Err` — `parse_generic_error` never returns `Err` for a server
                // error. Mirror `outcome_for_stop_response`'s mapping so a
                // failure here is shown, not silently dropped while the
                // checkmark snaps back and the host may still be blocked.
                let dialog_message = match &response {
                    Ok(BridgeResponse::Ack) => None,
                    Ok(BridgeResponse::Error { message }) => {
                        error!(%message, "tray: SetLockdown reported a failure");
                        Some(bridge_error_toast(message))
                    }
                    Ok(other) => {
                        warn!(?other, "tray: SetLockdown got an unexpected response shape");
                        Some("Unexpected response from bridge".to_string())
                    }
                    Err(e) => {
                        error!(error = e as &dyn std::error::Error, "tray: SetLockdown failed");
                        Some(format!("Failed to connect to bridge: {e}"))
                    }
                };
                let _ = state.bridge_send(BridgeRequest::Status).await; // commits new snapshot
                rebuild_tray_menu(&app_handle);
                if let Some(message) = dialog_message {
                    tauri::async_runtime::spawn_blocking(move || {
                        use tauri_plugin_dialog::DialogExt;
                        app_handle.dialog().message(message).title("Lockdown").blocking_show();
                    });
                }
            });
        }
        _ => {}
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn handle_uninstall_helper(app: AppHandle) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

    let confirmed = app
        .dialog()
        .message("This will stop and remove the Hole bridge service.\n\nContinue?")
        .title("Uninstall Helper")
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Uninstall".into(),
            "Cancel".into(),
        ))
        .blocking_show();

    if !confirmed {
        return;
    }

    let exe = match crate::setup::bridge_binary_path() {
        Ok(p) => p,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "cannot resolve binary path");
            return;
        }
    };

    let result = tokio::task::spawn_blocking(move || crate::setup::run_elevated(&exe, &["bridge", "uninstall"])).await;

    match result {
        Ok(Ok(())) => {
            app.dialog()
                .message("Bridge helper has been uninstalled.")
                .title("Uninstall Helper")
                .blocking_show();
        }
        Ok(Err(crate::setup::SetupError::Cancelled)) => {
            info!("user cancelled uninstall elevation");
        }
        Ok(Err(e)) => {
            error!(error = &e as &dyn std::error::Error, "uninstall failed");
            app.dialog()
                .message(format!("Uninstall failed: {e}"))
                .title("Error")
                .blocking_show();
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "spawn_blocking failed");
        }
    }
}

/// Read the bridge's lockdown intent fresh, failing closed to `false` (⇒ require
/// consent) on any unreadable reply.
async fn read_lockdown_fresh(app: &AppHandle) -> bool {
    let status = app.state::<AppState>().bridge_send(BridgeRequest::Status).await;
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

/// Show the withdrawal's reason, with a button that opens its link. Blocking: not for the main thread.
fn show_withdrawn_dialog(app: &AppHandle, withdrawal: &hole::update::Withdrawal) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

    let details = app
        .dialog()
        .message(hole::update::withdrawn_dialog_body(withdrawal))
        .title(hole::update::WITHDRAWN_DIALOG_TITLE)
        .buttons(MessageDialogButtons::OkCancelCustom("Details".into(), "Close".into()))
        .blocking_show();
    if details {
        open_url(app, &withdrawal.url);
    }
}

/// A click on an update menu item, acting on the version its label showed.
fn handle_update_item_click(app: &AppHandle, item: UpdateItemId) {
    match item {
        UpdateItemId::Install(shown) => {
            info!(version = %shown, "tray: install update requested");
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(info) = still_offered(&app_handle, &shown).await {
                    install_update(app_handle, info, None).await;
                }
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

/// Check again, after the last wait on the person, and return the offer when it is still `shown`, the
/// version they were shown. Otherwise nothing is installed and they are told why.
async fn still_offered(app: &AppHandle, shown: &ReleaseVersion) -> Option<hole::update::UpdateInfo> {
    use tauri_plugin_dialog::DialogExt;

    let result = app
        .state::<hole::update::UpdateState>()
        .check_and_store(hole::update::check_for_update)
        .await;
    let stored = match result {
        Ok(stored) => stored,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "update re-check task panicked");
            return None;
        }
    };
    if stored.changed {
        rebuild_tray_menu(app);
    }
    let checked = match stored.checked {
        Ok(checked) => checked,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "update re-check failed");
            app.dialog()
                .message(format!("Failed to check for updates: {e}"))
                .title("Update Error")
                .blocking_show();
            return None;
        }
    };

    match hole::update::recheck_offer(shown, checked) {
        hole::update::StaleOffer::Install(info) => Some(info),
        hole::update::StaleOffer::Replaced { offered, now } => {
            info!(version = %offered, "the offered update is no longer offered; not installing");
            app.dialog()
                .message(hole::update::stale_offer_dialog_body(&offered, &now))
                .title(hole::update::STALE_OFFER_DIALOG_TITLE)
                .blocking_show();
            None
        }
    }
}

/// Download, verify and hand `info` to the bridge. `precomputed_consent` is the consent a dialog
/// already obtained; `None` asks here when Lockdown is off, and checks again that `info` is still
/// offered once the person has answered.
async fn install_update(app: AppHandle, info: hole::update::UpdateInfo, precomputed_consent: Option<bool>) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};

    let download_dir = match tempfile::TempDir::with_prefix("hole-update-") {
        Ok(d) => d,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "failed to create temp dir");
            return;
        }
    };
    let asset_name = info.asset.to_string();
    let dest = download_dir.path().join(&asset_name);
    let asset_url = info.asset_url.clone();
    let dest_for_download = dest.clone();

    // Download on blocking thread.
    let download_result =
        tokio::task::spawn_blocking(move || hole::update::download_asset(&asset_url, &dest_for_download)).await;

    match download_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            error!(error = &e as &dyn std::error::Error, "download failed");
            app.dialog()
                .message(format!("Download failed: {e}"))
                .title("Update Error")
                .blocking_show();
            return;
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "download task panicked");
            return;
        }
    }

    // Fetch the manifest + signature once; they feed BOTH the local verify and
    // the bridge's offline re-verify (the bridge must not re-fetch).
    let sha256sums_url = info.sha256sums_url.clone();
    let sha256sums_minisig_url = info.sha256sums_minisig_url.clone();
    let manifest_result =
        tokio::task::spawn_blocking(move || hole::update::fetch_manifest(&sha256sums_url, &sha256sums_minisig_url))
            .await;
    let (sha256sums, sha256sums_minisig) = match manifest_result {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            error!(error = &e as &dyn std::error::Error, "manifest fetch failed");
            app.dialog()
                .message(format!("Update verification failed: {e}"))
                .title("Update Error")
                .blocking_show();
            return;
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "manifest fetch task panicked");
            return;
        }
    };

    // Verify integrity and authenticity locally before handing it to the bridge.
    let dest_for_verify = dest.clone();
    let name_for_verify = asset_name.clone();
    let sums_for_verify = sha256sums.clone();
    let minisig_for_verify = sha256sums_minisig.clone();
    let verify_result = tokio::task::spawn_blocking(move || {
        hole_common::verify::verify_payload_offline(
            &dest_for_verify,
            &name_for_verify,
            &sums_for_verify,
            &minisig_for_verify,
        )
    })
    .await;

    match verify_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            error!(error = &e as &dyn std::error::Error, "verification failed");
            app.dialog()
                .message(format!("Update verification failed: {e}"))
                .title("Update Error")
                .blocking_show();
            return;
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "verify task panicked");
            return;
        }
    }

    let consent = match precomputed_consent {
        Some(consent) => consent,
        None => match hole::update::tray_consent_decision(read_lockdown_fresh(&app).await) {
            hole::update::TrayConsent::Proceed { consent } => consent,
            hole::update::TrayConsent::AskUser => {
                let confirmed = app
                    .dialog()
                    .message(hole::update::CONSENT_DIALOG_BODY)
                    .title(hole::update::CONSENT_DIALOG_TITLE)
                    .buttons(MessageDialogButtons::OkCancelCustom("Install".into(), "Cancel".into()))
                    .blocking_show();
                if !confirmed {
                    info!("user declined lockdown-off update consent");
                    return;
                }
                if still_offered(&app, &info.version()).await.is_none() {
                    return;
                }
                true
            }
        },
    };

    // The privileged bridge owns the cutover (binary swap + service restart); the
    // GUI does not exit but self-heals onto the new image via version-lockstep relaunch.
    let apply = hole::update::build_apply_update(
        dest.clone(),
        info.version().to_string(),
        sha256sums,
        sha256sums_minisig,
        asset_name,
        hole::update::app_dest_hint(),
        consent,
    );
    let result = app.state::<AppState>().bridge_send(apply).await;
    drop(download_dir);

    match result {
        Ok(BridgeResponse::Ack) => {}
        Ok(BridgeResponse::Error { message }) => {
            error!("bridge rejected update: {message}");
            app.dialog()
                .message(format!("Update failed: {message}"))
                .title("Update Error")
                .blocking_show();
        }
        Ok(other) => error!("unexpected bridge response to update apply: {other:?}"),
        Err(crate::bridge_client::ClientError::ConsentRequired { message }) => {
            warn!("bridge 403 on update apply (lockdown raced off): {message}");
            app.dialog()
                .message(hole::update::CONSENT_LOCKDOWN_RACED_OFF)
                .title("Update Error")
                .blocking_show();
        }
        Err(crate::bridge_client::ClientError::UpdateRefused(refusal)) => {
            error!(reason = %refusal, "the bridge refused the update");
            app.dialog()
                .message(hole::update::update_refused_text(&refusal))
                .title("Update Error")
                .blocking_show();
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "update apply failed");
            app.dialog()
                .message(format!("Update failed: {e}"))
                .title("Update Error")
                .blocking_show();
        }
    }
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
            let lockdown_enabled = read_lockdown_fresh(&app).await;
            let confirmed = app
                .dialog()
                .message(hole::update::check_update_dialog_body(
                    &info.version().to_string(),
                    lockdown_enabled,
                    running_withdrawn.as_ref(),
                ))
                .title("Update Available")
                .buttons(MessageDialogButtons::OkCancelCustom("Install".into(), "Later".into()))
                .blocking_show();

            if confirmed {
                // Consent is already decided by the dialog above, which the offer may have outlived.
                if let Some(info) = still_offered(&app, &info.version()).await {
                    install_update(app, info, Some(hole::update::check_update_consent(lockdown_enabled))).await;
                }
            } else {
                info!("user declined the available update at the check dialog");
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
        .devtools(true);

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

// Tauri commands ======================================================================================================

/// Start the proxy. The caller transmits explicit intent — direction is
/// decided by the state the user SAW, never re-derived backend-side from
/// possibly-stale state; the bridge's idempotence ("already
/// running" → Running) absorbs a stale view instead of inverting the
/// user's intent. Returns a `ToggleOutcome`, whose cases the frontend
/// distinguishes in its connection state machine.
#[tauri::command]
pub async fn start_proxy(app: AppHandle, attempt_id: String) -> Result<ToggleOutcome, String> {
    set_proxy_enabled(&app, true, attempt_id).await
}

/// Stop the proxy. See [`start_proxy`]. Stop carries no attempt id (it is not
/// cancellable), so a fresh placeholder satisfies the shared signature.
#[tauri::command]
pub async fn stop_proxy(app: AppHandle) -> Result<ToggleOutcome, String> {
    set_proxy_enabled(&app, false, String::new()).await
}

/// Cancel an in-flight proxy start. Has a connection of its own, so the
/// cancel can race an in-flight `start_proxy` on the main pooled
/// bridge connection. The `attempt_id` (minted by the frontend for this
/// connect attempt and shared with `start_proxy`) scopes the cancel to that
/// exact attempt. Always returns `Ok(())` on a successful bridge
/// round-trip — the bridge's `/v1/cancel` route is idempotent. A connect that
/// this app has not sent yet is not sent any more, whatever this returns.
#[tauri::command]
pub async fn cancel_proxy(state: tauri::State<'_, AppState>, attempt_id: String) -> Result<(), String> {
    match cancel_connect(&state.link, &state.cancelled_connects, attempt_id).await {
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
