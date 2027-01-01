// GUI elevation flow for permission-denied errors.
//
// When the bridge rejects a connection due to insufficient permissions,
// this module shows a dialog and spawns a privileged helper to either
// grant permanent access (add user to hole group) or proxy a single command.
//
// Windows token limitation background:
//
// Windows process tokens are immutable snapshots of group memberships captured
// at logon time. There is no Win32 API to refresh a process's token to pick up
// new group memberships, and `klist purge`/`nltest` only affect Kerberos/AD
// tickets, not local group tokens.
//
// When the user is first added to the `hole` group (either at install time or
// via `grant-access`), no running process will reflect that membership until
// the user logs out and back in. So the bridge socket's DACL names each member
// of the group by its own SID as well (a user's own SID is always present in
// their token). The bridge writes that list at every start, and the elevated
// `grant-access` command asks the running bridge to write it again, which gives
// the user it has just added immediate access.

use crate::asked::{Asked, AskedChange, Ticket, Withdrawn};
use crate::bridge_state::PERMISSION_REQUIRED;
use crate::handover::Handover;
use crate::questions::{Panicked, QuestionTurn, Questions};
use crate::setup;
use crate::state::AppState;
use hole_common::protocol::{BridgeRequest, PlainRequest};
use hole_common::settings::SettingsChange;
use std::future::Future;
use std::sync::Arc;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
use tracing::{error, info};

/// Called when a connect, a disconnect or a settings change fails with PermissionDenied. Returns an
/// [`ElevationResult`].
///
/// If this is the first time PermissionDenied is encountered, shows a single
/// dialog explaining the situation and offering permanent access. On subsequent
/// encounters (`elevation_prompt_shown` is `true` in the account's settings),
/// skips the dialog and goes directly to a UAC prompt via `ipc-send`.
///
/// A request that was withdrawn, while the dialog or the administrator prompt was open, is not sent. Access the person
/// has agreed to is granted all the same: they are not asked again.
pub async fn prompt_elevation(app: &AppHandle, request: ElevationRequest<'_>) -> ElevationResult {
    let asker = app.clone();
    let explain = move || explain_elevation(&asker);
    let start = |run: ElevatedRun| run.start().ended();
    elevate(&app.state::<AppState>().questions, request, explain, start).await
}

/// What an administrator is asked to send.
#[derive(Debug)]
pub enum ElevationRequest<'a> {
    Plain(Box<PlainRequest>),
    Asked(&'a mut Asked),
    Change(Arc<AskedChange>, SettingsChange),
}

impl ElevationRequest<'_> {
    fn request(&self) -> BridgeRequest {
        match self {
            Self::Plain(request) => (**request).clone().into(),
            Self::Asked(asked) => asked.request(),
            Self::Change(_, change) => PlainRequest::ChangeSettings(change.clone()).into(),
        }
    }

    /// `None` for a request that cannot be taken back.
    pub(crate) fn ticket(&self) -> Option<&Ticket> {
        match self {
            Self::Plain(_) => None,
            Self::Asked(asked) => Some(asked.ticket()),
            Self::Change(asked, _) => Some(asked.ticket()),
        }
    }
}

/// What the elevated helper is started for. Each is one UAC prompt.
#[derive(Debug, Clone)]
pub(crate) enum ElevatedRun {
    /// Send the request.
    Send(Arc<Handover>),
    /// Grant permanent access, then send the request.
    GrantAndSend(Arc<Handover>),
    /// Grant permanent access.
    Grant,
}

impl ElevatedRun {
    fn sending(request: Arc<Handover>, grant: bool) -> Self {
        if grant {
            Self::GrantAndSend(request)
        } else {
            Self::Send(request)
        }
    }

    /// Starts the helper. Returns once its prompt has left the screen, as [`setup::start_elevated`] does.
    fn start(self) -> Helper {
        match self {
            Self::Send(request) => Helper::send(request, "ipc-send", "--request-file"),
            Self::GrantAndSend(request) => Helper::send(request, "grant-access", "--then-send-file"),
            Self::Grant => Helper::Grant(start_helper(&["grant-access"], None)),
        }
    }
}

/// [`prompt_elevation`] with its dialog and its helper handed in. `explain` shows the dialog, unless the person has seen
/// it, and says whether they grant permanent access. `start` starts the helper, and its future ends with the helper.
///
/// The dialog and the administrator prompt have one turn of the questions. It is over when the helper runs, however long
/// the bridge then takes to answer it.
pub(crate) async fn elevate<F: Future<Output = ElevationResult> + Send + 'static>(
    questions: &Questions,
    request: ElevationRequest<'_>,
    explain: impl FnOnce() -> bool + Send + 'static,
    start: impl FnOnce(ElevatedRun) -> F + Send + 'static,
) -> ElevationResult {
    let ticket = request.ticket();
    let turn = match ticket {
        Some(ticket) => match questions.turn_for(ticket).await {
            Ok(turn) => turn,
            Err(Withdrawn) => return ElevationResult::Withdrawn,
        },
        None => questions.turn().await,
    };
    let Ok((grant, turn)) = turn.show_first(explain).await else {
        return ElevationResult::LaunchFailure;
    };
    let run = async |turn: QuestionTurn, run| match turn.show(move || start(run)).await {
        Ok(helper) => helper.await,
        Err(Panicked) => ElevationResult::LaunchFailure,
    };
    let Some(handover) = hand_over(&request.request()) else {
        return ElevationResult::LaunchFailure;
    };
    if ticket.is_some_and(|ticket| ticket.hand_over(Arc::clone(&handover)).is_err()) {
        if !grant {
            return ElevationResult::Withdrawn;
        }
        return match run(turn, ElevatedRun::Grant).await {
            ElevationResult::Success => ElevationResult::Withdrawn,
            failed => failed,
        };
    }
    let result = run(turn, ElevatedRun::sending(handover, grant)).await;
    let withdrawn = ticket.is_some_and(|ticket| {
        ticket.came_back(result.may_still_arrive());
        ticket.is_withdrawn()
    });
    match result {
        // The prompt was for a request that is no longer wanted.
        ElevationResult::Cancelled if withdrawn => ElevationResult::Withdrawn,
        ElevationResult::Withdrawn if !withdrawn => {
            error!("the elevated helper did not find the request it was to send");
            ElevationResult::LaunchFailure
        }
        result => result,
    }
}

/// Leaves `request` for the helper. `None` if that failed, which is logged.
fn hand_over(request: &BridgeRequest) -> Option<Arc<Handover>> {
    Handover::write(request)
        .inspect_err(|e| error!(error = e as &dyn std::error::Error, "failed to write request file"))
        .ok()
        .map(Arc::new)
}

/// The dialog of the first encounter. Whether the user grants permanent access; `false` for one who has seen it.
/// Blocking: not for the main thread.
fn explain_elevation(app: &AppHandle) -> bool {
    let state = app.state::<AppState>();
    if state.user_store.load().elevation_prompt_shown {
        return false;
    }
    let grant = app
        .dialog()
        .message(format!("{PERMISSION_REQUIRED}\n\nGrant yourself permanent access?"))
        .title("Hole — Permission Required")
        .buttons(MessageDialogButtons::OkCancelCustom("Yes".into(), "No".into()))
        .blocking_show();

    // Mark dialog as shown BEFORE calling elevated processes — once the user
    // has seen the explanation, we don't show it again regardless of outcome.
    // The store logs a failure; the next prompt then explains again.
    let _ = state.user_store.update(|config| config.elevation_prompt_shown = true);

    grant
}

/// Base64-encode a BridgeRequest (test helper for the `--base64` CLI flag).
#[cfg(test)]
pub fn encode_request(request: &BridgeRequest) -> String {
    use base64::Engine;
    let json = serde_json::to_vec(request).expect("BridgeRequest serialization cannot fail");
    base64::engine::general_purpose::STANDARD.encode(&json)
}

/// Typed outcome of an elevated `ipc-send` / `grant-access --then-send-file`,
/// written by the elevated child to the `--result-file` and read back by the
/// parent — the only channel that survives UAC stripping Windows stdio. Internal
/// GUI/CLI type; never sent over the bridge wire.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ElevatedOutcome {
    /// Bridge accepted the request (Ack/Status/...) or a bridge-side
    /// cancelled/already-running Start: the confirming Status drives the tray.
    Success,
    /// A typed start error; the parent settles it as it would its own.
    StartFailed { error: hole_common::protocol::StartError },
    /// A concurrent-start rejection (409): the bridge was reached and refused.
    ConcurrentStart,
    /// A typed stop failure; the parent settles it as it would its own.
    StopFailed { error: hole_common::protocol::StopError },
    /// The bridge refused a settings change, for the reason in `message`.
    ChangeRejected { message: String },
    /// Bridge was reached but rejected the request (a generic error). Raw,
    /// toast-ready.
    BridgeError { message: String },
    /// Ran elevated but could not reach the bridge. Raw, toast-ready.
    Transport { detail: String },
    /// Nothing was sent: the app had taken the request back.
    Withdrawn,
}

/// Child-side: serialize the outcome over the empty file the parent made.
pub fn write_result_file(path: &std::path::Path, outcome: &ElevatedOutcome) -> std::io::Result<()> {
    let json = serde_json::to_vec(outcome).map_err(std::io::Error::other)?;
    crate::handover::write_back(path, &json)
}

/// Parent-side: read the outcome and delete the file (defense-in-depth; the
/// parent's TempPath also deletes on drop).
pub fn read_result_file(path: &std::path::Path) -> std::io::Result<ElevatedOutcome> {
    let content = std::fs::read_to_string(path)?;
    let _ = std::fs::remove_file(path);
    serde_json::from_str(&content).map_err(std::io::Error::other)
}

/// Map the child's send result into the on-wire outcome the parent reads back. A
/// typed `StartFailed`/`StopFailed`/`ConcurrentStart` crosses the result-file boundary so the
/// parent renders the same toast the non-elevated path would. A bridge message is
/// carried verbatim: it is authored by the bridge running as a system account with
/// system-scoped paths, and `ProxyConfig` carries no path field, so it cannot
/// contain user PII.
pub fn classify_elevated_send(
    result: &Result<hole_common::protocol::BridgeResponse, crate::bridge_client::ClientError>,
) -> ElevatedOutcome {
    use crate::bridge_client::ClientError;
    use hole_common::protocol::{BridgeResponse, StartError};
    match result {
        Ok(BridgeResponse::StartFailed(e)) => match e {
            StartError::Cancelled | StartError::AlreadyRunning => ElevatedOutcome::Success,
            StartError::NetworkBlocked | StartError::Failed { .. } => ElevatedOutcome::StartFailed { error: e.clone() },
            StartError::Exiting => ElevatedOutcome::StartFailed { error: e.clone() },
            StartError::NoServerSelected => ElevatedOutcome::StartFailed { error: e.clone() },
            StartError::SettingsUnreadable => ElevatedOutcome::StartFailed { error: e.clone() },
            StartError::UpdateUnfinished(_) => ElevatedOutcome::StartFailed { error: e.clone() },
            StartError::TargetNotRecorded => ElevatedOutcome::StartFailed { error: e.clone() },
        },
        Ok(BridgeResponse::StopFailed(e)) => ElevatedOutcome::StopFailed { error: e.clone() },
        Ok(BridgeResponse::Error { message }) => ElevatedOutcome::BridgeError {
            message: message.clone(),
        },
        // Any other accepted response (Ack, or a query result) means the bridge
        // honored the request — a success.
        Ok(_) => ElevatedOutcome::Success,
        Err(ClientError::ConcurrentStart) => ElevatedOutcome::ConcurrentStart,
        Err(ClientError::ChangeRejected { message }) => ElevatedOutcome::ChangeRejected {
            message: message.clone(),
        },
        Err(detail) => ElevatedOutcome::Transport {
            detail: detail.to_string(),
        },
    }
}

/// What the parent distinguishes after an elevated run. `BridgeError`/`Transport`
/// carry the raw, toast-ready bridge strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationResult {
    Success,
    StartFailed(hole_common::protocol::StartError),
    StopFailed(hole_common::protocol::StopError),
    ConcurrentStart,
    ChangeRejected(String),
    BridgeError(String),
    Transport(String),
    Cancelled,
    /// Not sent: the person took the request back.
    Withdrawn,
    /// The helper ran, sent nothing, and did not finish granting access. It wrote why to `gui-cli.log`.
    GrantFailed,
    LaunchFailure,
}

/// What the person is told after an [`ElevationResult::GrantFailed`].
pub const GRANT_FAILED_MESSAGE: &str =
    "Hole could not finish giving your account permanent access. See gui-cli.log for details.";

/// What the person is told after an [`ElevationResult::LaunchFailure`].
pub const LAUNCH_FAILURE_MESSAGE: &str = "The elevated helper could not start. See gui.log for details.";

impl ElevationResult {
    /// What to tell a person whose request was taken back and who was asked for permanent access before that. `None` if
    /// the grant did not fail, or they declined it.
    pub fn failed_grant(&self) -> Option<&'static str> {
        match self {
            Self::GrantFailed => Some(GRANT_FAILED_MESSAGE),
            Self::LaunchFailure => Some(LAUNCH_FAILURE_MESSAGE),
            Self::Success => None,
            Self::StartFailed(_) => None,
            Self::StopFailed(_) => None,
            Self::ConcurrentStart => None,
            Self::ChangeRejected(_) => None,
            Self::BridgeError(_) => None,
            Self::Transport(_) => None,
            Self::Cancelled => None,
            Self::Withdrawn => None,
        }
    }

    /// Whether the bridge may still have to read the request of the run that ended so.
    fn may_still_arrive(&self) -> bool {
        match self {
            Self::Success => false,
            Self::StartFailed(_) => false,
            Self::StopFailed(_) => false,
            Self::ConcurrentStart => false,
            Self::ChangeRejected(_) => false,
            Self::BridgeError(_) => false,
            // The helper had no answer from the bridge.
            Self::Transport(_) => true,
            // The helper never started.
            Self::Cancelled => false,
            Self::Withdrawn => false,
            // The helper had no request to send.
            Self::GrantFailed => false,
            // Also a helper that ran and reported nothing, so it may have sent the request.
            Self::LaunchFailure => true,
        }
    }
}

/// Map the elevated run into a result. The result file (when the child wrote one)
/// is authoritative over the exit code. The child exits 1 on any bridge error,
/// and also when a running bridge did not set its access list in `grant-access`;
/// in that case the file still holds the send's outcome, and why the refresh
/// failed is in `gui-cli.log`. A missing/unreadable file falls back to the
/// SetupError axis — never to "denied".
pub fn elevation_result_from(
    run: Result<(), &crate::setup::SetupError>,
    file: Option<ElevatedOutcome>,
) -> ElevationResult {
    if let Some(outcome) = file {
        return match outcome {
            ElevatedOutcome::Success => ElevationResult::Success,
            ElevatedOutcome::StartFailed { error } => ElevationResult::StartFailed(error),
            ElevatedOutcome::StopFailed { error } => ElevationResult::StopFailed(error),
            ElevatedOutcome::ConcurrentStart => ElevationResult::ConcurrentStart,
            ElevatedOutcome::ChangeRejected { message } => ElevationResult::ChangeRejected(message),
            ElevatedOutcome::BridgeError { message } => ElevationResult::BridgeError(message),
            ElevatedOutcome::Transport { detail } => ElevationResult::Transport(detail),
            // A send that did not take place cannot fail, so the grant before it did.
            ElevatedOutcome::Withdrawn if run.is_err() => ElevationResult::GrantFailed,
            ElevatedOutcome::Withdrawn => ElevationResult::Withdrawn,
        };
    }
    match run {
        Ok(()) => ElevationResult::Success,
        Err(crate::setup::SetupError::Cancelled) => ElevationResult::Cancelled,
        Err(_) => ElevationResult::LaunchFailure,
    }
}

/// [`elevation_result_from`] for [`ElevatedRun::Grant`], whose exit code is all it reports.
fn grant_result_from(run: Result<(), &setup::SetupError>) -> ElevationResult {
    match run {
        Err(setup::SetupError::ExitCode { .. }) => ElevationResult::GrantFailed,
        run => elevation_result_from(run, None),
    }
}

/// Parent-side: create an empty result file and close the handle so the elevated
/// child can open it (Windows). Auto-deletes on drop.
fn write_result_file_target() -> std::io::Result<tempfile::TempPath> {
    Ok(tempfile::NamedTempFile::new()?.into_temp_path())
}

/// An elevated helper, whose administrator prompt has left the screen.
enum Helper {
    /// `hole bridge <subcommand> <req_flag> <request> --result-file <result_file>`. Both files are there until it has
    /// ended.
    Send {
        child: Result<setup::ElevatedChild, setup::SetupError>,
        request: Arc<Handover>,
        result_file: tempfile::TempPath,
    },
    Grant(Result<setup::ElevatedChild, setup::SetupError>),
    /// Not started.
    NoResultFile,
}

impl Helper {
    fn send(request: Arc<Handover>, subcommand: &str, req_flag: &str) -> Self {
        let result_file = match write_result_file_target() {
            Ok(f) => f,
            Err(e) => {
                error!(error = &e as &dyn std::error::Error, "failed to create result file");
                return Self::NoResultFile;
            }
        };
        let args = [
            subcommand,
            req_flag,
            &request.path().to_string_lossy(),
            "--result-file",
            &result_file.to_string_lossy(),
        ];
        Self::Send {
            child: start_helper(&args, Some(&request)),
            request,
            result_file,
        }
    }

    async fn ended(self) -> ElevationResult {
        match self {
            Self::Send {
                child,
                request,
                result_file,
            } => {
                let run = helper_ended(child).await;
                let file = read_result_file(&result_file).ok();
                drop(request);
                elevation_result_from(run.as_ref().copied(), file)
            }
            Self::Grant(child) => grant_result_from(helper_ended(child).await.as_ref().copied()),
            Self::NoResultFile => ElevationResult::LaunchFailure,
        }
    }
}

/// Starts `hole bridge <args>` elevated.
fn start_helper(args: &[&str], request: Option<&Handover>) -> Result<setup::ElevatedChild, setup::SetupError> {
    let exe = setup::bridge_binary_path()
        .inspect_err(|e| error!(error = e as &dyn std::error::Error, "cannot resolve binary path"))?;
    let args: Vec<&str> = ["bridge"].iter().chain(args).copied().collect();
    setup::start_elevated(&exe, &args, request)
}

async fn helper_ended(started: Result<setup::ElevatedChild, setup::SetupError>) -> Result<(), setup::SetupError> {
    let result = setup::wait_elevated(started, setup::ElevatedChild::wait).await;
    match &result {
        Ok(()) => {}
        Err(setup::SetupError::Cancelled) => info!("user cancelled elevation prompt"),
        Err(e) => error!(error = e as &dyn std::error::Error, "the elevated helper failed"),
    }
    result
}

#[cfg(test)]
#[path = "elevation_tests.rs"]
mod elevation_tests;
