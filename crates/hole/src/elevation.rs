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

pub mod report;

use crate::asked::{Asked, AskedChange, OpenDisconnect, SendEnd, Ticket, Withdrawn};
use crate::bridge_client::SendFailureKind;
use crate::bridge_state::PERMISSION_REQUIRED;
use crate::handover::Handover;
use crate::questions::{Panicked, QuestionTurn, Questions};
use crate::setup;
use crate::state::AppState;
use hole_common::edition::Edition;
use hole_common::protocol::{BridgeRequest, PlainRequest, UnblockRequest};
use hole_common::settings::SettingsChange;
use report::{ChangeReply, Reply, Report, SendFailure, StartReply, StopReply, UnblockReply};
use std::future::Future;
use std::sync::Arc;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
use tokio::sync::Notify;
use tracing::{error, info};

/// Called when a connect, a disconnect, an unblock or a settings change fails with PermissionDenied. Returns an
/// [`ElevationResult`].
///
/// If this is the first time PermissionDenied is encountered, shows a single
/// dialog explaining the situation and offering permanent access. On subsequent
/// encounters (`elevation_prompt_shown` is `true` in the account's settings),
/// skips the dialog and goes directly to a UAC prompt via `ipc-send`.
///
/// A request that was withdrawn, while the dialog or the administrator prompt was open, is not sent. Access the person
/// has agreed to is granted all the same: they are not asked again.
pub async fn prompt_elevation<Q: ElevationRequest>(app: &AppHandle, request: Q) -> ElevationResult<Q::Reply> {
    let asker = app.clone();
    let explain = move || explain_elevation(&asker);
    let start = |run: ElevatedRun| run.start().ended();
    elevate(&app.state::<AppState>().questions, request, explain, start).await
}

/// What an administrator is asked to send.
pub trait ElevationRequest: std::fmt::Debug {
    type Reply: Reply;

    fn request(&self) -> BridgeRequest;

    /// `None` for a request that cannot be taken back.
    fn ticket(&self) -> Option<&Ticket>;

    /// The request now `waits` for the person's answer, or does no more: the helper runs.
    fn waits_for_the_person(&self, waits: bool);
}

/// The Connect asked for.
#[derive(Debug)]
pub struct ElevatedStart<'a>(pub &'a Asked);

/// The Disconnect asked for.
#[derive(Debug)]
pub struct ElevatedStop<'a>(pub &'a OpenDisconnect);

#[derive(Debug)]
pub struct ElevatedChange(pub Arc<AskedChange>, pub SettingsChange);

impl ElevationRequest for ElevatedStart<'_> {
    type Reply = StartReply;

    fn request(&self) -> BridgeRequest {
        self.0.request()
    }

    fn ticket(&self) -> Option<&Ticket> {
        Some(self.0.ticket())
    }

    // An Exit goes by who has the request.
    fn waits_for_the_person(&self, _waits: bool) {}
}

impl ElevationRequest for ElevatedStop<'_> {
    type Reply = StopReply;

    fn request(&self) -> BridgeRequest {
        BridgeRequest::Stop {
            supersedes: self.0.let_out().to_vec(),
        }
    }

    fn ticket(&self) -> Option<&Ticket> {
        None
    }

    fn waits_for_the_person(&self, waits: bool) {
        self.0.waits_for_the_person(waits);
    }
}

impl ElevationRequest for ElevatedChange {
    type Reply = ChangeReply;

    fn request(&self) -> BridgeRequest {
        PlainRequest::ChangeSettings(self.1.clone()).into()
    }

    fn ticket(&self) -> Option<&Ticket> {
        Some(self.0.ticket())
    }

    // As for a Connect.
    fn waits_for_the_person(&self, _waits: bool) {}
}

/// The Unblock asked for. It is the way out, so nothing takes it back.
#[derive(Debug)]
pub struct ElevatedUnblock<'a> {
    /// The one that the bridge refused.
    pub request: &'a UnblockRequest,
    /// Notified once the request no longer waits for the person.
    pub helper_runs: &'a Notify,
}

impl ElevationRequest for ElevatedUnblock<'_> {
    type Reply = UnblockReply;

    fn request(&self) -> BridgeRequest {
        self.request.clone().into()
    }

    fn ticket(&self) -> Option<&Ticket> {
        None
    }

    fn waits_for_the_person(&self, waits: bool) {
        if !waits {
            self.helper_runs.notify_one();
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
    /// Grant permanent access. The request has been taken back.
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
            Self::Grant => Helper::Grant(start_helper(&["grant-access"])),
        }
    }
}

/// [`prompt_elevation`] with its dialog and its helper handed in. `explain` shows the dialog, unless the person has seen
/// it, and says whether they grant permanent access. `start` starts the helper, and its future ends with the helper.
///
/// The dialog and the administrator prompt have one turn of the questions. It is over when the helper runs, however long
/// the bridge then takes to answer it.
pub(crate) async fn elevate<Q: ElevationRequest, F: Future<Output = ElevationResult<Q::Reply>> + Send + 'static>(
    questions: &Questions,
    request: Q,
    explain: impl FnOnce() -> bool + Send + 'static,
    start: impl FnOnce(ElevatedRun) -> F + Send + 'static,
) -> ElevationResult<Q::Reply> {
    request.waits_for_the_person(true);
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
    let run = async |turn: QuestionTurn, run| {
        let started = turn.show(move || start(run)).await;
        request.waits_for_the_person(false);
        match started {
            Ok(helper) => helper.await,
            // The helper may have been started before that.
            Err(Panicked) => ElevationResult::Silent,
        }
    };
    let Some(handover) = hand_over(&request.request()) else {
        return ElevationResult::LaunchFailure;
    };
    if ticket.is_some_and(|ticket| ticket.hand_over(Arc::clone(&handover)).is_err()) {
        if !grant {
            return ElevationResult::Withdrawn;
        }
        return run(turn, ElevatedRun::Grant).await;
    }
    let result = run(turn, ElevatedRun::sending(handover, grant)).await;
    let withdrawn = ticket.is_some_and(|ticket| {
        ticket.came_back(result.send_end());
        ticket.is_withdrawn()
    });
    match result {
        // The prompt was for a request that is no longer wanted.
        ElevationResult::Cancelled if withdrawn => ElevationResult::Withdrawn,
        ElevationResult::Withdrawn if !withdrawn => {
            error!("the elevated helper did not find the request it was to send");
            ElevationResult::Failed(SendFailure {
                kind: SendFailureKind::NotSent,
                detail: "the elevated helper did not find the request".into(),
            })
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

/// How an elevated run ended, `R` being what the bridge can answer to its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationResult<R> {
    /// See [`Report::Answered`].
    Answered { reply: R, superseded: Vec<Edition> },
    /// The request has no usable answer.
    Failed(SendFailure),
    /// The helper was started and did not report what it did, so it may have sent the request.
    Silent,
    /// The person declined the administrator prompt.
    Cancelled,
    /// Not sent: the person took the request back.
    Withdrawn,
    /// The helper ran, sent nothing, and did not finish granting access. It wrote why to `gui-cli.log`.
    GrantFailed,
    /// The helper was not started.
    LaunchFailure,
}

/// What the person is told after an [`ElevationResult::Silent`].
pub const SILENT_MESSAGE: &str =
    "The elevated helper did not report what it did. See gui.log and gui-cli.log for details.";

/// What the person is told after an [`ElevationResult::GrantFailed`].
pub const GRANT_FAILED_MESSAGE: &str =
    "Hole could not finish giving your account permanent access. See gui-cli.log for details.";

/// What the person is told after an [`ElevationResult::LaunchFailure`].
pub const LAUNCH_FAILURE_MESSAGE: &str = "The elevated helper could not start. See gui.log for details.";

impl<R> ElevationResult<R> {
    /// What to tell a person whose request was taken back and who was asked for permanent access before that. `None` if
    /// the grant did not fail, or they declined it.
    pub fn failed_grant(&self) -> Option<&'static str> {
        match self {
            Self::GrantFailed => Some(GRANT_FAILED_MESSAGE),
            Self::LaunchFailure => Some(LAUNCH_FAILURE_MESSAGE),
            Self::Silent => Some(SILENT_MESSAGE),
            Self::Answered { .. } => None,
            Self::Failed(_) => None,
            Self::Cancelled => None,
            Self::Withdrawn => None,
        }
    }

    /// How far the request of the run that ended so came.
    fn send_end(&self) -> SendEnd {
        match self {
            Self::Answered { .. } => SendEnd::Answered,
            Self::Failed(failure) => SendEnd::of_failure(failure.kind),
            Self::Silent => SendEnd::MayStillArrive,
            Self::Cancelled => SendEnd::NotReached,
            Self::Withdrawn => SendEnd::NotReached,
            Self::GrantFailed => SendEnd::NotReached,
            Self::LaunchFailure => SendEnd::NotReached,
        }
    }
}

/// How the helper's process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelperEnd {
    Succeeded,
    /// It ran and failed.
    Failed,
    /// It was started, and nothing tells how it ended, or whether it has.
    Unknown,
    /// The person declined the administrator prompt.
    Declined,
    NotStarted,
}

/// What a helper that was to send a request did. `report` reads what it left, which says more than its exit code: that
/// is also 1 when a running bridge did not set its access list in `grant-access`.
fn send_result_from<R>(end: HelperEnd, report: impl FnOnce() -> std::io::Result<Report<R>>) -> ElevationResult<R> {
    match end {
        HelperEnd::Declined => return ElevationResult::Cancelled,
        HelperEnd::NotStarted => return ElevationResult::LaunchFailure,
        HelperEnd::Succeeded | HelperEnd::Failed | HelperEnd::Unknown => {}
    }
    match report() {
        Ok(Report::Answered { reply, superseded }) => ElevationResult::Answered { reply, superseded },
        Ok(Report::Failed(failure)) => ElevationResult::Failed(failure),
        // A send that did not take place cannot fail, so the grant before it did.
        Ok(Report::Withdrawn) if end == HelperEnd::Failed => ElevationResult::GrantFailed,
        Ok(Report::Withdrawn) => ElevationResult::Withdrawn,
        Err(e) => {
            error!(
                error = &e as &dyn std::error::Error,
                ?end,
                "the report of the elevated helper cannot be read"
            );
            ElevationResult::Silent
        }
    }
}

/// [`send_result_from`] for [`ElevatedRun::Grant`], whose exit code is all it reports.
fn grant_result_from<R>(end: HelperEnd) -> ElevationResult<R> {
    match end {
        HelperEnd::Succeeded => ElevationResult::Withdrawn,
        HelperEnd::Failed => ElevationResult::GrantFailed,
        HelperEnd::Unknown => ElevationResult::Silent,
        HelperEnd::Declined => ElevationResult::Cancelled,
        HelperEnd::NotStarted => ElevationResult::LaunchFailure,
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
            child: start_helper(&args),
            request,
            result_file,
        }
    }

    async fn ended<R: Reply>(self) -> ElevationResult<R> {
        match self {
            Self::Send {
                child,
                request,
                result_file,
            } => {
                let end = helper_ended(child, setup::ElevatedChild::wait).await;
                drop(request);
                send_result_from(end, || report::read_report(&result_file))
            }
            Self::Grant(child) => grant_result_from(helper_ended(child, setup::ElevatedChild::wait).await),
            Self::NoResultFile => ElevationResult::LaunchFailure,
        }
    }
}

/// Starts `hole bridge <args>` elevated.
fn start_helper(args: &[&str]) -> Result<setup::ElevatedChild, setup::SetupError> {
    let exe = setup::bridge_binary_path()
        .inspect_err(|e| error!(error = e as &dyn std::error::Error, "cannot resolve binary path"))?;
    let args: Vec<&str> = ["bridge"].iter().chain(args).copied().collect();
    setup::start_elevated(&exe, &args)
}

async fn helper_ended<C: Send + 'static>(
    started: Result<C, setup::SetupError>,
    wait: impl FnOnce(C) -> Result<(), setup::SetupError> + Send + 'static,
) -> HelperEnd {
    let has_run = started.is_ok();
    match setup::wait_elevated(started, wait).await {
        Ok(()) => HelperEnd::Succeeded,
        Err(setup::SetupError::Cancelled) => {
            info!("user cancelled elevation prompt");
            HelperEnd::Declined
        }
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "the elevated helper failed");
            match e {
                _ if !has_run => HelperEnd::NotStarted,
                setup::SetupError::ExitCode { .. } => HelperEnd::Failed,
                _ => HelperEnd::Unknown,
            }
        }
    }
}

#[cfg(test)]
#[path = "elevation_tests.rs"]
pub(crate) mod elevation_tests;
