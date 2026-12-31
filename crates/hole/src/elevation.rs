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

use std::future::Future;

use crate::bridge_state::PERMISSION_REQUIRED;
use crate::setup;
use crate::state::AppState;
use hole_common::protocol::BridgeRequest;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
use tracing::{error, info};

/// What an elevated run does with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevatedRunKind {
    /// Sends it.
    Send,
    /// Gives the user permanent access, and sends it (one UAC prompt for both).
    GrantAccessAndSend,
}

/// Runs a request that the bridge refused this account with administrator rights, after [`explain_elevation`].
///
/// Called when a disconnect or a settings change fails with PermissionDenied; a connect goes through
/// [`elevate_unless_cancelled`]. Returns an [`ElevationResult`] distinguishing success, a propagated bridge error, a
/// post-elevation transport failure, a cancelled prompt, and a launch failure.
pub async fn prompt_elevation(app: &AppHandle, request: BridgeRequest) -> ElevationResult {
    let kind = explain_elevation(app).await;
    run_elevated_request(kind, &request).await
}

/// Asks the person how to go on: `explain` returns once they answered, however long that takes. Then runs `run`, unless
/// `cancelled` by now. `None`: it was.
pub async fn elevate_unless_cancelled<R: Future<Output = ElevationResult>>(
    explain: impl Future<Output = ElevatedRunKind>,
    cancelled: impl FnOnce() -> bool,
    run: impl FnOnce(ElevatedRunKind) -> R,
) -> Option<ElevationResult> {
    let kind = explain.await;
    if cancelled() {
        return None;
    }
    Some(run(kind).await)
}

/// If this is the first time PermissionDenied is encountered, shows a single dialog explaining the situation and
/// offering permanent access. On subsequent encounters (`elevation_prompt_shown` is `true` in the account's settings),
/// skips the dialog: the UAC prompt of the run is all the person sees.
pub async fn explain_elevation(app: &AppHandle) -> ElevatedRunKind {
    let state = app.state::<AppState>();

    if state.user_store.load().elevation_prompt_shown {
        return ElevatedRunKind::Send;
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

    match grant {
        true => ElevatedRunKind::GrantAccessAndSend,
        false => ElevatedRunKind::Send,
    }
}

/// Runs the elevated helper, whose UAC prompt the system shows.
pub async fn run_elevated_request(kind: ElevatedRunKind, request: &BridgeRequest) -> ElevationResult {
    match kind {
        ElevatedRunKind::Send => run_elevated_send(request, "ipc-send", "--request-file").await,
        // Group membership grant, DACL update, and IPC command proxy.
        ElevatedRunKind::GrantAccessAndSend => run_elevated_send(request, "grant-access", "--then-send-file").await,
    }
}

/// Base64-encode a BridgeRequest (test helper for the `--base64` CLI flag).
#[cfg(test)]
pub fn encode_request(request: &BridgeRequest) -> String {
    use base64::Engine;
    let json = serde_json::to_vec(request).expect("BridgeRequest serialization cannot fail");
    base64::engine::general_purpose::STANDARD.encode(&json)
}

/// Write a BridgeRequest as JSON to a temp file with restrictive permissions.
///
/// Returns a [`TempPath`](tempfile::TempPath) that auto-deletes the file on drop. The file handle is
/// closed so the elevated subprocess can open it (required on Windows).
fn write_request_file(request: &BridgeRequest) -> std::io::Result<tempfile::TempPath> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(&mut file, request).map_err(std::io::Error::other)?;
    file.flush()?;
    Ok(file.into_temp_path())
}

/// Read a BridgeRequest from a JSON file and delete it.
///
/// The file is deleted after reading as defense-in-depth (the writer's `TempPath`
/// also deletes on drop, but the writer process may crash before cleanup).
///
/// The parse arm never carries `serde_json::Error`'s own `Display`: it echoes
/// the input around the failure, and this file is a whole `BridgeRequest` — a
/// `Password` and a `ServerAddress` in transit. Both callers report it with
/// `cli_log!(error, "{e}")`, which is stderr *plus* `tracing::error!` -> the
/// log file -> the support bundle, and `arm_request_redaction` runs only once
/// the parse has succeeded, so this arm has no sink-level backstop. Sibling of
/// `cli::decode_b64_request`, which takes the same payload through `--base64`.
pub fn read_request_file(path: &std::path::Path) -> Result<BridgeRequest, String> {
    let content =
        std::fs::read_to_string(path).map_err(|e| format!("failed to read request file {}: {e}", path.display()))?;
    let _ = std::fs::remove_file(path);
    serde_json::from_str(&content).map_err(|e| {
        format!(
            "invalid request JSON in {}: {}",
            path.display(),
            hole_common::config::describe_parse_error(&e)
        )
    })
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
}

/// Child-side: serialize the outcome (truncating the empty file the parent made).
pub fn write_result_file(path: &std::path::Path, outcome: &ElevatedOutcome) -> std::io::Result<()> {
    let json = serde_json::to_vec(outcome).map_err(std::io::Error::other)?;
    std::fs::write(path, json)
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
    LaunchFailure,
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
        };
    }
    match run {
        Ok(()) => ElevationResult::Success,
        Err(crate::setup::SetupError::Cancelled) => ElevationResult::Cancelled,
        Err(_) => ElevationResult::LaunchFailure,
    }
}

/// Parent-side: create an empty result file and close the handle so the elevated
/// child can open it (Windows). Auto-deletes on drop.
fn write_result_file_target() -> std::io::Result<tempfile::TempPath> {
    Ok(tempfile::NamedTempFile::new()?.into_temp_path())
}

/// Spawn `hole bridge <subcommand> <req_flag> <req> --result-file <res>` elevated
/// and map the run + result file into an `ElevationResult`. Both temp files stay
/// alive on this stack across the blocking call; the result is read before they
/// drop (the request file is kept alive only to outlive the child that reads it).
async fn run_elevated_send(request: &BridgeRequest, subcommand: &str, req_flag: &str) -> ElevationResult {
    let exe = match setup::bridge_binary_path() {
        Ok(p) => p,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "cannot resolve binary path");
            return ElevationResult::LaunchFailure;
        }
    };
    let request_file = match write_request_file(request) {
        Ok(f) => f,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "failed to write request file");
            return ElevationResult::LaunchFailure;
        }
    };
    let result_file = match write_result_file_target() {
        Ok(f) => f,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "failed to create result file");
            return ElevationResult::LaunchFailure;
        }
    };

    let request_path = request_file.to_string_lossy().to_string();
    let result_path = result_file.to_string_lossy().to_string();
    let sub_owned = subcommand.to_string();
    let flag_owned = req_flag.to_string();

    let join = tokio::task::spawn_blocking(move || {
        setup::run_elevated(
            &exe,
            &[
                "bridge",
                &sub_owned,
                &flag_owned,
                &request_path,
                "--result-file",
                &result_path,
            ],
        )
    })
    .await;

    let run_result: Result<(), setup::SetupError> = match join {
        Ok(r) => r,
        Err(e) => {
            error!(error = &e as &dyn std::error::Error, "spawn_blocking panicked");
            return ElevationResult::LaunchFailure;
        }
    };
    match &run_result {
        Ok(()) => {}
        Err(setup::SetupError::Cancelled) => info!("user cancelled elevation prompt"),
        Err(e) => error!(error = e as &dyn std::error::Error, "elevated {subcommand} failed"),
    }

    // Read the child's answer before the TempPaths drop (request_file is kept
    // alive only to outlive the child that read it).
    let file = read_result_file(&result_file).ok();
    drop(request_file);
    elevation_result_from(run_result.as_ref().map(|_| ()), file)
}

#[cfg(test)]
#[path = "elevation_tests.rs"]
mod elevation_tests;
