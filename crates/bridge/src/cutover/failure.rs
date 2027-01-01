//! Why an update request launched no cutover, and what the client and bridge.log are told of it.

use std::error::Error;
use std::io;

use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use hole_common::protocol::ErrorResponse;
use hole_common::update_asset::UpdateRefusal;
use hole_common::verify::VerifyError;
use tokio::task::JoinError;
use util::versioned_file::StoreError;

use crate::cutover::app_dest::DestinationError;
use crate::cutover::extract::{StageError, StagingFoldersError};
use crate::lifecycle::AdmissionError;
use crate::unsafe_folders::{first_error, UnsafeFolders};

/// Why an update request launched no cutover. It becomes an answer only as an [`UpdateApplyError`], which logs it.
///
/// No text of its own holds a path. [`Self::cause_in_log`] says what the log may have of the error beneath.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UpdateFailure {
    #[error("the update request cannot be read")]
    Request(#[source] JsonRejection),
    #[error("the service cannot use its log folder, where an update puts its marker")]
    LogFolder,
    #[error("a cutover is already in progress")]
    CutoverInProgress,
    #[error("the bridge cannot read its own version")]
    OwnVersion,
    #[error("this bridge does not take the archive")]
    Archive(#[source] UpdateRefusal),
    #[error("an update with no standing cover expected requires explicit consent")]
    Consent,
    #[error("invalid update destination")]
    Destination(#[source] DestinationError),
    #[error("the update has nowhere to stage")]
    StagingFolders(#[source] StagingFoldersError),
    /// This process cannot be named in a marker.
    #[error("cutover marker write failed")]
    Driver(#[source] io::Error),
    #[error("cutover marker write failed")]
    Marker(#[source] StoreError),
    #[error("the update is not taken on")]
    Stopping(#[source] AdmissionError),
    #[error("the update payload is not a readable file")]
    PayloadSource(#[source] io::Error),
    #[error("payload staging failed")]
    PayloadCopy(#[source] io::Error),
    #[error("payload verification failed")]
    Verification(#[source] VerifyError),
    #[error("update extraction failed")]
    Extraction(#[source] io::Error),
    #[error("cutover failed to start")]
    Launch(#[source] io::Error),
    #[error("the update did not finish")]
    Panicked(#[source] JoinError),
}

/// What the line in bridge.log has of the error beneath an [`UpdateFailure`]. The line holds no path; the rest is a debug
/// line.
enum CauseInLog {
    Whole,
    /// Its text can hold a path of Hole's own. The system's error under it does not.
    SystemError,
    DebugOnly,
}

/// The answer to an update through a bridge that is not the installed service.
pub(crate) const UPDATE_NEEDS_THE_SERVICE: &str =
    "an update needs Hole's installed service, and this bridge was started by hand";

/// The answer to an update of a service that cannot use its log folder, where an update puts its marker.
pub(crate) const UPDATE_NEEDS_THE_LOG_FOLDER: &str = "Hole cannot use its log folder, so it cannot install an update. \
    To fix this, delete that folder, restart the computer and update again.";

impl UpdateFailure {
    fn cause_in_log(&self) -> CauseInLog {
        match self {
            // It quotes the request.
            Self::Request(_) => CauseInLog::DebugOnly,
            Self::LogFolder => CauseInLog::Whole,
            Self::CutoverInProgress => CauseInLog::Whole,
            Self::OwnVersion => CauseInLog::Whole,
            Self::Archive(_) => CauseInLog::Whole,
            Self::Consent => CauseInLog::Whole,
            Self::Destination(_) => CauseInLog::Whole,
            Self::StagingFolders(_) => CauseInLog::SystemError,
            Self::Driver(_) => CauseInLog::Whole,
            Self::Marker(_) => CauseInLog::Whole,
            Self::Stopping(_) => CauseInLog::Whole,
            Self::PayloadSource(_) => CauseInLog::DebugOnly,
            Self::PayloadCopy(_) => CauseInLog::Whole,
            Self::Verification(_) => CauseInLog::Whole,
            Self::Extraction(_) => CauseInLog::SystemError,
            Self::Launch(_) => CauseInLog::Whole,
            // The panic hook has logged the message.
            Self::Panicked(_) => CauseInLog::DebugOnly,
        }
    }

    /// The system's error under this failure. An [`UnsafeFolders`] has its errors beside its text, not as its source.
    fn system_error(&self) -> Option<io::Error> {
        let folders = || first_error(&util::error::find::<UnsafeFolders>(self)?.folders);
        let code = util::error::raw_os_error(self).or_else(|| util::error::raw_os_error(folders()?));
        code.map(io::Error::from_raw_os_error)
    }

    fn log(&self) {
        const ENDED: &str = "the update ended without a cutover";
        let whole = self as &dyn Error;
        match self.cause_in_log() {
            CauseInLog::Whole => tracing::warn!(error = whole, "{ENDED}"),
            CauseInLog::SystemError => {
                tracing::warn!(reason = %self, system_error = self.system_error().map(tracing::field::display), "{ENDED}");
                tracing::debug!(error = whole, "why the update ended");
            }
            CauseInLog::DebugOnly => {
                tracing::warn!(reason = %self, "{ENDED}");
                tracing::debug!(error = whole, "why the update ended");
            }
        }
    }

    /// What the client is told. The app shows a message as it is, so the only paths in one are the system folders that
    /// an administrator has to repair ([`UnsafeFolders`]).
    fn answer(self) -> UpdateApplyError {
        let (status, message) = match &self {
            Self::Request(rejection) => (rejection.status(), self.to_string()),
            Self::LogFolder => (
                StatusCode::INTERNAL_SERVER_ERROR,
                UPDATE_NEEDS_THE_LOG_FOLDER.to_owned(),
            ),
            Self::CutoverInProgress => (StatusCode::CONFLICT, self.to_string()),
            Self::OwnVersion => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
            Self::Archive(refusal) => return UpdateApplyError::Refused(refusal.clone()),
            // A precondition that the client did not meet, not a fault of the server's.
            Self::Consent => (StatusCode::FORBIDDEN, self.to_string()),
            Self::Destination(e) => (StatusCode::BAD_REQUEST, format!("{self}: {e}")),
            Self::StagingFolders(StagingFoldersError::InstallFolder(e)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not resolve the update's staging folders: {e}"),
            ),
            Self::StagingFolders(StagingFoldersError::NotTheService(_)) => {
                (StatusCode::INTERNAL_SERVER_ERROR, UPDATE_NEEDS_THE_SERVICE.to_owned())
            }
            Self::StagingFolders(StagingFoldersError::Unsafe(folders)) => {
                (StatusCode::INTERNAL_SERVER_ERROR, folders.instructions())
            }
            Self::Driver(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{self}: {e}")),
            Self::Marker(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{self}: {e}")),
            Self::Stopping(e) => (StatusCode::CONFLICT, e.to_string()),
            Self::PayloadSource(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
            Self::PayloadCopy(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{self}: {e}")),
            // The bridge does not trust the app, so this is a corrupt or forged payload that the user must see as such,
            // not a fault of the server's.
            Self::Verification(e) => (StatusCode::UNPROCESSABLE_ENTITY, format!("{self}: {e}")),
            Self::Extraction(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                UnsafeFolders::instructions_in(e).unwrap_or_else(|| self.to_string()),
            ),
            Self::Launch(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{self}: {e}")),
            Self::Panicked(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
        };
        UpdateApplyError::Failed((status, Json(ErrorResponse { message })))
    }
}

impl From<StageError> for UpdateFailure {
    fn from(error: StageError) -> Self {
        match error {
            StageError::Source(e) => Self::PayloadSource(e),
            StageError::Copy(e) => Self::PayloadCopy(e),
            StageError::Refused(refused) => Self::Stopping(refused),
        }
    }
}

/// The answer to an update that launched no cutover. Made from an [`UpdateFailure`], which is logged then.
#[derive(Debug)]
pub(crate) enum UpdateApplyError {
    /// This bridge does not take the archive.
    Refused(UpdateRefusal),
    Failed((StatusCode, Json<ErrorResponse>)),
}

impl From<UpdateFailure> for UpdateApplyError {
    fn from(failure: UpdateFailure) -> Self {
        failure.log();
        failure.answer()
    }
}

impl IntoResponse for UpdateApplyError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Refused(refusal) => (StatusCode::PRECONDITION_FAILED, Json(refusal)).into_response(),
            Self::Failed(failure) => failure.into_response(),
        }
    }
}

#[cfg(test)]
#[path = "failure_tests.rs"]
mod failure_tests;
