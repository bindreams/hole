//! One change to the system-wide settings, made from this app and kept by the bridge.

use std::future::Future;

use hole_common::logging::redact_arm::arm_settings_change;
use hole_common::protocol::{BridgeResponse, PlainRequest};
use hole_common::settings::{SettingsChange, SettingsView};
use tauri::{AppHandle, Manager};
use tracing::{debug, error, warn};

use crate::bridge_client::ClientError;
use crate::elevation::{prompt_elevation, ElevationRequest, ElevationResult};
use crate::setup::{InstallGate, InstallPrompt, CHANGE_IN_PROGRESS_ERROR};
use crate::state::{AppState, BridgeLink, SettingsCell};
use crate::tray::{decide_elevation, install_gate_for, ElevationDecision, Prompts};

// ChangeFailure =======================================================================================================

/// Why a change is not known to be kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChangeFailure {
    /// This account may not use the bridge, and the person gave no administrator permission.
    NotAdmitted,
    /// Hole's service cannot take a change until someone installs, repairs or enables it. Holds what to tell the
    /// person.
    NotInstalled(String),
    /// The bridge refused it. Holds the bridge's reason.
    Rejected(String),
    /// The bridge could not store it. Holds what the bridge tells the person.
    NotStored(String),
    /// It never reached the bridge.
    NotReached,
    /// It could not be sent, which is a bug or a helper that did not start.
    NotSent,
    /// It may be stored or not.
    Unconfirmed,
}

impl ChangeFailure {
    pub(crate) fn of(e: &ClientError) -> Self {
        match e {
            ClientError::PermissionDenied => Self::NotAdmitted,
            ClientError::Connection(_) => Self::NotReached,
            ClientError::Closed(_) => Self::NotReached,
            ClientError::NotSent(_) => Self::NotSent,
            ClientError::Transport(_) => Self::Unconfirmed,
            ClientError::UnusableReply(_) => Self::Unconfirmed,
            // The self-heal that replaces the bridge has begun.
            ClientError::VersionMismatch { .. } => Self::Unconfirmed,
            ClientError::ChangeRejected { message } => Self::Rejected(message.clone()),
            ClientError::ConsentRequired { .. } => contract_breach(e),
            ClientError::CutoverInProgress { .. } => contract_breach(e),
            ClientError::PayloadVerificationFailed { .. } => contract_breach(e),
            ClientError::UpdateRefused(_) => contract_breach(e),
            ClientError::InvalidUpdateDestination { .. } => contract_breach(e),
            ClientError::ConcurrentStart => contract_breach(e),
            ClientError::WithdrawnUnsent => contract_breach(e),
            ClientError::Withdrawn => contract_breach(e),
        }
    }

    /// What an elevated run made of the change. `Ok`: the bridge keeps it.
    fn of_elevated_run(run: ElevationResult) -> Result<(), Self> {
        match run {
            ElevationResult::Success => Ok(()),
            ElevationResult::ChangeRejected(message) => Err(Self::Rejected(message)),
            ElevationResult::BridgeError(message) => Err(Self::NotStored(message)),
            // The helper names its failure only in words, and some of them mean that the change was sent.
            ElevationResult::Transport(_) => Err(Self::Unconfirmed),
            ElevationResult::Cancelled => Err(Self::NotAdmitted),
            ElevationResult::LaunchFailure => Err(Self::NotSent),
            ElevationResult::StartFailed(_) => Err(contract_breach(&run)),
            ElevationResult::StopFailed(_) => Err(contract_breach(&run)),
            ElevationResult::ConcurrentStart => Err(contract_breach(&run)),
            ElevationResult::Withdrawn => Err(contract_breach(&run)),
            ElevationResult::GrantFailed => Err(contract_breach(&run)),
        }
    }

    /// What the person is told.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::NotAdmitted => {
                "Your account does not have permission to change Hole's settings. The change was not saved.".into()
            }
            Self::NotInstalled(text) => text.clone(),
            Self::Rejected(reason) => format!("Hole refused the change: {reason}."),
            Self::NotStored(text) => text.clone(),
            Self::NotReached => "Hole's service did not answer; the change was not saved.".into(),
            Self::NotSent => "Hole could not send the change.".into(),
            Self::Unconfirmed => "Hole could not confirm the change.".into(),
        }
    }
}

/// Another request's answer to a settings change.
fn contract_breach(answer: &dyn std::fmt::Debug) -> ChangeFailure {
    error!(?answer, "a settings change is never answered with this");
    debug_assert!(false, "a settings change is never answered with {answer:?}");
    ChangeFailure::Unconfirmed
}

// Sending =============================================================================================================

/// Sends `change` to the bridge and keeps the settings it answers. The addresses the change brings are armed first.
pub(crate) async fn send_change(
    link: &BridgeLink,
    settings: &SettingsCell,
    change: SettingsChange,
) -> Result<SettingsView, ChangeFailure> {
    arm_settings_change(&change);
    match settings.send(link, PlainRequest::ChangeSettings(change)).await {
        Ok(BridgeResponse::Settings(view)) => Ok(view),
        Ok(BridgeResponse::Error { message }) => Err(ChangeFailure::NotStored(message)),
        Ok(other) => Err(contract_breach(&other)),
        Err(e) => {
            warn!(error = &e as &dyn std::error::Error, "settings change not confirmed");
            Err(ChangeFailure::of(&e))
        }
    }
}

/// Makes `change` for the person at this app. What stands in a Connect's way stands in this one's: a missing or
/// disabled service, and an account the bridge does not admit. The person is asked about either.
///
/// Answers the settings after the change, or `None` when the bridge keeps the change and does not show this account the
/// settings.
pub(crate) async fn change(app: &AppHandle, change: SettingsChange) -> Result<Option<SettingsView>, ChangeFailure> {
    let state = app.state::<AppState>();
    let supervised = state.bridge_is_externally_supervised();
    change_through(
        &state.link,
        &state.settings,
        change,
        || install_gate_for(supervised, crate::setup::bridge_install_status),
        |prompt| crate::setup::prompt_bridge_install(app.clone(), prompt),
        |request| async move {
            match decide_elevation(supervised, Prompts::Allowed, false) {
                ElevationDecision::Elevate => prompt_elevation(app, ElevationRequest::Plain(Box::new(request))).await,
                ElevationDecision::Decline(why) => {
                    debug!("a settings change needs elevation but declining: {why}");
                    ElevationResult::Cancelled
                }
            }
        },
    )
    .await
}

/// [`change`], given what the service's state asks for, and the two questions to the person: `install` says whether the
/// service is there now, and `elevate` sends the request with administrator rights. A change made meanwhile waits, and
/// asks for itself afterwards.
async fn change_through<I, E>(
    link: &BridgeLink,
    settings: &SettingsCell,
    change: SettingsChange,
    gate: impl FnOnce() -> InstallGate,
    install: impl FnOnce(InstallPrompt) -> I,
    elevate: impl FnOnce(PlainRequest) -> E,
) -> Result<Option<SettingsView>, ChangeFailure>
where
    I: Future<Output = bool>,
    E: Future<Output = ElevationResult>,
{
    let _turn = settings.change_turn().await;
    match gate() {
        InstallGate::Proceed => {}
        InstallGate::Prompt(prompt) => {
            if !install(prompt).await {
                return Err(ChangeFailure::NotInstalled(prompt.change_declined_error().into()));
            }
        }
        InstallGate::ChangeInProgress => return Err(ChangeFailure::NotInstalled(CHANGE_IN_PROGRESS_ERROR.into())),
    }
    let failure = match send_change(link, settings, change.clone()).await {
        Ok(view) => return Ok(Some(view)),
        Err(ChangeFailure::NotAdmitted) => {
            match ChangeFailure::of_elevated_run(elevate(PlainRequest::ChangeSettings(change)).await) {
                Ok(()) => return Ok(settings.fetch(link).await),
                Err(failure) => failure,
            }
        }
        Err(failure) => failure,
    };
    warn!(?failure, "settings change failed");
    if failure == ChangeFailure::Unconfirmed {
        settings.fetch(link).await;
    }
    Err(failure)
}

#[cfg(test)]
#[path = "settings_change_tests.rs"]
mod settings_change_tests;
