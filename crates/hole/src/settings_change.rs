//! One change to the system-wide settings, made from this app and kept by the bridge.

use std::future::Future;
use std::sync::Arc;

use hole_common::logging::redact_arm::arm_settings_change;
use hole_common::protocol::{BridgeResponse, PlainRequest};
use hole_common::settings::{SettingsChange, SettingsView};
use tauri::{AppHandle, Manager};
use tracing::{debug, error, warn};

use crate::asked::{AskedChange, Message, Withdrawn};
use crate::bridge_client::ClientError;
use crate::elevation::{prompt_elevation, ElevationRequest, ElevationResult};
use crate::setup::{InstallGate, InstallPrompt, CHANGE_IN_PROGRESS_ERROR};
use crate::state::{AppState, BridgeLink, SettingsCell};
use crate::tray::{self, decide_elevation, install_gate_for, ElevationDecision, Prompts};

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
    /// Not sent: the app was going.
    TakenBack,
}

impl From<Withdrawn> for ChangeFailure {
    fn from(_: Withdrawn) -> Self {
        Self::TakenBack
    }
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
            Self::TakenBack => "Hole was about to close, so the change was not saved.".into(),
        }
    }

    /// Records that `asked` has ended so, for an Exit that waits for it. `None` if nothing has failed: an Exit took the
    /// change back.
    pub(crate) fn of_asked(&self, asked: &AskedChange) -> Option<Message> {
        match self {
            Self::NotAdmitted => Some(asked.failed()),
            Self::NotInstalled(_) => Some(asked.failed()),
            Self::Rejected(_) => Some(asked.failed()),
            Self::NotStored(_) => Some(asked.failed()),
            Self::NotReached => Some(asked.failed()),
            Self::NotSent => Some(asked.failed()),
            Self::Unconfirmed => Some(asked.failed()),
            Self::TakenBack => None,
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
/// settings. Keep `asked` until a failure has been [recorded](ChangeFailure::of_asked).
pub(crate) async fn change(
    app: &AppHandle,
    asked: &Arc<AskedChange>,
    change: SettingsChange,
) -> Result<Option<SettingsView>, ChangeFailure> {
    let state = app.state::<AppState>();
    let supervised = state.bridge_is_externally_supervised();
    change_through(
        &state.link,
        &state.settings,
        asked,
        change,
        || install_gate_for(supervised, crate::setup::bridge_install_status),
        |prompt| in_the_background(crate::setup::prompt_bridge_install(app.clone(), prompt), || false),
        |request| {
            let (app, asked) = (app.clone(), Arc::clone(asked));
            let elevated = async move {
                match decide_elevation(supervised, Prompts::Allowed, false) {
                    ElevationDecision::Elevate => {
                        let ended = prompt_elevation(&app, request).await;
                        // Nobody waits for the answer to a change that was taken back.
                        if let Some(text) = ended.failed_grant().filter(|_| asked.is_withdrawn()) {
                            tray::show_message(&app, "Settings", text.into(), asked.told());
                        }
                        ended
                    }
                    ElevationDecision::Decline(why) => {
                        debug!("a settings change needs elevation but declining: {why}");
                        ElevationResult::Cancelled
                    }
                }
            };
            in_the_background(elevated, || ElevationResult::LaunchFailure)
        },
    )
    .await
}

/// A question to the person, in a task of its own: what they agree to is carried out though an Exit has taken the change
/// back and nobody waits for the answer.
fn in_the_background<T: Send + 'static>(
    question: impl Future<Output = T> + Send + 'static,
    failed: impl FnOnce() -> T,
) -> impl Future<Output = T> {
    let question = tauri::async_runtime::spawn(question);
    async move {
        question.await.unwrap_or_else(|e| {
            error!(
                error = &e as &dyn std::error::Error,
                "a question about a settings change did not finish"
            );
            failed()
        })
    }
}

/// The dashboard shows why a change failed. Where that has ended an Exit, a message of its own says it too: no dashboard
/// may be open any more.
pub(crate) fn tell_if_it_ended_an_exit(app: &AppHandle, text: &str, failed: Message) {
    if failed.ends_exit() {
        tray::show_message(app, "Settings", text.into(), failed);
    }
}

/// [`change`], given what the service's state asks for, and the two questions to the person: `install` says whether the
/// service is there now, and `elevate` sends the request with administrator rights. A change made meanwhile waits, and
/// asks for itself afterwards.
async fn change_through<I, E>(
    link: &BridgeLink,
    settings: &SettingsCell,
    asked: &Arc<AskedChange>,
    change: SettingsChange,
    gate: impl FnOnce() -> InstallGate,
    install: impl FnOnce(InstallPrompt) -> I,
    elevate: impl FnOnce(ElevationRequest<'static>) -> E,
) -> Result<Option<SettingsView>, ChangeFailure>
where
    I: Future<Output = bool>,
    E: Future<Output = ElevationResult>,
{
    let _turn = settings.change_turn().await;
    if asked.is_withdrawn() {
        return Err(ChangeFailure::TakenBack);
    }
    match gate() {
        InstallGate::Proceed => {}
        InstallGate::Prompt(prompt) => {
            if !answer(asked, || install(prompt)).await? {
                return Err(ChangeFailure::NotInstalled(prompt.change_declined_error().into()));
            }
        }
        InstallGate::ChangeInProgress => return Err(ChangeFailure::NotInstalled(CHANGE_IN_PROGRESS_ERROR.into())),
    }
    let failure = match send_change(link, settings, change.clone()).await {
        Ok(view) => return Ok(Some(view)),
        Err(ChangeFailure::NotAdmitted) => {
            let request = ElevationRequest::Change(Arc::clone(asked), change);
            match ChangeFailure::of_elevated_run(answer(asked, || elevate(request)).await?) {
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

/// The person's answer to `question`, unless an Exit takes the change back first.
async fn answer<T, F: Future<Output = T>>(asked: &AskedChange, question: impl FnOnce() -> F) -> Result<T, Withdrawn> {
    asked.asks_the_person()?;
    let answer = tokio::select! {
        biased;
        answer = question() => answer,
        () = asked.withdrawn() => return Err(Withdrawn),
    };
    asked.answered()?;
    Ok(answer)
}

#[cfg(test)]
#[path = "settings_change_tests.rs"]
mod settings_change_tests;
