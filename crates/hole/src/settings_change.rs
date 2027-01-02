//! One change to the system-wide settings, made from this app and kept by the bridge.

use std::future::Future;
use std::sync::Arc;

use hole_common::logging::redact_arm::arm_settings_change;
use hole_common::protocol::{BridgeResponse, PlainRequest};
use hole_common::settings::{SettingsChange, SettingsView};
use serde::Serialize;
use tauri::{AppHandle, Manager};
use tracing::{debug, error, warn};

use crate::asked::{AskedChange, FailureId, Message, Withdrawn};
use crate::bridge_client::{ClientError, SendFailureKind};
use crate::elevation::report::ChangeReply;
use crate::elevation::{prompt_elevation, ElevatedChange, ElevationResult};
use crate::questions::{InstallOffer, InstallStop, Questions};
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
    /// No bridge runs to take it. Holds why, as a clause.
    NotRunning(String),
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

impl From<InstallStop> for ChangeFailure {
    fn from(stop: InstallStop) -> Self {
        match stop {
            InstallStop::Withdrawn => Self::TakenBack,
            InstallStop::NotInstalled(prompt) => Self::NotInstalled(prompt.change_declined_error().into()),
            InstallStop::ChangeInProgress => Self::NotInstalled(CHANGE_IN_PROGRESS_ERROR.into()),
        }
    }
}

impl ChangeFailure {
    pub(crate) fn of(e: &ClientError) -> Self {
        match e {
            ClientError::PermissionDenied => Self::NotAdmitted,
            ClientError::Unavailable(_) => Self::NotRunning(e.to_string()),
            ClientError::StartRefused => Self::NotRunning(e.to_string()),
            ClientError::ChangeRejected { message } => Self::Rejected(message.clone()),
            _ => e
                .send_failure()
                .map_or_else(|| contract_breach(e), Self::of_send_failure),
        }
    }

    fn of_send_failure(kind: SendFailureKind) -> Self {
        match kind {
            SendFailureKind::NotReached => Self::NotReached,
            SendFailureKind::NotSent => Self::NotSent,
            SendFailureKind::Unanswered => Self::Unconfirmed,
            // After a version mismatch, the self-heal that replaces the bridge has begun.
            SendFailureKind::UnusableAnswer => Self::Unconfirmed,
        }
    }

    /// What an elevated run made of the change. `Ok`: the bridge keeps it.
    fn of_elevated_run(run: ElevationResult<ChangeReply>) -> Result<(), Self> {
        match run {
            // Nothing that is published depends on the settings.
            ElevationResult::Answered { reply, superseded: _ } => match reply {
                ChangeReply::Kept => Ok(()),
                ChangeReply::Rejected(reason) => Err(Self::Rejected(reason)),
                ChangeReply::NotStored(text) => Err(Self::NotStored(text)),
            },
            ElevationResult::Failed(failure) => Err(Self::of_send_failure(failure.kind)),
            ElevationResult::Silent => Err(Self::Unconfirmed),
            ElevationResult::Cancelled => Err(Self::NotAdmitted),
            ElevationResult::Withdrawn => Err(Self::TakenBack),
            ElevationResult::GrantFailed => Err(Self::NotSent),
            ElevationResult::LaunchFailure => Err(Self::NotSent),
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
            Self::NotRunning(why) => format!("{why}. The change was not saved."),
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
            Self::NotRunning(_) => Some(asked.failed()),
            Self::NotSent => Some(asked.failed()),
            Self::Unconfirmed => Some(asked.failed()),
            Self::TakenBack => None,
        }
    }
}

// ChangeAnswer ========================================================================================================

/// How a change that the dashboard has handed over ended, for the page it was made in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChangeAnswer {
    Kept,
    /// What ends the Exit tells of it, if the app stays.
    TakenBack,
    Failed(PageFailure),
}

/// A failure for the page to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PageFailure {
    pub text: String,
    /// What the page confirms once it has shown it ([`failure_shown`](crate::commands::failure_shown)). `None` if the
    /// person gets a message in any case.
    pub id: Option<FailureId>,
}

/// Ends `asked` with this `result`. Answers what its page shows, and the message to show now: the page is gone, or the
/// failure has ended an Exit, before which the person may have closed it. Any other failure is the page's to show, and
/// becomes a message if the page goes before it has confirmed that ([`Asks::page_gone`](crate::asked::Asks::page_gone)).
pub(crate) fn end(asked: &AskedChange, result: Result<(), ChangeFailure>) -> (ChangeAnswer, Option<(String, Message)>) {
    let Err(failure) = result else {
        return (ChangeAnswer::Kept, None);
    };
    let Some(failed) = failure.of_asked(asked) else {
        return (ChangeAnswer::TakenBack, None);
    };
    let text = failure.text();
    let in_page = match failed.ends_exit() {
        true => Err(failed),
        false => asked.tell_in_page(&text, failed),
    };
    let (id, message) = match in_page {
        Ok(id) => (Some(id), None),
        Err(told) => (None, Some((text.clone(), told))),
    };
    (ChangeAnswer::Failed(PageFailure { text, id }), message)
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
        &state.questions,
        asked,
        change,
        || install_gate_for(supervised, crate::setup::bridge_install_status),
        |offer, prompt| {
            let installed = crate::setup::prompt_bridge_install(app.clone(), offer, prompt);
            in_the_background(installed, || false)
        },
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
            in_the_background(elevated, || ElevationResult::Silent)
        },
    )
    .await
}

/// Makes a change of the theme, which `store` keeps. `store` may block: another app of this account may be writing.
/// `announce` then tells the dashboard that is open by now, which may not be the one that the change was made in.
pub(crate) async fn change_theme(
    asked: &AskedChange,
    store: impl FnOnce() -> Result<(), ChangeFailure> + Send + 'static,
    announce: impl FnOnce(),
) -> Result<(), ChangeFailure> {
    asked.earlier_changes_over().await;
    if asked.is_withdrawn() {
        return Err(ChangeFailure::TakenBack);
    }
    tokio::task::spawn_blocking(store).await.unwrap_or_else(|e| {
        error!(error = &e as &dyn std::error::Error, "the save of the theme panicked");
        Err(ChangeFailure::Unconfirmed)
    })?;
    announce();
    Ok(())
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

/// [`change`], given what the service's state asks for, and the two questions to the person: `install` says whether the
/// service is there now, and `elevate` sends the request with administrator rights. A change made meanwhile waits, and
/// asks for itself afterwards.
#[allow(clippy::too_many_arguments)]
async fn change_through<I, E>(
    link: &BridgeLink,
    settings: &SettingsCell,
    questions: &Questions,
    asked: &Arc<AskedChange>,
    change: SettingsChange,
    gate: impl Fn() -> InstallGate,
    install: impl FnOnce(InstallOffer, InstallPrompt) -> I,
    elevate: impl FnOnce(ElevatedChange) -> E,
) -> Result<Option<SettingsView>, ChangeFailure>
where
    I: Future<Output = bool>,
    E: Future<Output = ElevationResult<ChangeReply>>,
{
    asked.earlier_changes_over().await;
    if asked.is_withdrawn() {
        return Err(ChangeFailure::TakenBack);
    }
    match gate() {
        InstallGate::Proceed => {}
        InstallGate::Prompt(_) => answer(asked, || questions.offer_install(asked.ticket(), &gate, install)).await??,
        InstallGate::ChangeInProgress => return Err(ChangeFailure::NotInstalled(CHANGE_IN_PROGRESS_ERROR.into())),
    }
    let failure = match send_change(link, settings, change.clone()).await {
        Ok(view) => return Ok(Some(view)),
        Err(ChangeFailure::NotAdmitted) => {
            let request = ElevatedChange(Arc::clone(asked), change);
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

/// The person's answer to `question`, unless an Exit takes the change back first. `question` may start a task or a helper
/// when it is called, so it is called once the change is marked as the person's to answer, and not at all if an Exit is
/// under way.
async fn answer<F: Future>(asked: &AskedChange, question: impl FnOnce() -> F) -> Result<F::Output, Withdrawn> {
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
