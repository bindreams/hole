//! The questions to the person: one is on the screen at a time, an administrator prompt included. A question outlives the
//! request it was for, since an Exit takes the request back and cannot close the question.

use std::future::Future;
use std::sync::Arc;

use crate::asked::{Ticket, Withdrawn};
use crate::setup::{InstallGate, InstallPrompt};

#[derive(Debug, Default)]
pub struct Questions(Arc<tokio::sync::Mutex<()>>);

/// Hold it until the question, and every one that follows from its answer, has left the screen.
#[derive(Debug)]
#[must_use = "dropped, it lets the next question open"]
pub struct QuestionTurn(#[allow(dead_code)] tokio::sync::OwnedMutexGuard<()>);

impl Questions {
    /// Waits for the questions asked before.
    pub async fn turn(&self) -> QuestionTurn {
        QuestionTurn(Arc::clone(&self.0).lock_owned().await)
    }

    /// As [`turn`](Self::turn), for a question about a request, until that is taken back.
    pub async fn turn_for(&self, request: &Ticket) -> Result<QuestionTurn, Withdrawn> {
        tokio::select! {
            biased;
            () = request.withdrawn() => Err(Withdrawn),
            turn = self.turn() => Ok(turn),
        }
    }

    /// Offers the person what `gate` asks for. It is asked again once the question's turn has come: an answer to an
    /// earlier question may have put the service right. `install` says whether the service is there now.
    pub async fn offer_install<I: Future<Output = bool>>(
        &self,
        request: &Ticket,
        gate: impl FnOnce() -> InstallGate,
        install: impl FnOnce(QuestionTurn, InstallPrompt) -> I,
    ) -> Result<(), InstallStop> {
        let turn = self.turn_for(request).await?;
        match gate() {
            InstallGate::Proceed => Ok(()),
            InstallGate::Prompt(prompt) => match install(turn, prompt).await {
                true => Ok(()),
                false => Err(InstallStop::NotInstalled(prompt)),
            },
            InstallGate::ChangeInProgress => Err(InstallStop::ChangeInProgress),
        }
    }
}

/// Why the service is not there after an offer to install it.
#[derive(Debug, PartialEq, Eq)]
pub enum InstallStop {
    /// The request was taken back before its question opened.
    Withdrawn,
    /// The person declined, or the installation failed.
    NotInstalled(InstallPrompt),
    /// See [`InstallGate::ChangeInProgress`].
    ChangeInProgress,
}

impl From<Withdrawn> for InstallStop {
    fn from(_: Withdrawn) -> Self {
        Self::Withdrawn
    }
}

#[cfg(test)]
#[path = "questions_tests.rs"]
mod questions_tests;
