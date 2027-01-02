//! The questions to the person: one is on the screen at a time, an administrator prompt included. A question outlives the
//! request it was for, since an Exit takes the request back and cannot close the question.
//!
//! The turn is held exactly while a question is on the screen: all a [`QuestionTurn`] can do is show one. What follows
//! from the answer, a request to the bridge above all, holds no turn, however long it takes.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::{Mutex, OwnedMutexGuard};
use tracing::error;

use crate::asked::{Ticket, Withdrawn};
use crate::setup::{InstallGate, InstallPrompt};

#[derive(Debug, Default)]
pub struct Questions {
    screen: Arc<Mutex<()>>,
    /// Held by an [`InstallOffer`].
    offers: Arc<Mutex<()>>,
}

/// The right to show a question now. Await nothing but a question while you hold it.
#[derive(Debug)]
#[must_use = "dropped, it lets the next question open"]
pub struct QuestionTurn(#[allow(dead_code)] OwnedMutexGuard<()>);

/// The code of a question panicked. It is logged.
#[derive(Debug, PartialEq, Eq)]
pub struct Panicked;

impl QuestionTurn {
    /// Shows `question` on a thread of its own, and ends the turn. `question` returns once the person has answered, and
    /// does nothing with the answer that takes time; for an administrator prompt see
    /// [`start_elevated`](crate::setup::start_elevated). If this future is dropped, the question stays on the screen and
    /// keeps its turn.
    pub async fn show<T: Send + 'static>(self, question: impl FnOnce() -> T + Send + 'static) -> Result<T, Panicked> {
        self.on_a_thread(|turn| {
            let answer = question();
            drop(turn);
            answer
        })
        .await
    }

    /// As [`show`](Self::show), for a question whose answer opens another one. That one has the turn next.
    pub async fn show_first<T: Send + 'static>(
        self,
        question: impl FnOnce() -> T + Send + 'static,
    ) -> Result<(T, Self), Panicked> {
        self.on_a_thread(|turn| (question(), turn)).await
    }

    async fn on_a_thread<T: Send + 'static>(
        self,
        show: impl FnOnce(Self) -> T + Send + 'static,
    ) -> Result<T, Panicked> {
        tokio::task::spawn_blocking(move || show(self)).await.map_err(|e| {
            error!(
                error = &e as &dyn std::error::Error,
                "a question to the person panicked"
            );
            Panicked
        })
    }
}

/// An offer to install or to remove the service, which can be shown now. The next one waits until what came of it has
/// ended: an installation and a removal at once would undo each other's halves.
#[derive(Debug)]
#[must_use = "dropped, it lets the next offer open"]
pub struct InstallOffer {
    turn: QuestionTurn,
    offers: OwnedMutexGuard<()>,
}

impl InstallOffer {
    /// Shows `question` as [`QuestionTurn::show`] does. `carry_out` then does what the answer asks for, while other
    /// questions may open.
    pub async fn show<T: Send + 'static, I: Future>(
        self,
        question: impl FnOnce() -> T + Send + 'static,
        carry_out: impl FnOnce(T) -> I,
    ) -> Result<I::Output, Panicked> {
        let Self { turn, offers } = self;
        let answer = turn.show(question).await?;
        let output = carry_out(answer).await;
        drop(offers);
        Ok(output)
    }
}

impl Questions {
    /// Waits for the questions asked before.
    pub async fn turn(&self) -> QuestionTurn {
        QuestionTurn(Arc::clone(&self.screen).lock_owned().await)
    }

    /// As [`turn`](Self::turn), for a question about a request, until that is taken back.
    pub async fn turn_for(&self, request: &Ticket) -> Result<QuestionTurn, Withdrawn> {
        unless_withdrawn(request, self.turn()).await
    }

    /// Offers the person what `gate` asks for. It is asked again once the offer's turn has come: an answer to an earlier
    /// one may have put the service right. `install` says whether the service is there now.
    pub async fn offer_install<I: Future<Output = bool>>(
        &self,
        request: &Ticket,
        gate: impl FnOnce() -> InstallGate,
        install: impl FnOnce(InstallOffer, InstallPrompt) -> I,
    ) -> Result<(), InstallStop> {
        let offers = unless_withdrawn(request, Arc::clone(&self.offers).lock_owned()).await?;
        let turn = self.turn_for(request).await?;
        match gate() {
            InstallGate::Proceed => Ok(()),
            InstallGate::Prompt(prompt) => match install(InstallOffer { turn, offers }, prompt).await {
                true => Ok(()),
                false => Err(InstallStop::NotInstalled(prompt)),
            },
            InstallGate::ChangeInProgress => Err(InstallStop::ChangeInProgress),
        }
    }

    /// Offers the person to remove the service.
    #[cfg(any(target_os = "macos", test))]
    pub async fn offer_uninstall(&self) -> InstallOffer {
        let offers = Arc::clone(&self.offers).lock_owned().await;
        let turn = self.turn().await;
        InstallOffer { turn, offers }
    }
}

async fn unless_withdrawn<T>(request: &Ticket, turn: impl Future<Output = T>) -> Result<T, Withdrawn> {
    tokio::select! {
        biased;
        () = request.withdrawn() => Err(Withdrawn),
        turn = turn => Ok(turn),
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
