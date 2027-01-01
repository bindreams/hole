//! A [`BootSession`] whose answers a test states, and the starts of the computer that the test sends.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

use crate::boot_session::{BootSession, EveryStart, SharedBootSession, StartupChoice, SystemStartup};

/// What was asked of a [`StatedBoot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootCall {
    Watch,
    Command,
    /// [`BootSession::settle`], once it is over.
    Settle {
        commanded: bool,
        /// What the bridge returned: whether it applied the choice.
        applied: bool,
    },
}

pub(crate) struct StatedBoot {
    /// One for each settling. One without an answer panics.
    answers: Mutex<VecDeque<StartupChoice>>,
    calls: UnboundedSender<BootCall>,
    shared: Arc<Shared>,
    /// Whether the system tells of the latest power-on only when the test lets it.
    held: bool,
}

#[derive(Default)]
struct Shared {
    startups: Mutex<Option<UnboundedSender<SystemStartup>>>,
    ready: Mutex<Option<oneshot::Sender<()>>>,
}

/// The test's end of a [`StatedBoot`].
pub(crate) struct BootSide {
    calls: UnboundedReceiver<BootCall>,
    shared: Arc<Shared>,
}

pub(crate) fn stated_boot(answers: impl IntoIterator<Item = StartupChoice>) -> (StatedBoot, BootSide) {
    let (calls_tx, calls) = unbounded_channel();
    let shared = Arc::<Shared>::default();
    let boot = StatedBoot {
        answers: Mutex::new(answers.into_iter().collect()),
        calls: calls_tx,
        shared: Arc::clone(&shared),
        held: false,
    };
    (boot, BootSide { calls, shared })
}

/// For a reconcile whose boot is not what the test is about.
pub(crate) fn first_start() -> SharedBootSession {
    Arc::new(EveryStart)
}

/// What `session` decides when the bridge returns `applied`.
pub(crate) fn settle(session: &dyn BootSession, commanded: bool, applied: bool) -> StartupChoice {
    let mut decided = None;
    session.settle(commanded, &mut |choice| {
        assert_eq!(decided.replace(choice), None, "carried out twice");
        applied
    });
    decided.expect("never carried out")
}

impl StatedBoot {
    /// The system does not tell of the latest power-on until [`BootSide::say_which_boot`].
    pub(crate) fn held(self) -> Self {
        Self { held: true, ..self }
    }

    fn called(&self, call: BootCall) {
        // A test may be done with the calls.
        let _ = self.calls.send(call);
    }
}

impl BootSession for StatedBoot {
    fn watch(&self, startups: UnboundedSender<SystemStartup>, ready: oneshot::Sender<()>) {
        *self.shared.startups.lock().unwrap() = Some(startups);
        if self.held {
            *self.shared.ready.lock().unwrap() = Some(ready);
        } else {
            let _ = ready.send(());
        }
        self.called(BootCall::Watch);
    }

    fn note_command(&self) -> io::Result<()> {
        self.called(BootCall::Command);
        Ok(())
    }

    fn settle(&self, commanded: bool, carry_out: &mut dyn FnMut(StartupChoice) -> bool) {
        let answer = self.answers.lock().unwrap().pop_front();
        let applied = carry_out(answer.expect("the test states no answer for this settling"));
        self.called(BootCall::Settle { commanded, applied });
    }
}

impl BootSide {
    pub(crate) async fn next_call(&mut self) -> BootCall {
        self.calls.recv().await.expect("the bridge still has the boot")
    }

    /// The calls since the last one taken.
    pub(crate) fn calls(&mut self) -> Vec<BootCall> {
        std::iter::from_fn(|| self.calls.try_recv().ok()).collect()
    }

    pub(crate) fn say_which_boot(&self) {
        let ready = self.shared.ready.lock().unwrap().take();
        ready.expect("the bridge watches").send(()).expect("the bridge waits");
    }

    /// The system reports that the computer was started and the bridge kept for it.
    pub(crate) fn report_startup(&self) {
        let startups = self.shared.startups.lock().unwrap();
        let startups = startups.as_ref().expect("the bridge watches");
        startups.send(SystemStartup).expect("the bridge listens");
    }
}
