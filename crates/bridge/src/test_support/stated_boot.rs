//! A [`BootSession`] whose answers a test states, and the starts of the computer that the test sends.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use crate::boot_session::{BootSession, SharedBootSession, SystemStartup, ThisBoot};

/// What was asked of a [`StatedBoot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootCall {
    Watch,
    Read,
    Record,
}

pub(crate) struct StatedBoot {
    /// One for each read. A read without one panics.
    answers: Mutex<VecDeque<ThisBoot>>,
    calls: UnboundedSender<BootCall>,
    startups: Arc<Mutex<Option<UnboundedSender<SystemStartup>>>>,
}

/// The test's end of a [`StatedBoot`].
pub(crate) struct BootSide {
    calls: UnboundedReceiver<BootCall>,
    startups: Arc<Mutex<Option<UnboundedSender<SystemStartup>>>>,
}

pub(crate) fn stated_boot(answers: impl IntoIterator<Item = ThisBoot>) -> (StatedBoot, BootSide) {
    let (calls_tx, calls) = unbounded_channel();
    let startups = Arc::default();
    let boot = StatedBoot {
        answers: Mutex::new(answers.into_iter().collect()),
        calls: calls_tx,
        startups: Arc::clone(&startups),
    };
    (boot, BootSide { calls, startups })
}

/// For a reconcile whose boot is not what the test is about.
pub(crate) fn first_start() -> SharedBootSession {
    Arc::new(Mutex::new(crate::boot_session::EveryStart))
}

impl StatedBoot {
    pub(crate) fn shared(self) -> SharedBootSession {
        Arc::new(Mutex::new(self))
    }

    fn called(&self, call: BootCall) {
        // A test may be done with the calls.
        let _ = self.calls.send(call);
    }
}

impl BootSession for StatedBoot {
    fn watch(&mut self, startups: UnboundedSender<SystemStartup>) {
        *self.startups.lock().unwrap() = Some(startups);
        self.called(BootCall::Watch);
    }

    fn read(&self) -> ThisBoot {
        let answer = self.answers.lock().unwrap().pop_front();
        let answer = answer.expect("the test states no answer for this read");
        self.called(BootCall::Read);
        answer
    }

    fn record(&mut self) -> io::Result<()> {
        self.called(BootCall::Record);
        Ok(())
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

    /// The computer was started at `at`, and the bridge kept for it.
    pub(crate) fn start_the_computer(&self, at: SystemTime) {
        let startups = self.startups.lock().unwrap();
        let startups = startups.as_ref().expect("the bridge watches");
        startups.send(SystemStartup { at }).expect("the bridge listens");
    }
}
