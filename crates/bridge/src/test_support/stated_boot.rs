//! A [`BootSession`] whose answers a test states, and the starts of the computer that the test sends.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

use crate::boot_session::{BootSession, EveryStart, SharedBootSession, SystemStartup, ThisBoot, TimeAsleep};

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
    shared: Arc<Shared>,
    /// Whether the system says which boot this is only when the test lets it.
    held: bool,
}

#[derive(Default)]
struct Shared {
    startups: Mutex<Option<UnboundedSender<SystemStartup>>>,
    ready: Mutex<Option<oneshot::Sender<()>>>,
    asleep: AtomicU64,
}

/// The test's end of a [`StatedBoot`].
pub(crate) struct BootSide {
    calls: UnboundedReceiver<BootCall>,
    shared: Arc<Shared>,
}

pub(crate) fn stated_boot(answers: impl IntoIterator<Item = ThisBoot>) -> (StatedBoot, BootSide) {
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

impl StatedBoot {
    /// The system does not say which boot this is until [`BootSide::say_which_boot`].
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

    fn read(&self) -> ThisBoot {
        let answer = self.answers.lock().unwrap().pop_front();
        let answer = answer.expect("the test states no answer for this read");
        self.called(BootCall::Read);
        answer
    }

    fn record(&self) -> io::Result<()> {
        self.called(BootCall::Record);
        Ok(())
    }

    fn time_asleep(&self) -> TimeAsleep {
        TimeAsleep(self.shared.asleep.load(Ordering::SeqCst))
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

    /// The computer was asleep, or turned off.
    pub(crate) fn sleep(&self) {
        self.shared.asleep.fetch_add(1, Ordering::SeqCst);
    }

    /// The system reports that the computer was started and the bridge kept for it.
    pub(crate) fn report_startup(&self) {
        let asleep = TimeAsleep(self.shared.asleep.load(Ordering::SeqCst));
        let startups = self.shared.startups.lock().unwrap();
        let startups = startups.as_ref().expect("the bridge watches");
        startups.send(SystemStartup { asleep }).expect("the bridge listens");
    }
}
