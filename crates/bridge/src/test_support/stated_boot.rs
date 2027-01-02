//! A [`BootSession`] whose answers a test states, and the starts of the computer that the test sends.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::boot_session::{BootSession, EveryStart, SharedBootSession, StartupChoice, StartupDecision, SystemStartup};

/// What was asked of a [`StatedBoot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BootCall {
    Watch,
    Command,
    /// [`BootSession::record_command`], before the write.
    Record,
    /// [`StartupDecision::carried_out`].
    Settle {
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
    /// Closed once the disk does not stall.
    disk: Mutex<mpsc::Receiver<Infallible>>,
}

#[derive(Default)]
struct Shared {
    /// Whether the system has not told of the latest power-on.
    untold: AtomicBool,
    startups: Mutex<Option<UnboundedSender<SystemStartup>>>,
    ready: Mutex<Option<oneshot::Sender<()>>>,
}

/// The test's end of a [`StatedBoot`].
pub(crate) struct BootSide {
    calls: UnboundedReceiver<BootCall>,
    stall: Option<mpsc::Sender<Infallible>>,
    shared: Arc<Shared>,
}

pub(crate) fn stated_boot(answers: impl IntoIterator<Item = StartupChoice>) -> (StatedBoot, BootSide) {
    let (calls_tx, calls) = unbounded_channel();
    let shared = Arc::<Shared>::default();
    let (_, disk) = mpsc::channel();
    let boot = StatedBoot {
        answers: Mutex::new(answers.into_iter().collect()),
        calls: calls_tx,
        shared: Arc::clone(&shared),
        held: false,
        disk: Mutex::new(disk),
    };
    let side = BootSide {
        calls,
        stall: None,
        shared,
    };
    (boot, side)
}

/// [`stated_boot`] whose records of commands are not written until [`BootSide::end_stall`].
pub(crate) fn stalled_boot(answers: impl IntoIterator<Item = StartupChoice>) -> (StatedBoot, BootSide) {
    let (boot, side) = stated_boot(answers);
    let (stall, disk) = mpsc::channel();
    let boot = StatedBoot {
        disk: Mutex::new(disk),
        ..boot
    };
    let side = BootSide {
        stall: Some(stall),
        ..side
    };
    (boot, side)
}

/// For a reconcile whose boot is not what the test is about.
pub(crate) fn first_start() -> SharedBootSession {
    Arc::new(EveryStart::default())
}

/// The `serve` of a bridge with a [`first_start`] that serves nobody: asks it to stop once it has made that start.
pub(crate) async fn stop_after_the_start<T>(proxy: &tokio::sync::Mutex<T>, root: &CancellationToken) {
    // The start has had the proxy since before the bridge served.
    drop(proxy.lock().await);
    root.cancel();
}

/// What `session` decides when the bridge returns `applied`.
pub(crate) fn settle(session: &dyn BootSession, applied: bool) -> StartupChoice {
    let decision = session.decide();
    let choice = decision.choice();
    decision.carried_out(applied);
    choice
}

impl StatedBoot {
    /// The system does not tell of the latest power-on until [`BootSide::say_which_boot`].
    pub(crate) fn held(self) -> Self {
        Self { held: true, ..self }
    }

    /// The system fails to tell of the latest power-on until [`BootSide::report_startup`].
    pub(crate) fn untold(self) -> Self {
        self.shared.untold.store(true, Ordering::SeqCst);
        self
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

    fn awaits_the_system(&self) -> bool {
        self.shared.untold.load(Ordering::SeqCst)
    }

    fn note_command(&self) {
        self.called(BootCall::Command);
    }

    fn record_command(&self) -> io::Result<()> {
        self.called(BootCall::Record);
        let Err(mpsc::RecvError) = self.disk.lock().unwrap().recv();
        Ok(())
    }

    fn decide(&self) -> StartupDecision<'_> {
        let answer = self.answers.lock().unwrap().pop_front();
        StartupDecision::new(
            answer.expect("the test states no answer for this settling"),
            |applied| {
                self.called(BootCall::Settle { applied });
            },
        )
    }
}

impl BootSide {
    pub(crate) async fn next_call(&mut self) -> BootCall {
        self.calls.recv().await.expect("the bridge still has the boot")
    }

    /// Every record is written, from now on.
    pub(crate) fn end_stall(&mut self) {
        drop(self.stall.take().expect("the disk stalls"));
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
        self.shared.untold.store(false, Ordering::SeqCst);
        let startups = self.shared.startups.lock().unwrap();
        let startups = startups.as_ref().expect("the bridge watches");
        startups.send(SystemStartup).expect("the bridge listens");
    }
}
