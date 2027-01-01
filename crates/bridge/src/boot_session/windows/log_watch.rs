//! What is known of the computer's latest boot, kept up to date from the Windows Event Log for as long as the process runs.

use std::io;
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use super::boot_log::BootEvent;
use crate::boot_session::{BootId, SystemStartup, TimeAsleep};

/// The pause before a log that failed is asked again. Nothing relies on its length.
pub(super) const RETRY_AFTER: Duration = Duration::from_secs(60);

/// What a subscription to the log delivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Delivery {
    Event(BootEvent),
    /// Events may have been missed, and more may be. Logged.
    Lost,
}

pub(super) type OnDelivery = Box<dyn Fn(Delivery) + Send + Sync>;

/// The log's boot events. Every call can block for ever.
pub(super) trait EventLog {
    /// Ends when dropped. A delivery may still be under way then.
    type Subscription;

    /// Calls `on_delivery`, on any thread, for every boot event that is written from now on.
    fn subscribe(&self, on_delivery: &'static OnDelivery) -> io::Result<Self::Subscription>;

    /// The newest event that starts the computer. `None` if the log has none, as after it was cleared.
    fn newest(&self) -> io::Result<Option<BootEvent>>;
}

/// The latest boot of the computer, as far as the log has told it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum Answer {
    /// The log has not answered yet.
    #[default]
    Pending,
    Unreadable,
    /// The log can be read, and has no start of the computer.
    NoEvent,
    Boot {
        id: BootId,
        /// This process ran already when the computer was turned on.
        lived_through: bool,
    },
}

/// The [`Answer`] as of now.
#[derive(Default)]
pub(super) struct LatestBoot {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    answer: Answer,
    /// Whether an event was delivered since the log was last asked: it is newer than what the log then answers.
    overtaken: bool,
}

impl LatestBoot {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn answer(&self) -> Answer {
        self.lock().answer.clone()
    }

    /// Runs `read` while the answer stays what it is.
    pub(super) fn with_answer<T>(&self, read: impl FnOnce(&Answer) -> T) -> T {
        read(&self.lock().answer)
    }

    fn asking(&self) {
        self.lock().overtaken = false;
    }

    /// The log answered with its `newest` event, or failed to (`None`). Returns whether the computer was started without
    /// a delivery that told it.
    pub(super) fn answered(&self, newest: Option<Option<BootEvent>>) -> bool {
        let mut state = self.lock();
        if state.overtaken {
            return false;
        }
        let (answer, missed) = match (&state.answer, newest) {
            (Answer::Pending, None) => (Answer::Unreadable, false),
            (Answer::Pending, Some(None)) => (Answer::NoEvent, false),
            (Answer::Pending, Some(Some(event))) => (boot(&event, false), false),
            (Answer::Unreadable, None) => return false,
            (Answer::Unreadable, Some(None)) => (Answer::NoEvent, false),
            // From before this process or after: nothing tells. The startup that is sent then finds an unknown boot.
            (Answer::Unreadable, Some(Some(event))) => (boot(&event, false), true),
            (Answer::NoEvent, None | Some(None)) => return false,
            (Answer::NoEvent, Some(Some(event))) => (boot(&event, true), true),
            // The log was cleared, or fails: the boot is still the one it named.
            (Answer::Boot { .. }, None | Some(None)) => return false,
            (Answer::Boot { id, .. }, Some(Some(event))) if *id == event.id() => return false,
            (Answer::Boot { .. }, Some(Some(event))) => (boot(&event, true), true),
        };
        state.answer = answer;
        missed
    }

    /// An event was delivered. Returns whether it is news of a start of the computer.
    fn delivered(&self, event: &BootEvent) -> bool {
        if !event.starts_the_computer() {
            return false;
        }
        let mut state = self.lock();
        state.overtaken = true;
        if matches!(&state.answer, Answer::Boot { id, .. } if *id == event.id()) {
            return false;
        }
        state.answer = boot(event, true);
        true
    }
}

fn boot(event: &BootEvent, lived_through: bool) -> Answer {
    Answer::Boot {
        id: event.id(),
        lived_through,
    }
}

/// Keeps `latest` up to date and sends each start of the computer, until nobody receives `startups` any more. `ready`
/// fires once `latest` has its first answer.
///
/// A subscription that failed or broke off is made again, without end: the log's service may come back at any time. After
/// each one the newest event is read, for what came while there was none.
pub(super) fn follow<L: EventLog>(
    log: &L,
    latest: &Arc<LatestBoot>,
    time_asleep: impl Fn() -> TimeAsleep + Send + Sync + Copy + 'static,
    startups: UnboundedSender<SystemStartup>,
    ready: oneshot::Sender<()>,
    mut pause: impl FnMut(),
) {
    let (lost_tx, lost) = mpsc::channel();
    let on_delivery: OnDelivery = Box::new({
        let (latest, startups) = (Arc::clone(latest), startups.clone());
        move |delivery| match delivery {
            Delivery::Event(event) => {
                if latest.delivered(&event) {
                    // Nobody receives once the bridge ends.
                    let _ = startups.send(SystemStartup { asleep: time_asleep() });
                }
            }
            Delivery::Lost => {
                let _ = lost_tx.send(());
            }
        }
    });
    // A delivery can still run after its subscription has ended, so this is never freed. It is one for the process.
    let on_delivery: &'static OnDelivery = Box::leak(Box::new(on_delivery));

    let mut ready = Some(ready);
    let mut failing = false;
    while !startups.is_closed() {
        latest.asking();
        let subscribed = log.subscribe(on_delivery);
        let newest = log.newest();
        let failure = match (&subscribed, &newest) {
            (Err(error), _) => Some(error),
            (Ok(_), Err(error)) => Some(error),
            (Ok(_), Ok(_)) => None,
        };
        if latest.answered(newest.as_ref().ok().cloned()) {
            let _ = startups.send(SystemStartup { asleep: time_asleep() });
        }
        if let Some(ready) = ready.take() {
            // The bridge may have been asked to stop.
            let _ = ready.send(());
        }
        // The subscription is held to the end of the round: what it delivers meanwhile counts.
        match failure {
            None => {
                if failing {
                    info!("the Windows Event Log can be watched again");
                }
                failing = false;
                lost.recv().expect("its sender is never freed");
            }
            Some(error) => {
                if failing {
                    debug!(
                        error = error as &dyn std::error::Error,
                        "still cannot watch the Windows Event Log"
                    );
                } else {
                    warn!(
                        error = error as &dyn std::error::Error,
                        "cannot watch the Windows Event Log: until it can be, a start of the computer that keeps this \
                         process goes unnoticed"
                    );
                }
                failing = true;
                pause();
            }
        }
        drop(subscribed);
        // Those of the subscription that has ended.
        while lost.try_recv().is_ok() {}
    }
}

#[cfg(test)]
#[path = "log_watch_tests.rs"]
mod log_watch_tests;
