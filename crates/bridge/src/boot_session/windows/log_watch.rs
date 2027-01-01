//! What the Windows Event Log tells of the computer's latest power-on, kept up to date for as long as the process runs.

use std::io;
use std::sync::{mpsc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use super::boot_key::PowerOn;
use super::interrupt_time::InterruptTime;
use crate::boot_session::SystemStartup;

/// The pause before a log that failed is watched again. Nothing relies on its length.
pub(super) const RETRY_AFTER: Duration = Duration::from_secs(60);

/// What a subscription to the log delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    /// A boot event was written, which may be no power-on.
    Event,
    /// Events may have been missed, and more may be. Logged.
    Lost,
}

pub(super) type OnDelivery = Box<dyn Fn(Delivery) + Send + Sync>;

/// What the log has of the computer's power-ons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Newest {
    pub(super) power_on: PowerOn,
    /// Whether the computer went to sleep after that, also if the log does not tell yet how it woke.
    pub(super) slept_since: bool,
}

/// The log's boot events. Every call can block for ever.
pub(super) trait EventLog {
    /// Ends when dropped. A delivery may still be under way then.
    type Subscription;

    /// Calls `on_delivery`, on any thread, for every boot event that is written from now on.
    fn subscribe(&self, on_delivery: &'static OnDelivery) -> io::Result<Self::Subscription>;

    fn newest(&self) -> io::Result<Newest>;
}

/// The computer's latest power-on, with what tells whether a command came after it. Both are of one moment, so it stays
/// true, whatever the computer does later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reading {
    pub(super) newest: PowerOn,
    pub(super) slept_since: bool,
    /// That power-on, unless the computer slept since. Zero if it started the kernel.
    pub(super) last_wake: InterruptTime,
}

impl Reading {
    fn take<L: EventLog>(log: &L, last_wake: impl Fn() -> io::Result<InterruptTime>) -> io::Result<Self> {
        loop {
            let woke = last_wake()?;
            let Newest { power_on, slept_since } = log.newest()?;
            // If the computer woke meanwhile, the log may have been read before or after.
            if last_wake()? == woke {
                return Ok(Self {
                    newest: power_on,
                    slept_since,
                    last_wake: woke,
                });
            }
        }
    }
}

/// The first [`Reading`] that told of the latest power-on. None while the log could not be read.
#[derive(Default)]
pub(super) struct LatestReading(Mutex<Option<Reading>>);

impl LatestReading {
    fn lock(&self) -> MutexGuard<'_, Option<Reading>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn get(&self) -> Option<Reading> {
        self.lock().clone()
    }

    /// Takes in `reading` if it tells of another power-on, and returns whether it does.
    pub(super) fn learn(&self, reading: Reading) -> bool {
        let mut latest = self.lock();
        let news = match latest.as_ref().map(|latest| (&latest.newest, &reading.newest)) {
            None => true,
            // The log was cleared.
            Some((PowerOn::Event(_), PowerOn::NotInLog)) => false,
            // The earlier reading tells more: the computer may have slept since.
            Some((known, newest)) => known != newest,
        };
        if news {
            *latest = Some(reading);
        }
        news
    }
}

/// Keeps `latest` up to date and sends each power-on that is news after the first answer, until nobody receives `startups`
/// any more. `ready` fires once the log has answered or failed to.
///
/// A subscription that failed or broke off is made again after a `pause`, without end: the log's service may come back at
/// any time. After each one the log is read, for what came while there was none.
pub(super) fn follow<L: EventLog>(
    log: &L,
    last_wake: impl Fn() -> io::Result<InterruptTime>,
    latest: &LatestReading,
    startups: UnboundedSender<SystemStartup>,
    ready: oneshot::Sender<()>,
    mut pause: impl FnMut(),
) {
    let (deliveries_tx, deliveries) = mpsc::channel();
    let on_delivery: OnDelivery = Box::new(move |delivery| {
        // `deliveries` goes with the last round, and a delivery can still be under way then.
        let _ = deliveries_tx.send(delivery);
    });
    // A delivery can still run after its subscription has ended, so this is never freed. It is one for the process.
    let on_delivery: &'static OnDelivery = Box::leak(Box::new(on_delivery));

    let learn = || Reading::take(log, &last_wake).map(|reading| latest.learn(reading));
    let tell = |news: bool| {
        if news {
            // Nobody receives once the bridge ends.
            let _ = startups.send(SystemStartup);
        }
    };

    let mut ready = Some(ready);
    let mut failing = false;
    while !startups.is_closed() {
        let subscribed = log.subscribe(on_delivery);
        let mut read = learn();
        match ready.take() {
            // The bridge may have been asked to stop.
            Some(ready) => drop(ready.send(())),
            None => tell(matches!(read, Ok(true))),
        }
        let failure = match subscribed {
            Err(error) => Some(error),
            Ok(_subscription) => loop {
                if let Err(error) = read {
                    break Some(error);
                }
                if std::mem::take(&mut failing) {
                    info!("the Windows Event Log can be watched again");
                }
                match deliveries.recv().expect("its sender is never freed") {
                    Delivery::Event => {
                        read = learn();
                        tell(matches!(read, Ok(true)));
                    }
                    Delivery::Lost => break None,
                }
            },
        };
        if let Some(error) = &failure {
            if std::mem::replace(&mut failing, true) {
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
        }
        // Also after a loss: a log that takes each subscription and loses it at once would keep this thread busy.
        pause();
        // Those of the subscription that has ended. The next round reads the log for itself.
        while deliveries.try_recv().is_ok() {}
    }
}

#[cfg(test)]
#[path = "log_watch_tests.rs"]
mod log_watch_tests;
