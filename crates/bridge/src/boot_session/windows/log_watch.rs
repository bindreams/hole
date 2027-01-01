//! What the Windows Event Log tells of the computer's latest power-on, kept up to date for as long as the process runs.

use std::io;
use std::sync::mpsc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use super::boot_key::{PowerOn, PowerOnEvent};
use super::interrupt_time::InterruptTime;
use super::memory::SharedMemory;
use crate::boot_session::SystemStartup;

/// The pause before a log that failed is watched again. Nothing relies on its length.
pub(super) const RETRY_AFTER: Duration = Duration::from_secs(60);

/// What a subscription to the log delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    PowerOn(PowerOnEvent),
    /// A boot event that is no power-on.
    Resumed,
    /// Events may have been missed, and more may be. Logged.
    Lost,
}

pub(super) type OnDelivery = Box<dyn Fn(Delivery) + Send + Sync>;

/// What the log has of the computer's power-ons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Newest {
    pub(super) power_on: PowerOn,
    /// The record number of the last event after that with which the computer went to sleep. The log may not tell yet how it
    /// woke.
    pub(super) last_sleep: Option<u64>,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reading {
    pub(super) newest: PowerOn,
    pub(super) slept_since: bool,
    /// That power-on, unless the computer slept since. Zero if it started the kernel.
    pub(super) last_wake: InterruptTime,
}

impl Reading {
    /// `delivered`: a power-on that the log wrote, and of which it may have been cleared since.
    fn take<L: EventLog>(
        log: &L,
        last_wake: impl Fn() -> io::Result<InterruptTime>,
        delivered: Option<PowerOnEvent>,
    ) -> io::Result<Self> {
        loop {
            let woke = last_wake()?;
            let Newest { power_on, last_sleep } = log.newest()?;
            // If the computer woke meanwhile, the log may have been read before or after.
            if last_wake()? != woke {
                continue;
            }
            let newest = delivered.map_or(power_on, |delivered| power_on.max(PowerOn::Event(delivered)));
            let slept_since = match newest {
                PowerOn::NotInLog => last_sleep.is_some(),
                PowerOn::Event(newest) => last_sleep.is_some_and(|sleep| sleep > newest.record),
            };
            return Ok(Self {
                newest,
                slept_since,
                last_wake: woke,
            });
        }
    }
}

/// Keeps the reading in `memory` up to date and sends each power-on that is news after the first answer, until nobody
/// receives `startups` any more. `ready` fires once the log has answered or failed to.
///
/// A subscription that failed or broke off is made again after a `pause`, without end: the log's service may come back at
/// any time. After each one the log is read, for what came while there was none.
pub(super) fn follow<L: EventLog>(
    log: &L,
    last_wake: impl Fn() -> io::Result<InterruptTime>,
    memory: &SharedMemory,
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

    let learn = || Reading::take(log, &last_wake, memory.get().delivered).map(|reading| memory.learn(reading));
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
                    Delivery::PowerOn(event) => memory.deliver(event),
                    Delivery::Resumed => {}
                    Delivery::Lost => break None,
                }
                read = learn();
                tell(matches!(read, Ok(true)));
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
        // Those of the subscription that has ended. The next round reads the log.
        for delivery in deliveries.try_iter() {
            match delivery {
                Delivery::PowerOn(event) => memory.deliver(event),
                Delivery::Resumed => {}
                Delivery::Lost => {}
            }
        }
    }
}

#[cfg(test)]
#[path = "log_watch_tests.rs"]
mod log_watch_tests;
