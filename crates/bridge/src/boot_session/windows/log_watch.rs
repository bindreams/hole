//! What the Windows Event Log tells of the computer's latest power-on, kept up to date for as long as the process runs.

use std::io;
use std::sync::mpsc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use super::boot_key::{LogEvent, PowerOn};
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
    /// Not from the log: the person gave a command, and the log has not been read in this wake.
    Command,
}

pub(super) type OnDelivery = Box<dyn Fn(Delivery) + Send + Sync>;

/// The latest power-on that the log has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LastPowerOn {
    NotInLog,
    /// It began the kernel's session.
    NewKernel(LogEvent),
    /// The kernel's session is from before it.
    FastStartup {
        event: LogEvent,
        /// The "Shut down" before it, which the log has as a sleep. None if the log does not have it.
        shut_down: Option<LogEvent>,
    },
}

impl LastPowerOn {
    pub(super) fn name(self) -> PowerOn {
        match self {
            LastPowerOn::NotInLog => PowerOn::NotInLog,
            LastPowerOn::NewKernel(event) => PowerOn::Event(event),
            LastPowerOn::FastStartup { event, .. } => PowerOn::Event(event),
        }
    }
}

/// What the log has of the computer's power-ons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Newest {
    pub(super) power_on: LastPowerOn,
    /// Each time the computer went to sleep after that, the last one first. The last can be a power-on of which the log does
    /// not tell yet, or a sleep that is only beginning.
    pub(super) sleeps: Vec<LogEvent>,
}

impl Newest {
    /// The log's last power-on or sleep.
    pub(super) fn end(&self) -> Option<LogEvent> {
        match (self.sleeps.first(), self.power_on.name()) {
            (Some(&sleep), _) => Some(sleep),
            (None, PowerOn::Event(event)) => Some(event),
            (None, PowerOn::NotInLog) => None,
        }
    }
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
    pub(super) log: Newest,
    /// That power-on, unless the computer slept since. Zero if it started the kernel.
    pub(super) last_wake: InterruptTime,
}

impl Reading {
    fn take<L: EventLog>(log: &L, last_wake: impl Fn() -> io::Result<InterruptTime>) -> io::Result<Self> {
        loop {
            let woke = last_wake()?;
            let log = log.newest()?;
            // If the computer woke meanwhile, the log may have been read before or after.
            if last_wake()? == woke {
                return Ok(Self { log, last_wake: woke });
            }
        }
    }
}

/// Gives `learn` a reading at each of `deliveries`, and sends each power-on that it says is news after the first answer,
/// until nobody receives `startups` any more. `ready` fires once the log has answered or failed to.
///
/// `deliveries` is both ends of one channel, which the log's deliveries go into too.
///
/// A subscription that failed or broke off is made again after a `pause`, without end: the log's service may come back at
/// any time. After each one the log is read, for what came while there was none.
pub(super) fn follow<L: EventLog>(
    log: &L,
    last_wake: impl Fn() -> io::Result<InterruptTime>,
    learn: impl Fn(Reading) -> bool,
    (deliveries_tx, deliveries): (mpsc::Sender<Delivery>, mpsc::Receiver<Delivery>),
    startups: UnboundedSender<SystemStartup>,
    ready: oneshot::Sender<()>,
    mut pause: impl FnMut(),
) {
    let on_delivery: OnDelivery = Box::new(move |delivery| {
        // `deliveries` goes with the last round, and a delivery can still be under way then.
        let _ = deliveries_tx.send(delivery);
    });
    // A delivery can still run after its subscription has ended, so this is never freed. It is one for the process.
    let on_delivery: &'static OnDelivery = Box::leak(Box::new(on_delivery));

    let read_log = || Reading::take(log, &last_wake).map(&learn);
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
        let mut read = read_log();
        match ready.take() {
            // The bridge may have been asked to stop.
            Some(ready) => drop(ready.send(())),
            None => tell(matches!(read, Ok(true))),
        }
        let failures = match subscribed {
            Err(error) => [Some(error), read.err()],
            Ok(_subscription) => loop {
                if let Err(error) = read {
                    break [Some(error), None];
                }
                if std::mem::take(&mut failing) {
                    info!("the Windows Event Log can be watched again");
                }
                match deliveries.recv().expect("its sender is never freed") {
                    Delivery::Event => {}
                    Delivery::Command => {}
                    Delivery::Lost => break [None, None],
                }
                read = read_log();
                tell(matches!(read, Ok(true)));
            },
        };
        let known = failing;
        for error in failures.iter().flatten() {
            failing = true;
            if known {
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
