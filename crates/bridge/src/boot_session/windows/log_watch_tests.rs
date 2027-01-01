use std::collections::VecDeque;

use tokio::sync::mpsc::{error::TryRecvError, unbounded_channel, UnboundedReceiver};

use super::super::boot_log::BootType;
use super::*;

/// What the log does in one round.
struct Round {
    subscribes: bool,
    /// `None`: the query fails.
    newest: Option<Option<BootEvent>>,
    /// Delivered after the subscription and before the query is answered.
    overtaking: Option<BootEvent>,
}

fn round(subscribes: bool, newest: Option<Option<BootEvent>>) -> Round {
    Round {
        subscribes,
        newest,
        overtaking: None,
    }
}

/// A log whose rounds a test states. It tells the test of each subscription that it took.
struct StatedLog {
    rounds: Mutex<VecDeque<Round>>,
    subscribed: mpsc::Sender<&'static OnDelivery>,
}

impl EventLog for StatedLog {
    type Subscription = ();

    fn subscribe(&self, on_delivery: &'static OnDelivery) -> io::Result<()> {
        let rounds = self.rounds.lock().unwrap();
        let round = rounds.front().expect("the test states no answer for this round");
        if !round.subscribes {
            return Err(io::Error::other("no subscription"));
        }
        if let Some(event) = &round.overtaking {
            on_delivery(Delivery::Event(event.clone()));
        }
        self.subscribed.send(on_delivery).unwrap();
        Ok(())
    }

    fn newest(&self) -> io::Result<Option<BootEvent>> {
        let round = self.rounds.lock().unwrap().pop_front().unwrap();
        round.newest.ok_or_else(|| io::Error::other("no answer"))
    }
}

/// The time asleep in every one of these tests.
const ASLEEP: TimeAsleep = TimeAsleep(7);

struct Watched {
    latest: Arc<LatestBoot>,
    startups: UnboundedReceiver<SystemStartup>,
    subscribed: mpsc::Receiver<&'static OnDelivery>,
    /// Fires for each pause, which ends when the test drops what it gets.
    pauses: mpsc::Receiver<mpsc::Sender<()>>,
    ready: oneshot::Receiver<()>,
    thread: std::thread::JoinHandle<()>,
}

fn watch(rounds: impl IntoIterator<Item = Round>) -> Watched {
    let (subscribed_tx, subscribed) = mpsc::channel();
    let (pauses_tx, pauses) = mpsc::channel();
    let (startups_tx, startups) = unbounded_channel();
    let (ready_tx, ready) = oneshot::channel();
    let log = StatedLog {
        // The last round brings nothing. Once it begins, the one before is over.
        rounds: Mutex::new(rounds.into_iter().chain([round(true, None)]).collect()),
        subscribed: subscribed_tx,
    };
    let latest = Arc::<LatestBoot>::default();
    let thread = std::thread::spawn({
        let latest = Arc::clone(&latest);
        move || {
            follow(
                &log,
                &latest,
                || ASLEEP,
                startups_tx,
                ready_tx,
                || {
                    let (resume, paused) = mpsc::channel::<()>();
                    pauses_tx.send(resume).unwrap();
                    let _ = paused.recv();
                },
            );
            assert!(log.rounds.lock().unwrap().is_empty(), "the log was not asked again");
        }
    });
    Watched {
        latest,
        startups,
        subscribed,
        pauses,
        ready,
        thread,
    }
}

impl Watched {
    /// Ends the watch, whose last stated round is about to wait for `on_delivery`. Returns how many startups it sent that
    /// the test has not taken.
    fn end(mut self, on_delivery: &OnDelivery) -> usize {
        on_delivery(Delivery::Lost);
        self.subscribed.recv().expect("nobody subscribed again");
        let mut sent = 0;
        while let Ok(startup) = self.startups.try_recv() {
            assert_eq!(startup, SystemStartup { asleep: ASLEEP });
            sent += 1;
        }
        self.startups.close();
        drop(self.pauses.recv().unwrap());
        self.thread.join().unwrap();
        sent
    }
}

fn event(record: u64) -> BootEvent {
    BootEvent {
        record,
        created: 134_000_000_000_000_000,
        boot_type: BootType::FastStartup,
    }
}

fn answer(record: u64, lived_through: bool) -> Answer {
    boot(&event(record), lived_through)
}

/// The log's service went away, and the computer was started before it came back, or was not.
#[skuld::test]
fn a_subscription_that_breaks_off_is_made_again_and_what_it_missed_is_found() {
    for (before, newest, after, missed) in [
        (Some(event(1)), Some(event(2)), answer(2, true), 1),
        (Some(event(1)), Some(event(1)), answer(1, false), 0),
        (Some(event(1)), None, answer(1, false), 0),
        (None, Some(event(2)), answer(2, true), 1),
        (None, None, Answer::NoEvent, 0),
    ] {
        let case = format!("{before:?}, then {newest:?}");
        let watched = watch([round(true, Some(before)), round(true, Some(newest))]);
        let first = watched.subscribed.recv().unwrap();

        first(Delivery::Lost);

        let Ok(second) = watched.subscribed.recv() else {
            panic!("nobody subscribed again: {case}");
        };
        let latest = Arc::clone(&watched.latest);
        assert_eq!(watched.end(second), missed, "{case}");
        assert_eq!(latest.answer(), after, "{case}");
    }
}

/// From the first try on: the log's service can start after the bridge.
#[skuld::test]
fn a_log_that_cannot_be_watched_is_asked_again() {
    for (first, meanwhile, after) in [
        (round(false, None), Answer::Unreadable, answer(1, false)),
        (round(true, None), Answer::Unreadable, answer(1, false)),
        // The query works, and the event is known. So the startup that comes later is news.
        (round(false, Some(Some(event(0)))), answer(0, false), answer(1, true)),
    ] {
        let case = format!("{meanwhile:?}");
        let subscribes = first.subscribes;
        let mut watched = watch([first, round(false, None), round(true, Some(Some(event(1))))]);

        let pause = watched.pauses.recv().unwrap();
        assert_eq!(watched.ready.try_recv(), Ok(()), "{case}: the bridge waits for the log");
        assert_eq!(watched.latest.answer(), meanwhile, "{case}");
        assert_eq!(watched.startups.try_recv(), Err(TryRecvError::Empty), "{case}");
        drop(pause);
        drop(watched.pauses.recv().unwrap());

        if subscribes {
            watched.subscribed.recv().unwrap();
        }
        let second = watched.subscribed.recv().unwrap();
        let latest = Arc::clone(&watched.latest);
        assert_eq!(watched.end(second), 1, "{case}");
        assert_eq!(latest.answer(), after, "{case}");
    }
}

/// Right after a power-on the log still answers with the boot before.
#[skuld::test]
fn an_event_that_is_delivered_is_newer_than_what_the_log_answers() {
    let stale = Round {
        subscribes: true,
        newest: Some(Some(event(1))),
        overtaking: Some(event(2)),
    };
    let watched = watch([stale]);
    let on_delivery = watched.subscribed.recv().unwrap();
    let latest = Arc::clone(&watched.latest);

    assert_eq!(watched.end(on_delivery), 1);

    assert_eq!(latest.answer(), answer(2, true));
}

#[skuld::test]
fn each_start_of_the_computer_is_sent_once() {
    let mut watched = watch([round(true, Some(Some(event(1))))]);
    let on_delivery = watched.subscribed.recv().unwrap();
    futures::executor::block_on(&mut watched.ready).unwrap();

    for (record, boot_type, news) in [
        (1, BootType::FastStartup, false),
        (2, BootType::Hibernate, false),
        (3, BootType::Other(7), false),
        (4, BootType::FastStartup, true),
        (4, BootType::FastStartup, false),
        (5, BootType::Full, true),
    ] {
        let event = BootEvent {
            boot_type,
            ..event(record)
        };
        on_delivery(Delivery::Event(event));
        let sent = watched.startups.try_recv();
        assert_eq!(sent.is_ok(), news, "{record}, {boot_type:?}");
    }

    assert_eq!(watched.end(on_delivery), 0);
}
