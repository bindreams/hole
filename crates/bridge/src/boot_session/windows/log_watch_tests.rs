use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::{error::TryRecvError, unbounded_channel, UnboundedReceiver};

use super::*;

/// What the log answers. None: it cannot be read.
type LogAnswer = Option<Newest>;

/// What the watch does, in its order.
enum Step {
    /// It subscribed, or tried to.
    Subscribe(&'static OnDelivery),
    /// It read the log.
    Read,
    /// It pauses until the test drops this.
    Pause(mpsc::Sender<()>),
}

/// A log whose answers a test states. An answer that is missing ends the watch with a panic.
struct StatedLog {
    subscribes: Mutex<VecDeque<bool>>,
    answers: Mutex<VecDeque<LogAnswer>>,
    steps: mpsc::Sender<Step>,
}

impl EventLog for StatedLog {
    type Subscription = ();

    fn subscribe(&self, on_delivery: &'static OnDelivery) -> io::Result<()> {
        let subscribes = self.subscribes.lock().unwrap().pop_front();
        self.steps.send(Step::Subscribe(on_delivery)).unwrap();
        match subscribes.expect("the test states no subscription") {
            true => Ok(()),
            false => Err(io::Error::other("no subscription")),
        }
    }

    fn newest(&self) -> io::Result<Newest> {
        let answer = self.answers.lock().unwrap().pop_front();
        self.steps.send(Step::Read).unwrap();
        answer
            .expect("the test states no answer")
            .ok_or_else(|| io::Error::other("no answer"))
    }
}

/// The last wake in every one of these tests but one.
const WOKE: InterruptTime = InterruptTime(7);

struct Watched {
    memory: Arc<SharedMemory>,
    startups: UnboundedReceiver<SystemStartup>,
    steps: mpsc::Receiver<Step>,
    ready: oneshot::Receiver<()>,
    thread: std::thread::JoinHandle<()>,
}

fn watch(subscribes: impl IntoIterator<Item = bool>, answers: impl IntoIterator<Item = Option<PowerOn>>) -> Watched {
    let (steps_tx, steps) = mpsc::channel();
    let (startups_tx, startups) = unbounded_channel();
    let (ready_tx, ready) = oneshot::channel();
    let log = StatedLog {
        subscribes: Mutex::new(subscribes.into_iter().collect()),
        answers: Mutex::new(answers.into_iter().map(|answer| answer.map(awake)).collect()),
        steps: steps_tx.clone(),
    };
    let memory = Arc::<SharedMemory>::default();
    let thread = std::thread::spawn({
        let memory = Arc::clone(&memory);
        move || {
            follow(
                &log,
                || Ok(WOKE),
                &memory,
                startups_tx,
                ready_tx,
                || {
                    let (resume, paused) = mpsc::channel::<()>();
                    steps_tx.send(Step::Pause(resume)).unwrap();
                    let _ = paused.recv();
                },
            );
            assert!(log.answers.lock().unwrap().is_empty(), "the log was not read again");
        }
    });
    Watched {
        memory,
        startups,
        steps,
        ready,
        thread,
    }
}

impl Watched {
    fn subscribe(&self) -> &'static OnDelivery {
        match self.steps.recv().unwrap() {
            Step::Subscribe(on_delivery) => on_delivery,
            Step::Read => panic!("the log was read before the subscription"),
            Step::Pause(_) => panic!("another pause"),
        }
    }

    fn read(&self) {
        assert!(matches!(self.steps.recv().unwrap(), Step::Read), "the log was not read");
    }

    fn pause(&self) -> mpsc::Sender<()> {
        match self.steps.recv().unwrap() {
            Step::Pause(resume) => resume,
            Step::Subscribe(_) => panic!("subscribed again without a pause"),
            Step::Read => panic!("the log was read again without a pause"),
        }
    }

    /// How many startups were sent that the test has not taken.
    fn sent(&mut self) -> usize {
        std::iter::from_fn(|| self.startups.try_recv().ok()).count()
    }

    fn newest(&self) -> Option<PowerOn> {
        self.memory.get().reading.map(|reading| reading.newest)
    }

    /// Ends the watch, which pauses.
    fn end(mut self, pause: mpsc::Sender<()>) {
        self.startups.close();
        drop(pause);
        self.thread.join().unwrap();
    }
}

fn started(record: u64) -> PowerOnEvent {
    PowerOnEvent { record, created: 0 }
}

fn event(record: u64) -> PowerOn {
    PowerOn::Event(started(record))
}

/// The computer has not slept since `power_on`.
fn awake(power_on: PowerOn) -> Newest {
    Newest {
        power_on,
        last_sleep: None,
    }
}

/// The log's service went away, and the computer was started before it came back, or was not. A log that loses each
/// subscription at once is not asked without a pause.
#[skuld::test]
fn a_subscription_that_breaks_off_is_made_again_after_a_pause_and_what_it_missed_is_found() {
    for (before, newest, after, missed) in [
        (event(1), event(2), event(2), 1),
        (event(1), event(1), event(1), 0),
        // The log was cleared.
        (event(1), PowerOn::NotInLog, event(1), 0),
        (PowerOn::NotInLog, event(2), event(2), 1),
        (PowerOn::NotInLog, PowerOn::NotInLog, PowerOn::NotInLog, 0),
    ] {
        let case = format!("{before:?}, then {newest:?}");
        let mut watched = watch([true, true, true], [Some(before), Some(newest), Some(newest)]);
        let first = watched.subscribe();
        watched.read();

        first(Delivery::Lost);

        drop(watched.pause());
        let second = watched.subscribe();
        watched.read();
        second(Delivery::Lost);
        drop(watched.pause());
        let third = watched.subscribe();
        watched.read();
        third(Delivery::Lost);
        let pause = watched.pause();
        assert_eq!(watched.sent(), missed, "{case}");
        assert_eq!(watched.newest(), Some(after), "{case}");
        watched.end(pause);
    }
}

/// From the first try on: the log's service can start after the bridge.
#[skuld::test]
fn a_log_that_cannot_be_watched_is_asked_again() {
    for (subscribes, first, meanwhile) in [
        (false, None, None),
        (true, None, None),
        // The query works, and the power-on is known. So the startup that comes later is news.
        (false, Some(event(0)), Some(event(0))),
    ] {
        let case = format!("{subscribes}, {first:?}");
        let mut watched = watch([subscribes, false, true], [first, None, Some(event(1))]);

        watched.subscribe();
        watched.read();
        let pause = watched.pause();
        assert_eq!(watched.ready.try_recv(), Ok(()), "{case}: the bridge waits for the log");
        assert_eq!(watched.newest(), meanwhile, "{case}");
        assert_eq!(watched.startups.try_recv(), Err(TryRecvError::Empty), "{case}");
        drop(pause);
        watched.subscribe();
        watched.read();
        drop(watched.pause());

        let on_delivery = watched.subscribe();
        watched.read();
        on_delivery(Delivery::Lost);
        let pause = watched.pause();
        assert_eq!(watched.sent(), 1, "{case}");
        assert_eq!(watched.newest(), Some(event(1)), "{case}");
        watched.end(pause);
    }
}

/// Each delivery has the log read. A resume from hibernation is one too, and no power-on.
#[skuld::test]
fn each_start_of_the_computer_is_sent_once() {
    let newest = [1, 1, 2, 2, 3].map(|record| Some(event(record)));
    let mut watched = watch([true], newest);
    let on_delivery = watched.subscribe();
    watched.read();

    for delivery in [
        Delivery::Resumed,
        Delivery::PowerOn(started(2)),
        Delivery::Resumed,
        Delivery::PowerOn(started(3)),
    ] {
        on_delivery(delivery);
        watched.read();
    }

    on_delivery(Delivery::Lost);
    let pause = watched.pause();
    assert_eq!(watched.sent(), 2);
    assert_eq!(watched.newest(), Some(event(3)));
    watched.end(pause);
}

/// A subscription is no use when the log cannot be read: the power-on it told of is found once it can be.
#[skuld::test]
fn a_power_on_whose_read_fails_is_found_later() {
    let mut watched = watch([true, true], [Some(event(1)), None, Some(event(2))]);
    let on_delivery = watched.subscribe();
    watched.read();

    on_delivery(Delivery::PowerOn(started(2)));
    watched.read();
    drop(watched.pause());

    let on_delivery = watched.subscribe();
    watched.read();
    on_delivery(Delivery::Lost);
    let pause = watched.pause();
    assert_eq!(watched.sent(), 1);
    watched.end(pause);
}

/// The process is frozen between two reads, and goes on after the computer was turned on again. The wake and the log are
/// then of different moments, and a command from between them would seem to be later than the power-on.
#[skuld::test]
fn a_reading_is_of_one_moment() {
    let (steps, _steps) = mpsc::channel();
    let log = StatedLog {
        subscribes: Mutex::default(),
        answers: Mutex::new(VecDeque::from([
            Some(Newest {
                power_on: event(1),
                last_sleep: Some(2),
            }),
            Some(awake(event(2))),
        ])),
        steps,
    };
    let wakes = RefCell::new(VecDeque::from([1, 2, 2, 2]));
    let last_wake = || Ok(InterruptTime(wakes.borrow_mut().pop_front().unwrap()));

    let reading = Reading::take(&log, last_wake, None).unwrap();

    assert_eq!(
        reading,
        Reading {
            newest: event(2),
            slept_since: false,
            last_wake: InterruptTime(2)
        }
    );
    assert!(wakes.borrow().is_empty());
}

#[skuld::test]
fn a_last_wake_that_cannot_be_read_is_a_failure() {
    let (steps, _steps) = mpsc::channel();
    let log = StatedLog {
        subscribes: Mutex::default(),
        answers: Mutex::default(),
        steps,
    };

    Reading::take(&log, || Err(io::Error::other("no wake")), None).unwrap_err();
}

/// A tool empties the log as the computer starts.
#[skuld::test]
fn a_reading_has_the_power_on_that_was_delivered() {
    let none = PowerOn::NotInLog;
    #[rustfmt::skip]
    let table = [
        // the log: the newest power-on and the last sleep; the delivered power-on; the reading: both again
        ("nothing delivered",              none,     None,    None,    none,     false),
        ("nothing delivered, slept",       none,     Some(4), None,    none,     true),
        ("the log has it",                 event(5), None,    Some(5), event(5), false),
        ("the log has it, slept",          event(5), Some(8), Some(5), event(5), true),
        ("the log has a newer one",        event(9), None,    Some(5), event(9), false),
        ("cleared",                        none,     None,    Some(5), event(5), false),
        ("cleared, then slept",            none,     Some(8), Some(5), event(5), true),
        ("only an older one",              event(1), None,    Some(5), event(5), false),
        // That of the "Shut down" before it.
        ("an older one and a sleep",       event(1), Some(4), Some(5), event(5), false),
    ];
    for (case, power_on, last_sleep, delivered, newest, slept_since) in table {
        let (steps, _steps) = mpsc::channel();
        let log = StatedLog {
            subscribes: Mutex::default(),
            answers: Mutex::new(VecDeque::from([Some(Newest { power_on, last_sleep })])),
            steps,
        };

        let reading = Reading::take(&log, || Ok(WOKE), delivered.map(started)).unwrap();

        let expected = Reading {
            newest,
            slept_since,
            last_wake: WOKE,
        };
        assert_eq!(reading, expected, "{case}");
    }
}

/// When a power-on is delivered that the log has lost by the time it is read.
#[derive(Debug, Clone, Copy)]
enum Delivered {
    /// The log is read at once.
    Watching,
    /// The read fails, and the next one finds the log empty.
    BeforeAFailure,
    /// The subscription has broken off.
    AfterALoss,
}

#[skuld::test]
fn a_delivered_power_on_is_sent_though_the_log_has_lost_it() {
    use Delivered::{AfterALoss, BeforeAFailure, Watching};
    let cleared = Some(PowerOn::NotInLog);
    for (when, answers) in [
        (Watching, vec![Some(event(1)), cleared, cleared]),
        (BeforeAFailure, vec![Some(event(1)), None, cleared]),
        (AfterALoss, vec![Some(event(1)), cleared]),
    ] {
        let mut watched = watch([true, true], answers);
        let on_delivery = watched.subscribe();
        watched.read();

        let pause = match when {
            Watching => {
                on_delivery(Delivery::PowerOn(started(2)));
                watched.read();
                on_delivery(Delivery::Lost);
                watched.pause()
            }
            BeforeAFailure => {
                on_delivery(Delivery::PowerOn(started(2)));
                watched.read();
                watched.pause()
            }
            AfterALoss => {
                on_delivery(Delivery::Lost);
                let pause = watched.pause();
                on_delivery(Delivery::PowerOn(started(2)));
                pause
            }
        };
        drop(pause);
        let on_delivery = watched.subscribe();
        watched.read();
        on_delivery(Delivery::Lost);
        let pause = watched.pause();

        assert_eq!(watched.sent(), 1, "{when:?}");
        assert_eq!(watched.newest(), Some(event(2)), "{when:?}");
        watched.end(pause);
    }
}

/// The process is frozen while the computer is turned on twice. The log is read before it has delivered both, and is
/// cleared then.
#[skuld::test]
fn a_late_delivery_does_not_bring_an_earlier_power_on_back() {
    let answers = [Some(event(1)), Some(event(3)), Some(PowerOn::NotInLog)];
    let mut watched = watch([true], answers);
    let on_delivery = watched.subscribe();
    watched.read();
    on_delivery(Delivery::Resumed);
    watched.read();

    on_delivery(Delivery::PowerOn(started(2)));
    watched.read();

    on_delivery(Delivery::Lost);
    let pause = watched.pause();
    assert_eq!(watched.sent(), 1);
    assert_eq!(watched.newest(), Some(event(3)));
    watched.end(pause);
}
