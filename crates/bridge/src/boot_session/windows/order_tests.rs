//! Every order of a few events, up to a length, with the truth beside it: whether the person's last command came after the
//! computer was last turned on.

use std::convert::Infallible;

use super::boot_key::LogEvent;
use super::boot_log::{newest_of, BootEvent, BootType, Entry};
use super::interrupt_time::InterruptTime;
use super::memory::SharedMemory;
use super::*;

/// How many events an order has at most.
const LENGTH: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// The computer is shut down and turned on with Fast Startup, and the log has the event at once.
    TurnedOn,
    /// The same, and the event is late.
    TurnedOnUnlogged,
    /// The late event comes.
    Logged,
    /// The computer sleeps and wakes.
    Slept,
    /// The log has the event of going to sleep, as at a "Shut down", and the process still runs.
    GoesToSleep,
    /// The bridge's process reads the log.
    Read,
    /// The person gives the process a command, which is recorded.
    Commanded,
    /// The process ends, and another one starts.
    Process,
}

use Event::{Commanded, GoesToSleep, Logged, Process, Read, Slept, TurnedOn, TurnedOnUnlogged};

const EVENTS: [Event; 8] = [
    TurnedOn,
    TurnedOnUnlogged,
    Logged,
    Slept,
    GoesToSleep,
    Read,
    Commanded,
    Process,
];

/// A reading, as the process that the last command was given to had it first in the wake of the command.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadIn {
    Awake,
    /// The log had the sleep at the end of this wake.
    GoingToSleep,
}

/// The last command, as it was.
#[derive(Clone, Copy)]
struct Given {
    /// How often the computer had been turned on.
    turned_on: usize,
    /// How often it had woken.
    woke: usize,
    read: Option<ReadIn>,
}

/// A computer since a Restart, and the service on it.
struct Computer {
    /// Goes on by one with each event.
    now: u64,
    last_wake: u64,
    turned_on: usize,
    woke: usize,
    /// The wake that was the last power-on.
    turned_on_in: usize,
    /// Whether the log has the event of a sleep that has not come yet.
    going_to_sleep: bool,
    slept_since_turned_on: bool,
    /// What can be read, the oldest first.
    log: Vec<Entry>,
    unlogged: Option<Entry>,
    written: u64,
    /// The command in the key.
    recorded: Option<Command>,
    process: SharedMemory,
    /// The first reading of the process in this wake.
    read: Option<ReadIn>,
    /// Whether the computer had slept since it was turned on, when the process first read of that.
    told_after_a_sleep: bool,
    given: Option<Given>,
}

impl Computer {
    /// The log has the Restart's event, or that is late.
    fn restarted(unlogged: bool) -> Self {
        let mut computer = Self {
            now: 1,
            last_wake: 0,
            turned_on: 0,
            woke: 0,
            turned_on_in: 0,
            going_to_sleep: false,
            slept_since_turned_on: false,
            log: Vec::new(),
            unlogged: None,
            written: 0,
            recorded: None,
            process: SharedMemory::default(),
            read: None,
            told_after_a_sleep: false,
            given: None,
        };
        let before = computer.boot(BootType::Full);
        computer.log.push(before);
        let restart = computer.boot(BootType::Full);
        match unlogged {
            true => computer.unlogged = Some(restart),
            false => computer.log.push(restart),
        }
        computer
    }

    /// The times of the events are all the same: a clock that was set must not matter.
    fn event(&mut self) -> LogEvent {
        self.written += 1;
        LogEvent {
            record: self.written,
            created: 0,
        }
    }

    fn boot(&mut self, boot_type: BootType) -> Entry {
        let event = self.event();
        Entry::Boot(BootEvent { event, boot_type })
    }

    /// The log has the system's events in the order in which they happened, and the one for going to sleep can be read from
    /// the wake on. So what was late is there by then.
    fn go_to_sleep(&mut self) {
        if std::mem::replace(&mut self.going_to_sleep, true) {
            return;
        }
        self.log.extend(self.unlogged.take());
        let sleep = Entry::Sleep(self.event());
        self.log.push(sleep);
        self.slept_since_turned_on = true;
    }

    fn sleep_and_wake(&mut self) {
        self.go_to_sleep();
        self.going_to_sleep = false;
        self.last_wake = self.now;
        self.woke += 1;
        self.read = None;
    }

    fn turn_on(&mut self) -> Entry {
        self.sleep_and_wake();
        self.turned_on += 1;
        self.turned_on_in = self.woke;
        self.slept_since_turned_on = false;
        self.boot(BootType::FastStartup)
    }

    fn pass(&mut self, event: Event) {
        self.now += 1;
        match event {
            TurnedOn => {
                let boot = self.turn_on();
                self.log.push(boot);
            }
            TurnedOnUnlogged => self.unlogged = Some(self.turn_on()),
            Logged => self.log.extend(self.unlogged.take()),
            Slept => self.sleep_and_wake(),
            GoesToSleep => self.go_to_sleep(),
            Read => self.read(),
            Commanded => {
                let (at, woke) = (InterruptTime(self.now), InterruptTime(self.last_wake));
                self.process.note_command(at, Some(woke));
                self.record();
                self.given = Some(Given {
                    turned_on: self.turned_on,
                    woke: self.woke,
                    read: self.read,
                });
            }
            Process => {
                self.process = SharedMemory::default();
                self.read = None;
            }
        }
    }

    fn read(&mut self) {
        let was_told = self.is_told();
        let mut entries = self.log.iter().rev().cloned();
        let Ok(log) = newest_of(|| Ok::<_, Infallible>(entries.next()), |_, _| {});
        let learned = self.process.learn(Reading {
            log,
            last_wake: InterruptTime(self.last_wake),
        });
        if learned.command_placed {
            self.record();
        }
        self.read.get_or_insert(match self.going_to_sleep {
            false => ReadIn::Awake,
            true => ReadIn::GoingToSleep,
        });
        if !was_told {
            self.told_after_a_sleep = self.slept_since_turned_on;
        }
        // A command of an earlier process is none of this one's.
        if self.process.get().command.is_some() {
            let given = self.given.as_mut().expect("the process was given one");
            if given.woke == self.woke {
                given.read = self.read;
            }
        }
    }

    fn record(&mut self) {
        self.recorded = self.process.get().command;
    }

    /// Whether the process has read which was the last time that the computer was turned on.
    fn is_told(&self) -> bool {
        let last = self
            .log
            .iter()
            .chain(&self.unlogged)
            .rev()
            .find_map(|entry| match entry {
                Entry::Boot(boot) => Some(boot.event),
                Entry::Sleep(_) => None,
            });
        let read = self.process.get().reading.map(|reading| reading.log.power_on.name());
        read == last.map(PowerOn::Event)
    }

    /// Whether the command stands, by what the service decides. None if it has not read the log.
    fn decided(&self) -> Option<bool> {
        let memory = self.process.get();
        let reading = memory.reading?;
        let record = Record {
            command: self.recorded,
            ..Record::default()
        };
        match decide(Some(&record), Some(&reading), memory.command) {
            Decision::Due => Some(false),
            Decision::CommandStands => Some(true),
            other => panic!("{other:?}, with a log and nothing handled"),
        }
    }

    /// Whether the command came after the computer was last turned on.
    fn truth(&self) -> bool {
        self.given.is_some_and(|given| given.turned_on == self.turned_on)
    }

    /// Why nothing that the service reads tells on which side of the last power-on the command was.
    fn untold(&self) -> Option<Untold> {
        let given = self.given?;
        // Otherwise the last wake was that power-on, and the time of the command tells.
        if !self.told_after_a_sleep {
            return None;
        }
        match given.read {
            None => Some(Untold::LogNotRead),
            Some(ReadIn::GoingToSleep) if self.turned_on_in == given.woke + 1 => Some(Untold::ReadAsItShutDown),
            Some(ReadIn::GoingToSleep) => None,
            Some(ReadIn::Awake) => None,
        }
    }
}

/// Why a command from before the last power-on stands. In each case the computer also slept after that power-on, before the
/// service read of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Untold {
    /// The process did not read the log in the wake in which the command was given.
    LogNotRead,
    /// It read the log in that wake only as the computer went off for that power-on: a log that is late to tell of a
    /// power-on reads the same.
    ReadAsItShutDown,
}

/// Calls `visit` with every order of up to [`LENGTH`] events.
fn every_order(orders: &mut Vec<Event>, visit: &mut impl FnMut(&[Event])) {
    visit(orders);
    if orders.len() == LENGTH {
        return;
    }
    for event in EVENTS {
        // The second of two has no effect.
        if matches!(event, Read | Process | Logged | GoesToSleep) && orders.last() == Some(&event) {
            continue;
        }
        orders.push(event);
        every_order(orders, visit);
        orders.pop();
    }
}

/// An order, after a Restart whose event was late or not.
type Case = (bool, Vec<Event>);

fn keep_shorter(shortest: &mut Option<Case>, case: Case) {
    if shortest.as_ref().is_none_or(|(_, order)| case.1.len() < order.len()) {
        *shortest = Some(case);
    }
}

#[skuld::test]
fn a_command_stands_if_the_computer_was_not_turned_on_since() {
    let (mut overridden, mut outdated) = (None, None);
    let (mut log_not_read, mut read_as_it_shut_down) = (None, None);
    for unlogged in [false, true] {
        every_order(&mut Vec::new(), &mut |order| {
            let mut computer = Computer::restarted(unlogged);
            for &event in order {
                computer.pass(event);
            }
            let Some(stands) = computer.decided() else {
                return;
            };
            let kind = match (computer.truth(), stands) {
                (true, true) | (false, false) => return,
                (true, false) => &mut overridden,
                // It is decided again once the process has read of the last power-on.
                (false, true) if !computer.is_told() => return,
                (false, true) => match computer.untold() {
                    None => &mut outdated,
                    Some(Untold::LogNotRead) => &mut log_not_read,
                    Some(Untold::ReadAsItShutDown) => &mut read_as_it_shut_down,
                },
            };
            keep_shorter(kind, (unlogged, order.to_vec()));
        });
    }

    assert_eq!(
        (overridden, outdated),
        (None, None),
        "a command from after the computer was turned on is overridden; one from before that stands, though it can be told"
    );
    // The shortest order of each kind that cannot be told.
    assert_eq!(log_not_read, Some((false, vec![Commanded, TurnedOn, Slept, Read])));
    assert_eq!(
        read_as_it_shut_down,
        Some((false, vec![GoesToSleep, Read, Commanded, TurnedOn, Slept, Read]))
    );
}
