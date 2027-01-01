use windows_registry::CURRENT_USER;

use super::interrupt_time::InterruptTime;
use super::*;
use crate::boot_session::BootId;
use crate::test_support::registry_scratch::ScratchKey;
use crate::test_support::stated_boot::settle;

fn event(name: &str) -> PowerOn {
    PowerOn::Event(BootId(name.to_owned()))
}

/// The computer woke last at 10.
#[skuld::test]
fn whether_the_choice_is_due() {
    use Decision::{CommandStands, Due, Handled, Unknown};
    let record = |handled, command: Option<u64>| {
        Some(Record {
            handled,
            command: command.map(InterruptTime),
        })
    };
    let reading = |newest, slept_since| {
        Some(Reading {
            newest,
            slept_since,
            last_wake: InterruptTime(10),
        })
    };
    let (one, two, none) = (|| event("1"), || event("2"), || PowerOn::NotInLog);
    let awake = |newest| reading(newest, false);
    let slept = |newest| reading(newest, true);
    #[rustfmt::skip]
    let table = [
        // the handled power-on, the time of the command, the log, the decision
        ("no key",                          record(None, None),             awake(one()),  Due),
        ("no key, slept",                   record(None, None),             slept(one()),  Due),
        ("no key, empty log",               record(None, None),             awake(none()), Due),
        ("no key, no log",                  record(None, None),             None,          Due),
        ("only an old command",             record(None, Some(9)),          awake(one()),  Due),
        ("a command as the computer woke",  record(None, Some(10)),         awake(one()),  Due),
        ("only a new command",              record(None, Some(11)),         awake(one()),  CommandStands),
        ("only an old command, slept",      record(None, Some(9)),          slept(one()),  CommandStands),
        ("only a new command, slept",       record(None, Some(11)),         slept(one()),  CommandStands),
        ("old command, empty log",          record(None, Some(9)),          awake(none()), Due),
        ("new command, empty log",          record(None, Some(11)),         awake(none()), CommandStands),
        ("old command, slept, empty log",   record(None, Some(9)),          slept(none()), CommandStands),
        ("only a command, no log",          record(None, Some(11)),         None,          Unknown),
        ("handled",                         record(Some(one()), None),      awake(one()),  Handled),
        ("handled, slept",                  record(Some(one()), None),      slept(one()),  Handled),
        ("handled, old command",            record(Some(one()), Some(9)),   awake(one()),  Handled),
        ("handled, new command",            record(Some(one()), Some(11)),  awake(one()),  Handled),
        ("handled, log cleared",            record(Some(one()), Some(9)),   awake(none()), Handled),
        ("handled, no log",                 record(Some(one()), None),      None,          Unknown),
        ("handled, new command, no log",    record(Some(one()), Some(11)),  None,          Unknown),
        ("another",                         record(Some(one()), None),      awake(two()),  Due),
        ("another, slept",                  record(Some(one()), None),      slept(two()),  Due),
        ("another, old command",            record(Some(one()), Some(9)),   awake(two()),  Due),
        ("another, new command",            record(Some(one()), Some(11)),  awake(two()),  CommandStands),
        ("another, old command, slept",     record(Some(one()), Some(9)),   slept(two()),  CommandStands),
        ("still empty",                     record(Some(none()), None),     awake(none()), Handled),
        ("still empty, new command",        record(Some(none()), Some(11)), awake(none()), Handled),
        ("the log's first",                 record(Some(none()), None),     awake(one()),  Due),
        ("the log's first, old command",    record(Some(none()), Some(9)),  awake(one()),  Due),
        ("the log's first, new command",    record(Some(none()), Some(11)), awake(one()),  CommandStands),
        ("was empty, no log",               record(Some(none()), None),     None,          Unknown),
        ("unreadable key",                  None,                           awake(one()),  Unknown),
        ("unreadable key, no log",          None,                           None,          Unknown),
    ];
    for (case, record, reading, expected) in table {
        assert_eq!(decide(record.as_ref(), reading.as_ref()), expected, "{case}");
    }
}

// The sequences, over a registry key ==================================================================================

/// The service on a computer whose log a test states.
struct Computer {
    service: ScratchKey,
    last_wake: InterruptTime,
}

impl Computer {
    fn new(test: &str) -> Self {
        let (service, _key) = ScratchKey::created("boot-session", test);
        Self {
            service,
            last_wake: InterruptTime(0),
        }
    }

    /// A process of the service, to which the log has not answered.
    fn process(&self) -> ServiceBootSession {
        ServiceBootSession::at(BootKey::under(|| CURRENT_USER, self.service.path()))
    }

    /// A process of the service that reads `newest` in the log.
    fn process_with(&self, newest: PowerOn) -> ServiceBootSession {
        let process = self.process();
        self.tell(&process, newest);
        process
    }

    /// The log says to `process` that the latest power-on is `newest`.
    fn tell(&self, process: &ServiceBootSession, newest: PowerOn) {
        process.latest.learn(Reading {
            newest,
            slept_since: false,
            last_wake: self.last_wake,
        });
    }

    /// The computer is turned off and on with Fast Startup, or sleeps.
    fn wake(&mut self) {
        self.last_wake = interrupt_time::now();
        // What comes next is later, also on a counter that stands for a moment.
        while interrupt_time::now() == self.last_wake {
            std::hint::spin_loop();
        }
    }
}

const DUE: StartupChoice = StartupChoice::Due;
const NOT_DUE: StartupChoice = StartupChoice::NotDue;

#[skuld::test]
fn the_choice_is_applied_once_for_each_power_on() {
    let mut computer = Computer::new("once");
    let first = computer.process_with(event("1"));
    assert_eq!(settle(&first, false, true), DUE);
    assert_eq!(settle(&first, false, true), NOT_DUE);
    let kept = computer.process_with(event("1"));
    assert_eq!(settle(&kept, false, true), NOT_DUE);

    computer.wake();
    computer.tell(&kept, event("2"));
    assert_eq!(settle(&kept, false, true), DUE);
    assert_eq!(settle(&kept, false, true), NOT_DUE);
    assert_eq!(settle(&computer.process_with(event("2")), false, true), NOT_DUE);
}

/// As with settings that cannot be read.
#[skuld::test]
fn a_choice_that_was_not_applied_stays_due_until_a_command() {
    let computer = Computer::new("not-applied");
    for _start in 0..2 {
        assert_eq!(settle(&computer.process_with(event("1")), false, false), DUE);
    }

    computer.process().note_command().unwrap();

    assert_eq!(settle(&computer.process_with(event("1")), false, false), NOT_DUE);
}

/// The log is slow after a power-on, and the process that took the command, an Exit say, ends before it answers.
#[skuld::test]
fn a_command_before_the_log_answers_stands_in_the_next_process() {
    for handled_before in [false, true] {
        let mut computer = Computer::new("unanswered");
        if handled_before {
            settle(&computer.process_with(event("1")), false, true);
        }
        computer.wake();
        computer.process().note_command().unwrap();

        for _start in 0..2 {
            let next = computer.process_with(event("2"));
            assert_eq!(settle(&next, false, true), NOT_DUE, "{handled_before}");
        }

        // Once for that power-on: the command is an old one at the next.
        computer.wake();
        assert_eq!(settle(&computer.process_with(event("3")), false, true), DUE);
    }
}

/// The log fails for a while in the middle of a boot, and the computer sleeps.
#[skuld::test]
fn a_log_that_fails_for_a_while_does_not_make_a_handled_power_on_due_again() {
    let mut computer = Computer::new("log-fails");
    settle(&computer.process_with(event("1")), false, true);

    let restarted = computer.process();
    assert_eq!(settle(&restarted, false, true), StartupChoice::Unknown);
    restarted.note_command().unwrap();
    computer.wake();
    computer.tell(&restarted, event("1"));

    assert_eq!(settle(&restarted, true, true), NOT_DUE);
}

/// The process is frozen in the middle of a decision, and goes on after the computer was turned on again.
#[skuld::test]
fn only_the_power_on_that_was_decided_about_is_recorded() {
    let mut computer = Computer::new("overtaken");
    let kept = computer.process_with(event("1"));
    kept.settle(false, &mut |choice| {
        assert_eq!(choice, DUE);
        computer.wake();
        computer.tell(&kept, event("2"));
        true
    });

    assert_eq!(
        settle(&kept, false, true),
        DUE,
        "nobody applied the choice for the second"
    );
}

/// A command given before a power-on that the process lives through is known to the process, and does not count.
#[skuld::test]
fn a_command_from_before_the_power_on_does_not_stand() {
    let mut computer = Computer::new("before");
    let kept = computer.process_with(event("1"));
    kept.note_command().unwrap();
    computer.wake();
    computer.tell(&kept, event("2"));

    assert_eq!(settle(&kept, true, true), DUE);
}

/// The log was cleared before Hole was installed.
#[skuld::test]
fn an_empty_log_is_no_power_on_of_its_own() {
    let mut computer = Computer::new("cleared");
    assert_eq!(settle(&computer.process_with(PowerOn::NotInLog), false, true), DUE);
    for _start in 0..2 {
        let restarted = computer.process_with(PowerOn::NotInLog);
        assert_eq!(settle(&restarted, false, true), NOT_DUE);
    }

    computer.wake();
    assert_eq!(settle(&computer.process_with(event("1")), false, true), DUE);
    assert_eq!(settle(&computer.process_with(PowerOn::NotInLog), false, true), NOT_DUE);
}

/// The next start finds a record it can read.
#[skuld::test]
fn a_record_that_cannot_be_read_is_replaced() {
    let computer = Computer::new("unreadable");
    let leaf = CURRENT_USER
        .create(format!(r"{}\Boot", computer.service.path()))
        .unwrap();
    leaf.set_u32("HandledPowerOn", 1).unwrap();

    assert_eq!(
        settle(&computer.process_with(event("1")), false, true),
        StartupChoice::Unknown
    );

    assert_eq!(settle(&computer.process_with(event("1")), false, true), NOT_DUE);
}
