use windows_registry::CURRENT_USER;

use super::boot_key::{Command, PowerOnEvent};
use super::interrupt_time::InterruptTime;
use super::*;
use crate::test_support::registry_scratch::ScratchKey;
use crate::test_support::stated_boot::settle;

fn event(record: u64) -> PowerOn {
    PowerOn::Event(PowerOnEvent { record, created: 0 })
}

/// A command, without the power-on it followed.
fn unplaced(at: u64) -> Command {
    Command {
        at: InterruptTime(at),
        followed: None,
    }
}

/// The computer woke last at 10.
#[skuld::test]
fn whether_the_choice_is_due() {
    use Decision::{CommandMayStand, CommandStands, Due, Handled, Unknown};
    let record = |handled, command: Option<u64>| {
        Some(Record {
            handled,
            command: command.map(unplaced),
        })
    };
    let reading = |newest, slept_since| {
        Some(Reading {
            newest,
            slept_since,
            last_wake: InterruptTime(10),
        })
    };
    let (one, two, none) = (|| event(1), || event(2), || PowerOn::NotInLog);
    let awake = |newest| reading(newest, false);
    let slept = |newest| reading(newest, true);
    #[rustfmt::skip]
    let table = [
        // the key: the handled power-on, the time of the command; the log; the decision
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
        assert_eq!(decide(record.as_ref(), reading, None), expected, "{case}");
    }

    let (old, new) = (Some(9), Some(11));
    #[rustfmt::skip]
    let table = [
        // the key and the log as above; the time of this process's command
        ("unrecorded new command",            record(None, None),          awake(one()),  new,      CommandStands),
        ("unrecorded old command",            record(None, None),          awake(one()),  old,      Due),
        ("as the computer woke",              record(None, None),          awake(one()),  Some(10), Due),
        ("unrecorded old command, slept",     record(None, None),          slept(one()),  old,      CommandStands),
        ("over an older record",              record(None, old),           awake(one()),  new,      CommandStands),
        ("under a newer record",              record(None, new),           awake(one()),  old,      CommandStands),
        ("unrecorded, another",               record(Some(one()), None),   awake(two()),  new,      CommandStands),
        ("unrecorded, handled",               record(Some(one()), None),   awake(one()),  new,      Handled),
        ("unreadable key, new command",       None,                        awake(one()),  new,      CommandStands),
        ("unreadable key, old command",       None,                        awake(one()),  old,      Unknown),
        ("unreadable key, slept",             None,                        slept(one()),  old,      CommandStands),
        ("no log, command",                   record(None, None),          None,          new,      CommandMayStand),
        ("no log, recorded command",          record(Some(one()), new),    None,          new,      CommandMayStand),
        ("no log, unreadable key, command",   None,                        None,          new,      CommandMayStand),
    ];
    for (case, record, reading, command, expected) in table {
        assert_eq!(
            decide(record.as_ref(), reading, command.map(unplaced)),
            expected,
            "{case}"
        );
    }

    let followed = |at, record| {
        Some(Command {
            at: InterruptTime(at),
            followed: Some(PowerOnEvent { record, created: 0 }),
        })
    };
    #[rustfmt::skip]
    let table = [
        // the log; the command, and the power-on it is known to have followed
        ("before the newest, slept",        slept(two()),  followed(9, 1),  Due),
        ("after the newest, slept",         slept(two()),  followed(9, 2),  CommandStands),
        // The log told late of the newest.
        ("later than a wake after it",      slept(two()),  followed(11, 1), CommandStands),
        ("later than the newest",           awake(two()),  followed(11, 1), CommandStands),
        ("before the newest",               awake(two()),  followed(9, 1),  Due),
        ("the log was cleared, slept",      slept(none()), followed(9, 1),  CommandStands),
    ];
    for (case, reading, command, expected) in table {
        let recorded = Record { handled: None, command };
        assert_eq!(decide(Some(&recorded), reading, None), expected, "recorded: {case}");
    }
    for (case, reading, command, expected) in table {
        assert_eq!(
            decide(Some(&Record::default()), reading, command),
            expected,
            "given: {case}"
        );
    }
}

// The sequences, over a registry key ==================================================================================

/// The service on a computer whose log a test states.
struct Computer {
    service: ScratchKey,
    /// The one that the log goes with. The system's own, which is before every command of a test, goes with a test's
    /// commands.
    last_wake: InterruptTime,
    /// Whether the computer slept since the power-on that the log tells of.
    slept: bool,
}

impl Computer {
    fn new(test: &str) -> Self {
        let (service, _key) = ScratchKey::created("boot-session", test);
        Self {
            service,
            last_wake: interrupt_time::last_wake().unwrap(),
            slept: false,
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
        process.known.learn(self.reading(newest));
    }

    fn reading(&self, newest: PowerOn) -> Reading {
        Reading {
            newest,
            slept_since: self.slept,
            last_wake: self.last_wake,
        }
    }

    /// The computer is turned off and on with Fast Startup.
    fn wake(&mut self) {
        self.last_wake = interrupt_time::now();
        // What comes next is later, also on a counter that stands for a moment.
        while interrupt_time::now() == self.last_wake {
            std::hint::spin_loop();
        }
        self.slept = false;
    }

    /// The computer sleeps and wakes.
    fn sleep(&mut self) {
        self.wake();
        self.slept = true;
    }
}

/// The person gives `process` a command, which is recorded as the bridge does it.
fn command(process: &ServiceBootSession) -> io::Result<()> {
    process.note_command();
    process.record_command()
}

const DUE: StartupChoice = StartupChoice::Due;
const NOT_DUE: StartupChoice = StartupChoice::NotDue;
const COMMANDED: StartupChoice = StartupChoice::Commanded;

#[skuld::test]
fn the_choice_is_applied_once_for_each_power_on() {
    let mut computer = Computer::new("once");
    let first = computer.process_with(event(1));
    assert_eq!(settle(&first, true), DUE);
    assert_eq!(settle(&first, true), NOT_DUE);
    let kept = computer.process_with(event(1));
    assert_eq!(settle(&kept, true), NOT_DUE);

    computer.wake();
    computer.tell(&kept, event(2));
    assert_eq!(settle(&kept, true), DUE);
    assert_eq!(settle(&kept, true), NOT_DUE);
    assert_eq!(settle(&computer.process_with(event(2)), true), NOT_DUE);
}

/// As with settings that cannot be read.
#[skuld::test]
fn a_choice_that_was_not_applied_stays_due_until_a_command() {
    let computer = Computer::new("not-applied");
    for _start in 0..2 {
        assert_eq!(settle(&computer.process_with(event(1)), false), DUE);
    }

    command(&computer.process()).unwrap();

    assert_eq!(settle(&computer.process_with(event(1)), false), NOT_DUE);
}

/// The log is slow after a power-on, and the process that took the command, an Exit say, ends before it answers.
#[skuld::test]
fn a_command_before_the_log_answers_stands_in_the_next_process() {
    for handled_before in [false, true] {
        let mut computer = Computer::new("unanswered");
        if handled_before {
            settle(&computer.process_with(event(1)), true);
        }
        computer.wake();
        command(&computer.process()).unwrap();

        for _start in 0..2 {
            let next = computer.process_with(event(2));
            assert_eq!(settle(&next, true), NOT_DUE, "{handled_before}");
        }

        // Once for that power-on: the command is an old one at the next.
        computer.wake();
        assert_eq!(settle(&computer.process_with(event(3)), true), DUE);
    }
}

/// The log fails for a while in the middle of a boot, and the computer sleeps.
#[skuld::test]
fn a_log_that_fails_for_a_while_does_not_make_a_handled_power_on_due_again() {
    let mut computer = Computer::new("log-fails");
    settle(&computer.process_with(event(1)), true);

    let restarted = computer.process();
    assert_eq!(settle(&restarted, true), StartupChoice::Unknown);
    command(&restarted).unwrap();
    computer.wake();
    computer.tell(&restarted, event(1));

    assert_eq!(settle(&restarted, true), COMMANDED);
}

/// The process is frozen in the middle of a decision, and goes on after the computer was turned on again.
#[skuld::test]
fn only_the_power_on_that_was_decided_about_is_recorded() {
    let mut computer = Computer::new("overtaken");
    let kept = computer.process_with(event(1));
    kept.settle(&mut |choice| {
        assert_eq!(choice, DUE);
        computer.wake();
        computer.tell(&kept, event(2));
        true
    });

    assert_eq!(settle(&kept, true), DUE, "nobody applied the choice for the second");
}

/// A command given before a power-on that the process lives through is known to the process, and does not count.
#[skuld::test]
fn a_command_from_before_the_power_on_does_not_stand() {
    let mut computer = Computer::new("before");
    let kept = computer.process_with(event(1));
    command(&kept).unwrap();
    computer.wake();
    computer.tell(&kept, event(2));

    assert_eq!(settle(&kept, true), DUE);
}

/// The log was cleared before Hole was installed.
#[skuld::test]
fn an_empty_log_is_no_power_on_of_its_own() {
    let mut computer = Computer::new("cleared");
    assert_eq!(settle(&computer.process_with(PowerOn::NotInLog), true), DUE);
    for _start in 0..2 {
        let restarted = computer.process_with(PowerOn::NotInLog);
        assert_eq!(settle(&restarted, true), NOT_DUE);
    }

    computer.wake();
    assert_eq!(settle(&computer.process_with(event(1)), true), DUE);
    assert_eq!(settle(&computer.process_with(PowerOn::NotInLog), true), NOT_DUE);
}

/// The next start finds a record it can read.
#[skuld::test]
fn a_record_that_cannot_be_read_is_replaced() {
    let computer = Computer::new("unreadable");
    let leaf = CURRENT_USER
        .create(format!(r"{}\Boot", computer.service.path()))
        .unwrap();
    leaf.set_u32("HandledPowerOn", 1).unwrap();

    assert_eq!(settle(&computer.process_with(event(1)), true), StartupChoice::Unknown);

    assert_eq!(settle(&computer.process_with(event(1)), true), NOT_DUE);
}

/// The service's key cannot be written, here because it is not there.
#[skuld::test]
fn a_command_whose_record_failed_stands() {
    let mut computer = Computer {
        service: ScratchKey::named("boot-session", "unwritable"),
        last_wake: InterruptTime(0),
        slept: false,
    };
    let kept = computer.process_with(event(1));
    command(&kept).unwrap_err();
    assert_eq!(settle(&kept, true), COMMANDED);

    computer.wake();
    computer.tell(&kept, event(2));
    assert_eq!(settle(&kept, true), DUE, "the command is from before this power-on");
}

#[skuld::test]
fn a_command_stands_over_a_power_on_also_when_the_record_cannot_be_read() {
    let mut computer = Computer::new("unreadable-commanded");
    let leaf = CURRENT_USER
        .create(format!(r"{}\Boot", computer.service.path()))
        .unwrap();
    leaf.set_u32("HandledPowerOn", 1).unwrap();
    let kept = computer.process_with(event(1));
    command(&kept).unwrap();
    computer.wake();
    computer.tell(&kept, event(2));
    assert_eq!(settle(&kept, false), StartupChoice::Unknown, "a command from before it");

    command(&kept).unwrap();

    assert_eq!(settle(&kept, false), COMMANDED);
}

/// The log's service fails when the bridge starts, and is back hours later. With "Do not connect" the saved session may
/// have come up meanwhile: the choice then ends it, unless the person gave a command since.
#[skuld::test]
fn a_choice_carried_out_without_the_log_is_due_again_when_the_log_is_back() {
    for (handled_before, first) in [(true, StartupChoice::Unknown), (false, DUE)] {
        for (connects, once_back) in [(false, DUE), (true, COMMANDED)] {
            let case = format!("handled before: {handled_before}, connects: {connects}");
            let mut computer = Computer::new("log-is-back");
            if handled_before {
                settle(&computer.process_with(event(1)), true);
                computer.wake();
            }
            let started = computer.process();
            assert_eq!(settle(&started, true), first, "{case}");
            if connects {
                command(&started).unwrap();
            }

            computer.tell(&started, event(2));

            assert_eq!(settle(&started, true), once_back, "{case}");
        }
    }
}

/// The log does not answer at the start, and the start leaves the tunnel to the command.
#[skuld::test]
fn a_command_without_the_log_stands_until_the_computer_is_turned_on() {
    let mut computer = Computer::new("commanded-unread");
    let started = computer.process();
    command(&started).unwrap();
    computer.wake();
    assert_eq!(settle(&started, false), COMMANDED);

    computer.tell(&started, event(2));

    assert_eq!(settle(&started, true), DUE);
}

/// Exit in the evening, "Shut down", and the next day the computer sleeps once before anything of Hole runs.
#[skuld::test]
fn a_command_from_before_a_power_on_does_not_stand_after_a_sleep() {
    // What the log had told when the command was given. If not by then, then by the time the bridge ends.
    for (told_before, told_after) in [(true, false), (false, true), (false, false)] {
        let case = format!("told before: {told_before}, after: {told_after}");
        let mut computer = Computer::new("slept");
        settle(&computer.process_with(event(1)), true);
        let evening = computer.process();
        if told_before {
            computer.tell(&evening, event(1));
        }
        command(&evening).unwrap();
        if told_after {
            computer.tell(&evening, event(1));
        }
        drop(evening);

        computer.wake();
        computer.sleep();

        let expected = match told_before || told_after {
            true => DUE,
            // The log never said which power-on it followed.
            false => NOT_DUE,
        };
        assert_eq!(settle(&computer.process_with(event(2)), true), expected, "{case}");
    }
}

/// The command is from after the power-on, and the computer slept before any process read the log.
#[skuld::test]
fn a_command_from_after_a_power_on_stands_after_a_sleep() {
    let mut computer = Computer::new("slept-after");
    settle(&computer.process_with(event(1)), true);
    let morning = computer.process_with(event(2));
    command(&morning).unwrap();
    drop(morning);

    computer.sleep();

    assert_eq!(settle(&computer.process_with(event(2)), true), NOT_DUE);
}

/// The log is not told of a wake from sleep, so the process does not know whether that was a power-on.
#[skuld::test]
fn a_command_after_a_sleep_has_the_log_read() {
    let mut computer = Computer::new("asks");
    let process = computer.process_with(event(1));
    let asked = || process.inbox.lock().unwrap().as_ref().unwrap().try_iter().count();
    process.note_command();
    assert_eq!(asked(), 0, "the log was read since the last wake");

    // The reading is of another wake than the command.
    computer.sleep();
    computer.tell(&process, event(1));
    process.note_command();

    assert_eq!(asked(), 1);
}

/// Until the log can be read, a power-on that it then names can still be due.
#[skuld::test]
fn the_system_is_awaited_until_the_log_is_read() {
    let computer = Computer::new("awaited");
    let process = computer.process();
    assert!(process.awaits_the_system());

    computer.tell(&process, event(1));

    assert!(!process.awaits_the_system());
}

/// The writes of two commands overlap, and the log tells of one of them: the key ends with the last command.
#[skuld::test]
fn the_record_is_of_the_last_command() {
    let computer = Computer::new("last");
    let process = computer.process_with(event(1));
    process.note_command();
    process.note_command();
    let last = process.known.memory.get().command;

    process.record_command().unwrap();
    process.record_command().unwrap();

    assert_eq!(process.known.key.read().unwrap().command, last);
    assert!(last.unwrap().followed.is_some());
}
