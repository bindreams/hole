use windows_registry::CURRENT_USER;

use super::boot_key::{Command, LogEvent};
use super::interrupt_time::InterruptTime;
use super::log_watch::Newest;
use super::*;
use crate::test_support::log_capture::logs_of;
use crate::test_support::registry_scratch::ScratchKey;
use crate::test_support::stated_boot::settle;

fn event(record: u64) -> PowerOn {
    PowerOn::Event(LogEvent { record, created: 0 })
}

/// The "Shut down" before the power-on `record`.
fn shut_down(record: u64) -> LogEvent {
    LogEvent {
        record: 100 + record,
        created: 0,
    }
}

/// A sleep after the power-on `record`.
fn sleep(record: u64) -> LogEvent {
    LogEvent {
        record: 200 + record,
        created: 0,
    }
}

/// A log whose latest power-on is `newest`, with Fast Startup.
fn log(newest: PowerOn, slept: bool) -> Newest {
    let (power_on, last_sleep) = match newest {
        PowerOn::NotInLog => (LastPowerOn::NotInLog, sleep(0)),
        PowerOn::Event(event) => {
            let shut_down = Some(shut_down(event.record));
            (LastPowerOn::FastStartup { event, shut_down }, sleep(event.record))
        }
    };
    Newest {
        power_on,
        sleeps: slept.then_some(last_sleep).into_iter().collect(),
    }
}

/// A command of a wake in which the log was not read.
fn unplaced(at: u64) -> Command {
    Command {
        at: InterruptTime(at),
        log_end: None,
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
            recovered: false,
        })
    };
    let read = |log| {
        Some(Reading {
            log,
            last_wake: InterruptTime(10),
        })
    };
    let reading = |newest, slept| read(log(newest, slept));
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
        ("old command, empty log",          record(None, Some(9)),          awake(none()), CommandStands),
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
        assert_eq!(decide(record.as_ref(), reading.as_ref(), None), expected, "{case}");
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
            decide(record.as_ref(), reading.as_ref(), command.map(unplaced)),
            expected,
            "{case}"
        );
    }

    let given = |at, log_end| {
        Some(Command {
            at: InterruptTime(at),
            log_end: Some(log_end),
        })
    };
    let boot = |record| LogEvent { record, created: 0 };
    let of_kind = |power_on| {
        read(Newest {
            power_on,
            sleeps: vec![sleep(2)],
        })
    };
    let new_kernel = || of_kind(LastPowerOn::NewKernel(boot(2)));
    let no_shut_down = || {
        of_kind(LastPowerOn::FastStartup {
            event: boot(2),
            shut_down: None,
        })
    };
    #[rustfmt::skip]
    let table = [
        // the log; the command, and the log's end when it was given
        ("before the newest, slept",        slept(two()),   given(9, boot(1)),      Due),
        ("a sleep before the newest",       slept(two()),   given(9, sleep(1)),     Due),
        ("after the newest, slept",         slept(two()),   given(9, boot(2)),      CommandStands),
        ("a sleep after the newest",        slept(two()),   given(9, sleep(2)),     CommandStands),
        ("after the newest, by the log",    awake(two()),   given(9, boot(2)),      CommandStands),
        // The log told late of the newest.
        ("as it was late",                  slept(two()),   given(9, shut_down(2)), CommandStands),
        ("later than a wake after it",      slept(two()),   given(11, boot(1)),     CommandStands),
        ("later than the newest",           awake(two()),   given(11, boot(1)),     CommandStands),
        ("before the newest",               awake(two()),   given(9, boot(1)),      Due),
        ("the log was cleared, slept",      slept(none()),  given(9, boot(1)),      CommandStands),
        ("the log lost the shutdown",       no_shut_down(), given(9, boot(1)),      CommandStands),
        // The log told late of a Restart, which leaves no command from before it.
        ("after a Restart",                 new_kernel(),   given(9, boot(1)),      CommandStands),
    ];
    for (case, reading, command, expected) in table {
        let recorded = Record {
            command,
            ..Record::default()
        };
        let reading = reading.as_ref();
        assert_eq!(decide(Some(&recorded), reading, None), expected, "recorded: {case}");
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
    /// The one that the log and the commands go with.
    last_wake: InterruptTime,
    /// Whether the computer slept since the power-on that the log tells of.
    slept: bool,
}

impl Computer {
    fn new(test: &str) -> Self {
        let (service, _key) = ScratchKey::created("boot-session", test);
        Self {
            service,
            last_wake: InterruptTime(0),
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

    /// The person gives `process` a command.
    fn note_command(&self, process: &ServiceBootSession) {
        process.note_command_at(interrupt_time::now(), Ok(self.last_wake));
    }

    /// [`Self::note_command`], which is then recorded as the bridge does it.
    fn command(&self, process: &ServiceBootSession) -> io::Result<()> {
        self.note_command(process);
        process.record_command()
    }

    fn reading(&self, newest: PowerOn) -> Reading {
        Reading {
            log: log(newest, self.slept),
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

    computer.command(&computer.process()).unwrap();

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
        computer.command(&computer.process()).unwrap();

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
    computer.command(&restarted).unwrap();
    computer.wake();
    computer.tell(&restarted, event(1));

    assert_eq!(settle(&restarted, true), COMMANDED);
}

/// The process is frozen in the middle of a decision, and goes on after the computer was turned on again.
#[skuld::test]
fn only_the_power_on_that_was_decided_about_is_recorded() {
    let mut computer = Computer::new("overtaken");
    let kept = computer.process_with(event(1));
    let decision = kept.decide();
    assert_eq!(decision.choice(), DUE);
    computer.wake();
    computer.tell(&kept, event(2));
    decision.carried_out(true);

    assert_eq!(settle(&kept, true), DUE, "nobody applied the choice for the second");
}

/// A command given before a power-on that the process lives through is known to the process, and does not count.
#[skuld::test]
fn a_command_from_before_the_power_on_does_not_stand() {
    let mut computer = Computer::new("before");
    let kept = computer.process_with(event(1));
    computer.command(&kept).unwrap();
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
    computer.command(&kept).unwrap_err();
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
    computer.command(&kept).unwrap();
    computer.wake();
    computer.tell(&kept, event(2));
    assert_eq!(settle(&kept, false), StartupChoice::Unknown, "a command from before it");

    computer.command(&kept).unwrap();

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
                computer.command(&started).unwrap();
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
    computer.command(&started).unwrap();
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
        computer.command(&evening).unwrap();
        if told_after {
            computer.tell(&evening, event(1));
        }
        drop(evening);

        computer.wake();
        computer.sleep();

        let expected = match told_before || told_after {
            true => DUE,
            // The log was never read in the wake of the command.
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
    computer.command(&morning).unwrap();
    drop(morning);

    computer.sleep();

    assert_eq!(settle(&computer.process_with(event(2)), true), NOT_DUE);
}

/// The person disconnects right after turning the computer on, while the log still ends with the "Shut down".
#[skuld::test]
fn a_command_from_before_the_log_tells_of_the_power_on_stands_after_a_sleep() {
    let mut computer = Computer::new("slept-late");
    settle(&computer.process_with(event(1)), true);
    computer.wake();
    let morning = computer.process();
    morning.known.learn(Reading {
        log: Newest {
            sleeps: vec![shut_down(2)],
            ..log(event(1), false)
        },
        last_wake: computer.last_wake,
    });
    computer.command(&morning).unwrap();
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
    computer.note_command(&process);
    assert_eq!(asked(), 0, "the log was read since the last wake");

    computer.sleep();
    computer.note_command(&process);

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
    computer.note_command(&process);
    computer.note_command(&process);
    let last = process.known.memory.get().command;

    process.record_command().unwrap();
    process.record_command().unwrap();

    assert_eq!(process.known.key.read().unwrap().command, last);
    assert!(last.unwrap().log_end.is_some());
}

/// It is the startup of the computer that the bridge is told of. A reading that only says where a command was given is none.
#[skuld::test]
fn a_reading_is_news_if_it_tells_of_another_power_on() {
    let mut computer = Computer::new("news");
    let process = computer.process();
    assert!(process.known.learn(computer.reading(event(1))), "the first");
    assert!(!process.known.learn(computer.reading(event(1))), "the same");

    computer.sleep();
    computer.note_command(&process);
    assert!(
        !process.known.learn(computer.reading(event(1))),
        "the same, and the command is placed"
    );
    assert!(process.known.memory.get().command.unwrap().log_end.is_some(), "setup");

    computer.wake();
    assert!(process.known.learn(computer.reading(event(2))), "another");
}

/// Such a command can hold back the next startup choice.
#[skuld::test]
fn a_command_whose_wake_the_system_does_not_tell_is_noted_and_the_reason_logged() {
    let computer = Computer::new("no-wake");
    let process = computer.process_with(event(1));

    let logs = logs_of(|| process.note_command_at(interrupt_time::now(), Err(io::Error::other("no wake"))));

    assert!(logs.contains("WARN") && logs.contains("no wake"), "{logs}");
    assert_eq!(settle(&process, false), COMMANDED);
}

/// Each later process of the boot applies the choice again until the log can be read.
#[skuld::test]
fn a_choice_handled_without_the_log_is_logged_as_unrecorded() {
    let computer = Computer::new("unnamed");
    for (applied, lines) in [(true, 1), (false, 0)] {
        let logs = logs_of(|| assert_eq!(settle(&computer.process(), applied), DUE));
        assert_eq!(
            logs.matches("a later start may apply it again").count(),
            lines,
            "{logs}"
        );
    }
}

/// The one process that is there from the kernel's start to its end.
#[skuld::test]
fn the_start_of_the_kernel_goes_by_its_own_process() {
    let boot = current_boot().unwrap();
    assert_eq!(current_boot().unwrap(), boot);

    let made: u64 = boot.as_str().parse().unwrap();
    assert!(0 < made && made < Stamp::current().created(), "{made}");
}

#[skuld::test]
fn a_recovery_is_the_first_of_a_boot_until_one_is_recorded() {
    let computer = Computer::new("first-recovery");
    assert!(computer.process().is_first_recovery());
    assert!(computer.process().is_first_recovery(), "the first was cut short");

    computer.process().record_recovery().unwrap();

    assert!(!computer.process().is_first_recovery());
}

/// An install records a command. Before it, a bridge of an earlier release may have run.
#[skuld::test]
fn a_recovery_after_an_install_or_a_handled_startup_is_not_the_first() {
    let computer = Computer::new("recovery-after-install");
    let install = computer.process();
    install.note_command();
    install.record_command().unwrap();
    assert!(!computer.process().is_first_recovery());

    let computer = Computer::new("recovery-after-startup");
    settle(&computer.process_with(event(1)), true);
    assert!(!computer.process().is_first_recovery());
}

#[skuld::test]
fn a_recorded_recovery_leaves_the_startup_choice_due() {
    let computer = Computer::new("recovery-before-choice");
    computer.process().record_recovery().unwrap();

    assert_eq!(settle(&computer.process(), false), DUE, "with no log");
    assert_eq!(settle(&computer.process_with(event(1)), true), DUE);
    assert!(!computer.process().is_first_recovery());
}
