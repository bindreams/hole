use windows_registry::CURRENT_USER;

use super::boot_log::{BootEvent, BootType};
use super::*;
use crate::boot_session::BootId;
use crate::test_support::registry_scratch::ScratchKey;

fn id(record: u64) -> BootId {
    event(record).id()
}

fn event(record: u64) -> BootEvent {
    BootEvent {
        record,
        created: 134_000_000_000_000_000,
        boot_type: BootType::FastStartup,
    }
}

#[skuld::test]
fn which_start_this_is() {
    use ThisBoot::{FirstStart, Restart, Unknown};
    let recorded = || Recorded::Under(BootName::Event(id(1)));
    let no_event = || Recorded::Under(BootName::NoEvent);
    let unknown = || Recorded::Under(BootName::Unknown);
    let found = |record| Answer::Boot {
        id: id(record),
        lived_through: false,
    };
    let arrived = |record| Answer::Boot {
        id: id(record),
        lived_through: true,
    };
    for (case, key, latest, expected) in [
        ("no record", Recorded::Absent, found(1), FirstStart),
        ("no record, arrived", Recorded::Absent, arrived(1), FirstStart),
        ("no record, empty log", Recorded::Absent, Answer::NoEvent, FirstStart),
        ("no record, no log", Recorded::Absent, Answer::Unreadable, FirstStart),
        ("no record, no answer", Recorded::Absent, Answer::Pending, FirstStart),
        ("the record is this boot's", recorded(), found(1), Restart),
        ("the record is this boot's, arrived", recorded(), arrived(1), Restart),
        ("Fast Startup kept the record", recorded(), found(2), FirstStart),
        ("Fast Startup kept the process", recorded(), arrived(2), FirstStart),
        ("the log was cleared", recorded(), Answer::NoEvent, Restart),
        ("the log cannot be read", recorded(), Answer::Unreadable, Unknown),
        ("the log has not answered", recorded(), Answer::Pending, Unknown),
        ("the log is still empty", no_event(), Answer::NoEvent, Restart),
        ("the log has its first event", no_event(), found(1), FirstStart),
        ("the log got its first event", no_event(), arrived(1), FirstStart),
        ("the empty log cannot be read", no_event(), Answer::Unreadable, Unknown),
        ("the empty log has not answered", no_event(), Answer::Pending, Unknown),
        ("nobody could name the boot", unknown(), found(1), Unknown),
        ("the event is from after the record", unknown(), arrived(1), FirstStart),
        ("no name, empty log", unknown(), Answer::NoEvent, Unknown),
        ("no name, no log", unknown(), Answer::Unreadable, Unknown),
        ("no name, no answer", unknown(), Answer::Pending, Unknown),
    ] {
        assert_eq!(this_boot(&key, &latest), expected, "{case}");
    }
}

/// A process of the service, with the record in a registry key of the test's own. The log's answer is `newest`.
fn session(service: &ScratchKey, newest: Option<Option<BootEvent>>) -> ServiceBootSession {
    let session = pending(service);
    session.latest.answered(newest);
    session
}

/// [`session`] before the log has answered.
fn pending(service: &ScratchKey) -> ServiceBootSession {
    ServiceBootSession::at(BootKey::under(|| CURRENT_USER, service.path()))
}

#[skuld::test]
fn a_start_after_a_record_is_a_restart_until_the_computer_starts() {
    let (service, _key) = ScratchKey::created("boot-session", "session");
    let first = session(&service, Some(Some(event(1))));
    assert_eq!(first.read(), ThisBoot::FirstStart);
    first.record().unwrap();
    let kept = session(&service, Some(Some(event(1))));
    assert_eq!(kept.read(), ThisBoot::Restart);

    kept.latest.answered(Some(Some(event(2))));
    assert_eq!(kept.read(), ThisBoot::FirstStart);
    kept.record().unwrap();
    assert_eq!(kept.read(), ThisBoot::Restart);
}

/// The log was cleared before Hole was installed.
#[skuld::test]
fn a_log_without_a_boot_does_not_make_every_start_unknown() {
    let (service, _key) = ScratchKey::created("boot-session", "cleared");
    session(&service, Some(None)).record().unwrap();

    for _again in 0..2 {
        let restarted = session(&service, Some(None));
        assert_eq!(restarted.read(), ThisBoot::Restart);
        restarted.record().unwrap();
    }

    let after_a_power_on = session(&service, Some(Some(event(1))));
    assert_eq!(after_a_power_on.read(), ThisBoot::FirstStart);
}

/// A person's command comes before the log's answer, which may never come.
#[skuld::test]
fn a_record_before_the_log_has_answered_spoils_none() {
    let (service, _key) = ScratchKey::created("boot-session", "pending");
    pending(&service).record().unwrap();
    let next = session(&service, Some(Some(event(1))));
    assert_ne!(next.read(), ThisBoot::FirstStart, "a command was given in this boot");
    next.record().unwrap();

    pending(&service).record().unwrap();

    assert_eq!(session(&service, Some(Some(event(1)))).read(), ThisBoot::Restart);
}
