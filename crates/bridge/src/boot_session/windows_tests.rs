use std::time::SystemTime;

use tokio::sync::mpsc::unbounded_channel;
use windows_registry::CURRENT_USER;

use super::boot_log::BootType;
use super::*;
use crate::test_support::registry_scratch::ScratchKey;

fn boot(id: &str) -> BootId {
    BootId(id.to_owned())
}

#[skuld::test]
fn which_start_this_is() {
    use ThisBoot::{FirstStart, Restart, Unknown};
    let recorded = || Recorded::Boot(boot("E"));
    for (case, key, newest, expected) in [
        ("the record is this boot's", recorded(), Ok(Some(boot("E"))), Restart),
        (
            "Fast Startup kept the record",
            recorded(),
            Ok(Some(boot("F"))),
            FirstStart,
        ),
        ("the log was cleared", recorded(), Ok(None), Restart),
        ("the log cannot be read", recorded(), Err(LogUnreadable), Unknown),
    ] {
        assert_eq!(this_boot(&key, None, || newest), expected, "{case}");
    }

    // The log says nothing about these.
    let unasked = || panic!("the log was asked");
    assert_eq!(this_boot(&Recorded::Absent, None, unasked), FirstStart);
    assert_eq!(this_boot(&Recorded::Unidentified, None, unasked), Unknown);
    let arrived = boot("F");
    for (key, expected) in [
        (Recorded::Absent, FirstStart),
        (Recorded::Unidentified, FirstStart),
        (Recorded::Boot(boot("E")), FirstStart),
        (Recorded::Boot(boot("F")), Restart),
    ] {
        assert_eq!(
            this_boot(&key, Some(&arrived), unasked),
            expected,
            "{key:?} after F arrived"
        );
    }
}

/// The service's record in a registry key of the test's own, and this computer's log.
fn session(service: &ScratchKey) -> ServiceBootSession {
    ServiceBootSession::at(BootKey::under(|| CURRENT_USER, service.path()))
}

#[skuld::test]
fn a_start_after_a_record_is_a_restart_until_the_computer_starts() {
    let (service, _key) = ScratchKey::created("boot-session", "session");
    assert_eq!(session(&service).read(), ThisBoot::FirstStart);
    session(&service).record().unwrap();
    let mut kept = session(&service);
    assert_eq!(kept.read(), ThisBoot::Restart);

    let (startups_tx, mut startups) = unbounded_channel();
    let on_event = kept.on_event(startups_tx);
    let event = |record, boot_type| BootEvent {
        record,
        created: 134_000_000_000_000_000,
        boot_type,
    };
    for ignored in [BootType::Hibernate, BootType::Other(7)] {
        on_event(event(1, ignored));
        assert!(startups.try_recv().is_err(), "{ignored:?} is no start of the computer");
        assert_eq!(kept.read(), ThisBoot::Restart, "{ignored:?}");
    }
    for (record, starts) in [(2, BootType::FastStartup), (3, BootType::Full)] {
        let event = event(record, starts);
        let at: SystemTime = event.at();
        on_event(event);
        assert_eq!(startups.try_recv(), Ok(SystemStartup { at }), "{starts:?}");
        assert_eq!(kept.read(), ThisBoot::FirstStart, "{starts:?}");
        kept.record().unwrap();
        assert_eq!(kept.read(), ThisBoot::Restart, "{starts:?}");
    }
}
