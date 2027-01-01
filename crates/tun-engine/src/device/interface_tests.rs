use std::future::{pending, ready};

use super::*;
use crate::routing::routing_unreadable_tests::logs_of;
use crate::sim::packet_pair;

fn comes() -> Option<Appearance> {
    Some(Box::pin(ready(())))
}

fn stays_away() -> Option<Appearance> {
    Some(Box::pin(pending()))
}

fn ended() -> io::Error {
    io::Error::other(SessionEnded(io::ErrorKind::UnexpectedEof.into()))
}

/// The session's end wins: an interface can still be there when it comes.
#[skuld::test]
async fn a_device_is_judged_by_whichever_comes_first() {
    tokio::time::pause();
    let lost = || Condition::Ended(SessionEnd::AdapterLost(()));
    type Interface = fn() -> Option<Appearance>;
    let cases = [
        ("there", (|| None) as Interface, true, false, Condition::Whole),
        ("there, session ended", || None, true, true, lost()),
        ("comes", comes, true, false, Condition::Whole),
        ("comes, session ended", comes, true, true, lost()),
        ("IPv4 stays away", stays_away, true, false, Condition::NoIpv4),
        ("IPv4 stays away, session ended", stays_away, true, true, lost()),
        ("IPv6 stays away", stays_away, false, false, Condition::Incomplete),
        ("IPv6 stays away, session ended", stays_away, false, true, lost()),
    ];
    for (case, interface, ipv4, session_ends, expected) in cases {
        let missing = interface().map(|back| Missing { ipv4, back });
        let end = async {
            if !session_ends {
                pending::<()>().await;
            }
            SessionEnd::AdapterLost(())
        };
        assert_eq!(condition(missing, end).await, expected, "{case}");
    }
}

/// What arrives before the packet engine runs is dropped, and does not end the wait.
#[skuld::test]
async fn packets_do_not_end_the_session() {
    let (mut tun, wire) = packet_pair(8);
    wire.inject(vec![0x45; 1400]).await;
    wire.inject(vec![0x60; 40]).await;
    wire.fail_next_read(ended());

    let end = session_end(&mut tun).await;

    assert!(matches!(end, SessionEnd::AdapterLost(_)), "{end:?}");
}

/// The interfaces of a device, as a test states them.
#[derive(Debug, Clone, Copy)]
enum Stated {
    There,
    /// IPv4 and, with it, whether the interface comes back.
    Ipv4Missing(bool),
    Ipv6Missing,
}

impl Interfaces for Stated {
    fn missing(&self) -> Option<Missing> {
        let missing = |ipv4, back: Option<Appearance>| {
            let back = back.expect("stated");
            Some(Missing { ipv4, back })
        };
        match self {
            Self::There => None,
            Self::Ipv4Missing(true) => missing(true, comes()),
            Self::Ipv4Missing(false) => missing(true, stays_away()),
            Self::Ipv6Missing => missing(false, stays_away()),
        }
    }
}

/// An adapter without IPv6 whose session goes on is never lost.
#[skuld::test]
async fn a_failed_step_lost_its_adapter_only_when_the_system_ended_the_session() {
    #[derive(Debug, PartialEq)]
    enum Cause {
        Itself,
        Lost,
        NoIpv4,
    }
    tokio::time::pause();
    type End = Option<fn() -> io::Error>;
    let broke: fn() -> io::Error = || io::ErrorKind::PermissionDenied.into();
    let cases: [(Stated, End, Cause); 9] = [
        (Stated::There, None, Cause::Itself),
        (Stated::There, Some(ended), Cause::Lost),
        (Stated::There, Some(broke), Cause::Itself),
        (Stated::Ipv4Missing(true), None, Cause::Itself),
        (Stated::Ipv4Missing(false), None, Cause::NoIpv4),
        (Stated::Ipv4Missing(false), Some(ended), Cause::Lost),
        (Stated::Ipv4Missing(false), Some(broke), Cause::Itself),
        (Stated::Ipv6Missing, None, Cause::Itself),
        (Stated::Ipv6Missing, Some(ended), Cause::Lost),
    ];
    for (interfaces, end, expected) in cases {
        let (mut tun, wire) = packet_pair(1);
        if let Some(end) = end {
            wire.fail_next_read(end());
        }
        let cause = match step_failed(&interfaces, &mut tun, io::Error::other("the step")).await {
            Ok(_) => Cause::Itself,
            Err(DeviceError::Lost(_)) => Cause::Lost,
            Err(DeviceError::NoIpv4) => Cause::NoIpv4,
            Err(e) => panic!("{interfaces:?}: {e:?}"),
        };
        assert_eq!(cause, expected, "{interfaces:?}, the session ends: {}", end.is_some());
    }
}

/// Nothing else reads the session yet, so nothing else tells of it.
#[skuld::test]
fn a_read_that_fails_beside_a_step_is_logged_unless_it_is_the_end_of_the_session() {
    let broke: fn() -> io::Error = || io::Error::other("the read broke");
    for (end, warnings) in [(broke, 1), (ended, 0)] {
        let (mut tun, wire) = packet_pair(1);
        wire.fail_next_read(end());
        let failed = async { step_failed(&Stated::There, &mut tun, io::Error::other("the step")).await };
        let logs = logs_of(|| drop(one_thread().block_on(failed)));
        assert_eq!(logs.matches("the read of its packets").count(), warnings, "{logs}");
        assert_eq!(logs.matches("the read broke").count(), warnings, "{logs}");
    }
}

fn one_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("HARNESS: build tokio runtime")
}

#[skuld::test]
fn only_the_systems_end_of_a_session_is_one() {
    assert!(SessionEnded::is(&ended()));
    assert!(!SessionEnded::is(&io::ErrorKind::UnexpectedEof.into()));
    assert!(!SessionEnded::is(&io::Error::other("session ended")));
}
