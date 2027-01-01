use std::future::{pending, ready};

use super::*;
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
async fn the_wait_ends_with_whichever_comes_first() {
    tokio::time::pause();
    type Interface = fn() -> Option<Appearance>;
    let cases = [
        ("there", (|| None) as Interface, false, Waited::Appeared),
        ("there, session ended", || None, true, Waited::Ended(())),
        ("comes", comes, false, Waited::Appeared),
        ("comes, session ended", comes, true, Waited::Ended(())),
        ("stays away", stays_away, false, Waited::Neither),
        ("stays away, session ended", stays_away, true, Waited::Ended(())),
    ];
    for (case, interface, session_ends, expected) in cases {
        let end = async {
            if !session_ends {
                pending::<()>().await;
            }
        };
        assert_eq!(wait_for_interface(interface(), end).await, expected, "{case}");
    }
}

/// What arrives before the packet engine runs is dropped, and does not end the wait.
#[skuld::test]
async fn packets_do_not_end_the_session() {
    let (mut tun, wire) = packet_pair(8);
    wire.inject(vec![0x45; 1400]).await;
    wire.inject(vec![0x60; 40]).await;
    wire.fail_next_read(ended());

    let waited = wait_for_interface(stays_away(), session_end(&mut tun)).await;

    assert!(matches!(&waited, Waited::Ended(e) if SessionEnded::is(e)), "{waited:?}");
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
        let e = step_failed(&interfaces, &mut tun, DeviceError::InvalidConfig("the step")).await;
        let cause = match e {
            DeviceError::Lost(_) => Cause::Lost,
            DeviceError::NoIpv4 => Cause::NoIpv4,
            _ => Cause::Itself,
        };
        assert_eq!(cause, expected, "{interfaces:?}, the session ends: {}", end.is_some());
    }
}

#[skuld::test]
fn only_the_systems_end_of_a_session_is_one() {
    assert!(SessionEnded::is(&ended()));
    assert!(!SessionEnded::is(&io::ErrorKind::UnexpectedEof.into()));
    assert!(!SessionEnded::is(&io::Error::other("session ended")));
}
