//! Unprivileged: no adapter is made.

#![allow(clippy::disallowed_methods)] // the tests build their own tokens; see clippy.toml

use std::cell::Cell;
use std::pin::Pin;
use std::thread::ThreadId;

use windows::Win32::Foundation::ERROR_NOT_FOUND;

use super::*;
use crate::device::interface::{Interfaces, SessionEnd, SessionEnded};
use crate::error::AddressConflict;
use crate::routing::routing_unreadable_tests::logs_of;
use crate::sim::{packet_pair, SimTun};

/// Interface type 0, which this LUID names, is reserved.
const NOBODYS_LUID: u64 = 1;

/// The loopback interface is one Hole did not make.
#[skuld::test]
fn a_held_adapter_is_refused_only_if_it_is_another_programs() {
    let loopback = crate::gateway::best_route(std::net::Ipv4Addr::LOCALHOST.into())
        .expect("HARNESS: route lookup for 127.0.0.1")
        .expect("HARNESS: a route to 127.0.0.1");

    let answer = judge_held(loopback.interface_luid, "hole-tun");
    assert!(
        matches!(&answer, Err(DeviceError::ForeignAdapter { alias }) if *alias == loopback.interface_alias),
        "{answer:?}"
    );
    let answer = judge_held(NOBODYS_LUID, "hole-tun");
    assert!(matches!(answer, Ok(Held::Gone)), "{answer:?}");
}

/// Windows may not know the GUID of a new adapter yet.
#[skuld::test]
fn a_new_adapter_is_refused_only_for_a_guid_that_is_not_holes() {
    let unreadable = io::Error::from_raw_os_error(ERROR_NOT_FOUND.0 as i32);
    let cases = [
        (Ok(Incumbent::Ours), true, 0),
        (Ok(Incumbent::None), true, 0),
        (Err(unreadable), true, 1),
        (Ok(Incumbent::Foreign), false, 0),
    ];
    for (is, goes_on, warnings) in cases {
        let what = format!("{is:?}");
        let mut judged = None;
        let logs = logs_of(|| judged = Some(judge_new(is, NOBODYS_LUID, "hole-tun")));
        match (goes_on, &judged) {
            (true, Some(Ok(()))) | (false, Some(Err(DeviceError::ForeignAdapter { .. }))) => {}
            _ => panic!("{what}: {judged:?}"),
        }
        assert_eq!(logs.matches("cannot read the GUID").count(), warnings, "{what}: {logs}");
    }
}

#[skuld::test]
fn a_foreign_adapter_whose_name_cannot_be_read_is_named_as_asked_for_with_a_warning() {
    let mut refusal = None;
    let logs = logs_of(|| refusal = Some(foreign_adapter(NOBODYS_LUID, "hole-tun")));
    assert!(
        matches!(&refusal, Some(DeviceError::ForeignAdapter { alias }) if alias == "hole-tun"),
        "{refusal:?}"
    );
    assert_eq!(logs.matches("the foreign adapter").count(), 1, "{logs}");
}

/// What an open makes of each end of the wait for an interface.
#[derive(Debug, PartialEq)]
enum Opening {
    GoesOn,
    GoesOnWithout,
    Lost,
    NoIpv4,
    Fails,
}

#[skuld::test]
fn only_the_end_of_the_session_loses_the_adapter() {
    let e = || io::ErrorKind::UnexpectedEof.into();
    let cases = [
        (Condition::Whole, Opening::GoesOn),
        (Condition::Ended(SessionEnd::AdapterLost(e())), Opening::Lost),
        (Condition::Ended(SessionEnd::Other(e())), Opening::Fails),
        (Condition::NoIpv4, Opening::NoIpv4),
        (Condition::Incomplete, Opening::GoesOnWithout),
    ];
    for (condition, expected) in cases {
        let what = format!("{condition:?}");
        let opening = match appeared(condition) {
            Ok(true) => Opening::GoesOn,
            Ok(false) => Opening::GoesOnWithout,
            Err(DeviceError::Lost(_)) => Opening::Lost,
            Err(DeviceError::NoIpv4) => Opening::NoIpv4,
            Err(_) => Opening::Fails,
        };
        assert_eq!(opening, expected, "{what}");
    }
}

/// A computer without IPv6 still connects. Every other refusal ends the connect.
#[skuld::test]
fn only_a_computer_without_ipv6_goes_without_its_address() {
    assert_eq!(ipv6_assigned(7, Ok(())).unwrap(), Assigned::Address);
    let unsupported = ipv6_assigned(7, Err(AddressError::Call(ERROR_NOT_SUPPORTED)));
    assert_eq!(unsupported.unwrap(), Assigned::Ipv6StackAbsent);
    let refused = ipv6_assigned(7, Err(AddressError::Call(ERROR_NOT_FOUND)));
    assert!(
        matches!(&refused, Err(DeviceError::Ipv6Assign { index: 7, message }) if message.contains("1168")),
        "{refused:?}"
    );
    let conflict = ipv6_assigned(7, Err(conflict()));
    assert!(matches!(conflict, Err(DeviceError::AddressConflict(_))), "{conflict:?}");
}

#[skuld::test]
fn a_failed_call_keeps_what_windows_said() {
    let e = os_error("the call", ERROR_NOT_FOUND);

    assert_eq!(e.to_string(), "the call");
    let cause = std::error::Error::source(&e).and_then(|cause| cause.downcast_ref::<io::Error>());
    assert_eq!(cause.and_then(io::Error::raw_os_error), Some(ERROR_NOT_FOUND.0 as i32));
}

fn conflict() -> AddressError {
    AddressError::Conflict(AddressConflict {
        alias: "other".into(),
        address: "10.255.0.1".parse().unwrap(),
        prefix_len: 24,
        needed_prefix_len: 24,
    })
}

fn cidr() -> IpCidr {
    "10.255.0.1/24".parse().unwrap()
}

/// An adapter that goes between Windows' refusal and the look for it leaves the address free.
#[skuld::test]
async fn an_address_is_asked_for_again_when_its_holder_has_gone() {
    use CreateAddressOutcome::{Done, HolderGone};

    let cases = [
        (vec![Ok(Done)], Ok(())),
        (vec![Ok(HolderGone), Ok(HolderGone), Ok(Done)], Ok(())),
        (vec![Ok(HolderGone), Err(conflict())], Err(conflict())),
        (
            vec![Ok(HolderGone), Err(AddressError::Call(ERROR_NOT_FOUND))],
            Err(AddressError::Call(ERROR_NOT_FOUND)),
        ),
    ];
    for (answers, expected) in cases {
        let case = format!("{answers:?}");
        let (mut tun, _wire) = packet_pair(1);
        let mut answers = answers.into_iter();
        let ask = || answers.next().expect("asked once too often");

        let answer = ask_for_address(cidr(), ask, &mut tun).await;

        assert_eq!((answer.unwrap(), answers.len()), (expected, 0), "{case}");
    }
}

/// It can go on for as long as Windows goes on refusing.
#[skuld::test]
fn asking_again_for_an_address_is_logged_once() {
    use CreateAddressOutcome::{Done, HolderGone};

    for (answers, warnings) in [(vec![Done], 0), (vec![HolderGone, HolderGone, HolderGone, Done], 1)] {
        let (mut tun, _wire) = packet_pair(1);
        let mut answers = answers.into_iter().map(Ok);
        let ask = || answers.next().expect("asked once too often");
        let asking = ask_for_address(cidr(), ask, &mut tun);

        let logs = logs_of(|| {
            drive(&CancellationToken::new(), asking).unwrap().unwrap();
        });

        assert_eq!(logs.matches("10.255.0.1/24").count(), warnings, "{logs}");
    }
}

/// A second question would panic.
#[skuld::test]
async fn an_address_is_not_asked_for_again_once_the_session_has_ended() {
    let ended: fn() -> io::Error = || io::Error::other(SessionEnded(io::ErrorKind::UnexpectedEof.into()));
    let broke: fn() -> io::Error = || io::ErrorKind::PermissionDenied.into();
    for (end, is_lost) in [(ended, true), (broke, false)] {
        let (mut tun, wire) = packet_pair(1);
        wire.fail_next_read(end());
        let mut answers = [Ok(CreateAddressOutcome::HolderGone)].into_iter();
        let ask = || answers.next().expect("asked once too often");

        let answer = ask_for_address(cidr(), ask, &mut tun).await;

        match (is_lost, &answer) {
            (true, Err(DeviceError::Lost(_))) => {}
            (false, Err(DeviceError::TunOpen(e))) if e.kind() == io::ErrorKind::PermissionDenied => {}
            _ => panic!("the adapter is lost: {is_lost}: {answer:?}"),
        }
    }
}

// The cancel ==========================================================================================================

/// An adapter without an interface of `family`, which never comes.
struct Without(Family);

impl Interfaces for Without {
    fn missing(&self) -> Option<Missing> {
        Some(Missing {
            ipv4: self.0 == Family::V4,
            back: Box::pin(std::future::pending()),
        })
    }
}

/// The cancel comes when the wait has begun. What is waited for never comes, except that Windows gives the address at
/// the fourth question.
#[skuld::test]
fn every_wait_of_the_open_ends_at_the_cancel() {
    type Wait = fn(&mut SimTun) -> Pin<Box<dyn Future<Output = Result<(), DeviceError>> + '_>>;
    let cases: [(&str, Wait); 4] = [
        ("for IPv4", |tun| {
            Box::pin(async { appeared(condition(Without(Family::V4).missing(), session_end(tun)).await).map(|_| ()) })
        }),
        ("for IPv6", |tun| {
            Box::pin(async { appeared(condition(Without(Family::V6).missing(), session_end(tun)).await).map(|_| ()) })
        }),
        ("after a failed step", |tun| {
            Box::pin(async {
                let step = DeviceError::InvalidConfig("the step");
                Err(step_failed(&Without(Family::V4), tun, step).await.unwrap_or_else(|e| e))
            })
        }),
        ("between two questions for the address", |tun| {
            let mut asked = 0;
            let ask = move || {
                asked += 1;
                Ok(match asked {
                    4 => CreateAddressOutcome::Done,
                    _ => CreateAddressOutcome::HolderGone,
                })
            };
            Box::pin(async move { ask_for_address(cidr(), ask, tun).await.map(|_| ()) })
        }),
    ];
    let mut went_on = Vec::new();
    for (case, wait) in cases {
        let (mut tun, _wire) = packet_pair(1);
        let cancel = CancellationToken::new();
        let open = async { tokio::join!(wait(&mut tun), async { cancel.cancel() }).0 };

        let opened = drive(&cancel, open);

        if !matches!(opened, Err(DeviceError::Cancelled)) {
            went_on.push((case, opened));
        }
    }
    assert!(went_on.is_empty(), "{went_on:?}");
}

/// A new open can begin right after this one has returned.
#[skuld::test]
fn what_a_cancelled_open_holds_is_closed_when_it_returns() {
    struct Closes<'a>(&'a Cell<Option<ThreadId>>);
    impl Drop for Closes<'_> {
        fn drop(&mut self) {
            self.0.set(Some(std::thread::current().id()));
        }
    }
    let cancel = CancellationToken::new();
    let closed_on = Cell::new(None);

    let opened = drive(&cancel, async {
        let adapter = Closes(&closed_on);
        cancel.cancel();
        tokio::time::sleep(Duration::from_secs(1)).await;
        Ok(adapter)
    });

    assert!(matches!(opened, Err(DeviceError::Cancelled)));
    assert_eq!(closed_on.get(), Some(std::thread::current().id()));
}
