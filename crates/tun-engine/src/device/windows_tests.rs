//! Unprivileged: no adapter is made.

#![allow(clippy::disallowed_methods)] // the tests build their own tokens; see clippy.toml

use super::*;
use crate::error::AddressConflict;
use crate::routing::routing_unreadable_tests::logs_of;
use crate::sim::packet_pair;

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
    use windows::Win32::Foundation::ERROR_NOT_FOUND;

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
    let ended = || Waited::Ended(io::Error::other(SessionEnded(io::ErrorKind::UnexpectedEof.into())));
    let broke = || Waited::Ended(io::ErrorKind::PermissionDenied.into());
    let cases = [
        (Family::V4, Waited::Appeared, Opening::GoesOn),
        (Family::V4, ended(), Opening::Lost),
        (Family::V4, broke(), Opening::Fails),
        (Family::V4, Waited::Neither, Opening::NoIpv4),
        (Family::V6, Waited::Appeared, Opening::GoesOn),
        (Family::V6, ended(), Opening::Lost),
        (Family::V6, broke(), Opening::Fails),
        (Family::V6, Waited::Neither, Opening::GoesOnWithout),
    ];
    for (family, waited, expected) in cases {
        let what = format!("{family:?}: {waited:?}");
        let opening = match appeared(family, waited) {
            Ok(true) => Opening::GoesOn,
            Ok(false) => Opening::GoesOnWithout,
            Err(DeviceError::Lost(_)) => Opening::Lost,
            Err(DeviceError::NoIpv4) => Opening::NoIpv4,
            Err(_) => Opening::Fails,
        };
        assert_eq!(opening, expected, "{what}");
    }
}

/// An adapter that goes between Windows' refusal and the look for it leaves the address free.
#[skuld::test]
async fn an_address_is_asked_for_again_when_its_holder_has_gone() {
    use windows::Win32::Foundation::ERROR_NOT_FOUND;
    use CreateAddressOutcome::{Done, HolderGone};

    let conflict = || {
        AddressError::Conflict(AddressConflict {
            alias: "other".into(),
            address: "10.255.0.1".parse().unwrap(),
            prefix_len: 24,
            needed_prefix_len: 24,
        })
    };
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

        let never = CancellationToken::new();
        let ask = || answers.next().expect("asked once too often");

        let answer = ask_for_address(ask, &mut tun, &never).await;

        assert_eq!((answer, answers.len()), (expected, 0), "{case}");
    }
}

/// A second question would panic.
#[skuld::test]
async fn an_address_is_not_asked_for_again_once_the_session_has_ended() {
    let (mut tun, wire) = packet_pair(1);
    wire.fail_next_read(io::Error::other(SessionEnded(io::ErrorKind::UnexpectedEof.into())));
    let mut answers = [Ok(CreateAddressOutcome::HolderGone)].into_iter();

    let never = CancellationToken::new();

    let answer = ask_for_address(|| answers.next().expect("asked once too often"), &mut tun, &never).await;

    assert_eq!(answer, Err(AddressError::Call(ERROR_OBJECT_ALREADY_EXISTS)));
}

/// Windows goes on refusing, and nobody waits for the open any more.
#[skuld::test]
async fn an_address_is_not_asked_for_again_after_a_cancel() {
    let (mut tun, _wire) = packet_pair(1);
    let cancel = CancellationToken::new();
    let mut asked = 0;
    let ask = || {
        asked += 1;
        if asked == 3 {
            cancel.cancel();
        }
        Ok(CreateAddressOutcome::HolderGone)
    };

    let answer = ask_for_address(ask, &mut tun, &cancel).await;

    assert_eq!(
        (answer, asked),
        (Err(AddressError::Call(ERROR_OBJECT_ALREADY_EXISTS)), 3)
    );
}

/// `Device::build` blocks, and callers run async code on the same thread.
#[skuld::test]
async fn a_wait_blocks_inside_a_runtime() {
    assert_eq!(block_on(async { 7 }).unwrap(), 7);
}
