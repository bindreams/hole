use super::*;

#[skuld::test]
fn the_death_watch_returns_when_a_live_predecessor_exits() {
    // Waiting on an external process's exit is the sanctioned timing exception.
    // The residual: a `wait` broken in the "never returns" direction hangs, and
    // no assertion can convert that into a clean failure without a timeout. The
    // PASS case is prompt — the child exits as soon as the control socket
    // closes.
    let mut child = crate::test_child::HoldChild::spawn();
    let pid = child.pid();

    // The precondition the whole pid-reuse duty rests on, asserted rather than
    // assumed: a child that died early would otherwise steer this into the
    // vacuous `Ok(None)` arm.
    let Ok(Some(predecessor)) = cosca::Process::open_pid(pid) else {
        panic!("the predecessor must be alive when its identity is read");
    };
    child.release();

    let mut out = Vec::new();
    handshake_then_wait(pid, Ok(Some(predecessor)), &mut out).expect("the death watch must return Ok");
    assert_eq!(out, b"READY\n");
}

#[skuld::test]
fn a_gone_predecessor_still_completes_the_handshake() {
    let mut out = Vec::new();
    handshake_then_wait(4242, Ok(None), &mut out).expect("a gone predecessor is nothing to wait for");
    assert_eq!(out, b"READY\n");
}

#[skuld::test]
fn an_unassessable_predecessor_still_completes_the_handshake() {
    // Reported and treated as nothing to wait for, not returned as an error.
    let unassessable = cosca::error::Error::Unassessable {
        detail: "access denied".into(),
        source: None,
    };
    let mut out = Vec::new();
    handshake_then_wait(4242, Err(unassessable), &mut out)
        .expect("an unassessable predecessor must not fail the handoff");
    assert_eq!(out, b"READY\n");
}

#[skuld::test]
fn an_open_that_failed_otherwise_is_returned_after_the_handshake() {
    let unsupported = cosca::error::Error::Unsupported {
        op: "open".into(),
        platform: "test",
        detail: "no mechanism".into(),
    };
    let mut out = Vec::new();
    let error = handshake_then_wait(4242, Err(unsupported), &mut out)
        .expect_err("an open that failed for another reason than an unassessable process is an error");
    assert!(
        matches!(
            error.get_ref().and_then(|e| e.downcast_ref::<cosca::error::Error>()),
            Some(cosca::error::Error::Unsupported { .. })
        ),
        "the open's own error is returned: {error:?}"
    );
    assert_eq!(
        out, b"READY\n",
        "READY is printed first, so the predecessor's handoff completes"
    );
}

#[skuld::test]
fn only_the_ready_line_is_ready() {
    super::read_ready(&b"READY\r\n"[..]).expect("the handshake");
    super::read_ready(&b"error: unexpected argument\n"[..]).expect_err("another answer");
    super::read_ready(&b""[..]).expect_err("a successor that ended without an answer");
}

#[skuld::test]
fn a_successor_waits_for_this_process_until_it_is_ended() {
    use cosca::identity::Liveness;
    let (process, mut successor, wait_until_ready) = crate::test_child::spawn_successor(false).unwrap();
    wait_until_ready().expect("the successor answers");
    assert_eq!(process.is_alive(), Liveness::Alive);

    successor.end().unwrap();

    assert_eq!(process.is_alive(), Liveness::Dead);
}

#[skuld::test]
fn ending_a_successor_that_has_already_ended_is_no_error() {
    let (_process, mut successor, wait_until_ready) = crate::test_child::spawn_successor(false).unwrap();
    wait_until_ready().expect("the successor answers");
    let ended = cosca::Process::open_pid(successor.pid())
        .unwrap()
        .expect("the successor waits");
    ended.kill().unwrap();
    ended.wait().unwrap();

    successor.end().unwrap();
}

// Successor handoff: a relaunch reproduces the predecessor's window state using
// signals every shipped build handles — an argv flag all versions accept, and an
// env var older versions ignore.

#[skuld::test]
fn showing_uses_an_argv_flag_every_build_accepts() {
    assert_eq!(super::successor_args(true), [crate::launch::SHOW_DASHBOARD]);
}

#[skuld::test]
fn suppressing_passes_no_argv() {
    // An older successor would reject an unknown flag at parse and never arm.
    assert!(super::successor_args(false).is_empty());
}

#[skuld::test]
fn suppressing_sets_the_env_var() {
    assert_eq!(super::successor_env(false), Some(crate::launch::NO_DASHBOARD_ENV));
}

#[skuld::test]
fn showing_sets_no_env_var() {
    assert!(super::successor_env(true).is_none());
}

#[skuld::test(serial)]
fn the_suppression_is_taken_once_and_not_inherited_by_what_the_app_starts() {
    std::env::set_var(crate::launch::NO_DASHBOARD_ENV, "1");
    assert!(crate::launch::take_dashboard_suppression());
    assert!(std::env::var_os(crate::launch::NO_DASHBOARD_ENV).is_none());
    assert!(!crate::launch::take_dashboard_suppression());
}
