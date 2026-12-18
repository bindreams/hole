use super::*;
use std::io::{Read, Write};
use std::sync::mpsc;

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

// A test that claims changes the process's working directory: `serial` keeps an in-process runner from running another
// test beside it.

fn folder(dir: &Path) -> AppFolder {
    AppFolder::new(dir.to_path_buf(), Scope::Account)
}

/// A claim in the account scope that gave the working directory back.
fn claim(dir: &Path, argv: &[String]) -> ClaimOutcome {
    claim_as(dir, Scope::Account, argv)
}

fn claim_as(dir: &Path, scope: Scope, argv: &[String]) -> ClaimOutcome {
    let claim = AppFolder::new(dir.to_path_buf(), scope).claim(argv);
    if let Some(e) = claim.cwd_not_restored {
        panic!("the claim did not restore the working directory: {e}");
    }
    claim.outcome
}

fn expect_owner(outcome: ClaimOutcome) -> Instance {
    match outcome {
        ClaimOutcome::Owner(instance) => instance,
        ClaimOutcome::Forwarded => panic!("expected to own the folder, but the launch was forwarded"),
        ClaimOutcome::Unguarded(e) => panic!("expected to own the folder, but the claim failed: {e}"),
    }
}

fn is_forwarded(outcome: &ClaimOutcome) -> bool {
    matches!(outcome, ClaimOutcome::Forwarded)
}

/// Serves `instance`, sending each forwarded argv to the returned receiver.
fn serve_into_channel(instance: Instance) -> mpsc::Receiver<Vec<String>> {
    let (tx, rx) = mpsc::channel();
    instance.serve(move |argv| {
        tx.send(argv).unwrap();
        Forward::Taken
    });
    rx
}

/// A claim on another thread, as a second launch is another process.
fn claim_on_thread(dir: &Path, args: Vec<String>) -> std::thread::JoinHandle<ClaimOutcome> {
    let dir = dir.to_path_buf();
    std::thread::spawn(move || claim(&dir, &args))
}

#[skuld::test(serial)]
fn a_second_launch_forwards_its_argv() {
    let dir = tempfile::tempdir().unwrap();
    let first = expect_owner(claim(dir.path(), &argv(&["hole"])));

    // Started before the owner serves: the forward waits in the backlog for the ack.
    let second = claim_on_thread(dir.path(), argv(&["hole", "--no-show-dashboard"]));
    let rx = serve_into_channel(first);

    assert!(is_forwarded(&second.join().unwrap()), "the second launch must forward");
    // The ack is written after the callback ran, so the argv is already here.
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "--no-show-dashboard"]));
}

#[skuld::test(serial)]
fn two_accounts_each_get_an_owner() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let _first = expect_owner(claim(a.path(), &argv(&["hole"])));
    let _second = expect_owner(claim(b.path(), &argv(&["hole"])));
}

#[skuld::test(serial)]
fn a_stale_socket_is_replaced_by_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let address = Address::new(&folder(dir.path()).path(SOCKET)).unwrap();
    drop(address.bind().unwrap()); // a crashed owner's socket: the name stays, nothing listens
    assert!(
        address.connect().is_err(),
        "precondition: the stale socket refuses connections"
    );

    let rx = serve_into_channel(expect_owner(claim(dir.path(), &argv(&["hole"]))));

    assert!(is_forwarded(&claim(dir.path(), &argv(&["hole", "x"]))));
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "x"]));
}

// Launches are processes: the claim borrows the process's working directory, so two in one process would share it.
#[skuld::test]
fn simultaneous_launches_make_one_owner() {
    const LAUNCHES: usize = 4;
    let dir = tempfile::tempdir().unwrap();
    let race = crate::test_child::ClaimRace::run(dir.path(), LAUNCHES);

    assert_eq!(race.owners.len(), 1, "exactly one launch owns the folder: {race:?}");
    assert_eq!(
        race.forwarded.len(),
        LAUNCHES - 1,
        "every other launch forwarded: {race:?}"
    );
    let mut forwarded = race.forwarded.clone();
    let mut received = race.received.clone();
    forwarded.sort();
    received.sort();
    assert_eq!(received, forwarded, "the owner received every forwarded launch's argv");
}

#[skuld::test(serial)]
fn an_unacknowledged_forward_makes_the_launch_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    // The test plays an owner that dies mid-forward: it holds the lock, listens, reads the argv, and goes without
    // an ack.
    let lock = file_lock::Exclusive::try_acquire(&folder(dir.path()).path(LOCK), None)
        .unwrap()
        .unwrap();
    let listener = Address::new(&folder(dir.path()).path(SOCKET)).unwrap().bind().unwrap();

    let launch = claim_on_thread(dir.path(), argv(&["hole", "lost?"]));

    let (mut conn, _) = listener.accept().unwrap();
    let mut message = Vec::new();
    conn.read_to_end(&mut message).unwrap();
    assert_eq!(decode(&message), argv(&["hole", "lost?"]));
    drop(conn);
    drop(listener);
    drop(lock);

    let rx = serve_into_channel(expect_owner(launch.join().unwrap()));
    assert!(is_forwarded(&claim(dir.path(), &argv(&["hole", "later"]))));
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "later"]));
}

#[skuld::test(serial)]
fn a_launch_waits_out_a_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let old = expect_owner(claim(dir.path(), &argv(&["hole"])));
    let gate = folder(dir.path())
        .hold_launches()
        .unwrap()
        .expect("nobody else holds the gate");

    let launch = claim_on_thread(dir.path(), argv(&["hole"]));
    drop(old);
    drop(gate);

    let _new = expect_owner(launch.join().unwrap());
}

#[skuld::test(serial)]
fn a_folder_longer_than_sun_path_is_guarded() {
    let base = tempfile::tempdir().unwrap();
    // Longer than any platform's sun_path, short of Windows' MAX_PATH for a working directory.
    let dir = base.path().join("x".repeat(150));
    let rx = serve_into_channel(expect_owner(claim(&dir, &argv(&["hole"]))));

    assert!(is_forwarded(&claim(&dir, &argv(&["hole", "x"]))));
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "x"]));
}

#[skuld::test(serial)]
fn a_claim_gives_the_working_directory_back() {
    let dir = tempfile::tempdir().unwrap();
    let before = std::env::current_dir().unwrap();

    let rx = serve_into_channel(expect_owner(claim(dir.path(), &argv(&["hole"]))));
    assert_eq!(std::env::current_dir().unwrap(), before, "after owning");
    assert!(is_forwarded(&claim(dir.path(), &argv(&["hole", "x"]))));
    assert_eq!(std::env::current_dir().unwrap(), before, "after forwarding");
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "x"]));
}

#[skuld::test(serial)]
fn two_sessions_of_one_account_each_get_an_owner() {
    let dir = tempfile::tempdir().unwrap();
    let rx = serve_into_channel(expect_owner(claim_as(dir.path(), Scope::Session(1), &argv(&["hole"]))));
    let _second = expect_owner(claim_as(dir.path(), Scope::Session(2), &argv(&["hole"])));

    assert!(is_forwarded(&claim_as(
        dir.path(),
        Scope::Session(1),
        &argv(&["hole", "x"])
    )));
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "x"]));
}

// A transient error is one connection's; any other would fail every accept after it.
#[skuld::test]
fn only_one_connections_accept_errors_are_transient() {
    use std::io::ErrorKind::*;
    let table = [
        (ConnectionAborted, true),
        (ConnectionReset, true),
        (Interrupted, true),
        (OutOfMemory, false),
        (InvalidInput, false),
        (NotConnected, false),
        (PermissionDenied, false),
        (Other, false),
    ];
    for (kind, transient) in table {
        assert_eq!(accept_error_is_transient(kind), transient, "{kind:?}");
    }
}

#[skuld::test]
fn the_message_round_trips_any_argv() {
    let args = argv(&["C:\\Program Files\\hole\\hole.exe", "", "--show-dashboard", "ü"]);
    assert_eq!(decode(&encode(&args)), args);
}

// The owner writes nothing until the message ends: a launcher that writes a partial message and stops must not
// get an ack.
#[skuld::test(serial)]
fn a_partial_message_gets_no_ack() {
    let dir = tempfile::tempdir().unwrap();
    let rx = serve_into_channel(expect_owner(claim(dir.path(), &argv(&["hole"]))));
    let mut conn = Address::new(&folder(dir.path()).path(SOCKET))
        .unwrap()
        .connect()
        .unwrap();
    conn.write_all(b"hole\0partial").unwrap();
    conn.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).unwrap();
    assert!(reply.is_empty(), "no ack for a message without its terminator");
    assert!(rx.try_recv().is_err(), "and no callback");
}

// A held gate is a launch deciding, possibly blocked on the instance lock this very process holds: the caller must
// get "held" back at once, not wait.
#[skuld::test(serial)]
fn hold_launches_does_not_wait_for_a_launch_that_holds_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let held = folder(dir.path()).hold_launches().unwrap();
    assert!(held.is_some(), "an idle gate is taken");

    assert!(
        folder(dir.path()).hold_launches().unwrap().is_none(),
        "a held gate is reported, not waited for"
    );

    drop(held);
    assert!(
        folder(dir.path()).hold_launches().unwrap().is_some(),
        "and free again once released"
    );
}

// The test plays an owner that is exiting: it declines the forward, so the launch gets no ack and, once the owner's
// lock goes, becomes the owner.
#[skuld::test(serial)]
fn a_declined_forward_gets_no_ack_and_the_launch_becomes_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let lock = file_lock::Exclusive::try_acquire(&folder(dir.path()).path(LOCK), None)
        .unwrap()
        .unwrap();
    let listener = Address::new(&folder(dir.path()).path(SOCKET)).unwrap().bind().unwrap();

    let launch = claim_on_thread(dir.path(), argv(&["hole", "while exiting"]));

    let (conn, _) = listener.accept().unwrap();
    let seen = std::cell::RefCell::new(None);
    receive(conn, &|argv| {
        *seen.borrow_mut() = Some(argv);
        Forward::Declined
    });
    assert_eq!(
        seen.into_inner(),
        Some(argv(&["hole", "while exiting"])),
        "the owner was asked"
    );
    drop(listener);
    drop(lock);

    let rx = serve_into_channel(expect_owner(launch.join().unwrap()));
    assert!(is_forwarded(&claim(dir.path(), &argv(&["hole", "later"]))));
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "later"]));
}

#[skuld::test(serial)]
fn a_declined_forward_is_not_acknowledged() {
    let dir = tempfile::tempdir().unwrap();
    let instance = expect_owner(claim(dir.path(), &argv(&["hole"])));
    let (tx, rx) = mpsc::channel();
    instance.serve(move |argv| {
        tx.send(argv).unwrap();
        Forward::Declined
    });

    let address = Address::new(&folder(dir.path()).path(SOCKET)).unwrap();
    assert!(
        !forward(&address, &argv(&["hole", "x"])),
        "a declined launch is not acknowledged"
    );
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "x"]), "but the owner was asked");
}
