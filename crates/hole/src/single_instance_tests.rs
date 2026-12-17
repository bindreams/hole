use super::*;
use std::io::{Read, Write};
use std::sync::mpsc;

fn argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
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
    instance.serve(move |argv| tx.send(argv).unwrap());
    rx
}

/// A claim on another thread, as a second launch is another process.
fn claim_on_thread(dir: &Path, args: Vec<String>) -> std::thread::JoinHandle<ClaimOutcome> {
    let dir = dir.to_path_buf();
    std::thread::spawn(move || claim(&dir, &args))
}

#[skuld::test]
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

#[skuld::test]
fn two_accounts_each_get_an_owner() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let _first = expect_owner(claim(a.path(), &argv(&["hole"])));
    let _second = expect_owner(claim(b.path(), &argv(&["hole"])));
}

#[skuld::test]
fn a_stale_socket_is_replaced_by_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let address = Address::new(&dir.path().join(SOCKET)).unwrap();
    drop(address.bind().unwrap()); // a crashed owner's socket: the name stays, nothing listens
    assert!(
        address.connect().is_err(),
        "precondition: the stale socket refuses connections"
    );

    let rx = serve_into_channel(expect_owner(claim(dir.path(), &argv(&["hole"]))));

    assert!(is_forwarded(&claim(dir.path(), &argv(&["hole", "x"]))));
    assert_eq!(rx.try_recv().unwrap(), argv(&["hole", "x"]));
}

#[skuld::test]
fn simultaneous_launches_make_one_owner() {
    const LAUNCHES: usize = 4;
    let dir = tempfile::tempdir().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(LAUNCHES));
    let (tx, rx) = mpsc::channel();
    let launches: Vec<_> = (0..LAUNCHES)
        .map(|i| {
            let dir = dir.path().to_path_buf();
            let barrier = barrier.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                barrier.wait();
                match claim(&dir, &argv(&["hole", &i.to_string()])) {
                    ClaimOutcome::Owner(instance) => {
                        instance.serve(move |argv| tx.send(argv).unwrap());
                        true
                    }
                    ClaimOutcome::Forwarded => false,
                    ClaimOutcome::Unguarded(e) => panic!("claim failed: {e}"),
                }
            })
        })
        .collect();
    drop(tx);

    let owners = launches
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&owner| owner)
        .count();
    assert_eq!(owners, 1, "exactly one launch owns the folder");
    let forwarded: Vec<_> = rx.try_iter().collect();
    assert_eq!(
        forwarded.len(),
        LAUNCHES - 1,
        "every other launch's argv reached the owner"
    );
}

#[skuld::test]
fn an_unacknowledged_forward_makes_the_launch_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    // The test plays an owner that dies mid-forward: it holds the lock, listens, reads the argv, and goes without
    // an ack.
    let lock = file_lock::Exclusive::try_acquire(&dir.path().join(LOCK), None)
        .unwrap()
        .unwrap();
    let listener = Address::new(&dir.path().join(SOCKET)).unwrap().bind().unwrap();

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

#[skuld::test]
fn a_launch_waits_out_a_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let old = expect_owner(claim(dir.path(), &argv(&["hole"])));
    let gate = hold_launches(dir.path()).unwrap();

    let launch = claim_on_thread(dir.path(), argv(&["hole"]));
    drop(old);
    drop(gate);

    let _new = expect_owner(launch.join().unwrap());
}

#[skuld::test]
fn an_address_too_long_runs_unguarded() {
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("x".repeat(200));
    match claim(&dir, &argv(&["hole"])) {
        ClaimOutcome::Unguarded(e) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput),
        _ => panic!("a socket path that does not fit sun_path must leave the launch unguarded"),
    }
    assert!(!dir.exists(), "nothing is created for an unusable folder");
}

#[skuld::test]
fn the_message_round_trips_any_argv() {
    let args = argv(&["C:\\Program Files\\hole\\hole.exe", "", "--show-dashboard", "ü"]);
    assert_eq!(decode(&encode(&args)), args);
}

// The owner writes nothing until the message ends: a launcher that writes a partial message and stops must not
// get an ack.
#[skuld::test]
fn a_partial_message_gets_no_ack() {
    let dir = tempfile::tempdir().unwrap();
    let rx = serve_into_channel(expect_owner(claim(dir.path(), &argv(&["hole"]))));
    let mut conn = Address::new(&dir.path().join(SOCKET)).unwrap().connect().unwrap();
    conn.write_all(b"hole\0partial").unwrap();
    conn.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).unwrap();
    assert!(reply.is_empty(), "no ack for a message without its terminator");
    assert!(rx.try_recv().is_err(), "and no callback");
}
