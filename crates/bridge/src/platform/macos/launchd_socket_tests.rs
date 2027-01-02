use std::io::Read as _;
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;

use super::*;
use crate::socket::LocalStream;

/// Connects to `path` and takes the connection from `listener`.
async fn answers(listener: &LocalListener, path: &Path) {
    let client = LocalStream::connect(path).await.expect("connect");
    listener.accept().await.expect("accept");
    drop(client);
}

/// The job of a release before the socket was launchd's goes on until the computer restarts.
#[skuld::test]
async fn a_job_without_a_socket_binds_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.sock");
    // launchd did not start the test, so it holds no socket for it.
    let activated = activated_socket().expect("ask launchd for the socket");
    assert!(activated.is_none());

    let (listener, supervision) = WaitingClients::of(activated).listener_at(&path).unwrap();

    assert_eq!(supervision, Supervision::OldJob);
    answers(&listener, &path).await;
}

/// A socket bound in its place would be one launchd does not watch.
#[skuld::test]
async fn a_socket_of_launchd_s_is_served_and_its_path_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.sock");
    let held = held_by_launchd(&path);

    let clients = WaitingClients::of(Some(held.try_clone().unwrap()));
    let (listener, supervision) = clients.listener_at(&path).unwrap();

    assert_eq!(supervision, Supervision::OnDemand);
    answers(&listener, &path).await;
    clients.served();
    drop(listener);
    // launchd's copy still listens: a connection made now waits for the next bridge.
    UnixStream::connect(&path).expect("connect while no bridge runs");
}

/// A socket at `path` as launchd holds it, and as [`activated_socket`] gives it.
pub(in super::super) fn held_by_launchd(path: &Path) -> UnixListener {
    let held = UnixListener::bind(path).unwrap();
    held.set_nonblocking(true).unwrap();
    held
}

/// Whether the other side has closed the connection of `client`, which was sent nothing.
pub(in super::super) fn is_closed(client: &mut UnixStream) -> bool {
    client.set_nonblocking(true).unwrap();
    match client.read(&mut [0]) {
        Ok(0) => true,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
        other => panic!("{other:?}"),
    }
}

/// launchd keeps the socket, so a client that is not closed would wait for as long as no bridge can start.
#[skuld::test]
fn a_bridge_that_ends_before_it_serves_closes_every_client_that_waits() {
    type End = fn(WaitingClients);
    let fails: End = |clients| {
        let start = |_clients: WaitingClients| Err::<(), _>(io::Error::other("no start"));
        start(clients).unwrap_err();
    };
    let panics: End = |clients| {
        let start = move || {
            let _clients = clients;
            panic!("in the start");
        };
        std::panic::catch_unwind(AssertUnwindSafe(start)).unwrap_err();
    };
    // `run_for` hands them to the future that serves, which a panic before its first poll drops.
    let never_polled: End = |clients| drop(async { clients.served() });
    let serves: End = WaitingClients::served;

    for (end, how, closes) in [
        (fails, "an error", true),
        (panics, "a panic", true),
        (never_polled, "a panic just before it serves", true),
        (serves, "it served", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.sock");
        let held = held_by_launchd(&path);
        // This one has left by the time the bridge ends.
        drop(UnixStream::connect(&path).unwrap());
        let mut waiting = [(); 2].map(|()| UnixStream::connect(&path).unwrap());

        end(WaitingClients::of(Some(held.try_clone().unwrap())));

        assert_eq!(waiting.each_mut().map(is_closed), [closes; 2], "{how}");
        if closes {
            let left = held.accept().unwrap_err();
            assert_eq!(left.kind(), io::ErrorKind::WouldBlock, "{how}: one still waits");
        }
    }
}
