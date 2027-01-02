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
    let activated = activated_listener().expect("ask launchd for the socket");
    assert!(activated.is_none());

    let (listener, supervision) = listener_at(activated, &path).unwrap();

    assert_eq!(supervision, Supervision::OldJob);
    answers(&listener, &path).await;
}

/// A socket bound in its place would be one launchd does not watch.
#[skuld::test]
async fn a_socket_of_launchd_s_is_served_and_its_path_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.sock");
    let held = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let activated = LocalListener::from_listening(held.try_clone().unwrap().into()).unwrap();

    let (listener, supervision) = listener_at(Some(activated), &path).unwrap();

    assert_eq!(supervision, Supervision::OnDemand);
    answers(&listener, &path).await;
    drop(listener);
    // launchd's copy still listens: a connection made now waits for the next bridge.
    std::os::unix::net::UnixStream::connect(&path).expect("connect while no bridge runs");
}
