use super::*;
use std::path::PathBuf;
#[allow(unused_imports)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

fn test_socket_path(suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hole-sock-test-{}-{suffix}.sock", std::process::id()))
}

#[skuld::test]
fn bind_and_accept() {
    rt().block_on(async {
        let path = test_socket_path("bind-accept");
        let listener = LocalListener::bind(&path).unwrap();

        let client_handle = tokio::spawn({
            let path = path.clone();
            async move {
                let mut stream = LocalStream::connect(&path).await.unwrap();
                stream.write_all(b"hello").await.unwrap();
                let mut buf = [0u8; 5];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"world");
            }
        });

        let mut server_stream = listener.accept().await.unwrap();
        let mut buf = [0u8; 5];
        server_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        server_stream.write_all(b"world").await.unwrap();

        client_handle.await.unwrap();

        // Cleanup
        let _ = std::fs::remove_file(&path);
    });
}

#[skuld::test]
fn stale_socket_cleanup() {
    let path = test_socket_path("stale");

    // Create a regular file at the path (simulates stale socket)
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&path, "stale").unwrap();
    assert!(path.exists());

    // Binding should succeed (removes the stale file first)
    rt().block_on(async {
        let _listener = LocalListener::bind(&path).unwrap();
        // The socket file now exists (created by bind)
        assert!(path.exists());
    });

    // Cleanup
    let _ = std::fs::remove_file(&path);
}

#[skuld::test]
fn connect_nonexistent_fails() {
    rt().block_on(async {
        let path = test_socket_path("nonexistent");
        let _ = std::fs::remove_file(&path); // Ensure it doesn't exist
        let result = LocalStream::connect(&path).await;
        assert!(result.is_err());
    });
}

// The folder of the socket --------------------------------------------------------------------------------------------
//
// The socket lives in a folder a standard user can add names to (on Windows the `hole` folder of `%ProgramData%`), and
// the bridge removes and makes names in it as the system: through a handle on the folder, never through a link the
// user planted on the way to it.

#[skuld::test]
fn bind_does_not_make_a_socket_through_a_users_link_to_a_system_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let link = util::dir::testing::state_dir_linked_to_a_system_folder(tmp.path());
    let name = format!("hole-sock-test-{}-linked.sock", std::process::id());

    let result = LocalListener::bind(&link.join(&name));

    let made = std::fs::symlink_metadata(link.join(&name)).is_ok();
    if made {
        let _ = std::fs::remove_file(link.join(&name));
    }
    let err = result.err().expect("bind went through the link");
    assert_eq!(util::dir::Refusal::from_error(&err), Some(&util::dir::Refusal::Symlink));
    assert!(!made, "a socket was made in the system's folder");
}

#[skuld::test]
fn remove_does_not_remove_a_file_through_a_users_link_to_a_system_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = util::dir::testing::SystemScratch::new();
    let victim = scratch.root().join(scratch.name());
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&victim)
        .unwrap();
    let link = util::dir::testing::state_dir_linked_to_a_system_folder(tmp.path());

    let result = remove(&link.join(scratch.name()));

    let survived = victim.exists();
    let _ = std::fs::remove_file(&victim);
    let err = result.unwrap_err();
    assert_eq!(util::dir::Refusal::from_error(&err), Some(&util::dir::Refusal::Symlink));
    assert!(survived, "a file in the system's folder was removed");
}

#[skuld::test]
fn remove_removes_a_file_and_answers_ok_for_a_missing_one() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("hole-bridge.sock");
    std::fs::write(&path, "stale").unwrap();

    remove(&path).unwrap();
    remove(&path).unwrap();
    remove(&tmp.path().join("no-such-folder").join("hole-bridge.sock")).unwrap();

    assert!(!path.exists());
}

#[skuld::test]
fn remove_removes_a_symlink_at_the_name_and_not_what_it_points_at() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("kept"), b"keep").unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir(&state).unwrap();
    util::dir::testing::plant_link(&target, &state.join("hole-bridge.sock"));

    remove(&state.join("hole-bridge.sock")).unwrap();

    assert!(std::fs::symlink_metadata(state.join("hole-bridge.sock")).is_err());
    assert_eq!(std::fs::read(target.join("kept")).unwrap(), b"keep");
}

// Security ------------------------------------------------------------------------------------------------------------

/// Verify that `bind_restricted` applies mode 0600 to the socket file.
/// The final permissions (0660/root:hole) are applied later by
/// `apply_socket_permissions()`, which `IpcServer` calls and this bare listener does not.
#[cfg(target_os = "macos")]
#[skuld::test]
fn socket_created_with_restrictive_permissions() {
    use std::os::unix::fs::MetadataExt;

    // tokio::net::UnixListener::bind requires a tokio reactor context.
    let rt = rt();
    let _guard = rt.enter();

    let path = test_socket_path("perms");
    let _listener = LocalListener::bind_restricted(&path).unwrap();

    let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "socket should be owner-only (0600) before apply_socket_permissions"
    );

    let _ = std::fs::remove_file(&path);
}

/// Verify that `bind_restricted` applies a protected restrictive DACL
/// (SYSTEM + Administrators only) between `bind()` and `listen()`.
#[cfg(target_os = "windows")]
#[skuld::test]
fn socket_created_with_restrictive_dacl() {
    let path = test_socket_path("dacl");
    let _listener = LocalListener::bind_restricted(&path).unwrap();

    let sddl = crate::test_support::dacl::dacl_sddl(&path);

    // The DACL should be protected (P flag) with only SYSTEM and BA ACEs.
    assert!(
        sddl.starts_with("D:P"),
        "DACL should be protected (D:P...), got: {sddl}"
    );
    assert!(
        !sddl.contains(";ID;"),
        "DACL should not contain inherited ACEs (ID flag), got: {sddl}"
    );
    assert!(sddl.contains(";;;SY)"), "DACL should grant SYSTEM access, got: {sddl}");
    assert!(
        sddl.contains(";;;BA)"),
        "DACL should grant Administrators access, got: {sddl}"
    );

    let _ = std::fs::remove_file(&path);
}

// Blocking address ----------------------------------------------------------------------------------------------------

#[skuld::test]
fn a_blocking_listener_replaces_a_stale_name_and_accepts() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    std::fs::write(&path, "stale").unwrap();

    let address = Address::new(&path).unwrap();
    let listener = address.bind().unwrap();
    let mut client = address.connect().unwrap();
    client.write_all(b"hi").unwrap();
    let mut server = listener.accept().unwrap();
    let mut buf = [0u8; 2];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hi");
}

/// Whichever end goes, and however it goes, the other reads what was sent, then the end of the stream each time it asks.
#[skuld::test]
fn a_blocking_read_gives_the_data_sent_before_the_end_then_zero() {
    use std::io::{Read, Write};

    let close: fn(BlockingStream) -> Option<BlockingStream> = |stream| {
        drop(stream);
        None
    };
    let shut_down: fn(BlockingStream) -> Option<BlockingStream> = |stream| {
        stream.shutdown_write().unwrap();
        Some(stream)
    };
    let dir = tempfile::tempdir().unwrap();
    let address = Address::new(&dir.path().join("s.sock")).unwrap();
    let listener = address.bind().unwrap();

    for (how, go) in [("close", close), ("shutdown", shut_down)] {
        for sent in [&b""[..], b"hi"] {
            for client_goes in [true, false] {
                let case = format!("{how}, {} bytes, client goes: {client_goes}", sent.len());
                let client = address.connect().unwrap();
                let server = listener.accept().unwrap();
                let (mut goes, mut stays) = if client_goes {
                    (client, server)
                } else {
                    (server, client)
                };
                goes.write_all(sent).unwrap();
                let _still_open = go(goes);

                let mut got = Vec::new();
                stays.read_to_end(&mut got).unwrap();
                assert_eq!(got, sent, "{case}");
                assert_eq!(stays.read(&mut [0u8; 1]).unwrap(), 0, "again after the end: {case}");
            }
        }
    }
}

#[skuld::test]
fn an_address_longer_than_sun_path_is_refused() {
    let path = std::env::temp_dir().join("x".repeat(200));
    let err = Address::new(&path)
        .err()
        .expect("200 bytes do not fit any platform's sun_path");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

/// Whether an accept and a [`spawn_without_connections`] on other threads have to wait now.
fn inheritable_is_locked() -> bool {
    matches!(INHERITABLE.try_lock(), Err(std::sync::TryLockError::WouldBlock))
}

// A connection taken while the child starts could still be open to inheritance.
#[skuld::test]
fn no_accept_takes_a_connection_while_a_child_starts() {
    assert!(spawn_without_connections(inheritable_is_locked));
}

// A child started while a connection is taken could inherit it.
#[skuld::test]
fn no_child_starts_while_an_accept_takes_a_connection() {
    let dir = tempfile::tempdir().unwrap();
    let address = Address::new(&dir.path().join("s.sock")).unwrap();
    let listener = address.bind().unwrap();
    let _client = address.connect().unwrap();
    let accepted = listener.accept_with(|socket| {
        assert!(inheritable_is_locked());
        socket.accept()
    });
    accepted.unwrap();
}

#[skuld::test]
fn an_accept_waits_again_when_the_connection_it_waited_for_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let address = Address::new(&dir.path().join("s.sock")).unwrap();
    let listener = address.bind().unwrap();
    let _client = address.connect().unwrap();
    let mut first = true;
    let accepted = listener.accept_with(|socket| {
        if std::mem::take(&mut first) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        socket.accept()
    });
    accepted.unwrap();
}

/// This process may delete the old socket and may not make a new one.
#[cfg(target_os = "windows")]
#[skuld::test]
fn a_bind_in_a_folder_this_process_may_not_add_to_leaves_the_old_socket() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("hole");
    std::fs::create_dir(&folder).unwrap();
    let old = folder.join("hole-bridge.sock");
    std::fs::write(&old, "old").unwrap();
    let me = util::account::current_user_sid().unwrap();
    let set_list = crate::own_folders::own_folders_tests::set_list;
    // Read, and delete what is in the folder.
    set_list(&folder, &format!("D:P(A;;0x1200e9;;;{me})"));

    // An elevated process adds to it all the same, by its privileges.
    let bound = util::dir::testing::as_unprivileged_thread(|| bind(&old).map(drop));

    set_list(&folder, &format!("D:P(A;;FA;;;{me})"));
    assert_eq!(bound.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "old");
}
