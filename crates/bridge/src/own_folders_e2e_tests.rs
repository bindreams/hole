//! `hole bridge run` in a state folder that others can change.
//!
//! Requires the staged dist binary.

#![allow(clippy::disallowed_methods)] // attended test: runs the staged `hole` by its path

use std::fs::{self, File};
use std::path::Path;

use cosca::{Command, Stdio};
use hole_common::protocol::{BridgeRequest, BridgeResponse, ConnectionState};

use super::own_folders_tests::{access_of, let_others_in, names};
use crate::test_support::dist_fixture::*;
use crate::test_support::dist_harness::{command_for, hole_in, wait_for_socket_or_exit, BridgeFiles, DistHarness};
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::*;

/// Files for a bridge whose state folder is there, with one file, and lets others in.
fn files_with_a_wrong_state_folder() -> BridgeFiles {
    let files = BridgeFiles::new().expect("HARNESS: make the folders");
    fs::create_dir(&files.state_dir).unwrap();
    fs::write(files.state_dir.join("notes.txt"), b"x").unwrap();
    let_others_in(&files.state_dir);
    files
}

#[skuld::test(labels = [DIST_BIN])]
fn bridge_run_ends_at_a_state_folder_others_can_change_and_changes_nothing(#[fixture(dist_dir)] dist: &Path) {
    let files = files_with_a_wrong_state_folder();
    let before = access_of(&files.state_dir);

    let tmp = tempfile::tempdir().unwrap();
    let stderr = tmp.path().join("stderr");

    let ended = rt().block_on(async {
        let hole = hole_in(dist).unwrap();
        let to_a_file = |command: &mut Command| {
            command.stderr(Stdio::from_file(File::create(&stderr)?))?;
            Ok(())
        };
        let bridge = DistHarness::spawn_child(&hole, command_for, to_a_file, &files)
            .await
            .expect("HARNESS: start the bridge");
        let served = wait_for_socket_or_exit(&files.socket_path, &bridge).await;
        assert!(served.is_err(), "the bridge serves in a folder others can change");
        bridge.wait().unwrap()
    });

    let told = fs::read_to_string(&stderr).unwrap();
    assert_eq!(ended.code(), Some(1), "{told}");
    assert!(told.contains(&*files.state_dir.to_string_lossy()), "{told}");
    assert!(told.contains("--chown-dirs"), "{told}");
    assert_eq!(access_of(&files.state_dir), before);
    assert_eq!(names(&files.state_dir), ["notes.txt"]);
    assert!(!files.log_dir.exists() && !files.socket_path.exists());
}

#[skuld::test(labels = [DIST_BIN])]
fn bridge_run_chown_dirs_takes_the_state_folder_says_so_and_serves(#[fixture(dist_dir)] dist: &Path) {
    let files = files_with_a_wrong_state_folder();
    let state = files.state_dir.clone();
    let before = access_of(&state);
    let tmp = tempfile::tempdir().unwrap();
    let stderr = tmp.path().join("stderr");

    rt().block_on(async {
        let mut bridge = DistHarness::spawn_over(dist, files, command_for, |command| {
            command.arg("--chown-dirs");
            command.stderr(Stdio::from_file(File::create(&stderr)?))?;
            Ok(())
        })
        .await
        .expect("HARNESS: spawn DistHarness");

        let status = bridge.send(BridgeRequest::Status).await.unwrap();
        assert!(
            matches!(
                status,
                BridgeResponse::Status {
                    state: ConnectionState::Stopped,
                    ..
                }
            ),
            "{status:?}"
        );
        // Written before the bridge has a socket.
        let told = fs::read_to_string(&stderr).unwrap();
        let warned = told
            .lines()
            .any(|line| line.starts_with("Warning: ") && line.contains(&*state.to_string_lossy()));
        assert!(warned, "{told}");
        assert_ne!(access_of(&state), before);
    });
}
