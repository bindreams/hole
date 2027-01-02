//! `platform::os::end_processes_running` against real processes: copies of the `test_idle` helper, started by this
//! test as the user it runs as.
//!
//! An integration test so Cargo builds the helper and injects `CARGO_BIN_EXE_test_idle`. The MSI's run of it, as
//! LocalSystem over the dashboards of signed-in users, elevated or not, is the installer lane's
//! (`msi-installer/tests/installed/test_uninstall.py`).

#![allow(clippy::disallowed_methods)] // the test starts its own helper copies (attended)

hole_test_observability::register!();

fn main() {
    skuld::run_all();
}

#[cfg(target_os = "windows")]
mod windows {
    use std::path::{Path, PathBuf};

    use hole_bridge::cutover::os::windows::old_name;
    use hole_bridge::platform::os::{end_processes_running, EndFailure, EndProcessesError, EXIT_LIMIT};

    /// A copy of the idle helper at `dir/name`.
    fn idle_copy(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::copy(env!("CARGO_BIN_EXE_test_idle"), &path).unwrap();
        path
    }

    /// The copy at `launch`, running; killed when dropped.
    fn start(launch: &Path) -> cosca::Child {
        let mut command = cosca::Command::new();
        command.executable(launch).arg(launch).contain().no_window();
        command
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", launch.display()))
    }

    fn exited(child: &cosca::Child) -> bool {
        child.try_wait().unwrap().is_some()
    }

    /// The pass over `image`, which must not fail on any of `children`. A Hole installed on this machine runs as a user
    /// this test may not ask about, so a failure on another process is not this test's, nor is a list that shows
    /// something new after the limit.
    fn end_processes(image: &Path, children: &[&cosca::Child]) {
        let failures = match end_processes_running(image, EXIT_LIMIT) {
            Ok(_) => return,
            Err(EndProcessesError::Unfinished { failures, .. }) => failures,
            Err(error) => panic!("{error}"),
        };
        for failure in &failures {
            match failure {
                EndFailure::Process { pid, .. } if children.iter().all(|child| child.pid() != *pid) => {}
                EndFailure::NotSettled => {}
                failure => panic!("{failure}"),
            }
        }
    }

    /// The names are compared ignoring case.
    #[skuld::test]
    fn every_process_running_the_image_is_ended() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "Hole.EXE");
        let running = [start(&image), start(&image)];

        end_processes(&image, &running.each_ref());

        for (n, child) in running.iter().enumerate() {
            assert!(exited(child), "process {n} running the image is still alive");
        }
    }

    /// An update renames the running image aside (`<file>.old-<version>`) and moves the new one onto its path; the app
    /// started before it runs on from the old file until it restarts.
    #[skuld::test]
    fn a_process_running_an_image_an_update_renamed_aside_is_ended() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "hole.exe");
        let before_the_update = start(&image);
        let leftover = old_name(&image, &semver::Version::new(0, 0, 1));
        std::fs::rename(&image, &leftover).unwrap();
        let from_the_leftover = start(&leftover);
        let after_the_update = start(&idle_copy(dir.path(), "hole.exe"));

        end_processes(&image, &[&before_the_update, &from_the_leftover, &after_the_update]);

        assert!(
            exited(&before_the_update),
            "the process started before the update is alive"
        );
        assert!(
            exited(&from_the_leftover),
            "the process started from the leftover is alive"
        );
        assert!(exited(&after_the_update), "the process running the new image is alive");
    }

    #[skuld::test]
    fn another_program_of_the_same_name_is_left_running() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(&dir.path().join("installed"), "hole.exe");
        let namesake = start(&idle_copy(&dir.path().join("elsewhere"), "hole.exe"));
        let running = start(&image);

        end_processes(&image, &[&namesake, &running]);

        assert!(exited(&running), "the process running the image is still alive");
        assert!(
            !exited(&namesake),
            "a process of the same name that runs another file was ended"
        );
    }
}
