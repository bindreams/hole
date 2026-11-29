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
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use hole_bridge::cutover::os::windows::old_name;
    use hole_bridge::platform::os::end_processes_running;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;

    /// A copy of the idle helper at `dir/name`.
    fn idle_copy(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::copy(env!("CARGO_BIN_EXE_test_idle"), &path).unwrap();
        path
    }

    /// The copy at `launch` (any spelling of its path), running; killed when dropped.
    fn start(launch: &Path, stdin: Option<std::fs::File>) -> cosca::Child {
        let mut command = cosca::Command::new();
        command.executable(launch).arg(launch).contain().no_window();
        if let Some(file) = stdin {
            command.stdin(cosca::Stdio::from_file(file)).unwrap();
        }
        command
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", launch.display()))
    }

    /// `path` as `GetShortPathNameW` spells it: its 8.3 aliases, where the volume keeps them.
    fn short_spelling(path: &Path) -> PathBuf {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut buffer = vec![0u16; 32768];
        // SAFETY: `wide` is NUL-terminated and `buffer` is writable for its length.
        let len = unsafe { GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) } as usize;
        assert!(
            len > 0 && len < buffer.len(),
            "GetShortPathNameW({}) failed",
            path.display()
        );
        PathBuf::from(OsString::from_wide(&buffer[..len]))
    }

    fn exited(child: &cosca::Child) -> bool {
        child.try_wait().unwrap().is_some()
    }

    #[skuld::test]
    fn every_process_running_the_image_is_ended_however_it_was_started() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(&dir.path().join("long folder name"), "parked image.exe");
        // A process's image path keeps the 8.3 aliases it was started by. (`CreateProcess` resolves a `..`.)
        let short = short_spelling(&image);
        assert_ne!(
            short.file_name(),
            image.file_name(),
            "the volume keeps no 8.3 alias for {}: the short spelling cannot be started",
            image.display()
        );
        let running = [start(&image, None), start(&short, None)];

        end_processes_running(&image).expect("end the processes running the image");

        for (n, child) in running.iter().enumerate() {
            assert!(exited(child), "process {n} running the image is still alive");
        }
    }

    /// An update renames the running image aside (`<file>.old-<version>`) and moves the new one onto its path; the app
    /// started before it runs on from the old file until it restarts.
    #[skuld::test]
    fn a_process_running_an_image_an_update_renamed_aside_is_ended() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked.exe");
        let before_the_update = start(&image, None);
        std::fs::rename(&image, old_name(&image, "0.0.1")).unwrap();
        let after_the_update = start(&idle_copy(dir.path(), "parked.exe"), None);

        end_processes_running(&image).expect("end the processes running the image");

        assert!(
            exited(&before_the_update),
            "the process running the image renamed aside is still alive"
        );
        assert!(
            exited(&after_the_update),
            "the process running the new image is still alive"
        );
    }

    #[skuld::test]
    fn a_process_that_does_not_run_the_image_is_left_running() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(&dir.path().join("installed"), "parked.exe");
        // The same name, another file: a build of the same program elsewhere.
        let namesake = start(&idle_copy(&dir.path().join("elsewhere"), "parked.exe"), None);
        // Holds the image open without running it, as Explorer reading its icon does.
        let holder = start(
            &idle_copy(&dir.path().join("elsewhere"), "holder.exe"),
            Some(std::fs::File::open(&image).unwrap()),
        );
        let running = start(&image, None);

        end_processes_running(&image).expect("end the processes running the image");

        assert!(exited(&running), "the process running the image is still alive");
        assert!(
            !exited(&namesake),
            "a process running another file of the same name was ended"
        );
        assert!(!exited(&holder), "a process that only holds the image open was ended");
    }

    #[skuld::test]
    fn an_image_nothing_runs_is_no_error() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked.exe");

        end_processes_running(&image).expect("nothing to end is no failure");
    }
}
