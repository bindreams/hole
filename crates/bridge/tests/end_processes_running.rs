//! `platform::os::end_processes_running` against real processes: copies of the `test_idle` helper, started by this
//! test as the user it runs as.
//!
//! An integration test so Cargo builds the helper and injects `CARGO_BIN_EXE_test_idle`. The MSI's run of it, as
//! LocalSystem over the dashboards of signed-in users, elevated or not, is the installer lane's
//! (`msi-installer/tests/installed/test_uninstall.py`).
//!
//! Label `eight_dot_three_names`: the tests that start or name the image by its 8.3 alias need a temp folder on a
//! volume that keeps 8.3 names, and fail on one that does not. Opt out there with
//! `SKULD_LABELS='!eight_dot_three_names'`.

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
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[skuld::label]
    const EIGHT_DOT_THREE_NAMES: skuld::Label;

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

    /// `path` spelled by its 8.3 aliases. The volume must keep them ([`EIGHT_DOT_THREE_NAMES`]).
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
        let short = PathBuf::from(OsString::from_wide(&buffer[..len]));
        assert_ne!(
            short.file_name(),
            path.file_name(),
            "the volume keeps no 8.3 alias for {}; opt out with SKULD_LABELS='!eight_dot_three_names'",
            path.display()
        );
        short
    }

    /// The image path `child` reports, as the pass reads it.
    fn reported_image(child: &cosca::Child) -> PathBuf {
        let pid = child.id().pid();
        // SAFETY: plain FFI call.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.unwrap();
        let mut buffer = vec![0u16; 32768];
        let mut len = buffer.len() as u32;
        // SAFETY: `process` is live with the query right; `buffer` is writable for `len` characters.
        let read =
            unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut len) };
        // SAFETY: the handle `OpenProcess` returned, closed once.
        unsafe { CloseHandle(process) }.unwrap();
        read.unwrap();
        PathBuf::from(OsString::from_wide(&buffer[..len as usize]))
    }

    fn exited(child: &cosca::Child) -> bool {
        child.try_wait().unwrap().is_some()
    }

    #[skuld::test(labels = [EIGHT_DOT_THREE_NAMES])]
    fn every_process_running_the_image_is_ended_however_it_was_started() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(&dir.path().join("long folder name"), "parked image.exe");
        // A process's image path keeps the 8.3 aliases it was started by. (`CreateProcess` resolves a `..`.)
        let short = short_spelling(&image);
        let running = [start(&image, None), start(&short, None)];
        assert_eq!(
            reported_image(&running[1]).file_name(),
            short.file_name(),
            "precondition: the process started by the alias reports it"
        );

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

    /// A process started by the image's 8.3 alias reports the leftover's own alias once an update renames the image
    /// aside.
    #[skuld::test(labels = [EIGHT_DOT_THREE_NAMES])]
    fn a_process_started_by_the_alias_of_an_image_an_update_renamed_aside_is_ended() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked image.exe");
        let before_the_update = start(&short_spelling(&image), None);
        let leftover = old_name(&image, "0.0.1");
        std::fs::rename(&image, &leftover).unwrap();
        idle_copy(dir.path(), "parked image.exe");
        assert_eq!(
            reported_image(&before_the_update).file_name(),
            short_spelling(&leftover).file_name(),
            "precondition: the process reports the leftover's alias"
        );

        end_processes_running(&image).expect("end the processes running the image");

        assert!(
            exited(&before_the_update),
            "the process started by the alias of the image renamed aside is still alive"
        );
    }

    /// `current_exe` may spell the image by its 8.3 alias; a process started by the long path is ended all the same.
    #[skuld::test(labels = [EIGHT_DOT_THREE_NAMES])]
    fn an_image_named_by_its_8dot3_alias_ends_a_process_started_by_its_long_path() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(&dir.path().join("long folder name"), "parked image.exe");
        let short = short_spelling(&image);
        let running = start(&image, None);
        assert_eq!(
            reported_image(&running).file_name(),
            image.file_name(),
            "precondition: the process started by the long path reports it"
        );

        end_processes_running(&short).expect("end the processes running the image");

        assert!(exited(&running), "the process started by the long path is still alive");
    }

    /// `current_exe` may spell the image by its 8.3 alias, and an update names its leftover from the image's long name:
    /// a process running that leftover is ended all the same.
    #[skuld::test(labels = [EIGHT_DOT_THREE_NAMES])]
    fn an_image_named_by_its_8dot3_alias_ends_a_process_running_a_leftover_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked image.exe");
        let before_the_update = start(&image, None);
        std::fs::rename(&image, old_name(&image, "0.0.1")).unwrap();
        idle_copy(dir.path(), "parked image.exe");

        end_processes_running(&short_spelling(&image)).expect("end the processes running the image");

        assert!(
            exited(&before_the_update),
            "the process running the leftover of the image named by its alias is still alive"
        );
    }

    /// File names are compared as the file system compares them: an image named in another case still finds the
    /// leftovers an update renamed aside.
    #[skuld::test]
    fn an_image_named_in_another_case_finds_the_leftovers_of_an_update() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked.exe");
        let before_the_update = start(&image, None);
        std::fs::rename(&image, old_name(&image, "0.0.1")).unwrap();
        idle_copy(dir.path(), "parked.exe");

        end_processes_running(&dir.path().join("PARKED.EXE")).expect("end the processes running the image");

        assert!(
            exited(&before_the_update),
            "the process running the image renamed aside is still alive"
        );
    }

    /// The Restart Manager lists every process that holds the image open; one that runs another file is left running,
    /// whatever that file is named.
    #[skuld::test]
    fn a_process_that_does_not_run_the_image_is_left_running() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(&dir.path().join("installed"), "parked.exe");
        // Holds the image open without running it, as Explorer reading its icon does.
        let holder = start(
            &idle_copy(&dir.path().join("elsewhere"), "holder.exe"),
            Some(std::fs::File::open(&image).unwrap()),
        );
        // The same name, another file, and holding the image open: a build of the same program elsewhere reading it.
        let namesake = start(
            &idle_copy(&dir.path().join("namesake"), "parked.exe"),
            Some(std::fs::File::open(&image).unwrap()),
        );
        let running = start(&image, None);

        end_processes_running(&image).expect("end the processes running the image");

        assert!(exited(&running), "the process running the image is still alive");
        assert!(
            !exited(&namesake),
            "a process of the same name that holds the image open and runs another file was ended"
        );
        assert!(!exited(&holder), "a process that only holds the image open was ended");
    }

    /// A process runs the image's file whichever of its names it was started by.
    #[skuld::test]
    fn a_process_started_through_a_hard_link_to_the_image_is_ended() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked.exe");
        let link = dir.path().join("linked.exe");
        std::fs::hard_link(&image, &link).unwrap();
        let running = start(&link, None);

        end_processes_running(&image).expect("end the processes running the image");

        assert!(
            exited(&running),
            "the process started through a hard link to the image is still alive"
        );
    }

    /// A folder named like a leftover is not one: nothing runs a folder.
    #[skuld::test]
    fn a_folder_named_like_a_leftover_does_not_fail_the_pass() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked.exe");
        std::fs::create_dir(dir.path().join("parked.exe.old-folder")).unwrap();
        let running = start(&image, None);

        end_processes_running(&image).expect("end the processes running the image");

        assert!(exited(&running), "the process running the image is still alive");
    }

    #[skuld::test]
    fn an_image_nothing_runs_is_no_error() {
        let dir = tempfile::tempdir().unwrap();
        let image = idle_copy(dir.path(), "parked.exe");

        end_processes_running(&image).expect("nothing to end is no failure");
    }
}
