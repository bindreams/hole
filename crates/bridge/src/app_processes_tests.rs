//! Real processes running real programs, named (on Windows) or signed (on macOS) as Hole is.

#![allow(clippy::disallowed_methods)] // attended test: spawns a copy of this binary

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use cosca::identity::{Liveness, ProcessId};

#[cfg(target_os = "windows")]
use crate::test_support::dacl::{set_object_dacl, ASKED_BUT_NOT_HELD, NO_ACCESS};
use crate::test_support::hole_processes::HOLE_PROCESSES;
#[cfg(target_os = "windows")]
use crate::test_support::hole_processes::{hole_exe, listing_of};
use crate::test_support::reap_child::EchoChild;

/// A copy of this test binary installed under `folder` as Hole's executable.
#[cfg(target_os = "windows")]
fn install(folder: &Path) -> PathBuf {
    hole_exe(folder)
}

#[cfg(target_os = "macos")]
fn install(folder: &Path) -> PathBuf {
    signed_copy(
        &this_binary(),
        &folder.join("Hole.app/Contents/MacOS/hole"),
        "com.hole.app",
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn this_binary() -> PathBuf {
    std::env::current_exe().expect("current_exe")
}

/// Copies `program` to `to` and signs the copy as `identifier`, with no certificate.
#[cfg(target_os = "macos")]
pub(crate) fn signed_copy(program: &Path, to: &Path, identifier: &str) -> PathBuf {
    let folder = to.parent().expect("a file in a folder");
    std::fs::create_dir_all(folder).expect("create the folder");
    // Signed outside the bundle: `codesign` signs the whole bundle when given its executable.
    let scratch = tempfile::tempdir().expect("create a scratch folder");
    let unsigned = scratch.path().join("program");
    std::fs::copy(program, &unsigned).expect("copy the program");
    run(
        "/usr/bin/codesign",
        &["--force", "--sign", "-", "--identifier", identifier],
        &[&unsigned],
    );
    std::fs::rename(&unsigned, to).expect("move the signed copy into place");
    to.to_owned()
}

/// Runs a macOS tool to its end, which must be a success.
#[cfg(target_os = "macos")]
fn run(tool: &str, options: &[&str], paths: &[&Path]) {
    let output = Command::new(tool)
        .args(options)
        .args(paths)
        .output()
        .expect("run the tool");
    assert!(
        output.status.success(),
        "{tool} {options:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Programs under `folder` that are not Hole and that a person could take for it.
#[cfg(target_os = "windows")]
fn lookalikes(folder: &Path) -> Vec<PathBuf> {
    let programs = ["hole-setup.exe", "hole.exe.exe", "other.exe"].map(|name| folder.join(name));
    for program in &programs {
        std::fs::copy(std::env::current_exe().expect("current_exe"), program).expect("copy the program");
    }
    programs.to_vec()
}

#[cfg(target_os = "macos")]
fn lookalikes(folder: &Path) -> Vec<PathBuf> {
    vec![
        signed_copy(
            &this_binary(),
            &folder.join("Other.app/Contents/MacOS/hole"),
            "com.example.other",
        ),
        // The helper is the same binary as the app, with the same signature.
        signed_copy(&this_binary(), &folder.join("com.hole.bridge"), "com.hole.app"),
    ]
}

/// Watches the installed bridge's process, `pid`, until it ends, one call at a time. A panic names the call that failed.
/// Prints `watching` before it waits. For a process in an ordinary account: the bridge is root's.
#[cfg(target_os = "macos")]
pub(crate) fn watch_the_helper(pid: u32) {
    use cosca::identity::Resolved;
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_ne!(unsafe { libc::geteuid() }, 0, "precondition: an ordinary account");
    let pids = super::os::listed_pids(1024).expect("proc_listallpids");
    assert!(pids.contains(&pid), "proc_listallpids leaves the bridge out");
    let identity = super::os::signing_identity(pid).expect("csops, for the signing identity");
    assert_eq!(String::from_utf8_lossy(&identity), "com.hole.app", "csops");
    let name = super::os::start_name(pid).expect("proc_pidinfo, for the start name");
    assert_eq!(String::from_utf8_lossy(&name), "com.hole.bridge", "proc_pidinfo");
    let Resolved::Found(id) = ProcessId::of(pid) else {
        panic!("ProcessId::of (proc_pidinfo, for the start time) does not find it");
    };
    let opened = cosca::Process::open(id).expect("Process::open (kevent, EVFILT_PROC)");
    let opened = opened.expect("Process::open (kevent, EVFILT_PROC) finds no process");
    assert_eq!(opened.is_alive(), Liveness::Alive, "is_alive of the running bridge");
    let found = super::running_helper()
        .expect("running_helper")
        .expect("running_helper finds none");
    assert_eq!(found.id(), id, "running_helper");

    println!("watching");
    found.wait().expect("Process::wait (kevent, NOTE_EXIT)");

    assert_eq!(
        found.is_alive(),
        Liveness::Dead,
        "is_alive of the bridge that has ended"
    );
}

/// The running apps. On Windows only the processes `pids` are looked at: the machine may run a Hole of its own, which an
/// unelevated test cannot open.
#[cfg(target_os = "windows")]
fn listed(pids: &[u32]) -> io::Result<Vec<cosca::Process>> {
    super::os::apps_among(&listing_of(pids)?)
}

#[cfg(target_os = "macos")]
fn listed(_pids: &[u32]) -> io::Result<Vec<cosca::Process>> {
    super::running_apps()
}

fn ids(apps: &[cosca::Process]) -> Vec<ProcessId> {
    apps.iter().map(cosca::Process::id).collect()
}

#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn a_running_app_is_listed_until_it_exits() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut app = EchoChild::spawn_from(&image);
    let id = app.identity();

    let found = listed(&[app.pid()])
        .expect("list the running apps")
        .into_iter()
        .find(|process| process.id() == id)
        .expect("the running app is not listed");
    assert_eq!(found.is_alive(), Liveness::Alive);

    assert!(app.release_and_wait().success(), "the listing ended the app");
    found.wait().expect("wait on the listed process");
    assert_eq!(found.is_alive(), Liveness::Dead);
    let after = listed(&[app.pid()]).expect("list the running apps");
    assert!(!ids(&after).contains(&id), "an exited app is listed");
}

#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn a_program_that_is_not_hole_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut app = EchoChild::spawn_from(&image);
    let lookalikes = lookalikes(dir.path());
    let mut others: Vec<EchoChild> = lookalikes.iter().map(|path| EchoChild::spawn_from(path)).collect();
    let pids: Vec<u32> = std::iter::once(app.pid())
        .chain(others.iter().map(EchoChild::pid))
        .collect();

    let listed = ids(&listed(&pids).expect("list the running apps"));

    assert!(listed.contains(&app.identity()), "precondition: Hole's own is listed");
    for (other, path) in others.iter().zip(&lookalikes) {
        assert!(!listed.contains(&other.identity()), "{} is listed", path.display());
    }
    // The later child first: a child holds the control sockets of those spawned before it.
    for child in others.iter_mut().rev() {
        assert!(child.release_and_wait().success());
    }
    assert!(app.release_and_wait().success());
}

const REPORT_ENV: &str = "HOLE_BRIDGE_APP_LIST_TEST_REPORT";

/// The other app a listing child is to find, by its pid.
const OTHER_ENV: &str = "HOLE_BRIDGE_APP_LIST_TEST_OTHER";

/// Child-side entry, dispatched from `lib.rs`'s test `main`: writes this process's id and the ids of the apps [`listed`]
/// finds from it to the file [`REPORT_ENV`] names.
pub(crate) fn maybe_run() {
    let Ok(report) = std::env::var(REPORT_ENV) else { return };
    let other = std::env::var(OTHER_ENV).expect("the other app's pid");
    let asked = [std::process::id(), other.parse().expect("a process id")];
    let apps = listed(&asked).expect("list the running apps");
    let pids: Vec<String> = std::iter::once(std::process::id())
        .chain(apps.iter().map(|app| app.id().pid()))
        .map(|pid| pid.to_string())
        .collect();
    std::fs::write(report, pids.join("\n")).expect("write the report");
    std::process::exit(0);
}

#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn the_calling_process_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut other = EchoChild::spawn_from(&image);
    let report = dir.path().join("report");

    let status = Command::new(&image)
        .env(REPORT_ENV, &report)
        .env(OTHER_ENV, other.pid().to_string())
        .status()
        .expect("run the listing app");

    assert!(status.success(), "the listing app failed: {status}");
    let report = std::fs::read_to_string(&report).expect("read the report");
    let pids: Vec<u32> = report.lines().map(|line| line.parse().expect("a process id")).collect();
    let (caller, apps) = pids.split_first().expect("the caller's id");
    assert!(
        apps.contains(&other.pid()),
        "precondition: the caller lists Hole's apps"
    );
    assert!(!apps.contains(caller), "the calling process is listed");
    assert!(!apps.contains(&0), "the kernel is listed");
    assert!(other.release_and_wait().success());
}

/// An update renames the running file aside, and Windows Installer moves it to a folder of its own.
#[cfg(target_os = "windows")]
#[skuld::test]
fn an_app_whose_file_was_moved_away_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut app = EchoChild::spawn_from(&image);
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::rename(&image, elsewhere.join("moved.tmp")).expect("move the running app's file");

    let apps = listed(&[app.pid()]).expect("list the running apps");

    assert_eq!(ids(&apps), [app.identity()]);
    assert!(app.release_and_wait().success());
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn an_app_started_by_its_name_in_other_letters_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = EchoChild::spawn_from(&install(dir.path()));
    let mut list = listing_of(&[app.pid()]).expect("list the processes");
    list[0].name = "Hole.EXE".into();

    let apps = super::os::apps_among(&list).expect("list the running apps");

    assert_eq!(ids(&apps), [app.identity()]);
    assert!(app.release_and_wait().success());
}

/// It has not gone yet, and it still keeps its file in use.
#[cfg(target_os = "windows")]
#[skuld::test]
fn an_app_that_has_not_finished_exiting_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = EchoChild::spawn_from(&install(dir.path()));
    let hold = app.terminate_and_hold_exit();

    let apps = listed(&[app.pid()]);

    assert!(!app.is_signalled(), "the app exited while held");
    drop(hold);
    app.release_and_wait();
    let pids: Vec<u32> = apps
        .expect("list the running apps")
        .iter()
        .map(|app| app.id().pid())
        .collect();
    assert_eq!(pids, [app.pid()]);
}

/// `EchoChild` holds a handle to the process, so it can still be opened by its id.
#[cfg(target_os = "windows")]
#[skuld::test]
fn an_app_that_exits_after_the_processes_were_listed_is_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = EchoChild::spawn_from(&install(dir.path()));
    let list = listing_of(&[app.pid()]).expect("list the processes");
    assert_eq!(list.len(), 1, "precondition: the running app is in the process list");
    assert!(app.release_and_wait().success());

    let apps = super::os::apps_among(&list).expect("list the running apps");

    assert_eq!(ids(&apps), []);
}

/// The system gives the id of a process that has exited to another one, which may refuse to be opened.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [HOLE_PROCESSES])]
fn a_process_that_was_given_a_listed_id_later_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut open = EchoChild::spawn_from(&image);
    let mut refusing = EchoChild::spawn_from(&image);
    set_object_dacl(&refusing, NO_ACCESS);
    let mut list = listing_of(&[open.pid(), refusing.pid()]).expect("list the processes");
    assert_eq!(list.len(), 2, "precondition: both are in the process list");
    for process in &mut list {
        process.created -= 1;
    }

    let apps = util::dir::testing::as_unprivileged_thread(|| {
        assert!(
            cosca::Process::open_pid(refusing.pid()).is_err(),
            "precondition: it refuses to be opened"
        );
        super::os::apps_among(&list)
    });

    assert_eq!(ids(&apps.expect("list the running apps")), []);
    // The later child first: a child holds the control sockets of those spawned before it.
    assert!(refusing.release_and_wait().success());
    assert!(open.release_and_wait().success());
}

#[cfg(target_os = "windows")]
#[skuld::test(labels = [HOLE_PROCESSES])]
fn a_running_app_that_cannot_be_opened_to_wait_for_it_fails_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut open = EchoChild::spawn_from(&image);
    let mut refusing = EchoChild::spawn_from(&image);
    let pids = [open.pid(), refusing.pid()];

    let got = [NO_ACCESS, ASKED_BUT_NOT_HELD].map(|dacl| {
        set_object_dacl(&refusing, dacl);
        (dacl, util::dir::testing::as_unprivileged_thread(|| listed(&pids)))
    });

    // The later child first: a child holds the control sockets of those spawned before it.
    assert!(refusing.release_and_wait().success());
    assert!(open.release_and_wait().success());
    for (dacl, got) in got {
        let error = got
            .err()
            .unwrap_or_else(|| panic!("an app that allows {dacl} was listed or left out"));
        assert_eq!(
            error.to_string(),
            format!("process {} runs Hole but could not be opened", pids[1])
        );
    }
}

#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn an_app_whose_bundle_was_deleted_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = EchoChild::spawn_from(&install(dir.path()));
    std::fs::remove_dir_all(dir.path().join("Hole.app")).expect("delete the running app's bundle");

    let apps = super::running_apps().expect("list the running apps");

    assert!(ids(&apps).contains(&app.identity()), "the app is not listed");
    assert!(app.release_and_wait().success());
}

/// The kernel no longer vouches for a program whose volume was detached by force. A program that runs dies of the first
/// page it needs and cannot read any more, so both are stopped first. Both copies are signed as Hole, so the listing
/// leaves `program` out only if its signature is gone.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn a_program_with_no_valid_signature_is_listed_only_under_hole_s_name() {
    let dir = tempfile::tempdir().unwrap();
    let [contents, volume, image] = ["contents", "volume", "image.dmg"].map(|name| dir.path().join(name));
    std::fs::create_dir(&volume).unwrap();
    for name in ["hole", "program"] {
        signed_copy(&this_binary(), &contents.join(name), "com.hole.app");
    }
    let hdiutil = "/usr/bin/hdiutil";
    run(hdiutil, &["create", "-quiet", "-srcfolder"], &[&contents, &image]);
    run(
        hdiutil,
        &["attach", "-quiet", "-nobrowse", "-readonly", "-mountpoint"],
        &[&volume, &image],
    );
    let [mut hole, mut program] = ["hole", "program"].map(|name| {
        let mut child = EchoChild::spawn_from(&volume.join(name));
        assert!(child.echoes(), "precondition: {name} answers");
        child.stop();
        child
    });
    run(hdiutil, &["detach", "-quiet", "-force"], &[&volume]);

    let apps = super::running_apps();
    let exits = [&mut hole, &mut program].map(|child| child.exit_status());
    // Not released: to exit by itself, a child needs its file.
    hole.kill_and_wait();
    program.kill_and_wait();

    assert_eq!(exits, [None, None], "precondition: the programs outlive their volume");
    let pids: Vec<u32> = apps
        .expect("list the running apps")
        .iter()
        .map(|app| app.id().pid())
        .collect();
    assert!(pids.contains(&hole.pid()), "hole is not listed");
    assert!(!pids.contains(&program.pid()), "a program of another name is listed");
}

/// A status reading asks it, and must not start or wait for anything.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn the_installed_bridge_is_found_while_it_runs() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = EchoChild::spawn_from(&install(dir.path()));
    assert!(!super::helper_runs().unwrap(), "the app is taken for the bridge");
    let helper = signed_copy(&this_binary(), &dir.path().join("com.hole.bridge"), "com.hole.app");
    let mut bridge = EchoChild::spawn_from(&helper);

    assert!(super::helper_runs().unwrap());
    let found = super::running_helper()
        .unwrap()
        .expect("the running bridge is not found");
    assert_eq!(found.id(), bridge.identity());

    assert!(bridge.release_and_wait().success());
    assert!(!super::helper_runs().unwrap(), "a bridge that has ended is found");
    assert!(super::running_helper().unwrap().is_none());
    assert!(app.release_and_wait().success());
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn a_process_is_told_by_its_signature_and_the_name_it_was_started_by() {
    use super::os::Program;
    use io::ErrorKind::{InvalidData, PermissionDenied};
    type Answer = io::Result<&'static str>;
    let code = |code| Err(io::Error::from_raw_os_error(code));
    // An answer of the kernel's that could not be parsed.
    let unparsed = || Err(InvalidData.into());
    type Told = Result<bool, io::ErrorKind>;
    const DENIED: Told = Err(PermissionDenied);
    // Beside each process: whether it is the app or a `hole` command, and whether it is the installed bridge.
    let rows: [(Answer, Answer, Told, Told); 26] = [
        (Ok("com.hole.app"), Ok("hole"), Ok(true), Ok(false)),
        (Ok("com.hole.app"), Ok("renamed"), Ok(true), Ok(false)),
        (Ok("com.hole.app"), Ok("com.hole.bridge"), Ok(false), Ok(true)),
        (Ok("com.hole.app"), code(libc::ESRCH), Ok(false), Ok(false)),
        (Ok("com.hole.app"), code(libc::EPERM), DENIED, DENIED),
        (Ok("com.example.other"), Ok("hole"), Ok(false), Ok(false)),
        (Ok("com.example.other"), Ok("com.hole.bridge"), Ok(false), Ok(false)),
        (code(libc::ESRCH), Ok("hole"), Ok(false), Ok(false)),
        (code(libc::ESRCH), Ok("com.hole.bridge"), Ok(false), Ok(false)),
        (code(libc::ERANGE), Ok("hole"), Ok(false), Ok(false)),
        (code(libc::ERANGE), Ok("com.hole.bridge"), Ok(false), Ok(false)),
        // No signature that is valid: macOS 27.2 answers ENOENT, and XNU's published source also EINVAL.
        (code(libc::ENOENT), Ok("hole"), Ok(true), Ok(false)),
        (code(libc::EINVAL), Ok("hole"), Ok(true), Ok(false)),
        (code(libc::ENOENT), Ok("com.hole.bridge"), Ok(false), Ok(true)),
        (code(libc::EINVAL), Ok("com.hole.bridge"), Ok(false), Ok(true)),
        (code(libc::ENOENT), Ok("program"), Ok(false), Ok(false)),
        (code(libc::EINVAL), Ok("program"), Ok(false), Ok(false)),
        (code(libc::ENOENT), code(libc::ESRCH), Ok(false), Ok(false)),
        (code(libc::ENOENT), code(libc::EPERM), DENIED, DENIED),
        // Any other failure says nothing of the signature.
        (code(libc::EPERM), Ok("hole"), DENIED, Ok(false)),
        (code(libc::EPERM), Ok("com.hole.bridge"), Ok(false), DENIED),
        (code(libc::EPERM), Ok("program"), Ok(false), Ok(false)),
        (code(libc::EPERM), code(libc::ESRCH), Ok(false), Ok(false)),
        (code(libc::EPERM), code(libc::EPERM), DENIED, DENIED),
        (unparsed(), Ok("hole"), Err(InvalidData), Ok(false)),
        (unparsed(), Ok("program"), Ok(false), Ok(false)),
    ];
    let raw = |answer: &Answer| match answer {
        Ok(text) => Ok(text.as_bytes().to_vec()),
        Err(error) => Err(match error.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => error.kind().into(),
        }),
    };
    for (identity, name, is_app, is_helper) in rows {
        for (program, expected) in [(Program::App, is_app), (Program::Helper, is_helper)] {
            let row = format!("{program:?}: signed as {identity:?}, started as {name:?}");
            let got = super::os::runs(program, 1, raw(&identity), || raw(&name));
            assert_eq!(got.map_err(|error| error.kind()), expected, "{row}");
        }
    }
}

/// The listing goes on without it, so the log is the only trace.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_signature_that_cannot_be_read_is_logged_for_a_process_of_another_name() {
    let log = crate::test_support::log_capture::VecWriter::new();
    let guard = garter::tracing_test::set_default_in_current_thread(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(log.clone())
            .with_ansi(false)
            .finish(),
    );
    let denied = io::Error::from_raw_os_error(libc::EPERM);
    let text = denied.to_string();

    let got = super::os::runs(super::os::Program::App, 4321, Err(denied), || Ok(b"program".to_vec()));

    drop(guard);
    assert!(!got.expect("a process of another name failed the listing"));
    let log = log.snapshot_string();
    assert_eq!(log.lines().count(), 1, "{log}");
    for part in ["DEBUG", "pid=4321", &text] {
        assert!(log.contains(part), "no {part:?} in: {log}");
    }
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn a_process_list_that_outgrows_its_first_room_has_every_process() {
    let mut child = EchoChild::spawn();

    let pids = super::os::listed_pids(1).expect("list the processes");

    assert!(pids.contains(&std::process::id()), "this process is not listed");
    assert!(pids.contains(&child.pid()), "its child is not listed");
    assert!(child.release_and_wait().success());
}

/// The kernel cuts its answer short when many processes start during the call, and says nothing.
#[cfg(target_os = "macos")]
#[skuld::test]
fn a_process_list_that_was_cut_short_is_taken_again() {
    let mut answers = [&[30, 20][..], &[31, 30, 20, 1, 0]].into_iter();

    let pids = super::os::pids_listed_by(8, |pids| {
        let answer = answers.next().expect("a list taken after a whole one");
        pids[..answer.len()].copy_from_slice(answer);
        Ok(answer.len())
    });

    assert_eq!(pids.expect("list the processes"), [31, 30, 20, 1, 0]);
}
