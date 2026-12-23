//! Real processes running real copies of this test binary, installed as Hole is on each platform.

#![allow(clippy::disallowed_methods)] // attended test: spawns a copy of this binary

use std::io;
use std::path::{Path, PathBuf};

use cosca::identity::{Liveness, ProcessId};

use crate::test_support::reap_child::EchoChild;

/// Serializes the tests that run a program from Hole's install or one that looks like it: on macOS every listing sees
/// them all.
#[skuld::label]
const HOLE_PROCESSES: skuld::Label;

/// A copy of this test binary installed under `folder` as Hole's executable.
#[cfg(target_os = "windows")]
fn install(folder: &Path) -> PathBuf {
    crate::platform::os::hole_exe(folder)
}

#[cfg(target_os = "macos")]
fn install(folder: &Path) -> PathBuf {
    let app = crate::cutover::app_dest::app_dest_tests::make_bundle(folder, "Hole.app", "com.hole.app");
    copy_of_this_binary(&app.join("Contents/MacOS/hole"))
}

#[cfg(target_os = "macos")]
fn copy_of_this_binary(to: &Path) -> PathBuf {
    std::fs::copy(std::env::current_exe().expect("current_exe"), to).expect("copy the test binary");
    to.to_owned()
}

/// Programs under `folder` that a person could take for the Hole installed at `image`, and that are not.
#[cfg(target_os = "windows")]
fn lookalikes(folder: &Path, _image: &Path) -> Vec<PathBuf> {
    vec![crate::platform::os::hole_exe(&folder.join("elsewhere"))]
}

#[cfg(target_os = "macos")]
fn lookalikes(folder: &Path, image: &Path) -> Vec<PathBuf> {
    let foreign = crate::cutover::app_dest::app_dest_tests::make_bundle(folder, "Other.app", "com.example.other");
    vec![
        copy_of_this_binary(&foreign.join("Contents/MacOS/hole")),
        copy_of_this_binary(&folder.join("hole")),
        copy_of_this_binary(&image.with_file_name("hole-helper")),
    ]
}

/// The apps listed for the Hole installed at `image`. On Windows the listing reads only the processes `pids`: the
/// machine may run a Hole of its own, which an unelevated test cannot ask.
#[cfg(target_os = "windows")]
fn listed(image: &Path, pids: &[u32]) -> io::Result<Vec<cosca::Process>> {
    use crate::platform::os::{listing_of, processes_running_image, ServiceSid, SERVICE_NAME};
    processes_running_image(image, &ServiceSid::of(SERVICE_NAME), || listing_of(pids))
}

#[cfg(target_os = "macos")]
fn listed(_image: &Path, _pids: &[u32]) -> io::Result<Vec<cosca::Process>> {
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

    let found = listed(&image, &[app.pid()])
        .expect("list the running apps")
        .into_iter()
        .find(|process| process.id() == id)
        .expect("the running app is not listed");
    assert_eq!(found.is_alive(), Liveness::Alive);

    assert!(app.release_and_wait().success(), "the listing ended the app");
    found.wait().expect("wait on the listed process");
    assert_eq!(found.is_alive(), Liveness::Dead);
    let after = listed(&image, &[app.pid()]).expect("list the running apps");
    assert!(!ids(&after).contains(&id), "an exited app is listed");
}

#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn another_program_of_the_same_name_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut app = EchoChild::spawn_from(&image);
    let lookalikes = lookalikes(dir.path(), &image);
    let mut others: Vec<EchoChild> = lookalikes.iter().map(|path| EchoChild::spawn_from(path)).collect();
    let pids: Vec<u32> = std::iter::once(app.pid())
        .chain(others.iter().map(EchoChild::pid))
        .collect();

    let listed = ids(&listed(&image, &pids).expect("list the running apps"));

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

/// The list names this process `hole.exe` and it runs the image, so only its being the caller keeps it out.
#[cfg(target_os = "windows")]
#[skuld::test]
fn the_calling_process_is_not_listed() {
    use crate::disable_record::{ProcessListEntry, Stamp};
    use crate::platform::os::{listing_of, processes_running_image, ServiceSid, SERVICE_NAME};

    let image = std::env::current_exe().expect("current_exe");
    let mut other = EchoChild::spawn();
    let other_stamp = listing_of(&[other.pid()]).expect("list")[0].stamp();
    let list = [Stamp::current(), other_stamp].map(|stamp| ProcessListEntry {
        pid: stamp.pid,
        created: stamp.created,
        name: "hole.exe".into(),
    });

    let apps = processes_running_image(&image, &ServiceSid::of(SERVICE_NAME), || Ok(list.to_vec()))
        .expect("list the running apps");

    assert_eq!(ids(&apps), [other.identity()]);
    assert!(other.release_and_wait().success());
}

#[cfg(target_os = "macos")]
const REPORT_ENV: &str = "HOLE_BRIDGE_APP_LIST_TEST_REPORT";

/// Child-side entry, dispatched from `lib.rs`'s test `main`: writes this process's id and the ids of the apps
/// [`super::running_apps`] lists for it to the file [`REPORT_ENV`] names.
#[cfg(target_os = "macos")]
pub(crate) fn maybe_run() {
    let Ok(report) = std::env::var(REPORT_ENV) else { return };
    let apps = super::running_apps().expect("list the running apps");
    let pids: Vec<String> = std::iter::once(std::process::id())
        .chain(apps.iter().map(|app| app.id().pid()))
        .map(|pid| pid.to_string())
        .collect();
    std::fs::write(report, pids.join("\n")).expect("write the report");
    std::process::exit(0);
}

#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn the_calling_process_is_not_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut other = EchoChild::spawn_from(&image);
    let report = dir.path().join("report");

    let status = std::process::Command::new(&image)
        .env(REPORT_ENV, &report)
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
    assert!(other.release_and_wait().success());
}

/// Gatekeeper runs a downloaded app opened from its disk image from a folder under `/private/var/folders/`.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn a_bundle_run_from_app_translocation_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(&dir.path().join("AppTranslocation/0000/d"));
    let under = image.canonicalize().expect("canonicalize");
    assert!(
        under.starts_with("/private/var/folders/"),
        "precondition: {} is not under the translocation root",
        under.display()
    );
    let mut app = EchoChild::spawn_from(&image);

    let apps = super::running_apps().expect("list the running apps");

    assert!(
        ids(&apps).contains(&app.identity()),
        "the translocated app is not listed"
    );
    assert!(app.release_and_wait().success());
}

#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn an_app_whose_bundle_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let image = install(dir.path());
    let mut app = EchoChild::spawn_from(&image);
    std::fs::write(dir.path().join("Hole.app/Contents/Info.plist"), "not a property list").unwrap();

    let got = super::running_apps();

    let error = got.expect_err("an app that could not be told was left out");
    let told = format!("whether process {} runs Hole could not be told", app.pid());
    assert!(error.to_string().starts_with(&told), "{error}");
    assert!(app.release_and_wait().success());
}

/// Some other program on the machine may run a file that an update removed.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn a_program_whose_file_was_removed_does_not_fail_the_listing() {
    let dir = tempfile::tempdir().unwrap();
    let program = copy_of_this_binary(&dir.path().join("program"));
    let mut running = EchoChild::spawn_from(&program);
    std::fs::remove_file(&program).expect("remove the running program's file");

    super::running_apps().expect("a removed file fails the listing");

    assert!(running.release_and_wait().success());
}
