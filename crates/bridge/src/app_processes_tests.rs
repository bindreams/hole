//! Real processes running real programs, installed (on Windows) or signed (on macOS) as Hole is.

#![allow(clippy::disallowed_methods)] // attended test: spawns a copy of this binary

use std::io;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Child, Command, Stdio};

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
    signed_copy(
        &this_binary(),
        &folder.join("Hole.app/Contents/MacOS/hole"),
        "com.hole.app",
    )
}

#[cfg(target_os = "macos")]
fn this_binary() -> PathBuf {
    std::env::current_exe().expect("current_exe")
}

/// Copies `program` to `to` and signs the copy as `identifier`, with no certificate.
#[cfg(target_os = "macos")]
fn signed_copy(program: &Path, to: &Path, identifier: &str) -> PathBuf {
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

/// Programs under `folder` that a person could take for the Hole installed at `image`, and that are not.
#[cfg(target_os = "windows")]
fn lookalikes(folder: &Path, _image: &Path) -> Vec<PathBuf> {
    vec![crate::platform::os::hole_exe(&folder.join("elsewhere"))]
}

#[cfg(target_os = "macos")]
fn lookalikes(folder: &Path, _image: &Path) -> Vec<PathBuf> {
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

    let service = ServiceSid::of(SERVICE_NAME);
    let apps = processes_running_image(&image, &service, || Ok(list.to_vec())).expect("list the running apps");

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

    let status = Command::new(&image)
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
    assert!(!apps.contains(&0), "the kernel is listed");
    assert!(other.release_and_wait().success());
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

/// The kernel no longer vouches for a program whose volume was detached by force, and the program runs on. `cat` reads its
/// stdin, which this process holds open, and needs no more of its file. Both copies are signed as Hole, so the listing
/// leaves `program` out only if its signature is gone.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [HOLE_PROCESSES], serial = HOLE_PROCESSES)]
fn a_program_with_no_valid_signature_is_listed_only_under_hole_s_name() {
    let dir = tempfile::tempdir().unwrap();
    let [contents, volume, image] = ["contents", "volume", "image.dmg"].map(|name| dir.path().join(name));
    std::fs::create_dir(&volume).unwrap();
    for name in ["hole", "program"] {
        signed_copy(Path::new("/bin/cat"), &contents.join(name), "com.hole.app");
    }
    let hdiutil = "/usr/bin/hdiutil";
    run(hdiutil, &["create", "-quiet", "-srcfolder"], &[&contents, &image]);
    run(
        hdiutil,
        &["attach", "-quiet", "-nobrowse", "-readonly", "-mountpoint"],
        &[&volume, &image],
    );
    let [mut hole, mut program] = ["hole", "program"].map(|name| {
        Command::new(volume.join(name))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("run a program from the volume")
    });
    run(hdiutil, &["detach", "-quiet", "-force"], &[&volume]);

    let apps = super::running_apps();
    let ran_on = [&mut hole, &mut program].map(|child| child.try_wait().expect("ask for the program's exit").is_none());
    end(&mut hole);
    end(&mut program);

    assert_eq!(ran_on, [true, true], "precondition: the programs outlive their volume");
    let pids: Vec<u32> = apps
        .expect("list the running apps")
        .iter()
        .map(|app| app.id().pid())
        .collect();
    assert!(pids.contains(&hole.id()), "hole is not listed");
    assert!(!pids.contains(&program.id()), "a program of another name is listed");
}

#[cfg(target_os = "macos")]
fn end(child: &mut Child) {
    child.kill().expect("end the program");
    child.wait().expect("wait for the program");
}

#[cfg(target_os = "macos")]
#[skuld::test]
fn a_process_is_told_by_its_signature_and_the_name_it_was_started_by() {
    type Answer = Result<&'static str, i32>;
    let raw = |answer: Answer| match answer {
        Ok(text) => Ok(text.as_bytes().to_vec()),
        Err(code) => Err(io::Error::from_raw_os_error(code)),
    };
    let rows: [(Answer, Answer, Result<bool, i32>); 14] = [
        (Ok("com.hole.app"), Ok("hole"), Ok(true)),
        (Ok("com.hole.app"), Ok("renamed"), Ok(true)),
        (Ok("com.hole.app"), Ok("com.hole.bridge"), Ok(false)),
        (Ok("com.hole.app"), Err(libc::ESRCH), Ok(false)),
        (Ok("com.hole.app"), Err(libc::EPERM), Err(libc::EPERM)),
        (Ok("com.example.other"), Ok("hole"), Ok(false)),
        (Err(libc::ESRCH), Ok("hole"), Ok(false)),
        (Err(libc::ERANGE), Ok("hole"), Ok(false)),
        // No signature that is valid: macOS 27.2 answers ENOENT, and XNU's published source also EINVAL.
        (Err(libc::ENOENT), Ok("hole"), Ok(true)),
        (Err(libc::EINVAL), Ok("hole"), Ok(true)),
        (Err(libc::ENOENT), Ok("program"), Ok(false)),
        (Err(libc::EINVAL), Ok("program"), Ok(false)),
        (Err(libc::ENOENT), Err(libc::EPERM), Ok(false)),
        // Any other failure says nothing of the signature.
        (Err(libc::EPERM), Ok("hole"), Err(libc::EPERM)),
    ];
    for (identity, name, expected) in rows {
        let got = super::os::is_app(raw(identity), || raw(name));
        let got = got.map_err(|error| error.raw_os_error().expect("an OS error"));
        assert_eq!(got, expected, "signed as {identity:?}, started as {name:?}");
    }
}
