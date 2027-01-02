//! The job of the installed bridge in the real launchd, under its real label and from its real plist, on the elevated lane.
//! The program is a copy of this test binary under the helper's name, signed as Hole.

#![allow(clippy::disallowed_methods)] // attended test: spawns a copy of this binary

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::macos_tests::{files_in, installed_files_in, LoadedJob};
use super::*;
use crate::app_processes::app_processes_tests::{signed_copy, this_binary, watch_the_helper};
use crate::own_folders::service::service_tests::Service;
use crate::socket::{LocalListener, LocalStream};
use crate::test_support::macos_files::{me, USER};
use crate::test_support::skuld_fixtures::TUN;

const MODE_ENV: &str = "HOLE_BRIDGE_LAUNCHD_TEST_CHILD";
/// The socket at which a started service reports to the test, and is told how to end.
const CONTROL_ENV: &str = "HOLE_BRIDGE_LAUNCHD_TEST_CONTROL";
const PID_ENV: &str = "HOLE_BRIDGE_LAUNCHD_TEST_PID";

// The children ========================================================================================================

/// Child-side entry, dispatched from `lib.rs`'s test `main`.
pub(crate) fn maybe_run() {
    let Ok(mode) = std::env::var(MODE_ENV) else { return };
    match mode.as_str() {
        "service" => serve(),
        "watch" => watch_the_helper(std::env::var(PID_ENV).unwrap().parse().unwrap()),
        "status" => print_status(),
        other => panic!("unknown {MODE_ENV}: {other}"),
    }
    std::process::exit(0);
}

/// How the services behave that start from now on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Starts {
    /// They answer each client with their pid.
    Served,
    /// They accept no client.
    Deaf,
    /// They fail, as one whose folder cannot be used.
    Failed,
}

impl Starts {
    const ALL: [Starts; 3] = [Starts::Served, Starts::Deaf, Starts::Failed];

    /// The file that says so, beside the socket `control`.
    fn file(control: &Path) -> PathBuf {
        control.with_extension("starts")
    }

    fn told_at(control: &Path) -> Starts {
        let told = std::fs::read_to_string(Self::file(control)).unwrap_or_default();
        let is_told = |starts: &Starts| format!("{starts:?}") == told;
        Self::ALL.into_iter().find(is_told).unwrap_or(Starts::Served)
    }
}

/// The service: tells the test its pid and whose socket it has, and ends as it is told. One that is to
/// [fail](Starts::Failed) only connects to the test.
fn serve() {
    let control = PathBuf::from(std::env::var(CONTROL_ENV).unwrap());
    let starts = Starts::told_at(&control);
    let Ok(mut control) = UnixStream::connect(control) else {
        // The test has ended.
        return;
    };
    if starts == Starts::Failed {
        fail_to_start();
        std::process::exit(1);
    }
    crate::boot::runtime().unwrap().block_on(async {
        let (socket, clients) = match launchd_socket::activated_socket() {
            Ok(Some(socket)) => ("launchd's".to_owned(), Some(WaitingClients::of(Some(socket)))),
            Ok(None) => ("none".to_owned(), None),
            Err(e) => (format!("launch_activate_socket failed: {e}"), None),
        };
        writeln!(control, "{} {socket}", std::process::id()).unwrap();
        let listener = clients.map(|clients| {
            let (listener, _) = clients.listener_at(&the_socket()).unwrap();
            clients.served();
            listener
        });
        let told = tokio::task::spawn_blocking(move || {
            let mut line = String::new();
            BufReader::new(control).read_line(&mut line).unwrap();
            line
        });
        let told = tokio::select! {
            told = told => told.unwrap(),
            never = answer_clients(listener), if starts == Starts::Served => match never {},
        };
        std::process::exit(match told.trim() {
            "signal" => ServiceEnd::Signal.exit_code(),
            "cutover" => ServiceEnd::Cutover.exit_code(),
            // The test has ended.
            _ => ServiceEnd::NoReason.exit_code(),
        });
    })
}

/// The start of the real service, where a file is in the place of its folder.
fn fail_to_start() {
    let service = Service::new();
    std::fs::write(&service.own.root, "no folder").unwrap();
    let started = run(
        &the_socket(),
        &service.own.state,
        &service.own.logs,
        "0.0.0",
        crate::own_group::OwnGroup::unneeded(),
        &[],
        service.outer(true),
    );
    assert!(started.is_err());
}

async fn answer_clients(listener: Option<LocalListener>) -> std::convert::Infallible {
    use tokio::io::AsyncWriteExt as _;
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    loop {
        let mut client = listener.accept().await.unwrap();
        let answer = format!("{}\n", std::process::id());
        client.write_all(answer.as_bytes()).await.unwrap();
    }
}

fn print_status() {
    println!("running={}", is_running().expect("is_running"));
    println!("loaded={}", is_loaded().expect("is_loaded"));
    println!("disabled={:?}", disabled_state().expect("disabled_state"));
}

// The test's side =====================================================================================================

/// The installed job, and where its services report.
struct Job {
    reports: UnixListener,
    control: PathBuf,
    binary: PathBuf,
    files: ServiceFiles,
    /// Dropped before the folders, which hold what launchd runs.
    _loaded: LoadedJob,
    _service: Service,
    _folder: tempfile::TempDir,
}

/// One start of the service, which has reported.
struct Started {
    pid: u32,
    control: BufReader<UnixStream>,
}

impl Job {
    /// Installs it, as `hole bridge install` does, in folders of the test's own.
    fn install() -> Job {
        assert_eq!(me().0, 0, "the elevated lane runs as root");
        assert!(!is_installed().unwrap(), "a bridge is installed on this computer");
        // Every account can reach what is in it, unlike the test's own temp folder.
        let folder = tempfile::tempdir_in("/private/tmp").unwrap();
        std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let binary = signed_copy(
            &this_binary(),
            &folder.path().join("program/com.hole.bridge"),
            "com.hole.app",
        );
        let control = folder.path().join("control");
        let reports = UnixListener::bind(&control).unwrap();
        let source = folder.path().join("bridge");
        // launchd hands the job no variable, so the program it runs sets them.
        let program = format!(
            "#!/bin/sh\nexec /usr/bin/env {MODE_ENV}=service '{CONTROL_ENV}={}' '{}'\n",
            control.display(),
            binary.display()
        );
        std::fs::write(&source, program).unwrap();
        let system = folder.path().join("system");
        let files = files_in(&system, me());
        let installed = installed_files_in(&system);
        let service = Service::new();
        let target = files.open_target(&source).unwrap();

        let loaded = LoadedJob;
        let tell = |notice| panic!("{notice:?}");
        install_in(&files, &installed, &service.own, &target, false, &tell).unwrap();
        Job {
            reports,
            control,
            binary,
            files,
            _loaded: loaded,
            _service: service,
            _folder: folder,
        }
    }

    fn next_start(&self) -> Started {
        next_start(&self.reports)
    }

    fn let_starts_be(&self, starts: Starts) {
        std::fs::write(Starts::file(&self.control), format!("{starts:?}")).unwrap();
    }

    /// A copy of this binary in `mode` in an account that is not root and no member of any group of Hole's.
    fn as_an_ordinary_account(&self, mode: &str) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .env(MODE_ENV, mode)
            .current_dir("/")
            .uid(USER)
            .gid(USER)
            .stdin(Stdio::null());
        command
    }
}

/// The next start of the service that reports to `reports`, which must have launchd's socket.
fn next_start(reports: &UnixListener) -> Started {
    let (control, _) = reports.accept().unwrap();
    let mut control = BufReader::new(control);
    let mut report = String::new();
    control.read_line(&mut report).unwrap();
    let (pid, socket) = report.trim_end().split_once(' ').expect("the service reports");
    assert_eq!(socket, "launchd's", "the service's socket");
    Started {
        pid: pid.parse().unwrap(),
        control,
    }
}

impl Started {
    /// Has it end with `how`, and returns once it has taken that.
    fn end(mut self, how: &str) {
        writeln!(self.control.get_mut(), "{how}").unwrap();
        let mut rest = String::new();
        self.control.read_to_string(&mut rest).unwrap();
    }
}

/// What launchd says of the job once its first process has ended: that one's exit code, and the job's state.
fn after_the_first_end() -> (i32, String) {
    // Paced re-check (testing.md class 3): no event says launchd has collected the process.
    loop {
        let output = Command::new("/bin/launchctl")
            .args(["print", &format!("system/{LAUNCHD_LABEL}")])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "launchd does not have the job: {output:?}");
        let value = |key: &str| {
            let of_key = |line: &str| line.trim().strip_prefix(key).map(str::to_owned);
            text.lines()
                .find_map(of_key)
                .unwrap_or_else(|| panic!("no {key:?} in: {text}"))
        };
        // "(never exited)", or the code, for some followed by its name.
        let code = value("last exit code = ");
        if let Some(Ok(code)) = code.split(':').next().map(|code| code.trim().parse()) {
            return (code, value("state = "));
        }
        std::thread::sleep(LAUNCHD_REQUERY_INTERVAL);
    }
}

/// The socket of the job.
fn the_socket() -> PathBuf {
    hole_common::protocol::default_bridge_socket_path()
}

/// The pid of the service that answers a client.
fn answer_to_a_client() -> u32 {
    answer_to(UnixStream::connect(the_socket()).expect("connect"))
}

fn answer_to(client: UnixStream) -> u32 {
    let mut answer = String::new();
    BufReader::new(client).read_line(&mut answer).unwrap();
    let pid = answer.trim_end().parse();
    pid.unwrap_or_else(|_| panic!("closed without an answer: {answer:?}"))
}

/// Hole's app waits for the end of the service, which is root's, as the person who signed in.
#[skuld::test(labels = [TUN], serial = TUN)]
fn an_ordinary_account_sees_the_end_of_the_root_service() {
    let job = Job::install();
    let service = job.next_start();

    let mut watcher = job
        .as_an_ordinary_account("watch")
        .env(PID_ENV, service.pid.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the watching process as an ordinary account");
    // The watcher says "watching" once each call before its wait has answered. Its panic names the call that did not.
    let mut watching = String::new();
    BufReader::new(watcher.stdout.take().unwrap())
        .read_line(&mut watching)
        .unwrap();
    service.end("signal");

    let output = watcher.wait_with_output().unwrap();
    assert!(
        output.status.success() && watching == "watching\n",
        "the ordinary account was refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[skuld::test(labels = [TUN], serial = TUN)]
fn launchd_starts_the_job_on_a_connect_and_leaves_a_clean_end_alone() {
    let job = Job::install();
    // At the load, as at each boot.
    let first = job.next_start();
    let first_pid = first.pid;
    assert_eq!(answer_to_a_client(), first_pid);
    assert!(is_running().unwrap(), "the running service is not found");

    first.end("signal");
    assert_eq!(after_the_first_end(), (0, "not running".to_owned()));
    assert!(!is_running().unwrap());

    let answered = answer_to_a_client();
    let second = job.next_start();
    assert_eq!(answered, second.pid);
    assert_ne!(second.pid, first_pid);
}

/// An update ends the bridge so that launchd starts the next version, with nobody there to connect.
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_bridge_that_ends_with_75_is_started_again() {
    let job = Job::install();
    let first = job.next_start();
    let first_pid = first.pid;

    first.end("cutover");

    let (code, state) = after_the_first_end();
    assert_eq!(code, 75);
    assert_ne!(state, "not running", "launchd does not start it again");
    assert_ne!(job.next_start().pid, first_pid);
}

/// An update replaces the helper alone, under a job loaded from the plist of the release before.
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_plist_that_differs_is_written_anew_and_the_job_is_left_alone() {
    let job = Job::install();
    let service = job.next_start();
    let gid = group_gid(GROUP_NAME).unwrap();
    std::fs::write(&job.files.plist, "the plist of another release").unwrap();

    let outcome = refresh_plist(&job.files, gid).unwrap();

    assert_eq!(outcome, RefreshPlistOutcome::Written);
    assert_eq!(
        std::fs::read_to_string(&job.files.plist).unwrap(),
        job.files.plist_text(gid)
    );
    assert!(is_loaded().unwrap());
    assert_eq!(answer_to_a_client(), service.pid);
}

/// What the app shows, and offers a repair by, in the account of the person who signed in.
#[skuld::test(labels = [TUN], serial = TUN)]
fn an_idle_loaded_job_is_installed_and_not_running() {
    let job = Job::install();
    let status = || {
        let output = job.as_an_ordinary_account("status").output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    };
    let service = job.next_start();
    assert_eq!(status(), "running=true\nloaded=true\ndisabled=NotDisabled\n");

    service.end("signal");
    assert_eq!(after_the_first_end().1, "not running");
    assert_eq!(status(), "running=false\nloaded=true\ndisabled=NotDisabled\n");

    // The plist stays, as after an install that was cut short.
    ensure_stopped().unwrap();
    assert_eq!(
        status(),
        "running=false\nloaded=false\ndisabled=By(InterruptedChange)\n"
    );
}

/// An Exit, a Disconnect or a Status of the app would wait for ever. The second request comes when the first start has
/// failed, or while it does.
#[skuld::test(labels = [TUN], serial = TUN)]
async fn a_connection_ends_when_each_bridge_that_launchd_starts_for_it_fails() {
    use tokio::io::AsyncReadExt as _;
    let job = Job::install();
    job.next_start().end("signal");
    after_the_first_end();
    job.let_starts_be(Starts::Failed);
    job.reports.set_nonblocking(true).unwrap();
    let reports = tokio::net::UnixListener::from_std(job.reports.try_clone().unwrap()).unwrap();

    for request in ["the one launchd starts a bridge for", "the next one"] {
        let mut client = LocalStream::connect(&the_socket()).await.unwrap();
        let third_start = async {
            for _ in 0..3 {
                reports.accept().await.unwrap();
            }
        };
        let mut answer = [0];
        let read = tokio::select! {
            biased;
            read = client.read(&mut answer) => read,
            () = third_start => panic!("{request}: two bridges have failed, and the connection is still there"),
        };
        assert_eq!(read.unwrap(), 0, "{request}");
    }
}

/// The app asks while an Exit or an update ends the bridge.
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_connection_that_waits_while_the_bridge_ends_is_served_by_the_next_one() {
    let job = Job::install();
    job.next_start().end("signal");
    after_the_first_end();
    job.let_starts_be(Starts::Deaf);
    let client = UnixStream::connect(the_socket()).expect("connect");
    let ending = job.next_start();
    job.let_starts_be(Starts::Served);

    ending.end("signal");

    let answered = answer_to(client);
    assert_eq!(answered, job.next_start().pid);
}
