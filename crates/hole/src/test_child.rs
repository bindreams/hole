//! Self-reinvoke child modes for this crate's own tests.
//!
//! A child that [`crate::relaunch::spawn_successor`] started runs the successor's side of the relaunch: it waits for
//! its predecessor to end, claims `HOLE_TEST_CHILD_DIR` with [`SUCCESSOR_ARGV`] if that is set, and exits. Otherwise, when
//! `HOLE_TEST_CHILD` is set, `maybe_run` takes over the process and never returns. The modes:
//!
//! - `claim` — a launch of the app: dial `HOLE_TEST_CHILD_CONTROL`, write a readiness byte, wait for the go byte,
//!   claim `HOLE_TEST_CHILD_DIR` with the argv `["hole", HOLE_TEST_CHILD_TAG]` and write a line: `O`, `F` or `U` for
//!   its outcome, then its tag. An owner then serves, writing a line with each forwarded tag, until the test closes
//!   its end.
//! - `hold` — dial `HOLE_TEST_CHILD_CONTROL` (TCP), write a readiness byte,
//!   then block on the control socket and exit 0 on EOF. The readiness byte is
//!   the "child is up" rendezvous — a kernel edge, no sleep — and dropping the
//!   test's end is what lets the child end on its own.
//! - `handing-off` — `hold`, as an app that owns `HOLE_TEST_CHILD_DIR`, serves launches and has begun a version handoff
//!   when it writes the readiness byte. Once a launch waits for the handoff, it starts the successor, completes the
//!   handoff and writes the successor's pid (4 bytes, big-endian).
//!
//! A socket rather than a stdio pipe: skuld runs every test of a binary in one
//! process, and a sibling test's spawn can inherit a pipe's write end and defer
//! its EOF indefinitely.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::io::{BufRead as _, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};

pub const MODE_ENV: &str = "HOLE_TEST_CHILD";
pub const CONTROL_ENV: &str = "HOLE_TEST_CHILD_CONTROL";
pub const DIR_ENV: &str = "HOLE_TEST_CHILD_DIR";
pub const TAG_ENV: &str = "HOLE_TEST_CHILD_TAG";
/// What the successor of a handing-off child claims the folder with.
pub const SUCCESSOR_ARGV: [&str; 2] = ["hole", "successor"];

/// Child-side entry, dispatched from `lib.rs`'s test `main` before skuld
/// initializes. An unknown mode exits 2 so a plumbing bug is loud.
pub fn maybe_run() {
    if std::env::var_os(crate::relaunch::AWAIT_ENV).is_some() {
        crate::relaunch::await_predecessor().expect("await the predecessor");
        if let Some(dir) = std::env::var_os(DIR_ENV) {
            use crate::single_instance::{AppFolder, Scope};
            AppFolder::new(dir.into(), Scope::Account).claim(&SUCCESSOR_ARGV.map(str::to_owned));
        }
        std::process::exit(0);
    }
    let Ok(mode) = std::env::var(MODE_ENV) else { return };
    match mode.as_str() {
        "claim" => run_claim(),
        "hold" => run_hold(),
        "handing-off" => run_handing_off(),
        other => {
            eprintln!("unknown {MODE_ENV} mode: {other}");
            std::process::exit(2);
        }
    }
}

fn run_claim() -> ! {
    use crate::single_instance::{AppFolder, ClaimOutcome, Scope};
    let dir = std::env::var_os(DIR_ENV).expect("folder env");
    let tag = std::env::var(TAG_ENV).expect("tag env");
    let mut conn = dial_control();
    conn.write_all(b"+").expect("write readiness byte");
    let mut go = [0u8; 1];
    conn.read_exact(&mut go).expect("read go byte");

    let claim = AppFolder::new(dir.into(), Scope::Account).claim(&["hole".to_owned(), tag.clone()]);
    assert!(
        claim.cwd_not_restored.is_none(),
        "the claim restores the working directory"
    );
    match claim.outcome {
        ClaimOutcome::Owner(instance) => {
            let out = std::sync::Mutex::new(conn.try_clone().expect("clone control"));
            out.lock()
                .unwrap()
                .write_all(format!("O{tag}\n").as_bytes())
                .expect("write outcome");
            instance.serve(move |argv| {
                let line = format!("{}\n", argv[1]);
                out.lock()
                    .unwrap()
                    .write_all(line.as_bytes())
                    .expect("write forwarded tag");
                crate::single_instance::Forward::Taken
            });
            let mut sink = Vec::new();
            let _ = conn.read_to_end(&mut sink);
            // Exiting would close the socket with the process and can reset it before the test reads the tags.
            conn.shutdown(std::net::Shutdown::Write).expect("end the tags");
            loop {
                std::thread::park();
            }
        }
        ClaimOutcome::Forwarded => conn.write_all(format!("F{tag}\n").as_bytes()).expect("write outcome"),
        ClaimOutcome::Unguarded(e) => {
            eprintln!("claim failed: {e}");
            conn.write_all(format!("U{tag}\n").as_bytes()).expect("write outcome");
        }
    }
    conn.shutdown(std::net::Shutdown::Write).expect("end the outcome");
    let mut sink = Vec::new();
    let _ = conn.read_to_end(&mut sink);
    std::process::exit(0)
}

fn run_hold() -> ! {
    let mut conn = dial_control();
    conn.write_all(b"+").expect("write readiness byte");
    hold(conn)
}

fn run_handing_off() -> ! {
    use crate::single_instance::{AppFolder, ClaimOutcome, LaunchIntake, LaunchKind, Scope};
    let mut conn = dial_control();
    let dir = std::env::var_os(DIR_ENV).expect("folder env");
    let ClaimOutcome::Owner(instance) = AppFolder::new(dir.into(), Scope::Account)
        .claim(&["hole".to_owned()])
        .outcome
    else {
        panic!("the folder has no owner yet")
    };
    let intake = std::sync::Arc::new(LaunchIntake::default());
    let handoff = intake.begin_handoff().expect("the app is running");
    let (tx, launches) = std::sync::mpsc::channel();
    let serving = intake.clone();
    instance.serve(move |_| {
        tx.send(()).expect("report the launch");
        serving.admit(LaunchKind::Quiet, || {
            panic!("an app that hands off starts no window work")
        })
    });
    conn.write_all(b"+").expect("write readiness byte");

    launches.recv().expect("a launch comes");
    let exe = std::env::current_exe().expect("current_exe");
    let (started, (pid, wait_until_ready)) = handoff
        .start(|| {
            let (successor, wait_until_ready) = crate::relaunch::spawn_successor(&exe, false)?;
            let pid = successor.pid();
            Ok((successor, (pid, wait_until_ready)))
        })
        .expect("start the successor");
    wait_until_ready().expect("the successor answers");
    started.complete().expect("no exit was chosen");
    conn.write_all(&pid.to_be_bytes()).expect("write the successor's pid");
    hold(conn)
}

fn dial_control() -> TcpStream {
    let addr = std::env::var(CONTROL_ENV).expect("control address env");
    TcpStream::connect(addr).expect("dial control listener")
}

fn hold(mut conn: TcpStream) -> ! {
    // Blocks until the test drops its end; any outcome means the test is done
    // with us, so the clean path is exactly exit(0).
    let mut sink = Vec::new();
    let _ = conn.read_to_end(&mut sink);
    std::process::exit(0)
}

/// A successor's process, to tell whether it runs. Ends it when dropped: one that a failed test left running would hold
/// the runner's captured stderr open, and the runner would wait for it.
pub struct SuccessorProbe(cosca::Process);

impl SuccessorProbe {
    /// The successor `pid` of an app that has not ended.
    fn open(pid: u32) -> Self {
        let process = cosca::Process::open_pid(pid)
            .expect("open the successor")
            .expect("the successor waits for its predecessor to end");
        Self(process)
    }

    pub fn is_alive(&self) -> cosca::identity::Liveness {
        self.0.is_alive()
    }

    /// Returns once the successor has ended.
    pub fn wait(&self) {
        self.0.wait().expect("wait for the successor");
    }
}

impl Drop for SuccessorProbe {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

/// Runs the production [`spawn_successor`](crate::relaunch::spawn_successor) on this test binary.
pub fn spawn_successor(
    show_dashboard: bool,
) -> std::io::Result<(
    SuccessorProbe,
    crate::relaunch::Successor,
    impl FnOnce() -> std::io::Result<()>,
)> {
    let exe = std::env::current_exe().expect("current_exe");
    let (successor, wait_until_ready) = crate::relaunch::spawn_successor(&exe, show_dashboard)?;
    Ok((SuccessorProbe::open(successor.pid()), successor, wait_until_ready))
}

/// A live child of this test binary that holds until released.
pub struct HoldChild {
    child: std::process::Child,
    control: Option<TcpStream>,
}

impl HoldChild {
    /// Spawn the child and return only once it has announced itself. The
    /// `accept`/`read` are unbounded because the child either dials or dies.
    pub fn spawn() -> HoldChild {
        Self::spawn_in("hold", &[])
    }

    /// A child that owns the app folder `dir` and starts its successor once a launch waits for the handoff.
    pub fn spawn_handing_off(dir: &std::path::Path) -> HoldChild {
        Self::spawn_in("handing-off", &[(DIR_ENV, dir)])
    }

    fn spawn_in(mode: &str, env: &[(&str, &std::path::Path)]) -> HoldChild {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
        let addr = listener.local_addr().expect("control listener address");

        let exe = std::env::current_exe().expect("current_exe");
        let child = std::process::Command::new(exe)
            .env(MODE_ENV, mode)
            .env(CONTROL_ENV, addr.to_string())
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn hold child");

        let (mut control, _) = listener.accept().expect("accept control connection");
        let mut ready = [0u8; 1];
        control.read_exact(&mut ready).expect("read readiness byte");
        assert_eq!(&ready, b"+", "the hold child's readiness byte");

        HoldChild {
            child,
            control: Some(control),
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Returns the successor once a handing-off child has handed off to it. Unbounded: the child reports it once a
    /// launch was forwarded to it, or dies.
    pub fn wait_for_successor(&mut self) -> SuccessorProbe {
        let mut pid = [0u8; 4];
        let control = self.control.as_mut().expect("the child is held");
        control.read_exact(&mut pid).expect("read the successor's pid");
        SuccessorProbe::open(u32::from_be_bytes(pid))
    }

    /// Close the control socket so the child ends at its own pace.
    pub fn release(&mut self) {
        self.control = None;
    }
}

impl Drop for HoldChild {
    fn drop(&mut self) {
        self.control = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What a set of launches, started at once as processes, made of one app folder.
#[derive(Debug)]
pub struct ClaimRace {
    /// The tags of the launches that became the owner.
    pub owners: Vec<String>,
    /// The tags of the launches that forwarded.
    pub forwarded: Vec<String>,
    /// The tags the owners received.
    pub received: Vec<String>,
}

impl ClaimRace {
    /// Starts `launches` claim children on `dir`, releases them together once all are up, and collects what they
    /// report. The reads are unbounded: each child either writes or dies, and a dead child's EOF fails the read.
    pub fn run(dir: &std::path::Path, launches: usize) -> ClaimRace {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
        let addr = listener.local_addr().expect("control listener address");
        let exe = std::env::current_exe().expect("current_exe");
        let _children: Vec<ChildGuard> = (0..launches)
            .map(|i| {
                ChildGuard(
                    std::process::Command::new(&exe)
                        .env(MODE_ENV, "claim")
                        .env(CONTROL_ENV, addr.to_string())
                        .env(DIR_ENV, dir)
                        .env(TAG_ENV, i.to_string())
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .expect("spawn claim child"),
                )
            })
            .collect();

        let mut controls: Vec<std::io::BufReader<TcpStream>> = (0..launches)
            .map(|_| {
                let (mut control, _) = listener.accept().expect("accept control connection");
                let mut ready = [0u8; 1];
                control.read_exact(&mut ready).expect("read readiness byte");
                std::io::BufReader::new(control)
            })
            .collect();
        for control in &mut controls {
            control.get_mut().write_all(b"g").expect("write go byte");
        }

        let mut race = ClaimRace {
            owners: Vec::new(),
            forwarded: Vec::new(),
            received: Vec::new(),
        };
        let mut owner_controls = Vec::new();
        for mut control in controls {
            let mut line = String::new();
            control.read_line(&mut line).expect("read outcome");
            let line = line.trim_end();
            match line.split_at(1.min(line.len())) {
                ("O", tag) => {
                    race.owners.push(tag.to_owned());
                    owner_controls.push(control);
                }
                ("F", tag) => race.forwarded.push(tag.to_owned()), // dropping the control lets the child exit
                _ => panic!("a claim child reported {line:?}"),
            }
        }
        // A launch reports only after its ack, and the owner writes the tag before the ack.
        for mut control in owner_controls {
            control
                .get_mut()
                .shutdown(std::net::Shutdown::Write)
                .expect("release the owner");
            let mut text = String::new();
            control.read_to_string(&mut text).expect("read the owner's tags");
            race.received.extend(text.lines().map(str::to_owned));
        }
        race
    }
}

/// Kills and reaps the child, if it has not ended, when the test is done with it.
struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
