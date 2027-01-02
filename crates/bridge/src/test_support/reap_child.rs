//! Self-reinvoke echo child for the plugin-reap tests.
//!
//! "The process was spared" cannot be observed by asking the OS.
//! `Process::exists` is zombie-inclusive on all three platforms, and a test
//! necessarily keeps its `Child` in scope to clean up, so the check answers
//! `Present` immediately after a successful kill; Windows termination is
//! asynchronous, so liveness does not rescue it either. So the child produces
//! the observable itself: one nonce round trip over a loopback control socket,
//! taken after the call under test returns. A live child answers, a dead
//! child's socket is closed by the kernel.
//!
//! A socket rather than a stdio pipe: skuld runs every test of a binary in one
//! process, and a sibling test's `CreateProcess(bInheritHandles=TRUE)` can
//! inherit a pipe's write end and defer its EOF indefinitely.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};

pub const MODE_ENV: &str = "HOLE_BRIDGE_REAP_TEST_CHILD";
pub const CONTROL_ENV: &str = "HOLE_BRIDGE_REAP_TEST_CONTROL";

/// Child-side entry, dispatched from `lib.rs`'s test `main` before skuld
/// initializes. An unknown mode exits 2 so a plumbing bug is loud.
pub fn maybe_run() {
    let Ok(mode) = std::env::var(MODE_ENV) else { return };
    match mode.as_str() {
        "echo" => run_echo(),
        other => {
            eprintln!("unknown {MODE_ENV} mode: {other}");
            std::process::exit(2);
        }
    }
}

/// Dial the control listener, announce readiness, then echo every line back.
/// EOF (the test dropped its end) exits 0 — so a non-success status is
/// reachable only by a kill.
fn run_echo() -> ! {
    let addr = std::env::var(CONTROL_ENV).expect("control address env");
    let mut conn = TcpStream::connect(addr).expect("dial control listener");
    // Before the readiness byte, after which a test may deny this process access to itself, and the clone needs it.
    let mut reader = BufReader::new(conn.try_clone().expect("clone control stream"));
    conn.write_all(b"+").expect("write readiness byte");
    conn.flush().expect("flush readiness byte");

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => std::process::exit(0),
            Ok(_) => {}
        }
        if conn.write_all(line.as_bytes()).is_err() || conn.flush().is_err() {
            std::process::exit(0);
        }
    }
}

/// A live child of this test binary, reachable over a control socket.
pub struct EchoChild {
    child: std::process::Child,
    /// `None` after [`EchoChild::release_and_wait`] has closed the control
    /// socket, which is what lets an un-killed child exit at its own pace.
    writer: Option<TcpStream>,
    reader: Option<BufReader<TcpStream>>,
    nonce: u64,
}

impl EchoChild {
    /// Spawn the child and return only once it has announced itself. The
    /// readiness byte is the "child is up" rendezvous — a kernel edge, no
    /// sleep. The `accept`/`read` are unbounded because the child either
    /// dials or dies.
    pub fn spawn() -> EchoChild {
        EchoChild::spawn_from(&std::env::current_exe().expect("current_exe"))
    }

    /// [`spawn`](Self::spawn) from `exe`, a copy of this test binary.
    pub fn spawn_from(exe: &std::path::Path) -> EchoChild {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
        let addr = listener.local_addr().expect("control listener address");

        let child = std::process::Command::new(exe)
            .env(MODE_ENV, "echo")
            .env(CONTROL_ENV, addr.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn echo child");

        let (stream, _) = listener.accept().expect("accept control connection");
        let mut reader = BufReader::new(stream.try_clone().expect("clone control stream"));
        let mut ready = [0u8; 1];
        reader.read_exact(&mut ready).expect("read readiness byte");
        assert_eq!(&ready, b"+", "the echo child's readiness byte");

        EchoChild {
            child,
            writer: Some(stream),
            reader: Some(reader),
            nonce: 0,
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The child's live identity. Panics unless it resolves: "the echo child
    /// must resolve while it is alive" is a precondition every reap test
    /// rests on, so a child that died early fails loudly instead of steering
    /// the test into a vacuous arm.
    pub fn identity(&self) -> cosca::identity::ProcessId {
        match cosca::identity::ProcessId::of(self.pid()) {
            cosca::identity::Resolved::Found(id) => id,
            other => panic!("the echo child must resolve while it is alive, got {other:?}"),
        }
    }

    pub fn record(&self) -> cosca::identity::ProcessIdRecord {
        self.identity().to_record().expect("persist the echo child's identity")
    }

    /// One round trip with a fresh nonce, so a previously buffered line cannot
    /// satisfy a later probe. `true` iff the child echoed exactly this nonce.
    pub fn echoes(&mut self) -> bool {
        self.nonce += 1;
        let expected = self.nonce.to_string();

        let Some(writer) = self.writer.as_mut() else {
            return false;
        };
        if writer.write_all(format!("{expected}\n").as_bytes()).is_err() || writer.flush().is_err() {
            return false;
        }

        let Some(reader) = self.reader.as_mut() else {
            return false;
        };
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => false,
            Ok(_) => line.trim_end_matches(['\r', '\n']) == expected,
        }
    }

    /// Close the control socket, then reap. An un-killed child observes EOF
    /// and exits 0 at its own pace, so this is bounded with no duration
    /// anywhere and a non-success status is reachable only by a kill.
    pub fn release_and_wait(&mut self) -> std::process::ExitStatus {
        self.writer = None;
        self.reader = None;
        self.child.wait().expect("wait on echo child")
    }
}

#[cfg(target_os = "macos")]
impl EchoChild {
    /// `None` while it has not exited.
    pub fn exit_status(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().expect("ask for the echo child's exit")
    }

    /// Stops the child and returns once the system reports it stopped. It runs no code from then on.
    pub fn stop(&self) {
        let pid = self.pid();
        // SAFETY: the child is not reaped before `self` is, so the pid is its own.
        let sent = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
        assert_eq!(sent, 0, "stop the echo child: {}", std::io::Error::last_os_error());
        // SAFETY: all zeroes is a valid `siginfo_t`, and `waitid` writes only to it. WNOWAIT leaves the child to `wait`.
        let info = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let flags = libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT;
            let waited = libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags);
            assert_eq!(
                waited,
                0,
                "wait for the echo child: {}",
                std::io::Error::last_os_error()
            );
            info
        };
        assert_eq!(
            info.si_code,
            libc::CLD_STOPPED,
            "the echo child ended instead of stopping"
        );
    }

    pub fn kill_and_wait(&mut self) {
        self.child.kill().expect("kill the echo child");
        self.child.wait().expect("wait on echo child");
    }
}

#[cfg(windows)]
impl EchoChild {
    /// Terminate the child and return while its exit is under way but not complete: the process still exists as
    /// itself and is not signalled. A debugger attached to the child holds it there by not continuing its exit-process
    /// event.
    pub fn terminate_and_hold_exit(&mut self) -> ExitHold {
        let hold = ExitHold::attach(self.pid());
        if let Err(e) = self.child.kill() {
            // The hold's thread waits for an exit event, which only the child's exit sends: closing the control
            // socket ends the child, and so the thread, before the hold's drop joins it.
            self.writer = None;
            self.reader = None;
            drop(hold);
            panic!("terminate the echo child: {e}");
        }
        hold.exiting.recv().expect("the debugger saw the child's exit begin");
        hold
    }

    /// Whether the child's process object is signalled, i.e. its exit has completed.
    pub fn is_signalled(&self) -> bool {
        use std::os::windows::io::AsRawHandle as _;
        use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
        // SAFETY: the handle is the live child handle `self` owns; a zero timeout only polls.
        let waited =
            unsafe { windows::Win32::System::Threading::WaitForSingleObject(HANDLE(self.child.as_raw_handle()), 0) };
        waited == WAIT_OBJECT_0
    }
}

/// A debugger thread holding a terminated child before its exit completes; dropping it lets the exit finish.
#[cfg(windows)]
pub struct ExitHold {
    exiting: std::sync::mpsc::Receiver<()>,
    release: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl ExitHold {
    /// Attach as the debugger of `pid` and return once the attach is complete. The debug API delivers a process's
    /// events only to the thread that attached, so that thread pumps them for the life of the hold.
    fn attach(pid: u32) -> ExitHold {
        use std::sync::mpsc;
        use windows::Win32::Foundation::{CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED};
        use windows::Win32::System::Diagnostics::Debug::{
            ContinueDebugEvent, DebugActiveProcess, DebugActiveProcessStop, DebugSetProcessKillOnExit,
            WaitForDebugEvent, CREATE_PROCESS_DEBUG_EVENT, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT,
            EXIT_PROCESS_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
        };
        use windows::Win32::System::Threading::INFINITE;

        let (attached_tx, attached) = mpsc::channel();
        let (exiting_tx, exiting) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            // SAFETY: plain Win32 debug calls on a child of this process; every handle an event lends is closed.
            unsafe {
                DebugActiveProcess(pid).expect("attach as the echo child's debugger");
                // A test that panics mid-hold detaches its child instead of killing it.
                DebugSetProcessKillOnExit(false).expect("detach, not kill, if the debugger thread ends");
                let mut attached_tx = Some(attached_tx);
                loop {
                    let mut event = DEBUG_EVENT::default();
                    WaitForDebugEvent(&mut event, INFINITE).expect("wait for the echo child's debug event");
                    let mut status = DBG_CONTINUE;
                    match event.dwDebugEventCode {
                        CREATE_PROCESS_DEBUG_EVENT => {
                            let _ = CloseHandle(event.u.CreateProcessInfo.hFile);
                        }
                        LOAD_DLL_DEBUG_EVENT => {
                            let _ = CloseHandle(event.u.LoadDll.hFile);
                        }
                        // The first exception is the breakpoint an attach raises; it ends the attach.
                        EXCEPTION_DEBUG_EVENT => match attached_tx.take() {
                            Some(tx) => {
                                ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)
                                    .expect("continue the attach breakpoint");
                                tx.send(()).expect("announce the attach");
                                continue;
                            }
                            None => status = DBG_EXCEPTION_NOT_HANDLED,
                        },
                        EXIT_PROCESS_DEBUG_EVENT => {
                            exiting_tx.send(()).expect("announce the exit");
                            // A dropped sender also releases, so a panicking test does not leave the child held.
                            let _ = released.recv();
                            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)
                                .expect("continue the exit-process event");
                            let _ = DebugActiveProcessStop(pid);
                            return;
                        }
                        _ => {}
                    }
                    ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status).expect("continue a debug event");
                }
            }
        });
        attached.recv().expect("the debugger attached to the echo child");
        ExitHold {
            exiting,
            release: Some(release),
            thread: Some(thread),
        }
    }
}

#[cfg(windows)]
impl Drop for ExitHold {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(thread) = self.thread.take() {
            let joined = thread.join();
            if !std::thread::panicking() {
                joined.expect("the debugger thread ended cleanly");
            }
        }
    }
}

/// The child's process handle, for reading or changing its security.
#[cfg(windows)]
impl std::os::windows::io::AsRawHandle for EchoChild {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.child.as_raw_handle()
    }
}

impl Drop for EchoChild {
    fn drop(&mut self) {
        self.writer = None;
        self.reader = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
