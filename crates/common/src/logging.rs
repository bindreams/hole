// Shared logging initialization.
//
// Three pieces of machinery, all installed by `init()`:
//
// 1. **FD-level stdio safety net.** At startup, FD 1 (stdout) and FD 2 (stderr)
//    are redirected to OS pipes. A reader thread per pipe tees each captured
//    line to (a) a `tracing` event with target `hole::stdout_relay` /
//    `hole::stderr_relay` (which the file layer captures) and (b) the
//    *saved-original* handle (which preserves dev-terminal / CLI-script
//    visibility). Catches any third-party output that bypasses tracing —
//    Go runtime stderr from the ex-ray plugin, native libraries, the default panic
//    printer, etc.
//
// 2. **Multi-layer tracing subscriber.** A `Registry` with two `fmt::layer()`s:
//    a file layer that records everything (including the relay-target events,
//    that's the whole point) and a stderr layer pointed at the saved-original
//    handle that filters OUT relay-target events to prevent feedback loops.
//
// 3. **Custom panic hook.** Emits an ERROR-level event with backtrace under
//    target `hole::panic`, then chains the previous hook so the default printer
//    still runs in dev mode.
//
// Non-blocking writers split into two categories:
// - **Stderr + stdio-relay tees** keep `.lossy(true)` — a wedged terminal
//   (Ctrl+S, pipe consumer hung) MUST NOT block the bridge or the panic
//   hook.
// - **File appender** is `.lossy(false)` — the teardown burst MUST land
//   on disk for diagnostics. A wedged disk blocks every thread that logs,
//   with no limit, once the writer's default `buffered_lines_limit` is full;
//   the buffer only delays that.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use tracing_appender::non_blocking::{NonBlocking, NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::EnvFilter;
use util::dir::Dir;
use uuid::Uuid;

/// The kind of process that initializes logging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessKind {
    /// A one-shot `hole` command.
    Command,
    /// The privileged bridge.
    Bridge,
    /// The unprivileged GUI.
    Gui,
}

impl ProcessKind {
    pub const ALL: [ProcessKind; 3] = [ProcessKind::Command, ProcessKind::Bridge, ProcessKind::Gui];

    /// The name of the log file this kind of process writes.
    pub fn log_file(self) -> &'static str {
        match self {
            ProcessKind::Command => "gui-cli.log",
            ProcessKind::Bridge => "bridge.log",
            ProcessKind::Gui => "gui.log",
        }
    }

    /// The label of this kind's native-crash marker.
    fn label(self) -> &'static str {
        match self {
            ProcessKind::Command => "gui-cli",
            ProcessKind::Bridge => "bridge",
            ProcessKind::Gui => "gui",
        }
    }
}

// Draining the relays =================================================================================================
//
// The protocol is described in docs/contributing/architecture/logging.md.

/// The text that starts a drain marker line; the line is this and the request's nonce.
const DRAIN_MARKER: &str = "__hole_relay_flush__";

/// What one relay thread shares with whoever waits for it to catch up.
#[derive(Default)]
struct Drain {
    state: std::sync::Mutex<DrainState>,
}

#[derive(Default)]
struct DrainState {
    /// The relay thread has returned: nobody will be answered any more.
    ended: bool,
    /// The requests the thread has not yet answered, by nonce.
    waiting: Vec<(Uuid, std::sync::mpsc::SyncSender<()>)>,
}

impl Drain {
    fn lock(&self) -> std::sync::MutexGuard<'_, DrainState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Register a request. `None` when the relay thread has ended: there is nothing left to wait for. Otherwise
    /// the marker's nonce, random per request so that no other writer on the stream can guess it, and a receiver
    /// that returns once the thread answers or ends.
    fn request(&self) -> Option<(Uuid, std::sync::mpsc::Receiver<()>)> {
        let mut state = self.lock();
        if state.ended {
            return None;
        }
        let nonce = Uuid::new_v4();
        let (answer, answered) = std::sync::mpsc::sync_channel(1);
        state.waiting.push((nonce, answer));
        Some((nonce, answered))
    }

    fn cancel(&self, nonce: Uuid) {
        self.lock().waiting.retain(|(waiting, _)| *waiting != nonce);
    }

    /// Take the request with `nonce` out of the waiting list, if it is there.
    fn take(&self, nonce: Uuid) -> Option<std::sync::mpsc::SyncSender<()>> {
        let mut state = self.lock();
        let at = state.waiting.iter().position(|(waiting, _)| *waiting == nonce)?;
        Some(state.waiting.swap_remove(at).1)
    }

    /// The relay thread is over. Every waiting request's sender is dropped, which releases its receiver.
    fn end(&self) {
        let mut state = self.lock();
        state.ended = true;
        state.waiting.clear();
    }
}

/// One redirected stream: its relay thread, the guard of the lossy tee behind it, and the drain they share.
struct Relay {
    _thread: JoinHandle<()>,
    tee_guard: Option<WorkerGuard>,
    drain: std::sync::Arc<Drain>,
    stream: Stream,
    /// A second write end of the stream's pipe, for the markers: a marker does not depend on the process's standard
    /// handle. Hole does not replace a standard handle after the redirect.
    marker_writer: os_pipe::PipeWriter,
}

impl Relay {
    fn spawn(
        stream: Stream,
        read_end: os_pipe::PipeReader,
        marker_writer: os_pipe::PipeWriter,
        tee: NonBlocking,
        tee_guard: WorkerGuard,
    ) -> io::Result<Relay> {
        let drain = std::sync::Arc::new(Drain::default());
        let thread = std::thread::Builder::new().name(stream.thread_name().into()).spawn({
            let drain = std::sync::Arc::clone(&drain);
            move || {
                ON_RELAY_THREAD.with(|on| on.set(true));
                // A panic in a tracing writer must not skip `end`: a drain would wait for a thread that is gone.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    relay_loop(read_end, tee, stream, &drain);
                }));
                drain.end();
            }
        })?;
        Ok(Relay {
            _thread: thread,
            tee_guard: Some(tee_guard),
            drain,
            stream,
            marker_writer,
        })
    }

    /// Return once the relay thread has consumed everything this process wrote to the stream before the call, then
    /// write out the tee's queue: dropping its guard waits up to 100 ms to send the shutdown and up to 1000 ms for the
    /// tee's worker, and what is still queued then is lost, as is every later write to the tee.
    fn flush(&mut self) -> io::Result<()> {
        let drained = self.drain();
        // The tee's queue is written out whatever became of the marker.
        drop(self.tee_guard.take());
        drained
    }

    fn drain(&mut self) -> io::Result<()> {
        let Some((nonce, answered)) = self.drain.request() else {
            return Err(self.ended_error());
        };
        let marker = format!("{DRAIN_MARKER}{}\n", nonce.simple());
        // Under the stream's own lock, so the marker cannot land between the pieces of one `eprintln!`.
        let written = match self.stream {
            Stream::Stderr => {
                let _held = io::stderr().lock();
                self.marker_writer.write_all(marker.as_bytes())
            }
            Stream::Stdout => {
                let _held = io::stdout().lock();
                self.marker_writer.write_all(marker.as_bytes())
            }
        };
        if let Err(e) = written {
            self.drain.cancel(nonce);
            // The pipe is Hole's own, and its only reader is the relay thread: a broken pipe means that thread is gone,
            // not that the caller closed the stream.
            return Err(if e.kind() == io::ErrorKind::BrokenPipe {
                self.ended_error()
            } else {
                e
            });
        }
        // An answer, or the end of the relay thread (which drops the sender): either way the thread holds nothing that
        // was written before the marker.
        let _ = answered.recv();
        Ok(())
    }

    fn ended_error(&self) -> io::Error {
        let stream = self.stream.name();
        io::Error::other(format!(
            "the {stream} relay thread has ended; later output to {stream} was lost"
        ))
    }
}

// LogGuard ============================================================================================================

/// Guards for the non-blocking writers and the stdio relay reader threads.
///
/// Held for the process lifetime. Dropping it waits until the relay threads have handed everything the process wrote to
/// stdout and stderr to their tees and layers, with no limit, and then drops the guards of the non-blocking writers one
/// after another. Each waits up to 100 ms to send its shutdown and up to 1000 ms for its worker (`tracing-appender`'s
/// bounds); output a reader has not taken by then is lost. `process::exit` skips the drop, so a command that exits that
/// way must drop the guard first.
pub struct LogGuard {
    _file: WorkerGuard,
    _stderr: WorkerGuard,
    _relays: StdioRelayHandles,
    /// A writer onto the original stderr, for what the drain cannot deliver.
    report: NonBlocking,
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        let report = &mut self.report;
        // Every error is from the process's own pipes, whose only reader is a relay thread: it means output was lost,
        // and the caller has no other way to hear of it.
        self._relays.flush(|e| {
            let _ = writeln!(report, "hole: the output could not be fully delivered: {e}");
        });
    }
}

/// The relays of the redirected streams, and the guards of their lossy tees. A stream that is not redirected (the
/// debug switch) has none. Held inside `LogGuard`.
pub(crate) struct StdioRelayHandles {
    stderr: Option<Relay>,
    stdout: Option<Relay>,
}

impl StdioRelayHandles {
    /// Return once every byte written to stdout and stderr before the call has been consumed by its relay thread,
    /// emitted as a tracing event and written through the tee to the stream's original handle. Each error of a
    /// step is passed to `failed`; a failed step does not skip the next.
    ///
    /// Synchronous (a channel, not a runtime) so it works outside a tokio runtime.
    pub fn flush(&mut self, mut failed: impl FnMut(io::Error)) {
        // Rust's stdout holds a line that has no newline yet; it must reach the pipe ahead of the markers.
        let buffered = io::stdout().flush();
        let stderr = self.stderr.as_mut().map_or(Ok(()), |relay| relay.flush());
        let stdout = self.stdout.as_mut().map_or(Ok(()), |relay| relay.flush());
        let buffered = buffered.or_else(|e| {
            if buffer_flush_failure_is_loss(&e, self.stdout.is_some(), stdout.is_err()) {
                Err(e)
            } else {
                Ok(())
            }
        });
        for result in [buffered, stderr, stdout] {
            if let Err(e) = result {
                failed(e);
            }
        }
    }
}

/// Whether a failed flush of Rust's stdout buffer is a loss to report. Redirected, the buffer flushes into Hole's own
/// pipe and a broken pipe means the relay thread is gone, which the relay's own failed drain reports (`relay_failed`);
/// any other failure is a loss of its own. Not redirected (the debug switch), the stream is the caller's, and a closed
/// one is not a loss.
fn buffer_flush_failure_is_loss(error: &io::Error, redirected: bool, relay_failed: bool) -> bool {
    if redirected {
        !(relay_failed && error.kind() == io::ErrorKind::BrokenPipe)
    } else {
        error.kind() != io::ErrorKind::BrokenPipe
    }
}

/// Default log directory: `<state_dir>/hole/logs`.
///
/// Falls back to `<data_local_dir>/hole/logs` when `state_dir` is not available
/// (macOS and Windows don't define a distinct state dir).
pub fn default_log_dir() -> PathBuf {
    crate::paths::default_user_subdir("logs")
}

/// Read `HOLE_LOG_DIR` as an override directory; a blank value is treated as
/// unset. The one impure seam behind the log-dir resolvers.
pub fn hole_log_dir_env() -> Option<PathBuf> {
    nonblank_dir(std::env::var_os("HOLE_LOG_DIR"))
}

/// Drop a blank value so an empty `HOLE_LOG_DIR=` falls through to the next
/// resolution tier instead of resolving to a bare relative path.
fn nonblank_dir(raw: Option<std::ffi::OsString>) -> Option<PathBuf> {
    raw.filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Resolve the log directory: explicit `override_dir`, else `HOLE_LOG_DIR`,
/// else [`default_log_dir`].
pub fn resolve_log_dir(override_dir: Option<PathBuf>) -> PathBuf {
    resolve_log_dir_from(override_dir, hole_log_dir_env(), default_log_dir)
}

/// Pure resolution core: `override_dir`, else `env_dir`, else `fallback()`.
/// `fallback` is a closure so callers can supply something other than
/// [`default_log_dir`].
pub fn resolve_log_dir_from(
    override_dir: Option<PathBuf>,
    env_dir: Option<PathBuf>,
    fallback: impl FnOnce() -> PathBuf,
) -> PathBuf {
    override_dir.or(env_dir).unwrap_or_else(fallback)
}

// Per-sink directive resolution =======================================================================================

/// Split a comma-separated directive value: trim each piece, drop blanks.
pub fn split_directives(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Resolve `(file_directives, stderr_directives)` from the environment for the
/// native per-sink logging policy. `default` is the component's built-in file
/// directive (`hole=info` / `hole_bridge=info`); `component_file_env` is an
/// optional component-specific override var name (e.g. `HOLE_BRIDGE_LOG`).
///
/// File sink: component env, else `HOLE_LOG`, else `default`. Stderr sink:
/// `HOLE_LOG_STDERR` if set, else mirror the file sink — so with nothing set
/// both sinks match exactly (production parity).
pub fn resolve_sink_directives(default: &str, component_file_env: Option<&str>) -> (Vec<String>, Vec<String>) {
    let component_file = component_file_env.and_then(|name| std::env::var(name).ok());
    let hole_log = std::env::var("HOLE_LOG").ok();
    let hole_log_stderr = std::env::var("HOLE_LOG_STDERR").ok();
    resolve_sink_directives_from(
        default,
        component_file.as_deref(),
        hole_log.as_deref(),
        hole_log_stderr.as_deref(),
    )
}

/// Pure core of [`resolve_sink_directives`] — no env reads, table-testable.
fn resolve_sink_directives_from(
    default: &str,
    component_file: Option<&str>,
    hole_log: Option<&str>,
    hole_log_stderr: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let nonblank = |s: &str| (!s.trim().is_empty()).then(|| s.to_string());
    let file_raw = component_file
        .and_then(nonblank)
        .or_else(|| hole_log.and_then(nonblank))
        .unwrap_or_else(|| default.to_string());
    let mut file = split_directives(&file_raw);
    if file.is_empty() {
        file = split_directives(default);
    }
    let stderr = match hole_log_stderr.and_then(nonblank) {
        Some(raw) => {
            let s = split_directives(&raw);
            if s.is_empty() {
                file.clone()
            } else {
                s
            }
        }
        None => file.clone(),
    };
    (file, stderr)
}

// Stdio redirect ======================================================================================================

/// Which standard stream we're redirecting.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Stream {
    Stderr,
    Stdout,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Stream::Stderr => "stderr",
            Stream::Stdout => "stdout",
        }
    }

    fn thread_name(self) -> &'static str {
        match self {
            Stream::Stderr => "hole-stderr-relay",
            Stream::Stdout => "hole-stdout-relay",
        }
    }
}

/// Save the original handle for a stream into a `Box<dyn Write + Send>`. On
/// Windows in service mode `STD_*_HANDLE` is null/invalid; on those returns
/// `io::sink()` so the caller can safely write into it. The two return values
/// are independent writers (used as the relay tee target and the stderr layer
/// writer respectively) — for real handles they are `try_clone`'d, for sinks
/// they are two independent sinks.
fn save_original_pair(stream: Stream) -> (Box<dyn Write + Send>, Box<dyn Write + Send>) {
    let dup = match stream {
        Stream::Stderr => os_pipe::dup_stderr(),
        Stream::Stdout => os_pipe::dup_stdout(),
    };
    let Ok(writer) = dup else {
        tracing::debug!(target: "hole::logging", "saved-original {stream:?} dup failed, using sink fallback");
        return (Box::new(io::sink()), Box::new(io::sink()));
    };
    // Windows: `try_clone_to_owned` on a null STD_*_HANDLE (typical for a
    // service with no console) returns `Ok(OwnedHandle::from_raw_handle(null))`.
    // Writing to such a handle silently fails. Detect and substitute sinks.
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let raw = writer.as_raw_handle();
        if raw.is_null() || raw as isize == -1 {
            tracing::debug!(target: "hole::logging", "saved-original {stream:?} handle is null/invalid, using sink fallback");
            return (Box::new(io::sink()), Box::new(io::sink()));
        }
    }
    let Ok(clone) = writer.try_clone() else {
        tracing::debug!(target: "hole::logging", "saved-original {stream:?} try_clone failed, using sink fallback for layer writer");
        return (Box::new(writer), Box::new(io::sink()));
    };
    (Box::new(writer), Box::new(clone))
}

/// Redirect a single stdio stream to a pipe and spawn a reader thread that
/// tees each line to (a) a tracing event and (b) the saved-original handle.
/// Returns the relay and the second saved-original copy intended for the
/// tracing stderr layer (caller can drop it for stdout where there's no layer).
fn redirect_one(stream: Stream) -> io::Result<(Relay, Box<dyn Write + Send>)> {
    // Save the original BEFORE the redirect — once dup2/SetStdHandle runs,
    // io::stdout/stderr point at the pipe.
    let (tee_target, layer_writer) = save_original_pair(stream);
    Ok((redirect_one_with(stream, tee_target)?, layer_writer))
}

/// [`redirect_one`] for a caller-chosen tee target.
fn redirect_one_with(stream: Stream, tee_target: Box<dyn Write + Send>) -> io::Result<Relay> {
    // Wrap the tee writer in a lossy non-blocking writer so a slow downstream
    // consumer of the saved-original cannot back up the relay reader thread.
    let (tee, tee_guard) = NonBlockingBuilder::default()
        .lossy(true)
        .finish(util::redact::RedactingWriter::new(tee_target));

    let (read_end, write_end) = os_pipe::pipe()?;

    redirect_fd(stream, &write_end)?;
    // After redirect_fd, the standard stream points at its own copy of the pipe
    // write end (`dup2` on Unix, a duplicated handle on Windows); the relay
    // keeps `write_end` itself for its drain markers.
    Relay::spawn(stream, read_end, write_end, tee, tee_guard)
}

#[cfg(unix)]
fn redirect_fd(stream: Stream, write_end: &os_pipe::PipeWriter) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let target_fd = match stream {
        Stream::Stderr => libc::STDERR_FILENO,
        Stream::Stdout => libc::STDOUT_FILENO,
    };
    let r = unsafe { libc::dup2(write_end.as_raw_fd(), target_fd) };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn redirect_fd(stream: Stream, write_end: &os_pipe::PipeWriter) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE};
    use windows::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    use windows::Win32::System::Threading::GetCurrentProcess;

    let std_handle = match stream {
        Stream::Stderr => STD_ERROR_HANDLE,
        Stream::Stdout => STD_OUTPUT_HANDLE,
    };
    let h = HANDLE(write_end.as_raw_handle() as _);

    // Duplicate the write end so the standard handle is its own, inheritable
    // handle (a PipeWriter's is not), which a subprocess inherits as its stdio.
    let mut dup = HANDLE::default();
    let proc = unsafe { GetCurrentProcess() };
    unsafe {
        DuplicateHandle(proc, h, proc, &mut dup, 0, true, DUPLICATE_SAME_ACCESS)?;
    }

    unsafe { SetStdHandle(std_handle, dup)? };
    // `dup` is never closed explicitly; it is reclaimed at process exit.
    Ok(())
}

/// Reader loop: read raw bytes line-by-line from the pipe, tee them to the
/// saved-original handle, and emit a tracing event for each non-empty line.
/// A drain marker (see `Relay::flush`) is answered after the text before it is
/// handled, and is not teed or emitted.
///
/// Tracing's `event!` macro takes a literal target string, so we dispatch on
/// the `Stream` enum to one of the two known emit_* helpers.
fn relay_loop(reader: os_pipe::PipeReader, mut tee: NonBlocking, stream: Stream, drain: &Drain) {
    use std::io::{BufRead, BufReader};
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                // A line that was still open when the marker was written carries the marker at its end.
                let (output, answer) = match find_drain_marker(&buf, drain) {
                    Some((at, answer)) => (&buf[..at], Some(answer)),
                    None => (&buf[..], None),
                };
                if !output.is_empty() {
                    // Tee raw bytes to the saved-original first so script-visible
                    // output ordering is preserved.
                    let _ = tee.write_all(output);
                    let _ = tee.flush();
                    // Emit a tracing event with the trimmed text for the file log.
                    let line = String::from_utf8_lossy(output);
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if !trimmed.is_empty() {
                        match stream {
                            Stream::Stderr => emit_stderr_relay(trimmed),
                            Stream::Stdout => emit_stdout_relay(trimmed),
                        }
                    }
                }
                if let Some(answer) = answer {
                    let _ = answer.send(());
                }
            }
            Err(_) => break,
        }
    }
}

/// Where in `line` a drain marker that `drain` is waiting for starts, and the sender to answer it with. Text that
/// looks like a marker but is not a waiting request's stays ordinary output.
fn find_drain_marker(line: &[u8], drain: &Drain) -> Option<(usize, std::sync::mpsc::SyncSender<()>)> {
    let marker = DRAIN_MARKER.as_bytes();
    // The marker is written last, so it is the last one on the line; an earlier one is the process's own text.
    let at = line.windows(marker.len()).rposition(|window| window == marker)?;
    let nonce = std::str::from_utf8(&line[at + marker.len()..])
        .ok()?
        .trim_end_matches(['\r', '\n']);
    Some((at, drain.take(Uuid::try_parse(nonce).ok()?)?))
}

fn emit_stderr_relay(msg: &str) {
    tracing::event!(target: "hole::stderr_relay", tracing::Level::INFO, "{}", msg);
}

fn emit_stdout_relay(msg: &str) {
    tracing::event!(target: "hole::stdout_relay", tracing::Level::INFO, "{}", msg);
}

/// Set up the FD-level redirect for both stderr and stdout. Returns the relay
/// thread handles + the saved-original-stderr writer for the tracing stderr
/// layer. The saved-original-stdout writer is dropped (no stdout tracing
/// layer) — the relay's tee already preserves CLI script visibility.
fn redirect_stdio_to_tracing() -> io::Result<(StdioRelayHandles, Box<dyn Write + Send>)> {
    let (stderr, stderr_layer_writer) = redirect_one(Stream::Stderr)?;
    let (stdout, _stdout_layer_writer) = redirect_one(Stream::Stdout)?;
    let relays = StdioRelayHandles {
        stderr: Some(stderr),
        stdout: Some(stdout),
    };
    Ok((relays, stderr_layer_writer))
}

/// Test-only re-export of `redirect_stdio_to_tracing` so child-side test
/// scenarios can drive the redirect without going through `init()`.
#[cfg(test)]
pub(crate) fn redirect_stdio_to_tracing_for_tests() -> io::Result<(StdioRelayHandles, Box<dyn Write + Send>)> {
    redirect_stdio_to_tracing()
}

/// Test-only variant that lets the caller supply explicit tee target writers
/// for stderr and stdout, instead of using `os_pipe::dup_stderr/stdout`. Used
/// by the `redirect_tee` scenario to verify the tee path receives bytes.
#[cfg(test)]
pub(crate) fn redirect_stdio_to_tracing_with_writers_for_tests(
    stderr_tee: Box<dyn Write + Send>,
    stdout_tee: Box<dyn Write + Send>,
) -> io::Result<StdioRelayHandles> {
    Ok(StdioRelayHandles {
        stderr: Some(redirect_one_with(Stream::Stderr, stderr_tee)?),
        stdout: Some(redirect_one_with(Stream::Stdout, stdout_tee)?),
    })
}

// Test-only escape hatch ==============================================================================================

/// Only in `debug_assertions` builds, honor `HOLE_LOGGING_DISABLE_REDIRECT`.
/// Release builds always perform the FD redirect — the env var is a no-op.
#[cfg(debug_assertions)]
fn disable_redirect_for_tests() -> bool {
    std::env::var_os("HOLE_LOGGING_DISABLE_REDIRECT").is_some()
}

#[cfg(not(debug_assertions))]
fn disable_redirect_for_tests() -> bool {
    false
}

// Panic hook ==========================================================================================================

/// Has `install_panic_hook` already run in this process? Panic hook
/// installation is one-shot: the hook captures `prev = take_hook()` at
/// install time. If `init()` is called twice (as can happen in tests that
/// share a process), the second install would chain our OWN hook, creating
/// an N-level chain whose depth grows with every `init()` call and that
/// leaks across tests. Use this flag to skip subsequent installs.
static PANIC_HOOK_INSTALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

// Set on the stdio relay threads. The previous hook (the default printer) writes to stderr, which on a relay thread is
// the pipe that thread alone reads: a panic text longer than the pipe holds would make the thread wait for itself, and
// the drain at exit with it. The panic hook therefore does not chain on such a thread. Its own record goes through the
// layers, which write the original stderr and the file. If the writer or formatter that ended the thread panics on that
// record too, that is a panic inside the hook, and std aborts the process.
std::thread_local! {
    static ON_RELAY_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// Per-thread re-entry guard for the panic hook. If `tracing::error!` inside
// the hook itself panics (e.g. a writer panics or a format impl misbehaves),
// the global panic dispatcher calls our hook again. Without this guard we'd
// recurse until the thread's stack overflows. When re-entry is detected we
// fall through to the previous hook only, skipping the tracing emit.
std::thread_local! {
    static PANIC_HOOK_ENTERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only variant that ignores the idempotency guard. Tests that
/// exercise the panic hook want to install it fresh each run so their
/// save/restore pattern works — the production idempotency rule that "only
/// the first init() in a process installs the hook" would cause the second
/// test to see the first test's hook instead of its own chain.
#[cfg(test)]
pub(crate) fn install_panic_hook_for_tests() {
    install_panic_hook_inner();
}

/// Install the tracing-emitting panic hook (chains before stdlib default).
/// Idempotent — subsequent calls in the same process are no-ops.
///
/// Called from production `init_dual` and from
/// `hole-test-observability`'s ctor; safe to invoke from both because
/// the `PANIC_HOOK_INSTALLED` AtomicBool ensures only one hook is
/// chained per process.
pub fn install_panic_hook() {
    if PANIC_HOOK_INSTALLED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    install_panic_hook_inner();
}

fn install_panic_hook_inner() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Re-entry guard. If the tracing emit itself panics, skip the emit
        // and fall through to the previous hook directly.
        let reentered = PANIC_HOOK_ENTERED.with(|c| c.replace(true));
        let chain = !ON_RELAY_THREAD.with(|on| on.get());
        if reentered {
            if chain {
                prev(info);
            }
            return;
        }
        let backtrace = std::backtrace::Backtrace::force_capture();
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".into());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic payload>");
        tracing::error!(
            target: "hole::panic",
            location = %location,
            backtrace = %backtrace,
            "panic: {}",
            payload,
        );
        PANIC_HOOK_ENTERED.with(|c| c.set(false));
        if chain {
            prev(info);
        }
    }));
}

// init ================================================================================================================

/// Size threshold at which the active log file is rotated. The on-disk layout is `<name>` (current) +
/// `<name>.1` (previous).
const MAX_LOG_BYTES: usize = 10 * 1024 * 1024;

/// Build one `EnvFilter` from a directive slice: global default `info`,
/// `RUST_LOG` via `from_env_lossy`, the slice on top, then the
/// `hole::logging=debug` pin. Built per sink because `EnvFilter` is not Clone.
fn build_filter(directives: &[String]) -> EnvFilter {
    let mut f = EnvFilter::builder()
        .with_default_directive("info".parse().expect("valid directive"))
        .from_env_lossy();
    for d in directives {
        f = f.add_directive(d.parse().expect("valid tracing directive"));
    }
    f.add_directive("hole::logging=debug".parse().expect("valid directive"))
}

/// Compose the two filtered fmt layers over a registry. Generic over the
/// writers so unit tests can supply capturing buffers and the production
/// caller supplies non-blocking writers. The stderr layer additionally drops
/// the relay-target events; the file layer keeps them.
fn compose_subscriber<FW, SW>(
    file_writer: FW,
    stderr_writer: SW,
    file_directives: &[String],
    stderr_directives: &[String],
) -> impl tracing::Subscriber + Send + Sync
where
    FW: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
    SW: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Layer as _;

    let no_relay = tracing_subscriber::filter::filter_fn(|m| {
        !m.target().starts_with("hole::stderr_relay") && !m.target().starts_with("hole::stdout_relay")
    });

    let file_layer = tracing_subscriber::fmt::layer()
        .with_writer(file_writer)
        .with_ansi(false)
        .event_format(yaml_format::YamlFormat)
        .with_filter(build_filter(file_directives));

    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(stderr_writer)
        .with_ansi(true)
        .event_format(yaml_format::YamlFormat)
        .with_filter(no_relay)
        .with_filter(build_filter(stderr_directives));

    tracing_subscriber::registry().with(file_layer).with(stderr_layer)
}

/// The directory to log in.
pub enum LogDir<'a> {
    /// It is made if it is missing.
    Path(&'a Path),
    /// One that was judged when it was opened.
    Open(Dir),
}

/// Initialize logging with one caller-supplied filter directive (both sinks).
///
/// A wrapper over [`init_multi`] for a caller with one directive. Creates
/// `log_dir` if it doesn't exist; returns a guard that must be held for the
/// process lifetime to ensure logs are flushed and the relay reader threads
/// stay alive.
pub fn init(
    log_dir: LogDir<'_>,
    kind: ProcessKind,
    log_filename: &str,
    default_directive: &str,
    owner: Option<(u32, u32)>,
) -> LogGuard {
    init_multi(log_dir, kind, log_filename, [default_directive], owner)
}

/// Initialize logging with one or more caller-supplied filter directives
/// (both sinks).
///
/// Each directive is parsed and added to the env filter via
/// `EnvFilter::add_directive`, in the order given. Later directives override
/// earlier ones at equal specificity per `tracing-subscriber`'s rules.
///
/// Use this rather than [`init`] when the caller wants to honor a
/// comma-separated env var like
/// `HOLE_BRIDGE_LOG=hole_bridge=debug,shadowsocks_service=trace` —
/// `init` accepts only one directive, and silently dropping the rest hides
/// production diagnostics.
pub fn init_multi<I>(
    log_dir: LogDir<'_>,
    kind: ProcessKind,
    log_filename: &str,
    directives: I,
    owner: Option<(u32, u32)>,
) -> LogGuard
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let v: Vec<String> = directives.into_iter().map(|d| d.as_ref().to_string()).collect();
    init_dual(log_dir, kind, log_filename, &v, &v, owner)
}

/// Initialize logging with independent file-sink and stderr-sink directives —
/// the native per-sink path. The file sink can run at TRACE while stderr stays
/// at INFO. Creates `log_dir`; returns a guard that must be held for the
/// process lifetime to ensure logs are flushed and the relay reader threads
/// stay alive.
///
/// The global default of `info` is set per sink (third-party crates emit
/// useful startup/warning diagnostics without per-crate directives); `RUST_LOG`
/// is layered next; the sink's directives are layered on top; finally
/// `hole::logging=debug` is pinned so the logging subsystem itself emits
/// lifecycle events.
///
/// `kind` labels the native-crash marker. `owner` is the `(uid, gid)` each log
/// file and each directory made here is given to; `None` (the unprivileged GUI)
/// leaves ownership alone.
pub fn init_dual(
    log_dir: LogDir<'_>,
    kind: ProcessKind,
    log_filename: &str,
    file_directives: &[String],
    stderr_directives: &[String],
    owner: Option<(u32, u32)>,
) -> LogGuard {
    // The log directory sits in the user's profile when the bridge runs elevated on their behalf, so it is
    // opened once without following a symlink and every step below is by a name inside that handle. One it makes
    // is the owner's; one that was there keeps the owner it has.
    let opened = match log_dir {
        LogDir::Path(path) => Dir::open(path, true, owner),
        LogDir::Open(dir) => Ok(dir),
    };
    let (dir, marker_dir) = match opened.and_then(|dir| Ok((dir.try_clone()?, dir))) {
        Ok((marker_dir, dir)) => {
            cleanup_legacy_daily_logs(&dir, log_filename);
            (Some(dir), Some(marker_dir))
        }
        Err(e) => {
            // No subscriber and no redirect yet: the real stderr. The error carries no path.
            let _ = writeln!(
                io::stderr(),
                "hole: the log file is disabled, its directory was not opened: {e}"
            );
            (None, None)
        }
    };

    // Order matters: redirect BEFORE constructing the non-blocking stderr
    // writer so the writer targets the saved-original handle, not the pipe.
    // `HOLE_LOGGING_DISABLE_REDIRECT` is honored only in dev/test builds; in
    // release the FD safety net is non-negotiable (the env var is a no-op).
    let (relays, original_stderr) = if disable_redirect_for_tests() {
        (
            StdioRelayHandles {
                stderr: None,
                stdout: None,
            },
            Box::new(io::stderr()) as Box<dyn Write + Send>,
        )
    } else {
        redirect_stdio_to_tracing().expect("stdio redirect failed")
    };

    // Each rotation hands the fresh root-owned active file back to the real user
    // (`owner`; `None` leaves it alone).
    let owned: Box<dyn Write + Send> = match dir {
        Some(dir) => Box::new(DirRotate::new(dir, log_filename.as_ref(), MAX_LOG_BYTES, owner)),
        None => Box::new(io::sink()),
    };
    // The redaction wrap sits under the appender, so every formatted event
    // passes through it whoever authored it — a Hole site, a dependency at
    // the default global `info`, an OS command's argv, or a relayed plugin
    // line. This is the writer that is a log file; wrapping it is what closes
    // the leak, and it is the only redaction between any crate's `info!` and
    // the file.
    //
    // The FILE appender is `lossy(false)`: the proxy-stop teardown burst
    // (the route guards' drops: route commands, state-file clear) must
    // never be silently truncated, or `bridge.log`
    // loses the diagnostic for a teardown that broke the user's network.
    // Trade-off: a wedged disk (full filesystem, OneDrive sync stall, AV scan)
    // blocks every thread that logs, with no limit, once the writer's default
    // `buffered_lines_limit` is full.
    let (file_nb, file_guard) = NonBlockingBuilder::default()
        .lossy(false)
        .finish(util::redact::RedactingWriter::new(owned));
    // The STDERR non-blocking writer keeps `lossy(true)`: a wedged terminal
    // (Ctrl+S on a console session) MUST NOT block the bridge.
    let (stderr_nb, stderr_guard) = NonBlockingBuilder::default()
        .lossy(true)
        .finish(util::redact::RedactingWriter::new(original_stderr));
    let report = stderr_nb.clone();

    use tracing_subscriber::util::SubscriberInitExt;
    // Sanctioned by clippy.toml `disallowed_methods`: the ONE
    // production `try_init` workspace-wide. Tests use `register!()`.
    #[allow(clippy::disallowed_methods)]
    if let Err(e) = compose_subscriber(file_nb, stderr_nb, file_directives, stderr_directives).try_init() {
        // Subscriber not yet active; write directly to FD 2. Goes through the
        // redirect → relay → file layer once installed elsewhere.
        let _ = writeln!(io::stderr(), "hole: tracing subscriber init failed: {e}");
    }

    install_panic_hook();

    // Native-crash observability. Installed AFTER the
    // panic hook (disjoint paths: panics unwind into the hook with the heap
    // intact; native faults are caught here). Idempotent + best-effort;
    // never panics. `kind` labels the marker; `log_dir` is user-readable
    // even for the elevated bridge.
    //
    // The crash marker is written by the signal handler at crash time
    // (signal-safe context — no chown). It is transient, lives in the
    // user-owned log dir, and is swept on next start, so it is left
    // root-owned on purpose rather than chowned from an unsafe context.
    tombstone::attach_in(kind.label(), marker_dir);

    LogGuard {
        _file: file_guard,
        _stderr: stderr_guard,
        _relays: relays,
        report,
    }
}

// Legacy cleanup ======================================================================================================

/// Remove legacy `<log_filename>.YYYY-MM-DD` files left behind by the prior
/// `tracing_appender::rolling::daily` scheme.
///
/// Silent best-effort: never panics, never returns an error, ignores anything
/// it can't delete (permission denied, file vanished between the listing
/// and the removal, entry is a directory, etc.). Idempotent —
/// safe to call on every `init()`.
///
/// Runs before the tracing subscriber is installed, so it MUST NOT use any
/// `tracing::*` macros.
///
/// Non-recursive: scans only `dir` itself. The old daily scheme wrote
/// dated files flat next to `<log_filename>`, so recursion is unnecessary.
///
/// Scope: one call cleans dated files for a single stem. Callers with
/// multiple streams in the same directory must call this once per stem.
/// In practice each `init()` caller owns exactly one stem.
///
/// Non-UTF-8 filenames are skipped (the old scheme produced pure-ASCII names).
fn cleanup_legacy_daily_logs(dir: &Dir, log_filename: &str) {
    let Ok(names) = dir.reader().and_then(|reader| reader.names()) else {
        return;
    };
    for name in names {
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if is_legacy_daily_suffix(name_str, log_filename) {
            let _ = dir.unlink(&name);
        }
    }
}

/// True if `candidate` is exactly `<stem>.YYYY-MM-DD` (ten trailing chars:
/// four digits, dash, two digits, dash, two digits). Deliberately avoids a
/// regex dependency; the shape is fixed so a manual check is clearer.
///
/// Accepted tradeoff: does not validate the calendar (e.g. `9999-99-99`
/// passes). A legitimate file with that exact shape and a matching stem
/// does not exist in practice.
fn is_legacy_daily_suffix(candidate: &str, stem: &str) -> bool {
    let Some(rest) = candidate.strip_prefix(stem) else {
        return false;
    };
    let Some(suffix) = rest.strip_prefix('.') else {
        return false;
    };
    if suffix.len() != 10 {
        return false;
    }
    let b = suffix.as_bytes();
    b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'-'
        && b[5].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7] == b'-'
        && b[8].is_ascii_digit()
        && b[9].is_ascii_digit()
}

pub mod dir_rotate;

/// Arming the redaction registry from a server entry.
pub mod redact_arm;
use dir_rotate::DirRotate;

pub(crate) mod yaml_format;

#[cfg(test)]
pub(crate) mod logging_tests;

#[cfg(test)]
pub(crate) mod logging_test_helpers;
