//! Dist-directory-backed e2e test harness for the bridge.
//!
//! Spawns a real `hole bridge run` subprocess from a staged dist directory
//! (`target/<profile>/dist/bin/`) and exposes a small IPC client that can
//! send [`BridgeRequest`]s to it. Each test gets its own socket path and
//! state directory so parallel tests don't collide.
//!
//! ## Why a subprocess instead of in-process `ProxyManager`
//!
//! The production bridge resolves its plugin binary by looking next to
//! `current_exe()`. Under `cargo test` the test binary lives at
//! `target/<profile>/deps/hole_bridge-<hash>.exe`, which does not have
//! `ex-ray` as a sibling. The dist directory IS the production
//! layout, so spawning from it exercises the real plugin resolution path
//! without any test-only seams in production code.
//!
//! ## Lifetime
//!
//! Each `DistHarness` owns:
//! - an ephemeral socket path under `std::env::temp_dir()`
//! - a per-test state-dir tempdir
//! - a spawned bridge child process
//! - a pre-connected HTTP/1.1 client ready to send `BridgeRequest`s
//!
//! The child is owned from the moment it is spawned: a failed
//! [`DistHarness::spawn`] ends it, and so does drop, after a
//! `BridgeRequest::Stop`. On Windows it also ends when the test process is
//! killed.

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use crate::socket::LocalStream;
use bytes::Bytes;
use cosca::{Child, Command, Stdio};
use hole_common::protocol::{
    BridgeRequest, BridgeResponse, DiagnosticsResponse, ErrorResponse, LockdownRequest, MetricsResponse,
    StatusResponse, TestServerRequest, TestServerResponse, UnblockRequest, UpdateApplyRequest, ROUTE_CANCEL,
    ROUTE_DIAGNOSTICS, ROUTE_LOCKDOWN, ROUTE_METRICS, ROUTE_REFRESH_ACCESS, ROUTE_RELOAD, ROUTE_SETTINGS, ROUTE_START,
    ROUTE_STATUS, ROUTE_STOP, ROUTE_TEST_SERVER, ROUTE_UNBLOCK, ROUTE_UPDATE_APPLY,
};
use hole_common::settings::SettingsView;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::io::Write;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::{TempDir, TempPath};

const MAX_RESPONSE_SIZE: usize = 1024 * 1024;

/// Max spawn attempts when Windows Defender / macOS exec-busy holds the
/// freshly-built `hole.exe`. Retries back off exponentially from
/// [`SPAWN_BACKOFF`]. The cap assumes the total backoff outlasts a Defender
/// scan's hold on the handle; no measurement of that is recorded, and the cap
/// itself is open: bindreams/hole#1298.
const MAX_SPAWN_ATTEMPTS: NonZeroU32 = NonZeroU32::new(3).expect("literal");
const SPAWN_BACKOFF: Duration = Duration::from_millis(500);

/// Error returned by [`DistHarness`] operations. Test-only, panic-friendly
/// (every error branch in a test just calls `.expect()` or `.unwrap()`).
#[derive(Debug)]
pub(crate) struct HarnessError(pub String);

impl std::fmt::Display for HarnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for HarnessError {}

// Individual From impls for the error types we actually wrap. A blanket
// `From<E: Display>` impl would conflict with `impl From<T> for T` from
// core.
impl From<std::io::Error> for HarnessError {
    fn from(e: std::io::Error) -> Self {
        HarnessError(e.to_string())
    }
}
impl From<serde_json::Error> for HarnessError {
    fn from(e: serde_json::Error) -> Self {
        HarnessError(e.to_string())
    }
}
impl From<http::Error> for HarnessError {
    fn from(e: http::Error) -> Self {
        HarnessError(e.to_string())
    }
}
impl From<hyper::Error> for HarnessError {
    fn from(e: hyper::Error) -> Self {
        HarnessError(e.to_string())
    }
}
impl From<cosca::error::Error> for HarnessError {
    fn from(e: cosca::error::Error) -> Self {
        HarnessError(e.to_string())
    }
}

/// A command that runs `program`.
pub(crate) fn command_for(program: &Path) -> Command {
    let mut command = Command::new();
    command.executable(program).arg(program);
    command
}

/// [`command_for`], through a shell that runs `ulimit <limit>` and then `exec`s `program`.
#[cfg(target_os = "macos")]
pub(crate) fn command_under_ulimit(limit: &str, program: &Path) -> Command {
    let mut command = command_for(Path::new("/bin/sh"));
    command
        .arg("-c")
        .arg(format!("ulimit {limit} && exec \"$0\" \"$@\""))
        .arg(program);
    command
}

/// Where one bridge keeps its files. The bridge makes the two folders unless the test did.
pub(crate) struct BridgeFiles {
    /// Ephemeral per-test socket path. The file goes when this is dropped, also after a failed start.
    pub socket_path: TempPath,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    /// Holds both.
    _folders: TempDir,
}

impl BridgeFiles {
    pub(crate) fn new() -> Result<Self, HarnessError> {
        let folders = new_tempdir()?;
        Ok(Self {
            socket_path: TempPath::try_from_path(DistHarness::mint_socket_path())?,
            state_dir: folders.path().join("state"),
            log_dir: folders.path().join("logs"),
            _folders: folders,
        })
    }

    /// Makes `command`, which runs `hole`, run a bridge with these files.
    fn run_bridge(&self, command: &mut Command) -> Result<(), HarnessError> {
        command
            .arg("bridge")
            .arg("run")
            .arg("--socket-path")
            .arg(self.socket_path.as_os_str())
            .arg("--state-dir")
            .arg(&self.state_dir)
            .arg("--log-dir")
            .arg(&self.log_dir)
            // Force debug logs in the bridge subprocess so e2e diagnostics
            // (proxy startup transitions, in-bridge SOCKS5 self-test) are
            // visible in the test's captured stderr. Deliberately do NOT
            // also set RUST_LOG: `from_env_lossy()` would pick it up at
            // equal specificity to our `add_directive` and the winner is
            // tracing-subscriber version-dependent.
            //
            // `shadowsocks_service=debug` puts ss-local's per-connection lines
            // (CONNECT target, tunnel established, relay errors) in `bridge.log`,
            // which the panic hook dumps. Not `trace`: it renders the config,
            // password included.
            //
            // `tun_engine::engine::driver=debug` puts a flow's endpoint error (a bypass dial that failed, with its
            // `io::Error`) in `bridge.log`.
            //
            // `hole_bridge::diagnostics::etw=info`: at debug, ETW's unknown-event lines (measured on a Windows CI
            // runner at about 1.3 MB/s) rotate the 10 MB `bridge.log` every few seconds, and only one rotated file is
            // kept, so a line logged a minute before a test reads the log is gone.
            .env(
                "HOLE_BRIDGE_LOG",
                "hole_bridge=debug,hole_bridge::diagnostics::etw=info,shadowsocks_service=debug,\
                 tun_engine::engine::driver=debug",
            )
            .env("HOLE_BRIDGE_SELF_TEST", "1");
        command.stdin(Stdio::null())?;
        Ok(())
    }
}

/// The staged `hole`.
pub(crate) fn hole_in(dist_bin_dir: &Path) -> Result<PathBuf, HarnessError> {
    let hole_exe = dist_bin_dir.join(format!("hole{}", std::env::consts::EXE_SUFFIX));
    if !hole_exe.is_file() {
        return Err(HarnessError(format!("hole binary missing from dist dir: {hole_exe:?}")));
    }
    // A truncated binary spawns as an empty script on macOS and exits 0, which surfaces as
    // "bridge exited before binding socket" with no hint of the cause.
    if std::fs::metadata(&hole_exe)?.len() == 0 {
        return Err(HarnessError(format!(
            "hole binary in dist dir is empty (truncated by a concurrent stager or build?): {hole_exe:?}"
        )));
    }
    Ok(hole_exe)
}

/// A running `hole bridge run` subprocess + a connected IPC client.
///
/// See the module-level doc for lifetime and shutdown semantics.
pub(crate) struct DistHarness {
    pub files: BridgeFiles,
    hole_exe: PathBuf,
    /// `None` inside `Drop`, and after a failed [`Self::restart`].
    child: Option<Child>,
    client: BridgeIpcClient,
    /// RAII handle keeping this harness's `BridgeChildLogSource`
    /// registered with the workspace panic-dump dispatcher.
    ///
    /// `Option` so `Drop` can unregister it before shutting the bridge
    /// down: a panic during shutdown must not dump a bridge that is
    /// mid-death.
    _panic_dump_guard: Option<hole_test_observability::panic_dump::PanicDumpGuard>,
}

/// What a harness holds of one bridge process.
struct StartedBridge {
    child: Child,
    client: BridgeIpcClient,
    panic_dump_guard: hole_test_observability::panic_dump::PanicDumpGuard,
}

impl DistHarness {
    /// Stage nothing and spawn a fresh bridge subprocess pointing at a
    /// per-test socket + state dir. `dist_bin_dir` must already contain
    /// `hole[.exe]` and its sibling runtime files — callers get this
    /// from the process-scoped `dist_dir` skuld fixture.
    ///
    /// Blocks until the bridge's IPC socket is connectable (or the
    /// spawn-ready budget expires).
    pub(crate) async fn spawn(dist_bin_dir: &Path) -> Result<Self, HarnessError> {
        Self::spawn_with(dist_bin_dir, command_for).await
    }

    /// [`Self::spawn`], with the bridge's command begun by `command`, which is handed the path of `hole`.
    pub(crate) async fn spawn_with(
        dist_bin_dir: &Path,
        command: impl FnOnce(&Path) -> Command,
    ) -> Result<Self, HarnessError> {
        Self::spawn_over(dist_bin_dir, BridgeFiles::new()?, command, |_| Ok(())).await
    }

    /// [`Self::spawn_with`], over `files`, with the bridge's command finished by `finish`.
    pub(crate) async fn spawn_over(
        dist_bin_dir: &Path,
        files: BridgeFiles,
        command: impl FnOnce(&Path) -> Command,
        finish: impl FnOnce(&mut Command) -> Result<(), HarnessError>,
    ) -> Result<Self, HarnessError> {
        // Note: the workspace panic-dump dispatcher is installed pre-main
        // by `hole_test_observability::install` (via the `register!`
        // macro's `ctor::declarative::ctor!` block), so it is already
        // active before any fallible work here.

        let hole_exe = hole_in(dist_bin_dir)?;
        let bridge = Self::start_bridge(&hole_exe, command, finish, &files).await?;
        Ok(Self {
            files,
            hole_exe,
            child: Some(bridge.child),
            client: bridge.client,
            _panic_dump_guard: Some(bridge.panic_dump_guard),
        })
    }

    /// Ends the bridge as a crash would, and starts another over the same socket path, state and log folders. Not for a
    /// bridge with a session: nothing puts back its routes or reaps its plugins.
    pub(crate) async fn restart(&mut self) -> Result<(), HarnessError> {
        let old = self.child.take().expect("the child lives until Drop");
        old.kill()?;
        old.wait()?;
        drop(old);
        let bridge = Self::start_bridge(&self.hole_exe, command_for, |_| Ok(()), &self.files).await?;
        self.child = Some(bridge.child);
        self.client = bridge.client;
        self._panic_dump_guard = Some(bridge.panic_dump_guard);
        Ok(())
    }

    /// Starts the bridge process and waits for nothing.
    pub(crate) async fn spawn_child(
        hole_exe: &Path,
        command: impl FnOnce(&Path) -> Command,
        finish: impl FnOnce(&mut Command) -> Result<(), HarnessError>,
        files: &BridgeFiles,
    ) -> Result<Child, HarnessError> {
        let mut cmd = command(hole_exe);
        files.run_bridge(&mut cmd)?;
        cmd.kill_on_drop(true);
        // Inherit stdout/stderr so any startup panics or tracing
        // output reach the test harness's own captured output.
        cmd.stdout(Stdio::inherit())?;
        cmd.stderr(Stdio::inherit())?;
        finish(&mut cmd)?;
        // A job: once the spawn returns, the bridge and its plugins end with this process. `Opaque`: the bridge's own
        // contained spawns still make their own groups, as the installed bridge's do.
        // Ctrl+C does not reach the bridge: a tunnel test ended by it leaves its route to the test server behind.
        #[cfg(windows)]
        cmd.contain().nesting(cosca::containment::Nesting::Opaque);
        // macOS: not contained, so `kill -9` of the test process may leave the bridge.

        // Use the diagnostic wrapper so any `ACCESS_DENIED` / `ETXTBSY`
        // spawn failure (typically Windows Defender scanning the freshly
        // built `hole.exe`) lands a holder list in the log.
        let child = util::retry::retry_if(
            || cmd.spawn(),
            |e| matches!(e, cosca::error::Error::Io(io) if util::retry::is_file_contention(io)),
            MAX_SPAWN_ATTEMPTS,
            SPAWN_BACKOFF,
        )
        .await
        .map_err(|e| {
            // Capture the spawn error into the return value FIRST, then
            // attempt the best-effort holder log — if log_holders itself
            // blows up, we still propagate the underlying spawn failure.
            let err = HarnessError(format!("failed to spawn {hole_exe:?}: {e}"));
            handle_holders::log_holders(hole_exe);
            err
        })?;

        // cosca falls back to a weaker containment without failing the spawn, and a killed test would leave the bridge.
        #[cfg(windows)]
        assert_eq!(child.containment(), cosca::Containment::JobObject);
        Ok(child)
    }

    async fn start_bridge(
        hole_exe: &Path,
        command: impl FnOnce(&Path) -> Command,
        finish: impl FnOnce(&mut Command) -> Result<(), HarnessError>,
        files: &BridgeFiles,
    ) -> Result<StartedBridge, HarnessError> {
        let (socket_path, log_dir): (&Path, &Path) = (&files.socket_path, &files.log_dir);
        let child = Self::spawn_child(hole_exe, command, finish, files).await?;

        let child_pid = child.pid();
        eprintln!(
            "[DistHarness] spawned bridge child_pid={child_pid} socket={} log_dir={}",
            socket_path.display(),
            log_dir.display()
        );

        // Register the live child with the workspace panic-dump
        // dispatcher. Declared after `child`, so an early return
        // unregisters it before the bridge is ended.
        let log_source = std::sync::Arc::new(BridgeChildLogSource {
            pid: child_pid,
            socket: socket_path.to_path_buf(),
            log_dir: log_dir.to_path_buf(),
        });
        let panic_dump_guard = hole_test_observability::panic_dump::register(log_source);

        // The first connection becomes the client: on Windows one made between the bridge's bind and its restriction
        // of the socket gets in, and a second one is refused until the final access list is set. The bridge serves
        // nothing before then.
        let stream = wait_for_socket_or_exit(socket_path, &child)
            .await
            .map_err(|e| HarnessError(format!("bridge subprocess never bound {socket_path:?}: {e}")))?;

        let client = BridgeIpcClient::handshake(stream)
            .await
            .map_err(|e| HarnessError(format!("IPC handshake failed: {e}")))?;

        Ok(StartedBridge {
            child,
            client,
            panic_dump_guard,
        })
    }

    /// The bridge's `bridge.log`.
    pub(crate) fn log_file(&self) -> PathBuf {
        self.files.log_dir.join("bridge.log")
    }

    /// Whether the bridge process has exited.
    pub(crate) fn has_exited(&mut self) -> bool {
        let child = self.child.as_ref().expect("the child lives until Drop");
        child
            .try_wait()
            .expect("HARNESS: try_wait on the bridge child")
            .is_some()
    }

    /// The bridge's cumulative tunnel byte counters, `(bytes_in, bytes_out)`.
    pub(crate) async fn tunnel_totals(&mut self) -> (u64, u64) {
        let resp = self.send(BridgeRequest::Metrics).await.expect("send Metrics");
        let BridgeResponse::Metrics {
            bytes_in, bytes_out, ..
        } = resp
        else {
            panic!("expected Metrics response, got {resp:?}");
        };
        (bytes_in, bytes_out)
    }

    /// Assert both tunnel counters grew since `before` (a [`Self::tunnel_totals`]
    /// snapshot). They move only for bytes that crossed the shadowsocks server, which
    /// tells a host-local target apart from a bypass.
    pub(crate) async fn assert_tunnel_traffic_since(&mut self, before: (u64, u64)) {
        let after = self.tunnel_totals().await;
        assert!(
            after.0 > before.0 && after.1 > before.1,
            "roundtrip did not cross the ss server: tunnel (in, out) bytes {before:?} -> {after:?}"
        );
    }

    /// Send a `BridgeRequest` over IPC and await the response.
    pub(crate) async fn send(&mut self, req: BridgeRequest) -> Result<BridgeResponse, HarnessError> {
        self.client.send(req).await
    }

    /// Mint an ephemeral socket path that fits within OS-specific limits.
    ///
    /// Both platforms use AF_UNIX sockets (see `crates/bridge/src/socket.rs`),
    /// so the path is a regular filesystem path in both cases — not a
    /// Windows named pipe.
    ///
    /// On macOS `sun_path` is capped at 104 bytes, so the standard
    /// `/private/var/folders/...` tempdir path is too long — we bind in
    /// `/tmp` with a randomized name instead. On Windows we use
    /// `%TEMP%\hole-e2e-<pid>-<rand>.sock`; Windows AF_UNIX paths have
    /// the same `sun_path` length cap (108 bytes), but system-level
    /// `%TEMP%` is typically `C:\Users\<user>\AppData\Local\Temp\` which
    /// fits.
    fn mint_socket_path() -> PathBuf {
        let name = format!("hole-e2e-{}-{}.sock", std::process::id(), rand_suffix());
        #[cfg(windows)]
        {
            std::env::temp_dir().join(name)
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/tmp").join(name)
        }
    }
}

impl Drop for DistHarness {
    fn drop(&mut self) {
        // First: see the field.
        drop(self._panic_dump_guard.take());

        // `Stop` before the kill: a killed bridge runs no `ProxyManager::stop()`, so a TUN-mode test that
        // panicked would leave its routes installed. The process serves on after it answers, so the kill follows
        // at once. `Drop` is synchronous and may run inside the test's runtime, hence a thread with a runtime of
        // its own.
        let client = &mut self.client;
        std::thread::scope(|scope| {
            let _ = scope
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        Ok(rt) => rt,
                        Err(e) => return eprintln!("[DistHarness] Stop not sent, no runtime: {e}"),
                    };
                    rt.block_on(async {
                        // A wedged bridge never answers, which would turn a test failure into a hang with no
                        // panic dump. Class-2 subprocess failure-bound, not intra-process sync.
                        let stop = client.send(BridgeRequest::Stop);
                        match tokio::time::timeout(Duration::from_secs(10), stop).await {
                            Ok(Ok(BridgeResponse::Ack)) => {}
                            other => eprintln!("[DistHarness] Stop failed, routes may be left: {other:?}"),
                        }
                    });
                })
                .join();
        });

        // The drop kills the bridge and waits for its exit (`kill_on_drop`), but reports a refused kill only to `log`.
        if let Some(child) = self.child.take() {
            if let Err(e) = child.kill() {
                eprintln!("[DistHarness] could not kill the bridge: {e}");
            }
        }

        // Reap any plugin processes the bridge spawned, through the same
        // identity-checked reap the bridge itself uses.
        crate::plugin_recovery::reap_recorded_plugins(&self.files.state_dir);
    }
}

/// Generate a short random suffix for the socket path.
fn rand_suffix() -> String {
    use rand::RngExt;
    let n: u32 = rand::rng().random();
    format!("{n:08x}")
}

/// Create a tempdir under `$RUNNER_TEMP` when set (GitHub Actions), or
/// under the platform default otherwise (local dev).
///
/// Background: `tempfile::tempdir()` on Windows calls `GetTempPathW`,
/// which returns `%TEMP%` = `C:\Users\runneradmin\AppData\Local\Temp`.
/// GHA's `$RUNNER_TEMP` resolves to `D:\a\_temp`, and the
/// `actions/upload-artifact` step's `path:` glob can only reach files
/// under `$RUNNER_TEMP`. Without this redirect, CI cannot pick up
/// `bridge.log` for forensic download after a flaked test, which is
/// the whole point of the artifact-upload step in ci.yaml.
///
/// Fail-loud on misconfigured CI: if `RUNNER_TEMP` is set but does not
/// point at an existing directory, that's a runner bug that must be
/// visible — silently falling back to `%TEMP%` would let CI succeed
/// with logs landing outside the artifact-upload glob.
fn new_tempdir() -> std::io::Result<TempDir> {
    if let Some(runner_temp) = std::env::var_os("RUNNER_TEMP") {
        let base = std::path::Path::new(&runner_temp);
        if !base.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "RUNNER_TEMP is set ({}) but is not an existing directory; \
                     this would land test logs outside the CI artifact glob",
                    base.display()
                ),
            ));
        }
        // `tempfile` defaults to a `.tmp` prefix (dot-leading). The
        // `actions/upload-artifact@v4` minimatch glob skips dot-prefixed
        // directories by default, so `D:\a\_temp/**/bridge.log` would
        // match nothing with the default prefix. Using `hole-e2e-`
        // produces directories like `hole-e2e-XXXXXX` that the glob sees
        // normally.
        let mut td = tempfile::Builder::new().prefix("hole-e2e-").tempdir_in(base)?;
        // CI: disable cleanup so the upload-artifact step still sees
        // bridge.log after DistHarness drops. The GHA runner is
        // ephemeral — nothing to clean up from our side.
        td.disable_cleanup(true);
        return Ok(td);
    }
    tempfile::tempdir()
}

// Bridge log dump source ==============================================================================================

/// Snapshot of a live `DistHarness` child registered with the
/// workspace-shared `panic_dump` dispatcher. On any test panic, the
/// dispatcher calls [`hole_test_observability::panic_dump::PanicDumpSource::dump`]
/// which writes a header (pid/socket/log_dir) followed by the full
/// `bridge.log` contents to stderr.
///
/// All I/O errors are swallowed silently — see the contract on
/// [`hole_test_observability::panic_dump::PanicDumpSource`].
///
/// The full log is dumped (not a tail) so a multi-second hang window is
/// fully captured. Nextest captures stderr per test and only prints it
/// on failure, so the dump is bounded in practice to a single failed
/// test's bridge lifetime.
pub(crate) struct BridgeChildLogSource {
    pub(crate) pid: u32,
    pub(crate) socket: PathBuf,
    pub(crate) log_dir: PathBuf,
}

impl hole_test_observability::panic_dump::PanicDumpSource for BridgeChildLogSource {
    fn dump(&self, out: &mut dyn Write) {
        let _ = writeln!(
            out,
            "[DistHarness panic hook] live harness pid={} socket={} log_dir={}",
            self.pid,
            self.socket.display(),
            self.log_dir.display()
        );
        let log_path = self.log_dir.join("bridge.log");
        match std::fs::read(&log_path) {
            Ok(bytes) => {
                let _ = writeln!(
                    out,
                    "[DistHarness panic hook] ---- full {} ({} bytes) ----",
                    log_path.display(),
                    bytes.len()
                );
                let _ = out.write_all(&bytes);
                // Ensure the body is terminated by a newline so the
                // `---- end ----` framing starts on its own line
                // regardless of the log's trailing byte.
                if bytes.last().is_none_or(|&b| b != b'\n') {
                    let _ = writeln!(out);
                }
                let _ = writeln!(out, "[DistHarness panic hook] ---- end ----");
            }
            Err(e) => {
                let _ = writeln!(
                    out,
                    "[DistHarness panic hook] could not read {}: {}",
                    log_path.display(),
                    e
                );
            }
        }
    }
}

/// Connects to the bridge's socket as soon as it is bound, or fails once the child has exited. No deadline: a loaded
/// machine starts the bridge late. Each new error is printed, so a run that waits here says why.
pub(crate) async fn wait_for_socket_or_exit(path: &Path, child: &Child) -> Result<LocalStream, String> {
    let mut printed = String::new();
    loop {
        // Asked before the connect: the error of a bridge that is gone is its last one.
        let exited = child
            .try_wait()
            .map_err(|e| format!("cannot tell whether the bridge runs: {e}"))?;
        match (LocalStream::connect(path).await, exited) {
            (Ok(stream), _) => return Ok(stream),
            (Err(e), Some(exit)) => return Err(format!("the bridge exited: {exit:?}; the last connect: {e}")),
            (Err(e), None) => {
                let error = e.to_string();
                if error != printed {
                    eprintln!("[DistHarness] waiting for {}: {error}", path.display());
                    printed = error;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

// BridgeIpcClient =====================================================================================================

/// Minimal HTTP/1.1 IPC client for e2e tests.
///
/// Mirrors `crates/hole/src/bridge_client.rs` but lives inside the bridge
/// crate's `#[cfg(test)]` tree to avoid creating a crate dependency cycle
/// (`hole` already depends on `hole-bridge`; we can't reverse that).
struct BridgeIpcClient {
    sender: http1::SendRequest<Full<Bytes>>,
    conn_task: tokio::task::JoinHandle<()>,
}

impl Drop for BridgeIpcClient {
    fn drop(&mut self) {
        self.conn_task.abort();
    }
}

impl BridgeIpcClient {
    async fn handshake(stream: LocalStream) -> Result<Self, HarnessError> {
        let io = TokioIo::new(stream);
        let (sender, conn) = http1::handshake::<_, Full<Bytes>>(io).await?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Self { sender, conn_task })
    }

    async fn send(&mut self, req: BridgeRequest) -> Result<BridgeResponse, HarnessError> {
        match req {
            BridgeRequest::Status => {
                let resp = self.http_get(ROUTE_STATUS).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let status: StatusResponse = serde_json::from_slice(&body)?;
                    Ok(BridgeResponse::Status {
                        running: status.running,
                        uptime_secs: status.uptime_secs,
                        error: status.error,
                        invalid_filters: status.invalid_filters,
                        udp_proxy_available: status.udp_proxy_available,
                        ipv6_bypass_available: status.ipv6_bypass_available,
                        lockdown_enabled: status.lockdown_enabled,
                        cover_presence: status.cover_presence,
                        release_unconfirmed: status.release_unconfirmed,
                        blocked_until_connected: status.blocked_until_connected,
                        settings_revision: status.settings_revision,
                        folder_repair: status.folder_repair,
                    })
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::Start {
                config,
                attempt_id,
                on_startup,
            } => {
                let body = serde_json::to_vec(&config)?;
                let mut headers: Vec<(&str, &str)> = vec![("x-hole-attempt-id", attempt_id.as_str())];
                if let Some(on_startup) = on_startup {
                    headers.push(("x-hole-on-startup", on_startup.as_header_value()));
                }
                let resp = self.http_post(ROUTE_START, body, &headers).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else if resp.status() == http::StatusCode::CONFLICT {
                    Err(HarnessError("start already in progress".to_string()))
                } else if resp.status().is_server_error() {
                    let body = read_body(resp).await?;
                    Ok(BridgeResponse::StartFailed(serde_json::from_slice(&body)?))
                } else {
                    Err(HarnessError(format!("unexpected HTTP status: {}", resp.status())))
                }
            }
            BridgeRequest::Stop => {
                let resp = self.http_post(ROUTE_STOP, Vec::new(), &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    let body = read_body(resp).await?;
                    Ok(BridgeResponse::StopFailed(serde_json::from_slice(&body)?))
                }
            }
            BridgeRequest::Cancel { attempt_id } => {
                let resp = self
                    .http_post(ROUTE_CANCEL, Vec::new(), &[("x-hole-attempt-id", attempt_id.as_str())])
                    .await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::Reload { config } => {
                let body = serde_json::to_vec(&config)?;
                let resp = self.http_post(ROUTE_RELOAD, body, &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::Metrics => {
                let resp = self.http_get(ROUTE_METRICS).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let metrics: MetricsResponse = serde_json::from_slice(&body)?;
                    Ok(BridgeResponse::Metrics {
                        bytes_in: metrics.bytes_in,
                        bytes_out: metrics.bytes_out,
                        speed_in_bps: metrics.speed_in_bps,
                        speed_out_bps: metrics.speed_out_bps,
                        uptime_secs: metrics.uptime_secs,
                        filter: metrics.filter,
                    })
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::Diagnostics => {
                let resp = self.http_get(ROUTE_DIAGNOSTICS).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let diag: DiagnosticsResponse = serde_json::from_slice(&body)?;
                    Ok(BridgeResponse::Diagnostics {
                        app: diag.app,
                        bridge: diag.bridge,
                        network: diag.network,
                        vpn_server: diag.vpn_server,
                        internet: diag.internet,
                    })
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::TestServer { entry, dns } => {
                let req_body = TestServerRequest { entry, dns };
                let body = serde_json::to_vec(&req_body)?;
                let resp = self.http_post(ROUTE_TEST_SERVER, body, &[]).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let parsed: TestServerResponse = serde_json::from_slice(&body)?;
                    Ok(BridgeResponse::TestServerResult {
                        outcome: parsed.outcome,
                    })
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::LockdownOn { attempt_id } => {
                let headers = [("x-hole-attempt-id", attempt_id.as_str())];
                self.set_lockdown(true, &headers).await
            }
            BridgeRequest::LockdownOff => self.set_lockdown(false, &[]).await,
            BridgeRequest::GetSettings => {
                let resp = self.http_get(ROUTE_SETTINGS).await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let view: SettingsView = serde_json::from_slice(&body)?;
                    Ok(BridgeResponse::Settings(view))
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::ChangeSettings(change) => {
                let resp = self
                    .http_post(ROUTE_SETTINGS, serde_json::to_vec(&change)?, &[])
                    .await?;
                if resp.status().is_success() {
                    let body = read_body(resp).await?;
                    let view: SettingsView = serde_json::from_slice(&body)?;
                    Ok(BridgeResponse::Settings(view))
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::Unblock { supersedes } => {
                let body = serde_json::to_vec(&UnblockRequest { supersedes })?;
                let resp = self.http_post(ROUTE_UNBLOCK, body, &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else if resp.status() == http::StatusCode::CONFLICT {
                    Err(HarnessError("a session is running".to_string()))
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::RefreshAccess => {
                let resp = self.http_post(ROUTE_REFRESH_ACCESS, Vec::new(), &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_bridge_error(resp).await
                }
            }
            BridgeRequest::ApplyUpdate {
                payload_path,
                target_version,
                consent,
                sha256sums,
                sha256sums_minisig,
                asset_name,
                app_dest,
            } => {
                let body = serde_json::to_vec(&UpdateApplyRequest {
                    payload_path: payload_path.to_string_lossy().into_owned(),
                    target_version,
                    consent,
                    sha256sums,
                    sha256sums_minisig,
                    asset_name,
                    app_dest,
                })?;
                let resp = self.http_post(ROUTE_UPDATE_APPLY, body, &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_bridge_error(resp).await
                }
            }
        }
    }

    async fn http_get(&mut self, path: &str) -> Result<http::Response<hyper::body::Incoming>, HarnessError> {
        let req = http::Request::builder()
            .method("GET")
            .uri(path)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))?;
        self.sender.ready().await?;
        #[allow(clippy::disallowed_methods)] // ready() called above
        Ok(self.sender.send_request(req).await?)
    }

    async fn set_lockdown(&mut self, enabled: bool, headers: &[(&str, &str)]) -> Result<BridgeResponse, HarnessError> {
        let body = serde_json::to_vec(&LockdownRequest { enabled })?;
        let resp = self.http_post(ROUTE_LOCKDOWN, body, headers).await?;
        if resp.status().is_success() {
            Ok(BridgeResponse::Ack)
        } else {
            parse_bridge_error(resp).await
        }
    }

    async fn http_post(
        &mut self,
        path: &str,
        body: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> Result<http::Response<hyper::body::Incoming>, HarnessError> {
        let mut builder = http::Request::builder()
            .method("POST")
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let req = builder.body(Full::new(Bytes::from(body)))?;
        self.sender.ready().await?;
        #[allow(clippy::disallowed_methods)] // ready() called above
        Ok(self.sender.send_request(req).await?)
    }
}

async fn read_body(resp: http::Response<hyper::body::Incoming>) -> Result<Bytes, HarnessError> {
    let limited = http_body_util::Limited::new(resp.into_body(), MAX_RESPONSE_SIZE);
    limited
        .collect()
        .await
        .map(|c| c.to_bytes())
        .map_err(|e| HarnessError(e.to_string()))
}

async fn parse_bridge_error(resp: http::Response<hyper::body::Incoming>) -> Result<BridgeResponse, HarnessError> {
    let status = resp.status();
    if status.is_server_error() {
        match read_body(resp).await {
            Ok(body) => {
                let err: ErrorResponse = serde_json::from_slice(&body).unwrap_or(ErrorResponse {
                    message: "unknown error".to_string(),
                });
                Ok(BridgeResponse::Error { message: err.message })
            }
            Err(_) => Ok(BridgeResponse::Error {
                message: "failed to read error response".to_string(),
            }),
        }
    } else {
        Err(HarnessError(format!("unexpected HTTP status: {status}")))
    }
}

#[cfg(test)]
#[path = "dist_harness_tests.rs"]
mod dist_harness_tests;
