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
//! Drop kills the child and cleans up the temp dirs. Clean shutdown via
//! `BridgeRequest::Stop` + wait is available via [`DistHarness::shutdown`]
//! for tests that need to observe post-stop state (e.g. state-file
//! cleanup).

#![allow(clippy::disallowed_methods)] // attended test: bare-name host tools

use crate::socket::LocalStream;
use bytes::Bytes;
use hole_common::protocol::{
    BridgeRequest, BridgeResponse, DiagnosticsResponse, ErrorResponse, LockdownRequest, MetricsResponse,
    StatusResponse, TestServerRequest, TestServerResponse, UpdateApplyRequest, ROUTE_CANCEL, ROUTE_DIAGNOSTICS,
    ROUTE_LOCKDOWN, ROUTE_METRICS, ROUTE_REFRESH_ACCESS, ROUTE_RELOAD, ROUTE_SETTINGS, ROUTE_START, ROUTE_STATUS,
    ROUTE_STOP, ROUTE_TEST_SERVER, ROUTE_UNBLOCK, ROUTE_UPDATE_APPLY,
};
use hole_common::settings::SettingsView;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::io::Write;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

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

/// Makes `command` start with these limits on open files.
#[cfg(target_os = "macos")]
pub(crate) fn set_open_files_limit(command: &mut Command, soft: u64, hard: u64) {
    use std::os::unix::process::CommandExt;

    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: between fork and exec the closure makes one async-signal-safe call and allocates nothing.
    unsafe {
        command.pre_exec(move || match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
}

/// A running `hole bridge run` subprocess + a connected IPC client.
///
/// See the module-level doc for lifetime and shutdown semantics.
pub(crate) struct DistHarness {
    /// Ephemeral per-test socket path. Cleaned up on drop.
    pub socket_path: PathBuf,
    /// Per-test state directory. Held for the harness lifetime so tests
    /// can read `bridge-routes.json` (and so the tempdir is cleaned up
    /// on drop).
    pub state_dir: TempDir,
    /// Log directory override for the subprocess. Held to keep it alive
    /// and out of the default log path.
    log_dir: TempDir,
    child: Option<Child>,
    /// Client is wrapped in `Option` so `Drop` can `take()` it and
    /// dispatch a final `BridgeRequest::Stop` via a short-lived tokio
    /// runtime. After `shutdown()` (or the initial construction
    /// failure path), this is `None`.
    client: Option<BridgeIpcClient>,
    /// RAII handle keeping this harness's `BridgeChildLogSource`
    /// registered with the workspace panic-dump dispatcher.
    ///
    /// `Option` so the manual `Drop` impl can `take()` it and drop it
    /// BEFORE the kill/wait shutdown sequence — otherwise a shutdown-time
    /// panic (Stop send, scoped `block_on`, kill, wait) would re-fire the
    /// hook with a stale `BridgeChildLogSource` whose subprocess is
    /// mid-death and whose `bridge.log` may be mid-rotation. (Relying on
    /// implicit field-drop order is unsafe: declaration order would drop
    /// this field last, after `child`.)
    _panic_dump_guard: Option<hole_test_observability::panic_dump::PanicDumpGuard>,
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
        Self::spawn_with(dist_bin_dir, |_| {}).await
    }

    /// [`Self::spawn`], with `adjust` applied to the bridge's command before it starts.
    pub(crate) async fn spawn_with(
        dist_bin_dir: &Path,
        adjust: impl FnOnce(&mut Command),
    ) -> Result<Self, HarnessError> {
        // Note: the workspace panic-dump dispatcher is installed pre-main
        // by `hole_test_observability::install` (via the `register!`
        // macro's `ctor::declarative::ctor!` block), so it is already
        // active before any fallible work here.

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

        let state_dir = new_tempdir()?;
        let log_dir = new_tempdir()?;
        let socket_path = Self::mint_socket_path()?;

        let mut cmd = Command::new(&hole_exe);
        cmd.arg("bridge")
            .arg("run")
            .arg("--socket-path")
            .arg(&socket_path)
            .arg("--state-dir")
            .arg(state_dir.path())
            .arg("--log-dir")
            .arg(log_dir.path())
            .stdin(Stdio::null())
            // Inherit stdout/stderr so any startup panics or tracing
            // output reach the test harness's own captured output.
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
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
        adjust(&mut cmd);

        // Use the diagnostic wrapper so any `ACCESS_DENIED` / `ETXTBSY`
        // spawn failure (typically Windows Defender scanning the freshly
        // built `hole.exe`) lands a holder list in the log.
        let mut child = util::retry::retry_if(
            || cmd.spawn(),
            util::retry::is_file_contention,
            MAX_SPAWN_ATTEMPTS,
            SPAWN_BACKOFF,
        )
        .await
        .map_err(|e| {
            // Capture the spawn error into the return value FIRST, then
            // attempt the best-effort holder log — if log_holders itself
            // blows up, we still propagate the underlying spawn failure.
            let err = HarnessError(format!("failed to spawn {hole_exe:?}: {e}"));
            handle_holders::log_holders(&hole_exe);
            err
        })?;

        let child_pid = child.id();
        eprintln!(
            "[DistHarness] spawned bridge child_pid={child_pid} socket={} log_dir={}",
            socket_path.display(),
            log_dir.path().display()
        );

        // Register the live child with the workspace panic-dump
        // dispatcher. The returned guard's `Drop` removes the source on
        // harness drop.
        let log_source = std::sync::Arc::new(BridgeChildLogSource {
            pid: child_pid,
            socket: socket_path.clone(),
            log_dir: log_dir.path().to_path_buf(),
        });
        let panic_dump_guard = hole_test_observability::panic_dump::register(log_source);

        // Wait for the socket to become connectable before returning.
        // If the subprocess has already exited, surface that instead of
        // waiting out the whole deadline.
        if let Err(e) = wait_for_socket_or_exit(&socket_path, &mut child, Duration::from_secs(10)).await {
            // Unregister BEFORE kill/wait — same ordering as the Drop
            // impl. If `child.kill()` or `child.wait()` themselves
            // panic, we don't want the dispatcher dumping a stale
            // `BridgeChildLogSource` whose subprocess is mid-death.
            drop(panic_dump_guard);
            // Try to reap the child so we don't leave a zombie if it's
            // still limping along.
            let _ = child.kill();
            let _ = child.wait();
            return Err(HarnessError(format!(
                "bridge subprocess never bound {socket_path:?}: {e}"
            )));
        }

        let client = BridgeIpcClient::connect(&socket_path)
            .await
            .map_err(|e| HarnessError(format!("IPC handshake failed: {e}")))?;

        Ok(Self {
            socket_path,
            state_dir,
            log_dir,
            child: Some(child),
            client: Some(client),
            _panic_dump_guard: Some(panic_dump_guard),
        })
    }

    /// The bridge's `bridge.log`.
    pub(crate) fn log_file(&self) -> PathBuf {
        self.log_dir.path().join("bridge.log")
    }

    /// Whether the bridge process has exited.
    pub(crate) fn has_exited(&mut self) -> bool {
        let child = self.child.as_mut().expect("the child lives until Drop");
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
        match self.client.as_mut() {
            Some(c) => c.send(req).await,
            None => Err(HarnessError("DistHarness client already consumed by shutdown()".into())),
        }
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
    fn mint_socket_path() -> Result<PathBuf, HarnessError> {
        let name = format!("hole-e2e-{}-{}.sock", std::process::id(), rand_suffix());
        #[cfg(windows)]
        {
            Ok(std::env::temp_dir().join(name))
        }
        #[cfg(not(windows))]
        {
            Ok(PathBuf::from("/tmp").join(name))
        }
    }
}

impl Drop for DistHarness {
    fn drop(&mut self) {
        // Drop order matters for test isolation. In particular, if a
        // TUN-mode test panics mid-assertion, the subprocess still has
        // routes installed — killing it with SIGTERM/TerminateProcess
        // does NOT run `ProxyManager::stop()`, which means the
        // `RouteGuard::drop` path (which tears down the
        // `route add 127.0.0.1 via <tun-gw>` bypass) never runs, and
        // localhost stays globally redirected through TUN for the rest
        // of the test binary's lifetime.
        //
        // So we must send `BridgeRequest::Stop` and wait for the
        // bridge to actually exit before falling back to kill. Because
        // `Drop` is synchronous and the test's tokio runtime may
        // already be torn down at this point, we spin up a tiny
        // one-shot runtime in a dedicated thread to drive the async
        // Stop + reconnect.
        let client = self.client.take();
        let Some(mut child) = self.child.take() else {
            // `shutdown()` already consumed or construction failed.
            return;
        };
        // Unregister from the panic-dump dispatcher BEFORE the shutdown
        // sequence below. If `Stop` send / scoped `block_on` / kill / wait
        // themselves panic, we don't want this harness's stale
        // `BridgeChildLogSource` dumped from the hook — the subprocess may
        // already be dead and the bridge.log mid-rotation.
        drop(self._panic_dump_guard.take());

        if let Some(client) = client {
            // Move client into a worker thread that drives a short
            // current-thread runtime. Return the `bool` "did we exit
            // cleanly?" back so the outer scope knows whether to fall
            // back to kill.
            let clean = std::thread::scope(|scope| {
                let child_ref = &mut child;
                scope
                    .spawn(move || -> bool {
                        let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
                            return false;
                        };
                        rt.block_on(async move {
                            let mut client = client;
                            // Bound the Stop send: a WEDGED bridge (a hung
                            // Start/teardown that never serves Stop) would
                            // otherwise block this Drop forever — turning a fast
                            // test failure into an infinite hang (nextest SLOW →
                            // job timeout), with no panic-dump and no failure()
                            // artifact. Time-bound, then fall back to kill below.
                            // Class-2 subprocess failure-bound, not intra-process sync.
                            match tokio::time::timeout(Duration::from_secs(10), client.send(BridgeRequest::Stop)).await
                            {
                                Ok(Ok(_)) => {}
                                Ok(Err(_)) | Err(_) => return false,
                            }
                            drop(client);

                            let deadline = std::time::Instant::now() + Duration::from_secs(10);
                            loop {
                                match child_ref.try_wait() {
                                    Ok(Some(_)) => return true,
                                    Ok(None) if std::time::Instant::now() >= deadline => return false,
                                    Ok(None) => tokio::time::sleep(Duration::from_millis(25)).await,
                                    Err(_) => return false,
                                }
                            }
                        })
                    })
                    .join()
                    .unwrap_or(false)
            });

            if !clean {
                // Clean shutdown failed or timed out — force-kill the
                // subprocess so we don't leave zombies for the next
                // test run.
                let _ = child.kill();
                let _ = child.wait();
            }
        } else {
            // No client (construction failure path). Just kill.
            let _ = child.kill();
            let _ = child.wait();
        }

        // Reap any plugin processes the bridge spawned, through the same
        // identity-checked reap the bridge itself uses.
        crate::plugin_recovery::reap_recorded_plugins(self.state_dir.path());

        // A stopped bridge leaves its socket's file.
        let _ = std::fs::remove_file(&self.socket_path);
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

/// Poll-connect to the bridge socket until it becomes connectable, the
/// child process exits unexpectedly, or the deadline expires.
async fn wait_for_socket_or_exit(path: &Path, child: &mut Child, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut last_err: String = String::new();
    while Instant::now() < deadline {
        // Short-circuit if the subprocess has already exited — no point
        // waiting the full timeout.
        if let Ok(Some(exit)) = child.try_wait() {
            return Err(format!(
                "bridge subprocess exited before binding socket: {exit:?}; last connect error: {last_err}"
            ));
        }
        match LocalStream::connect(path).await {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    Err(format!("timeout after {timeout:?}; last error: {last_err}"))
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
    async fn connect(path: &Path) -> Result<Self, HarnessError> {
        let stream = LocalStream::connect(path).await?;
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
                        blocked_until_connected: status.blocked_until_connected,
                        settings_revision: status.settings_revision,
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
                    parse_bridge_error(resp).await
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
            BridgeRequest::SetLockdown { enabled } => {
                let body = serde_json::to_vec(&LockdownRequest { enabled })?;
                let resp = self.http_post(ROUTE_LOCKDOWN, body, &[]).await?;
                if resp.status().is_success() {
                    Ok(BridgeResponse::Ack)
                } else {
                    parse_bridge_error(resp).await
                }
            }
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
            BridgeRequest::Unblock => {
                let resp = self.http_post(ROUTE_UNBLOCK, Vec::new(), &[]).await?;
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
