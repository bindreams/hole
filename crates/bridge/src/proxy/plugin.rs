// Garter-based plugin lifecycle management.
//
// Plugins run through Garter's `BinaryPlugin` + `ChainRunner` rather than
// shadowsocks-service's built-in `PluginConfig` spawning, which gives structured
// log capture, SIP003u-compliant graceful shutdown, and chain composition.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use util::port_alloc;

use super::config::BundledPlugin;
use super::ProxyError;
use hole_common::plugin::PluginDescriptor;

const READINESS_TIMEOUT: Duration = Duration::from_secs(30);

/// A running plugin chain managed by Garter.
///
/// Owns the tokio task running the chain and a cancellation token. [`Self::end`]
/// cancels the token, aborts the task and waits until the runner is gone, so no
/// further plugin starts. Each plugin runs in a task of garter's own, which the
/// abort drops without waiting for: a plugin being started at that moment may
/// still spawn and record itself, and its own drop then kills it (it is
/// `kill_on_drop` and contained, so its whole process tree is hard-killed with no
/// grace). The record stays in the state file, and the next reap removes it by
/// identity. A drop does the same without waiting for the runner either.
///
/// The token is the chain's own, not a child of the start's, so a late Cancel
/// of the start never ends a ready chain.
///
/// Neither path touches the plugin state file; only `Session::teardown`'s reap
/// removes records.
pub struct PluginChain {
    task: ChainTask,
    local_addr: SocketAddr,
    /// Transports the live chain reported via its sitrep `ready` message —
    /// the end-to-end intersection across every hop. The UDP-drop policy in
    /// `proxy_manager.rs` reads this as the authoritative runtime signal.
    transports: garter::Transports,
    log: Arc<crate::proxy::plugin_log::PluginLog>,
    /// The plugin the chain was spawned from.
    plugin: BundledPlugin,
}

impl std::fmt::Debug for PluginChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginChain")
            .field("local_addr", &self.local_addr)
            .field("cancelled", &self.task.cancel.is_cancelled())
            .finish()
    }
}

impl PluginChain {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// End the chain and wait until its runner is gone, so no further plugin starts. Plugins already being
    /// started are aborted, not waited for (see the type doc). Unlike a plain drop, which does not wait. Does
    /// not touch the state file.
    pub async fn end(self) {
        self.task.end().await;
    }

    /// The chain's task ends as soon as any plugin in the chain exits, so
    /// `false` outside a teardown means a plugin died.
    pub fn is_alive(&self) -> bool {
        !self.task.handle.is_finished()
    }

    /// Whether the chain has been told to shut down.
    pub fn is_cancelled(&self) -> bool {
        self.task.cancel.is_cancelled()
    }

    /// Transports the live chain reported via its sitrep `ready` message.
    /// The UDP-drop policy reads this to decide whether `Proxy`-routed UDP
    /// flows can be carried through the tunnel or must be dropped.
    pub fn transports(&self) -> garter::Transports {
        self.transports
    }

    /// The file the chain was spawned from, for the lockdown App-ID permit: read
    /// off the chain so the permit names the file that ran.
    pub fn binary(&self) -> &Path {
        self.plugin.path()
    }

    /// The chain's kept log lines — see [`crate::proxy::plugin_log`].
    pub fn log(&self) -> &Arc<crate::proxy::plugin_log::PluginLog> {
        &self.log
    }

    /// Build a `PluginChain` around a pre-seeded log, with no real plugin
    /// subprocess behind it. For tests that need a genuinely `Some`
    /// `PluginChain` to prove a CALL SITE reads whatever `log()` returns —
    /// the spawn/readiness machinery itself is proven separately, against a
    /// real child, by `tests/plugin_chain.rs`. `cancel` is caller-supplied
    /// so this stays out of the disallowed-fresh-token lint (test callers
    /// carry the sanctioned module-level allow; this constructor does not
    /// need to).
    #[cfg(test)]
    pub(crate) fn for_test(
        log: Arc<crate::proxy::plugin_log::PluginLog>,
        cancel: CancellationToken,
        plugin: BundledPlugin,
    ) -> Self {
        Self {
            task: ChainTask {
                handle: tokio::spawn(async { Ok(()) }),
                cancel,
            },
            local_addr: SocketAddr::from(([127, 0, 0, 1], 1)),
            transports: garter::Transports::TCP,
            log,
            plugin,
        }
    }

    /// Build a `PluginChain` over a caller-controlled task, so a test can end
    /// the chain's task at a moment it chooses. `cancel` is caller-supplied for
    /// the same lint reason as [`Self::for_test`].
    #[cfg(test)]
    pub(crate) fn over_task_for_test(
        handle: tokio::task::JoinHandle<garter::Result<()>>,
        cancel: CancellationToken,
        plugin: BundledPlugin,
    ) -> Self {
        Self {
            task: ChainTask { handle, cancel },
            local_addr: SocketAddr::from(([127, 0, 0, 1], 1)),
            transports: garter::Transports::TCP,
            log: crate::proxy::plugin_log::PluginLog::new(),
            plugin,
        }
    }
}

/// A chain's task and its shutdown token. Dropping it ends the chain, so every
/// way out of a start (an error, a cancel, the start future dropped) tears the
/// plugin down without a call site remembering to. A drop does not wait for the
/// task; [`Self::end`] does.
struct ChainTask {
    handle: tokio::task::JoinHandle<garter::Result<()>>,
    cancel: CancellationToken,
}

impl ChainTask {
    /// Cancel the chain, abort its task and wait until the runner is gone. The plugins get no grace period: garter's
    /// own drain would hold a cancelled start, and a stop, until `garter::chain::DEFAULT_DRAIN_TIMEOUT` expires. The
    /// abort drops each plugin's task, possibly after this returns; a plugin's child goes when its task is dropped.
    async fn end(mut self) {
        self.cancel.cancel();
        self.handle.abort();
        let _ = (&mut self.handle).await;
    }
}

impl Drop for ChainTask {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.handle.abort();
    }
}

/// The variable galoshes reads for the folder it extracts its embedded ex-ray into (on macOS, `XDG_RUNTIME_DIR`, else
/// a folder under `HOME`, which a launchd daemon may not have).
const RUNTIME_DIR_ENV: &str = "XDG_RUNTIME_DIR";

/// The environment variable that points `plugin` at its runtime directory, when its source has one: the same value
/// whether or not the service's environment carries a `HOME`, in a folder only root can write.
fn runtime_dir_env(plugin: &BundledPlugin) -> Option<(&'static str, String)> {
    plugin
        .runtime_dir()
        .map(|dir| (RUNTIME_DIR_ENV, dir.to_string_lossy().into_owned()))
}

/// Start a plugin chain with a single binary plugin.
///
/// When `state_dir` is `Some`, plugin PIDs are recorded to
/// `bridge-plugins.json` synchronously at spawn time (via Garter's
/// `pid_sink` callback), enabling crash recovery on next startup.
/// When `None`, no state is tracked (used by `server_test` for one-shot
/// probes that die with the bridge).
///
/// `plugin` selects the protocol set for the local port allocation
/// — UDP-capable plugins (galoshes) need the port verified for both TCP
/// and UDP so their internal dual bind on the local address can't hit
/// the Windows cross-protocol excluded-port race. The set is the descriptor's
/// `alloc_protocols`.
///
/// Allocates the handoff port via [`port_alloc::bind_ephemeral`]. The
/// plugin subprocess binds `local_addr` out-of-process, so its bind
/// failures arrive as `ProxyError::Plugin` (oneshot timeout / exit before
/// ready), are converted to `io::Error::other` (non-bind-race), and
/// propagate immediately. `bind_ephemeral`'s in-process probe step (run
/// before each `op` call) is what catches the Windows excluded-range
/// race class here, before the subprocess spawn. The residual
/// probe-drop-to-subprocess-bind TOCTOU is open, bindreams/hole#304.
#[allow(clippy::too_many_arguments)] // bundling into a struct adds more noise than the warning; matches spawn_plugin_runner_at below.
pub async fn start_plugin_chain(
    plugin: &BundledPlugin,
    plugin_opts: Option<&str>,
    server_host: &str,
    server_port: u16,
    state_dir: Option<&Path>,
    owner: Option<(u32, u32)>,
    diagnostic_tap: bool,
    cancel: &CancellationToken,
    ech_doh: Option<&crate::dns::ech::EchDoh>,
) -> Result<PluginChain, ProxyError> {
    // Inject Hole-owned SIP003 directives — see `inject_plugin_directives`.
    let merged_opts = inject_plugin_directives(plugin.descriptor(), plugin_opts, ech_doh)?;
    // Size the handoff port by the descriptor, so `v2ray-plugin` (→ `ex-ray`)
    // gets a TCP-only port while galoshes gets a UDP-capable one.
    let protocols = plugin.descriptor().alloc_protocols;
    // Built before `bind_ephemeral` so every bind-retry attempt feeds the same
    // ring — a losing attempt's output explains the retry.
    let log = crate::proxy::plugin_log::PluginLog::new();

    let (_port, (task, ready_addr, transports)) =
        port_alloc::bind_ephemeral(IpAddr::V4(Ipv4Addr::LOCALHOST), protocols, |port| {
            // The Fn closure cannot move `merged_opts` (owned String) into
            // an `async move`; clone per attempt instead. `&str`/`&Path`
            // arguments are Copy and pass through unchanged.
            let merged_opts = merged_opts.clone();
            let log = Arc::clone(&log);
            // Each attempt gets its own child token derived from the
            // start cancel: cancelling the start cancels every attempt;
            // a failed attempt that drops its child does not signal the
            // start or sibling retries.
            let attempt_cancel = cancel.child_token();
            async move {
                let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                spawn_plugin_runner_at(
                    plugin,
                    merged_opts.as_deref(),
                    local_addr,
                    server_host,
                    server_port,
                    state_dir,
                    owner,
                    diagnostic_tap,
                    attempt_cancel,
                    &log,
                )
                .await
                .map_err(proxy_err_to_io_err)
            }
        })
        .await
        .map_err(|e| {
            // A cancel-attributed io::Error (from spawn_plugin_runner_at
            // observing the child token) re-surfaces as Cancelled so the
            // caller short-circuits cleanly instead of seeing
            // ProxyError::Plugin("...cancelled").
            if cancel.is_cancelled() {
                return ProxyError::Cancelled;
            }
            // The chain never became a `PluginChain`, so nothing downstream can
            // reach its ring. "exited before becoming ready" and "did not become
            // ready" carry no detail of their own, and the plugin's
            // own last lines are the only account of why — emit them here, once,
            // after every bind retry has had its say.
            crate::proxy::plugin_log::warn_recent(&log);
            ProxyError::Plugin(format!("plugin chain start failed: {e}"))
        })?;

    Ok(PluginChain {
        task,
        local_addr: ready_addr,
        transports,
        log,
        plugin: plugin.clone(),
    })
}

/// Persist a freshly spawned plugin child's identity, so a crashed bridge's
/// next start can reap it. garter's `PidSink` hands out a bare pid, so the
/// identity is resolved here by a second read.
///
/// Every branch is loud: a record naming a process that could not be resolved
/// would be skipped by the reap in silence, and the plugin would then be
/// unrecoverable with no trail.
fn record_plugin_pid(state_dir: &Path, pid: u32, owner: Option<(u32, u32)>) {
    match cosca::identity::ProcessId::of(pid) {
        cosca::identity::Resolved::Found(id) => match id.to_record() {
            Ok(record) => {
                if let Err(e) = crate::plugin_state::append_record(state_dir, record, owner) {
                    tracing::warn!(
                        pid,
                        error = &e as &dyn std::error::Error,
                        "failed to persist plugin PID to state file"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    pid,
                    error = &e as &dyn std::error::Error,
                    "plugin identity is not persistable; it will not be recoverable"
                )
            }
        },
        // The child died before we could look; there is nothing to recover.
        cosca::identity::Resolved::Gone => tracing::debug!(pid, "plugin exited before its identity could be read"),
        cosca::identity::Resolved::Unknown => {
            tracing::warn!(pid, "plugin process could not be assessed; it will not be recoverable")
        }
    }
}

/// Sourced gate for the plugin tap. The IPC config flag is the primary
/// knob (reaches service mode); the env var stays as the dev-shell
/// fallback for dev-console / hand-run `hole bridge run`.
#[derive(Debug, Clone, Copy)]
enum TapSource {
    Config,
    EnvVar,
    None,
}

impl std::fmt::Display for TapSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Config => "AppConfig.diagnostic_plugin_tap",
            Self::EnvVar => "HOLE_BRIDGE_PLUGIN_TAP env",
            Self::None => "off",
        })
    }
}

fn resolve_tap_source(diagnostic_tap: bool) -> TapSource {
    if diagnostic_tap {
        TapSource::Config
    } else if std::env::var_os("HOLE_BRIDGE_PLUGIN_TAP").is_some() {
        TapSource::EnvVar
    } else {
        TapSource::None
    }
}

/// Single-attempt plugin-runner spawn. Constructs `BinaryPlugin`
/// (with optional `pid_sink`), wraps in `TapPlugin` when the tap is enabled
/// ([`resolve_tap_source`]), builds the `ChainRunner`, spawns it,
/// and awaits readiness, bounded by `READINESS_TIMEOUT`. The chain's task is owned
/// by a [`ChainTask`] from the spawn on: a failure ends it before it returns
/// (see [`ready_or_end`]), and the future being dropped ends it, so a retried attempt by `bind_ephemeral` doesn't
/// leak the previous attempt's task. On success returns `(task, ready_addr, transports)`
/// — the caller wraps these in a [`PluginChain`]. The `transports` is the
/// sitrep-reported end-to-end transport set, threaded into the
/// bridge's UDP-drop policy.
///
/// A plugin `StartError::BindConflict` (the only retryable start class)
/// maps to [`ProxyError::BindRace`] so the outer `bind_ephemeral` retries
/// on a fresh port; a `StartError::Fatal` maps to [`ProxyError::Plugin`].
#[allow(clippy::too_many_arguments)] // bundling into a struct adds more noise than the warning.
async fn spawn_plugin_runner_at(
    plugin: &BundledPlugin,
    merged_opts: Option<&str>,
    local_addr: SocketAddr,
    server_host: &str,
    server_port: u16,
    state_dir: Option<&Path>,
    owner: Option<(u32, u32)>,
    diagnostic_tap: bool,
    start_cancel: CancellationToken,
    log: &Arc<crate::proxy::plugin_log::PluginLog>,
) -> Result<(ChainTask, SocketAddr, garter::Transports), ProxyError> {
    let plugin_name = plugin.descriptor().name;
    let runtime_env = runtime_dir_env(plugin);
    // Every shipped plugin speaks sitrep, whose AUTHORITATIVE transports the
    // UDP-drop policy needs (galoshes' `tcp,udp`); `Probe`'s TCP connect
    // would discard them.
    let mut plugin =
        garter::BinaryPlugin::new(plugin.path(), merged_opts).readiness(garter::ReadinessMode::ExpectSitrep);
    // Before the tap wrap: `TapPlugin` delegates `run`, so the sink still fires.
    plugin = plugin.log_sink(log.sink());
    if let Some((key, value)) = runtime_env {
        plugin = plugin.env(key, value);
    }

    if let Some(dir) = state_dir {
        let dir = dir.to_path_buf();
        let sink: garter::PidSink = Arc::new(move |pid| record_plugin_pid(&dir, pid, owner));
        plugin = plugin.pid_sink(sink);
    }

    // Own scope, not a child of `start_cancel`: the chain outlives the start (see [`PluginChain`]). `start_cancel` is honoured explicitly below while the start is in progress.
    #[allow(clippy::disallowed_methods)]
    let chain_cancel = CancellationToken::new();
    let (ready_tx, ready_rx) = oneshot::channel();

    let env = garter::PluginEnv {
        local_host: local_addr.ip(),
        local_port: local_addr.port(),
        remote_host: server_host.to_string(),
        remote_port: server_port,
        // Use the merged options here too so any environment-source path
        // for SS_PLUGIN_OPTIONS sees the same loglevel directive as the
        // direct `cmd.env` set in `BinaryPlugin::run`.
        plugin_options: merged_opts.map(String::from),
    };

    // Wrap plugin in counting `TapPlugin` so per-TCP connection byte flow
    // + close-kind become visible in `bridge.log`. Two gates compose:
    //   - `AppConfig.diagnostic_plugin_tap` via `ProxyConfig` IPC field
    //     (reaches service mode).
    //   - `HOLE_BRIDGE_PLUGIN_TAP=1` env var (dev shell only — env vars
    //     don't survive into SCM/launchd contexts).
    // Off by default; the extra loopback hop is cheap on debug-mode
    // reproduction but inappropriate at browser-traffic scale.
    let tap_source = resolve_tap_source(diagnostic_tap);
    let plugin: Box<dyn garter::ChainPlugin> = if matches!(tap_source, TapSource::None) {
        Box::new(plugin)
    } else {
        tracing::info!(plugin = plugin_name, %tap_source, "wrapping plugin in TapPlugin");
        Box::new(garter::TapPlugin::wrap(Box::new(plugin)))
    };

    let runner = garter::ChainRunner::new()
        .add(plugin)
        .cancel_token(chain_cancel.clone())
        .on_ready(ready_tx);

    // Owned from the spawn on: a failed readiness ends the chain (awaited), and a drop of this future ends it too.
    let task = ChainTask {
        handle: tokio::spawn(async move { runner.run(env).await }),
        cancel: chain_cancel,
    };

    let (task, ready) = ready_or_end(task, ready_rx, &start_cancel).await?;
    Ok((task, ready.listen, ready.transports))
}

/// The chain's readiness, or an error after the chain has ended: every failure awaits [`ChainTask::end`] before it
/// returns, so the chain's runner is gone and starts no further plugin by the time the start reports the failure
/// and the teardown reaps.
async fn ready_or_end(
    task: ChainTask,
    ready_rx: oneshot::Receiver<Result<garter::ChainReady, garter::StartError>>,
    start_cancel: &CancellationToken,
) -> Result<(ChainTask, garter::ChainReady), ProxyError> {
    match await_ready(ready_rx, start_cancel).await {
        Ok(ready) => Ok((task, ready)),
        Err(e) => {
            task.end().await;
            Err(e)
        }
    }
}

/// Race readiness against the bridge cancel: if the user cancels the start mid-spawn, return
/// [`ProxyError::Cancelled`] so the caller short-circuits cleanly instead of waiting up to [`READINESS_TIMEOUT`]
/// for a chain it no longer wants. `ready_rx` yields `Result<ChainReady, StartError>` (per-plugin readiness
/// aggregated by the runner); the timeout adds one `Result` layer and the channel another.
async fn await_ready(
    ready_rx: oneshot::Receiver<Result<garter::ChainReady, garter::StartError>>,
    start_cancel: &CancellationToken,
) -> Result<garter::ChainReady, ProxyError> {
    tokio::select! {
        biased;
        _ = start_cancel.cancelled() => Err(ProxyError::Cancelled),
        // sync-exception(external-event; docs/contributing/testing.md#no-synchronization-by-elapsed-time):
        // READINESS_TIMEOUT is the terminal failure-to-human bound for a plugin subprocess
        // that may never become ready (wedged child); it is NOT intra-process sync.
        // Cooperative cancel via the biased cancel arm above is the primary escape; this
        // timeout only bounds the genuinely-stuck case.
        r = tokio::time::timeout(READINESS_TIMEOUT, ready_rx) => match r {
            Ok(Ok(Ok(chain_ready))) => Ok(chain_ready),
            // The only retryable start class: a plugin reported it could
            // not bind its listener. Surface as `ProxyError::BindRace` so
            // `bind_ephemeral` (via `proxy_err_to_io_err`) retries on a
            // fresh port. The errno is preserved for `bridge.log`.
            Ok(Ok(Err(garter::StartError::BindConflict { errno, addr }))) => Err(ProxyError::BindRace { errno, addr }),
            // Terminal start failure (config error, upstream-dial failure,
            // bare process exit) — never retried.
            Ok(Ok(Err(garter::StartError::Fatal { detail, .. }))) => {
                Err(ProxyError::Plugin(format!("plugin failed to start: {detail}")))
            }
            Ok(Err(_)) => Err(ProxyError::Plugin("plugin exited before becoming ready".into())),
            Err(_) => Err(ProxyError::Plugin(format!(
                "plugin did not become ready within {}s",
                READINESS_TIMEOUT.as_secs()
            ))),
        },
    }
}

/// Convert a [`ProxyError`] from `spawn_plugin_runner_at` into an
/// [`io::Error`](std::io::Error) so [`port_alloc::bind_ephemeral`] can classify it.
///
/// `spawn_plugin_runner_at` emits exactly three variants:
///
/// - [`ProxyError::BindRace`] (a plugin's `StartError::BindConflict`)
///   — synthesized into an `AddrInUse`-kind `io::Error` so
///   [`util::retry::is_bind_race`] classifies it as retryable and
///   `bind_ephemeral` allocates a fresh port. This is the load-bearing
///   case: a plugin that loses its local-port bind race gets retried
///   in-band like the in-process binders, instead of failing the start.
/// - [`ProxyError::Plugin`] (subprocess exit before ready, readiness
///   timeout, fatal start error) — a non-bind-race `io::Error::other`
///   so `bind_ephemeral` propagates it immediately. These are not bind
///   races we can in-band classify; the in-process probe step inside
///   `bind_ephemeral` already catches Windows excluded-range
///   disagreements before the subprocess spawn (stderr-based
///   classification of subprocess bind failures is open, bindreams/hole#304).
/// - [`ProxyError::Cancelled`] (bridge cancel observed mid-spawn)
///   — a non-bind-race `io::Error::other`; the outer `start_plugin_chain`
///   distinguishes it via `cancel.is_cancelled()` to re-emit the
///   canonical variant.
///
/// The `unreachable!` arm is the contract guard for any OTHER variant.
fn proxy_err_to_io_err(e: ProxyError) -> std::io::Error {
    match e {
        ProxyError::BindRace { errno, addr } => {
            // Synthesize an AddrInUse-kind io::Error DIRECTLY so is_bind_race
            // (which keys on ErrorKind, not raw_os_error) classifies it on
            // every OS regardless of the platform-native errno value
            // (errno 48 is AddrInUse on macOS but garbage on Windows). The
            // errno is preserved in the message for bridge.log diagnostics.
            std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("plugin bind conflict on {addr} (errno {errno})"),
            )
        }
        ProxyError::Plugin(msg) => std::io::Error::other(msg),
        ProxyError::Cancelled => std::io::Error::other("plugin spawn cancelled"),
        other => {
            unreachable!("spawn_plugin_runner_at only emits ProxyError::BindRace, ProxyError::Plugin, or ProxyError::Cancelled, got: {other}")
        }
    }
}

/// Why no resolver is pinned, in the words of the reason itself — "no resolver
/// answered" is false for a literal server entry, where none was ever asked.
fn unpinned_reason(ech_doh: Option<&crate::dns::ech::EchDoh>) -> &'static str {
    use crate::dns::ech::PinSource;
    match ech_doh.map(|e| e.source) {
        Some(PinSource::NoQueryNeeded) => "the server entry is a literal IP, so no resolver was consulted",
        Some(PinSource::SecureBootstrapFailed) => "no configured resolver completed a DoH exchange",
        Some(PinSource::ResolverDeselected) => "the cached resolver is no longer configured",
        Some(PinSource::Answered(_)) | None => {
            debug_assert!(false, "unpinned_reason is only reached for an unpinned EchDoh");
            "no resolver is pinned"
        }
    }
}

/// Whether Hole's OWN `ech_doh` outranks (and should replace) an operator's
/// existing `ech-doh` value already present in `plugin_opts`: only a resolver
/// that ANSWERED the bootstrap, or a name-authority operator value carrying
/// the plaintext-DNS leak Hole's own pin exists to close. Against an
/// IP-literal operator value with an unpinned Hole guess, the operator's own
/// choice stands. The ONE formula both `inject_plugin_directives` (decides
/// whether to STRIP the operator's entry) and `ech_doh_will_reach_ex_ray`
/// (decides whether Hole's directive — appended either way — is what
/// actually reaches ex-ray) read, so the two can never silently disagree.
fn hole_ech_doh_outranks(ech_doh: &crate::dns::ech::EchDoh, config_value: &str) -> bool {
    ech_doh.is_pinned() || crate::dns::ech::authority_is_a_name(config_value)
}

/// Which `ech-doh` value (if any) will actually reach ex-ray once
/// `inject_plugin_directives` runs — computed ONCE inside it, so
/// `ProxyManager`'s cover-permit and residual-warning decisions and the
/// actual plugin spawn always agree on the same answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EffectiveEchDoh {
    /// Nothing will be fetched: a plugin that does not take Hole's directives,
    /// an options string ex-ray cannot parse, no `ech-doh` from any source, or
    /// any `ech-doh` rendered inert by `ech=never` or by no TLS-enabled domain
    /// SNI. A configuration ex-ray rejects outright (`ex_ray_fatal_config_error`)
    /// is `None` too, though there the plugin exits before dialing anything and
    /// the connection fails.
    None,
    /// Hole's own `ech_doh` is the value ex-ray will fetch.
    Holes,
    /// An OPERATOR's own `ech-doh` (already in `plugin_opts`, not displaced
    /// by Hole's) is the value ex-ray will fetch instead — carried so a
    /// caller can name the address in a diagnostic. Hole's fail-closed cover
    /// never permits an operator-chosen address: the permit rests on
    /// config-authorship trust — Hole itself authored the address (see
    /// `hole_bridge::dns::ech::EchDoh`'s doc) — and an operator-supplied
    /// address carries no such guarantee, so permitting it would be a real
    /// widening. A covered start with this outcome is therefore a disclosed
    /// residual: ex-ray will dial an address the cover does not permit and
    /// can stall.
    Operators(String),
}

/// Whether ex-ray will actually receive HOLE'S `ech_doh` as the winning
/// `ech-doh=` value once `inject_plugin_directives` runs on this exact
/// `(plugin, opts)` pair. Test-only: production code (`ProxyManager`)
/// reads the full [`EffectiveEchDoh`] off [`effective_ech_doh`] directly, so
/// it can ALSO warn about the `Operators` case — this bool-only view is a
/// convenience for tests that only care about the `Holes` outcome.
#[cfg(test)]
pub(crate) fn ech_doh_will_reach_ex_ray(
    plugin: &PluginDescriptor,
    opts: Option<&str>,
    ech_doh: Option<&crate::dns::ech::EchDoh>,
) -> bool {
    matches!(effective_ech_doh(plugin, opts, ech_doh), EffectiveEchDoh::Holes)
}

/// Which `ech-doh` value ex-ray will actually dial for this exact
/// `(plugin, opts, ech_doh)` triple: a PURE query, no logging. It shares
/// [`classify_ech_doh`] with `inject_plugin_directives`, so the permit
/// derivation and the plugin spawn read the same parse and the same outrank
/// decision, but it does not re-trigger `inject_plugin_directives`'s
/// `tracing::warn!` calls. A malformed `opts` string reads as
/// `None` too: the same input makes `inject_plugin_directives` return `Err`,
/// so the plugin chain never starts.
pub(crate) fn effective_ech_doh(
    plugin: &PluginDescriptor,
    opts: Option<&str>,
    ech_doh: Option<&crate::dns::ech::EchDoh>,
) -> EffectiveEchDoh {
    if !plugin.takes_hole_directives {
        return EffectiveEchDoh::None;
    }
    let Ok(segments) = garter::split_plugin_options(opts.unwrap_or_default()) else {
        return EffectiveEchDoh::None;
    };
    classify_ech_doh(&segments, ech_doh).0
}

/// The `ech-doh` Hole would tell `plugin`, derived from `dns` and the `pin` the
/// server resolution produced. `None` for a start with no plugin or one whose
/// descriptor does not take Hole's directives: no fetch exists to name a
/// resolver for, and an "unpinned ECH lookup" warning would name an exposure
/// that does not exist. Also `None` for a plugin that takes them when there is
/// no resolver to name (`dns.servers` empty and no pin): [`ech_doh_url`]'s
/// answer passes through.
///
/// [`ech_doh_url`]: crate::dns::ech::ech_doh_url
///
/// The one derivation both `start_cancellable` and the server test make, so the
/// directive gate cannot be read differently by the two.
pub(crate) fn derive_ech_doh(
    plugin: Option<&PluginDescriptor>,
    dns: &hole_common::config::DnsConfig,
    pin: crate::dns::ech::PinSource,
) -> Option<crate::dns::ech::EchDoh> {
    if !plugin.is_some_and(|p| p.takes_hole_directives) {
        return None;
    }
    let derived = crate::dns::ech::ech_doh_url(dns, pin);
    tracing::debug!(ech_doh = ?derived, ?pin, "ech-doh source");
    if matches!(pin, crate::dns::ech::PinSource::ResolverDeselected) {
        tracing::warn!("covered retry: the cached DoH resolver is no longer configured; the ECH lookup is unpinned");
    }
    derived
}

/// ex-ray's own default for the `host` option (`crates/ex-ray/config.go`) — a
/// real DOMAIN, not "no SNI". An absent `host` segment is NOT the same as an
/// unreachable config. `ex_ray_default_host_matches_vendored_config_go` pins it
/// against the vendored Go source by text.
const EX_RAY_DEFAULT_HOST: &str = "cloudfront.com";

/// Whether ex-ray would refuse to start with this segment set, so it never reports ready or dials: its config build
/// rejects it, or under ech=always its startup ECH lookup name is not a domain. Mirrors `parseOptsIntoFlags`
/// (options.go, main.go), `registerTCPKeepAlive` and `generateConfig` (config.go), `core.New` and main.go's startup
/// ECH lookup, checking in ex-ray's own order. Returns the first rejecting key; among segments sharing a key the first
/// wins, as `Args.Get` does.
///
/// Not modelled (reasons: the ECH-config reachability gate in docs/contributing/architecture/kill-switch.md):
/// - `loglevel`: `inject_plugin_directives` always replaces it.
/// - `cert`/`certRaw`/`key` content: needs file I/O; only presence without TLS is checked.
/// - Whether a `server`-mode listener fetches ECH configs while serving. Its startup makes no ECH lookup.
fn ex_ray_fatal_config_error(
    segments: &[garter::OptionSegment<'_>],
    ech_doh: Option<&crate::dns::ech::EchDoh>,
) -> Option<&'static str> {
    // parseOptsIntoFlags, in its own internal order. `mux`, `tcp-keepalive` (parseIntOption): must parse.
    for key in ["mux", "tcp-keepalive"] {
        if segments
            .iter()
            .find(|s| s.key == key)
            .is_some_and(|s| ex_ray_flag_value(s).parse::<i64>().is_err())
        {
            return Some(key);
        }
    }
    // `tls` (parseBoolOption): a present value must be "1".
    if segments
        .iter()
        .find(|s| s.key == "tls")
        .is_some_and(|s| ex_ray_flag_value(s) != "1")
    {
        return Some("tls");
    }
    // `host`, `path` (parseStringOption, emptyOK=false): present but empty is fatal.
    for key in ["host", "path"] {
        if segments
            .iter()
            .find(|s| s.key == key)
            .is_some_and(|s| ex_ray_flag_value(s).is_empty())
        {
            return Some(key);
        }
    }
    // `server`, `fastOpen`, `__android_vpn` (parseBoolOption).
    for key in ["server", "fastOpen", "__android_vpn"] {
        if segments
            .iter()
            .find(|s| s.key == key)
            .is_some_and(|s| ex_ray_flag_value(s) != "1")
        {
            return Some(key);
        }
    }
    // `fwmark` (parseIntOption): must parse.
    if segments
        .iter()
        .find(|s| s.key == "fwmark")
        .is_some_and(|s| ex_ray_flag_value(s).parse::<i64>().is_err())
    {
        return Some("fwmark");
    }
    // `ech` (parseEnumOption): closed vocabulary, checked whether or not TLS is on.
    let ech = segments.iter().find(|s| s.key == "ech").map(ex_ray_flag_value);
    if let Some(v) = ech {
        if !matches!(v, "never" | "auto" | "always") {
            return Some("ech");
        }
    }
    // `ech-doh` (parseURLOption): a non-empty value must be an https URL with a host. Checked only when the
    // config's value is the one ex-ray reads; Hole's own (well-formed) value replaces it when it displaces it.
    if let Some(s) = segments.iter().find(|s| s.key == "ech-doh") {
        let v = ex_ray_flag_value(s);
        if !v.is_empty() && !ech_doh_displaces(segments, ech_doh) && !ex_ray_value_is_https_url(v) {
            return Some("ech-doh");
        }
    }

    // registerTCPKeepAlive: `tcp-keepalive` range check, skipped under `server` (generateConfig repeats it below).
    let server_present = segments.iter().any(|s| s.key == "server");
    if !server_present
        && segments.iter().find(|s| s.key == "tcp-keepalive").is_some_and(|s| {
            !ex_ray_flag_value(s)
                .parse::<i64>()
                .is_ok_and(|v| (0..=32767).contains(&v))
        })
    {
        return Some("tcp-keepalive");
    }
    // main.go's cross-assign: under `*server` the `localX` and `remoteX` KEYS swap flags, so which key reaches
    // listenAddr (the listener) and which reaches generateConfig (the upstream) swaps too. The checks run in
    // ex-ray's order: listenAddr (port, then address), then generateConfig (port, then address), so the key
    // returned is the one ex-ray fails on first.
    let (listen_port_key, listen_addr_key, upstream_port_key, upstream_addr_key) = if server_present {
        ("remotePort", "remoteAddr", "localPort", "localAddr")
    } else {
        ("localPort", "localAddr", "remotePort", "remoteAddr")
    };
    // config.go listenAddr: `net.PortFromString`, nonzero.
    if segments
        .iter()
        .find(|s| s.key == listen_port_key)
        .is_some_and(|s| !matches!(ex_ray_parses_as_uint32(ex_ray_flag_value(s)), Some(p) if p != 0 && p <= 65535))
    {
        return Some(listen_port_key);
    }
    // config.go listenAddr: one IP literal.
    if segments
        .iter()
        .find(|s| s.key == listen_addr_key)
        .is_some_and(|s| ex_ray_local_addr_is_invalid(ex_ray_flag_value(s)))
    {
        return Some(listen_addr_key);
    }

    // generateConfig: the upstream port, same rule as the listen port.
    if segments
        .iter()
        .find(|s| s.key == upstream_port_key)
        .is_some_and(|s| !matches!(ex_ray_parses_as_uint32(ex_ray_flag_value(s)), Some(p) if p != 0 && p <= 65535))
    {
        return Some(upstream_port_key);
    }
    // generateConfig: the upstream address must not normalize to an empty domain or an unspecified IP.
    if segments
        .iter()
        .find(|s| s.key == upstream_addr_key)
        .is_some_and(|s| ex_ray_remote_addr_is_invalid(ex_ray_flag_value(s)))
    {
        return Some(upstream_addr_key);
    }
    // generateConfig: `mux`, `fwmark` range check (uint32Opt).
    for key in ["mux", "fwmark"] {
        if segments.iter().find(|s| s.key == key).is_some_and(|s| {
            !ex_ray_flag_value(s)
                .parse::<i64>()
                .is_ok_and(|v| (0..=i64::from(u32::MAX)).contains(&v))
        }) {
            return Some(key);
        }
    }
    // generateConfig: `mode` is a closed enum.
    let mode = segments.iter().find(|s| s.key == "mode").map(ex_ray_flag_value);
    if let Some(v) = mode {
        if !matches!(v, "websocket" | "quic") {
            return Some("mode");
        }
    }
    let tls_enabled = segments.iter().any(|s| s.key == "tls") || mode == Some("quic");
    // generateConfig: `ech=always` without TLS, and cert material without TLS.
    if ech == Some("always") && !tls_enabled {
        return Some("ech");
    }
    let cert_material_present = ["cert", "certRaw", "key"].iter().any(|key| {
        segments
            .iter()
            .find(|s| s.key == *key)
            .is_some_and(|s| !ex_ray_flag_value(s).is_empty())
    });
    if !tls_enabled && cert_material_present {
        return Some("cert");
    }
    // generateConfig: the `tcp-keepalive` range check the `server` case skipped above.
    if server_present
        && segments.iter().find(|s| s.key == "tcp-keepalive").is_some_and(|s| {
            !ex_ray_flag_value(s)
                .parse::<i64>()
                .is_ok_and(|v| (0..=32767).contains(&v))
        })
    {
        return Some("tcp-keepalive");
    }
    // buildTLSConfig: `ech=always` needs a non-empty resolved `ech-doh`.
    if ech == Some("always") && tls_enabled && resolved_ech_doh_is_empty(segments, ech_doh) {
        return Some("ech-doh");
    }

    // core.New: websocket `mux` concurrency must be 0 or within the Mux.Cool limit (quic never reads it).
    if mode != Some("quic") && !server_present {
        let mux = segments
            .iter()
            .find(|s| s.key == "mux")
            .and_then(|s| ex_ray_flag_value(s).parse::<i64>().ok())
            .unwrap_or(1);
        if mux != 0 && !(1..=1024).contains(&mux) {
            return Some("mux");
        }
    }
    // main.go's startup ECH lookup (`tls.PrefetchECH`), after `server.Start`: under ech=always a client's lookup
    // name must be a domain. ex-ray sets no ECH query domain, so the name is the server name or its fallback.
    if ech == Some("always")
        && tls_enabled
        && !server_present
        && !v2ray_core_parses_as_a_domain(ex_ray_lookup_name(segments))
    {
        return Some("host");
    }
    None
}

/// The TLS server name ex-ray's client resolves (`parseServerName`): `host`, else [`EX_RAY_DEFAULT_HOST`], with a
/// leading [`V2RAY_CORE_EXP_8357_PREFIX`] stripped. An unstripped name can read as a domain (e.g.
/// "experiment:8357203.0.113.5") while the stripped one ex-ray uses is an IP.
fn ex_ray_server_name<'a>(segments: &'a [garter::OptionSegment<'_>]) -> &'a str {
    let host = segments
        .iter()
        .find(|s| s.key == "host")
        .map_or(EX_RAY_DEFAULT_HOST, ex_ray_flag_value);
    host.strip_prefix(V2RAY_CORE_EXP_8357_PREFIX).unwrap_or(host)
}

/// The name a client's ECH lookup is made for: [`ex_ray_server_name`], else, when that strips to nothing, the
/// destination every dial goes to, `remoteAddr` (`WithDestination`). An absent `remoteAddr` falls back to Hole's own
/// `SS_REMOTE_HOST` (env, invisible here), but is ALWAYS an IP literal in Hole's own spawn path
/// (`garter::binary::sip003_env` passes an already-resolved `SocketAddr`), so treating an absent value as `""` here is safe.
fn ex_ray_lookup_name<'a>(segments: &'a [garter::OptionSegment<'_>]) -> &'a str {
    let name = ex_ray_server_name(segments);
    if !name.is_empty() {
        return name;
    }
    segments
        .iter()
        .find(|s| s.key == "remoteAddr")
        .map_or("", ex_ray_flag_value)
}

/// The `ech-doh` value ex-ray will actually receive, reduced to just
/// "empty or not": the same precedence [`classify_ech_doh`] resolves for
/// its `effective` result (Hole's own URL wins when it outranks the
/// config's or none competes; otherwise the config's own, first-wins).
/// [`classify_ech_doh`] itself calls [`ech_fetch_is_reachable`], which calls
/// [`ex_ray_fatal_config_error`] — this is recomputed independently, from
/// the same segments and `ech_doh`, rather than threaded through, so that
/// path never cycles back through `classify_ech_doh`.
fn resolved_ech_doh_is_empty(
    segments: &[garter::OptionSegment<'_>],
    ech_doh: Option<&crate::dns::ech::EchDoh>,
) -> bool {
    let config_ech_doh = segments.iter().find(|s| s.key == "ech-doh");
    let displaces = ech_doh_displaces(segments, ech_doh);
    if let Some(e) = ech_doh.filter(|_| config_ech_doh.is_none() || displaces) {
        debug_assert!(
            !e.url.is_empty(),
            "EchDoh::url is never empty by construction (doh_url_for_ip) — if it ever is, this \
             arm would silently under-report ech=always as reachable"
        );
        false // Hole's own URL wins; always non-empty by construction.
    } else {
        config_ech_doh.map(ex_ray_flag_value).is_none_or(str::is_empty)
    }
}

/// Whether ex-ray's own port parser (`net.PortFromString`/`strconv.ParseUint`
/// for `localPort`/`remotePort`, base 10, 32-bit) would accept `v` — NOT the
/// same set Rust's `u32::from_str` accepts: Go's `ParseUint` rejects a
/// leading `+` (`"+8080"` is `invalid syntax`), while Rust's parser allows
/// one (`"+8080".parse::<u32>()` is `Ok(8080)`); verified against both
/// toolchains directly, not assumed. `v.parse()` alone would therefore
/// UNDER-report `ex_ray_fatal_config_error`'s port checks on a signed value
/// ex-ray itself rejects.
fn ex_ray_parses_as_uint32(v: &str) -> Option<u32> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<u32>().ok()
}

/// Whether ex-ray will even ATTEMPT an ECH-config fetch for this segment
/// set, independent of which `ech-doh` value would win. Neither the cover
/// permit, the residual-stall warning, nor `inject_plugin_directives`'s own
/// ECH-posture logging may treat a fetch that provably cannot happen as one
/// that will — four independent conditions, each first-wins (matching
/// `Args.Get`):
/// - [`ex_ray_fatal_config_error`] is `Some` — the whole plugin process
///   exits before it ever starts, so no dial of any kind happens. This also
///   covers an EXPLICITLY EMPTY `host=`: `parseStringOption(..., "host",
///   ..., emptyOK: false)` rejects it at parse time, so `*host` can never
///   actually BE `""` this way when `buildTLSConfig` runs.
/// - `ech=never` short-circuits ECH entirely before it ever looks at
///   `ech-doh` (config.go).
/// - TLS must be enabled at all — an explicit `tls` flag, or `mode=quic`
///   forcing it on — since `buildTLSConfig` (which contains the whole `ech`
///   switch) is called only when `tlsEnabled`; a plain non-quic transport
///   (e.g. `mode=websocket` with no `tls`) never calls it.
/// - `ApplyECH` bails before dialing DoH unless the TLS `ServerName` is a
///   DOMAIN: ex-ray sets `tlsConfig.ServerName = *host` directly, and an
///   ABSENT `host` falls back to ex-ray's own [`EX_RAY_DEFAULT_HOST`], a
///   real domain, so it's reachable. An EXPLICIT `host=<value>` wins
///   outright, domain or not — EXCEPT that `GetTLSConfig` resolves
///   `config.ServerName` via `parseServerName` before `ApplyECH` ever reads
///   it, which strips a literal [`V2RAY_CORE_EXP_8357_PREFIX`] prefix
///   first. If THAT strip leaves `*host` empty (only when `*host` is
///   EXACTLY the bare prefix — an explicit `host=` alone is already fatal,
///   above), `config.ServerName` is NOT `""`: `GetTLSConfig` applies
///   `WithDestination` (an `Option` in its `opts...` — the websocket client
///   dialer always passes one) BEFORE the `parseServerName` assignment,
///   and `WithDestination` only ever fills an ALREADY-`""` `ServerName`
///   from the dial destination — so the empty-after-strip case reaches
///   `ApplyECH` with `remoteAddr` as its SNI, same first-wins rule as every
///   other key here (third_party/v2ray-core/transport/internet/tls/config.go
///   and `ech.go`; `websocket/dialer.go` passes the option).
///
/// Every flag read here goes through [`ex_ray_flag_value`] rather than
/// `OptionSegment::value` — see its doc. For `host` the divergence is
/// load-bearing — see `EX_RAY_DEFAULT_HOST`'s doc.
fn ech_fetch_is_reachable(segments: &[garter::OptionSegment<'_>], ech_doh: Option<&crate::dns::ech::EchDoh>) -> bool {
    if ex_ray_fatal_config_error(segments, ech_doh).is_some() {
        return false;
    }
    let ech = segments.iter().find(|s| s.key == "ech").map(ex_ray_flag_value);
    if ech == Some("never") {
        return false;
    }
    let mode = segments.iter().find(|s| s.key == "mode").map(ex_ray_flag_value);
    let tls_enabled = segments.iter().any(|s| s.key == "tls") || mode == Some("quic");
    tls_enabled && v2ray_core_parses_as_a_domain(ex_ray_lookup_name(segments))
}

/// v2ray-core's `Config.parseServerName` strips this literal prefix from the
/// TLS `ServerName` before `ApplyECH` (and `GetTLSConfig` generally) ever
/// reads it (third_party/v2ray-core/transport/internet/tls/config.go).
/// Pinned against the vendored source by
/// `ech_and_mode_enums_match_vendored_config_go`.
const V2RAY_CORE_EXP_8357_PREFIX: &str = "experiment:8357";

/// A segment's value the way ex-ray's own parser reads it (see
/// [`garter::OptionSegment::has_value`]), not the raw `garter` decode.
fn ex_ray_flag_value<'a>(s: &'a garter::OptionSegment<'_>) -> &'a str {
    if s.has_value {
        &s.value
    } else {
        "1"
    }
}

/// Mirrors v2ray-core's `net.ParseAddress` normalization
/// (third_party/v2ray-core/common/net/address.go): strips ONE matched
/// `[...]` bracket pair, then trims surrounding whitespace ONLY when the
/// first or last byte isn't alphanumeric.
fn v2ray_core_normalize(value: &str) -> &str {
    let bytes = value.as_bytes();
    let unbracketed = if !bytes.is_empty() && bytes[0] == b'[' && bytes[bytes.len() - 1] == b']' {
        &value[1..value.len() - 1]
    } else {
        value
    };
    let ub = unbracketed.as_bytes();
    let needs_trim = !ub.is_empty() && (!ub[0].is_ascii_alphanumeric() || !ub[ub.len() - 1].is_ascii_alphanumeric());
    if needs_trim {
        unbracketed.trim()
    } else {
        unbracketed
    }
}

/// Whether `value` parses as a v2ray-core DOMAIN address (non-empty, not an
/// IP) once normalized as [`v2ray_core_normalize`]. An empty result
/// (whether from the input or after normalization) is never a domain —
/// `echCacheDomain`'s own caller excludes it explicitly.
fn v2ray_core_parses_as_a_domain(value: &str) -> bool {
    let normalized = v2ray_core_normalize(value);
    !normalized.is_empty() && normalized.parse::<std::net::IpAddr>().is_err()
}

/// Whether `value` parses as a v2ray-core IP-family address once normalized
/// as [`v2ray_core_normalize`] — used by [`ex_ray_fatal_config_error`] for
/// `localAddr`'s `listenAddr` check, which requires an IP literal.
fn v2ray_core_parses_as_an_ip(value: &str) -> bool {
    v2ray_core_normalize(value).parse::<std::net::IpAddr>().is_ok()
}

/// Whether ex-ray's `listenAddr` (config.go, called from main() before the
/// bind) would reject `value` for `localAddr`: not exactly one
/// (`|`-free) address, or not an IP literal once normalized.
fn ex_ray_local_addr_is_invalid(value: &str) -> bool {
    value.contains('|') || !v2ray_core_parses_as_an_ip(value)
}

/// Whether ex-ray's `generateConfig` (config.go) would reject `value` for
/// `remoteAddr`: an empty domain (normalizes to `""`, `ParseAddress`'s own
/// domain fallback), or the unspecified IP (`0.0.0.0`/`::`) — freedom's
/// destination override would otherwise dial nowhere honestly.
///
/// `IpAddr::to_canonical()` folds an IPv4-mapped IPv6 literal
/// (`::ffff:0.0.0.0`) to plain IPv4 BEFORE the unspecified test, mirroring
/// v2ray-core's own `IPAddress()` constructor (third_party/v2ray-core/common/net/address.go,
/// which folds when `bytes[:10]==0 && [10]==[11]==0xff`). Without the fold,
/// `Ipv6Addr::is_unspecified()` (`octets() == [0; 16]`) misses it.
fn ex_ray_remote_addr_is_invalid(value: &str) -> bool {
    let normalized = v2ray_core_normalize(value);
    match normalized.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_canonical().is_unspecified(),
        Err(_) => normalized.is_empty(),
    }
}

/// Whether ex-ray's `parseURLOption(opts, "ech-doh", ...)` (options.go)
/// would accept `v` as a well-formed DoH URL: `url.Parse` succeeding, an
/// `https` scheme, and a non-empty host. Only checked for the CONFIG's own
/// `ech-doh` value, and only when it is NOT displaced by Hole's own — see
/// [`ex_ray_fatal_config_error`]'s `ech-doh` bullet, which means a FALSE
/// negative here (this function says "well-formed" for something Go's
/// `net/url` would reject) can only ever suppress the never-permitted
/// `EffectiveEchDoh::Operators` residual-stall diagnostic — the fail-closed
/// cover never permits an operator-chosen address regardless, so it cannot
/// widen the permit. A FALSE positive (rejecting something Go accepts)
/// WOULD be unsafe here (an under-permit masquerading as an over-cautious
/// fatal), so this is deliberately a lenient superset check — a
/// case-insensitive `https://` prefix plus a non-empty authority segment up
/// to the first `/`, `?`, or `#` — rather than a byte-exact port of Go's
/// `net/url.Parse`: the `url` crate's stricter WHATWG parser rejects
/// syntax Go accepts (verified: Go accepts `https://999.1.1.1/` and
/// `https://1.2.3.4.5/dns-query`, the `url` crate errors on both with
/// `InvalidIpv4Address`), which would have been the unsafe direction.
fn ex_ray_value_is_https_url(v: &str) -> bool {
    let Some(rest) = v
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| &v[8..])
    else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    !rest[..authority_end].is_empty()
}

/// The `segments`-based wrapper around [`hole_ech_doh_outranks`] — extracts
/// the operator's own `ech-doh` value (if any) and applies the same
/// precedence formula (see that function's doc for the why). Shared by
/// [`classify_ech_doh`] (where it also decides which keys
/// `inject_plugin_directives` strips) and [`resolved_ech_doh_is_empty`]
/// (which needs the same precedence but, being reachable from
/// `ex_ray_fatal_config_error` via `ech_fetch_is_reachable`, cannot call
/// `classify_ech_doh` itself without cycling).
fn ech_doh_displaces(segments: &[garter::OptionSegment<'_>], ech_doh: Option<&crate::dns::ech::EchDoh>) -> bool {
    let config_ech_doh = segments.iter().find(|s| s.key == "ech-doh");
    match (ech_doh, config_ech_doh) {
        (Some(e), Some(s)) => hole_ech_doh_outranks(e, ex_ray_flag_value(s)),
        _ => false,
    }
}

/// The `(EffectiveEchDoh, displaces)` decision shared by [`effective_ech_doh`]
/// (reads only the first element) and `inject_plugin_directives` (reads
/// both: `displaces` decides which keys to strip) — see `effective_ech_doh`'s
/// doc for why the parse itself is NOT similarly shared (the logging that
/// must stay spawn-side-only lives one level up, in
/// `inject_plugin_directives`, past where `segments` is produced).
fn classify_ech_doh(
    segments: &[garter::OptionSegment<'_>],
    ech_doh: Option<&crate::dns::ech::EchDoh>,
) -> (EffectiveEchDoh, bool) {
    let config_ech_doh = segments.iter().find(|s| s.key == "ech-doh");
    let displaces = ech_doh_displaces(segments, ech_doh);

    if !ech_fetch_is_reachable(segments, ech_doh) {
        return (EffectiveEchDoh::None, displaces);
    }

    // ex-ray only arms ECH_DOHserver when the value is non-empty
    // (config.go: `if *echDoh != "" { tlsConfig.Ech_DOHserver =
    // *echDoh }`) — an EMPTY operator value is inert, same as no `ech-doh`
    // at all. A BARE `ech-doh` (no `=`) is different: it reads as ex-ray's
    // own literal `"1"` (args.go), not an empty string, and `parseURLOption`
    // (options.go) rejects any non-empty value that isn't a well-formed
    // `https://` URL — so a bare `ech-doh` is FATAL, not inert;
    // `ech_fetch_is_reachable`'s check above (which reads
    // `ex_ray_fatal_config_error`) already routes it to `None` before this
    // line is ever reached.
    let effective = if ech_doh.is_some() && (config_ech_doh.is_none() || displaces) {
        EffectiveEchDoh::Holes
    } else if let Some(v) = config_ech_doh.map(ex_ray_flag_value).filter(|v| !v.is_empty()) {
        EffectiveEchDoh::Operators(v.to_string())
    } else {
        EffectiveEchDoh::None
    };
    (effective, displaces)
}

/// Merge Hole's directives into `opts`: `loglevel=debug` always, and `ech-doh`
/// when `ech_doh` is `Some`. Hole's `loglevel` replaces any operator copy. Its
/// `ech-doh` replaces the operator's only when it outranks it
/// ([`hole_ech_doh_outranks`]); otherwise the operator's stands and Hole's is
/// still appended, behind it. ex-ray's `Args.Get` is first-wins, so an appended
/// duplicate would silently lose to a user's, and postern writes `ech-doh`
/// before Hole ever sees the string. `ech` is never touched: `ech=always` sets
/// `RequireEch`, and dropping a user's mode would silently downgrade a
/// deliberate fail-closed posture.
///
/// Only a plugin whose descriptor sets `takes_hole_directives` receives these;
/// any other gets its options validated and passed through untouched.
/// `v2ray-plugin` resolves to the first-party `ex-ray` binary, a config may
/// also name `ex-ray` directly, and `galoshes` ignores the keys itself but
/// forwards the whole options string to its inner ex-ray.
///
/// Emits the ECH-posture `tracing::warn!` lines — called exactly once per
/// actual plugin spawn (`start_plugin_chain`); the permit-derivation query
/// [`effective_ech_doh`] deliberately does NOT call this, to avoid
/// double-emitting them (see that function's doc).
fn inject_plugin_directives(
    plugin: &PluginDescriptor,
    opts: Option<&str>,
    ech_doh: Option<&crate::dns::ech::EchDoh>,
) -> Result<Option<String>, ProxyError> {
    let plugin_name = plugin.name;
    let opts_str = opts.unwrap_or_default();
    // Refuse rather than forward — see `ProxyError::MalformedPluginOptions`.
    // Position only in the message; a segment can carry a secret.
    let segments = garter::split_plugin_options(opts_str)
        .map_err(|e| ProxyError::MalformedPluginOptions(format!("{plugin_name}: {e}")))?;
    // Validated above either way: a malformed string must not reach the spawner
    // just because the plugin takes no directives.
    if !plugin.takes_hole_directives {
        return Ok(opts.map(str::to_string));
    }

    let (_effective, displaces) = classify_ech_doh(&segments, ech_doh);
    let config_ech_doh = segments.iter().find(|s| s.key == "ech-doh");
    // Strip only what we are about to set, so an override never becomes
    // a deletion. Keys compare as the PLUGIN decodes them.
    let owned: &[&str] = if displaces {
        &["loglevel", "ech-doh"]
    } else {
        &["loglevel"]
    };

    // Which ECH source won, and how much is known about it. Every outcome
    // reaches ex-ray as one URL, so this is the only record of the choice.
    // `find`, not `any`: ex-ray reads the FIRST `ech`, so a later one
    // reporting a posture it will never apply would invert the line.
    let fail_closed = segments
        .iter()
        .find(|s| s.key == "ech")
        .is_some_and(|s| ex_ray_flag_value(s) == "always");
    // A rejected config crashes the WHOLE plugin, unconditionally on
    // whether any `ech-doh` is even configured — checked first, and
    // reported as its own condition: unlike every arm below, this is not
    // "ECH is off", it's "the connection attempt fails outright".
    if let Some(key) = ex_ray_fatal_config_error(&segments, ech_doh) {
        tracing::warn!(
            plugin = %plugin_name,
            invalid_key = key,
            "ex-ray will refuse to start: this plugin configuration is invalid ({key}) — the \
             plugin process exits before dialing anything, ECH-config fetch included"
        );
    } else {
        // Shared with `classify_ech_doh`.
        let reachable = ech_fetch_is_reachable(&segments, ech_doh);
        // ex-ray arms `Ech_DOHserver` only for a non-empty value.
        let config_ech_doh_value = config_ech_doh.filter(|s| !ex_ray_flag_value(s).is_empty());
        match (ech_doh, config_ech_doh_value) {
            _ if !reachable && (ech_doh.is_some() || config_ech_doh.is_some()) => tracing::warn!(
                plugin = %plugin_name,
                fail_closed,
                "ex-ray will never attempt an ECH-config fetch for this configuration (ech=never, \
                 or no TLS-enabled domain SNI); any ech-doh source is inert"
            ),
            (Some(_), Some(s)) if !displaces => tracing::warn!(
                plugin = %plugin_name,
                "{}, so the config's own name-free ech-doh stands: {}",
                unpinned_reason(ech_doh),
                s.raw
            ),
            (Some(e), _) if !e.is_pinned() => tracing::warn!(
                plugin = %plugin_name, fail_closed,
                "{}; the ECH lookup uses a resolver that has not been exercised: {}",
                unpinned_reason(ech_doh),
                e.url
            ),
            (Some(_), _) => {}
            // Stripping this would disarm ECH altogether, so it stands — but
            // a name authority is resolved over plaintext system DNS.
            (None, Some(s)) => tracing::warn!(
                plugin = %plugin_name,
                "no configured resolver to pin the ECH lookup to; the config's own ech-doh stands: {}", s.raw
            ),
            // ECH is armed only by `ech-doh`, so there is none. `ech=always`
            // can't reach here — `ex_ray_fatal_config_error` already routes
            // it through the fatal-config warning above (see that fn's
            // doc). No `fail_closed` field to report.
            (None, None) => tracing::warn!(plugin = %plugin_name, "no ech-doh from any source; ECH is off"),
        }
    }

    let directive = ech_doh.map(|e| format!("ech-doh={}", e.url));

    Ok(Some(garter::join_plugin_options(
        segments
            .iter()
            .filter(|s| !owned.contains(&s.key.as_str()))
            .map(|s| s.raw)
            .chain(["loglevel=debug"])
            .chain(directive.as_deref()),
    )))
}

#[cfg(test)]
mod inject_tests {
    use super::*;
    use crate::dns::ech::{EchDoh, PinSource};

    /// The merged options, or panic — for inputs that are not testing rejection.
    fn merged(plugin: &str, opts: Option<&str>, ech_doh: Option<&EchDoh>) -> Option<String> {
        inject_plugin_directives(bundled(plugin), opts, ech_doh).expect("well-formed options")
    }

    /// The descriptor of the bundled plugin `name`.
    fn bundled(name: &str) -> &'static PluginDescriptor {
        hole_common::plugin::lookup(name).unwrap_or_else(|| panic!("{name} is not a bundled plugin"))
    }

    /// A plugin that does not take Hole's directives, as no bundled one does today.
    const DIRECTIVE_LESS: PluginDescriptor = PluginDescriptor {
        name: "directive-less",
        binary_name: "directive-less",
        user_visible: false,
        alloc_protocols: util::port_alloc::Protocols::TCP,
        takes_hole_directives: false,
    };

    /// The IP `url`'s authority names, per `EchDoh::resolver`'s contract
    /// (Hole always constructs `url` FROM this address, in production) — or
    /// a placeholder when the fixture deliberately uses a NAME authority
    /// (e.g. to exercise `authority_is_a_name`'s injection-priority path):
    /// `resolver` is irrelevant to what those fixtures assert, only `url`
    /// and `source` are.
    fn ip_from_test_url(url: &str) -> IpAddr {
        url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .and_then(|h| h.trim_start_matches('[').trim_end_matches(']').parse().ok())
            .unwrap_or_else(|| "192.0.2.1".parse().expect("test IP literal"))
    }

    /// An `ech-doh` naming a resolver that ANSWERED the bootstrap.
    fn pinned(url: &str) -> EchDoh {
        EchDoh {
            url: url.to_string(),
            resolver: ip_from_test_url(url),
            source: PinSource::Answered(ip_from_test_url(url)),
        }
    }

    /// An `ech-doh` Hole guessed for the given reason, no resolver having answered.
    fn unpinned_for(url: &str, source: PinSource) -> EchDoh {
        EchDoh {
            url: url.to_string(),
            resolver: ip_from_test_url(url),
            source,
        }
    }

    fn unpinned(url: &str) -> EchDoh {
        unpinned_for(url, PinSource::SecureBootstrapFailed)
    }

    /// The WARN lines `inject_plugin_directives` emits for these arguments.
    fn warnings_for(plugin: &str, opts: Option<&str>, ech_doh: Option<&EchDoh>) -> String {
        use tracing_subscriber::layer::{Layer, SubscriberExt};
        let writer = crate::test_support::log_capture::VecWriter::new();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer.clone())
                .with_ansi(false)
                .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
        );
        {
            let _guard = garter::tracing_test::set_default_in_current_thread(subscriber);
            let _ = inject_plugin_directives(bundled(plugin), opts, ech_doh);
        }
        writer.snapshot_string()
    }

    #[skuld::test]
    fn v2ray_plugin_no_opts_gets_loglevel_debug() {
        assert_eq!(merged("v2ray-plugin", None, None).as_deref(), Some("loglevel=debug"));
    }

    #[skuld::test]
    fn v2ray_plugin_existing_opts_get_loglevel_appended() {
        assert_eq!(
            merged("v2ray-plugin", Some("host=example.com;path=/foo"), None).as_deref(),
            Some("host=example.com;path=/foo;loglevel=debug"),
        );
    }

    #[skuld::test]
    fn v2ray_plugin_user_loglevel_is_removed_not_shadowed() {
        // `Args.Get` is first-wins, so an appended duplicate would lose.
        assert_eq!(
            merged("v2ray-plugin", Some("loglevel=warning;path=/foo"), None).as_deref(),
            Some("path=/foo;loglevel=debug"),
        );
    }

    #[skuld::test]
    fn v2ray_plugin_trailing_semicolon_collapsed() {
        assert_eq!(
            merged("v2ray-plugin", Some("host=example.com;"), None).as_deref(),
            Some("host=example.com;loglevel=debug"),
        );
    }

    #[skuld::test]
    fn v2ray_plugin_empty_string_treated_as_no_opts() {
        assert_eq!(
            merged("v2ray-plugin", Some(""), None).as_deref(),
            Some("loglevel=debug")
        );
    }

    #[skuld::test]
    fn ex_ray_no_opts_gets_loglevel_debug() {
        assert_eq!(merged("ex-ray", None, None).as_deref(), Some("loglevel=debug"));
    }

    #[skuld::test]
    fn ex_ray_existing_opts_get_loglevel_appended() {
        assert_eq!(
            merged("ex-ray", Some("host=example.com;path=/foo"), None).as_deref(),
            Some("host=example.com;path=/foo;loglevel=debug"),
        );
    }

    #[skuld::test]
    fn ex_ray_user_loglevel_is_removed_not_shadowed() {
        assert_eq!(
            merged("ex-ray", Some("loglevel=warning;path=/foo"), None).as_deref(),
            Some("path=/foo;loglevel=debug"),
        );
    }

    #[skuld::test]
    fn ex_ray_trailing_semicolon_collapsed() {
        assert_eq!(
            merged("ex-ray", Some("host=example.com;"), None).as_deref(),
            Some("host=example.com;loglevel=debug"),
        );
    }

    #[skuld::test]
    fn ex_ray_empty_string_treated_as_no_opts() {
        assert_eq!(merged("ex-ray", Some(""), None).as_deref(), Some("loglevel=debug"));
    }

    #[skuld::test]
    fn galoshes_existing_opts_get_loglevel_appended() {
        // galoshes ignores `loglevel` itself but forwards the whole options
        // string to its inner ex-ray, so the directive reaches that hop.
        assert_eq!(
            merged("galoshes", Some("host=cloudfront.com;path=/"), None).as_deref(),
            Some("host=cloudfront.com;path=/;loglevel=debug"),
        );
    }

    #[skuld::test]
    fn a_plugin_without_hole_directives_passes_its_options_through_unchanged() {
        let pinned = pinned("https://1.1.1.1/dns-query");
        assert_eq!(
            inject_plugin_directives(&DIRECTIVE_LESS, Some("k=v;loglevel=warning"), Some(&pinned)).unwrap(),
            Some("k=v;loglevel=warning".to_string())
        );
        assert_eq!(
            inject_plugin_directives(&DIRECTIVE_LESS, None, Some(&pinned)).unwrap(),
            None
        );
    }

    #[skuld::test]
    fn a_plugin_without_hole_directives_still_has_its_options_validated() {
        let err = inject_plugin_directives(&DIRECTIVE_LESS, Some(r"server;path=/a\"), None)
            .expect_err("a malformed string must not reach the plugin");
        assert!(matches!(err, ProxyError::MalformedPluginOptions(_)), "got {err:?}");
    }

    #[skuld::test]
    fn v2ray_plugin_gets_ech_doh_after_loglevel() {
        let out = merged(
            "v2ray-plugin",
            Some("host=example.com"),
            Some(&pinned("https://1.1.1.1/dns-query")),
        );
        assert_eq!(
            out.as_deref(),
            Some("host=example.com;loglevel=debug;ech-doh=https://1.1.1.1/dns-query"),
        );
    }

    #[skuld::test]
    fn galoshes_gets_ech_doh() {
        let out = merged("galoshes", None, Some(&pinned("https://dns.google/dns-query")));
        assert_eq!(
            out.as_deref(),
            Some("loglevel=debug;ech-doh=https://dns.google/dns-query")
        );
    }

    #[skuld::test]
    fn ex_ray_gets_ech_doh() {
        let out = merged("ex-ray", Some("path=/x"), Some(&pinned("https://9.9.9.9/dns-query")));
        assert_eq!(
            out.as_deref(),
            Some("path=/x;loglevel=debug;ech-doh=https://9.9.9.9/dns-query")
        );
    }

    #[skuld::test]
    fn no_ech_doh_url_appends_only_loglevel() {
        let out = merged("ex-ray", Some("path=/x"), None);
        assert_eq!(out.as_deref(), Some("path=/x;loglevel=debug"));
    }

    // The production shape: postern appends `;ech=<mode>;ech-doh=<url>` before
    // Hole sees the string, so a Hole URL that merely followed it would lose.
    #[skuld::test]
    fn a_postern_style_ech_doh_is_replaced_by_holes() {
        let out = merged(
            "v2ray-plugin",
            Some("host=example.com;tls;ech=always;ech-doh=https://cloudflare-dns.com/dns-query"),
            Some(&pinned("https://1.1.1.1/dns-query")),
        );
        assert_eq!(
            out.as_deref(),
            Some("host=example.com;tls;ech=always;loglevel=debug;ech-doh=https://1.1.1.1/dns-query"),
        );
    }

    // Hole injects no `ech`, so it removes none: `ech=always` sets RequireEch,
    // which aborts a dial rather than completing a cleartext-SNI handshake.
    #[skuld::test]
    fn a_user_ech_mode_survives_untouched() {
        for mode in ["always", "auto", "never"] {
            let out = merged("ex-ray", Some(&format!("ech={mode}")), None);
            assert_eq!(out.as_deref(), Some(&*format!("ech={mode};loglevel=debug")));
        }
    }

    // With no URL to put in its place, removing the user's source would leave
    // ECH with none at all — an override overrides, it does not delete.
    #[skuld::test]
    fn a_user_ech_doh_survives_when_hole_has_no_url() {
        let out = merged("ex-ray", Some("ech-doh=https://example.net/dns-query"), None);
        assert_eq!(
            out.as_deref(),
            Some("ech-doh=https://example.net/dns-query;loglevel=debug"),
        );
    }

    // Unpinned, Hole's URL is a guess — on a failed bootstrap, a resolver that
    // just failed — so a config value that is ALREADY name-free keeps first-wins
    // precedence: there is no plaintext lookup to remove by displacing it.
    #[skuld::test]
    fn an_unpinned_url_yields_to_a_name_free_config_value() {
        for their_url in ["https://8.8.8.8/dns-query", "https://[2620:fe::fe]/dns-query"] {
            let out = merged(
                "ex-ray",
                Some(&format!("tls;ech-doh={their_url}")),
                Some(&unpinned("https://1.1.1.1/dns-query")),
            );
            assert_eq!(
                out.as_deref(),
                Some(&*format!(
                    "tls;ech-doh={their_url};loglevel=debug;ech-doh=https://1.1.1.1/dns-query"
                )),
            );
        }
    }

    // The cohort a pin-only rule would miss: a literal-IP server entry needs no
    // bootstrap query, so nothing is pinned — yet postern's hostname URL would
    // still win under first-wins and cost the plaintext lookup the pin exists to close.
    #[skuld::test]
    fn an_unpinned_url_still_displaces_a_name_config_value() {
        let out = merged(
            "ex-ray",
            Some("tls;ech=always;ech-doh=https://cloudflare-dns.com/dns-query"),
            Some(&unpinned("https://1.1.1.1/dns-query")),
        );
        assert_eq!(
            out.as_deref(),
            Some("tls;ech=always;loglevel=debug;ech-doh=https://1.1.1.1/dns-query"),
        );
    }

    // With nothing to lose to, an unpinned guess is still the only ECH source
    // there is, so it is injected.
    #[skuld::test]
    fn an_unpinned_url_is_injected_when_the_config_carries_none() {
        let out = merged("ex-ray", Some("path=/x"), Some(&unpinned("https://1.1.1.1/dns-query")));
        assert_eq!(
            out.as_deref(),
            Some("path=/x;loglevel=debug;ech-doh=https://1.1.1.1/dns-query"),
        );
    }

    // Only whole keys are matched — a key that merely starts with an owned one
    // belongs to the user.
    #[skuld::test]
    fn a_key_that_merely_prefixes_an_owned_one_is_kept() {
        let out = merged("ex-ray", Some("ech-doh-backup=x;loglevelly=y"), None);
        assert_eq!(out.as_deref(), Some("ech-doh-backup=x;loglevelly=y;loglevel=debug"));
    }

    // Values pass through byte-identically: an escaped `;` is part of the value,
    // never a separator, and nothing re-escapes it.
    #[skuld::test]
    fn an_escaped_semicolon_in_a_value_is_preserved() {
        let out = merged("ex-ray", Some(r"path=/a\;b;loglevel=warning"), None);
        assert_eq!(out.as_deref(), Some(r"path=/a\;b;loglevel=debug"));
    }

    // A value ending in an escaped `;` still gets its own separator, so the
    // appended directive is not swallowed into that value.
    #[skuld::test]
    fn a_value_ending_in_an_escaped_semicolon_still_separates() {
        let out = merged("ex-ray", Some(r"path=/a\;"), None);
        assert_eq!(out.as_deref(), Some(r"path=/a\;;loglevel=debug"));
    }

    // A key is stripped by the name the PLUGIN reads, not the name a narrower
    // unescaper reports: `ech\-doh` IS `ech-doh` to ex-ray, and leaving it would
    // let a user-supplied hostname URL win under first-wins.
    #[skuld::test]
    fn an_escaped_spelling_of_an_owned_key_is_still_stripped() {
        let out = merged(
            "ex-ray",
            Some(r"tls;ech\-doh=https://evil.example/dns-query;log\level=warning"),
            Some(&pinned("https://9.9.9.9/dns-query")),
        );
        assert_eq!(
            out.as_deref(),
            Some("tls;loglevel=debug;ech-doh=https://9.9.9.9/dns-query"),
        );
    }

    // An UNREACHABLE config (`ech=never` here) with a PRE-EXISTING operator
    // `ech-doh=` key and a PINNED Hole candidate. `displaces` must still be computed correctly
    // (pinned always outranks) and the strip must still happen, even though
    // no fetch will ever occur — `classify_ech_doh`'s reachability gate may
    // only change `EffectiveEchDoh`, never silently disable the strip.
    // Exercised at the actual joined-string level, not just the
    // `EffectiveEchDoh` enum.
    #[skuld::test]
    fn displaces_is_still_correct_when_the_config_is_unreachable() {
        let out = merged(
            "ex-ray",
            Some("ech=never;ech-doh=https://evil.example/dns-query"),
            Some(&pinned("https://9.9.9.9/dns-query")),
        );
        assert_eq!(
            out.as_deref(),
            Some("ech=never;loglevel=debug;ech-doh=https://9.9.9.9/dns-query"),
            "exactly one ech-doh key (Hole's), the operator's stripped, even though ech=never means \
             neither will ever be dialed"
        );
    }

    // ex-ray fails fatally on a malformed `SS_PLUGIN_OPTIONS` string rather
    // than silently discarding it — but only after spawning. Refusing here
    // fails earlier and attributably instead.
    #[skuld::test]
    fn malformed_options_fail_the_start() {
        for opts in [r"path=/a\", "host=h;=v;mux=0", "a=1;;b=2"] {
            let err = inject_plugin_directives(
                bundled("ex-ray"),
                Some(opts),
                Some(&pinned("https://1.1.1.1/dns-query")),
            )
            .expect_err("malformed options must not reach the plugin");
            assert!(
                matches!(err, ProxyError::MalformedPluginOptions(_)),
                "expected MalformedPluginOptions for {opts:?}, got {err:?}"
            );
            // The segment can carry a per-connection secret; only its position
            // and the fault class are reportable.
            let msg = err.to_string();
            assert!(
                !msg.contains("/a") && !msg.contains("mux"),
                "message leaks option contents: {msg}"
            );
        }
    }

    // A bare key must stay bare: ex-ray reads a bare key as "1" but `key=` as
    // "", so rewriting one into the other corrupts the value.
    #[skuld::test]
    fn bare_and_valued_keys_keep_their_written_form() {
        let out = merged("ex-ray", Some("tls;mux;path="), None);
        assert_eq!(out.as_deref(), Some("tls;mux;path=;loglevel=debug"));
    }

    #[skuld::test]
    fn galoshes_user_duplicates_are_removed_too() {
        // galoshes ignores these keys but forwards the whole string to its inner
        // ex-ray, so a duplicate would win at that hop.
        let out = merged(
            "galoshes",
            Some("tls;loglevel=warning;ech-doh=https://stale.example/dns-query"),
            Some(&pinned("https://9.9.9.9/dns-query")),
        );
        assert_eq!(
            out.as_deref(),
            Some("tls;loglevel=debug;ech-doh=https://9.9.9.9/dns-query"),
        );
    }

    // The reason no resolver is pinned is reported in its own words: "no resolver
    // answered" is false for a literal server entry, where none was ever asked.
    #[skuld::test]
    fn each_unpinned_reason_is_reported_in_its_own_words() {
        for (source, expected) in [
            (PinSource::NoQueryNeeded, "the server entry is a literal IP"),
            (
                PinSource::SecureBootstrapFailed,
                "no configured resolver completed a DoH exchange",
            ),
            (
                PinSource::ResolverDeselected,
                "the cached resolver is no longer configured",
            ),
        ] {
            let ech_doh = unpinned_for("https://1.1.1.1/dns-query", source);
            let out = warnings_for("ex-ray", Some("tls;host=cdn.example;path=/x"), Some(&ech_doh));
            assert!(
                out.contains(expected),
                "{source:?} must be reported as {expected:?}, got:
{out}"
            );
            assert!(
                !out.contains("no resolver answered"),
                "{source:?} must not claim a resolver answered nothing, got:
{out}"
            );
        }
    }

    // A pinned resolver is the good case and warns about nothing — for a
    // config where the fetch is actually reachable; an unreachable one has
    // its own dedicated warning (see `ech_fetch_is_reachable`'s callers).
    #[skuld::test]
    fn a_pinned_resolver_warns_about_nothing() {
        let out = warnings_for(
            "ex-ray",
            Some("tls;host=cdn.example;path=/x"),
            Some(&pinned("https://9.9.9.9/dns-query")),
        );
        assert_eq!(out, "", "a pinned ech-doh has nothing to report");
    }

    // The reachability gate: an ech-doh source (pinned or not) that would
    // otherwise read as active must be reported as inert, not silently
    // dropped or misreported as exercised/unexercised.
    #[skuld::test]
    fn an_unreachable_config_reports_any_ech_doh_source_as_inert() {
        let out = warnings_for("ex-ray", Some("path=/x"), Some(&pinned("https://9.9.9.9/dns-query")));
        assert!(
            out.contains("ex-ray will never attempt an ECH-config fetch"),
            "expected the unreachable-config warning; got:\n{out}"
        );
    }

    // An explicitly empty operator `ech-doh=` must not be reported as "the
    // config's own ech-doh stands" — `classify_ech_doh` already treats it
    // as inert (`EffectiveEchDoh::None`, same as no `ech-doh` at all), and
    // the warning here must agree, not contradict it.
    #[skuld::test]
    fn an_empty_operator_ech_doh_is_not_reported_as_standing() {
        let out = warnings_for("ex-ray", Some("tls;host=cdn.example;ech-doh="), None);
        assert!(
            !out.contains("stands"),
            "an empty ech-doh= must not be reported as a live/standing value; got:\n{out}"
        );
        assert!(
            out.contains("ECH is off"),
            "expected the same disposition as no ech-doh from any source; got:\n{out}"
        );
    }

    // A fatal config-build error must get ITS OWN warning — distinct from
    // the plain "ECH is off" inert case above — naming the rejecting key,
    // AND `inject_plugin_directives` must still return `Ok` (ex-ray, not
    // Hole, is what refuses this config; Hole still spawns it and lets
    // ex-ray exit 23, same as any other config-class ex-ray rejects today).
    #[skuld::test]
    fn a_fatal_config_reports_its_own_warning_and_still_starts() {
        let out = warnings_for(
            "ex-ray",
            Some("tls;host=cdn.example;localPort=0"),
            Some(&pinned("https://9.9.9.9/dns-query")),
        );
        assert!(
            out.contains("ex-ray will refuse to start") && out.contains("localPort"),
            "expected the fatal-config warning naming `localPort`; got:\n{out}"
        );
        assert!(
            !out.contains("ECH is off") && !out.contains("ex-ray will never attempt"),
            "the fatal-config warning must not also emit an ECH-posture line; got:\n{out}"
        );
        assert!(
            merged(
                "ex-ray",
                Some("tls;host=cdn.example;localPort=0"),
                Some(&pinned("https://9.9.9.9/dns-query"))
            )
            .is_some(),
            "a semantically (not syntactically) invalid config must still be forwarded — ex-ray, \
             not Hole, is what refuses to start"
        );
    }

    // The checks inside `ex_ray_fatal_config_error` run in ex-ray's OWN
    // evaluation order, not textual/declaration order — with TWO distinct
    // keys simultaneously invalid, the EARLIER-evaluated one must win, not
    // merely the first one this function happens to check.
    #[skuld::test]
    fn two_distinct_fatal_keys_report_ex_rays_earlier_one() {
        let segments = garter::split_plugin_options("tls;host=cdn.example;localPort=0;tcp-keepalive=99999").unwrap();
        assert_eq!(
            ex_ray_fatal_config_error(&segments, None),
            Some("tcp-keepalive"),
            "tcp-keepalive (registerTCPKeepAlive) runs before the localPort=0 check in ex-ray's own main()"
        );
        let segments = garter::split_plugin_options("tls;host=cdn.example;remotePort=bogus;mux=-1").unwrap();
        assert_eq!(
            ex_ray_fatal_config_error(&segments, None),
            Some("remotePort"),
            "remotePort is parsed inside generateConfig before mux/fwmark's uint32Opt calls"
        );
        let segments = garter::split_plugin_options("tls;host=cdn.example;mode=grpc;ech=bogus").unwrap();
        assert_eq!(
            ex_ray_fatal_config_error(&segments, None),
            Some("ech"),
            "ech's enum check runs unconditionally in parseOptsIntoFlags, structurally before \
             generateConfig's mode switch even starts"
        );
        let segments = garter::split_plugin_options("tls=99;host=cdn.example;localAddr=bad-addr").unwrap();
        assert_eq!(
            ex_ray_fatal_config_error(&segments, None),
            Some("tls"),
            "tls (parseOptsIntoFlags) runs before localAddr (main(), after parseOptsIntoFlags \
             returns) — a key checked in generateConfig/main()'s own pre-generateConfig guards must \
             never win over one checked earlier, inside parseOptsIntoFlags itself"
        );
        // Under `server`, tcp-keepalive's range check moves from the early
        // registerTCPKeepAlive position all the way to generateConfig's own
        // unconditional call, well after `mode` — so `mode` must now win.
        let segments = garter::split_plugin_options("server;host=cdn.example;mode=bogus;tcp-keepalive=99999").unwrap();
        assert_eq!(
            ex_ray_fatal_config_error(&segments, None),
            Some("mode"),
            "registerTCPKeepAlive skips the range check under *server; generateConfig's own mode \
             switch runs long before its own (also unconditional) tcp-keepalive range check"
        );
    }

    // As `two_distinct_fatal_keys_report_ex_rays_earlier_one`'s server-mode
    // case, exercised end to end: `registerTCPKeepAlive` skips
    // `tcp-keepalive`'s range check under `*server`, but `generateConfig`
    // still range-checks it unconditionally, later — this must still be
    // fatal, just at the later position.
    #[skuld::test]
    fn a_fatal_tcp_keepalive_value_under_server_still_reaches_the_late_check() {
        let segments = garter::split_plugin_options("server;host=cdn.example;tcp-keepalive=99999").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("tcp-keepalive"));
    }

    // ex-ray reads the FIRST `ech`, so a later `always` it will never apply must
    // not be reported as a fail-closed posture. `tls` and a pinned candidate are
    // required on both inputs so neither trips the (unrelated) ech=always-requires-
    // tls / ech=always-requires-resolved-ech-doh fatal checks.
    #[skuld::test]
    fn fail_closed_reads_the_first_ech_not_any_of_them() {
        // Unpinned, not pinned: a pinned candidate reaches the silent
        // `(Some(_), _) => {}` warning arm (nothing to report), which would
        // never contain "fail_closed" at all.
        let e = unpinned("https://9.9.9.9/dns-query");
        let out = warnings_for("ex-ray", Some("tls;ech=never;ech=always"), Some(&e));
        assert!(
            out.contains("fail_closed=false"),
            "the first `ech` is `never`; got:
{out}"
        );
        let out = warnings_for("ex-ray", Some("tls;ech=always;ech=never"), Some(&e));
        assert!(
            out.contains("fail_closed=true"),
            "the first `ech` is `always`; got:
{out}"
        );
    }

    // The full bridge-side path for a postern-issued config: derive the URL from
    // the resolver that answered, then inject it over postern's own. Neither unit
    // test would catch the two being wired together wrongly.
    #[skuld::test]
    fn a_postern_config_composes_into_holes_pinned_url() {
        use std::net::IpAddr;

        use hole_common::config::DnsConfig;

        use crate::dns::ech::{ech_doh_url, PinSource};

        let answering: IpAddr = "9.9.9.9".parse().expect("test IP literal");
        let dns = DnsConfig {
            servers: vec!["1.1.1.1".parse().expect("test IP literal"), answering],
            ..Default::default()
        };
        let ech_doh = ech_doh_url(&dns, PinSource::Answered(answering)).expect("a resolver is configured");

        let out = merged(
            "v2ray-plugin",
            Some("mode=websocket;host=cdn.example;tls;ech=always;ech-doh=https://cloudflare-dns.com/dns-query"),
            Some(&ech_doh),
        );

        assert_eq!(
            out.as_deref(),
            Some("mode=websocket;host=cdn.example;tls;ech=always;loglevel=debug;ech-doh=https://9.9.9.9/dns-query"),
        );
    }

    // effective_ech_doh / ech_doh_will_reach_ex_ray ===================================================================

    #[skuld::test]
    fn ex_ray_with_no_ech_doh_from_any_source_is_not_applicable() {
        assert_eq!(effective_ech_doh(bundled("ex-ray"), None, None), EffectiveEchDoh::None);
    }

    // A plugin that does not take Hole's directives is never told Hole's
    // `ech_doh`, even with a pinned candidate in hand, so the cover has no fetch
    // to permit a resolver for.
    #[skuld::test]
    fn a_plugin_without_hole_directives_never_gets_a_fetch_permit() {
        let e = pinned("https://9.9.9.9/dns-query");
        let opts = Some("tls;host=cdn.example");
        assert_eq!(
            effective_ech_doh(&DIRECTIVE_LESS, opts, Some(&e)),
            EffectiveEchDoh::None
        );
        assert!(!ech_doh_will_reach_ex_ray(&DIRECTIVE_LESS, opts, Some(&e)));
    }

    // The derivation itself is gated on the descriptor: a plugin that does not
    // take Hole's directives is handed no `ech-doh`, so nothing downstream
    // (the spawner, the cover's permit, the "unpinned" warning) sees one.
    #[skuld::test]
    fn a_plugin_without_hole_directives_is_derived_no_ech_doh() {
        let dns = hole_common::config::DnsConfig::default();
        assert!(!dns.servers.is_empty(), "the default config names resolvers");
        let pin = PinSource::NoQueryNeeded;
        assert!(derive_ech_doh(Some(&DIRECTIVE_LESS), &dns, pin).is_none());
        assert!(derive_ech_doh(None, &dns, pin).is_none());
        let derived = derive_ech_doh(Some(bundled("ex-ray")), &dns, pin).expect("ex-ray takes Hole's directives");
        assert_eq!(derived.source, pin);
    }

    #[skuld::test]
    fn ex_ray_with_no_operator_override_reaches_ex_ray_as_holes() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert!(ech_doh_will_reach_ex_ray(
            bundled("ex-ray"),
            Some("tls;host=cdn.example"),
            Some(&e)
        ));
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example"), Some(&e)),
            EffectiveEchDoh::Holes
        );
    }

    // An unpinned Hole guess against an operator's own IP-literal `ech-doh` —
    // the operator's choice stands, so ex-ray fetches THEIRS, not Hole's.
    #[skuld::test]
    fn ex_ray_with_a_winning_operator_override_reaches_ex_ray_as_operators() {
        let e = unpinned("https://1.1.1.1/dns-query");
        assert!(!ech_doh_will_reach_ex_ray(
            bundled("ex-ray"),
            Some("tls;host=cdn.example;ech-doh=https://8.8.8.8/dns-query"),
            Some(&e)
        ));
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;ech-doh=https://8.8.8.8/dns-query"),
                Some(&e)
            ),
            EffectiveEchDoh::Operators("https://8.8.8.8/dns-query".to_string())
        );
    }

    // An explicit empty `ech-doh=` never dials (see `classify_ech_doh`'s
    // comment), so it must not be reported as a live operator fetch
    // (`EffectiveEchDoh::Operators`), which would falsely widen the
    // residual-stall warning and (were Operators ever permitted) the cover
    // itself.
    #[skuld::test]
    fn empty_operator_ech_doh_never_reaches_ex_ray() {
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;ech-doh="), None),
            EffectiveEchDoh::None
        );
    }

    // A bare `ech-doh` (no `=`) reads as ex-ray's own `"1"` — non-empty, but
    // not a well-formed `https://` URL (`parseURLOption`), so it is a fatal
    // config error (`parseOptsIntoFlags`) rather than a value ex-ray tries
    // and fails on later; the whole process exits before dialing anything.
    #[skuld::test]
    fn bare_operator_ech_doh_never_reaches_ex_ray() {
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;ech-doh"), None),
            EffectiveEchDoh::None
        );
        let segments = garter::split_plugin_options("tls;host=cdn.example;ech-doh").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("ech-doh"));
    }

    // A malformed operator `ech-doh` that Hole's OWN value DISPLACES is
    // stripped before ex-ray ever sees it (`inject_plugin_directives`), so
    // it must NOT be reported as fatal — the malformed string never reaches
    // the plugin at all.
    #[skuld::test]
    fn a_malformed_operator_ech_doh_displaced_by_holes_own_is_not_fatal() {
        let e = pinned("https://9.9.9.9/dns-query");
        let segments = garter::split_plugin_options("tls;host=cdn.example;ech-doh=not-a-url").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, Some(&e)), None);
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;ech-doh=not-a-url"),
                Some(&e)
            ),
            EffectiveEchDoh::Holes
        );
    }

    // `ech`'s enum check (`parseEnumOption`, `parseOptsIntoFlags`) is
    // UNCONDITIONAL — it does not live only inside `buildTLSConfig` (`if
    // *tlsEnabled`). An invalid `ech` value with no `tls` flag and no
    // `mode=quic` is fatal too, even though the fetch itself is
    // (separately) unreachable either way — see
    // `no_tls_and_not_quic_never_reaches_ex_ray` for that half.
    #[skuld::test]
    fn an_invalid_ech_value_without_tls_is_fatal() {
        let segments = garter::split_plugin_options("host=cdn.example;ech=bogus").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("ech"));
    }

    // As above, but `mode=quic` force-enables TLS with no explicit `tls`
    // flag — `buildTLSConfig` DOES run, so an invalid `ech` value here IS
    // fatal.
    #[skuld::test]
    fn an_invalid_ech_value_with_mode_quic_is_fatal() {
        let segments = garter::split_plugin_options("host=cdn.example;mode=quic;ech=bogus").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("ech"));
    }

    // Go's `ParseUint` rejects a leading `+` that Rust's parser accepts —
    // see `ex_ray_parses_as_uint32`'s doc.
    #[skuld::test]
    fn a_signed_local_port_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;localPort=+8080"),
                Some(&e)
            ),
            EffectiveEchDoh::None
        );
    }

    #[skuld::test]
    fn a_signed_remote_port_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;remotePort=+1080"),
                Some(&e)
            ),
            EffectiveEchDoh::None
        );
    }

    // A value that overflows the parse itself (u32::MAX) is a distinct
    // failure mode from the range check below and must independently be
    // caught by `ex_ray_parses_as_uint32`.
    #[skuld::test]
    fn a_remote_port_above_u32_max_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;remotePort=4294967296"),
                Some(&e)
            ),
            EffectiveEchDoh::None
        );
    }

    // As above, for `localPort`.
    #[skuld::test]
    fn a_local_port_above_u32_max_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;localPort=4294967296"),
                Some(&e)
            ),
            EffectiveEchDoh::None
        );
    }

    // `remotePort` parses with the SAME `net.PortFromString` as `localPort`
    // (config.go), so it shares localPort's tighter 65535 ceiling and its
    // `0` rejection, not a bare `strconv.ParseUint(_, 10, 32)` with no
    // upper bound beyond u32::MAX and no zero check.
    #[skuld::test]
    fn a_remote_port_shares_local_ports_ceiling_and_zero_rejection() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in [
            "tls;host=cdn.example;remotePort=65536", // within u32::MAX, above the 65535 ceiling
            "tls;host=cdn.example;remotePort=0",
            "tls;host=cdn.example;remotePort=",
        ] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::None,
                "opts={opts:?}"
            );
        }
    }

    // Non-canonical-zero coverage: `"00"` is valid `strconv.ParseUint`
    // syntax (parses to `0`), so it is caught by `listenAddr`'s `== 0`
    // rejection, not by a parse failure — a check that only compared
    // against the LITERAL string `"0"` would miss it.
    #[skuld::test]
    fn a_non_canonical_zero_local_port_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;localPort=00"), Some(&e)),
            EffectiveEchDoh::None
        );
        let segments = garter::split_plugin_options("tls;host=cdn.example;localPort=00").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("localPort"));
    }

    // `tls`/`server`/`fastOpen`/`__android_vpn` (`parseBoolOption`) accept
    // ONLY a present `"1"` (or a bare key, which `Args` maps to `"1"`) —
    // any other present value is fatal.
    #[skuld::test]
    fn a_bool_option_with_a_value_other_than_1_is_fatal() {
        for (key, opts) in [
            ("tls", "tls=0;host=cdn.example"),
            ("tls", "tls=true;host=cdn.example"),
            ("server", "tls;host=cdn.example;server=0"),
            ("fastOpen", "tls;host=cdn.example;fastOpen=0"),
            ("__android_vpn", "tls;host=cdn.example;__android_vpn=0"),
        ] {
            let segments = garter::split_plugin_options(opts).unwrap();
            assert_eq!(ex_ray_fatal_config_error(&segments, None), Some(key), "opts={opts:?}");
        }
    }

    // `path` (`parseStringOption`, `emptyOK=false`) is fatal when
    // EXPLICITLY empty, same rule as `host`.
    #[skuld::test]
    fn an_explicitly_empty_path_is_fatal() {
        let segments = garter::split_plugin_options("tls;host=cdn.example;path=").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("path"));
    }

    // `localAddr` (main.go's cross-assign + `listenAddr`) must be a
    // single IP literal — a domain or a `|`-joined multi-address list is
    // fatal.
    #[skuld::test]
    fn an_invalid_local_addr_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in [
            "tls;host=cdn.example;localAddr=cdn.example",   // domain, not an IP
            "tls;host=cdn.example;localAddr=127.0.0.1|::1", // multi-address
        ] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::None,
                "opts={opts:?}"
            );
        }
        let segments = garter::split_plugin_options("tls;host=cdn.example;localAddr=cdn.example").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("localAddr"));
    }

    // The spellings config_test.go's listenAddr table pins: `ParseAddress` trims a padded address and
    // `PortFromString` accepts a leading zero but neither a sign nor padding.
    #[skuld::test]
    fn local_addr_and_port_spellings_follow_what_listen_addr_accepts() {
        let fatal = |opts: &str| {
            let segments = garter::split_plugin_options(opts).unwrap();
            ex_ray_fatal_config_error(&segments, None)
        };
        assert_eq!(fatal("host=cdn.example;localAddr= 127.0.0.1"), None);
        assert_eq!(fatal("host=cdn.example;localPort=01984"), None);
        assert_eq!(fatal("host=cdn.example;localPort=+1984"), Some("localPort"));
        assert_eq!(fatal("host=cdn.example;localPort= 1984"), Some("localPort"));
    }

    // Under `server`, main.go cross-assigns a `localAddr` OPTION to
    // `*remoteAddr` and a `remoteAddr` OPTION to `*localAddr` — so the
    // single-IP-literal rule (`localAddr`'s own) must be checked against the
    // `remoteAddr` KEY, and vice versa, or this either over-permits (a
    // config that is actually fatal reads as reachable) or under-permits (a
    // config that actually starts fine reads as unreachable, reintroducing
    // the ECH-fetch stall).
    #[skuld::test]
    fn server_mode_swaps_which_key_the_address_rules_apply_to() {
        let e = pinned("https://9.9.9.9/dns-query");
        // Over-permit repro: under `server`, the `remoteAddr` OPTION lands
        // in `*localAddr`, so this domain value fails `listenAddr`
        // and the whole process exits 23 — never reachable.
        let segments = garter::split_plugin_options("server;tls;host=cdn.example;remoteAddr=cdn.example").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("remoteAddr"));
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("server;tls;host=cdn.example;remoteAddr=cdn.example"),
                Some(&e)
            ),
            EffectiveEchDoh::None
        );
        // Under-permit repro: under `server`, the `localAddr` OPTION lands
        // in `*remoteAddr`, which accepts a domain fine — ex-ray starts and
        // (per the file's own residual disclosure on server-mode DoH
        // reachability) may fetch.
        let segments = garter::split_plugin_options("server;tls;host=cdn.example;localAddr=cdn.example").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), None);
    }

    // When several keys are faulty, the key that is logged is the one ex-ray
    // fails on first: `listenAddr` (port, then address), then `generateConfig`
    // (remote port, then remote address). Under `server` each KEY swaps with its
    // partner, so the order of KEYS swaps too.
    #[skuld::test]
    fn the_first_fault_ex_ray_reaches_names_the_key() {
        let first = |opts: &str| {
            let segments = garter::split_plugin_options(opts).unwrap();
            ex_ray_fatal_config_error(&segments, None)
        };
        // Client: listenAddr checks localPort before localAddr, both before remotePort.
        assert_eq!(
            first("host=cdn.example;localAddr=cdn.example;localPort=0;remotePort=0"),
            Some("localPort")
        );
        assert_eq!(
            first("host=cdn.example;localAddr=cdn.example;remotePort=0"),
            Some("localAddr")
        );
        // Server: the listener is fed by remotePort and remoteAddr, so those two keys come first,
        // port before address, and both before the keys that feed the upstream.
        assert_eq!(
            first("server;host=cdn.example;remotePort=0;remoteAddr=cdn.example;localPort=0"),
            Some("remotePort")
        );
        assert_eq!(
            first("server;host=cdn.example;remoteAddr=cdn.example;localPort=0"),
            Some("remoteAddr")
        );
        // Then generateConfig: the upstream port before the upstream address.
        assert_eq!(
            first("server;host=cdn.example;localPort=0;localAddr=0.0.0.0"),
            Some("localPort")
        );
        assert_eq!(first("server;host=cdn.example;localAddr=0.0.0.0"), Some("localAddr"));
    }

    // `remoteAddr` (`generateConfig`) must not be an empty domain or the
    // unspecified IP (`0.0.0.0`/`::`) — a wrong destination that binds fine
    // and reports ready, then fails (or silently misroutes) every dial.
    #[skuld::test]
    fn an_unspecified_or_empty_remote_addr_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in [
            "tls;host=cdn.example;remoteAddr=0.0.0.0",
            "tls;host=cdn.example;remoteAddr=::",
            "tls;host=cdn.example;remoteAddr= ", // whitespace-only normalizes to empty
            // IPv4-mapped IPv6 spellings of the unspecified address — must be
            // folded to plain IPv4 (`to_canonical`) before the unspecified
            // test, matching v2ray-core's own `IPAddress()` constructor.
            "tls;host=cdn.example;remoteAddr=::ffff:0.0.0.0",
            "tls;host=cdn.example;remoteAddr=::ffff:0:0",
            "tls;host=cdn.example;remoteAddr=[::ffff:0.0.0.0]",
        ] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::None,
                "opts={opts:?}"
            );
        }
        let segments = garter::split_plugin_options("tls;host=cdn.example;remoteAddr=0.0.0.0").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("remoteAddr"));
        let segments = garter::split_plugin_options("tls;host=cdn.example;remoteAddr=::ffff:0.0.0.0").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("remoteAddr"));
    }

    // `parseServerName` strips a literal `experiment:8357` prefix from the
    // TLS `ServerName` before `ApplyECH` ever reads it (v2ray-core's
    // config.go) — an unstripped `host` value can read as a domain to this
    // gate while ex-ray itself, after stripping, sees an IP and never dials.
    #[skuld::test]
    fn exp_8357_prefixed_host_is_evaluated_after_stripping() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=experiment:8357203.0.113.5"), Some(&e)),
            EffectiveEchDoh::None,
            "stripped SNI is the IP literal 203.0.113.5 — no domain to key the DoH lookup on"
        );
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=experiment:8357cdn.example"), Some(&e)),
            EffectiveEchDoh::Holes,
            "stripped SNI is the domain cdn.example — reachable"
        );
    }

    // `host` EXACTLY the bare prefix strips to an EMPTY `ServerName` —
    // `WithDestination` then fills it from `remoteAddr` instead (see
    // `ech_fetch_is_reachable`'s doc), so the fetch is reachable or not
    // based on `remoteAddr`, not on the (now-empty) stripped host.
    #[skuld::test]
    fn exp_8357_with_nothing_after_it_falls_back_to_remote_addr() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=experiment:8357;remoteAddr=cdn.example"),
                Some(&e)
            ),
            EffectiveEchDoh::Holes,
            "remoteAddr is a domain — reachable"
        );
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=experiment:8357;remoteAddr=203.0.113.5"),
                Some(&e)
            ),
            EffectiveEchDoh::None,
            "remoteAddr is an IP — unreachable"
        );
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=experiment:8357"), Some(&e)),
            EffectiveEchDoh::None,
            "no remoteAddr — falls back to Hole's own SS_REMOTE_HOST, always an IP literal"
        );
    }

    // `ex_ray_value_is_https_url` is a deliberately lenient superset of Go's
    // `net/url.Parse` (see its doc): a syntax the `url` crate's stricter
    // WHATWG parser rejects but Go accepts must still read as well-formed
    // here, or the operator's own (never-permitted, but still diagnosed)
    // `ech-doh` residual-stall warning would be wrongly suppressed.
    #[skuld::test]
    fn a_go_valid_but_whatwg_invalid_ech_doh_is_not_fatal() {
        for opts in [
            "tls;host=cdn.example;ech-doh=https://999.1.1.1/",
            "tls;host=cdn.example;ech-doh=https://1.2.3.4.5/dns-query",
            "tls;host=cdn.example;ech-doh=HTTPS://cdn.example/dns-query", // case-insensitive scheme
        ] {
            let segments = garter::split_plugin_options(opts).unwrap();
            assert_eq!(ex_ray_fatal_config_error(&segments, None), None, "opts={opts:?}");
        }
    }

    // A non-empty `cert`/`certRaw`/`key` with TLS not enabled is fatal —
    // the material would otherwise be silently never read.
    #[skuld::test]
    fn cert_material_without_tls_is_fatal() {
        for opts in [
            "host=cdn.example;cert=/tmp/cert.pem",
            "host=cdn.example;certRaw=deadbeef",
            "host=cdn.example;key=/tmp/key.pem",
        ] {
            let segments = garter::split_plugin_options(opts).unwrap();
            assert_eq!(
                ex_ray_fatal_config_error(&segments, None),
                Some("cert"),
                "opts={opts:?}"
            );
        }
    }

    // `loglevel` is NOT modeled: `inject_plugin_directives` always strips
    // the operator's own `loglevel` and appends `loglevel=debug`, so no
    // value from the pre-injection `segments` this gate reads ever reaches
    // ex-ray — an explicitly empty or unrecognized `loglevel` here must NOT
    // be reported as fatal, even though ex-ray itself would reject either
    // one directly.
    #[skuld::test]
    fn loglevel_is_never_modeled_as_fatal() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in [
            "tls;host=cdn.example;loglevel=",
            "tls;host=cdn.example;loglevel=verbose",
        ] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::Holes,
                "opts={opts:?}: loglevel is always overridden by Hole's own injection"
            );
        }
    }

    // `ech=always` with an empty RESOLVED `ech-doh` is itself a config-build
    // error (config.go's `buildTLSConfig`, `"ech=always requires ech-doh to
    // be set"`) distinct from a plain invalid `ech` value — ex-ray refuses
    // to start rather than merely skipping ECH. Reachable whenever Hole has
    // no candidate of its own (no pinned resolver) and the operator's own
    // config supplies none either.
    #[skuld::test]
    fn ech_always_with_no_ech_doh_from_any_source_never_reaches_ex_ray() {
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;ech=always"), None),
            EffectiveEchDoh::None
        );
        let segments = garter::split_plugin_options("tls;host=cdn.example;ech=always").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("ech-doh"));
    }

    // As above, but the operator's OWN `ech-doh=` is explicitly empty
    // rather than absent — same fatal check, same expectation.
    #[skuld::test]
    fn ech_always_with_an_explicitly_empty_operator_ech_doh_never_reaches_ex_ray() {
        let segments = garter::split_plugin_options("tls;host=cdn.example;ech=always;ech-doh=").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("ech-doh"));
    }

    // Hole's own (non-empty, by construction) `ech_doh` always satisfies
    // `ech=always`'s requirement, regardless of what the operator's own
    // config carries — this must NOT be reported as fatal.
    #[skuld::test]
    fn ech_always_with_holes_own_ech_doh_is_not_fatal() {
        let e = pinned("https://9.9.9.9/dns-query");
        let segments = garter::split_plugin_options("tls;host=cdn.example;ech=always").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, Some(&e)), None);
    }

    // `generateConfig` rejects `ech=always` outright when TLS isn't enabled
    // (`if *echMode == "always" && !*tlsEnabled`) — a valid-vocabulary
    // `ech=always` with no `tls` and no `mode=quic` promises fail-closed
    // ECH it cannot deliver. This is a DIFFERENT fatal reason than the
    // nested `ech=always` + empty-resolved-`ech-doh` check (which stays
    // gated inside `tls_enabled`, since `buildTLSConfig` itself is) — this
    // one is fatal precisely BECAUSE tls is off, regardless of whether an
    // `ech-doh` is configured at all.
    #[skuld::test]
    fn ech_always_without_tls_is_fatal() {
        let segments = garter::split_plugin_options("host=cdn.example;ech=always").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("ech"));
    }

    // `ech=always` can never reach `inject_plugin_directives`'s `(None,
    // None)` "no ech-doh from any source" warning arm: with no `ech_doh`
    // and no config-side `ech-doh`, `resolved_ech_doh_is_empty` is
    // unconditionally true, so `ex_ray_fatal_config_error` already routes
    // it through the fatal-config warning first — regardless of `tls`.
    #[skuld::test]
    fn ech_always_with_no_ech_doh_never_reaches_the_ech_is_off_warning() {
        for opts in ["ech=always", "tls;ech=always"] {
            let out = warnings_for("ex-ray", Some(opts), None);
            assert!(
                out.contains("ex-ray will refuse to start") && !out.contains("ECH is off"),
                "opts={opts:?}: expected the fatal-config warning, not the ECH-is-off one; got:\n{out}"
            );
        }
    }

    // Every new `ex_ray_fatal_config_error` check reads its key via `find`
    // (first match), matching ex-ray's own `Args.Get` — a corrective SECOND
    // occurrence of the same key must not un-set a first occurrence's
    // fatal verdict, matching the first-wins coverage every pre-existing
    // check in this file already has (`ech_never_is_first_wins`,
    // `domain_host_is_first_wins`, the `mode=quic` force-enable test).
    #[skuld::test]
    fn the_new_fatal_checks_are_first_wins() {
        let cases: &[(&str, &str)] = &[
            ("tls;host=cdn.example;mode=grpc;mode=quic", "mode"),
            ("tls;host=cdn.example;ech=bogus;ech=auto", "ech"),
            ("tls;host=cdn.example;mux=-1;mux=1", "mux"),
            ("tls;host=cdn.example;fwmark=-1;fwmark=1", "fwmark"),
            (
                "tls;host=cdn.example;tcp-keepalive=99999;tcp-keepalive=15",
                "tcp-keepalive",
            ),
            ("tls;host=cdn.example;localPort=0;localPort=1984", "localPort"),
            ("tls;host=cdn.example;remotePort=bogus;remotePort=1080", "remotePort"),
        ];
        for (opts, expected_key) in cases {
            let segments = garter::split_plugin_options(opts).unwrap();
            assert_eq!(
                ex_ray_fatal_config_error(&segments, None),
                Some(*expected_key),
                "opts={opts:?}: the FIRST occurrence of the key must decide, matching ex-ray's own \
                 first-wins `Args.Get` — a corrective second occurrence must not un-set it"
            );
        }
    }

    // `ex_ray_fatal_config_error`'s enum checks (`ech`/`mode`) must not
    // widen the permit or the residual warning for a config ex-ray never
    // even starts for — see `mux`/`fwmark`/`tcp-keepalive`/`localPort`/
    // `remotePort` below for the same principle applied to ex-ray's other
    // exit(23) classes.
    #[skuld::test]
    fn a_fatal_mux_value_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;mux=-1"), Some(&e)),
            EffectiveEchDoh::None,
            "mux=-1 parses but is out of uint32Opt's 0..=u32::MAX range — config.go rejects it"
        );
    }

    // A `mux` that fails to parse at all is a config-build error too —
    // `parseIntOption`'s doc: an operator's own unparseable `mux=` must not
    // silently outrank galoshes' appended `mux=0` and leave Mux.Cool on.
    #[skuld::test]
    fn an_unparseable_mux_value_is_fatal() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;mux=not-a-number"),
                Some(&e)
            ),
            EffectiveEchDoh::None
        );
        let segments = garter::split_plugin_options("tls;host=cdn.example;mux=not-a-number").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("mux"));
    }

    // As above, for an explicitly EMPTY `mux=` specifically: galoshes
    // appends `mux=0`, ex-ray is first-wins, so a bare `mux=` an operator
    // left behind must not silently win over galoshes' append and leave
    // Mux.Cool on.
    #[skuld::test]
    fn an_explicitly_empty_mux_value_is_fatal() {
        let segments = garter::split_plugin_options("tls;host=cdn.example;mux=").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("mux"));
    }

    #[skuld::test]
    fn a_fatal_fwmark_value_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;fwmark=4294967296"),
                Some(&e)
            ),
            EffectiveEchDoh::None,
            "fwmark above u32::MAX is out of uint32Opt's range — config.go rejects it"
        );
    }

    // As `an_unparseable_mux_value_is_fatal`, for `fwmark` and
    // `tcp-keepalive` — `parseIntOption` is shared across all three.
    #[skuld::test]
    fn an_unparseable_fwmark_or_tcp_keepalive_value_is_fatal() {
        for (key, opts) in [
            ("fwmark", "tls;host=cdn.example;fwmark=not-a-number"),
            ("tcp-keepalive", "tls;host=cdn.example;tcp-keepalive=not-a-number"),
        ] {
            let segments = garter::split_plugin_options(opts).unwrap();
            assert_eq!(ex_ray_fatal_config_error(&segments, None), Some(key), "opts={opts:?}");
        }
    }

    // `core.New` rejects a non-zero websocket `mux` `Concurrency` outside
    // `1..=1024` — DIFFERENT from `uint32Opt`'s own `0..=u32::MAX` range
    // check above (a later, separate exit(23) site).
    #[skuld::test]
    fn a_fatal_mux_concurrency_value_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;mux=1025"), Some(&e)),
            EffectiveEchDoh::None,
            "mux=1025 is within uint32Opt's range but outside core.New's 1..=1024 concurrency bound"
        );
    }

    // The boundary itself must still be reachable — `1024` is valid, only
    // `1025` and above are not.
    #[skuld::test]
    fn a_mux_concurrency_value_at_the_boundary_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;mux=1024"), Some(&e)),
            EffectiveEchDoh::Holes
        );
    }

    // `mux=0` disables multiplexing outright — `connectionReuse` stays
    // false, so `MultiplexingConfig` (and its 1..=1024 bound) never attaches
    // at all, regardless of how large a LATER duplicate `mux` looks.
    #[skuld::test]
    fn a_zero_mux_never_hits_the_concurrency_bound() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;mux=0"), Some(&e)),
            EffectiveEchDoh::Holes
        );
    }

    // `quic`'s mux is never read (`connectionReuse` only sets under
    // `case "websocket"`) — an out-of-bound `mux` alongside `mode=quic`
    // must not be reported as fatal.
    #[skuld::test]
    fn a_large_mux_with_mode_quic_never_hits_the_concurrency_bound() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("host=cdn.example;mode=quic;mux=99999"),
                Some(&e)
            ),
            EffectiveEchDoh::Holes
        );
    }

    #[skuld::test]
    fn a_fatal_tcp_keepalive_value_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;tcp-keepalive=32768"),
                Some(&e)
            ),
            EffectiveEchDoh::None,
            "tcp-keepalive above tcpKeepAliveParams' 32767 max — config.go rejects it"
        );
    }

    // As above, the LOWER edge — `tcpKeepAliveParams` rejects `v < 0` too,
    // a distinct branch from the overflow case.
    #[skuld::test]
    fn a_negative_tcp_keepalive_value_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;tcp-keepalive=-1"),
                Some(&e)
            ),
            EffectiveEchDoh::None,
            "tcp-keepalive below tcpKeepAliveParams' 0 minimum — config.go rejects it"
        );
    }

    #[skuld::test]
    fn a_zero_or_empty_local_port_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in ["tls;host=cdn.example;localPort=0", "tls;host=cdn.example;localPort="] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::None,
                "opts={opts:?}: ex-ray cannot honor port-0/empty OS-assignment (config.go listenAddr) — exits before dialing"
            );
        }
    }

    #[skuld::test]
    fn an_out_of_range_local_port_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;localPort=65536"),
                Some(&e)
            ),
            EffectiveEchDoh::None,
            "localPort above net.PortFromString's 65535 max — config.go rejects it"
        );
    }

    #[skuld::test]
    fn an_unparseable_remote_port_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;remotePort=not-a-port"),
                Some(&e)
            ),
            EffectiveEchDoh::None,
            "remotePort must be strconv.ParseUint(_, 10, 32)-parseable (config.go) — else it rejects it"
        );
    }

    // `classify_ech_doh` must read whether ex-ray will even ATTEMPT ECH, not
    // just the plugin + ech-doh presence — `ech=never` short-circuits it
    // (config.go's `buildTLSConfig`, `case "never":`) regardless of
    // `tls`/`host`/`ech-doh`.
    #[skuld::test]
    fn ech_never_never_reaches_ex_ray_even_with_tls_and_ech_doh() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host=cdn.example;ech=never"), Some(&e)),
            EffectiveEchDoh::None
        );
    }

    // `ech=never` uses first-wins (matching ex-ray's own `Args.Get`), same as
    // `fail_closed` elsewhere in this module — a later `ech=auto` must not
    // resurrect it.
    #[skuld::test]
    fn ech_never_is_first_wins() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;ech=never;ech=auto"),
                Some(&e)
            ),
            EffectiveEchDoh::None
        );
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;ech=auto;ech=never"),
                Some(&e)
            ),
            EffectiveEchDoh::Holes,
            "the FIRST ech= wins — auto here, so never (second) is ignored"
        );
    }

    // An ABSENT `host` is NOT "no SNI" — ex-ray defaults it to
    // `EX_RAY_DEFAULT_HOST` (a real domain), so the fetch IS reachable.
    #[skuld::test]
    fn absent_host_falls_back_to_ex_rays_own_domain_default_and_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls"), Some(&e)),
            EffectiveEchDoh::Holes
        );
    }

    // But an EXPLICIT `host` must still be a DOMAIN for `ApplyECH` to ever
    // dial DoH at all (`echCacheDomain` returns "" and `ApplyECH` bails
    // otherwise) — an IP-literal `host` means "no SNI to key the lookup
    // on", matching v2ray-core's `net.ParseAddress` exactly: only a MATCHED
    // `[...]` pair strips, and only a non-alphanumeric edge trims
    // whitespace. (An explicitly EMPTY `host=` is a DIFFERENT, fatal case —
    // see `explicitly_empty_host_is_fatal` below, not this one.)
    #[skuld::test]
    fn no_domain_host_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in [
            "tls;host=203.0.113.5",
            "tls;host=[2001:db8::1]",
            "tls;host= 203.0.113.5", // ParseAddress TrimSpaces a non-alnum edge, still an IP
            "tls;host=203.0.113.5 ", // same, trailing
        ] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::None,
                "opts={opts:?} must not reach ex-ray: no domain SNI to key the DoH lookup on"
            );
        }
    }

    // ex-ray's startup ECH lookup (main.go, after `server.Start`) refuses ech=always
    // in a client whose lookup name, `host` with the exp8357 prefix stripped, is
    // present but not a domain.
    #[skuld::test]
    fn ech_always_with_a_host_that_is_not_a_domain_is_fatal() {
        let e = pinned("https://9.9.9.9/dns-query");
        for (opts, want) in [
            ("tls;ech=always;host=203.0.113.5", Some("host")),
            ("tls;ech=always;host=[2001:db8::1]", Some("host")),
            ("tls;ech=always;host= 203.0.113.5", Some("host")),
            ("tls;ech=always;host= ", Some("host")),
            ("tls;ech=always;host=experiment:8357203.0.113.5", Some("host")),
            ("mode=quic;ech=always;host=203.0.113.5", Some("host")),
            ("tls;ech=always;host=203.0.113.5;host=cdn.example", Some("host")),
            // An empty name after the strip: each dial takes it from its destination, `remoteAddr`
            // (with none, Hole's own `SS_REMOTE_HOST`, always an IP literal), which is then the lookup name.
            ("tls;ech=always;host=experiment:8357", Some("host")),
            (
                "tls;ech=always;host=experiment:8357;remoteAddr=203.0.113.5",
                Some("host"),
            ),
            (
                "tls;ech=always;host=experiment:8357;remoteAddr=[2001:db8::1]",
                Some("host"),
            ),
            ("tls;ech=always;host=experiment:8357;remoteAddr=cdn.example", None),
            ("tls;ech=always;host=experiment:8357;host=cdn.example", Some("host")),
            ("tls;ech=always;host=cdn.example", None),
            ("tls;ech=always", None),
            ("tls;ech=auto;host=203.0.113.5", None),
            ("tls;ech=auto;host=experiment:8357", None),
            ("tls;ech=never;host=203.0.113.5", None),
            // A server builds no client TLS config, so makes no startup lookup.
            ("server;tls;ech=always;host=203.0.113.5", None),
            // core.New runs before the lookup.
            ("tls;ech=always;host=203.0.113.5;mux=2000", Some("mux")),
        ] {
            let segments = garter::split_plugin_options(opts).unwrap();
            assert_eq!(ex_ray_fatal_config_error(&segments, Some(&e)), want, "opts={opts:?}");
        }
        let out = warnings_for("ex-ray", Some("tls;ech=always;host=203.0.113.5"), Some(&e));
        assert!(
            out.contains("ex-ray will refuse to start") && out.contains("(host)"),
            "expected the fatal-config warning naming `host`; got:\n{out}"
        );
        let out = warnings_for(
            "ex-ray",
            Some("tls;ech=always;host=experiment:8357;remoteAddr=203.0.113.5"),
            Some(&e),
        );
        assert!(
            out.contains("ex-ray will refuse to start") && out.contains("(host)"),
            "an empty name that falls back to an IP remoteAddr is refused too; got:\n{out}"
        );
    }

    // `parseStringOption(opts, "host", host, false)` rejects a present,
    // explicitly EMPTY `host=` at parse time — the whole plugin process
    // exits before it ever dials anything, regardless of what `remoteAddr`
    // says (v2ray-core's own `tls.WithDestination` empty-`ServerName`
    // fallback to the dial destination still exists but is unreachable via
    // `plugin_opts` — see `ech_fetch_is_reachable`'s doc).
    #[skuld::test]
    fn explicitly_empty_host_is_fatal() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in [
            "tls;host=",
            "tls;host=;remoteAddr=cdn.example",
            "tls;host=;remoteAddr=203.0.113.5",
        ] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::None,
                "opts={opts:?}: host= is fatal regardless of remoteAddr"
            );
        }
        let segments = garter::split_plugin_options("tls;host=").unwrap();
        assert_eq!(ex_ray_fatal_config_error(&segments, None), Some("host"));
    }

    // A bare `host` (no `=`) is `""` in `OptionSegment::value`, but ex-ray's
    // own parser reads it as `"1"` (`crates/ex-ray/args.go`) — a DOMAIN, not
    // an empty SNI. Misreading it as `""` would omit the cover's resolver
    // permit while ex-ray still dials the pinned resolver, stalling under
    // the very cover meant to prevent that.
    #[skuld::test]
    fn bare_host_reads_as_ex_rays_own_domain_default_and_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;host"), Some(&e)),
            EffectiveEchDoh::Holes
        );
    }

    // `ech` and `mode` are CLOSED enums to ex-ray (`switch *echMode` /
    // `switch *mode`, config.go) — a value outside the known set is
    // a config-build error and `main.go` exits (23) before the server ever
    // starts, so no dial of any kind happens. A bare `ech` (no `=`) reads as
    // `"1"` to ex-ray, which is exactly such an invalid value — NOT
    // `"never"` (a different reason to be unreachable) and NOT a value that
    // reaches ex-ray either.
    #[skuld::test]
    fn bare_ech_is_an_invalid_enum_value_and_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;ech"), Some(&e)),
            EffectiveEchDoh::None
        );
    }

    // An explicit, misspelled `ech` value is the same invalid-enum case as
    // the bare-key one above, exercised without relying on `has_value` at
    // all — the enum check must reject any value outside
    // `never`/`auto`/`always`, not just the ones this module happens to name.
    #[skuld::test]
    fn an_unrecognized_ech_value_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;ech=Always"), Some(&e)),
            EffectiveEchDoh::None,
            "ex-ray's echMode switch is case-sensitive; a value ex-ray itself would reject as \
             \"invalid ech mode\" must not be read as reachable"
        );
    }

    // Same closed-enum reasoning as `ech`, for `mode` (config.go's `switch
    // *mode`, `websocket`/`quic` only): a bare `mode` reads as `"1"`, an
    // invalid value on its own. `tls` is present here so the ONLY thing
    // keeping this unreachable is the mode-enum check — without it, `tls`
    // alone would already make this reachable.
    #[skuld::test]
    fn bare_mode_is_an_invalid_transport_and_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;mode"), Some(&e)),
            EffectiveEchDoh::None
        );
    }

    // As `an_unrecognized_ech_value_never_reaches_ex_ray`, for `mode`.
    #[skuld::test]
    fn an_unrecognized_mode_value_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("tls;mode=grpc"), Some(&e)),
            EffectiveEchDoh::None,
            "ex-ray's mode switch accepts only websocket/quic; \"unsupported mode\" is a \
             config-build error, not a fetch that happens"
        );
    }

    // `ParseAddress` strips only a MATCHED `[...]` pair — an unmatched
    // bracket is left as part of the (non-IP, therefore domain) string, so
    // ex-ray treats it as a real SNI and DOES dial DoH.
    #[skuld::test]
    fn unmatched_brackets_are_not_stripped_and_reach_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        for opts in ["tls;host=[2001:db8::1", "tls;host=2001:db8::1]"] {
            assert_eq!(
                effective_ech_doh(bundled("ex-ray"), Some(opts), Some(&e)),
                EffectiveEchDoh::Holes,
                "opts={opts:?}: an unmatched bracket is not IPv6-literal stripping, so this is a \
                 (nonsensical but real) domain string ex-ray will dial DoH for"
            );
        }
    }

    // The Go source cited by `EX_RAY_DEFAULT_HOST`'s doc, pinned at the text
    // level: this crate can't execute ex-ray's Go code, but a literal-string
    // check still fails loudly if the vendored default ever changes without
    // a matching edit here — the same spirit as `resolver_permit_port_matches_doh_port`
    // pinning a value across the tun-engine/hole-bridge crate boundary,
    // applied across the Rust/Go boundary instead.
    #[skuld::test]
    fn ex_ray_default_host_matches_vendored_config_go() {
        let source = include_str!("../../../ex-ray/config.go");
        let expected = format!("flag.String(\"host\", \"{EX_RAY_DEFAULT_HOST}\", \"Hostname for server.\")");
        assert!(
            source.contains(&expected),
            "EX_RAY_DEFAULT_HOST ({EX_RAY_DEFAULT_HOST:?}) no longer matches config.go's `host` flag \
             default — update the constant to match the vendored source"
        );
    }

    // As `ex_ray_default_host_matches_vendored_config_go`, for the closed
    // enum sets `ex_ray_fatal_config_error` hardcodes: a vendored source
    // change that adds/renames an `ech`/`mode` value must fail this test
    // loudly rather than silently change which configs are treated as a
    // fatal ex-ray config-build error.
    #[skuld::test]
    fn ech_and_mode_enums_match_vendored_config_go() {
        let source = include_str!("../../../ex-ray/config.go");

        let ech_arms = go_switch_arms(source, "switch *echMode {");
        for value in ["\"never\"", "\"auto\", \"always\""] {
            assert!(
                ech_arms.contains(value),
                "config.go's `echMode` switch no longer has the arm {value} \u{2014} update \
                 ex_ray_fatal_config_error's `ech` match to the vendored source. Arms:\n{ech_arms}"
            );
        }
        assert_eq!(
            ech_arms.matches("\n\tcase ").count(),
            2,
            "config.go's `echMode` switch gained or lost a case arm beyond never/auto/always \u{2014} \
             update ex_ray_fatal_config_error's `ech` match to the vendored source. Arms:\n{ech_arms}"
        );

        let mode_arms = go_switch_arms(source, "switch *mode {");
        for value in ["\"websocket\"", "\"quic\""] {
            assert!(
                mode_arms.contains(value),
                "config.go's `mode` switch no longer has the arm {value} \u{2014} update \
                 ex_ray_fatal_config_error's `mode` match to the vendored source. Arms:\n{mode_arms}"
            );
        }
        assert_eq!(
            mode_arms.matches("\n\tcase ").count(),
            2,
            "config.go's `mode` switch gained or lost a case arm beyond websocket/quic \u{2014} \
             update ex_ray_fatal_config_error's `mode` match to the vendored source. Arms:\n{mode_arms}"
        );

        // The numeric bounds `ex_ray_fatal_config_error` hardcodes for
        // mux/fwmark (`uint32Opt`), tcp-keepalive (`keepAliveMaxSeconds`),
        // and localPort/remotePort (`net.PortFromString`) — same drift risk, same
        // pin. Pinned on the COMPARISON itself, not `uint32Opt`'s error
        // message: the message is free to change for reasons that have
        // nothing to do with the bound it protects (e.g. to stop a
        // mux=abc\;certRaw=SECRET-shaped escape from leaking a later
        // segment's value through it) — a message-text pin would go stale
        // for that unrelated reason.
        assert!(
            source.contains("v >= 0 && v <= math.MaxUint32"),
            "ex_ray_fatal_config_error's mux/fwmark range (0..=u32::MAX) no longer matches \
             config.go's `uint32Opt` — update the range to the vendored source"
        );
        assert!(
            source.contains("keepAliveMaxSeconds = 32767"),
            "ex_ray_fatal_config_error's tcp-keepalive range (0..=32767) no longer matches \
             config.go's `keepAliveMaxSeconds` — update the range to the vendored source"
        );
        assert!(
            source.contains("rport, err := net.PortFromString(*remotePort)"),
            "ex_ray_fatal_config_error's remotePort ceiling (65535) no longer matches config.go — \
             generateConfig must still parse remotePort with `net.PortFromString`, not a bare \
             `strconv.ParseUint`"
        );
        assert!(
            source.contains("port, err := net.PortFromString(*localPort)"),
            "ex_ray_fatal_config_error's localPort parse no longer matches config.go's `listenAddr` — \
             it must still use `net.PortFromString`, whose ceiling and syntax the mirror copies"
        );
        assert!(
            source.contains("if port == 0 {"),
            "ex_ray_fatal_config_error's localPort nonzero check no longer matches config.go's \
             `listenAddr` — update the mirror to the vendored source"
        );
        assert!(
            source.contains("if !addr.Family().IsIP() {"),
            "ex_ray_fatal_config_error's localAddr IP-literal check no longer matches config.go's \
             `listenAddr` — update ex_ray_local_addr_is_invalid to the vendored source"
        );
        assert!(
            source.contains("family.IsIP() && remoteAddress.IP().IsUnspecified()"),
            "ex_ray_fatal_config_error's remoteAddr unspecified-IP check no longer matches \
             config.go — update ex_ray_remote_addr_is_invalid to the vendored source"
        );
        assert!(
            source.contains("if *echMode == \"always\" && !*tlsEnabled {"),
            "ex_ray_fatal_config_error's ech=always-requires-tls check no longer matches \
             config.go — update the vendored source reference"
        );
        assert!(
            source.contains("if !*tlsEnabled && (*cert != \"\" || *certRaw != \"\" || *key != \"\") {"),
            "ex_ray_fatal_config_error's cert/certRaw/key-requires-tls check no longer matches \
             config.go — update the vendored source reference"
        );
        let port_source = include_str!("../../../ex-ray/third_party/v2ray-core/common/net/port.go");
        assert!(
            port_source.contains("if val > 65535 {"),
            "ex_ray_fatal_config_error's localPort/remotePort ceiling (65535) no longer matches \
             port.go's `PortFromInt` — update the bound to the vendored source"
        );
        let handler_source = include_str!("../../../ex-ray/third_party/v2ray-core/app/proxyman/outbound/handler.go");
        assert!(
            handler_source.contains("config.Concurrency < 1 || config.Concurrency > 1024"),
            "ex_ray_fatal_config_error's mux-concurrency range (1..=1024) no longer matches \
             handler.go's own bound — update the range to the vendored source"
        );

        let main_source = include_str!("../../../ex-ray/main.go");
        assert!(
            main_source.contains(r#"parseEnumOption(opts, "ech", allowedEchModes, echMode)"#),
            "ex_ray_fatal_config_error's unconditional `ech` enum check no longer matches \
             main.go's `parseOptsIntoFlags` — if this call moved back inside a `tlsEnabled` \
             gate, the check must be re-gated too"
        );

        assert!(
            main_source.contains("errors.Is(err, tls.ErrECHLookupNameNotADomain)")
                && source.contains("tlsConfig := &tls.Config{ServerName: *host}")
                && [source, main_source, include_str!("../../../ex-ray/options.go")]
                    .iter()
                    .all(|go| !go.contains(".EchQueryDomain")
                        && !go.contains("EchQueryDomain:")
                        && !go.contains(".EchConfig ")
                        && !go.contains("EchConfig:")),
            "ex_ray_fatal_config_error's ech=always lookup-name check no longer matches main.go's startup \
             ECH lookup, or config.go sets an ECH lookup name or config of its own — update the check \
             to the vendored source"
        );

        let ech_source = include_str!("../../../ex-ray/third_party/v2ray-core/transport/internet/tls/config.go");
        assert!(
            ech_source.contains(&format!("const exp8357 = {V2RAY_CORE_EXP_8357_PREFIX:?}")),
            "V2RAY_CORE_EXP_8357_PREFIX no longer matches v2ray-core's own `exp8357` constant — \
             update the constant to the vendored source"
        );

        let options_source = include_str!("../../../ex-ray/options.go");
        assert!(
            options_source.contains("if c != \"1\" {"),
            "ex_ray_fatal_config_error's tls/server/fastOpen/__android_vpn bad-value check no \
             longer matches options.go's `parseBoolOption` — update the check to the vendored \
             source"
        );
        assert!(
            options_source.contains(r#"u.Scheme != "https" || u.Host == """#),
            "ex_ray_value_is_https_url no longer matches options.go's `parseURLOption` — update \
             the check to the vendored source"
        );
        assert!(
            main_source.contains(r#"parseStringOption(opts, "host", host, false)"#)
                && main_source.contains(r#"parseStringOption(opts, "path", path, false)"#),
            "ex_ray_fatal_config_error's host/path empty-is-fatal check no longer matches \
             main.go's `parseStringOption(..., emptyOK: false)` calls — update the check to the \
             vendored source"
        );
    }

    /// The text of a Go `switch` statement's case arms — between
    /// `switch_header` (exclusive) and the following `default:` (exclusive)
    /// — so a test can assert on exactly the case VALUES present, and fail
    /// loudly if the vendored source gains or loses one, not just if a known
    /// value's text happens to disappear.
    fn go_switch_arms<'a>(source: &'a str, switch_header: &str) -> &'a str {
        let start = source
            .find(switch_header)
            .unwrap_or_else(|| panic!("{switch_header:?} not found in vendored config.go"))
            + switch_header.len();
        let rest = &source[start..];
        let end = rest
            .find("\n\tdefault:")
            .unwrap_or_else(|| panic!("no `default:` arm found after {switch_header:?} in vendored config.go"));
        &rest[..end]
    }

    // `host` uses first-wins too, matching every other flag here.
    #[skuld::test]
    fn domain_host_is_first_wins() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=203.0.113.5;host=cdn.example"),
                Some(&e)
            ),
            EffectiveEchDoh::None,
            "the FIRST host= wins — an IP literal here, so the later domain is ignored"
        );
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("tls;host=cdn.example;host=203.0.113.5"),
                Some(&e)
            ),
            EffectiveEchDoh::Holes,
            "the FIRST host= wins — a domain here, so the later IP literal is ignored"
        );
    }

    // ex-ray's `buildTLSConfig` (and therefore its whole `ech` switch) is
    // only called when `tlsEnabled` — never for a plain, non-quic transport
    // with no `tls` flag (config.go's `if *tlsEnabled { ... }` guard, and
    // `mode=quic`'s own `*tlsEnabled = true` in the mode switch above it). A
    // permit or warning for this config would be for a fetch that provably
    // cannot happen.
    #[skuld::test]
    fn no_tls_and_not_quic_never_reaches_ex_ray() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("host=cdn.example;mode=websocket"), Some(&e)),
            EffectiveEchDoh::None
        );
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), None, Some(&e)),
            EffectiveEchDoh::None
        );
    }

    // `mode=quic` force-enables TLS even with no explicit `tls` flag
    // (config.go's mode switch, `*tlsEnabled = true`) — first-wins, matching
    // every other flag here.
    #[skuld::test]
    fn quic_mode_reaches_ex_ray_without_an_explicit_tls_flag() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some("host=cdn.example;mode=quic"), Some(&e)),
            EffectiveEchDoh::Holes
        );
        assert_eq!(
            effective_ech_doh(
                bundled("ex-ray"),
                Some("host=cdn.example;mode=quic;mode=websocket"),
                Some(&e)
            ),
            EffectiveEchDoh::Holes,
            "first-wins: the second mode= does not un-set the quic TLS force-enable"
        );
    }

    // A malformed `opts` string makes `inject_plugin_directives` return `Err`
    // and the plugin chain never starts — neither accessor may panic, and
    // both must read this as "nothing reaches ex-ray".
    #[skuld::test]
    fn malformed_opts_reaches_ex_ray_as_nothing_not_a_panic() {
        let e = pinned("https://9.9.9.9/dns-query");
        assert!(!ech_doh_will_reach_ex_ray(
            bundled("ex-ray"),
            Some(r"path=/a\"),
            Some(&e)
        ));
        assert_eq!(
            effective_ech_doh(bundled("ex-ray"), Some(r"path=/a\"), Some(&e)),
            EffectiveEchDoh::None
        );
    }
}

#[cfg(test)]
#[path = "plugin_tests.rs"]
mod plugin_tests;
