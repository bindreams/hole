//! Client-side roundtrip driver: a garter client chain → `ProxyClientStream`
//! → fake sentinel. Keeps the plugin tests decoupled from the VPN bridge.
//! Transport-agnostic: the client plugin's local listener is
//! always TCP loopback regardless of the client↔server transport
//! (WS/WS-TLS/QUIC live between the plugin processes).
//!
//! This crate sits outside the bridge's cooperative-cancel chain, so the lone
//! `CancellationToken::new` below carries a sanctioned per-call-site allow
//! (hole's `clippy.toml` `CancellationToken::new` rule).

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use shadowsocks::config::{ServerAddr, ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address;
use shadowsocks::ProxyClientStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::ports;

const HEAD_REQUEST: &[u8] = b"HEAD / HTTP/1.0\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";

/// Why a tunnel roundtrip did not reach the sentinel. Classified at each failure
/// site from its typed source (the `io::Error`/`ErrorKind` or a driver timeout
/// branch), so callers assert on the disposition instead of parsing `detail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotReachableKind {
    /// Building the ss client config failed (fixture/config error).
    ServerConfig,
    /// The ss-client connect to the local plugin failed (non-timeout).
    ConnectFailed,
    /// The ss-client connect timed out.
    ConnectTimeout,
    /// The peer closed the link before a valid reply — clean EOF, `UnexpectedEof`,
    /// `ConnectionReset`, `BrokenPipe`, or `ConnectionAborted`. A pre-handshake
    /// gate refusal surfaces here, whether the close is FIN (EOF) or RST (reset).
    PeerClosed,
    /// The read timed out, distinct from a peer close so a fail-closed assert
    /// can exclude transient slowness.
    ReadTimeout,
    /// Bytes arrived but were not the expected `HTTP` reply.
    WrongReply,
}

/// Outcome of a single client roundtrip.
#[derive(Debug)]
pub enum Roundtrip {
    /// `HEAD /` traversed client-plugin → server-plugin → ss-server → sentinel
    /// and an `HTTP`-prefixed reply came all the way back.
    Reachable { latency_ms: u64 },
    /// The client chain failed to start.
    ChainFailed(ChainFailure),
    /// The tunnel connect/read failed, timed out, or returned non-HTTP bytes.
    /// `kind` is the typed disposition; `detail` is the human-readable cause.
    NotReachable { kind: NotReachableKind, detail: String },
}

/// Why the client chain did not start.
#[derive(Debug)]
pub enum ChainFailure {
    /// Reserving the SS_LOCAL port failed.
    Reservation(std::io::Error),
    /// The chain reported a start error other than a retried bind conflict.
    Start(garter::StartError),
    /// The chain dropped its ready sender without reporting; carries the runner's
    /// result, the record of why.
    ReadyDropped(Result<garter::Result<()>, tokio::task::JoinError>),
    /// The chain reported nothing within `ready_timeout`.
    ReadyTimeout(tokio::time::error::Elapsed),
}

/// Tunable timeouts. Every budget here is a failure-to-human bound for a wedged
/// *subprocess* (the external-event exception in
/// docs/contributing/testing.md#no-synchronization-by-elapsed-time), NOT intra-process
/// synchronization — so each must be generous enough to never fire on a
/// legitimate-but-slow operation, only on a genuine hang.
///
/// The defaults are deliberately large because the data path crosses a plugin
/// chain that extracts and execs a freshly-built `ex-ray` on first run. With
/// **galoshes** on both ends, the server and client each extract their own
/// embedded `ex-ray` concurrently, and a cold host scanning those binaries
/// (Windows Defender on a just-built `ex-ray.exe`) can push the first
/// roundtrip past a single-digit-second bound. On a healthy host the roundtrip
/// completes in milliseconds and the budget is never approached; on a true
/// wedge the test still fails in bounded time. These are failure bounds, not
/// expected durations; do not tighten them.
pub struct RoundtripConfig {
    pub ss_connect_timeout: Duration,
    pub read_timeout: Duration,
    pub ready_timeout: Duration,
    /// How garter decides the client plugin is ready. The bridge runs ex-ray with
    /// `ExpectSitrep`; `Probe` does not read the plugin's sitrep `fatal` detail.
    pub client_readiness: garter::ReadinessMode,
    /// Environment variables for the client plugin, beside those SIP003 gives it.
    pub client_env: Vec<(String, String)>,
}

impl Default for RoundtripConfig {
    fn default() -> Self {
        Self {
            ss_connect_timeout: Duration::from_secs(20),
            read_timeout: Duration::from_secs(20),
            ready_timeout: Duration::from_secs(30),
            client_readiness: garter::ReadinessMode::default(),
            client_env: Vec::new(),
        }
    }
}

/// Drive one client roundtrip through `client_plugin_path` (started in client
/// mode with `client_opts`) to a `(server_host, server_port)` SS server that is
/// already fronted by a server-mode plugin, tunneling a `HEAD /` to `sentinel`.
///
/// `method`/`password` must match the SS server behind the plugin chain.
#[allow(clippy::too_many_arguments)] // test driver: eight plain inputs read clearer than a params struct here.
pub async fn run_roundtrip(
    client_plugin_path: &str,
    client_opts: Option<&str>,
    server_host: &str,
    server_port: u16,
    method: CipherKind,
    password: &str,
    sentinel: SocketAddr,
    cfg: &RoundtripConfig,
) -> Roundtrip {
    let started = Instant::now();
    let chain = match ClientChain::start(client_plugin_path, client_opts, server_host, server_port, cfg).await {
        Ok(chain) => chain,
        Err(failure) => return Roundtrip::ChainFailed(failure),
    };
    let outcome = run_tunnel(chain.listen, method, password, sentinel, cfg, started).await;
    chain.stop().await;
    outcome
}

/// A running client-mode plugin chain.
pub struct ClientChain {
    /// Where a shadowsocks client connects.
    pub listen: SocketAddr,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<garter::Result<()>>,
}

impl ClientChain {
    /// Start `client_plugin_path` in client mode towards a server-mode plugin at `(server_host, server_port)`.
    pub async fn start(
        client_plugin_path: &str,
        client_opts: Option<&str>,
        server_host: &str,
        server_port: u16,
        cfg: &RoundtripConfig,
    ) -> Result<Self, ChainFailure> {
        // Reserve SS_LOCAL, spawn the client chain, and await its readiness.
        // Retried, unboundedly, only on `StartError::BindConflict` — real
        // ephemeral-port saturation, which no retry budget should mask. Every
        // other outcome (ready, a non-conflict `StartError`, a dropped sender, or
        // the per-attempt `cfg.ready_timeout` firing) ends the loop, so an
        // ambiguous or wedged child cannot spin. The outer bound is the
        // `test-plugin-e2e` step's `timeout-minutes` in `ci.yaml`, which fails the
        // step with its log kept; the milestone logging below leaves evidence in
        // that log if it fires.
        let mut attempt: u64 = 1;
        loop {
            // SS_LOCAL: why this reservation is TCP+UDP is in the `ports` module doc.
            let local = match ports::reserve_ss_local().await {
                Ok(addr) => addr,
                Err(e) => return Err(ChainFailure::Reservation(e)),
            };

            // Sanctioned: this crate is outside the bridge cancel chain
            // (clippy.toml `CancellationToken::new` rule); the chain owns this
            // token's whole life.
            #[allow(clippy::disallowed_methods)]
            let cancel = CancellationToken::new();
            let (ready_tx, ready_rx) = oneshot::channel();
            let plugin = cfg.client_env.iter().fold(
                garter::BinaryPlugin::new(client_plugin_path, client_opts).readiness(cfg.client_readiness),
                |plugin, (key, value)| plugin.env(key, value),
            );
            let runner = garter::ChainRunner::new()
                .add(Box::new(plugin))
                .cancel_token(cancel.clone())
                .on_ready(ready_tx);

            let env = garter::PluginEnv {
                local_host: local.ip(),
                local_port: local.port(),
                remote_host: server_host.to_string(),
                remote_port: server_port,
                // `ChainRunner::run` ignores this field for a `BinaryPlugin`
                // chain — the child's `SS_PLUGIN_OPTIONS` is set from
                // `BinaryPlugin::new`'s `options` (see garter/src/binary.rs).
                // Setting it here would be dead.
                plugin_options: None,
            };
            let handle = tokio::spawn(async move { runner.run(env).await });

            match timeout(cfg.ready_timeout, ready_rx).await {
                Ok(Ok(Ok(chain_ready))) => {
                    return Ok(Self {
                        listen: chain_ready.listen,
                        cancel,
                        handle,
                    })
                }
                Ok(Ok(Err(garter::StartError::BindConflict { addr, errno }))) => {
                    if attempt == 1 || attempt.is_multiple_of(10) {
                        tracing::info!(
                            attempt,
                            %addr,
                            errno,
                            "client plugin SS_LOCAL bind conflict; retrying with a fresh port"
                        );
                    }
                    cancel.cancel();
                    let _ = handle.await;
                    attempt = attempt.saturating_add(1);
                }
                Ok(Ok(Err(start_err))) => {
                    cancel.cancel();
                    let _ = handle.await;
                    return Err(ChainFailure::Start(start_err));
                }
                Ok(Err(_recv)) => {
                    cancel.cancel();
                    return Err(ChainFailure::ReadyDropped(handle.await));
                }
                Err(elapsed) => {
                    cancel.cancel();
                    handle.abort();
                    return Err(ChainFailure::ReadyTimeout(elapsed));
                }
            }
        }
    }

    /// Graceful chain teardown (SIP003u shutdown), then await the runner task.
    pub async fn stop(self) {
        self.cancel.cancel();
        let _ = self.handle.await;
    }
}

async fn run_tunnel(
    listen: SocketAddr,
    method: CipherKind,
    password: &str,
    sentinel: SocketAddr,
    cfg: &RoundtripConfig,
    started: Instant,
) -> Roundtrip {
    let svr_cfg = match ServerConfig::new(ServerAddr::SocketAddr(listen), password.to_string(), method) {
        Ok(c) => c,
        Err(e) => return not_reachable(NotReachableKind::ServerConfig, format!("server config: {e}")),
    };
    let ctx: SharedContext = Context::new_shared(ServerType::Local);
    let target = Address::SocketAddress(sentinel);

    let mut stream = match timeout(
        cfg.ss_connect_timeout,
        ProxyClientStream::connect(ctx, &svr_cfg, target),
    )
    .await
    {
        Ok(Ok(s)) => s,
        // A timeout could still slip through as an io error here, so classify by kind.
        Ok(Err(e)) => return not_reachable(kind_from_connect_err(&e), format!("ss connect: {e}")),
        Err(_) => return not_reachable(NotReachableKind::ConnectTimeout, "ss connect timed out".into()),
    };

    let _ = stream.write_all(HEAD_REQUEST).await;

    let mut buf = [0u8; 64];
    match timeout(cfg.read_timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 && buf[..n].starts_with(b"HTTP") => {
            let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX).max(1);
            Roundtrip::Reachable { latency_ms }
        }
        Ok(Ok(n)) if n > 0 => not_reachable(
            NotReachableKind::WrongReply,
            format!("non-HTTP reply: {}", hex::encode(&buf[..n.min(16)])),
        ),
        Ok(Ok(_)) => not_reachable(NotReachableKind::PeerClosed, "EOF before any reply".into()),
        Ok(Err(e)) => not_reachable(kind_from_read_err(&e), format!("read: {e}")),
        Err(_) => not_reachable(NotReachableKind::ReadTimeout, "read timed out".into()),
    }
}

fn not_reachable(kind: NotReachableKind, detail: String) -> Roundtrip {
    Roundtrip::NotReachable { kind, detail }
}

/// Map an ss-connect `io::Error` to a disposition: an `ErrorKind::TimedOut`
/// surfacing here is still a connect timeout; everything else is a connect
/// failure.
fn kind_from_connect_err(e: &std::io::Error) -> NotReachableKind {
    match e.kind() {
        ErrorKind::TimedOut => NotReachableKind::ConnectTimeout,
        _ => NotReachableKind::ConnectFailed,
    }
}

/// Map a read `io::Error` to a disposition. A peer that closes the link
/// pre-reply surfaces as `UnexpectedEof` (FIN) or `ConnectionReset`/`BrokenPipe`/
/// `ConnectionAborted` (RST) depending on the teardown race; all are `PeerClosed`.
fn kind_from_read_err(e: &std::io::Error) -> NotReachableKind {
    match e.kind() {
        ErrorKind::TimedOut => NotReachableKind::ReadTimeout,
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::BrokenPipe
        | ErrorKind::ConnectionAborted => NotReachableKind::PeerClosed,
        _ => NotReachableKind::ConnectFailed,
    }
}
