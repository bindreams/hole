//! One-shot shadowsocks client test runner.
//!
//! Completely isolated from `ProxyManager` / `ProxyState`. Each call
//! optionally spawns a transient SIP003 plugin sidecar (e.g.
//! v2ray-plugin/ex-ray), opens a single TCP relay through
//! the configured shadowsocks server to a public-internet sentinel, and
//! reports a granular per-phase outcome. Concurrent calls are safe — each
//! gets its own plugin process and its own [`ProxyClientStream`].

use crate::dns::bootstrap::BootstrapError;
use crate::dns::ech::EchDoh;
use crate::proxy::plugin::{
    admit_plugin, choose_ech_doh, effective_ech_doh, refuses_its_options, starts_with_an_ech_lookup, AdmittedPlugin,
    EffectiveEchDoh,
};
use hole_common::config::ServerEntry;
use hole_common::protocol::{ServerTestOutcome, LATENCY_VALIDATED_ON_CONNECT};
use shadowsocks::config::{ServerAddr, ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address;
use shadowsocks::ProxyClientStream;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use tun_engine::routing::BlockedIpv6;

const HEAD_REQUEST: &[u8] = b"HEAD / HTTP/1.0\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";

/// Budget for [`preflight`]'s raw TCP connect. Matches
/// `reachability::CONNECT_DEADLINE`, so the two classifiers give a closed
/// port the same verdict.
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(3);

// A budget under the refusal cost cannot report a refusal: the timer fires
// first and every refused server is reported as "did not respond".
const _: () = assert!(PREFLIGHT_TIMEOUT.as_millis() > util::syn_budget::REFUSAL_COST.as_millis());

/// Tunable parameters. Production code constructs [`TestConfig::production`].
/// Tests construct a custom one with shorter timeouts and dynamic sentinels.
#[derive(Clone)]
pub struct TestConfig {
    pub preflight_timeout: Duration,
    pub ss_connect_timeout: Duration,
    pub sentinel_read_timeout: Duration,
    /// Two sentinel `host:port` strings (the second is the fallback).
    pub sentinels: [String; 2],
    /// Where bundled plugins resolve; a test can stage an install directory.
    pub plugin_source: crate::proxy::PluginSource,
    /// User's resolver config for the private-DoH server bootstrap.
    pub dns: hole_common::config::DnsConfig,
    /// How the server hostname resolves; a test can inject a DoH querier to
    /// drive the full preflight path with no OS resolver or network.
    pub bootstrap: crate::dns::bootstrap::BootstrapResolver,
    /// What connects the computer, by address family.
    pub uplinks: fn() -> tun_engine::gateway::DefaultInterfaces,
    /// The block of IPv6 in force while the test runs.
    pub blocked_ipv6: Option<BlockedIpv6>,
}

/// The test failed as the network can make it fail, while the session's block of IPv6 stopped an address it could have
/// needed. It says nothing about the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Blocked;

impl std::fmt::Debug for TestConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestConfig")
            .field("preflight_timeout", &self.preflight_timeout)
            .field("ss_connect_timeout", &self.ss_connect_timeout)
            .field("sentinel_read_timeout", &self.sentinel_read_timeout)
            .field("sentinels", &self.sentinels)
            .field("dns", &self.dns)
            .finish_non_exhaustive()
    }
}

impl TestConfig {
    pub fn production(plugin_source: crate::proxy::PluginSource) -> Self {
        Self {
            preflight_timeout: PREFLIGHT_TIMEOUT,
            ss_connect_timeout: Duration::from_secs(5),
            sentinel_read_timeout: Duration::from_secs(5),
            sentinels: ["1.1.1.1:80".to_string(), "1.0.0.1:80".to_string()],
            dns: hole_common::config::DnsConfig::default(),
            plugin_source,
            bootstrap: Default::default(),
            uplinks: tun_engine::gateway::default_interfaces,
            blocked_ipv6: None,
        }
    }
}

/// Run a one-shot test against the given server entry.
///
/// Walks three phases:
///
/// 1. Pre-flight DNS + raw TCP probe to detect "the server endpoint is plainly
///    unreachable" without spending the cost of a plugin spawn.
/// 2. Optional v2ray-plugin (or any SIP003 plugin) spawn. The
///    `Plugin` guard's `Drop` impl tears down the child process on every
///    exit path, including panics.
/// 3. A real shadowsocks tunnel via [`ProxyClientStream::connect`], with a
///    `HEAD /` request sent through to a public sentinel and the response
///    inspected. Two sentinels are tried in series; both must time out for the
///    "server cannot reach internet" diagnosis.
///
/// The error is no finding about the server. While the session blocks IPv6, this alone decides between the two, once the
/// test has ended.
pub async fn run_server_test(entry: &ServerEntry, cfg: &TestConfig) -> Result<ServerTestOutcome, Ipv6Blocked> {
    let mut needed = Vec::new();
    let end = find_end(entry, cfg, &mut needed).await;
    if cfg
        .blocked_ipv6
        .is_some_and(|block| tells_nothing(&end, &needed, block))
    {
        return Err(Ipv6Blocked);
    }
    Ok(end.into_outcome())
}

/// Whether `block` may be all that brought a test to this end, which could have needed these hosts.
fn tells_nothing(end: &TestEnd, needed: &[NeededHost], block: BlockedIpv6) -> bool {
    end.network_can_cause()
        && needed.iter().any(|host| match host {
            NeededHost::Address(address) => block.stops(*address),
            NeededHost::Name => true,
        })
}

/// A host that the test could have needed: the server, or a resolver.
enum NeededHost {
    Address(IpAddr),
    /// Hole does not look it up, so its address is not known.
    Name,
}

/// How a test ended. Finer than [`ServerTestOutcome`], where one variant holds failures that the network can cause and
/// failures that the entry alone does.
#[derive(Debug)]
enum TestEnd {
    Reachable {
        latency_ms: u64,
    },
    PluginRefused {
        detail: String,
    },
    InvalidServerName,
    LookupFailed,
    OnlyIpv6Resolvers,
    TcpRefused,
    TcpTimeout,
    UnusableCredentials {
        detail: String,
    },
    PluginOptionsRefused {
        detail: String,
    },
    PluginStartFailed {
        detail: String,
    },
    /// The plugin looks its ECH config up before it is ready, and did not become so.
    PluginWithLookupStartFailed {
        detail: String,
    },
    InvalidSentinel {
        detail: String,
    },
    ConnectFailed {
        detail: String,
    },
    TunnelHandshakeFailed,
    NetworkBlocked,
    ServerCannotReachInternet,
    SentinelMismatch {
        detail: String,
    },
}

impl TestEnd {
    /// Whether an address that is out of reach can bring this end about.
    fn network_can_cause(&self) -> bool {
        match self {
            Self::Reachable { .. } => false,
            Self::PluginRefused { .. } => false,
            Self::InvalidServerName => false,
            Self::LookupFailed => true,
            Self::OnlyIpv6Resolvers => true,
            Self::TcpRefused => true,
            Self::TcpTimeout => true,
            Self::UnusableCredentials { .. } => false,
            Self::PluginOptionsRefused { .. } => false,
            Self::PluginStartFailed { .. } => false,
            Self::PluginWithLookupStartFailed { .. } => true,
            Self::InvalidSentinel { .. } => false,
            Self::ConnectFailed { .. } => true,
            Self::TunnelHandshakeFailed => true,
            Self::NetworkBlocked => true,
            // A network that resets the connection looks the same.
            Self::ServerCannotReachInternet => true,
            // The answer came through the server.
            Self::SentinelMismatch { .. } => false,
        }
    }

    fn into_outcome(self) -> ServerTestOutcome {
        match self {
            Self::Reachable { latency_ms } => ServerTestOutcome::Reachable { latency_ms },
            Self::PluginRefused { detail } => ServerTestOutcome::PluginStartFailed { detail },
            Self::InvalidServerName => ServerTestOutcome::DnsFailed,
            Self::LookupFailed => ServerTestOutcome::DnsFailed,
            Self::OnlyIpv6Resolvers => ServerTestOutcome::OnlyIpv6Resolvers,
            Self::TcpRefused => ServerTestOutcome::TcpRefused,
            Self::TcpTimeout => ServerTestOutcome::TcpTimeout,
            Self::UnusableCredentials { detail } => ServerTestOutcome::InternalError { detail },
            Self::PluginOptionsRefused { detail } => ServerTestOutcome::PluginStartFailed { detail },
            Self::PluginStartFailed { detail } => ServerTestOutcome::PluginStartFailed { detail },
            Self::PluginWithLookupStartFailed { detail } => ServerTestOutcome::PluginStartFailed { detail },
            Self::InvalidSentinel { detail } => ServerTestOutcome::InternalError { detail },
            Self::ConnectFailed { detail } => ServerTestOutcome::InternalError { detail },
            Self::TunnelHandshakeFailed => ServerTestOutcome::TunnelHandshakeFailed,
            Self::NetworkBlocked => ServerTestOutcome::NetworkBlocked,
            Self::ServerCannotReachInternet => ServerTestOutcome::ServerCannotReachInternet,
            Self::SentinelMismatch { detail } => ServerTestOutcome::SentinelMismatch { detail },
        }
    }
}

/// The test itself. `needed` gets the hosts it could have needed up to its end.
async fn find_end(entry: &ServerEntry, cfg: &TestConfig, needed: &mut Vec<NeededHost>) -> TestEnd {
    let started = Instant::now();

    // A refused plugin ends the test before anything is dialed.
    let plugin = match admit_plugin(&cfg.plugin_source, entry) {
        Ok(plugin) => plugin,
        Err(e) => {
            warn!(error = &e as &dyn std::error::Error, "server test: plugin refused");
            return TestEnd::PluginRefused { detail: e.to_string() };
        }
    };

    needed.extend(name_resolvers(entry, cfg));
    let bootstrapped = match bootstrap_server(entry, cfg).await {
        Ok(b) => b,
        Err(end) => return end,
    };
    let server_ip = bootstrapped.server_ip;
    needed.push(NeededHost::Address(server_ip));
    let server_host = crate::dns::bootstrap::handoff_host(server_ip);

    // Phase 1: pre-flight DNS + TCP probe. Skipped for a QUIC server: its
    // public endpoint is UDP-only, so a raw TCP connect can't validate it (it
    // would always surface as a false TcpRefused/TcpTimeout). The full tunnel
    // handshake below still produces a correct diagnosis for an unreachable
    // QUIC server.
    if server_endpoint_is_udp(plugin.as_ref(), entry.server.expose()) {
        debug!("server_test: skipping TCP preflight for UDP (quic) server endpoint");
        // The handshake below would wait for about 11 seconds and find the same.
        if cfg.blocked_ipv6.is_some_and(|block| block.stops(server_ip)) {
            return TestEnd::TcpTimeout;
        }
    } else if let Err(end) = preflight(SocketAddr::new(server_ip, entry.server_port), cfg.preflight_timeout).await {
        return end;
    }

    let mut svr_cfg = match build_server_config(entry, server_ip) {
        Ok(c) => c,
        Err(detail) => return TestEnd::UnusableCredentials { detail },
    };

    let ech_doh = choose_ech_doh(plugin.as_ref(), &cfg.dns, bootstrapped.via, &cfg.bootstrap).await;
    if let Some(plugin) = &plugin {
        needed.extend(ech_resolvers(plugin, ech_doh.as_ref(), cfg));
    }

    // Phase 2: spawn plugin if configured. The guard's Drop kills the child.
    let _plugin_guard = match maybe_start_plugin(plugin.as_ref(), &mut svr_cfg, &server_host, ech_doh.as_ref()).await {
        Ok(p) => p,
        Err(end) => return end,
    };

    // Phase 3: try each sentinel until one returns bytes or both fail.
    //
    // Diagnosis for v1 AEAD ciphers (the dominant deployment): on AEAD
    // decryption failure the rust SS server silently drains the client
    // forever (anti-probing `ignore_until_end`), so a HANDSHAKE FAILURE
    // produces a CLIENT TIMEOUT, not a clean EOF; whereas a successful
    // handshake with a failed upstream connect closes our tunnel side
    // cleanly, producing EOF. Hence: Timeout → most likely wrong creds;
    // EOF → most likely upstream failure. Two sentinels are tried in
    // series so a transient hiccup doesn't poison the diagnosis; the first
    // definitive timeout breaks early.
    //
    // AEAD-2022 caveat: 2022 ciphers close immediately on bad creds (RST
    // via SO_LINGER 0), producing EOF — misdiagnosed as
    // `ServerCannotReachInternet`. The v1 path is the priority.
    let context: SharedContext = Context::new_shared(ServerType::Local);
    let mut handshake_timeout_observed = false;
    for sentinel in &cfg.sentinels {
        match try_sentinel(Arc::clone(&context), &svr_cfg, sentinel, cfg).await {
            SentinelOutcome::Ok => {
                let raw = started.elapsed().as_millis();
                let latency_ms = u64::try_from(raw).unwrap_or(u64::MAX).max(1);
                debug_assert_ne!(latency_ms, LATENCY_VALIDATED_ON_CONNECT);
                return TestEnd::Reachable { latency_ms };
            }
            SentinelOutcome::Timeout => {
                handshake_timeout_observed = true;
                break;
            }
            SentinelOutcome::Mismatch { detail } => return TestEnd::SentinelMismatch { detail },
            SentinelOutcome::HandshakeClosed => continue,
            SentinelOutcome::Invalid { detail } => return TestEnd::InvalidSentinel { detail },
            SentinelOutcome::ConnectFailed { detail } => return TestEnd::ConnectFailed { detail },
        }
    }

    let tunnel_end = if handshake_timeout_observed {
        TestEnd::TunnelHandshakeFailed
    } else {
        TestEnd::ServerCannotReachInternet
    };

    reclassify_blocked(
        tunnel_end,
        // The DoH-resolved IP, never the proxy domain: the reachability probe
        // must not OS-resolve the hostname (that would reopen the DNS leak).
        &server_ip.to_string(),
        entry.server_port,
        &hole_common::logging::redact_arm::token_for(&entry.id),
        plugin.is_some(),
        entry.plugin_opts.as_deref(),
        // One-shot probe; no caller-side cancel exists in run_server_test.
        &{
            #[allow(clippy::disallowed_methods)] // See clippy.toml: one-shot CancellationToken::new.
            CancellationToken::new()
        },
    )
    .await
}

// Helpers -------------------------------------------------------------------------------------------------------------

/// The resolvers that could have found the server's name. Each of the list: another one that answers can know the name
/// otherwise, or not at all.
fn name_resolvers(entry: &ServerEntry, cfg: &TestConfig) -> Vec<NeededHost> {
    if entry.server.expose().parse::<IpAddr>().is_ok() {
        return Vec::new();
    }
    cfg.dns.servers.iter().copied().map(NeededHost::Address).collect()
}

/// The resolvers that ex-ray could have looked its ECH config up at: the one that answered, or any where none did. One
/// that replied with an error did not. A failed lookup ends its start.
fn ech_resolvers(plugin: &AdmittedPlugin<'_>, ech_doh: Option<&EchDoh>, cfg: &TestConfig) -> Vec<NeededHost> {
    match effective_ech_doh(plugin, ech_doh) {
        EffectiveEchDoh::None => Vec::new(),
        EffectiveEchDoh::Holes => match ech_doh.and_then(|e| e.source.answering_ip()) {
            Some(answered) => vec![NeededHost::Address(answered)],
            None => cfg.dns.servers.iter().copied().map(NeededHost::Address).collect(),
        },
        EffectiveEchDoh::Operators(url) => {
            vec![crate::dns::ech::authority_ip(&url).map_or(NeededHost::Name, NeededHost::Address)]
        }
    }
}

/// Resolve the server hostname over PRIVATE DoH (never the OS resolver),
/// as `start_cancellable` does; the resolver arms the resolved IP for
/// redaction. Fail-closed unless `dns.allow_insecure_bootstrap`; on failure
/// the host is logged here, not surfaced.
/// Preflight connects to the raw resolved IP; only the plugin handoff uses
/// the bracket-safe `handoff_host`.
async fn bootstrap_server(
    entry: &ServerEntry,
    cfg: &TestConfig,
) -> Result<crate::dns::bootstrap::Bootstrapped, TestEnd> {
    cfg.bootstrap.resolve(entry, &cfg.dns, cfg.uplinks).await.map_err(|e| {
        tracing::warn!(
            server = %hole_common::logging::redact_arm::token_for(&entry.id),
            server_kind = hole_common::logging::redact_arm::server_kind(entry.server.expose()),
            error = &e as &dyn std::error::Error,
            "server_test: DoH bootstrap failed"
        );
        match e {
            BootstrapError::InvalidName => TestEnd::InvalidServerName,
            BootstrapError::OnlyIpv6Resolvers => TestEnd::OnlyIpv6Resolvers,
            BootstrapError::CertificateRejected
            | BootstrapError::MalformedReply
            | BootstrapError::NoAnswer
            | BootstrapError::Transport
            | BootstrapError::Timeout
            | BootstrapError::Unreachable
            | BootstrapError::NoRoute => TestEnd::LookupFailed,
        }
    })
}

/// Per-sentinel result, internal to this module.
enum SentinelOutcome {
    Ok,
    HandshakeClosed,
    Mismatch { detail: String },
    Timeout,
    Invalid { detail: String },
    ConnectFailed { detail: String },
}

/// If the tunnel test ended in a failure a network block can masquerade as,
/// probe the server out-of-band and upgrade to [`TestEnd::NetworkBlocked`]
/// when the probe confirms the network reset or dropped the connection. Every
/// other end passes through unchanged, so `PluginStartFailed`, `Reachable`,
/// etc. are preserved and a reachable server can never be falsely blocked.
async fn reclassify_blocked(
    tunnel_end: TestEnd,
    host: &str,
    port: u16,
    token: &str,
    has_plugin: bool,
    plugin_opts: Option<&str>,
    cancel: &CancellationToken,
) -> TestEnd {
    match tunnel_end {
        TestEnd::TunnelHandshakeFailed | TestEnd::ServerCannotReachInternet => {
            if crate::reachability::probe_server_reachability(host, port, token, has_plugin, plugin_opts, cancel).await
                == crate::reachability::ReachabilityVerdict::Blocked
            {
                TestEnd::NetworkBlocked
            } else {
                tunnel_end
            }
        }
        other => other,
    }
}

/// True if the server's public endpoint is reached over UDP rather than TCP,
/// i.e. the configured plugin negotiates a QUIC transport (`mode=quic`). The
/// raw TCP preflight probe is meaningless for such an endpoint — there is no
/// TCP listener to connect to — so [`run_server_test`] skips it and lets the
/// full tunnel handshake produce the diagnosis. Covers a direct
/// v2ray-plugin/ex-ray QUIC server AND a galoshes server (which passes
/// `mode=quic` through to its embedded ex-ray). Shares the reachability
/// probe's transport classifier, so the two agree on what a QUIC endpoint
/// is.
fn server_endpoint_is_udp(plugin: Option<&AdmittedPlugin<'_>>, server: &str) -> bool {
    let opts = plugin.and_then(AdmittedPlugin::opts);
    let transport = crate::reachability::classify_transport(plugin.is_some(), opts, server)
        .expect("`admit_plugin` refuses options that do not split");
    matches!(transport, crate::reachability::ProbeTransport::Quic { .. })
}

/// Raw-TCP-connect to the DoH-resolved `addr`. Returns `Err(end)` with a
/// granular reason on failure, or `Ok(())` on a successful connect (the stream
/// is dropped immediately — only the connect matters). DNS is already done by
/// the bootstrap resolver, so this connects to the raw IP (no name lookup,
/// no bracket parsing).
async fn preflight(addr: SocketAddr, timeout_dur: Duration) -> Result<(), TestEnd> {
    match timeout(timeout_dur, TcpStream::connect(addr)).await {
        Err(_) => Err(TestEnd::TcpTimeout),
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Err(TestEnd::TcpRefused),
        Ok(Err(_)) => Err(TestEnd::TcpTimeout),
        Ok(Ok(_)) => Ok(()),
    }
}

/// Build a [`ServerConfig`] from a [`ServerEntry`], dialing the DoH-resolved
/// `server_ip` (not the hostname) so the bare-SS connect never OS-resolves the
/// proxy domain. The plugin (if any) is **not** set here — that happens in
/// [`maybe_start_plugin`], which overrides the address to the plugin's local
/// port after the plugin has bound it.
fn build_server_config(entry: &ServerEntry, server_ip: IpAddr) -> Result<ServerConfig, String> {
    let cipher: CipherKind = entry
        .method
        .parse()
        .map_err(|_| format!("unsupported cipher: {}", entry.method))?;
    ServerConfig::new(
        ServerAddr::SocketAddr(SocketAddr::new(server_ip, entry.server_port)),
        entry.password.expose().to_owned(),
        cipher,
    )
    // Never `{e}`: `ServerConfigError`'s own `Display` names the offending
    // base64 symbol and its offset, and this string becomes a
    // `ServerTestOutcome` the GUI shows. Same classifier, and therefore the
    // same message, as `build_ss_config`'s.
    .map_err(|e| {
        crate::proxy::ProxyError::InvalidKeyMaterial {
            method: entry.method.clone(),
            fault: crate::proxy::config::classify_key_material(e),
        }
        .to_string()
    })
}

/// If a plugin is configured (`plugin`, admitted by the caller), spawn it via
/// Garter and override `svr_cfg`'s server address to point at the plugin
/// chain's local port.
///
/// Returns `Ok(None)` if no plugin is configured (plain shadowsocks). Returns
/// the [`PluginChain`](crate::proxy::plugin::PluginChain) guard otherwise — its [`Drop`] aborts the chain's
/// task, which kills the plugin's process tree.
async fn maybe_start_plugin(
    plugin: Option<&AdmittedPlugin<'_>>,
    svr_cfg: &mut ServerConfig,
    server_host: &str,
    ech_doh: Option<&EchDoh>,
) -> Result<Option<crate::proxy::plugin::PluginChain>, TestEnd> {
    let Some(plugin) = plugin else {
        return Ok(None);
    };

    // Hand the chain the DoH-resolved bracket-safe host (not the entry's
    // unresolved hostname), so garter recombines a valid `host:port`.
    // `build_server_config` always emits a `SocketAddr`, so the port is
    // guaranteed present here.
    let server_port = match svr_cfg.addr() {
        ServerAddr::SocketAddr(sa) => sa.port(),
        ServerAddr::DomainName(_host, port) => {
            debug_assert!(false, "build_server_config always emits SocketAddr, got DomainName");
            *port
        }
    };

    // `None` for state_dir: test-server probes are one-shot and die with
    // the bridge; no crash recovery tracking needed.
    // `diagnostic_tap = false`: one-shot probe; the user is connecting
    // for a quick test, not a debugging session. Per-conn tap metrics
    // would add noise without value here.
    // server_test is a one-shot probe with no caller-side cancel; pass a
    // never-signalled token so the chain runs to its natural conclusion.
    #[allow(clippy::disallowed_methods)]
    // One-shot CLI probe: no caller-side cancel exists. See clippy.toml CancellationToken::new rule.
    let chain_cancel = CancellationToken::new();
    let chain = crate::proxy::plugin::start_plugin_chain(
        plugin,
        server_host,
        server_port,
        None,
        None,
        false,
        &chain_cancel,
        ech_doh,
    )
    .await
    .map_err(|e| {
        warn!(
            error = &e as &dyn std::error::Error,
            "server test: plugin chain failed to start"
        );
        let detail = e.to_string();
        if refuses_its_options(plugin, ech_doh) {
            TestEnd::PluginOptionsRefused { detail }
        } else if starts_with_an_ech_lookup(plugin, ech_doh) {
            TestEnd::PluginWithLookupStartFailed { detail }
        } else {
            TestEnd::PluginStartFailed { detail }
        }
    })?;

    // Override the server address to point at the plugin's local port. Uses
    // `set_addr`, not a rebuilt `ServerConfig::new`: for an AEAD-2022 EIH
    // password (`iPSK1:...:uPSK`), `svr_cfg.password()` returns only the
    // uPSK, so rebuilding from it would silently drop `identity_keys` and
    // send the plugin-routed probe without its identity headers. `set_addr`
    // mutates only the address and cannot fail, so it also can't misclassify
    // key material — there is no `Err` arm here to test.
    let local = chain.local_addr();
    svr_cfg.set_addr(local);

    debug!("server_test plugin bound at {local}");
    Ok(Some(chain))
}

/// Open a single shadowsocks tunnel through `svr_cfg` to `sentinel_str`,
/// write a `HEAD /` request, and inspect the first read.
async fn try_sentinel(
    ctx: SharedContext,
    svr_cfg: &ServerConfig,
    sentinel_str: &str,
    cfg: &TestConfig,
) -> SentinelOutcome {
    let sentinel: SocketAddr = match sentinel_str.parse() {
        Ok(a) => a,
        Err(e) => {
            let detail = format!("invalid sentinel {sentinel_str}: {e}");
            return SentinelOutcome::Invalid { detail };
        }
    };
    let target = Address::SocketAddress(sentinel);

    let connect_fut = ProxyClientStream::connect(ctx, svr_cfg, target);
    let mut stream = match timeout(cfg.ss_connect_timeout, connect_fut).await {
        Err(_) => {
            let detail = "ss connect timed out".into();
            return SentinelOutcome::ConnectFailed { detail };
        }
        Ok(Err(e)) => return SentinelOutcome::ConnectFailed { detail: e.to_string() },
        Ok(Ok(s)) => s,
    };

    // Write the HEAD request. A write error here is not interesting on its
    // own — fall through to the read phase, which will surface the failure
    // as either HandshakeClosed (EOF) or Timeout.
    let _ = stream.write_all(HEAD_REQUEST).await;

    let mut buf = [0u8; 64];
    match timeout(cfg.sentinel_read_timeout, stream.read(&mut buf)).await {
        Err(_) => SentinelOutcome::Timeout,
        Ok(Err(_)) => SentinelOutcome::HandshakeClosed,
        Ok(Ok(0)) => SentinelOutcome::HandshakeClosed,
        Ok(Ok(n)) if buf[..n].starts_with(b"HTTP") => SentinelOutcome::Ok,
        Ok(Ok(n)) => {
            let detail = hex::encode(&buf[..n.min(32)]);
            SentinelOutcome::Mismatch { detail }
        }
    }
}

// `server_test_tests` test Hole's own `run_server_test` connectivity tester.
// They run on every Hole platform (Windows and macOS): the non-plugin cases are
// platform-agnostic, and the one plugin case uses bare ex-ray server mode (no
// yamux).
#[cfg(test)]
#[path = "server_test_tests.rs"]
mod server_test_tests;

// `server_endpoint_is_udp` is a pure function with no I/O, so unlike
// `server_test_tests` (which does connectivity I/O) its tests carry no platform
// caveat — they must run everywhere (the QUIC interop tests that depend on the
// preflight skip run on Windows too).
#[cfg(test)]
#[path = "server_test_preflight_tests.rs"]
mod server_test_preflight_tests;
