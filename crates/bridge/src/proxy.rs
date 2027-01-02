// Proxy trait surface + shadowsocks implementation.
//
// # Bridge test-isolation contract
//
// All production I/O that spawns a tunnel or touches shadowsocks runtime
// state in bridge code MUST route through the [`Proxy`] / [`RunningProxy`]
// traits defined here. Helper types whose `Drop` impls shut down a running
// proxy must do so through a `RunningProxy::stop` / `Drop` path on the
// associated running type, not by calling `shadowsocks_service` directly.
//
// The reason is test isolation. [`crate::proxy_manager::ProxyManager`] is
// generic over the `Proxy` trait so unit tests can substitute a mock that
// returns inert running handles. A helper that bypasses the trait cannot
// be intercepted by the mock and will exercise real production code from
// unit tests, breaking test isolation. See docs/contributing/architecture/test-isolation.md.
//
// Module layout:
//
// - [`config`] — `ProxyError`, `TUN_SUBNET`, `TUN_SUBNET6`, `TUN_GATEWAY`, `TUN_GATEWAY6`, the
//   Windows-only `WINDOWS_TUN_ALIAS` (crate-private: macOS instead discovers
//   its adapter name from the OS, see `crate::dispatcher::SystemTun`),
//   and the shadowsocks-service config builder. Not conceptually part of the
//   `Proxy` trait but lives in the same module tree because everything
//   proxy-related is funneled through this module.
// - [`shadowsocks`] — `ShadowsocksProxy` / `ShadowsocksRunning`, the
//   production implementation.

use shadowsocks_service::config::Config;

pub mod config;
pub mod plugin;
pub mod plugin_log;
pub mod plugin_source;
pub mod shadowsocks;

pub(crate) use config::StartFailure;
pub use config::{
    build_ss_config, validate_proxy_config, HandoffKey, KeyMaterialFault, ProxyError, TUN_GATEWAY, TUN_GATEWAY6,
    TUN_SUBNET, TUN_SUBNET6,
};
pub use plugin_source::{BridgeExe, BundledPlugin, PluginResolveError, PluginSource};
pub use shadowsocks::{ShadowsocksProxy, ShadowsocksRunning};

// Trait surface =======================================================================================================

/// Cumulative tunnel-traffic byte totals since the running proxy started.
///
/// Wire bytes on the proxied connection (including cipher overhead) —
/// what the tunnel actually carried. `bytes_in` = received from the
/// remote (download), `bytes_out` = sent to it (upload).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TrafficTotals {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// The byte counters of one running proxy. They outlive its [`RunningProxy`], so that a reader needs no hold on that.
pub trait TrafficCounters: Send + Sync {
    /// Cheap, synchronous snapshot of the totals. They never decrease.
    fn totals(&self) -> TrafficTotals;
}

/// A proxy tunnel implementation.
///
/// Calling [`start`](Self::start) spawns a fresh running-proxy handle
/// ([`Self::Running`]) per invocation. The factory (`Self`) is persistent
/// across multiple start/stop cycles and holds whatever configuration or
/// test instrumentation is needed; the running handle is single-use and
/// owns the spawned task.
///
/// The trait takes `&self` (not `&mut self`) on `start` so that
/// [`crate::proxy_manager::ProxyManager::start_inner`] can build its
/// [`Session`](crate::session::Session) without ever mutating `ProxyManager`.
/// See [`crate::proxy_manager`] for the cancellation contract.
pub trait Proxy: Send + Sync {
    type Running: RunningProxy + Send;

    /// Spawn a new proxy tunnel from `config`. On success returns an
    /// owned [`Self::Running`] handle whose `Drop` releases the proxy's
    /// bound sockets if it is dropped without an explicit `stop().await`.
    fn start(&self, config: Config) -> impl std::future::Future<Output = Result<Self::Running, ProxyError>> + Send;
}

/// Handle on a running proxy tunnel returned from [`Proxy::start`].
///
/// Single-use: [`stop`](Self::stop) consumes `self`. A type implementing
/// `RunningProxy` MUST also implement `Drop` such that every socket the
/// proxy bound is released. Every normal exit stops the handle with
/// `stop().await` ([`crate::session::Session::teardown`]); `Drop` is what
/// releases the sockets when a start future is dropped mid-start or a panic
/// unwinds. Aborting the spawned task is necessary but not sufficient: see
/// docs/contributing/architecture/proxy-shutdown.md for why the production
/// implementation also joins a dedicated runtime.
pub trait RunningProxy: Send + Sync {
    /// The end of the underlying task: outside a [`stop`](Self::stop), the proxy died.
    fn ended(&self) -> crate::ended::Ended;

    /// The counters of the tunnel traffic since this proxy started.
    fn traffic_counters(&self) -> std::sync::Arc<dyn TrafficCounters>;

    /// Graceful shutdown: abort the task and await its result so errors
    /// can be reported to the caller. When this returns, every socket the
    /// proxy bound is closed — see docs/contributing/architecture/proxy-shutdown.md.
    /// Idempotent with respect to subsequent `Drop` because `stop` consumes
    /// `self`.
    fn stop(self) -> impl std::future::Future<Output = Result<(), ProxyError>> + Send;
}

#[cfg(test)]
#[path = "proxy_tests.rs"]
mod proxy_tests;
