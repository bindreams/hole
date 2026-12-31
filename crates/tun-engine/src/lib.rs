//! `tun-engine` — cross-platform TUN device, OS routing, gateway
//! discovery, and a smoltcp-backed packet-loop engine for building
//! split-tunnel VPN/proxy daemons.
//!
//! This crate is independent of any particular tunneling protocol or
//! higher-level application; it provides:
//!
//! - [`routing`] — a [`routing::Routing`] trait, a production
//!   [`routing::SystemRouting`] impl, and a crash-recovery state file.
//! - [`gateway`] — detect the system's default gateway + interface.
//! - [`device`] — cross-platform TUN open (`Device::build(...)`). Windows
//!   additionally provides `device::wintun` for wintun.dll pre-loading.
//! - [`engine`] — the packet-loop [`engine::Engine`]; exposes caller-owned
//!   dispatch via the [`engine::Router`] trait + optional
//!   [`engine::DnsInterceptor`] hook.
//! - [`helpers`] — ready-made splice primitives for SOCKS5 proxy, raw
//!   bypass, and SOCKS5 UDP relay — use them inside a `Router` impl.
//! - [`net`] — small OS-level socket-binding utilities.
//! - [`net_change`] — word that the machine's routes or interfaces changed.
//!
//! ## Test-isolation contract
//!
//! Production I/O that mutates the host's routing tables MUST go through
//! the [`routing::Routing`] trait. The free function `setup_routes` is
//! lint-disallowed outside the crate's own internals (see workspace
//! `clippy.toml`).
//!
//! ## Route-command failure policy
//!
//! Install is fatal ([`routing::setup_routes`] returns `Err` on the first
//! command that does not exit zero and is marked fatal — see
//! [`routing::SetupCommand`]); teardown and crash recovery are best-effort
//! (a delete that does not confirm keeps its route recorded, and there is no
//! error channel at all). See the "Execution" section of [`routing`] and
//! `docs/contributing/architecture/route-failure-policy.md`.
//! Reporting routes that were never installed is a leak; stopping cleanup at
//! the first failure strands routes.

// Install the workspace test subscriber + panic hook. The dev-dep
// is gated on cfg(test) because it isn't linked in non-test builds.
// See `crates/test-observability/`.
#[cfg(test)]
hole_test_observability::register!();

#[cfg(test)]
fn main() {
    #[cfg(target_os = "windows")]
    device::identity_privileged_tests::maybe_hold_adapter();
    skuld::run_all();
}

/// The elevated-lane label (→ skuld filter name `tun`). skuld requires each
/// label to be declared exactly once per test binary, and every module under
/// this crate compiles into the SAME binary, so this is the crate's only
/// declaration — a second `#[skuld::label] const TUN` anywhere would mint a
/// different serial token and panic the runner at startup.
#[cfg(test)]
#[skuld::label]
pub(crate) const TUN: skuld::Label;

/// Cross-binary serialization for tests that mutate GLOBAL OS network state —
/// the `.config/nextest.toml` `global_net_state` test-group's `max-threads = 1`
/// gate. skuld's own `serial = TUN` only serializes within this one binary;
/// this label is what `cargo xtask verify-global-net-state-labels` binds to
/// that group's name-substring filter. Declared here, not at a call site: it is
/// the crate's only declaration.
#[cfg(test)]
#[skuld::label]
pub(crate) const GLOBAL_NET_STATE: skuld::Label;

pub mod device;
pub mod dns_confine;
pub mod dns_steer;
pub mod engine;
pub mod error;
pub mod gateway;
pub mod helpers;
#[cfg(target_os = "windows")]
mod mib_notification;
#[cfg(target_os = "windows")]
mod mib_table;
pub mod net;
pub mod net_change;
pub mod routing;
#[cfg(target_os = "macos")]
mod routing_socket;
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod sim;

// Dev-only; see the module doc. `cfg(test)` so this crate's own privileged
// tests get it without the feature.
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

// The source scan behind the tripwires that per-variant policy lives on its type.
#[cfg(test)]
mod variant_scan_test_support;

pub use device::{Assigned, Device, DeviceConfig, MutDeviceConfig, TunIdentity};
pub use engine::{
    ClientEnd, ClientSide, Correlation, DnsInterceptor, Engine, EngineConfig, IcmpAnswer, IcmpQuery, IcmpRoute,
    MutEngineConfig, QueryKind, Refusal, RemoteError, Router, TcpFlow, TcpMeta, UdpFlow, UdpMeta, UdpSender,
};
pub use error::{DeviceError, EngineError, RouteCommandError, RoutingError};
pub use gateway::{get_default_gateway_info, GatewayInfo};
pub use routing::{
    CoverPresence, InstalledRoutes, RoutedFamilies, RoutesInstalled, Routing, SystemRouting, SystemServerBypass,
    SystemSplitRoutes,
};
