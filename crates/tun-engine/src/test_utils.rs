//! Harness shared by the privileged (elevated) test lanes of this crate and
//! of `hole-bridge`: opening a TUN and removing a test's own wintun adapter, rendering a shelled-out command's
//! failure, owning a probe route for exactly as long as a test needs it (and hiding an interface's scoped default
//! routes for as long), an HTTP and a QUIC exchange with an internet host, classifying what a
//! probe's result says about the network stack, the escape from a
//! fail-closed cover a killed test would otherwise strand on the host, the resolver set the macOS DNS tests compare,
//! and the notifications tests wait on: configd's (macOS) and IP Helper's (Windows).
//!
//! Both lanes drive the same OS objects, so one copy is one place to fix an OS
//! quirk.
//!
//! `command`, `escape`, `exchange`, `probe`, `resolvers`, and `route` carry no `#[cfg(target_os)]`
//! attribute — platform choices are `cfg!()` branches instead, so every
//! branch is typechecked on every target and a change that breaks one
//! platform's harness cannot hide until that platform's lane runs. `pktmon`
//! (a Windows-only tool), `address_notify` (IP Helper's), `cover` (it reads the Windows/macOS firewall
//! back, and `routing::failclosed` has no other target), `capture` (macOS's own
//! `tcpdump`) and `dns_notify` (a macOS-only libSystem API) are the exceptions, gated at the `mod`
//! declaration instead. `adapter_cleanup` gates its own `remove_adapter` per
//! platform: wintun adapters are Windows-only, so it is a no-op on macOS.
//!
//! Off unless the `test-utils` feature is on (this crate's own tests turn it
//! on through `cfg(test)`), so no production binary links it.

pub mod adapter_cleanup;
#[cfg(target_os = "windows")]
pub mod address_notify;
#[cfg(target_os = "macos")]
pub mod capture;
pub mod command;
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub mod cover;
#[cfg(target_os = "macos")]
pub mod dns_notify;
pub mod escape;
pub mod exchange;
#[cfg(target_os = "windows")]
pub mod pktmon;
pub mod probe;
pub mod resolvers;
pub mod route;
pub mod test_tun;

#[cfg(target_os = "windows")]
pub use address_notify::AddressNotify;
#[cfg(target_os = "macos")]
pub use capture::Capture;
pub use command::{describe_output, ps_capture, ps_output};
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub use cover::held_covers;
#[cfg(target_os = "macos")]
pub use dns_notify::DnsConfigNotify;
pub use escape::{recovery_command, write_recovery_record, EscapeGuard, RecordSpec};
pub use exchange::{http_exchange, quic_exchange, QuicProbe, HTTP_TARGET, QUIC_TARGET};
#[cfg(target_os = "windows")]
pub use pktmon::{capture_contains_nonce, capture_window, nonce, pktmon, send_marker, PktmonGuard};
pub use probe::{classify, classify_send, ProbeFate, SendFate};
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub use resolvers::resolver_set_uncovered;
pub use resolvers::{nameservers, resolver_set, scutil_dns_checked, NETWORK_CONTROL};
pub use route::{
    hide_scoped_defaults, hold_unscoped_default_v6, lookup_route, route_in_table, HiddenScopedDefaults, OwnedRoute,
    RouteLookup,
};
pub use test_tun::{open_device, open_test_tun, TestTun};
