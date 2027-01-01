//! Egress confinement: WFP filter sets (Windows) that keep traffic from leaving
//! beside the tunnel for as long as a session runs.
//!
//! - [`spec::dns`] permits DNS (UDP+TCP port 53) only on `hole-tun` itself, on
//!   loopback, and to the Shadowsocks server. The positive half (giving the OS
//!   a resolver it can reach through the tunnel) lives in `crate::net::metric`
//!   and the bridge's resolver-IP advertisement.
//! - [`spec::ipv6`] permits IPv6 only on loopback, to the Shadowsocks server, and
//!   in the messages by which the computer finds its neighbours ([`link`]), for a
//!   tunnel whose adapter has no IPv6 to carry it.
//!
//! [`spec`] and [`link`] are pure data (no FFI), so they compile and test on every target.
//! The platform module turns it into live WFP objects in a **process-scoped,
//! dynamic** FWPM session: the opposite lifetime from `routing::failclosed`'s
//! persistent covers, because a lockdown cover outliving the bridge is the
//! user's intent while one of these blocks outliving it is pure harm.
//!
//! The facade is not `#[cfg]`-free for callers: [`spec`] is exported on every
//! target, but `engage`, `ConfineError` and `Confinement` exist on Windows
//! only.

pub mod link;
pub mod spec;

pub use link::{LinkMessage, LINK_MESSAGES};
pub use spec::{Action, Condition, ConfineSpec, FilterSpec, Guid, Layer, BLOCK_WEIGHT, DNS_PORT, L4, PERMIT_WEIGHT};

#[cfg(target_os = "windows")]
#[path = "confine/windows.rs"]
mod platform;

#[cfg(target_os = "windows")]
pub use platform::{engage, ConfineError, Confinement};

// Privileged-lane live proof: engages the real WFP confinement against real
// wintun devices. Gated to the elevated `tun` lane by the crate-root `TUN`
// label; excluded from the unprivileged pass. Windows-only: there is no
// confinement on any other platform.
#[cfg(all(test, target_os = "windows"))]
#[path = "confine/ipv6_privileged_tests.rs"]
mod ipv6_privileged_tests;
#[cfg(all(test, target_os = "windows"))]
#[path = "confine/privileged_tests.rs"]
mod privileged_tests;
