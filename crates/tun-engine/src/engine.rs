//! The TUN2* engine — smoltcp-backed packet loop that dispatches inbound
//! flows to a caller-supplied [`Router`].
//!
//! Construction is closure-based:
//!
//! ```ignore
//! let device = Device::build(&cancel, |c| {
//!     c.tun_name = "hole-tun".into();
//!     c.mtu = 1400;
//!     c.ipv4 = Some("10.255.0.1/24".parse().unwrap());
//!     c.ipv6 = Some("fdf8:f6d5:536e::1/64".parse().unwrap());
//! })?;
//! let router = Arc::new(my_router);
//! let engine = Engine::build(device, router, |c| {
//!     c.max_connections = 4096;
//!     // Optional: c.dns_interceptor = Some(Arc::new(my_dns_interceptor));
//! })?;
//! engine.run(cancel_token).await;
//! ```

mod admission;
mod config;
mod dns;
mod driver;
mod egress;
// Widened so `sim::packet` (a sibling of `engine`, not a descendant) can
// reach `build_udp_packet` — the simulator's UDP builder delegates to it so
// it can never drift from what the engine itself emits for a reply.
pub(crate) mod emit;
// Widened so `helpers/pinger_privileged_tests.rs` reassembles what the pinger's kernel fragmented as the engine does.
pub(crate) mod fragment;
// Widened so `sim::packet` can frame ICMP as the engine does, as `emit` is for UDP.
pub(crate) mod icmp;
// Widened so `helpers::pinger` walks the IPv6 headers of the query an ICMPv6 error embeds as the engine does.
pub(crate) mod parse;
mod router;
mod socket_stack;
mod tcp_flow;
// Packet-level test infrastructure with no business-logic counterpart, shared
// by `socket_stack_tests.rs` and `driver_tests.rs`; see the module docs.
#[cfg(test)]
mod tcp_test_support;
// The checksum-verifying ICMP reader and IPv6 extension-header builders shared by `icmp_tests.rs`,
// `fragment_tests.rs`, `driver_icmp_tests.rs` and `helpers/pinger_tests.rs`.
#[cfg(test)]
pub(crate) mod icmp_test_support;
// The `Engine::run`-over-`sim::SimWire` harness shared by `driver_dns_tests.rs`,
// `driver_udp_tests.rs`, `driver_lifecycle_tests.rs` and `driver_icmp_tests.rs`; see the module docs.
#[cfg(test)]
mod driver_sim_test_support;
pub(crate) mod udp_flow;
mod virtual_device;

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

pub use config::{EngineConfig, MutEngineConfig};
pub use dns::DnsInterceptor;
pub use icmp::{Correlation, IcmpAnswer, IcmpQuery, QueryKind, Refusal, RemoteError};
pub use router::{IcmpRoute, Router, TcpMeta, UdpMeta};
pub use tcp_flow::{ClientEnd, ClientSide, TcpFlow};
pub use udp_flow::{FlowKey, UdpFlow, UdpSender};

use crate::device::{Device, DeviceConfig, PacketIo, TunIdentity};
use crate::error::EngineError;

/// The engine. Owns the packet I/O, the Router, and runtime config.
///
/// `T` defaults to `PacketIo`, the real adapter opened by
/// [`Engine::build`]. [`Engine::from_io`] drives the same packet loop over
/// any other `AsyncRead + AsyncWrite` — see its doc for the framing
/// contract a substitute must uphold.
///
/// Driven to completion via [`Engine::run`].
pub struct Engine<T = PacketIo> {
    device: Device<T>,
    router: Arc<dyn Router>,
    config: Arc<EngineConfig>,
}

impl Engine<PacketIo> {
    /// Build an engine from a ready TUN device + a Router, with optional
    /// configuration via a closure.
    ///
    /// The closure mutates a `MutEngineConfig` seeded with sensible
    /// defaults; after the closure returns, the config is frozen and no
    /// further mutation is possible.
    pub fn build<F>(device: Device, router: Arc<dyn Router>, init: F) -> Result<Self, EngineError>
    where
        F: FnOnce(&mut MutEngineConfig),
    {
        Self::over(device, router, init)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Engine<T> {
    /// Build an engine from any packet-framed I/O, bypassing
    /// [`Device::build`]'s real-adapter open.
    ///
    /// Framing contract `io` must uphold: one `poll_read` yields exactly one
    /// IP packet; one `write_all` writes exactly one IP packet. A real TUN
    /// device satisfies this (wintun and a character device each
    /// deliver/accept a whole packet per call, and macOS's 4-byte utun
    /// protocol header is stripped/prepended inside `tun`'s posix
    /// `Reader`/`Writer` before the engine ever sees a buffer); `sim::SimTun`
    /// (test-only, so not a doc link) is the in-memory implementation for
    /// tests.
    ///
    /// The engine drops `identity` right after `io`, as it does a real
    /// device's.
    pub fn from_io<F>(
        io: T,
        identity: Arc<TunIdentity>,
        device_config: DeviceConfig,
        router: Arc<dyn Router>,
        init: F,
    ) -> Result<Self, EngineError>
    where
        F: FnOnce(&mut MutEngineConfig),
    {
        // `Device::build` enforces both of these; `from_io` bypasses that
        // gate, so a violation here is a caller contract bug, not user
        // input to reject gracefully.
        debug_assert!(device_config.mtu > 0, "from_io: device_config.mtu must be > 0");
        debug_assert!(
            device_config.ipv4.is_some() || device_config.ipv6.is_some(),
            "from_io: device_config must set at least one of ipv4 / ipv6"
        );
        Self::over(Device::from_io(io, identity, device_config), router, init)
    }

    fn over<F>(device: Device<T>, router: Arc<dyn Router>, init: F) -> Result<Self, EngineError>
    where
        F: FnOnce(&mut MutEngineConfig),
    {
        let mut c = MutEngineConfig::default();
        init(&mut c);
        let config = Arc::new(c.freeze());
        Ok(Self { device, router, config })
    }

    /// Run the engine until the cancel token fires or the TUN device
    /// fails.
    pub async fn run(self, cancel: CancellationToken) -> EngineEnd {
        let driver = driver::Driver::new(self.device, self.router, self.config, cancel);
        driver.run().await
    }
}

/// Why an engine's packet loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineEnd {
    /// The cancel token fired.
    Stopped,
    /// The operating system ended the session on the adapter, which was removed or disabled.
    AdapterLost,
    /// The device reported its end.
    DeviceClosed,
    /// A read from the device failed for another reason, which is in the log.
    ReadFailed,
}
