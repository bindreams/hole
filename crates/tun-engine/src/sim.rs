//! In-memory doubles for engine-owned types, so the datapath's policy can
//! be driven without an OS device.
//!
//! Some of the engine's caller-facing types are handed out by the driver
//! and have no constructor reachable from outside this crate. A consumer
//! writing a `Router` therefore cannot call its own `route_*` methods in
//! a test, however pure they are. `sim` closes exactly that gap, and
//! nothing more.
//!
//! ## What this module models
//!
//! - A [`UdpFlow`](crate::UdpFlow) held open by a peer the caller owns.
//! - A [`RouteCommandError`](crate::RouteCommandError) the OS refused ([`refused_route_command`]), the source of a
//!   [`RoutingError`](crate::RoutingError) a consumer maps.
//! - An in-memory TUN device ([`SimTun`]/[`SimWire`]) an [`Engine`](crate::Engine)
//!   can be driven over via [`Engine::from_io`](crate::Engine::from_io),
//!   plus the packet builders ([`udp_packet`], [`tcp_syn`]) to inject
//!   traffic onto it and a [`Router`](crate::Router) double
//!   ([`recording_router`]) to observe what the engine dispatched.
//!
//! ## What proves the rest
//!
//! These five properties are reachable only from the elevated test lane
//! (`SKULD_LABELS=tun`, plus the `hole bridge run` subprocess e2e), and
//! nothing here stands in for them:
//!
//! 1. `Device::build` creating a real adapter with the requested name,
//!    MTU and address.
//! 2. The OS routing packets *into* that adapter.
//! 3. The OS *accepting* packets written out of it.
//! 4. Adapter-handle lifetime, including the wintun drain on teardown.
//! 5. Real egress from a consumer's proxy and bypass mechanisms.

pub mod flow;
pub mod packet;
pub mod route;
pub mod router;
pub mod wire;

pub use flow::{udp_flow, UdpFlowPeer};
pub use packet::{tcp_syn, udp_packet};
pub use route::refused_route_command;
pub use router::{recording_router, Dispatch};
pub use wire::{packet_pair, Direction, SimTun, SimWire, WireTap};
