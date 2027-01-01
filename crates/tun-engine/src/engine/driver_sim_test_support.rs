//! `Engine::run` driven over an in-memory wire, shared by `driver_dns_tests.rs`,
//! `driver_udp_tests.rs`, `driver_lifecycle_tests.rs` and `driver_icmp_tests.rs`.
//!
//! Not `tcp_test_support.rs`: that module drives a real smoltcp `Interface`
//! over a `VirtualTunDevice` for `socket_stack_tests.rs`/`driver_tests.rs`.
//! These four files instead drive the whole engine end to end over
//! `sim::SimWire` and a `sim::recording_router`.

#![allow(clippy::disallowed_methods)]
// `CancellationToken::new()` is this harness's own root — an unprivileged
// `Engine::run` driven directly has no cooperative-cancel chain to shadow
// (that rule is about `crates/bridge/src/`). See clippy.toml.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::device::MutDeviceConfig;
use crate::sim::{packet_pair, recording_router_answering, Dispatch, SimWire};
use crate::{DeviceConfig, Engine, EngineEnd, IcmpAnswer, MutEngineConfig, Router, TunIdentity};

pub(crate) fn device_config() -> DeviceConfig {
    MutDeviceConfig {
        tun_name: "sim0".into(),
        mtu: 1400,
        ipv4: Some("10.255.0.1/24".parse().unwrap()),
        ipv6: Some("fd00::ff00:1/64".parse().unwrap()),
        ..Default::default()
    }
    .freeze()
}

pub(crate) fn v4(s: &str, port: u16) -> SocketAddr {
    format!("{s}:{port}").parse().unwrap()
}

pub(crate) fn v6(s: &str, port: u16) -> SocketAddr {
    format!("[{s}]:{port}").parse().unwrap()
}

/// Every test's shape: an `Engine::from_io` over an in-memory wire and a
/// recording router, run on its own task, with `udp_flow_idle_timeout` set
/// to a day so the sweep can never structurally fire inside a test unless a
/// caller's `init` overrides it.
pub(crate) struct Harness {
    pub(crate) wire: SimWire,
    pub(crate) dispatch: mpsc::Receiver<Dispatch>,
    /// The engine's router. Weak, so it never keeps `dispatch` open: its strong count is the driver's own reference
    /// plus one per router task still running.
    pub(crate) router: Weak<dyn Router>,
    /// The identity the engine holds beside its I/O.
    pub(crate) identity: Weak<TunIdentity>,
    cancel: CancellationToken,
    handle: JoinHandle<EngineEnd>,
}

pub(crate) fn start(init: impl FnOnce(&mut MutEngineConfig)) -> Harness {
    start_answering(HashMap::new(), init)
}

/// [`start`] over a router that answers a query to a destination in `answers` itself, at once.
pub(crate) fn start_answering(
    answers: HashMap<IpAddr, IcmpAnswer>,
    init: impl FnOnce(&mut MutEngineConfig),
) -> Harness {
    let (tun, wire) = packet_pair(64);
    let (router, dispatch) = recording_router_answering(answers);
    let weak_router = Arc::downgrade(&router);
    let cancel = CancellationToken::new();
    let identity = Arc::new(TunIdentity::synthetic(7, "sim0"));
    let weak_identity = Arc::downgrade(&identity);
    let engine = Engine::from_io(tun, identity, device_config(), router, |c: &mut MutEngineConfig| {
        c.udp_flow_idle_timeout = Duration::from_secs(24 * 3600);
        init(c);
    })
    .expect("from_io with a valid DeviceConfig never fails");
    let handle = tokio::spawn(engine.run(cancel.clone()));
    Harness {
        wire,
        dispatch,
        router: weak_router,
        identity: weak_identity,
        cancel,
        handle,
    }
}

impl Harness {
    /// Cancel the engine and join its task, returning the now-terminal
    /// `dispatch` receiver.
    ///
    /// Joining is the happens-before edge a negative assertion on `dispatch`
    /// needs: `run(mut self)` returning drops the driver's own
    /// `Arc<dyn Router>`, and cancellation resolves every in-flight
    /// `route_udp`/`route_tcp` task's `select!` near-instantly, dropping
    /// their clones too. Once the last clone is gone the recording router's
    /// sender drops, so `dispatch.recv().await` returning `None` afterward
    /// is a sound negative — it cannot pass while a `Dispatch` is still
    /// possible, unlike a bare `try_recv()` racing the spawned task.
    pub(crate) async fn shutdown(self) -> mpsc::Receiver<Dispatch> {
        self.cancel.cancel();
        let end = self.handle.await.expect("engine task panicked");
        assert_eq!(end, EngineEnd::Stopped);
        self.dispatch
    }

    /// Join without cancelling first — for an exit the driver reaches on
    /// its own (e.g. a live TUN read error). The wire comes back holding
    /// every packet the engine wrote, then ends.
    pub(crate) async fn join(self) -> (SimWire, mpsc::Receiver<Dispatch>) {
        let _end = self.handle.await.expect("engine task panicked");
        (self.wire, self.dispatch)
    }

    /// How the engine ended by itself.
    pub(crate) async fn end(self) -> EngineEnd {
        self.handle.await.expect("engine task panicked")
    }

    /// Abort the engine's task and join it: its future has been dropped then.
    pub(crate) async fn abort(self) {
        self.handle.abort();
        let ended = self.handle.await.expect_err("the engine ended before the abort");
        assert!(ended.is_cancelled(), "{ended:?}");
    }
}
