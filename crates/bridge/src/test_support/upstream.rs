//! Default routes of a machine, as a test states them, and a read of them that the test holds.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc;

use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tun_engine::gateway::{RouteHop, Upstream};

use crate::proxy_manager::proxy_manager_tests::MockRoutingState;

/// A read of the default routes that has its answer and does not return before this drops.
pub(crate) struct HeldRead {
    _held: mpsc::Sender<Infallible>,
}

/// Where a read runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOn {
    RuntimeThread,
    OwnThread,
}

/// Holds the next read, unless it is on the runtime's own thread, where it would hold the test too. What is returned with
/// it fires once that read is under way.
pub(crate) fn hold_next_read(routing: &MockRoutingState) -> (HeldRead, oneshot::Receiver<ReadOn>) {
    let (held, until_dropped) = mpsc::channel::<Infallible>();
    let (reading_tx, reading) = oneshot::channel();
    *routing.on_upstream_read.lock().unwrap() = Some(Box::new(move || {
        let on = match Handle::try_current() {
            Ok(_) => ReadOn::RuntimeThread,
            Err(_) => ReadOn::OwnThread,
        };
        let _ = reading_tx.send(on);
        match on {
            ReadOn::RuntimeThread => {}
            ReadOn::OwnThread => {
                let Err(mpsc::RecvError) = until_dropped.recv();
            }
        }
    }));
    (HeldRead { _held: held }, reading)
}

pub(crate) fn none() -> Upstream {
    Upstream { ipv4: None, ipv6: None }
}

/// An IPv4 default route by interface `index`.
pub(crate) fn over_ipv4(index: u32) -> Upstream {
    Upstream {
        ipv4: Some(hop(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), index)),
        ipv6: None,
    }
}

/// An IPv6 default route by interface `index`.
pub(crate) fn over_ipv6(index: u32) -> Upstream {
    Upstream {
        ipv4: None,
        ipv6: Some(hop(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), index)),
    }
}

fn hop(next_hop: IpAddr, index: u32) -> RouteHop {
    RouteHop {
        next_hop,
        interface_index: index,
        #[cfg(target_os = "windows")]
        interface_luid: u64::from(index) << 24,
        interface_alias: format!("MockNetwork{index}"),
    }
}
