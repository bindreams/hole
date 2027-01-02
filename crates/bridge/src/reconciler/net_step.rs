//! Whether a connection that should exist has to be started, by what the last try met and what the machine has now.

use hole_common::protocol::TunnelMode;
use tun_engine::gateway::Upstream;

/// The last try of a connection that should exist, which failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FailedTry<'a> {
    pub(crate) mode: TunnelMode,
    /// The machine's default routes as last read; `None` if no read since the try began has succeeded.
    pub(crate) seen: Option<&'a Upstream>,
    /// Whether the wait after that try is over.
    pub(crate) due: bool,
}

/// What the driver does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetStep {
    /// Nothing until the pace, a change of the network or the next read.
    Wait,
    /// The next try of the pace.
    Start,
    /// The network is another one: start, and wait after a failure as after the first.
    StartAfresh,
}

/// `live`: the machine's default routes now, or `None` if they were not read, which is never taken for a missing route.
///
/// A missing default route does not hold a start back: the server can be reached by a route of its own.
pub(crate) fn net_step(last: FailedTry<'_>, live: Option<&Upstream>) -> NetStep {
    let another_network = match last.mode {
        TunnelMode::Full => last
            .seen
            .zip(live)
            .is_some_and(|(seen, live)| live.differs_from(seen) || has_gained(live, seen)),
        TunnelMode::SocksOnly => false,
    };
    if another_network {
        return NetStep::StartAfresh;
    }
    match last.due {
        true => NetStep::Start,
        false => NetStep::Wait,
    }
}

/// Whether `live` has a default route in a family in which `seen` had none.
fn has_gained(live: &Upstream, seen: &Upstream) -> bool {
    (seen.ipv4.is_none() && live.ipv4.is_some()) || (seen.ipv6.is_none() && live.ipv6.is_some())
}

#[cfg(test)]
#[path = "net_step_tests.rs"]
mod net_step_tests;
