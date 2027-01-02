//! Whether a connection that should exist has to be started or made anew, by what it was made over or its last try met,
//! and what the machine has now.

use std::net::IpAddr;

use hole_common::protocol::TunnelMode;
use tun_engine::gateway::Upstream;

use crate::network_reader::Network;

/// How a connection that should exist stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing<'a> {
    Failed(FailedTry<'a>),
    Tunnel(RunningTunnel<'a>),
    /// It runs without a tunnel, and uses whatever route there is.
    ProxyOnly,
}

/// The last try of a connection that should exist, which failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FailedTry<'a> {
    pub(crate) mode: TunnelMode,
    /// The machine's default routes as last read; `None` if no read since the try began has succeeded.
    pub(crate) seen: Option<&'a Upstream>,
    /// Whether the wait after that try is over.
    pub(crate) due: bool,
}

/// A tunnel that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RunningTunnel<'a> {
    pub(crate) server: ServerFamily,
    /// The machine's default routes when it was made; `None` if they could not be read.
    pub(crate) built_on: Option<&'a Upstream>,
    /// The machine's default routes as last read.
    pub(crate) seen: Option<&'a Upstream>,
    /// Whether the pace allows a restart.
    pub(crate) due: bool,
}

/// The address family by which Hole reaches the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerFamily {
    Ipv4,
    Ipv6,
}

/// Why a session that runs is made anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartCause {
    /// It was built over another network, or its way to the server is gone.
    Network,
}

/// What the driver does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetStep {
    /// Nothing: the session stands as it was made.
    Rest,
    /// Nothing: the network under the session could not be read.
    Unread,
    /// Nothing: the network has no way to the session's server.
    AwaitNetwork,
    /// Nothing until the pace allows the next try or the restart.
    AwaitPace,
    /// The next try of the pace.
    Start,
    /// The network is another one: start, and wait after a failure as after the first.
    StartAfresh,
    /// End the session and start it again, by the pace.
    Restart(RestartCause),
    /// As [`Self::Restart`], over a network that is another one since the last look: the pace begins anew.
    RestartAfresh(RestartCause),
}

/// What a step says of the session that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartNeed {
    /// It is to be made anew, now or later.
    Needed,
    NotNeeded,
    /// Nothing: what was found before still holds.
    Unknown,
}

impl NetStep {
    pub(crate) fn restart_need(self) -> RestartNeed {
        match self {
            Self::Rest => RestartNeed::NotNeeded,
            Self::Unread => RestartNeed::Unknown,
            Self::AwaitNetwork => RestartNeed::NotNeeded,
            Self::AwaitPace => RestartNeed::Needed,
            // No session runs.
            Self::Start => RestartNeed::Unknown,
            Self::StartAfresh => RestartNeed::Unknown,
            Self::Restart(_) => RestartNeed::Needed,
            Self::RestartAfresh(_) => RestartNeed::Needed,
        }
    }
}

impl ServerFamily {
    /// An IPv4 address mapped into IPv6 is reached by IPv4.
    pub(crate) fn of(server: IpAddr) -> Self {
        match server.to_canonical() {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }

    fn has_default_route(self, live: &Upstream) -> bool {
        match self {
            Self::Ipv4 => live.ipv4.is_some(),
            Self::Ipv6 => live.ipv6.is_some(),
        }
    }
}

impl RestartCause {
    /// For the log.
    pub(crate) fn sentence(self) -> &'static str {
        match self {
            Self::Network => "the network that the connection was made over changed: connecting again",
        }
    }
}

/// `live`: the machine as it is now. Default routes that were not read are never taken for missing ones: they leave a
/// session as it is, with the restart it may be owed, and a failed try to its pace.
pub(crate) fn net_step(standing: Standing<'_>, live: &Network) -> NetStep {
    match standing {
        Standing::Failed(last) => after_a_failed_try(last, live.default_routes.as_ref()),
        Standing::Tunnel(tunnel) => under_a_tunnel(tunnel, live),
        Standing::ProxyOnly => NetStep::Rest,
    }
}

/// A missing default route does not hold a start back: the server can be reached by a route of its own.
fn after_a_failed_try(last: FailedTry<'_>, live: Option<&Upstream>) -> NetStep {
    let another_network = match last.mode {
        TunnelMode::Full => is_another_network(last.seen, live),
        TunnelMode::SocksOnly => false,
    };
    if another_network {
        return NetStep::StartAfresh;
    }
    match last.due {
        true => NetStep::Start,
        false => NetStep::AwaitPace,
    }
}

/// Without a default route for the server nothing is torn down: a start could only fail, and the network may come back
/// as it was.
fn under_a_tunnel(tunnel: RunningTunnel<'_>, live: &Network) -> NetStep {
    let Some(routes) = &live.default_routes else {
        return NetStep::Unread;
    };
    if !tunnel.server.has_default_route(routes) {
        return NetStep::AwaitNetwork;
    }
    let moved = tunnel.built_on.is_some_and(|built_on| routes.differs_from(built_on));
    if !moved && !live.server_enters_tun {
        return NetStep::Rest;
    }
    if is_another_network(tunnel.seen, Some(routes)) {
        return NetStep::RestartAfresh(RestartCause::Network);
    }
    match tunnel.due {
        true => NetStep::Restart(RestartCause::Network),
        false => NetStep::AwaitPace,
    }
}

/// Whether the network has come, or become another one, between two reads. One that went away is none to connect over.
fn is_another_network(seen: Option<&Upstream>, live: Option<&Upstream>) -> bool {
    seen.zip(live)
        .is_some_and(|(seen, live)| live.differs_from(seen) || has_gained(live, seen))
}

/// Whether `live` has a default route in a family in which `seen` had none.
fn has_gained(live: &Upstream, seen: &Upstream) -> bool {
    (seen.ipv4.is_none() && live.ipv4.is_some()) || (seen.ipv6.is_none() && live.ipv6.is_some())
}

#[cfg(test)]
#[path = "net_step_tests.rs"]
mod net_step_tests;
