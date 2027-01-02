//! `RecordingDropSink` — a [`DropSink`] that turns each drop into a value
//! on a channel.
//!
//! A dropped flow is served by nothing, so the sink is its only trace.
//! `LoggingDropSink` writes that trace to a log line, which no test can
//! assert on without capturing a subscriber; this one writes it to an
//! `mpsc`, which makes the reason, the destination and the plugin name
//! ordinary values. It is what gives the UDP-drop privacy invariant a
//! positive observable, and the completed `route_udp` call is the
//! happens-after edge that makes the matching negatives sound.

use std::net::{IpAddr, SocketAddr};

use tokio::sync::mpsc;
use tun_engine::helpers::PingerError;

use super::{DropSink, FlowProto};

/// One recorded drop, with the fields the corresponding [`DropSink`]
/// method carried. Owned `String`s so a record outlives the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    RuleBlockTcp {
        rule_index: Option<u32>,
        dst: SocketAddr,
        domain: Option<String>,
    },
    RuleBlockUdp {
        rule_index: Option<u32>,
        dst: SocketAddr,
    },
    UdpProxyUnavailable {
        rule_index: Option<u32>,
        dst: SocketAddr,
        plugin: Option<String>,
    },
    RuleBlockIcmp {
        rule_index: Option<u32>,
        dst: IpAddr,
    },
    IcmpProxyUnavailable {
        rule_index: Option<u32>,
        dst: IpAddr,
    },
    BypassIcmpFailed {
        rule_index: Option<u32>,
        dst: IpAddr,
        /// The [`PingerError`]'s `Debug` text: the error is neither `Clone` nor `PartialEq`.
        error: String,
    },
    BypassUnreachable {
        rule_index: Option<u32>,
        dst: SocketAddr,
        proto: FlowProto,
    },
    IcmpBypassUnreachable {
        rule_index: Option<u32>,
        dst: IpAddr,
    },
    OwnServer {
        rule_index: Option<u32>,
        port: u16,
        proto: FlowProto,
    },
}

pub struct RecordingDropSink {
    records: mpsc::UnboundedSender<Dropped>,
}

impl RecordingDropSink {
    /// Build the sink and the receiver for its records. Unbounded: the
    /// `DropSink` methods are synchronous and cannot await capacity, so a
    /// bounded channel would have to drop records instead.
    pub fn new() -> (Self, mpsc::UnboundedReceiver<Dropped>) {
        let (records, rx) = mpsc::unbounded_channel();
        (Self { records }, rx)
    }
}

impl DropSink for RecordingDropSink {
    fn rule_block_tcp(&self, rule_index: Option<u32>, dst: SocketAddr, domain: Option<&str>) {
        // Send errors mean the test dropped its receiver; recording is
        // best-effort from the router's side either way.
        let _ = self.records.send(Dropped::RuleBlockTcp {
            rule_index,
            dst,
            domain: domain.map(str::to_string),
        });
    }

    fn rule_block_udp(&self, rule_index: Option<u32>, dst: SocketAddr) {
        let _ = self.records.send(Dropped::RuleBlockUdp { rule_index, dst });
    }

    fn udp_proxy_unavailable(&self, rule_index: Option<u32>, dst: SocketAddr, plugin: Option<&str>) {
        let _ = self.records.send(Dropped::UdpProxyUnavailable {
            rule_index,
            dst,
            plugin: plugin.map(str::to_string),
        });
    }

    fn rule_block_icmp(&self, rule_index: Option<u32>, dst: IpAddr) {
        let _ = self.records.send(Dropped::RuleBlockIcmp { rule_index, dst });
    }

    fn icmp_proxy_unavailable(&self, rule_index: Option<u32>, dst: IpAddr) {
        let _ = self.records.send(Dropped::IcmpProxyUnavailable { rule_index, dst });
    }

    fn bypass_icmp_failed(&self, rule_index: Option<u32>, dst: IpAddr, error: &PingerError) {
        let _ = self.records.send(Dropped::BypassIcmpFailed {
            rule_index,
            dst,
            error: format!("{error:?}"),
        });
    }

    fn bypass_unreachable(&self, rule_index: Option<u32>, dst: SocketAddr, proto: FlowProto) {
        let _ = self.records.send(Dropped::BypassUnreachable { rule_index, dst, proto });
    }

    fn icmp_bypass_unreachable(&self, rule_index: Option<u32>, dst: IpAddr) {
        let _ = self.records.send(Dropped::IcmpBypassUnreachable { rule_index, dst });
    }

    fn own_server(&self, rule_index: Option<u32>, port: u16, proto: FlowProto) {
        let _ = self.records.send(Dropped::OwnServer {
            rule_index,
            port,
            proto,
        });
    }
}

#[cfg(test)]
#[path = "recording_tests.rs"]
mod recording_tests;
