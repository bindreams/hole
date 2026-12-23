//! `LoggingDropSink` — the production [`DropSink`], which records a drop
//! by logging it.
//!
//! Two rate limits, of different cardinality: a per-`(rule_index, dst)`
//! window from [`BlockLog`] covers every reason and every failed bypass ICMP
//! query, and a one-shot flag per address
//! family covers the bypass-unreachable `warn!`, which describes the upstream
//! interface rather than any one flow.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tracing::{debug, info, warn};
use tun_engine::helpers::PingerError;

use super::block_log::{BlockLog, Destination};
use super::{DropSink, FlowProto};

pub struct LoggingDropSink {
    /// Rate-limited warn/info dedup, keyed on (rule_index, dst). A
    /// `std::sync::Mutex` is enough: it is never held across an `.await`.
    block_log: Mutex<BlockLog>,
    /// One-time flags for the bypass-unreachable warn, per address family —
    /// different cardinality from block_log (infrastructure-level, not per-flow).
    ipv4_unreachable_warned: AtomicBool,
    ipv6_unreachable_warned: AtomicBool,
}

impl LoggingDropSink {
    pub fn new() -> Self {
        Self {
            block_log: Mutex::new(BlockLog::new()),
            ipv4_unreachable_warned: AtomicBool::new(false),
            ipv6_unreachable_warned: AtomicBool::new(false),
        }
    }

    /// Warns, once per address family, that no upstream interface reaches `dst`'s. Returns the family's name.
    fn warn_family_unreachable(&self, dst: IpAddr) -> &'static str {
        let (warned, family) = match dst {
            IpAddr::V4(_) => (&self.ipv4_unreachable_warned, "IPv4"),
            IpAddr::V6(_) => (&self.ipv6_unreachable_warned, "IPv6"),
        };
        if !warned.swap(true, Ordering::Relaxed) {
            warn!("{family} bypass unreachable; upstream interface has no {family} connectivity");
        }
        family
    }
}

/// `proto` as the log spells it.
fn l4_name(proto: FlowProto) -> &'static str {
    match proto {
        FlowProto::Tcp => "tcp",
        FlowProto::Udp => "udp",
    }
}

impl Default for LoggingDropSink {
    fn default() -> Self {
        Self::new()
    }
}

impl DropSink for LoggingDropSink {
    fn rule_block_tcp(&self, rule_index: Option<u32>, dst: SocketAddr, domain: Option<&str>) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            let by = match rule_index {
                Some(rule_index) => format!("rule #{rule_index}"),
                None => "the default action".to_string(),
            };
            match domain {
                Some(d) => debug!("blocked {d} ({dst}) by {by}"),
                None => debug!("blocked {dst} by {by}"),
            }
        }
    }

    fn rule_block_udp(&self, rule_index: Option<u32>, dst: SocketAddr) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            info!(%dst, "blocked UDP flow");
        }
    }

    fn udp_proxy_unavailable(&self, rule_index: Option<u32>, dst: SocketAddr, plugin: Option<&str>) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            warn!(
                %dst,
                plugin = plugin.unwrap_or("<none>"),
                "UDP proxy unavailable (TCP-only plugin, dropping for privacy)"
            );
        }
    }

    fn rule_block_icmp(&self, rule_index: Option<u32>, dst: IpAddr) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            info!(%dst, "blocked ICMP query");
        }
    }

    fn icmp_proxy_unavailable(&self, rule_index: Option<u32>, dst: IpAddr) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            info!(%dst, "ICMP query refused: the proxy cannot carry ICMP");
        }
    }

    fn bypass_icmp_failed(&self, rule_index: Option<u32>, dst: IpAddr, error: &PingerError) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if !should_log {
            return;
        }
        let error_ref = error as &dyn std::error::Error;
        if error.is_shutdown() {
            debug!(%dst, error = error_ref, "bypass ICMP query ended: the pinger is stopping");
        } else {
            warn!(%dst, error = error_ref, "bypass ICMP query failed");
        }
    }

    fn bypass_unreachable(&self, rule_index: Option<u32>, dst: SocketAddr, proto: FlowProto) {
        let family = self.warn_family_unreachable(dst.ip());
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            info!(%dst, l4 = l4_name(proto), "bypass dropped: {family} destination without upstream {family}");
        }
    }

    fn icmp_bypass_unreachable(&self, rule_index: Option<u32>, dst: IpAddr) {
        let family = self.warn_family_unreachable(dst);
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            info!(%dst, "ICMP query refused: {family} destination without upstream {family}");
        }
    }

    fn own_server(&self, rule_index: Option<u32>, port: u16, proto: FlowProto) {
        let dst = Destination::OwnServer { port };
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            warn!(
                port,
                l4 = l4_name(proto),
                "refused a connection to Hole's own server that arrived on the tunnel"
            );
        }
    }
}
