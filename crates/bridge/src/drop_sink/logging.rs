//! `LoggingDropSink` — the production [`DropSink`], which records a drop
//! by logging it.
//!
//! Two rate limits, of different cardinality: a per-`(rule_index, dst)`
//! window from [`BlockLog`] covers every reason and every failed bypass ICMP
//! query (an ICMP query's `dst` at port 0), and a one-shot flag per address
//! family covers the bypass-unreachable `warn!`, which describes the upstream
//! interface rather than any one flow.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tracing::{debug, info, warn};
use tun_engine::helpers::PingerError;

use super::block_log::BlockLog;
use super::DropSink;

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
}

impl Default for LoggingDropSink {
    fn default() -> Self {
        Self::new()
    }
}

impl DropSink for LoggingDropSink {
    fn rule_block_tcp(&self, rule_index: u32, dst: SocketAddr, domain: Option<&str>) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            match domain {
                Some(d) => debug!("blocked {d} ({dst}) by rule #{rule_index}"),
                None => debug!("blocked {dst} by rule #{rule_index}"),
            }
        }
    }

    fn rule_block_udp(&self, rule_index: u32, dst: SocketAddr) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            info!(%dst, "blocked UDP flow");
        }
    }

    fn udp_proxy_unavailable(&self, rule_index: u32, dst: SocketAddr, plugin: Option<&str>) {
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            warn!(
                %dst,
                plugin = plugin.unwrap_or("<none>"),
                "UDP proxy unavailable (TCP-only plugin, dropping for privacy)"
            );
        }
    }

    fn rule_block_icmp(&self, rule_index: u32, dst: IpAddr) {
        let should_log = self
            .block_log
            .lock()
            .unwrap()
            .should_log(rule_index, SocketAddr::new(dst, 0));
        if should_log {
            info!(%dst, "blocked ICMP query");
        }
    }

    fn icmp_proxy_unavailable(&self, rule_index: u32, dst: IpAddr) {
        let should_log = self
            .block_log
            .lock()
            .unwrap()
            .should_log(rule_index, SocketAddr::new(dst, 0));
        if should_log {
            info!(%dst, "ICMP query refused: the proxy cannot carry ICMP");
        }
    }

    fn bypass_icmp_failed(&self, rule_index: u32, dst: IpAddr, error: &io::Error) {
        let should_log = self
            .block_log
            .lock()
            .unwrap()
            .should_log(rule_index, SocketAddr::new(dst, 0));
        if !should_log {
            return;
        }
        let error_ref = error as &dyn std::error::Error;
        if PingerError::of(error).is_some_and(PingerError::is_shutdown) {
            debug!(%dst, error = error_ref, "bypass ICMP query ended: the pinger is stopping");
        } else {
            warn!(%dst, error = error_ref, "bypass ICMP query failed");
        }
    }

    fn bypass_unreachable(&self, rule_index: u32, dst: SocketAddr, l4: &'static str) {
        let (warned, family) = match dst {
            SocketAddr::V4(_) => (&self.ipv4_unreachable_warned, "IPv4"),
            SocketAddr::V6(_) => (&self.ipv6_unreachable_warned, "IPv6"),
        };
        if !warned.swap(true, Ordering::Relaxed) {
            warn!("{family} bypass unreachable; upstream interface has no {family} connectivity");
        }
        let should_log = self.block_log.lock().unwrap().should_log(rule_index, dst);
        if should_log {
            info!(%dst, l4, "bypass dropped: {family} destination without upstream {family}");
        }
    }
}
