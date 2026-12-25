use lru::LruCache;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
// tokio's clock, so tests can pause it; it reads the system clock outside a runtime and in builds without `test-util`.
use tokio::time::Instant;

const BLOCK_LOG_LRU_CAPACITY: usize = 1024;
/// How long a key's repeats stay unlogged after it is logged.
pub(crate) const SUPPRESS_DURATION: std::time::Duration = std::time::Duration::from_secs(1);

/// What a logged drop was addressed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Destination {
    /// A TCP or UDP flow's.
    Flow(SocketAddr),
    /// An ICMP query's, which has no port.
    Query(IpAddr),
    /// A flow to the server's own address. The address is redacted, so only the port keys it.
    OwnServer { port: u16 },
}

impl From<SocketAddr> for Destination {
    fn from(dst: SocketAddr) -> Self {
        Destination::Flow(dst)
    }
}

impl From<IpAddr> for Destination {
    fn from(dst: IpAddr) -> Self {
        Destination::Query(dst)
    }
}

type BlockKey = (Option<u32>, Destination);

/// Suppresses repeated log lines for the same `(rule_index, dst)` within a window; a `rule_index` of `None`, the
/// default action, is a key of its own. Bounded: it remembers the
/// most recent keys only, so a flood of distinct destinations cannot grow it.
pub struct BlockLog {
    cache: LruCache<BlockKey, Instant>,
}

impl Default for BlockLog {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockLog {
    pub fn new() -> Self {
        Self::with_capacity(BLOCK_LOG_LRU_CAPACITY)
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cache: LruCache::new(NonZeroUsize::new(cap.max(1)).unwrap()),
        }
    }

    /// Returns true if this block should be logged (not suppressed).
    pub fn should_log(&mut self, rule_index: Option<u32>, dst: impl Into<Destination>) -> bool {
        let key = (rule_index, dst.into());
        let now = Instant::now();
        if let Some(last) = self.cache.get(&key) {
            if now.duration_since(*last) < SUPPRESS_DURATION {
                return false;
            }
        }
        self.cache.put(key, now);
        true
    }
}

#[cfg(test)]
#[path = "block_log_tests.rs"]
mod block_log_tests;
