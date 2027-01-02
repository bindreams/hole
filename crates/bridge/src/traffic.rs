//! What a session's tunnel has carried, and how fast.

use std::sync::{Arc, Mutex, PoisonError};

use crate::proxy::{TrafficCounters, TrafficTotals};

/// One sample: the totals, and the speeds since the sample before it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TrafficMetrics {
    pub totals: TrafficTotals,
    pub speed_in_bps: u64,
    pub speed_out_bps: u64,
}

/// The traffic of one session.
pub(crate) struct TrafficMeter {
    counters: Arc<dyn TrafficCounters>,
    /// `None` until the first sample.
    window: Mutex<Option<TrafficWindow>>,
}

/// The previous sample.
///
/// `sampled_at` is a `tokio::time::Instant` (not std) so speed tests can
/// drive the window deterministically with `tokio::time::pause`/`advance`
/// instead of sleeping; outside a paused runtime it is the same monotonic
/// clock.
struct TrafficWindow {
    sampled_at: tokio::time::Instant,
    metrics: TrafficMetrics,
}

impl TrafficMeter {
    pub(crate) fn new(counters: Arc<dyn TrafficCounters>) -> Self {
        Self {
            counters,
            window: Mutex::new(None),
        }
    }

    /// Takes a sample, which the next one is measured from. The first has no speed.
    pub(crate) fn sample(&self) -> TrafficMetrics {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        // Read under the lock, so that two samples taken at once see the counters in the order of their windows.
        let totals = self.counters.totals();
        let now = tokio::time::Instant::now();
        let (speed_in_bps, speed_out_bps) = match &*window {
            None => (0, 0),
            Some(TrafficWindow { sampled_at, metrics }) => {
                let elapsed = now.duration_since(*sampled_at);
                if elapsed.is_zero() {
                    // Nothing to divide by. The window stays, so the next sample has a usable base.
                    return TrafficMetrics { totals, ..*metrics };
                }
                let before = metrics.totals;
                debug_assert!(
                    totals.bytes_in >= before.bytes_in && totals.bytes_out >= before.bytes_out,
                    "traffic counters must be monotonic within a running session"
                );
                (
                    speed_bps(totals.bytes_in - before.bytes_in, elapsed),
                    speed_bps(totals.bytes_out - before.bytes_out, elapsed),
                )
            }
        };
        let metrics = TrafficMetrics {
            totals,
            speed_in_bps,
            speed_out_bps,
        };
        *window = Some(TrafficWindow {
            sampled_at: now,
            metrics,
        });
        metrics
    }
}

/// `bytes` over `elapsed` as bits per second. u128 intermediate so the
/// multiply cannot overflow; saturates at u64::MAX.
fn speed_bps(bytes: u64, elapsed: std::time::Duration) -> u64 {
    let bits = bytes as u128 * 8 * 1_000_000_000;
    let nanos = elapsed.as_nanos().max(1);
    u64::try_from(bits / nanos).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "traffic_tests.rs"]
mod traffic_tests;
