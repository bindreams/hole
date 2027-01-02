use super::*;

impl TrafficMeter {
    /// Rewinds the window by `by`, so that the next sample is certain to have time to divide by. Callers rewind by a tiny
    /// duration: a large one can underflow past the `Instant` epoch (system boot). No-op before the first sample.
    pub(crate) fn shift_window(&self, by: std::time::Duration) {
        if let Some(w) = &mut *self.window.lock().unwrap() {
            let shifted = w.sampled_at.checked_sub(by);
            w.sampled_at = shifted.expect("rewound past the Instant epoch");
        }
    }
}
