//! What the tests of the endpoints' TCP side share.

pub(super) const REQUEST: &[u8] = b"request";

/// Longer than one read of the relay.
pub(super) fn answer() -> Vec<u8> {
    (0..40_000u32).map(|i| (i % 251) as u8).collect()
}
