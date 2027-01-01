//! How long the bridge waits for processes to exit.

use std::time::Duration;

/// The failure limit on all the waits of one pass together.
pub const EXIT_LIMIT: Duration = Duration::from_secs(30);
