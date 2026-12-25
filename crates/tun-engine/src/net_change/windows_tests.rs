//! A change without the kernel: the production callback, called as IP Helper calls it.

use std::ptr::{from_ref, null};

use windows::Win32::NetworkManagement::IpHelper::MibAddInstance;

use super::*;

/// Stands for the kernel of a source that has no registrations.
pub(in crate::net_change) struct Kernel(Arc<Notify>);

pub(in crate::net_change) fn source() -> (Source, Kernel) {
    let changed = Arc::new(Notify::new());
    (Source::over(changed.clone(), Vec::new()), Kernel(changed))
}

impl Kernel {
    pub(in crate::net_change) fn change(&self) {
        // SAFETY: the context is what `Source::open` registers, and the callback never reads the row.
        unsafe { on_change::<MIB_IPFORWARD_ROW2>(from_ref(&self.0).cast(), null(), MibAddInstance) };
    }

    /// Whether the source has been handed every change: the callback runs inside [`change`](Self::change).
    pub(in crate::net_change) fn is_heard(&self) -> bool {
        true
    }
}
