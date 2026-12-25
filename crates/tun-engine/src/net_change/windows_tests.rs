//! A change without the kernel: the production callback, called as IP Helper calls it.

use std::ptr::{from_ref, null};

use windows::Win32::NetworkManagement::IpHelper::MibAddInstance;

use super::*;
use crate::net::metric::metric_privileged_tests::read_row;
use crate::net::metric::{set_interface_metric, Family, MetricOutcome};
use crate::test_utils::{open_test_tun, TestTun};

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

/// An interface of the test's own, with a setting whose change the kernel announces: the metric. Windows does not
/// announce a new MTU.
pub(in crate::net_change) struct OwnInterface(TestTun);

impl OwnInterface {
    pub(in crate::net_change) fn open() -> Self {
        Self(open_test_tun())
    }

    pub(in crate::net_change) fn setting(&self) -> u32 {
        read_row(self.luid(), false).Metric
    }

    pub(in crate::net_change) fn set(&self, metric: u32) {
        let outcome = set_interface_metric(self.luid(), metric, Family::V4).expect("HARNESS: set the metric");
        assert_eq!(outcome, MetricOutcome::Applied, "HARNESS: the interface is there");
    }

    fn luid(&self) -> u64 {
        self.0.device.identity().luid()
    }
}
