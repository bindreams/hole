//! A TUN of the production shape (`hole_bridge::dispatcher`) that a privileged test owns.

use std::sync::Arc;

use super::adapter_cleanup::remove_adapter;
use crate::device::{Device, MutDeviceConfig, TunIdentity, TunName};

/// Both distinct from production's `TUN_SUBNET`/`TUN_SUBNET6`, so a developer's running Hole does not collide.
const TEST_TUN_V4: &str = "10.255.235.1/24";
const TEST_TUN_V6: &str = "fd3c:9e1a:52b4::1/64";

/// Outside `hole-tun*`, so neither the adapter nor [`RemoveAdapter`]'s `<name>*` sweep meets a bridge's.
const WINDOWS_TUN_NAME: &str = "routing-test-tun";

/// Removes the Windows adapter on every exit path. A no-op on macOS, where the utun goes with its descriptor.
pub struct RemoveAdapter;

impl Drop for RemoveAdapter {
    fn drop(&mut self) {
        remove_adapter(WINDOWS_TUN_NAME);
    }
}

/// Fields drop in order: the device, then its adapter.
pub struct TestTun {
    pub device: Device,
    pub adapter: RemoveAdapter,
    /// Held while the device is open, as `hole_bridge::dispatcher` holds production's.
    pub identity: Arc<TunIdentity>,
}

/// A TUN built as `Dispatcher::new` builds production's. Must run inside a tokio runtime: on Unix the device registers
/// its descriptor with the reactor that is entered.
pub fn open_test_tun() -> TestTun {
    #[cfg(target_os = "windows")]
    crate::device::wintun::ensure_loaded().expect("HARNESS: ensure_loaded (wintun.dll)");
    let adapter = RemoveAdapter;
    let device = Device::build(|c: &mut MutDeviceConfig| {
        c.tun_name = if cfg!(target_os = "macos") {
            TunName::KernelAssigned
        } else {
            WINDOWS_TUN_NAME.into()
        };
        c.mtu = 1400;
        c.ipv4 = Some(TEST_TUN_V4.parse().expect("literal"));
        c.ipv6 = Some(TEST_TUN_V6.parse().expect("literal"));
    })
    .expect("HARNESS: Device::build");
    let identity = Arc::new(device.identity().clone());
    TestTun {
        device,
        adapter,
        identity,
    }
}
