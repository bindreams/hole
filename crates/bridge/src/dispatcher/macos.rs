//! What Hole asks of its TUN device where the kernel names it.

use tun_engine::device::TunName;
use tun_engine::Device;

use super::DispatcherStartError;

/// The `tun` crate refuses a name that does not have the kernel's own `utunN` shape, so the kernel gives the next free
/// one and `Device::identity` has it (docs/contributing/architecture/tun-device.md).
pub(super) fn name() -> TunName {
    TunName::KernelAssigned
}

/// Interfaces have no metric here.
pub(super) async fn set_metric(_device: &mut Device) -> Result<(), DispatcherStartError> {
    Ok(())
}
