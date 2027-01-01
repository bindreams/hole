//! What Hole asks of its TUN adapter on Windows: its name, and the lowest interface metric, so that Windows prefers the
//! resolver Hole advertises over the physical adapter's (the confining half is `tun_engine::dns_confine`).

use std::io;

use tracing::warn;
use tun_engine::device::TunName;
use tun_engine::net::metric::{set_interface_metric, Family, MetricOutcome, TUNNEL_INTERFACE_METRIC};
use tun_engine::{Device, DeviceError};

use super::DispatcherStartError;
use crate::proxy::config::WINDOWS_TUN_ALIAS;

pub(super) fn name() -> TunName {
    WINDOWS_TUN_ALIAS.into()
}

pub(super) async fn set_metric(device: &mut Device) -> Result<(), DispatcherStartError> {
    for family in [Family::V4, Family::V6] {
        let outcome = set_interface_metric(device.identity().luid(), TUNNEL_INTERFACE_METRIC, family);
        let has_no_row = matches!(outcome, Ok(MetricOutcome::NoInterfaceRow));
        let failed = match outcome {
            Ok(MetricOutcome::Applied) => continue,
            Ok(MetricOutcome::NoInterfaceRow) => io::Error::new(
                io::ErrorKind::NotFound,
                format!("the adapter has no {family:?} interface"),
            ),
            Err(e) => io::Error::new(
                e.kind(),
                format!("cannot set the adapter's {family:?} interface metric: {e}"),
            ),
        };
        goes_on_after(
            family,
            has_no_row,
            device.step_failed(DeviceError::TunOpen(failed)).await,
        )?;
    }
    Ok(())
}

/// Whether the start goes on without the metric for `family`, from what its failure came from.
fn goes_on_after(family: Family, has_no_row: bool, e: DeviceError) -> Result<(), DispatcherStartError> {
    let adapter_failed = matches!(e, DeviceError::Lost(_) | DeviceError::NoIpv4);
    if adapter_failed || !has_no_row || family == Family::V4 {
        return Err(e.into());
    }
    // IPv6 may be switched off on this computer. The device's own verdict is in the start log.
    warn!(error = &e as &dyn std::error::Error, "IPv6 metric not set");
    Ok(())
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
