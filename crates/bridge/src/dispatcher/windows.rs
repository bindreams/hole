//! What Hole asks of its TUN adapter on Windows: its name, and the lowest interface metric, so that Windows prefers the
//! resolver Hole advertises over the physical adapter's (the confining half is `tun_engine::dns_confine`).

use std::io;

use tracing::warn;
use tun_engine::device::TunName;
use tun_engine::net::metric::{set_interface_metric, Family, MetricOutcome, TUNNEL_INTERFACE_METRIC};
use tun_engine::Device;

use super::DispatcherStartError;
use crate::proxy::config::WINDOWS_TUN_ALIAS;

pub(super) fn name() -> TunName {
    WINDOWS_TUN_ALIAS.into()
}

pub(super) async fn set_metric(device: &mut Device) -> Result<(), DispatcherStartError> {
    for family in [Family::V4, Family::V6] {
        let failure = match set_interface_metric(device.identity().luid(), TUNNEL_INTERFACE_METRIC, family) {
            Ok(MetricOutcome::Applied) => continue,
            Ok(MetricOutcome::NoInterfaceRow) => MetricFailure::NoInterface(family),
            Err(source) => MetricFailure::Call { family, source },
        };
        goes_on_after(device.step_failed(failure).await?)?;
    }
    Ok(())
}

/// Why an adapter that is there did not get its metric for one family.
#[derive(Debug, thiserror::Error)]
enum MetricFailure {
    #[error("the adapter has no {0:?} interface to set the metric of")]
    NoInterface(Family),
    #[error("cannot set the metric of the adapter's {family:?} interface")]
    Call { family: Family, source: io::Error },
}

/// Whether the start goes on after `failure`.
fn goes_on_after(failure: MetricFailure) -> Result<(), DispatcherStartError> {
    let kind = match &failure {
        MetricFailure::NoInterface(Family::V6) => {
            // IPv6 may be switched off on this computer. The device's own verdict is in the start log.
            warn!(error = &failure as &dyn std::error::Error, "IPv6 metric not set");
            return Ok(());
        }
        MetricFailure::NoInterface(Family::V4) => io::ErrorKind::NotFound,
        MetricFailure::Call { source, .. } => source.kind(),
    };
    Err(io::Error::new(kind, failure).into())
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
