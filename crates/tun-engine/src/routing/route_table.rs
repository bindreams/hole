//! Whether a route is gone after its delete, as the Windows route table tells it.

use std::io;
use std::net::IpAddr;
use std::process::Output;

use tracing::{info, warn};

use super::{exit_status_outcome, RouteTarget};
use crate::error::CommandFailure;
use crate::gateway::{ForwardRow, GatewayError};

/// `Ok` when the delete of `target` that ended with `output` succeeded, or when the active table has no row for
/// `target`. A lookup or a read that fails confirms nothing.
///
/// `luid_of` finds an interface by its name, `None` for a name no interface has. `rows` reads the table of an
/// address's family.
pub(super) fn confirmed_absent(
    output: &Output,
    target: &RouteTarget,
    luid_of: impl FnOnce(&str) -> io::Result<Option<u64>>,
    rows: impl FnOnce(IpAddr) -> Result<Vec<ForwardRow>, GatewayError>,
) -> Result<(), CommandFailure> {
    let Err(failure) = exit_status_outcome(output) else {
        return Ok(());
    };
    match in_table(target, luid_of, rows) {
        Ok(true) => Err(failure),
        Ok(false) => {
            info!("the route a failed delete names is not in the route table");
            Ok(())
        }
        Err(e) => {
            warn!(
                error = &e as &dyn std::error::Error,
                "whether the route a failed delete names is gone cannot be told"
            );
            Err(failure)
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum LookupError {
    #[error("the route's interface could not be looked up")]
    Interface(#[source] io::Error),
    #[error("the route table could not be read")]
    Table(#[source] GatewayError),
}

fn in_table(
    target: &RouteTarget,
    luid_of: impl FnOnce(&str) -> io::Result<Option<u64>>,
    rows: impl FnOnce(IpAddr) -> Result<Vec<ForwardRow>, GatewayError>,
) -> Result<bool, LookupError> {
    let on = match &target.interface {
        None => None,
        Some(name) => match luid_of(name).map_err(LookupError::Interface)? {
            Some(luid) => Some(luid),
            // Its routes went with it.
            None => return Ok(false),
        },
    };
    let rows = rows(target.prefix.addr()).map_err(LookupError::Table)?;
    Ok(rows.iter().any(|row| {
        row.prefix == target.prefix
            && on.is_none_or(|luid| row.luid == luid)
            && target.next_hop.is_none_or(|next_hop| row.next_hop == next_hop)
    }))
}

#[cfg(test)]
#[path = "route_table_tests.rs"]
mod route_table_tests;
