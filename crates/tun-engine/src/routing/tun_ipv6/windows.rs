//! Windows: a firewall confinement.

use std::net::IpAddr;

use super::Ipv6Block;
use crate::confine;

pub(super) fn block(server: IpAddr) -> Result<Option<Ipv6Block>, Box<dyn std::error::Error + Send + Sync>> {
    let confinement = confine::engage(&confine::spec::ipv6(server))?;
    Ok(Some(Box::new(confinement)))
}
