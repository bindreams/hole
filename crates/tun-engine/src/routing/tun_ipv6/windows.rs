//! Windows: the adapter's row of the IPv6 interface table, and a firewall confinement.

use std::io;
use std::net::IpAddr;

use windows::Win32::Networking::WinSock::AF_INET6;

use super::Ipv6Block;
use crate::confine;
use crate::device::TunIdentity;
use crate::net::metric::{interface_row, os_error};

pub(super) fn is_there(tun: &TunIdentity) -> io::Result<bool> {
    let row = interface_row(tun.luid(), AF_INET6).map_err(os_error)?;
    Ok(row.is_some())
}

pub(super) fn block(server: IpAddr) -> Result<Option<Ipv6Block>, Box<dyn std::error::Error + Send + Sync>> {
    let confinement = confine::engage(&confine::spec::ipv6(server))?;
    Ok(Some(Box::new(confinement)))
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
