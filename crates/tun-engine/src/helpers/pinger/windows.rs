//! Windows: a raw socket receives nothing until it is bound to a local address.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{SockAddr, Socket};
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
use windows::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET, AF_INET6};

/// No usable unicast address of the family on the upstream interface.
#[derive(Debug, thiserror::Error)]
#[error("interface {iface_index} holds no preferred {family} unicast address")]
pub struct NoUnicastAddress {
    pub iface_index: u32,
    pub family: &'static str,
}

/// Binds `socket` to the upstream interface's unicast address of its family: the address its queries leave from and
/// its replies arrive at.
pub(super) fn bind_local(socket: &Socket, iface_index: u32, v6: bool) -> io::Result<()> {
    let address = unicast_address(iface_index, v6)?;
    socket.bind(&SockAddr::from(SocketAddr::new(address, 0)))
}

/// The interface's first preferred unicast address of the family, link-local IPv6 excluded: a link-local source
/// reaches no host past the link.
fn unicast_address(iface_index: u32, v6: bool) -> io::Result<IpAddr> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: `table` is a live out-parameter for a table IP Helper allocates.
    let status = unsafe { GetUnicastIpAddressTable(if v6 { AF_INET6 } else { AF_INET }, &mut table) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    // SAFETY: on `NO_ERROR` the table is non-null and `Table` is a flexible array of `NumEntries` rows; it is freed
    // before this block ends and nothing borrowed from it outlives the block.
    let found = unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let found = rows
            .iter()
            .filter(|row| row.InterfaceIndex == iface_index && row.DadState == IpDadStatePreferred)
            .map(|row| {
                if v6 {
                    IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte))
                } else {
                    IpAddr::V4(Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
                }
            })
            .find(|address| match address {
                IpAddr::V4(_) => true,
                IpAddr::V6(v6) => !v6.is_unicast_link_local(),
            });
        FreeMibTable(table.cast());
        found
    };
    found.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            NoUnicastAddress {
                iface_index,
                family: if v6 { "IPv6" } else { "IPv4" },
            },
        )
    })
}
