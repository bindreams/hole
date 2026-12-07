//! macOS: a raw socket receives without a local address.

use std::io;

use socket2::Socket;

/// Nothing to do: XNU delivers to an unbound raw socket.
pub(super) fn bind_local(socket: &Socket, iface_index: u32, v6: bool) -> io::Result<()> {
    let _ = (socket, iface_index, v6);
    Ok(())
}
