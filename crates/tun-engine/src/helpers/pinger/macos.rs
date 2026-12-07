//! macOS: a raw socket receives without a local address.

use std::io;

use socket2::Socket;

/// Nothing to do: XNU delivers to an unbound raw socket, and the kernel picks each query's source.
pub(super) fn bind_local(socket: &Socket, v6: bool) -> io::Result<()> {
    let _ = (socket, v6);
    Ok(())
}
