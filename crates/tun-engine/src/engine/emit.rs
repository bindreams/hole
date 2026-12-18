//! Reply packet construction — raw IP frames written back to the TUN.

use std::net::{IpAddr, SocketAddr};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr};

/// An IP packet from `src` to `dst` with its header written and `l4_len` zeroed bytes after it, and the header's
/// length. `src` and `dst` must be of one family.
pub(crate) fn build_ip_packet(src: IpAddr, dst: IpAddr, next_header: IpProtocol, l4_len: usize) -> (Vec<u8>, usize) {
    debug_assert!(src.is_ipv4() == dst.is_ipv4(), "src/dst IP family mismatch");

    match (src, dst) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => {
            let ip_repr = Ipv4Repr {
                src_addr,
                dst_addr,
                next_header,
                payload_len: l4_len,
                hop_limit: 64,
            };
            let header_len = ip_repr.buffer_len();
            let mut buf = vec![0u8; header_len + l4_len];
            ip_repr.emit(
                &mut Ipv4Packet::new_unchecked(&mut buf),
                &ChecksumCapabilities::default(),
            );
            (buf, header_len)
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => {
            let ip_repr = Ipv6Repr {
                src_addr,
                dst_addr,
                next_header,
                payload_len: l4_len,
                hop_limit: 64,
            };
            let header_len = ip_repr.buffer_len();
            let mut buf = vec![0u8; header_len + l4_len];
            ip_repr.emit(&mut Ipv6Packet::new_unchecked(&mut buf));
            (buf, header_len)
        }
        // Every caller takes `src` and `dst` from one packet or checks their
        // families first; the `debug_assert!` above catches a violation in
        // debug/test builds. This is the release-mode enforcement of that same
        // contract.
        _ => unreachable!("build_ip_packet: src/dst IP family mismatch ({src} / {dst})"),
    }
}

/// Build a raw IP+UDP packet from the given fields, with correct checksums.
pub(crate) fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (mut buf, header_len) = build_ip_packet(src.ip(), dst.ip(), IpProtocol::Udp, 8 + payload.len());
    let udp_repr = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    udp_repr.emit(
        &mut UdpPacket::new_unchecked(&mut buf[header_len..]),
        &IpAddress::from(src.ip()),
        &IpAddress::from(dst.ip()),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    buf
}

pub(crate) fn smoltcp_to_std_ip(addr: IpAddress) -> IpAddr {
    match addr {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    }
}
