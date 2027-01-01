//! Segment builders and egress parsing shared by the packet-level tests.
//!
//! Registered from `engine.rs` under `#[cfg(test)]` instead of as a `*_tests.rs`
//! sibling: it has no business-logic counterpart, and both
//! `socket_stack_tests.rs` and `driver_tests.rs` drive a real smoltcp
//! `Interface` over a [`VirtualTunDevice`](super::virtual_device::VirtualTunDevice).
//!
//! Load-bearing properties:
//!
//! - [`device_config`] supplies a real MTU. `MutDeviceConfig::default()` leaves
//!   `mtu` at 0, and smoltcp computes `ip_mtu() - ip_header_len -
//!   TCP_HEADER_LEN`, which underflows and panics on the first poll after any
//!   SYN.
//! - [`tcp_out`] owns its bytes. `TcpRepr` borrows its payload, so [`Segment`]
//!   copies out every field a test asserts on, payload included.
//! - [`tcp_out`] is destructive — `dequeue_tx` is the only thing that empties
//!   the queue, so every tx assertion is relative to the last drain.
//! - Sequence numbers are randomised by smoltcp. Assert relations to the
//!   client's own ISN, never absolute values.
//! - [`syn`] emits a valid checksum — a property no real inbound packet has
//!   (see [`checksumless_syn`]). Nothing on the production path verifies a
//!   checksum on receipt today (`VirtualTunDevice::capabilities` disables rx
//!   verification structurally), but a test that only ever drives that path
//!   with [`syn`] could never catch it if that ever changed; prefer
//!   [`checksumless_syn`] wherever a test exercises production code
//!   end to end.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::time::Instant as SmoltcpInstant;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Cidr, Ipv4Packet, Ipv4Repr, Ipv6ExtHeader, Ipv6Option, Ipv6OptionRepr, Ipv6Packet,
    Ipv6Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
};

use super::socket_stack::SocketStack;
use crate::device::{DeviceConfig, MutDeviceConfig};

/// One segment drained from the virtual device, owned.
pub(crate) struct Segment {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) control: TcpControl,
    pub(crate) seq: TcpSeqNumber,
    pub(crate) ack: Option<TcpSeqNumber>,
    pub(crate) payload: Vec<u8>,
}

/// The client dialling through the tunnel.
pub(crate) fn client() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 40000)
}

/// A second client dialling the same destination.
pub(crate) fn other_client() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 41000)
}

/// The address the client dialled, outside the tunnel's own subnet.
pub(crate) fn dest() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 80)
}

/// A second destination, on another port.
pub(crate) fn other_dest() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 53)
}

/// The client dialling through an IPv6 tunnel.
pub(crate) fn client_v6() -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5)), 40000)
}

/// The address an IPv6 client dialled, outside the tunnel's own subnet.
pub(crate) fn dest_v6() -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 0, 0, 0, 0, 0x10)), 80)
}

pub(crate) fn device_config() -> DeviceConfig {
    MutDeviceConfig {
        tun_name: "hole-test".into(),
        mtu: 1400,
        ipv4: Some(Ipv4Cidr::new(Ipv4Addr::new(10, 255, 0, 1), 24)),
        ipv6: None,
        ..Default::default()
    }
    .freeze()
}

pub(crate) fn t(ms: i64) -> SmoltcpInstant {
    SmoltcpInstant::from_millis(ms)
}

/// The sequence number one past `seq`, in the wire form the builders take.
pub(crate) fn after(seq: TcpSeqNumber) -> u32 {
    (seq.0 as u32).wrapping_add(1)
}

/// 1400 MTU - 20 (IPv4) - 20 (TCP), the MSS a real client advertises here.
pub(crate) const CLIENT_MSS: u16 = 1360;

/// Build a segment, choosing what the outer IP header claims as its protocol
/// and what checksum behavior to emit with. Every other builder in this module
/// is a thin wrapper over this with `IpProtocol::Tcp` and a valid checksum.
#[allow(clippy::too_many_arguments)] // 8 args — bundling into a struct adds more noise than the warning.
fn segment_ex(
    src: SocketAddr,
    dst: SocketAddr,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
    next_header: IpProtocol,
    checksums: &ChecksumCapabilities,
) -> Vec<u8> {
    let (src_v4, dst_v4) = match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (s, d),
        _ => panic!("these helpers build IPv4 segments only"),
    };

    let tcp_repr = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: 65535,
        window_scale: None,
        max_seg_size: (control == TcpControl::Syn).then_some(CLIENT_MSS),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ip_repr = Ipv4Repr {
        src_addr: src_v4,
        dst_addr: dst_v4,
        next_header,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };

    let header_len = ip_repr.buffer_len();
    let mut buf = vec![0u8; header_len + tcp_repr.buffer_len()];
    ip_repr.emit(&mut Ipv4Packet::new_unchecked(&mut buf), checksums);
    tcp_repr.emit(
        &mut TcpPacket::new_unchecked(&mut buf[header_len..]),
        &IpAddress::Ipv4(src_v4),
        &IpAddress::Ipv4(dst_v4),
        checksums,
    );
    buf
}

pub(crate) fn segment(
    src: SocketAddr,
    dst: SocketAddr,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    segment_ex(
        src,
        dst,
        control,
        seq,
        ack,
        payload,
        IpProtocol::Tcp,
        &ChecksumCapabilities::default(),
    )
}

pub(crate) fn syn(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    segment(src, dst, TcpControl::Syn, seq, None, &[])
}

/// A bare SYN with a zeroed IP and TCP checksum — what a TUN adapter (wintun,
/// utun) actually delivers, since the OS relies on NIC hardware offloading a
/// virtual adapter lacks. Every real inbound SYN looks like this, not like
/// [`syn`]'s valid-checksum one.
pub(crate) fn checksumless_syn(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    segment_ex(
        src,
        dst,
        TcpControl::Syn,
        seq,
        None,
        &[],
        IpProtocol::Tcp,
        &ChecksumCapabilities::ignored(),
    )
}

/// A bare SYN — valid TCP checksum included — carried under an IP header that
/// claims `next_header`, not TCP. Structurally identical to what `syn` builds
/// on the wire below the IP header; only the protocol byte differs. smoltcp
/// dispatches on `next_header` and would never hand this payload to the TCP
/// layer.
pub(crate) fn syn_shaped_payload_under(next_header: IpProtocol, src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    segment_ex(
        src,
        dst,
        TcpControl::Syn,
        seq,
        None,
        &[],
        next_header,
        &ChecksumCapabilities::default(),
    )
}

/// Build an IPv6 bare SYN, checksumless like every real inbound SYN (see
/// [`checksumless_syn`]). `outer_next_header` is what the fixed IPv6 header
/// declares; when it is [`IpProtocol::HopByHop`], an 8-byte Hop-by-Hop
/// extension header (one `PadN(4)` option) is spliced in ahead of the TCP
/// segment, with its own `next_header` set to `IpProtocol::Tcp` — the one
/// extension header smoltcp's `Interface::poll` strips (`process_hopbyhop`)
/// before dispatching on whatever follows it. Any other `outer_next_header`
/// is carried directly, the same as [`segment_ex`] does for IPv4.
fn segment_ex_v6(src: SocketAddr, dst: SocketAddr, seq: u32, outer_next_header: IpProtocol) -> Vec<u8> {
    let (src_v6, dst_v6) = match (src.ip(), dst.ip()) {
        (IpAddr::V6(s), IpAddr::V6(d)) => (s, d),
        _ => panic!("these helpers build IPv6 segments only"),
    };
    let checksums = ChecksumCapabilities::ignored();

    let tcp_repr = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: None,
        window_len: 65535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let tcp_len = tcp_repr.buffer_len();

    let ext_len = if outer_next_header == IpProtocol::HopByHop {
        8
    } else {
        0
    };
    let ip_repr = Ipv6Repr {
        src_addr: src_v6,
        dst_addr: dst_v6,
        next_header: outer_next_header,
        payload_len: ext_len + tcp_len,
        hop_limit: 64,
    };

    let ip_hdr_len = ip_repr.buffer_len();
    let tcp_offset = ip_hdr_len + ext_len;
    let mut buf = vec![0u8; tcp_offset + tcp_len];
    ip_repr.emit(&mut Ipv6Packet::new_unchecked(&mut buf));

    if ext_len > 0 {
        let mut ext_header = Ipv6ExtHeader::new_unchecked(&mut buf[ip_hdr_len..tcp_offset]);
        ext_header.set_next_header(IpProtocol::Tcp);
        ext_header.set_header_len(0); // (8 total bytes - 8) / 8 = zero extra 8-octet units
        Ipv6OptionRepr::PadN(4).emit(&mut Ipv6Option::new_unchecked(&mut buf[ip_hdr_len + 2..tcp_offset]));
    }

    tcp_repr.emit(
        &mut TcpPacket::new_unchecked(&mut buf[tcp_offset..]),
        &IpAddress::Ipv6(src_v6),
        &IpAddress::Ipv6(dst_v6),
        &checksums,
    );
    buf
}

pub(crate) fn syn_v6(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    segment_ex_v6(src, dst, seq, IpProtocol::Tcp)
}

/// [`syn_shaped_payload_under`]'s IPv6 counterpart.
pub(crate) fn syn_shaped_payload_under_v6(
    next_header: IpProtocol,
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
) -> Vec<u8> {
    segment_ex_v6(src, dst, seq, next_header)
}

/// [`syn_v6`], preceded by a Hop-by-Hop extension header — see
/// [`segment_ex_v6`] for the shape and why it matters.
pub(crate) fn syn_under_hop_by_hop_v6(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    segment_ex_v6(src, dst, seq, IpProtocol::HopByHop)
}

pub(crate) fn ack(src: SocketAddr, dst: SocketAddr, seq: u32, ack: u32) -> Vec<u8> {
    segment(src, dst, TcpControl::None, seq, Some(ack), &[])
}

pub(crate) fn rst(src: SocketAddr, dst: SocketAddr, seq: u32, ack: u32) -> Vec<u8> {
    segment(src, dst, TcpControl::Rst, seq, Some(ack), &[])
}

pub(crate) fn fin(src: SocketAddr, dst: SocketAddr, seq: u32, ack: u32) -> Vec<u8> {
    segment(src, dst, TcpControl::Fin, seq, Some(ack), &[])
}

/// A segment carrying `payload`, without `FIN`.
pub(crate) fn data(src: SocketAddr, dst: SocketAddr, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    segment(src, dst, TcpControl::None, seq, Some(ack), payload)
}

/// A segment carrying `payload` and `FIN` together, in one packet.
pub(crate) fn data_fin(src: SocketAddr, dst: SocketAddr, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    segment(src, dst, TcpControl::Fin, seq, Some(ack), payload)
}

/// Drain and parse everything the stack has queued for the TUN.
pub(crate) fn tcp_out(stack: &mut SocketStack) -> Vec<Segment> {
    stack.dequeue_tx().iter().map(|packet| parse_segment(packet)).collect()
}

pub(crate) fn parse_segment(packet: &[u8]) -> Segment {
    let checksums = ChecksumCapabilities::default();
    let ip_packet = Ipv4Packet::new_checked(packet).expect("egress packet is IPv4");
    let ip_repr = Ipv4Repr::parse(&ip_packet, &checksums).expect("egress IPv4 header parses");
    let tcp_packet = TcpPacket::new_checked(ip_packet.payload()).expect("egress payload is TCP");
    let tcp_repr = TcpRepr::parse(
        &tcp_packet,
        &IpAddress::Ipv4(ip_repr.src_addr),
        &IpAddress::Ipv4(ip_repr.dst_addr),
        &checksums,
    )
    .expect("egress TCP header parses");

    Segment {
        src: SocketAddr::new(IpAddr::V4(ip_repr.src_addr), tcp_repr.src_port),
        dst: SocketAddr::new(IpAddr::V4(ip_repr.dst_addr), tcp_repr.dst_port),
        control: tcp_repr.control,
        seq: tcp_repr.seq_number,
        ack: tcp_repr.ack_number,
        payload: tcp_repr.payload.to_vec(),
    }
}
