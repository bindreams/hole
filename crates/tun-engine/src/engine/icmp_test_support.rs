//! Reading the ICMP packets the engine writes, and building IPv6 packets with extension headers, shared by the ICMP,
//! fragment and driver tests.

use std::net::IpAddr;

use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpProtocol, Ipv4Packet, Ipv6Packet};

/// What an emitted ICMP packet carries.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Message {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    pub(crate) msg_type: u8,
    pub(crate) code: u8,
    pub(crate) rest: [u8; 4],
    pub(crate) body: Vec<u8>,
}

/// `packet`'s ICMP message, after asserting that its length fields and checksums are right.
pub(crate) fn read(packet: &[u8]) -> Message {
    let (src, dst, icmp) = match packet[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).unwrap();
            assert!(ip.verify_checksum(), "IPv4 header checksum");
            assert_eq!(ip.total_len() as usize, packet.len());
            assert_eq!(ip.next_header(), IpProtocol::Icmp);
            assert!(
                Icmpv4Packet::new_checked(ip.payload()).unwrap().verify_checksum(),
                "ICMP checksum"
            );
            (IpAddr::V4(ip.src_addr()), IpAddr::V4(ip.dst_addr()), ip.payload())
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).unwrap();
            assert_eq!(40 + ip.payload_len() as usize, packet.len());
            assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
            assert!(ip.payload().len() >= 8, "ICMPv6 header");
            // `new_checked` refuses the types smoltcp does not know, node information among them.
            let icmp = Icmpv6Packet::new_unchecked(ip.payload());
            assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()), "ICMPv6 checksum");
            (IpAddr::V6(ip.src_addr()), IpAddr::V6(ip.dst_addr()), ip.payload())
        }
        v => panic!("IP version {v}"),
    };
    Message {
        src,
        dst,
        msg_type: icmp[0],
        code: icmp[1],
        rest: icmp[4..8].try_into().unwrap(),
        body: icmp[8..].to_vec(),
    }
}

// IPv6 extension headers ==============================================================================================

/// An IPv6 extension header: its Next Header value and its bytes, whose own Next Header byte [`behind`] fills.
pub(crate) type Extension = (u8, Vec<u8>);

const FRAGMENT: u8 = 44;

/// A Hop-by-Hop header holding a Router Alert option (RFC 2711), as MLD sends it.
pub(crate) fn hop_by_hop() -> Extension {
    (0, vec![0, 0, 5, 2, 0, 0, 1, 0])
}

/// A Destination Options header holding one PadN option.
pub(crate) fn destination_options() -> Extension {
    (60, vec![0, 0, 1, 4, 0, 0, 0, 0])
}

/// A Routing header of an experimental type (RFC 4727) with `segments_left`.
pub(crate) fn routing(segments_left: u8) -> Extension {
    (43, vec![0, 0, 253, segments_left, 0, 0, 0, 0])
}

/// `packet`, an IPv6 packet without extension headers, with `headers` between its fixed header and its payload.
pub(crate) fn behind(headers: &[Extension], packet: &[u8]) -> Vec<u8> {
    framed(&packet[..40], headers, packet[6], &packet[40..])
}

/// `packet`, an IPv6 packet without extension headers, in fragments of `chunk` data bytes (a multiple of 8) with
/// identification `ident`. Each fragment carries `before` ahead of its Fragment header; the fragmentable part is
/// `after`, then `packet`'s payload.
pub(crate) fn fragments_behind(
    before: &[Extension],
    after: &[Extension],
    packet: &[u8],
    chunk: usize,
    ident: u32,
) -> Vec<Vec<u8>> {
    let fragmentable = behind(after, packet)[40..].to_vec();
    let first = after.first().map_or(packet[6], |(kind, _)| *kind);
    fragmentable
        .chunks(chunk)
        .enumerate()
        .map(|(i, part)| {
            let offset = i * chunk;
            let more = offset + part.len() < fragmentable.len();
            let mut fragment = vec![0, 0];
            fragment.extend_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
            fragment.extend_from_slice(&ident.to_be_bytes());
            let mut headers = before.to_vec();
            headers.push((FRAGMENT, fragment));
            framed(&packet[..40], &headers, first, part)
        })
        .collect()
}

/// `fixed`, an IPv6 fixed header, then `headers`, then `data`, whose first header is `protocol`. Each Next Header
/// field names what follows it, and the payload length counts all of it.
fn framed(fixed: &[u8], headers: &[Extension], protocol: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = fixed.to_vec();
    let mut named_at = 6;
    for (kind, bytes) in headers {
        packet[named_at] = *kind;
        named_at = packet.len();
        packet.extend_from_slice(bytes);
    }
    packet[named_at] = protocol;
    packet.extend_from_slice(data);
    let payload_len = (packet.len() - 40) as u16;
    packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
    packet
}
