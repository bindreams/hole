//! Reading the ICMP packets the engine writes, shared by `icmp_tests.rs` and `driver_icmp_tests.rs`.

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
