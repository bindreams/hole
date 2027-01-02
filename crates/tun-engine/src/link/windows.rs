//! What both WFP filter sets match the link's messages with. They add the filters themselves.

use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Networking::WinSock::{NlatBroadcast, NlatMulticast};

use super::{Destinations, LinkMessage};

/// What the conditions of [`message`] point at. It must outlive the add of their filter.
#[derive(Default)]
pub(crate) struct Masks {
    v4: Vec<FWP_V4_ADDR_AND_MASK>,
    v6: Vec<FWP_V6_ADDR_AND_MASK>,
}

fn equal(field: windows::core::GUID, value: FWP_CONDITION_VALUE0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

fn uint8(value: u8) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: value },
    }
}

fn uint16(value: u16) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: value },
    }
}

/// Match `message`, at any layer.
pub(crate) fn message(message: &LinkMessage, masks: &mut Masks) -> Vec<FWPM_FILTER_CONDITION0> {
    let mut conditions = vec![
        equal(FWPM_CONDITION_IP_PROTOCOL, uint8(message.protocol)),
        // `fwpmu.h` defines the ICMP type and code conditions as the local and the remote port.
        equal(FWPM_CONDITION_IP_LOCAL_PORT, uint16(message.from)),
        equal(FWPM_CONDITION_IP_REMOTE_PORT, uint16(message.to)),
    ];
    // Conditions on one field hold when any of them does. Every mask is in place before a condition points at one.
    match message.destinations {
        Destinations::V4(nets) => {
            masks.v4 = nets
                .iter()
                .map(|net| FWP_V4_ADDR_AND_MASK {
                    addr: net.addr().into(),
                    mask: net.netmask().into(),
                })
                .collect();
            conditions.extend(masks.v4.iter_mut().map(|mask| {
                let value = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: mask },
                };
                equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, value)
            }));
        }
        Destinations::V6(nets) => {
            masks.v6 = nets
                .iter()
                .map(|net| FWP_V6_ADDR_AND_MASK {
                    addr: net.addr().octets(),
                    prefixLength: net.prefix_len(),
                })
                .collect();
            conditions.extend(masks.v6.iter_mut().map(|mask| {
                let value = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: mask },
                };
                equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, value)
            }));
        }
    }
    conditions
}

/// Match a packet to a multicast or broadcast address, a network's own broadcast address included.
pub(crate) fn to_a_group() -> [FWPM_FILTER_CONDITION0; 2] {
    [NlatMulticast, NlatBroadcast].map(|kind| equal(FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE, uint8(kind.0 as u8)))
}
