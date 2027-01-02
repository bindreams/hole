//! What both WFP filter sets name their layers and match the link's messages with.

use windows::Win32::NetworkManagement::IpHelper::IF_TYPE_SOFTWARE_LOOPBACK;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Networking::WinSock::{NlatBroadcast, NlatMulticast};

use super::{multicast, Destinations, Family, Layer, LinkMessage};

/// What the conditions on a remote address point at. It must outlive the add of their filter.
#[derive(Default)]
pub(crate) struct Masks {
    v4: Vec<FWP_V4_ADDR_AND_MASK>,
    v6: Vec<FWP_V6_ADDR_AND_MASK>,
}

pub(crate) fn layer_guid(layer: Layer) -> windows::core::GUID {
    match layer {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        Layer::PacketV4 => FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        Layer::PacketV6 => FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    }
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
    conditions.extend(remote_in(message.destinations, masks));
    conditions
}

/// Match a remote address in any of `destinations`.
fn remote_in(destinations: Destinations, masks: &mut Masks) -> Vec<FWPM_FILTER_CONDITION0> {
    // Conditions on one field hold when any of them does. Every mask is in place before a condition points at one.
    match destinations {
        Destinations::V4(nets) => {
            masks.v4 = nets
                .iter()
                .map(|net| FWP_V4_ADDR_AND_MASK {
                    addr: net.addr().into(),
                    mask: net.netmask().into(),
                })
                .collect();
            let condition = |mask| {
                let value = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: mask },
                };
                equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, value)
            };
            masks.v4.iter_mut().map(|mask| condition(mask)).collect()
        }
        Destinations::V6(nets) => {
            masks.v6 = nets
                .iter()
                .map(|net| FWP_V6_ADDR_AND_MASK {
                    addr: net.addr().octets(),
                    prefixLength: net.prefix_len(),
                })
                .collect();
            let condition = |mask| {
                let value = FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: mask },
                };
                equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, value)
            };
            masks.v6.iter_mut().map(|mask| condition(mask)).collect()
        }
    }
}

/// Match multicast by the loopback interface, at any layer. It does not carry the WFP loopback flag, and its remote
/// address is the group's. The copy that a computer hears of its own multicast by another adapter has that adapter's type.
pub(crate) fn loopback_multicast(family: Family, masks: &mut Masks) -> Vec<FWPM_FILTER_CONDITION0> {
    let mut conditions = vec![by_the_loopback_interface()];
    conditions.extend(remote_in(multicast(family), masks));
    conditions
}

/// Match a packet to a multicast or broadcast address by the loopback interface.
pub(crate) fn loopback_to_a_group() -> Vec<FWPM_FILTER_CONDITION0> {
    let mut conditions = vec![by_the_loopback_interface()];
    conditions.extend(to_a_group());
    conditions
}

fn by_the_loopback_interface() -> FWPM_FILTER_CONDITION0 {
    let value = FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_CONDITION_VALUE0_0 {
            uint32: IF_TYPE_SOFTWARE_LOOPBACK,
        },
    };
    equal(FWPM_CONDITION_INTERFACE_TYPE, value)
}

/// Match the WFP loopback flag.
pub(crate) fn loopback() -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_ALL_SET,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        },
    }
}

/// Match a packet to a multicast or broadcast address, a network's own broadcast address included.
pub(crate) fn to_a_group() -> [FWPM_FILTER_CONDITION0; 2] {
    [NlatMulticast, NlatBroadcast].map(|kind| equal(FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE, uint8(kind.0 as u8)))
}
