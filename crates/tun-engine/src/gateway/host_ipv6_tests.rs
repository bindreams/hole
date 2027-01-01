use std::cell::Cell;

use super::*;
use crate::gateway::{GatewayInfo, NextHop};

const IPV4: &str = "192.0.2.1";
const IPV6: &str = "2001:db8::1";

fn on_link() -> ServerRoute {
    ServerRoute::Stands(GatewayInfo {
        next_hop: NextHop::OnLink,
        interface_name: "en0".into(),
        interface_index: 1,
        #[cfg(target_os = "windows")]
        interface_luid: 1 << 24,
        ipv4_available: true,
        ipv6_available: true,
    })
}

/// Why a start to an IPv6 server with no route fails on a computer with a network adapter, whose IPv6 is `host`.
fn told(host: HostIpv6) -> RoutingError {
    let lookup = Err(GatewayError::NoServerRoute);
    server_route_or_why(IPV6.parse().unwrap(), lookup, || true, || host).unwrap_err()
}

/// Each way for the network adapters to have no IPv6, with the setting that goes with it.
fn without_ipv6() -> [(HostIpv6, Ipv6Setting); 6] {
    use Ipv6Setting::{DisabledComponents, NoSetting};
    let off = |setting| (HostIpv6::Off { setting }, setting);
    [
        off(DisabledComponents(Some(0xFF))),
        off(NoSetting),
        (
            HostIpv6::PendingRestart {
                disabled_components: 0xFF,
            },
            DisabledComponents(Some(0xFF)),
        ),
        (
            HostIpv6::AdaptersOff {
                disabled_components: 0x10,
            },
            DisabledComponents(Some(0x10)),
        ),
        (
            HostIpv6::Unexplained {
                disabled_components: None,
            },
            DisabledComponents(None),
        ),
        (
            HostIpv6::Unexplained {
                disabled_components: Some(0x20),
            },
            DisabledComponents(Some(0x20)),
        ),
    ]
}

/// What a full tunnel needs changed (IPv6 off everywhere) would not reach the server.
#[skuld::test]
fn an_ipv6_server_needs_ipv6_wherever_no_adapter_has_it() {
    for (host, expected) in without_ipv6() {
        match told(host) {
            RoutingError::Ipv6Off(Ipv6Off::ServerNeedsIt { setting }) => assert_eq!(setting, expected, "{host:?}"),
            other => panic!("{host:?}: {other:?}"),
        }
    }
}

/// A computer whose adapters are all off lists no IPv6 either: its person checks the connection, not a setting.
#[skuld::test]
fn an_ipv6_server_without_a_route_fails_by_that_where_no_adapter_is_there() {
    for (host, _) in without_ipv6() {
        let lookup = Err(GatewayError::NoServerRoute);
        let error = server_route_or_why(IPV6.parse().unwrap(), lookup, || false, || host).unwrap_err();
        assert!(
            matches!(error, RoutingError::Gateway(GatewayError::NoServerRoute)),
            "{host:?}: {error:?}"
        );
    }
}

#[skuld::test]
fn an_ipv6_server_without_a_route_fails_by_that_where_ipv6_is_on() {
    let error = told(HostIpv6::Enabled);
    assert!(
        matches!(error, RoutingError::Gateway(GatewayError::NoServerRoute)),
        "{error:?}"
    );
}

/// The computer's IPv6 says nothing about the route to an IPv4 server, or about one that was found.
#[skuld::test]
fn only_an_ipv6_server_with_no_route_has_the_computers_ipv6_read() {
    let read = Cell::new(false);
    let has_adapter = || {
        read.set(true);
        true
    };
    let host = || {
        read.set(true);
        HostIpv6::Off {
            setting: Ipv6Setting::NoSetting,
        }
    };
    let lookup = Err(GatewayError::NoServerRoute);
    let error = server_route_or_why(IPV4.parse().unwrap(), lookup, has_adapter, host).unwrap_err();
    assert!(
        matches!(error, RoutingError::Gateway(GatewayError::NoServerRoute)),
        "{error:?}"
    );
    for server in [IPV4, IPV6, "::1"] {
        let route = server_route_or_why(server.parse().unwrap(), Ok(on_link()), has_adapter, host).unwrap();
        assert_eq!(route, on_link(), "{server}");
    }
    assert!(!read.get());
}
