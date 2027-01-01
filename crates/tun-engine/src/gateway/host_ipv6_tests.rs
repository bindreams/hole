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

/// Why a start to an IPv6 server with no route fails on a computer whose IPv6 is `host`.
fn told(host: HostIpv6) -> RoutingError {
    server_route_or_why(IPV6.parse().unwrap(), Err(GatewayError::NoServerRoute), || host).unwrap_err()
}

#[skuld::test]
fn an_ipv6_server_needs_ipv6_where_it_is_off() {
    let error = told(HostIpv6::Off);
    assert!(
        matches!(error, RoutingError::Ipv6Off(Ipv6Off::ServerNeedsIt)),
        "{error:?}"
    );
}

#[skuld::test]
fn an_ipv6_server_fails_by_the_setting_where_adapters_alone_have_ipv6_off() {
    let error = told(HostIpv6::AdaptersOff {
        disabled_components: 0x10,
    });
    assert!(
        matches!(
            error,
            RoutingError::Ipv6Off(Ipv6Off::OnAdapters {
                disabled_components: 0x10
            })
        ),
        "{error:?}"
    );
}

#[skuld::test]
fn an_ipv6_server_fails_by_the_setting_where_the_missing_ipv6_is_unexplained() {
    let error = told(HostIpv6::Unexplained {
        disabled_components: None,
    });
    assert!(
        matches!(
            error,
            RoutingError::Ipv6Off(Ipv6Off::Unexplained {
                disabled_components: None
            })
        ),
        "{error:?}"
    );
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
    let host = || {
        read.set(true);
        HostIpv6::Off
    };
    let error = server_route_or_why(IPV4.parse().unwrap(), Err(GatewayError::NoServerRoute), host).unwrap_err();
    assert!(
        matches!(error, RoutingError::Gateway(GatewayError::NoServerRoute)),
        "{error:?}"
    );
    for server in [IPV4, IPV6, "::1"] {
        let route = server_route_or_why(server.parse().unwrap(), Ok(on_link()), host).unwrap();
        assert_eq!(route, on_link(), "{server}");
    }
    assert!(!read.get());
}
