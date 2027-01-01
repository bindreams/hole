use std::cell::Cell;
use std::io;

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

/// What a start to an IPv6 server whose lookup answered `lookup` fails by, where the computer lacks IPv6 or not.
fn told(lookup: GatewayError, lacks_ipv6: bool) -> RoutingError {
    server_route_or_why(IPV6.parse().unwrap(), Err(lookup), || lacks_ipv6).unwrap_err()
}

#[skuld::test]
fn an_ipv6_server_without_a_route_needs_ipv6_where_the_computer_has_none() {
    let error = told(GatewayError::NoServerRoute, true);
    assert!(matches!(error, RoutingError::ServerNeedsIpv6), "{error:?}");
}

#[skuld::test]
fn an_ipv6_server_without_a_route_fails_by_that_elsewhere() {
    let error = told(GatewayError::NoServerRoute, false);
    assert!(
        matches!(error, RoutingError::Gateway(GatewayError::NoServerRoute)),
        "{error:?}"
    );
}

/// A lookup that failed did not find that there is no route.
#[skuld::test]
fn a_lookup_that_fails_keeps_its_own_error_where_the_computer_has_no_ipv6() {
    let error = told(
        GatewayError::RouteQueryFailed {
            code: 5,
            source: io::Error::from_raw_os_error(5),
        },
        true,
    );
    assert!(
        matches!(
            error,
            RoutingError::Gateway(GatewayError::RouteQueryFailed { code: 5, .. })
        ),
        "{error:?}"
    );
}

/// The computer's IPv6 says nothing about the route to an IPv4 server, or about one that was found.
#[skuld::test]
fn only_an_ipv6_server_with_no_route_has_the_computers_ipv6_read() {
    let read = Cell::new(false);
    let lacks_ipv6 = || {
        read.set(true);
        true
    };
    let lookup = Err(GatewayError::NoServerRoute);
    let error = server_route_or_why(IPV4.parse().unwrap(), lookup, lacks_ipv6).unwrap_err();
    assert!(
        matches!(error, RoutingError::Gateway(GatewayError::NoServerRoute)),
        "{error:?}"
    );
    for server in [IPV4, IPV6, "::1"] {
        let route = server_route_or_why(server.parse().unwrap(), Ok(on_link()), lacks_ipv6).unwrap();
        assert_eq!(route, on_link(), "{server}");
    }
    assert!(!read.get());
}
