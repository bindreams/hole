use std::path::PathBuf;

use super::*;

#[skuld::test]
fn only_a_no_default_route_answer_is_no_default_route() {
    let cases = [
        (RoutingError::Gateway(GatewayError::NoDefaultRoute), true),
        (
            RoutingError::Gateway(GatewayError::RouteQueryFailed {
                code: 1232,
                source: std::io::Error::other("boom"),
            }),
            false,
        ),
        (
            RoutingError::Gateway(GatewayError::InterfaceNameUnavailable {
                interface_index: 7,
                source: std::io::Error::other("boom"),
            }),
            false,
        ),
        (
            RoutingError::RouteSetup("`netsh` (command 1 of 2) exited with code 1".into()),
            false,
        ),
        (
            RoutingError::StateUnreadable {
                path: PathBuf::from("bridge-routes.json"),
            },
            false,
        ),
    ];
    for (err, want) in cases {
        assert_eq!(err.is_no_default_route(), want, "{err:?}");
    }
}
