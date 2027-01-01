use super::*;

/// The test TUN's LUID is no interface's.
#[skuld::test]
fn an_interface_the_ipv6_table_does_not_list_has_no_ipv6() {
    let tun = crate::routing::routing_tests::tun("hole-tun");
    assert!(!is_there(&tun).expect("the table is read"));
}
