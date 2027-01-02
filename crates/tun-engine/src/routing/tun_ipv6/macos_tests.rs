use super::*;

/// Whoever is told that Hole blocks IPv6 is told to disconnect, which gives a Mac without IPv6 none.
#[skuld::test]
fn a_mac_without_ipv6_has_no_block() {
    let block = block("192.0.2.1".parse().unwrap()).expect("nothing is asked of the system");
    assert!(block.is_none());
}
