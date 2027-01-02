use super::*;

#[skuld::test]
fn only_a_kernel_without_the_address_family_has_no_ipv6() {
    let cases = [
        (Ok(()), false),
        (Err(libc::EAFNOSUPPORT), true),
        (Err(libc::EMFILE), false),
        (Err(libc::ENOBUFS), false),
    ];
    for (answer, expected) in cases {
        let socket = answer.map_err(io::Error::from_raw_os_error);
        assert_eq!(host_lacks_ipv6_from(socket), expected, "{answer:?}");
    }
}

/// Every macOS kernel has IPv6.
#[skuld::test]
fn this_computer_has_ipv6() {
    assert!(!host_lacks_ipv6());
}
