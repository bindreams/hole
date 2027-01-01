use super::*;

#[skuld::test]
fn only_a_kernel_without_the_address_family_has_ipv6_off() {
    let off = HostIpv6::Off {
        setting: Ipv6Setting::NoSetting,
    };
    let cases = [
        (Ok(()), HostIpv6::Enabled),
        (Err(libc::EAFNOSUPPORT), off),
        (Err(libc::EMFILE), HostIpv6::Enabled),
        (Err(libc::ENOBUFS), HostIpv6::Enabled),
    ];
    for (answer, expected) in cases {
        let socket = answer.map_err(io::Error::from_raw_os_error);
        assert_eq!(host_ipv6_from(socket), expected, "{answer:?}");
    }
}
