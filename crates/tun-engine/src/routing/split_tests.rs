use std::net::Ipv6Addr;

use ipnet::IpNet;

use super::*;

fn net(cidr: &str) -> IpNet {
    cidr.parse().expect("a valid CIDR")
}

fn nets(prefixes: impl IntoIterator<Item = SplitPrefix>) -> Vec<IpNet> {
    prefixes.into_iter().map(SplitPrefix::net).collect()
}

#[skuld::test]
fn halves_cover_every_address() {
    let (v6, v4): (Vec<_>, Vec<_>) = HALVES.into_iter().partition(|p| p.is_ipv6());
    assert_eq!(IpNet::aggregate(&nets(v4)), vec![net("0.0.0.0/0")]);
    assert_eq!(IpNet::aggregate(&nets(v6)), vec![net("::/0")]);
}

#[skuld::test]
fn sub_ranges_cover_every_address_but_this_network_and_the_zero_block() {
    let left_out = [net("0.0.0.0/8"), net("::/16")];
    let mut all = nets(SUB_RANGES);
    all.extend(left_out);
    assert_eq!(IpNet::aggregate(&all), vec![net("0.0.0.0/0"), net("::/0")]);
    for prefix in SUB_RANGES {
        for gap in left_out {
            assert!(
                !prefix.net().contains(&gap) && !gap.contains(&prefix.net()),
                "{prefix} overlaps {gap}"
            );
        }
    }
}

#[skuld::test]
fn a_prefix_with_host_bits_is_refused() {
    let refused = SplitPrefix::try_from(net("1.2.3.4/8"));
    assert!(
        matches!(refused, Err(HostBitsSet { net: n }) if n == net("1.2.3.4/8")),
        "{refused:?}"
    );
    let parsed = serde_json::from_str::<SplitPrefix>("\"1.2.3.4/8\"");
    assert!(parsed.is_err(), "{parsed:?}");
}

#[skuld::test]
fn a_split_prefix_round_trips_as_its_cidr_text() {
    let prefix = SplitPrefix::v6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1);
    let text = serde_json::to_string(&prefix).unwrap();
    assert_eq!(text, "\"8000::/1\"");
    assert_eq!(serde_json::from_str::<SplitPrefix>(&text).unwrap(), prefix);
}

/// `scripts/network-reset.py` deletes on macOS what a crashed bridge left there, which may be either table.
#[skuld::test]
fn network_reset_deletes_every_split_prefix_hole_installs() {
    let script = include_str!("../../../../scripts/network-reset.py");
    // Only the macOS tuple: the Windows reset names the halves too.
    let (_, tuple) = script
        .split_once("\nMACOS_SPLIT_PREFIXES = (\n")
        .expect("scripts/network-reset.py defines MACOS_SPLIT_PREFIXES");
    let (tuple, _) = tuple.split_once("\n)\n").expect("MACOS_SPLIT_PREFIXES is closed");
    for prefix in HALVES.into_iter().chain(SUB_RANGES) {
        assert!(
            tuple.contains(&format!("\"{prefix}\"")),
            "MACOS_SPLIT_PREFIXES in scripts/network-reset.py does not hold {prefix}"
        );
    }
}

/// An IPv6 add on a TUN with no IPv6 bound can fail (`DisabledComponents`, or an EDR policy), and the tunnel still serves
/// IPv4 without it.
#[skuld::test]
fn only_an_ipv6_split_on_a_tun_without_ipv6_installs_non_fatally() {
    let cases = [
        ("1.0.0.0/8", true, true),
        ("1.0.0.0/8", false, true),
        ("8000::/1", true, true),
        ("8000::/1", false, false),
    ];
    for (cidr, tun_ipv6_available, fatal) in cases {
        let prefix = SplitPrefix::try_from(net(cidr)).unwrap();
        assert_eq!(
            prefix.install_is_fatal(tun_ipv6_available),
            fatal,
            "{cidr}, TUN IPv6 {tun_ipv6_available}"
        );
    }
}
