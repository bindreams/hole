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

/// The script finds a bypass in the record by these keys and this name, and a key Hole no longer writes would find none.
#[skuld::test]
fn network_reset_reads_the_records_own_keys() {
    use crate::routing::state::{RouteForm, RouteState, StaleRecord};
    use crate::routing::RouteId;

    let script = include_str!("../../../../scripts/network-reset.py");
    let (_, body) = script
        .split_once("\ndef names_bypass(")
        .expect("scripts/network-reset.py defines names_bypass");
    let (body, _) = body.split_once("\n\n\n").expect("names_bypass ends");

    let server_ip = "203.0.113.7".parse().unwrap();
    let record = RouteState {
        tun_name: "hole-tun".into(),
        server_ip,
        interface_name: "en0".into(),
        original_gateway: None,
        route_form: RouteForm::Via,
        luids: None,
        installed: vec![RouteId::ServerBypass],
        stale: vec![StaleRecord {
            tun_name: "hole-tun".into(),
            server_ip,
            interface_name: "en0".into(),
            original_gateway: None,
            route_form: RouteForm::Via,
            luids: None,
            installed: vec![RouteId::ServerBypass],
        }],
    };
    let written = serde_json::to_value(&record).unwrap();
    for group in [&written, &written["stale"][0]] {
        assert_eq!(group["server_ip"], "203.0.113.7");
        assert_eq!(group["installed"][0], "server-bypass");
    }
    for word in ["server_ip", "installed", "stale", "server-bypass"] {
        assert!(
            body.contains(&format!("\"{word}\"")),
            "names_bypass does not read {word}"
        );
    }
}

/// The script deletes the bypass a record names with the teardown's own command, and a one-address network only when the
/// record names one.
#[cfg(target_os = "macos")]
#[skuld::test]
fn network_reset_deletes_the_bypass_as_the_teardown_does() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use crate::routing::state::{RouteForm, RouteState};
    use crate::routing::{platform_bypass_teardown_command, RouteId};

    const ASK_SCRIPT: &str = "import json, runpy, sys\n\
        script = runpy.run_path(sys.argv[1])\n\
        json.dump(script['macos_bypass_deletes'](json.load(sys.stdin)), sys.stdout)";
    let scripts = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts");

    for server in ["203.0.113.7", "2001:db8::7"] {
        for route_form in [RouteForm::Via, RouteForm::OnLink] {
            let record = RouteState {
                tun_name: "utun7".into(),
                server_ip: server.parse().unwrap(),
                interface_name: "en0".into(),
                original_gateway: None,
                route_form,
                luids: None,
                installed: vec![RouteId::ServerBypass],
                stale: Vec::new(),
            };
            #[allow(clippy::disallowed_methods)] // attended test: the machine's own python3
            let mut python = Command::new("python3")
                .args(["-c", ASK_SCRIPT, &format!("{scripts}/network-reset.py")])
                .env("PYTHONPATH", scripts)
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("HARNESS: this test needs python3");
            let mut stdin = python.stdin.take().expect("piped");
            stdin
                .write_all(&serde_json::to_vec(&record).unwrap())
                .expect("HARNESS: the record");
            drop(stdin);
            let answer = python.wait_with_output().expect("HARNESS: python3's answer");
            assert!(answer.status.success(), "HARNESS: network-reset.py: {}", answer.status);
            let commands: Vec<Vec<String>> = serde_json::from_slice(&answer.stdout).expect("a list of commands");

            let teardown = platform_bypass_teardown_command(record.server_ip, "en0", None, route_form, None)
                .expect("a bypass has a teardown");
            let teardown = crate::routing::routing_tests::argv_of(&teardown.op);
            assert!(commands.contains(&teardown), "{server} {route_form:?}: {commands:?}");
            let deletes_a_network = commands.iter().flatten().any(|arg| arg == "-net");
            assert_eq!(
                deletes_a_network,
                route_form == RouteForm::OnLink,
                "{server}: {commands:?}"
            );
        }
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
