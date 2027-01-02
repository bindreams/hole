use super::*;

/// The value of `DisabledComponents` that turns IPv6 off for every adapter, and the one for everything.
const OFF_FOR_ADAPTERS: u32 = 0x10;
const OFF: u32 = 0xff;

/// The cases are those measured with real adapters: see `docs/contributing/architecture/tun-device.md`.
#[skuld::test]
fn ipv6_is_not_to_come_only_where_windows_keeps_it_off() {
    let on = Settings {
        is_bound: true,
        disabled_components: 0,
        other_adapters_have_it: true,
    };
    let cases = [
        ("on", on, true),
        ("taken off this adapter", Settings { is_bound: false, ..on }, false),
        (
            "taken off every other adapter",
            Settings {
                other_adapters_have_it: false,
                ..on
            },
            true,
        ),
        (
            "off for the computer",
            Settings {
                disabled_components: OFF,
                other_adapters_have_it: false,
                ..on
            },
            false,
        ),
        (
            "off for adapters",
            Settings {
                disabled_components: OFF_FOR_ADAPTERS,
                other_adapters_have_it: false,
                ..on
            },
            false,
        ),
        (
            "off for the computer once it has restarted",
            Settings {
                disabled_components: OFF,
                ..on
            },
            true,
        ),
        (
            "off for tunnels alone",
            Settings {
                disabled_components: 0x01,
                other_adapters_have_it: false,
                ..on
            },
            true,
        ),
    ];
    for (case, settings, comes) in cases {
        assert_eq!(settings.promise_ipv6(), comes, "{case}");
    }
}

/// An adapter is bound under its GUID, in either case.
#[skuld::test]
fn an_adapter_is_bound_only_under_its_own_guid() {
    let guid = GUID::from_u128(0x8a3d1e6c_2f47_4b9a_9c1d_5e7f2a3b4c5d);
    let bound = |devices: &[&str]| is_bound_to(guid, &devices.iter().map(ToString::to_string).collect::<Vec<_>>());
    let another = r"\Device\{8A3D1E6C-2F47-4B9A-9C1D-5E7F2A3B4C5E}";

    assert!(bound(&[another, r"\Device\{8A3D1E6C-2F47-4B9A-9C1D-5E7F2A3B4C5D}"]));
    assert!(bound(&[r"\Device\{8a3d1e6c-2f47-4b9a-9c1d-5e7f2a3b4c5d}"]));
    assert!(!bound(&[another]));
    assert!(!bound(&[]));
}
