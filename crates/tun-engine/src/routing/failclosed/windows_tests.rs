use super::*;
use std::net::IpAddr;

use super::super::clearance_tests::pairs;
use super::keys::{
    appid_filter_guid, APPID_SLOTS, FILTER_GUIDS, LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS, LOCKDOWN_FILTER_GUIDS,
};
use crate::link::LINK_MESSAGES;
use crate::GLOBAL_NET_STATE;

/// The keys that "Lockdown off" deletes in every release from 0.3.0 on, as their sources have them.
const DELETED_BY_EVERY_RELEASE: [u128; 20] = [
    0x216a841b_f264_4047_8881_39f24b4d6dce,
    0x4d9cd0a2_c48f_40cf_8225_89ce3f8a1376,
    0x04216435_0209_4b16_95c4_41f7c26af397,
    0x316261ca_7bd2_4949_a64b_08f6ddd66519,
    0x38bea56b_116b_4df8_8cac_280ef661d248,
    0xf733418b_a1c8_4365_85b5_d5ce8810b144,
    0x4710d661_94cb_4fc7_ab52_f03f75774d3e,
    0x20af67ac_58ec_41e6_a49d_6fd2ed55c184,
    0xfcd09bee_0a6a_7bb7_de78_f59dcf653693,
    0xda582b53_9a85_b667_c519_e80db74ab67e,
    0x2f10387e_8f54_4f82_91ca_44aa862d945e,
    0xd766a20f_050a_4c40_8de3_33bf259b7e34,
    // The slots for programs, IPv4 and IPv6 of each.
    0xf611568d_6af6_4127_8600_2d3239500000,
    0xf611568d_6af6_4127_8600_2d3239500001,
    0xf611568d_6af6_4127_8600_2d3239500100,
    0xf611568d_6af6_4127_8600_2d3239500101,
    0xf611568d_6af6_4127_8600_2d3239500200,
    0xf611568d_6af6_4127_8600_2d3239500201,
    0xf611568d_6af6_4127_8600_2d3239500300,
    0xf611568d_6af6_4127_8600_2d3239500301,
];

/// The keys that releases up to 0.7.2 do not have and so leave behind, all of them permits: packets of
/// multicast over loopback (IPv4, IPv6), connects and packets of each of [`LINK_MESSAGES`], connects of multicast over
/// loopback. A build
/// finds its predecessor's filters by them.
const LEFT_BY_OLDER_RELEASES: [u128; 16] = [
    0x36df8ae8_47f6_4448_9a36_570a8a8fa736,
    0xf39c2d10_5e0b_442e_a349_3002265d14d7,
    0x3fe94af4_26e2_4581_8de6_6c3c242b300c,
    0x33d22aa7_b959_4457_8666_250872d43fa3,
    0x753c16cb_a834_486f_8b31_82db989cedfb,
    0x6f9e5fe1_0d41_4da7_adff_9926f9a18ca5,
    0x845614c2_501a_4ef8_9e18_f0b2a30ea984,
    0xdf489308_5d6a_4e24_8384_84d095b26b1c,
    0x82ada48a_12a2_4424_8f33_4e55f177a051,
    0x4a4ca059_564e_4dda_a4b9_fbd3bd5a6998,
    0x4789d958_2280_45df_b7fe_5147ce77c545,
    0x85502f56_a845_4c71_abab_240a9a3ce360,
    0xb847074d_6e3a_4a5f_a44f_4f73388f2603,
    0xed39c887_3512_479f_8402_ff9f9dc39d5f,
    0x05384119_6e03_48ce_b14d_ec5c16ab7cf0,
    0xe811a9de_a95e_4642_bf13_2566b070d773,
];

fn guids(keys: &[Key]) -> Vec<GUID> {
    keys.iter().map(|key| key.guid()).collect()
}
fn swept_lockdown_guids() -> Vec<GUID> {
    guids(&lockdown_keys())
}
fn swept_transient_guids() -> Vec<GUID> {
    guids(&transient_keys())
}

/// What a sweep of both covers deletes.
fn swept_keys() -> Vec<SweptKey> {
    lockdown_keys()
        .into_iter()
        .chain(transient_keys())
        .map(SweptKey::from)
        .collect()
}

fn v4() -> IpAddr {
    "203.0.113.7".parse().unwrap()
}
fn v6() -> IpAddr {
    "2001:db8::1".parse().unwrap()
}
fn resolver_v4() -> IpAddr {
    "198.51.100.5".parse().unwrap()
}
fn resolver_v6() -> IpAddr {
    "2001:db8::abcd".parse().unwrap()
}

#[skuld::test]
fn spec_blocks_egress_only_on_both_v4_and_v6_layers() {
    // The block-all is an egress kill switch: CONNECT only. Blocking RECV_ACCEPT
    // would make it an inbound firewall (out of scope, and inconsistent with the
    // macOS `set skip on lo0` egress-only model).
    let s = build_cover_spec(v4(), None);
    assert!(s
        .filters
        .iter()
        .any(|f| f.layer == Layer::ConnectV4 && f.action == Action::Block));
    assert!(s
        .filters
        .iter()
        .any(|f| f.layer == Layer::ConnectV6 && f.action == Action::Block));
    assert!(
        !s.filters
            .iter()
            .any(|f| matches!(f.layer, Layer::RecvAcceptV4 | Layer::RecvAcceptV6) && f.action == Action::Block),
        "block-all must stay CONNECT-only (egress kill switch, not an inbound firewall)"
    );
}

#[skuld::test]
fn spec_permits_loopback_on_all_four_ale_layers() {
    // A loopback connect is authorized at CONNECT *and* RECV_ACCEPT (the inbound
    // accept side); a permit on CONNECT alone is denied at accept. Hole's data
    // plane runs app->hole-tun->loopback SOCKS5->ss-service, so the cover must
    // permit loopback on both ALE directions, V4 and V6. The deterministic
    // matcher is the address range (LoopbackNet) on ALL FOUR layers; the
    // IS_LOOPBACK flag isn't reliably set on CI's elevated lane.
    let s = build_cover_spec(v4(), None);
    for layer in [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::RecvAcceptV4,
        Layer::RecvAcceptV6,
    ] {
        assert!(
            s.filters.iter().any(|f| f.layer == layer
                && f.action == Action::Permit
                && matches!(f.condition, Condition::LoopbackNet(_))),
            "address-range loopback permit missing on {layer:?}"
        );
    }
}

#[skuld::test]
fn spec_permits_v4_server_on_v4_layer_only() {
    let s = build_cover_spec(v4(), None);
    let server_permits: Vec<_> = s
        .filters
        .iter()
        .filter(|f| f.action == Action::Permit && matches!(f.condition, Condition::RemoteIp(_)))
        .collect();
    assert_eq!(server_permits.len(), 1);
    assert_eq!(server_permits[0].layer, Layer::ConnectV4);
    assert!(matches!(server_permits[0].condition, Condition::RemoteIp(ip) if ip == v4()));
}

#[skuld::test]
fn spec_permits_v6_server_on_v6_layer_only() {
    let s = build_cover_spec(v6(), None);
    let server_permits: Vec<_> = s
        .filters
        .iter()
        .filter(|f| f.action == Action::Permit && matches!(f.condition, Condition::RemoteIp(_)))
        .collect();
    assert_eq!(server_permits.len(), 1);
    assert_eq!(server_permits[0].layer, Layer::ConnectV6);
}

// Arbitration within our single sublayer is pure weight (hardness is a
// cross-sublayer question): the permits must outweigh block-all, else block-all
// wins and the cover blocks everything. A compile-time invariant, not a runtime
// check.
const _: () = assert!(PERMIT_WEIGHT > BLOCK_WEIGHT);

#[skuld::test]
fn permit_filters_outweigh_block() {
    let s = build_cover_spec(v4(), None);
    for f in &s.filters {
        match f.action {
            Action::Permit => assert_eq!(f.weight, PERMIT_WEIGHT),
            Action::Block => assert_eq!(f.weight, BLOCK_WEIGHT),
        }
    }
}

#[skuld::test]
fn spec_uses_the_fixed_hole_guids() {
    let s = build_cover_spec(v4(), None);
    assert_eq!(s.provider, PROVIDER_GUID);
    assert_eq!(s.sublayer, SUBLAYER_GUID);
}

// Boot-time lifetime ==================================================================================================

#[skuld::test]
fn transient_spec_is_never_boottime() {
    // The transient cover (bounded-window RAII guard held only while the
    // bridge process is already running) has no boot window to cover, so
    // none of its filters may be `Boottime`: only the standing lockdown's
    // block-all floor gets a twin.
    let s = build_cover_spec(v4(), Some(resolver_v4()));
    for f in &s.filters {
        assert_eq!(
            f.lifetime,
            FilterLifetime::PERSISTENT,
            "transient cover filter {:?} must be Persistent, never Boottime",
            f.guid
        );
    }
}

#[skuld::test]
fn a_lifetime_hands_out_its_wfp_flag_and_its_key_class_from_one_value() {
    // The coupling, at its two ends. `filter_flags` is the crate's only producer of the `FWPM_FILTER0::flags` bits and
    // `key_lifetime` is what a sweep records; both read the same private `KeyLifetime`, so a filter installed boot-time
    // cannot have its key swept as persistent.
    assert_eq!(
        FilterLifetime::PERSISTENT.filter_flags().0,
        FWPM_FILTER_FLAG_PERSISTENT.0
    );
    assert_eq!(FilterLifetime::PERSISTENT.key_lifetime(), KeyLifetime::Persistent);
    assert_eq!(
        FilterLifetime::BOOT_TIME.filter_flags().0,
        FWPM_FILTER_FLAG_BOOTTIME.0 | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0
    );
    assert_eq!(FilterLifetime::BOOT_TIME.key_lifetime(), KeyLifetime::BootTime);
}

#[skuld::test]
fn only_the_boot_time_lifetime_clears_its_action_right() {
    // The boot→BFE window carries the block and NO permit of ours — not
    // loopback, not the TUN, not the server, not an App-ID — so a hard block
    // there cannot be overridden by anything, including whatever the host
    // needs to finish booting (PXE, iSCSI root, a network-key volume unlock).
    // `CLEAR_ACTION_RIGHT` makes the twin's action SOFT so a higher-weight
    // permit in another sublayer can win. Fort Firewall's boot-time blocks do
    // this; Mullvad's do not.
    //
    // The PERSISTENT half must NOT gain it. That half ships with our own
    // permits beside it and is the kill switch proper: soft there would let a
    // third-party sublayer's permit override the block a user asked for.
    assert_ne!(
        FilterLifetime::BOOT_TIME.filter_flags().0 & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
        0,
        "a boot-time twin must be overridable — nothing else covers that window and nothing \
         lifts the block until BFE starts"
    );
    assert_eq!(
        FilterLifetime::PERSISTENT.filter_flags().0 & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
        0,
        "the persistent half is the kill switch and stays HARD"
    );
    // The two lifetime flags stay mutually exclusive on one object whatever
    // else rides along (WFP's own FWPM_FILTER0 docs).
    for lifetime in [FilterLifetime::PERSISTENT, FilterLifetime::BOOT_TIME] {
        let bits = lifetime.filter_flags().0;
        assert_ne!(
            bits & FWPM_FILTER_FLAG_PERSISTENT.0 != 0,
            bits & FWPM_FILTER_FLAG_BOOTTIME.0 != 0,
            "{lifetime:?} must carry exactly one of the two lifetime flags"
        );
    }
}

// That `add_filter` really carries a spec's lifetime through to the live WFP
// object (not a block-all hardcoded to PERSISTENT regardless of
// its spec) is proven against the real firewall by
// `boottime_privileged_tests`, which adds a `Boottime` spec through THIS
// `add_filter` and reads `FWPM_FILTER_FLAG_BOOTTIME` (and not PERSISTENT) back
// off the filter WFP stored. Nothing here can prove that: the mapping is
// FFI-side, and a source-text guard over `windows.rs` asserts the shape of the
// code rather than its effect.

// resolver permit =====================================================================================================

#[skuld::test]
fn spec_permits_resolver_ip_on_its_own_family_layer_when_given() {
    let s = build_cover_spec(v4(), Some(resolver_v4()));
    let resolver_permits: Vec<_> = s
        .filters
        .iter()
        .filter(|f| {
            f.action == Action::Permit
                && matches!(f.condition, Condition::RemoteIpPortTcp(ip, _) if ip == resolver_v4())
        })
        .collect();
    assert_eq!(resolver_permits.len(), 1, "exactly one resolver permit");
    assert_eq!(resolver_permits[0].layer, Layer::ConnectV4);
}

#[skuld::test]
fn spec_permits_v6_resolver_on_v6_layer_only() {
    let s = build_cover_spec(v4(), Some(resolver_v6()));
    let resolver_permits: Vec<_> = s
        .filters
        .iter()
        .filter(|f| {
            f.action == Action::Permit
                && matches!(f.condition, Condition::RemoteIpPortTcp(ip, _) if ip == resolver_v6())
        })
        .collect();
    assert_eq!(resolver_permits.len(), 1);
    assert_eq!(resolver_permits[0].layer, Layer::ConnectV6);
}

#[skuld::test]
fn spec_omits_resolver_permit_when_none() {
    // Negative direction: no resolver_ip means no RemoteIpPortTcp permit
    // exists at all — proves the widening is opt-in, never automatic.
    let s = build_cover_spec(v4(), None);
    let resolver_permits: Vec<_> = s
        .filters
        .iter()
        .filter(|f| f.action == Action::Permit && matches!(f.condition, Condition::RemoteIpPortTcp(..)))
        .collect();
    assert_eq!(resolver_permits.len(), 0, "no resolver permit when resolver_ip is None");
}

#[skuld::test]
fn spec_resolver_permit_is_scoped_to_tcp_443_not_unrestricted() {
    // NOT the server permit's unrestricted shape: doh_url_for_ip
    // (crates/bridge/src/dns/ech.rs) never constructs a URL with a port
    // other than RESOLVER_PERMIT_PORT, so this is the one value the fetch
    // can need.
    let s = build_cover_spec(v4(), Some(resolver_v4()));
    let resolver_permit = s
        .filters
        .iter()
        .find(|f| matches!(f.condition, Condition::RemoteIpPortTcp(ip, _) if ip == resolver_v4()))
        .expect("resolver permit must exist");
    assert!(
        matches!(
            resolver_permit.condition,
            Condition::RemoteIpPortTcp(_, RESOLVER_PERMIT_PORT)
        ),
        "resolver permit must be scoped to RESOLVER_PERMIT_PORT, not unrestricted like the server permit: {:?}",
        resolver_permit.condition
    );
}

#[skuld::test]
fn resolver_permit_weight_outweighs_block() {
    let s = build_cover_spec(v4(), Some(resolver_v4()));
    for f in s
        .filters
        .iter()
        .filter(|f| matches!(f.condition, Condition::RemoteIpPortTcp(ip, _) if ip == resolver_v4()))
    {
        assert_eq!(f.weight, PERMIT_WEIGHT);
    }
}

#[skuld::test]
fn resolver_permit_guids_are_distinct_and_swept() {
    // Every filter a cover installs must be deletable by recovery (else a
    // crash leaks an unswept permit across restarts), and every GUID in one
    // spec must be unique (else the second FwpmFilterAdd0 silently clobbers
    // the first).
    let transient_swept: std::collections::HashSet<GUID> = swept_transient_guids().into_iter().collect();
    for resolver in [resolver_v4(), resolver_v6()] {
        let s = build_cover_spec(v4(), Some(resolver));
        for f in &s.filters {
            assert!(
                transient_swept.contains(&f.guid),
                "{:?} must be in the transient sweep set",
                f.guid
            );
        }
        let unique: std::collections::HashSet<GUID> = s.filters.iter().map(|f| f.guid).collect();
        assert_eq!(
            unique.len(),
            s.filters.len(),
            "every filter GUID in the spec must be distinct"
        );
    }
}

#[skuld::test]
fn resolver_permit_guid_matches_its_own_ip_family() {
    // The GUID a resolver permit uses is family-specific (`FILTER_GUIDS[10]`
    // for V4, `[11]` for V6, per `build_cover_spec`) — checked directly
    // here, not just inferred from set-membership/distinctness (which BOTH
    // families exercised in `resolver_permit_guids_are_distinct_and_swept`
    // would still pass under a swapped V4/V6 match arm, since both GUIDs are
    // in the swept set and distinct from each other either way).
    let v4_filter = build_cover_spec(v4(), Some(resolver_v4()))
        .filters
        .into_iter()
        .find(|f| matches!(f.condition, Condition::RemoteIpPortTcp(ip, _) if ip == resolver_v4()))
        .expect("a V4 resolver permit filter");
    assert_eq!(v4_filter.guid, FILTER_GUIDS[10]);

    let v6_filter = build_cover_spec(v4(), Some(resolver_v6()))
        .filters
        .into_iter()
        .find(|f| matches!(f.condition, Condition::RemoteIpPortTcp(ip, _) if ip == resolver_v6()))
        .expect("a V6 resolver permit filter");
    assert_eq!(v6_filter.guid, FILTER_GUIDS[11]);
}

// build_lockdown_spec =================================================================================================

fn luid() -> u64 {
    0x0000_0006_0000_0000 // a representative NET_LUID value
}

/// This program, and one beside it that is not there.
fn programs() -> ProgramIds {
    let this = std::env::current_exe().unwrap();
    let other = this.with_file_name("not-there.exe");
    ProgramIds::of(&OwnPrograms::of_files(vec![this, other])).expect("two programs")
}

fn program_permits(spec: &CoverSpec) -> Vec<(GUID, Layer, ProgramIds)> {
    let filters = spec.filters.iter();
    filters
        .filter_map(|f| match &f.condition {
            Condition::Programs(programs) => Some((f.guid, f.layer, programs.clone())),
            _ => None,
        })
        .collect()
}

/// A filter that names no program would let every one out.
#[skuld::test]
fn a_cover_for_no_programs_has_no_program_permit() {
    let spec = build_lockdown_spec(v4(), luid(), None);
    assert_eq!(program_permits(&spec), []);
    for slot in (0..3).flat_map(|slot| [appid_filter_guid(slot, false), appid_filter_guid(slot, true)]) {
        assert!(spec.filters.iter().all(|f| f.guid != slot), "{slot:?}");
        assert!(
            guids(&spec.pre_delete).contains(&slot),
            "{slot:?} of the cover before it stays"
        );
    }
}

#[skuld::test]
fn lockdown_spec_permits_loopback_tun_appids_and_server_then_blocks() {
    let s = build_lockdown_spec(v4(), luid(), Some(&programs()));
    // loopback on all four ALE layers (CONNECT + RECV_ACCEPT) by the deterministic
    // address-range matcher — see spec_permits_loopback_on_all_four_ale_layers for
    // why the accept side matters and why the flag is unreliable.
    for layer in [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::RecvAcceptV4,
        Layer::RecvAcceptV6,
    ] {
        assert!(
            s.filters.iter().any(|f| f.layer == layer
                && f.action == Action::Permit
                && matches!(f.condition, Condition::LoopbackNet(_))),
            "address-range loopback permit missing on {layer:?}"
        );
    }
    // local-interface (TUN LUID) permit on both layers
    let tun = s
        .filters
        .iter()
        .filter(|f| f.action == Action::Permit && matches!(f.condition, Condition::LocalInterface(l) if l == luid()))
        .count();
    assert_eq!(tun, 2, "TUN LUID permit on V4 and V6");
    assert_eq!(
        program_permits(&s),
        [
            (appid_filter_guid(0, false), Layer::ConnectV4, programs()),
            (appid_filter_guid(0, true), Layer::ConnectV6, programs()),
        ],
        "one permit for all programs on V4 and on V6"
    );
    // server permit, on the v4 layer only
    let server: Vec<_> = s
        .filters
        .iter()
        .filter(|f| f.action == Action::Permit && matches!(f.condition, Condition::RemoteIp(_)))
        .collect();
    assert_eq!(server.len(), 1);
    assert_eq!(server[0].layer, Layer::ConnectV4);
    // block-all on both CONNECT layers; never on RECV_ACCEPT (egress-only kill switch)
    assert!(s
        .filters
        .iter()
        .any(|f| f.layer == Layer::ConnectV4 && f.action == Action::Block));
    assert!(s
        .filters
        .iter()
        .any(|f| f.layer == Layer::ConnectV6 && f.action == Action::Block));
    assert!(
        !s.filters
            .iter()
            .any(|f| matches!(f.layer, Layer::RecvAcceptV4 | Layer::RecvAcceptV6) && f.action == Action::Block),
        "lockdown block-all must stay CONNECT-only (egress kill switch)"
    );
}

#[skuld::test]
fn lockdown_spec_lets_loopback_and_the_messages_of_the_link_out_and_no_other_multicast() {
    use Action::{Block, Permit};
    use Layer::{ConnectV4, ConnectV6, PacketV4, PacketV6};
    let messages: Vec<(u8, u16)> = LINK_MESSAGES.iter().map(|m| (m.protocol, m.from)).collect();
    assert_eq!(
        messages,
        [(58, 133), (58, 135), (58, 136), (58, 143), (17, 546), (17, 68)]
    );
    let link = |index: usize| Condition::Link(LINK_MESSAGES[index]);

    for server in [v4(), v6()] {
        let spec = build_lockdown_spec(server, luid(), Some(&programs()));
        let held: Vec<_> = LEFT_BY_OLDER_RELEASES
            .into_iter()
            .chain([
                0xf611568d_6af6_4127_8600_2d3239500300,
                0xf611568d_6af6_4127_8600_2d3239500301,
            ])
            .map(|key| {
                let mut with_key = spec.filters.iter().filter(|f| f.guid.to_u128() == key);
                let f = with_key.next().unwrap_or_else(|| panic!("key {key:x} names no filter"));
                assert!(with_key.next().is_none(), "key {key:x} names two filters");
                (f.layer, f.action, f.condition.clone())
            })
            .collect();
        assert_eq!(
            held,
            [
                (PacketV4, Permit, Condition::LoopbackGroup(Stage::Packet, Family::V4)),
                (PacketV6, Permit, Condition::LoopbackGroup(Stage::Packet, Family::V6)),
                (ConnectV6, Permit, link(0)),
                (PacketV6, Permit, link(0)),
                (ConnectV6, Permit, link(1)),
                (PacketV6, Permit, link(1)),
                (ConnectV6, Permit, link(2)),
                (PacketV6, Permit, link(2)),
                (ConnectV6, Permit, link(3)),
                (PacketV6, Permit, link(3)),
                (ConnectV6, Permit, link(4)),
                (PacketV6, Permit, link(4)),
                (ConnectV4, Permit, link(5)),
                (PacketV4, Permit, link(5)),
                (ConnectV4, Permit, Condition::LoopbackGroup(Stage::Connect, Family::V4)),
                (ConnectV6, Permit, Condition::LoopbackGroup(Stage::Connect, Family::V6)),
                (PacketV4, Block, Condition::Group),
                (PacketV6, Block, Condition::Group),
            ]
        );
    }
}

#[skuld::test]
fn every_persistent_block_of_the_lockdown_cover_has_a_key_that_every_release_deletes() {
    // A block under any other key would stay, in force at every boot, once an older release is installed over this one.
    for server in [v4(), v6()] {
        let stranded: Vec<(GUID, Layer)> = build_lockdown_spec(server, luid(), Some(&programs()))
            .filters
            .iter()
            .filter(|f| f.action == Action::Block && f.lifetime == FilterLifetime::PERSISTENT)
            .filter(|f| !DELETED_BY_EVERY_RELEASE.contains(&f.guid.to_u128()))
            .map(|f| (f.guid, f.layer))
            .collect();
        assert_eq!(stranded, [], "blocks that an older release leaves in force");
    }
}

#[skuld::test]
fn lockdown_spec_permits_outweigh_block() {
    // Weight-only arbitration in one sublayer (see the const assert above).
    let s = build_lockdown_spec(v6(), luid(), Some(&programs()));
    for f in &s.filters {
        match f.action {
            Action::Permit => assert_eq!(f.weight, PERMIT_WEIGHT),
            Action::Block => assert_eq!(f.weight, BLOCK_WEIGHT),
        }
    }
}

#[skuld::test]
fn lockdown_spec_uses_distinct_guids_from_transient_cover() {
    let lock = build_lockdown_spec(v4(), luid(), Some(&programs()));
    let cover = build_cover_spec(v4(), Some(resolver_v4()));
    let lock_guids: std::collections::HashSet<_> = lock.filters.iter().map(|f| f.guid).collect();
    let cover_guids: std::collections::HashSet<_> = cover.filters.iter().map(|f| f.guid).collect();
    assert!(
        lock_guids.is_disjoint(&cover_guids),
        "lockdown and transient covers must use disjoint filter GUIDs so recovery sweeps both unconditionally"
    );
    // shared provider + sublayer (one Hole sublayer)
    assert_eq!(lock.provider, PROVIDER_GUID);
    assert_eq!(lock.sublayer, SUBLAYER_GUID);
}

#[skuld::test]
fn lockdown_spec_v6_server_lands_on_v6_layer() {
    let s = build_lockdown_spec(v6(), luid(), Some(&programs()));
    let server: Vec<_> = s
        .filters
        .iter()
        .filter(|f| f.action == Action::Permit && matches!(f.condition, Condition::RemoteIp(_)))
        .collect();
    assert_eq!(server.len(), 1);
    assert_eq!(server[0].layer, Layer::ConnectV6);
}

#[skuld::test]
fn lockdown_spec_blockall_has_boottime_twins() {
    // The block-all floor must be enforced from boot, before BFE starts
    // re-adding the Persistent pair — so each of ConnectV4/ConnectV6 needs
    // both a Persistent AND a Boottime block, the latter keyed on the fixed
    // LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS pair (see kill-switch-windows.md,
    // "The boot window").
    let s = build_lockdown_spec(v4(), luid(), Some(&programs()));
    let blocks: Vec<_> = s.filters.iter().filter(|f| f.action == Action::Block).collect();

    for (layer, boottime_guid) in [
        (Layer::ConnectV4, LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[0]),
        (Layer::ConnectV6, LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[1]),
    ] {
        assert!(
            blocks
                .iter()
                .any(|f| f.layer == layer && f.lifetime == FilterLifetime::PERSISTENT),
            "expected a Persistent block on {layer:?}"
        );
        let boottime = blocks
            .iter()
            .find(|f| f.layer == layer && f.lifetime == FilterLifetime::BOOT_TIME)
            .unwrap_or_else(|| panic!("expected a Boottime block on {layer:?}"));
        assert_eq!(boottime.guid, boottime_guid);
    }
}

#[skuld::test]
fn every_lockdown_filter_is_swept_under_the_lifetime_it_is_installed_with() {
    // A filter added `FWPM_FILTER_FLAG_BOOTTIME` whose key is swept as `Persistent` makes `release_all` report a proof of
    // removal it never observed, and the MSI deletes `hole.exe` on the strength of it.
    let spec = build_lockdown_spec(v4(), luid(), Some(&programs()));
    let swept: std::collections::HashMap<GUID, FilterLifetime> = lockdown_keys()
        .into_iter()
        .map(|key| (key.guid(), key.lifetime()))
        .collect();
    for f in &spec.filters {
        let sweep_lifetime = swept
            .get(&f.guid)
            .unwrap_or_else(|| panic!("lockdown filter {:?} is installed but never swept", f.guid));
        assert_eq!(
            *sweep_lifetime, f.lifetime,
            "filter {:?} is installed {:?} but its key is swept as {:?}",
            f.guid, f.lifetime, sweep_lifetime
        );
    }
}

#[skuld::test]
fn every_transient_filter_is_swept_under_the_lifetime_it_is_installed_with() {
    // Same invariant for the transient cover. It has no boot-time half today,
    // which is exactly why it needs the guard: nothing else would notice one
    // arriving on only one of the two lists.
    let spec = build_cover_spec(v4(), Some(resolver_v4()));
    let swept: std::collections::HashMap<GUID, FilterLifetime> = transient_keys()
        .into_iter()
        .map(|key| (key.guid(), key.lifetime()))
        .collect();
    for f in &spec.filters {
        let sweep_lifetime = swept
            .get(&f.guid)
            .unwrap_or_else(|| panic!("transient filter {:?} is installed but never swept", f.guid));
        assert_eq!(
            *sweep_lifetime, f.lifetime,
            "filter {:?} is installed {:?} but its key is swept as {:?}",
            f.guid, f.lifetime, sweep_lifetime
        );
    }
}

#[skuld::test]
fn lockdown_spec_permits_are_never_boottime() {
    // Only the block-all floor gets a boot-time twin (TUN-LUID/server-IP permits carry
    // runtime-discovered values that would be stale pre-BFE, and a boot-time loopback/App-ID
    // permit has no hand-off to its persistent counterpart). See kill-switch-windows.md,
    // "The boot window".
    let s = build_lockdown_spec(v4(), luid(), Some(&programs()));
    for f in s.filters.iter().filter(|f| f.action == Action::Permit) {
        assert_eq!(
            f.lifetime,
            FilterLifetime::PERSISTENT,
            "lockdown permit {:?} on {:?} must be Persistent, never Boottime",
            f.guid,
            f.layer
        );
    }
}

// lockdown sweep / Adopt GUID sets ====================================================================================

#[skuld::test]
fn all_swept_guids_cover_both_covers() {
    // The lockdown sweep must iterate every fixed lockdown GUID plus the
    // App-ID GUIDs so an intent-OFF leftover is fully cleaned.
    let swept = swept_lockdown_guids();
    for g in LOCKDOWN_FILTER_GUIDS {
        assert!(swept.contains(&g), "lockdown GUID {g:?} must be swept");
    }
    for g in LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS {
        assert!(swept.contains(&g), "boot-time block-all GUID {g:?} must be swept");
    }
    for g in LEFT_BY_OLDER_RELEASES.map(GUID::from_u128) {
        assert!(swept.contains(&g), "permit {g:?} must be swept");
    }
    for i in 0..APPID_SLOTS {
        assert!(swept.contains(&appid_filter_guid(i, false)));
        assert!(swept.contains(&appid_filter_guid(i, true)));
    }
}

#[skuld::test]
fn all_swept_guids_are_mutually_distinct() {
    // Every transient + lockdown + App-ID-derived GUID must be pairwise
    // distinct: two filters sharing a key means the second add
    // silently clobbers the first (FwpmFilterAdd0 keys on filterKey). GUID
    // derives Hash + Eq, so collect directly (no to_u128 — it doesn't exist).
    let mut all: Vec<GUID> = swept_transient_guids(); // fixed transient GUIDs
    all.extend(swept_lockdown_guids());
    // The boot-time probe's GUID belongs in the same set. Its disjointness from
    // every cover GUID is what keeps the probe a probe: a collision would make
    // it install a real cover filter under a cover key — a boot-time PERMIT
    // sitting where a swept object is expected — and its documented "no sweep
    // can reach it" would be false in the worst possible direction.
    all.push(crate::routing::failclosed::boottime_privileged_tests::PROBE_GUID);
    // The provider sweep's probes are strangers by construction, so they must be disjoint from every list too: a
    // collision would make the sweep's own test delete a real cover key by hand.
    all.extend(crate::routing::failclosed::provider_sweep_privileged_tests::PROBE_GUIDS);
    let unique: std::collections::HashSet<GUID> = all.iter().copied().collect();
    assert_eq!(
        unique.len(),
        all.len(),
        "every filter GUID (transient + lockdown + App-ID + the boot-time probe) must be distinct"
    );
}

#[skuld::test]
fn both_specs_permit_loopback_recv_accept_by_address_range() {
    // The accept-side permits must land on the RECV_ACCEPT layers (not a second
    // CONNECT permit) AND match by the deterministic address range, not the
    // IS_LOOPBACK flag: on CI's elevated lane the flag doesn't match at
    // RECV_ACCEPT, so a flag-only permit leaves the loopback accept dropped. At
    // RECV_ACCEPT IP_REMOTE_ADDRESS is the peer (127.0.0.1 for a loopback accept),
    // so the 127.0.0.0/8 or ::1/128 range matches. The matching family per layer:
    // V4 range on RecvAcceptV4, V6 range on RecvAcceptV6.
    for s in [
        build_cover_spec(v4(), None),
        build_lockdown_spec(v4(), luid(), Some(&programs())),
    ] {
        assert!(
            s.filters.iter().any(|f| f.layer == Layer::RecvAcceptV4
                && f.action == Action::Permit
                && f.weight == PERMIT_WEIGHT
                && f.condition == Condition::LoopbackNet(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))),
            "address-range loopback permit (127.0.0.0/8) missing on RECV_ACCEPT V4"
        );
        assert!(
            s.filters.iter().any(|f| f.layer == Layer::RecvAcceptV6
                && f.action == Action::Permit
                && f.weight == PERMIT_WEIGHT
                && f.condition == Condition::LoopbackNet(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))),
            "address-range loopback permit (::1/128) missing on RECV_ACCEPT V6"
        );
    }
}

#[skuld::test]
fn loopback_recv_accept_permits_are_in_both_sweep_floors() {
    // The accept-side loopback permits are part of the fail-closed FLOOR: the
    // transient sweep (delete_all iterates FILTER_GUIDS) and the lockdown sweep
    // (swept_lockdown_guids) must both delete them, but Adopt must keep them.
    // The transient cover wires its RECV_ACCEPT loopback GUIDs from FILTER_GUIDS,
    // so iterating the array sweeps them; assert they actually appear in the spec.
    let cover = build_cover_spec(v4(), None);
    let cover_guids: std::collections::HashSet<GUID> = cover.filters.iter().map(|f| f.guid).collect();
    assert!(
        cover_guids.contains(&FILTER_GUIDS[6]),
        "transient RECV_ACCEPT V4 in spec"
    );
    assert!(
        cover_guids.contains(&FILTER_GUIDS[7]),
        "transient RECV_ACCEPT V6 in spec"
    );

    let swept = swept_lockdown_guids();
    assert!(
        swept.contains(&LOCKDOWN_FILTER_GUIDS[8]),
        "lockdown RECV_ACCEPT V4 swept"
    );
    assert!(
        swept.contains(&LOCKDOWN_FILTER_GUIDS[9]),
        "lockdown RECV_ACCEPT V6 swept"
    );
}

#[skuld::test]
fn every_emitted_filter_guid_is_in_its_sweep_set() {
    // Structural fail-closed invariant: any filter a cover installs must be
    // deletable by recovery, else a crash leaks an unswept block across restarts.
    // Transient -> delete_all iterates swept_transient_guids (the fixed GUIDs);
    // lockdown -> swept_lockdown_guids. The transient side ALSO carries a
    // resolver permit here so the new GUIDs' sweep membership is exercised.
    let transient_swept: std::collections::HashSet<GUID> = swept_transient_guids().into_iter().collect();
    for ip in [v4(), v6()] {
        let cover = build_cover_spec(ip, Some(resolver_v4()));
        for f in &cover.filters {
            assert!(
                transient_swept.contains(&f.guid),
                "transient filter {:?} ({:?}) is not in swept_transient_guids",
                f.guid,
                f.layer
            );
        }
        let swept: std::collections::HashSet<GUID> = swept_lockdown_guids().into_iter().collect();
        let lock = build_lockdown_spec(ip, luid(), Some(&programs()));
        for f in &lock.filters {
            assert!(
                swept.contains(&f.guid),
                "lockdown filter {:?} ({:?}) is not in swept_lockdown_guids",
                f.guid,
                f.layer
            );
        }
    }
}

// address-range loopback permits at CONNECT ===========================================================================

#[skuld::test]
fn both_specs_permit_loopback_by_address_range_at_connect() {
    // The IS_LOOPBACK flag is not reliably set at ALE_AUTH_CONNECT in CI's
    // elevated lane, so the flag permit alone leaves loopback connects denied by
    // block-all. An address-range permit keyed on the connect's DESTINATION
    // matches deterministically: 127.0.0.0/8 on CONNECT V4, ::1/128 on CONNECT V6.
    for s in [
        build_cover_spec(v4(), None),
        build_lockdown_spec(v4(), luid(), Some(&programs())),
    ] {
        let v4_net = s.filters.iter().any(|f| {
            f.layer == Layer::ConnectV4
                && f.action == Action::Permit
                && f.weight == PERMIT_WEIGHT
                && f.condition == Condition::LoopbackNet(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        });
        assert!(
            v4_net,
            "address-range loopback permit (127.0.0.0/8) missing on CONNECT V4"
        );
        let v6_net = s.filters.iter().any(|f| {
            f.layer == Layer::ConnectV6
                && f.action == Action::Permit
                && f.weight == PERMIT_WEIGHT
                && f.condition == Condition::LoopbackNet(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        });
        assert!(v6_net, "address-range loopback permit (::1/128) missing on CONNECT V6");
    }
}

#[skuld::test]
fn flag_loopback_permits_are_kept_only_on_connect() {
    // At CONNECT the flag permits stay as harmless belt-and-suspenders alongside
    // the address-range ones (don't churn them). At RECV_ACCEPT the flag is
    // dropped in favor of the deterministic address-range permit, because the
    // flag doesn't match there on CI's elevated lane.
    let s = build_cover_spec(v4(), None);
    let flag_permits: Vec<_> = s
        .filters
        .iter()
        .filter(|f| f.action == Action::Permit && matches!(f.condition, Condition::Loopback))
        .collect();
    assert_eq!(
        flag_permits.len(),
        2,
        "flag loopback permits kept on CONNECT V4+V6 only"
    );
    for f in &flag_permits {
        assert!(
            matches!(f.layer, Layer::ConnectV4 | Layer::ConnectV6),
            "flag loopback permit must be CONNECT-only, found on {:?}",
            f.layer
        );
    }
}

#[skuld::test]
fn new_loopbacknet_guids_are_in_their_sweep_floors_and_distinct() {
    // The new address-range loopback GUIDs are part of the fail-closed FLOOR:
    // the transient sweep (delete_all iterates FILTER_GUIDS) and the lockdown
    // sweep (swept_lockdown_guids) must both delete them. They must also be
    // distinct from every prior GUID (a shared key silently clobbers).
    let cover = build_cover_spec(v4(), None);
    for f in cover
        .filters
        .iter()
        .filter(|f| matches!(f.condition, Condition::LoopbackNet(_)))
    {
        assert!(
            FILTER_GUIDS.contains(&f.guid),
            "transient LoopbackNet GUID {:?} must be in FILTER_GUIDS (transient sweep)",
            f.guid
        );
    }
    let swept: std::collections::HashSet<GUID> = swept_lockdown_guids().into_iter().collect();
    let lock = build_lockdown_spec(v4(), luid(), Some(&programs()));
    for f in lock
        .filters
        .iter()
        .filter(|f| matches!(f.condition, Condition::LoopbackNet(_)))
    {
        assert!(
            swept.contains(&f.guid),
            "lockdown LoopbackNet GUID {:?} must be swept",
            f.guid
        );
    }
}

// release_all =========================================================================================================

// Not a privileged real-engage test — a bare mocked unit test that the
// `.config/nextest.toml` `global_net_state` filter's `release_all_` name
// substring incidentally sweeps in: labeled to
// preserve its existing group membership exactly, not because it mutates
// real OS state.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn release_all_first_delete_failure_reports_the_first_real_error_and_inspects_every_code() {
    // Not-found is benign (a clean host or an already-swept filter); the fold
    // must skip it and report the FIRST genuine failure, not stop at it —
    // every code in the slice must have been issued already by the caller.
    let codes = [
        ("a", ERROR_SUCCESS.0),
        ("b", FWP_E_FILTER_NOT_FOUND_DWORD),
        ("c", 0x1234_5678),
        ("d", 0x9abc_def0),
    ];
    let err = first_delete_failure(&codes).expect("a genuine failure must be reported");
    let msg = err.to_string();
    assert!(
        msg.contains("0x12345678"),
        "must name the FIRST genuine failure's code: {msg}"
    );
    assert!(
        !msg.contains("0x9abcdef0"),
        "must not report the second failure's code: {msg}"
    );

    let clean = [("a", ERROR_SUCCESS.0), ("b", FWP_E_FILTER_NOT_FOUND_DWORD)];
    assert!(
        first_delete_failure(&clean).is_none(),
        "success and not-found must never be treated as an error"
    );
}

// Clearance wiring ----------------------------------------------------------------------------------------------------

fn key(label: &'static str, lifetime: FilterLifetime) -> SweptKey {
    SweptKey {
        label: label.into(),
        lifetime,
        role: KeyRole::Plain,
    }
}

/// A provider sweep that read its views, found nothing and deleted nothing: the baseline for a verdict test that is
/// not about the provider sweep.
pub(super) fn clean_provider_sweep() -> provider_sweep::ProviderSweep {
    provider_sweep::sweep_unrecognised(&[Ok(vec![])], |_| unreachable!("nothing to delete"))
}

/// One `(key, code)` pair on the shape `disengage_lockdown` and `release_all`
/// both build.
pub(super) fn swept(label: &'static str, code: u32) -> (SweptKey, u32) {
    (key(label, FilterLifetime::PERSISTENT), code)
}

/// The REAL sweep lists with every key answering `code`, except the twins'
/// `PERSISTENT` siblings, which answer `sibling_code`.
///
/// That split is the whole shape of the boot where this matters: the kill
/// switch was armed in an EARLIER boot, BFE re-added the persistent half from
/// its own store at this one, and the twins — which BFE never re-adds —
/// answer empty.
pub(super) fn sweep_answering(code: u32, sibling_code: u32) -> Vec<(SweptKey, u32)> {
    swept_keys()
        .into_iter()
        .map(|k| {
            let answer = if k.role == KeyRole::BootTimeSibling {
                sibling_code
            } else {
                code
            };
            (k, answer)
        })
        .collect()
}

/// Both twins, by the label every diagnostic names them with.
const TWINS: [(&str, KeyRole); 2] = [
    ("lockdown boot-time block-all V4", KeyRole::Plain),
    ("lockdown boot-time block-all V6", KeyRole::Plain),
];

#[skuld::test]
fn a_code_that_is_neither_success_nor_not_found_is_a_failure_not_a_removal() {
    // The anti-pattern, at the one place a raw DWORD becomes a
    // verdict. `ERROR_ACCESS_DENIED` (5) is the live example: an unelevated
    // sweep, an object still installed, and — under a "not NotFound therefore
    // Removed" mapping — a `KeyOutcome::Removed` that proves the key empty.
    assert_eq!(classify_delete_code(5), KeyOutcome::Failed);
    assert_eq!(classify_delete_code(0xDEAD_BEEF), KeyOutcome::Failed);
    assert_eq!(classify_delete_code(ERROR_SUCCESS.0), KeyOutcome::Removed);
    assert_eq!(classify_delete_code(FWP_E_FILTER_NOT_FOUND_DWORD), KeyOutcome::NotFound);

    // ...and that failure can never reach the gate as proof, whatever the
    // key's lifetime.
    let swept = [
        (key("persistent", FilterLifetime::PERSISTENT), 5u32),
        (key("boot-time", FilterLifetime::BOOT_TIME), 5u32),
    ];
    let clearance = Clearance::from_observations(&observations(&swept), ArmingWitness::Unset);
    assert!(!clearance.is_proven());
    assert_eq!(
        pairs(clearance.unproven_keys()),
        [("persistent", KeyRole::Plain), ("boot-time", KeyRole::Plain)]
    );
}

// `disengage_lockdown`'s fail-loud verdict ----------------------------------------------------------------------------
//
// An `Ok` over a host it did not open says that egress is free while the cover
// is still engaged.

#[skuld::test]
fn a_refused_delete_fails_the_disengage_instead_of_reporting_success() {
    // ERROR_ACCESS_DENIED: the unelevated run. FWPM opens the engine without
    // elevation but refuses the write, so this is the reachable case, not an
    // exotic one. The previous body discarded every code and returned Ok.
    let err = disengage_verdict(
        &[swept("lockdown block-all V4", 5)],
        &clean_provider_sweep(),
        ArmingWitness::Unset,
    )
    .into_result()
    .expect_err("a refused delete must fail loud");
    assert!(
        format!("{err}").contains("lockdown block-all V4"),
        "the failing key must be named: {err}"
    );
}

#[skuld::test]
fn a_refused_delete_fails_the_disengage_whatever_the_lifetime_of_the_key() {
    // The harm of an undeleted boot-time filter is its record blocking the NEXT boot, which nothing measures at
    // runtime, so no lifetime may excuse a refusal.
    for lifetime in [FilterLifetime::PERSISTENT, FilterLifetime::BOOT_TIME] {
        let by_key = disengage_verdict(
            &[(key("listed key", lifetime), ACCESS_DENIED)],
            &clean_provider_sweep(),
            ArmingWitness::Unset,
        );
        assert!(by_key.into_result().is_err(), "listed, {lifetime:?}");
    }
}

#[skuld::test]
fn an_unreachable_firewall_and_a_refused_delete_are_distinct_failures() {
    let unreachable = sweep_unreachable(0x8032_0001, ArmingWitness::Unset, DISENGAGE_UNREACHABLE)
        .into_result()
        .expect_err("engine open failure");
    assert!(
        format!("{unreachable}").contains("could not be reached"),
        "{unreachable}"
    );
    assert!(
        format!("{unreachable}").contains("so the lockdown cover could not be disengaged"),
        "{unreachable}"
    );
    let refused = disengage_verdict(&[swept("k", 5)], &clean_provider_sweep(), ArmingWitness::Unset)
        .into_result()
        .expect_err("refused delete");
    assert_ne!(
        format!("{unreachable}"),
        format!("{refused}"),
        "the two causes must not collapse into one message"
    );
}

#[skuld::test]
fn a_clean_or_already_swept_host_disengages_successfully() {
    // Idempotency: a host that never engaged answers not-found on every key,
    // and that must stay an unqualified success — the escape hatch is meant to
    // be runnable at any time.
    assert!(disengage_verdict(
        &[
            swept("a", ERROR_SUCCESS.0),
            swept("b", FWP_E_FILTER_NOT_FOUND_DWORD),
            swept("c", FWP_E_FILTER_NOT_FOUND_DWORD),
        ],
        &clean_provider_sweep(),
        ArmingWitness::Unset
    )
    .into_result()
    .is_ok());
    assert!(disengage_verdict(&[], &clean_provider_sweep(), ArmingWitness::Unset)
        .into_result()
        .is_ok());
}

// `release_all`'s per-kind release ------------------------------------------------------------------------------------
//
// A held guard stops deleting once a sweep released its kind (its keys are gone, and a delete would hit whatever a
// later engage put there), and keeps retrying while a sweep did not. One kind's refused delete must not decide
// the other's.

const ACCESS_DENIED: u32 = 5;

/// `release_all`'s verdict over one lockdown key and one transient key answering the given codes.
fn release_verdict_over(lockdown_code: u32, transient_code: u32) -> SweepOutcome {
    release_all_verdict(
        &[swept("lockdown filter", lockdown_code)],
        &[swept("transient filter", transient_code)],
        &clean_provider_sweep(),
        ArmingWitness::Unset,
    )
}

// The `a_release_all_*` tests below are pure verdict tests, labelled because nextest's `global_net_state` filter
// sweeps in their `release_all_` name.
#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn a_release_all_whose_lockdown_deletes_failed_still_releases_the_transient_kind() {
    let outcome = release_verdict_over(ACCESS_DENIED, ERROR_SUCCESS.0);
    assert_eq!(outcome.released(), [CoverKind::Transient]);
    assert_eq!(outcome.failed_kinds(), [CoverKind::Lockdown]);
    assert!(outcome.into_result().is_err(), "the failure still travels");
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn a_release_all_whose_transient_deletes_failed_still_releases_the_lockdown_kind() {
    let outcome = release_verdict_over(ERROR_SUCCESS.0, ACCESS_DENIED);
    assert_eq!(outcome.released(), [CoverKind::Lockdown]);
    assert_eq!(outcome.failed_kinds(), [CoverKind::Transient]);
    assert!(outcome.into_result().is_err(), "the failure still travels");
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn a_release_all_whose_deletes_failed_for_both_kinds_releases_neither() {
    let outcome = release_verdict_over(ACCESS_DENIED, ACCESS_DENIED);
    assert_eq!(outcome.released(), []);
    assert_eq!(outcome.failed_kinds(), [CoverKind::Lockdown, CoverKind::Transient]);
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn a_release_all_that_found_nothing_to_delete_releases_both_kinds() {
    let outcome = release_verdict_over(FWP_E_FILTER_NOT_FOUND_DWORD, FWP_E_FILTER_NOT_FOUND_DWORD);
    assert_eq!(outcome.released(), [CoverKind::Lockdown, CoverKind::Transient]);
    assert!(outcome.into_result().is_ok());
}

#[skuld::test(labels = [GLOBAL_NET_STATE])]
fn a_release_all_that_could_not_reach_the_firewall_releases_neither_kind() {
    let outcome = sweep_unreachable(0x8032_0001, ArmingWitness::Unset, RELEASE_ALL_UNREACHABLE);
    assert_eq!(outcome.released(), []);
    assert_eq!(outcome.failed_kinds(), [CoverKind::Transient, CoverKind::Lockdown]);
    let err = outcome.into_result().expect_err("engine open failure");
    assert!(format!("{err}").contains("so nothing could have been deleted"), "{err}");
}

#[skuld::test]
fn a_disengage_releases_the_lockdown_kind_only_when_every_delete_held() {
    assert_eq!(
        disengage_verdict(
            &[swept("k", ERROR_SUCCESS.0)],
            &clean_provider_sweep(),
            ArmingWitness::Unset
        )
        .released(),
        [CoverKind::Lockdown]
    );
    assert_eq!(
        disengage_verdict(
            &[swept("k", ACCESS_DENIED)],
            &clean_provider_sweep(),
            ArmingWitness::Unset
        )
        .released(),
        []
    );
}

// What a disengage hands back -----------------------------------------------------------------------------------------
//
// `disengage_lockdown` returns a `Clearance`, not a bare `Ok`: the pre-delete that would clear an unproven key runs only
// from `engage_lockdown`, which an off intent prevents. So the verdict has to travel.

#[skuld::test]
fn a_disengage_that_found_nothing_still_reports_what_it_could_not_prove() {
    // Over the REAL sweep list, with the clean-host answer. `Ok` — nothing
    // failed, the escape hatch must stay runnable at any time — but the twins
    // are not proven, and this is the LAST moment anything looks at them.
    let clearance = disengage_verdict(
        &sweep_answering(FWP_E_FILTER_NOT_FOUND_DWORD, FWP_E_FILTER_NOT_FOUND_DWORD),
        &clean_provider_sweep(),
        ArmingWitness::Unset,
    )
    .into_result()
    .expect("a not-found sweep must not fail the escape hatch");
    assert_eq!(
        pairs(clearance.unproven_keys()),
        TWINS,
        "a bare `Ok` here is what let the intent be written off over two keys nobody measured"
    );
    // ...and on a host holding no standing cover there is still nothing to
    // TELL anyone: no cover means no twin was ever added beside one.
    assert!(
        clearance.leftover_keys().next().is_none(),
        "{:?}",
        pairs(clearance.leftover_keys())
    );
}

#[skuld::test]
fn a_disengage_over_a_live_cover_hands_back_something_to_say() {
    // The boot that matters: armed in an earlier session, rebooted, and the
    // user now runs `hole bridge unlock`. BFE re-added the PERSISTENT
    // block-all, so its delete removes a live object; the twins answer empty
    // because no twin is ever live once BFE has started. After this call the
    // intent is off and nothing will ever pre-delete those keys again.
    let clearance = disengage_verdict(
        &sweep_answering(FWP_E_FILTER_NOT_FOUND_DWORD, ERROR_SUCCESS.0),
        &clean_provider_sweep(),
        ArmingWitness::Unset,
    )
    .into_result()
    .expect("a live cover disengages");
    assert_eq!(pairs(clearance.leftover_keys()), TWINS);
}

#[skuld::test]
fn a_disengage_that_failed_still_carries_the_sibling_it_already_removed() {
    // At the Windows fold that produces the evidence. Every delete is issued before any code is read, so a third code
    // from one app-id permit says nothing about the block-all sibling whose delete succeeded a few entries earlier.
    // That sibling is gone from the host either way, and its `Removed` is the only live evidence any later sweep could
    // have had. The verdict fails and the observation travels; returning early on the failure would lose both.
    let mut swept = sweep_answering(FWP_E_FILTER_NOT_FOUND_DWORD, ERROR_SUCCESS.0);
    let denied = swept
        .iter_mut()
        .find(|(k, _)| k.label == "App-ID permit V4")
        .expect("the lockdown sweep list carries App-ID permits");
    // ERROR_ACCESS_DENIED: the unelevated run, or a DACL on one filter.
    denied.1 = 5;

    let outcome = disengage_verdict(&swept, &clean_provider_sweep(), ArmingWitness::Unset);
    assert_eq!(
        outcome.clearance().witness_update(),
        crate::routing::failclosed::boottime_witness::WitnessUpdate::Arm,
        "a failing sweep still holds the sibling it removed, and the record is written from it"
    );
    // The two answers are about different sets and are deliberately not the
    // same list. ARMING is about the boot-time keys only: the twins answered
    // empty, so a record is possible and the sibling says so. The KEY SET is
    // what the sweep could not settle, whatever its lifetime — and the App-ID
    // permit that answered `ERROR_ACCESS_DENIED` is exactly such a key.
    //
    // No operator reads THIS set. The same `ERROR_ACCESS_DENIED` makes
    // `into_result` an `Err` (asserted below), and both callers of a release
    // drop the clearance on `Err` — so `cutover::release_clearance_report`
    // never renders a clearance carrying a `Persistent` key, which is why that
    // message may call every key it names a boot-time one. What travels to the
    // caller here is the failure itself, which names the same filter.
    assert_eq!(
        pairs(outcome.clearance().leftover_keys()),
        [TWINS[0], TWINS[1], ("App-ID permit V4", KeyRole::Plain),],
        "the set carries the twins the sweep could not prove AND the permit it could not delete"
    );
    assert_eq!(
        pairs(outcome.clearance().leftover_keys()),
        pairs(outcome.clearance().unproven_keys()),
        "on a host where a record is possible the gate keeps everything the sweep left unsettled, \
         not a boot-time subset of it"
    );
    assert!(
        outcome.into_result().is_err(),
        "and the failure still reaches the caller"
    );
}

#[skuld::test]
fn the_failure_verdict_and_the_clearance_read_the_same_classifier() {
    // Two folds, one classifier: a code `first_delete_failure` calls a genuine
    // failure is exactly a code `observations` refuses to call a removal. Were
    // they independent, a code added to one and not the other would fail the
    // release while the clearance still reported it proven — or, worse, the
    // reverse.
    for code in [ERROR_SUCCESS.0, FWP_E_FILTER_NOT_FOUND_DWORD, 5, 0x8032_0009] {
        let fails = first_delete_failure(&[("k", code)]).is_some();
        let observed_failed = classify_delete_code(code) == KeyOutcome::Failed;
        assert_eq!(fails, observed_failed, "code 0x{code:08x}");
    }
}

#[skuld::test]
fn observations_map_not_found_apart_from_a_real_removal() {
    // The FWPM half of the gate: `FWP_E_FILTER_NOT_FOUND` is the only code
    // that means "the key answered empty", and `ERROR_SUCCESS` the only one
    // that means "an object was removed".
    let swept = [
        (key("persistent", FilterLifetime::PERSISTENT), ERROR_SUCCESS.0),
        (
            key("persistent", FilterLifetime::PERSISTENT),
            FWP_E_FILTER_NOT_FOUND_DWORD,
        ),
        (key("boot-time", FilterLifetime::BOOT_TIME), ERROR_SUCCESS.0),
        (
            key("boot-time", FilterLifetime::BOOT_TIME),
            FWP_E_FILTER_NOT_FOUND_DWORD,
        ),
    ];
    let obs = observations(&swept);
    assert_eq!(
        obs.iter().map(|o| o.outcome).collect::<Vec<_>>(),
        [
            KeyOutcome::Removed,
            KeyOutcome::NotFound,
            KeyOutcome::Removed,
            KeyOutcome::NotFound
        ]
    );
    // ...and the lifetime rides through untouched, so the fold sees the class
    // the sweep list declared rather than one re-derived here.
    assert_eq!(
        obs.iter().map(|o| o.lifetime).collect::<Vec<_>>(),
        [
            KeyLifetime::Persistent,
            KeyLifetime::Persistent,
            KeyLifetime::BootTime,
            KeyLifetime::BootTime
        ]
    );
}

#[skuld::test]
fn a_not_found_sweep_proves_every_key_but_the_boot_time_twins() {
    // End-to-end over the real sweep lists with the "clean host" answer (`FWP_E_FILTER_NOT_FOUND` everywhere). The
    // inversion is the point: a persistent key's by-key delete addresses its only record, so empty proves empty; a
    // boot-time key's runtime object exists only between kernel start and BFE start, so on every boot where
    // `release_all` actually runs it answers empty whether or not a policy record survives behind it. Reporting that as
    // proof is what would let `RemoveFiles` delete `hole.exe` over a live boot-window block.
    let swept: Vec<(SweptKey, u32)> = swept_keys()
        .into_iter()
        .map(|k| (k, FWP_E_FILTER_NOT_FOUND_DWORD))
        .collect();
    let clearance = Clearance::from_observations(&observations(&swept), ArmingWitness::Unset);
    assert_eq!(
        pairs(clearance.unproven_keys()),
        TWINS,
        "exactly the boot-time twins go unproven on a not-found sweep — no persistent key may \
         join them, and neither twin may drop out"
    );
}

#[skuld::test]
fn a_sweep_that_watched_the_twins_go_proves_the_whole_list_empty() {
    // The other half, over the real sweep lists: an uninstall on the boot that engaged, the MSI stopping the bridge and
    // running `release-covers` while the twins are still live, so every key answers `ERROR_SUCCESS`. Nothing is left
    // unproven, the twins included, under the purge assumption on `KeyLifetime::BootTime` that
    // `boottime_privileged_tests` measures the delete removing the live object for. The silence is about keys this
    // sweep watched being deleted, not about keys nobody measured.
    let swept: Vec<(SweptKey, u32)> = swept_keys().into_iter().map(|k| (k, ERROR_SUCCESS.0)).collect();
    let clearance = Clearance::from_observations(&observations(&swept), ArmingWitness::Unset);
    assert!(
        clearance.is_proven(),
        "every key in both lists was watched going: {:?}",
        clearance.unproven_keys()
    );
    assert!(
        clearance.leftover_keys().next().is_none(),
        "{:?}",
        pairs(clearance.leftover_keys())
    );
    // The not-found sweep on the same lists is the one that still reports —
    // `a_not_found_sweep_proves_every_key_but_the_boot_time_twins` above.
}

// Which key vouches for a twin ========================================================================================

#[skuld::test]
fn what_vouches_for_a_twin_is_the_persistent_block_all_it_copies() {
    // A twin cannot report on itself, since its object is not live on the boot a sweep runs, so
    // `KeyRole::BootTimeSibling` makes some other key answer "could a record exist here at all". That key has to be the
    // PERSISTENT half of the same rule: it is added in the same transaction, never without the twin, and BFE re-adds it
    // every boot.
    let spec = build_lockdown_spec(v4(), luid(), Some(&programs()));
    let with_key = |guid: GUID| {
        let filter = spec.filters.iter().find(|f| f.guid == guid);
        filter.unwrap_or_else(|| panic!("no engage installs {guid:?}"))
    };
    let siblings: Vec<Key> = lockdown_keys()
        .into_iter()
        .filter(|key| key.role() == KeyRole::BootTimeSibling)
        .collect();
    assert_eq!(
        guids(&siblings),
        [LOCKDOWN_FILTER_GUIDS[6], LOCKDOWN_FILTER_GUIDS[7]],
        "only the persistent block-all pair vouches for a twin"
    );
    for (sibling, twin) in siblings.iter().zip(LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS) {
        let (persistent, twin) = (with_key(sibling.guid()), with_key(twin));
        assert_eq!(persistent.lifetime, FilterLifetime::PERSISTENT);
        assert_eq!(twin.lifetime, FilterLifetime::BOOT_TIME);
        for half in [persistent, twin] {
            assert_eq!((half.action, &half.condition), (Action::Block, &Condition::Any));
        }
        assert_eq!(persistent.layer, twin.layer, "the two halves of one rule");
        assert!(
            !spec.pre_delete.contains(sibling),
            "an engage that dropped the live floor would destroy the only evidence a later sweep has about its twin"
        );
    }
    // A stranded transient cover on a host that never armed the kill switch must not make the report fire.
    assert!(transient_keys().iter().all(|key| key.role() == KeyRole::Plain));
}

#[skuld::test]
fn a_clean_host_reports_no_leftover_and_a_still_covered_one_does() {
    // End-to-end over the REAL sweep lists, on the two hosts an uninstall
    // actually meets. Both leave the twins UNPROVEN — that never changes —
    // and they differ only in whether anyone should be told.
    let clean = Clearance::from_observations(
        &observations(&sweep_answering(
            FWP_E_FILTER_NOT_FOUND_DWORD,
            FWP_E_FILTER_NOT_FOUND_DWORD,
        )),
        ArmingWitness::Unset,
    );
    assert_eq!(pairs(clean.unproven_keys()), TWINS);
    assert!(
        clean.leftover_keys().next().is_none(),
        "the kill switch was never armed here, so naming two filter keys that were never installed \
         is noise on every Windows uninstall: {:?}",
        pairs(clean.leftover_keys())
    );

    let still_covered = Clearance::from_observations(
        &observations(&sweep_answering(FWP_E_FILTER_NOT_FOUND_DWORD, ERROR_SUCCESS.0)),
        ArmingWitness::Unset,
    );
    assert_eq!(
        pairs(still_covered.leftover_keys()),
        TWINS,
        "a standing cover BFE re-added at this boot is exactly the host where a stranded twin is \
         possible"
    );
}

#[skuld::test]
fn every_boot_time_filter_belongs_to_a_spec_that_fails_on_a_stale_key() {
    // The one pairing `FilterLifetime` does not couple. Lifetime-to-flag-bits
    // is a single value; lifetime-to-stale-key-policy is two, chosen at
    // different sites. `add_filter` downgrades `FWP_E_ALREADY_EXISTS` to `Ok`
    // for ANY `requires_fresh_add` filter under `Degrade` — a boot-time twin
    // included — so a twin spent by a previous boot would be silently kept,
    // with no error and, until this test, no failing assertion.
    //
    // `the_stale_key_policy_follows_what_the_caller_does_with_a_failed_engage`
    // checks each builder's own policy in isolation; this is the cross-cutting
    // property neither of those two states. Every spec both builders can
    // produce, so a future boot-time filter in either one has to land here.
    let specs = [
        build_lockdown_spec(v4(), luid(), None),
        build_lockdown_spec(v4(), luid(), Some(&programs())),
        build_lockdown_spec(v6(), luid(), Some(&programs())),
        build_cover_spec(v4(), None),
        build_cover_spec(v4(), Some(resolver_v4())),
        build_cover_spec(v6(), Some(resolver_v6())),
    ];
    let mut boot_time_filters = 0;
    for spec in &specs {
        for f in spec.filters.iter().filter(|f| f.lifetime == FilterLifetime::BOOT_TIME) {
            boot_time_filters += 1;
            assert_eq!(
                spec.stale_key,
                StaleKeyPolicy::Fail,
                "boot-time filter {:?} sits in a spec that DEGRADES on a stale key, so a duplicate \
                 add reports Ok and the twin is never re-armed",
                f.guid
            );
            // The other pairing the type does not couple, and the one
            // `CLEAR_ACTION_RIGHT` created. `FilterLifetime::filter_flags`
            // makes every BOOT_TIME filter SOFT, and the justification for
            // that is a property of the twins being BLOCKS: the pre-BFE window
            // carries no permit of ours, so a hard block there is
            // unoverridable by the egress a host may need to finish booting.
            // A boot-time PERMIT would inherit the flag with no such argument
            // — a soft permit any third-party hard block can veto, silently.
            assert_eq!(
                f.action,
                Action::Block,
                "boot-time filter {:?} is a PERMIT, and `filter_flags` would make it soft: \
                 CLEAR_ACTION_RIGHT is justified by the twins carrying the block and nothing \
                 else, and a soft permit is vetoable by any hard block in another sublayer",
                f.guid
            );
        }
    }
    assert!(
        boot_time_filters > 0,
        "no spec produced a boot-time filter, so the assertion above never ran"
    );
}

// Cover presence ======================================================================================================

use crate::routing::CoverPresence;

/// `ERROR_ACCESS_DENIED` as the Win32 DWORD a DACL-denied FWPM read returns.
const ERROR_ACCESS_DENIED_DWORD: u32 = 5;

#[skuld::test]
fn classify_presence_is_closed_over_its_inputs() {
    let nf = FWP_E_FILTER_NOT_FOUND_DWORD;
    let ok = ERROR_SUCCESS.0;
    let cases: [(bool, &[u32], CoverPresence); 6] = [
        (false, &[], CoverPresence::Unreachable),
        (false, &[ok], CoverPresence::Unreachable),
        (true, &[nf, nf, nf], CoverPresence::Absent),
        (true, &[nf, ok, nf], CoverPresence::Live),
        (true, &[nf, 0x8032_0001, nf], CoverPresence::Indeterminate),
        (true, &[0x8032_0001, ok], CoverPresence::Live),
    ];
    for (opened, codes, expected) in cases {
        assert_eq!(
            classify_presence(opened, codes),
            expected,
            "engine_opened={opened} codes={codes:x?} must classify as {expected:?}"
        );
    }
    assert_eq!(
        classify_presence(true, &[]),
        CoverPresence::Absent,
        "an open engine with nothing to report found no cover"
    );
}

#[skuld::test]
fn an_access_denied_code_is_never_absent() {
    // The structural guarantee that makes the unelevated-read question a
    // documentation matter, not a correctness dependency: ONLY the literal
    // FWP_E_FILTER_NOT_FOUND produces `Absent`, so a denied read can never be
    // mistaken for a clean host.
    let nf = FWP_E_FILTER_NOT_FOUND_DWORD;
    assert_eq!(
        classify_presence(true, &[nf, ERROR_ACCESS_DENIED_DWORD, nf]),
        CoverPresence::Indeterminate,
        "a DACL-denied read must be Indeterminate, never Absent"
    );
}

/// What the firewall answers for a key when it holds the filters of `held` and no others.
fn holding(held: &[GUID]) -> impl Fn(&GUID) -> u32 + use<'_> {
    |guid| {
        if held.contains(guid) {
            ERROR_SUCCESS.0
        } else {
            FWP_E_FILTER_NOT_FOUND_DWORD
        }
    }
}

fn presence(read: impl FnMut(&GUID) -> u32) -> CoverPresence {
    presence_of_the_lockdown_cover(read).0
}

#[skuld::test]
fn an_interrupted_sweep_still_reads_as_live() {
    // A sweep killed part-way survives a reboot as a PARTIAL cover. One filter under a key that every release deletes is
    // enough to report Live, or that partial cover would answer Absent forever.
    let proving = DELETED_BY_EVERY_RELEASE
        .map(GUID::from_u128)
        .into_iter()
        .chain(LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS);
    for guid in proving {
        assert_eq!(presence(holding(&[guid])), CoverPresence::Live, "{guid:?} alone");
    }
}

/// The permits an older release left behind when it lifted the cover, on a computer where nothing blocks.
#[skuld::test]
fn permits_alone_are_no_cover_under_any_recorded_intent() {
    use crate::routing::failclosed::lockdown_state::Intent;
    use crate::routing::{decide_cover_recovery, CoverRecovery};
    let left = LEFT_BY_OLDER_RELEASES.map(GUID::from_u128);

    let found = presence(holding(&left));
    assert_eq!(found, CoverPresence::Absent);
    for intent in [Intent::On, Intent::Off, Intent::Unset, Intent::Unreadable] {
        let decision = decide_cover_recovery(intent, found);
        assert_eq!(
            (decision.action, decision.record_intent_on),
            (CoverRecovery::Noop, false),
            "{intent:?}"
        );
    }
}

#[skuld::test]
fn a_start_removes_the_permits_of_a_lifted_cover_and_no_others() {
    let left = LEFT_BY_OLDER_RELEASES.map(GUID::from_u128);
    let removal = |read: &dyn Fn(&GUID) -> u32| {
        let mut deleted: Vec<GUID> = Vec::new();
        let removed = remove_leftover_permits(read, |guid| {
            deleted.push(*guid);
            read(guid)
        })
        .expect("no delete is refused");
        deleted.sort_by_key(|guid| guid.to_u128());
        (removed.len(), deleted)
    };
    let mut all = left.to_vec();
    all.sort_by_key(|guid| guid.to_u128());

    assert_eq!(removal(&holding(&left)), (16, all.clone()), "permits alone");
    assert_eq!(removal(&holding(&left[..3])), (3, all.clone()), "some of them");
    assert_eq!(removal(&holding(&[])), (0, all), "a clean computer");
    // They belong to the cover that stands, be it a residue, or to one that could not be read.
    for guid in DELETED_BY_EVERY_RELEASE
        .map(GUID::from_u128)
        .into_iter()
        .chain(LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS)
    {
        let with_one_more = [&left[..], &[guid]].concat();
        assert_eq!(removal(&holding(&with_one_more)), (0, vec![]), "beside {guid:?}");
        let unreadable = |asked: &GUID| match *asked == guid {
            true => ERROR_ACCESS_DENIED_DWORD,
            false => holding(&left)(asked),
        };
        assert_eq!(removal(&unreadable), (0, vec![]), "{guid:?} cannot be read");
    }
}

#[skuld::test]
fn a_refused_removal_of_a_leftover_permit_is_an_error_that_names_it() {
    let left = LEFT_BY_OLDER_RELEASES.map(GUID::from_u128);
    let refused = remove_leftover_permits(holding(&left), |_| ERROR_ACCESS_DENIED_DWORD);
    let error = refused.expect_err("the delete was refused").to_string();
    assert!(
        error.contains("lockdown loopback multicast permit (connect) V4"),
        "{error}"
    );
}

#[skuld::test]
fn presence_asks_for_every_swept_key_that_every_release_deletes_and_no_other() {
    let mut asked = Vec::new();
    presence(|guid| {
        asked.push(*guid);
        FWP_E_FILTER_NOT_FOUND_DWORD
    });
    asked.sort_by_key(|guid| guid.to_u128());
    let mut expected: Vec<GUID> = DELETED_BY_EVERY_RELEASE.map(GUID::from_u128).to_vec();
    expected.extend(LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS);
    expected.sort_by_key(|guid| guid.to_u128());
    assert_eq!(asked, expected);
}

// engage-time volatile-permit refresh =================================================================================

#[skuld::test]
fn engage_lockdown_replaces_all_but_the_floor() {
    // `ok_or_exists` treats a re-add of a fixed-key filter as success, so without a delete first the stale TUN LUID, the
    // previous server IP, the path of the program before an update, a twin spent by its boot and a link permit that
    // another release meant differently would survive a reconnect. The keys that are left in place are spelled out.
    let floor = [0, 1, 6, 7, 8, 9, 10, 11].map(|i| GUID::from_u128(DELETED_BY_EVERY_RELEASE[i]));
    let spec = build_lockdown_spec(v4(), luid(), Some(&programs()));
    let replaced = guids(&spec.pre_delete);
    for guid in swept_lockdown_guids() {
        assert_eq!(replaced.contains(&guid), !floor.contains(&guid), "{guid:?}");
    }
    assert_eq!(replaced.len() + floor.len(), swept_lockdown_guids().len());

    // What is deleted and not added back: the server of the other family, and the permits that older releases have for
    // one program each.
    let added: Vec<GUID> = spec.filters.iter().map(|f| f.guid).collect();
    let gone: Vec<GUID> = replaced.into_iter().filter(|guid| !added.contains(guid)).collect();
    assert_eq!(
        gone,
        [
            GUID::from_u128(DELETED_BY_EVERY_RELEASE[5]),
            appid_filter_guid(1, false),
            appid_filter_guid(1, true),
            appid_filter_guid(2, false),
            appid_filter_guid(2, true),
        ]
    );
}

/// A refresh knows neither the server nor the tunnel, and it must not open the floor. What it deletes it puts back,
/// except the permits that older releases have for one program each.
#[skuld::test]
fn a_refresh_replaces_the_programs_and_the_link_filters_of_the_families_it_is_for() {
    let engaged = build_lockdown_spec(v4(), luid(), Some(&programs())).filters;
    let left_alone = DELETED_BY_EVERY_RELEASE[..12].iter().map(|key| GUID::from_u128(*key));
    let left_alone: Vec<GUID> = left_alone.chain(LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS).collect();
    for families in [&[][..], &[Family::V4], &[Family::V6], &Family::ALL] {
        let replaced = engaged
            .iter()
            .filter(|f| families.contains(&family_of(f.layer)) && !left_alone.contains(&f.guid));
        let spec = build_refresh_spec(families, &programs());
        assert_eq!(
            spec.filters.iter().map(|f| format!("{f:?}")).collect::<Vec<_>>(),
            replaced.map(|f| format!("{f:?}")).collect::<Vec<_>>(),
            "{families:?}"
        );

        let older = [(1, Family::V4), (1, Family::V6), (2, Family::V4), (2, Family::V6)];
        let older = older.into_iter().filter(|(_, family)| families.contains(family));
        let older = older.map(|(slot, family)| appid_filter_guid(slot, family == Family::V6));
        let expected: std::collections::HashSet<GUID> = spec.filters.iter().map(|f| f.guid).chain(older).collect();
        let deleted: std::collections::HashSet<GUID> = guids(&spec.pre_delete).into_iter().collect();
        assert_eq!(deleted, expected, "{families:?}");
        assert_eq!(spec.stale_key, StaleKeyPolicy::Fail);
    }
}

fn family_of(layer: Layer) -> Family {
    match layer {
        Layer::ConnectV4 | Layer::RecvAcceptV4 | Layer::PacketV4 => Family::V4,
        Layer::ConnectV6 | Layer::RecvAcceptV6 | Layer::PacketV6 => Family::V6,
    }
}

/// Without a block the filters would stand with nothing to open, and a refresh that cannot tell must not pass for one
/// that found none.
#[skuld::test]
fn a_refresh_is_for_the_families_whose_block_all_stands() {
    const DENIED: u32 = ERROR_ACCESS_DENIED_DWORD;
    const ABSENT: u32 = FWP_E_FILTER_NOT_FOUND_DWORD;
    let blocked = |v4: u32, v6: u32| {
        blocked_families(|guid| match guid.to_u128() {
            key if key == DELETED_BY_EVERY_RELEASE[6] => v4,
            key if key == DELETED_BY_EVERY_RELEASE[7] => v6,
            key => panic!("it read {key:x}"),
        })
        .map_err(|e| e.to_string())
    };
    assert_eq!(blocked(0, 0), Ok(vec![Family::V4, Family::V6]));
    assert_eq!(blocked(ABSENT, 0), Ok(vec![Family::V6]));
    assert_eq!(blocked(0, ABSENT), Ok(vec![Family::V4]));
    assert_eq!(blocked(ABSENT, ABSENT), Ok(vec![]));
    for (v4, v6, named) in [
        (DENIED, 0, "lockdown block-all V4"),
        (ABSENT, DENIED, "lockdown block-all V6"),
    ] {
        let error = blocked(v4, v6).unwrap_err();
        assert!(error.contains(named) && error.contains("0x00000005"), "{error}");
    }
}

/// A bridge without elevation starts in socks-only mode while Lockdown is recorded as on.
#[skuld::test]
fn a_refresh_by_a_process_that_may_not_change_the_firewall_changes_nothing() {
    let refused = |code| {
        if_permitted::<()>(Err(Refused {
            call: "FwpmTransactionBegin0",
            code,
        }))
    };
    assert_eq!(if_permitted(Ok(())).unwrap(), Some(()));
    assert_eq!(refused(ERROR_ACCESS_DENIED_DWORD).unwrap(), None);
    let error = refused(FWP_E_FILTER_NOT_FOUND_DWORD).unwrap_err().to_string();
    assert!(error.contains("FwpmTransactionBegin0"), "{error}");
}

#[skuld::test]
fn the_transient_cover_refreshes_its_runtime_valued_permits_too() {
    // It is normally engaged over a swept host, so these deletes are benign not-founds. "Normally" is not "always": a
    // repair (release, then re-engage with a corrected server) can land on a key whose release delete failed, where a
    // re-add would report success and leave the old address permitted. Both families of both permits, as the lockdown
    // spec drops both: a V4->V6 server switch must not leave the V4 permit standing.
    for spec in [
        build_cover_spec(v4(), None),
        build_cover_spec(v6(), Some(resolver_v4())),
    ] {
        let replaced = guids(&spec.pre_delete);
        assert_eq!(
            replaced,
            vec![
                FILTER_GUIDS[2],  // server V4
                FILTER_GUIDS[3],  // server V6
                FILTER_GUIDS[10], // resolver V4
                FILTER_GUIDS[11], // resolver V6
            ]
        );
        // The floor is never dropped — deleting a BLOCK is the one thing that
        // could open the host mid-refresh.
        for guid in [
            FILTER_GUIDS[4],
            FILTER_GUIDS[5],
            FILTER_GUIDS[0],
            FILTER_GUIDS[1],
            FILTER_GUIDS[6],
            FILTER_GUIDS[7],
            FILTER_GUIDS[8],
            FILTER_GUIDS[9],
        ] {
            assert!(
                !replaced.contains(&guid),
                "engage must not delete the transient fail-closed floor {guid:?}"
            );
        }
    }
}

#[skuld::test]
fn the_stale_key_policy_follows_what_the_caller_does_with_a_failed_engage() {
    // Not a property of which cover it is — a property of its caller, which is
    // why the two answers differ and why neither is safe for the other.
    //
    // `install_lockdown` is fail-fatal in `ProxyManager`: an aborted engage
    // rolls the transaction back and leaves whatever cover was in force still
    // in force, so failing costs a connection and never a cover.
    assert_eq!(
        build_lockdown_spec(v4(), luid(), Some(&programs())).stale_key,
        StaleKeyPolicy::Fail
    );
    // The transient cover's caller logs "host NOT blocked, proceeding open"
    // and runs UNCOVERED when this engage returns `Err` — and on the repair
    // path it has ALREADY released the cover it held, so there is nothing for
    // a rollback to preserve. Failing there would trade "covered, one stale
    // address permitted" for "no cover at all" on the repair path.
    assert_eq!(build_cover_spec(v4(), None).stale_key, StaleKeyPolicy::Degrade);
    assert_eq!(
        build_cover_spec(v6(), Some(resolver_v6())).stale_key,
        StaleKeyPolicy::Degrade
    );
}

#[skuld::test]
fn a_refused_pre_delete_fails_a_lockdown_engage_and_degrades_a_transient_one() {
    // The decision itself, on the `(label, code)` shape `issue_pre_deletes`
    // builds. `ERROR_ACCESS_DENIED` is the reachable case: FWPM opens the
    // engine unelevated but refuses the write.
    let refused = [("server-IP permit V4", ERROR_ACCESS_DENIED_DWORD)];
    let err = pre_delete_verdict(StaleKeyPolicy::Fail, &refused)
        .expect_err("a refused pre-delete must abort a kill-switch-armed start");
    assert!(
        err.to_string().contains("server-IP permit V4"),
        "the abort must name which key failed: {err}"
    );
    assert!(
        pre_delete_verdict(StaleKeyPolicy::Degrade, &refused).is_ok(),
        "the transient engage must keep the stale filter rather than lose the cover entirely"
    );

    // Benign for BOTH: every ordinary engage pre-deletes keys that are not
    // there. If not-found failed under `Fail`, the kill switch could never arm.
    let absent = [
        ("TUN-LUID permit V4", FWP_E_FILTER_NOT_FOUND_DWORD),
        ("lockdown boot-time block-all V4", FWP_E_FILTER_NOT_FOUND_DWORD),
    ];
    assert!(pre_delete_verdict(StaleKeyPolicy::Fail, &absent).is_ok());
    assert!(pre_delete_verdict(StaleKeyPolicy::Degrade, &absent).is_ok());
    // A removal that happened is benign too, and an empty list is a no-op.
    assert!(pre_delete_verdict(StaleKeyPolicy::Fail, &[("k", ERROR_SUCCESS.0)]).is_ok());
    assert!(pre_delete_verdict::<&str>(StaleKeyPolicy::Fail, &[]).is_ok());
}

#[skuld::test]
fn no_spec_keeps_a_filter_whose_content_can_differ_from_what_is_stored() {
    let specs = [
        build_lockdown_spec(v4(), luid(), Some(&programs())),
        build_lockdown_spec(v6(), luid(), Some(&programs())),
        build_cover_spec(v4(), Some(resolver_v4())),
        build_cover_spec(v6(), None),
    ];
    for spec in &specs {
        for f in &spec.filters {
            let can_differ = match f.condition {
                // The address selects the family only, and the key names the family too.
                Condition::Loopback | Condition::LoopbackNet(_) | Condition::Any => {
                    f.lifetime == FilterLifetime::BOOT_TIME
                }
                Condition::RemoteIp(_)
                | Condition::RemoteIpPortTcp(..)
                | Condition::LocalInterface(_)
                | Condition::Programs(_)
                | Condition::Link(_)
                | Condition::LoopbackGroup(..)
                | Condition::Group => true,
            };
            let deleted_first = guids(&spec.pre_delete).contains(&f.guid);
            assert_eq!(
                (f.at_engage.replaces(), deleted_first),
                (can_differ, can_differ),
                "{f:?}"
            );
        }
    }
}

// Recovery-time TUN-permit delete =====================================================================================

#[skuld::test]
fn first_delete_failure_treats_access_denied_as_a_genuine_failure() {
    // Mirrors `an_access_denied_code_is_never_absent`: a DACL-denied delete must never be folded away as though the
    // delete succeeded.
    let codes = [("TUN-LUID permit", ERROR_ACCESS_DENIED_DWORD)];
    let err = first_delete_failure(&codes).expect("an access-denied delete must be a genuine failure");
    assert!(
        err.to_string().contains("TUN-LUID permit"),
        "must name what failed: {err}"
    );
}

#[skuld::test]
fn a_not_found_pre_delete_is_benign_but_any_other_code_aborts_the_engage() {
    // The VERDICT function `engage_lockdown` folds its pre-delete codes
    // through, exercised on the exact `(label, code)` shape it builds. This
    // pins the decision, not the FFI wiring — that the real codes reach this
    // fold at all is `neither_engage_discards_its_pre_delete_codes`.
    // Two directions matter and they pull opposite ways:
    //
    // BENIGN — every ordinary engage pre-deletes keys that are not there. The
    // first engage on a clean host finds none of the six; the "removed" reading
    // of BFE startup means a spent twin is gone too. If not-found were fatal,
    // the kill switch could never arm at all.
    let every_key = [
        build_lockdown_spec(v4(), luid(), None).pre_delete,
        build_cover_spec(v4(), None).pre_delete,
    ]
    .concat();
    let all_absent: Vec<(String, u32)> = every_key
        .iter()
        .map(|key| (key.label(), FWP_E_FILTER_NOT_FOUND_DWORD))
        .collect();
    assert!(
        first_delete_failure(&all_absent).is_none(),
        "a first engage on a clean host pre-deletes every key and finds none of them; that must \
         not abort the start"
    );

    // FATAL — anything else means the key is still occupied, so the add that
    // follows returns FWP_E_ALREADY_EXISTS, `ok_or_exists` reports success, and
    // the engage hands back a cover that was never actually refreshed. That is
    // the silent failure the pre-delete exists to prevent.
    for (i, key) in every_key.iter().enumerate() {
        let mut codes = all_absent.clone();
        codes[i].1 = ERROR_ACCESS_DENIED_DWORD;
        let err = first_delete_failure(&codes)
            .unwrap_or_else(|| panic!("an access-denied pre-delete of {key:?} must abort the engage"));
        assert!(
            err.to_string().contains(&key.label()),
            "the abort must name which key failed, not just that one did: {err}"
        );
    }
}

#[skuld::test]
fn every_key_has_a_label_of_its_own() {
    // `first_delete_failure`'s `"{what} delete failed"` is the whole diagnostic of an engage that a pre-delete aborts, and
    // `bridge release-covers` prints the same label for a key it could not prove empty. So it identifies the key down to
    // the address family: a V6-only failure has ordinary causes (a host with no IPv6 binding) that a V4 one does not.
    let keys = [lockdown_keys(), transient_keys()].concat();
    let labels: std::collections::HashSet<String> = keys.iter().map(|key| key.label()).collect();
    assert_eq!(labels.len(), keys.len(), "two keys share a label: {labels:?}");

    let label = |guid: GUID| {
        let key = keys.iter().find(|key| key.guid() == guid);
        key.expect("a key that is swept").label()
    };
    for (guid, expected) in [
        (LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[0], "lockdown boot-time block-all V4"),
        (LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[1], "lockdown boot-time block-all V6"),
        (LOCKDOWN_FILTER_GUIDS[2], "TUN-LUID permit V4"),
        (LOCKDOWN_FILTER_GUIDS[5], "server-IP permit V6"),
        (LOCKDOWN_FILTER_GUIDS[6], "lockdown block-all V4"),
        (appid_filter_guid(1, true), "App-ID permit slot 1 V6"),
        (appid_filter_guid(3, false), "lockdown multicast block V4"),
        (appid_filter_guid(3, true), "lockdown multicast block V6"),
        (
            GUID::from_u128(LEFT_BY_OLDER_RELEASES[1]),
            "lockdown loopback multicast permit (packets) V6",
        ),
        (
            GUID::from_u128(LEFT_BY_OLDER_RELEASES[14]),
            "lockdown loopback multicast permit (connect) V4",
        ),
        (
            GUID::from_u128(LEFT_BY_OLDER_RELEASES[4]),
            "neighbour solicitation permit (connect) V6",
        ),
        (
            GUID::from_u128(LEFT_BY_OLDER_RELEASES[13]),
            "DHCPv4 permit (packets) V4",
        ),
        (FILTER_GUIDS[3], "transient server-IP permit V6"),
        (FILTER_GUIDS[10], "transient resolver permit V4"),
    ] {
        assert_eq!(label(guid), expected);
    }
}

/// The text of the item starting at `head`, bounded by its own column-0
/// closing brace, so a guard cannot drift onto a neighbour or read its own
/// prose.
fn item_body<'a>(src: &'a str, head: &str) -> &'a str {
    let start = src
        .find(head)
        .unwrap_or_else(|| panic!("{head} must exist in windows.rs"));
    let after = &src[start..];
    let end = after.find("\n}\n").map(|i| i + 2).unwrap_or(after.len());
    &after[..end]
}

#[skuld::test]
fn neither_engage_discards_its_pre_delete_codes() {
    // A pre-delete is the ONLY thing standing between a re-engage and a filter
    // that was never replaced. Unlike a sweep, where a failed delete is warned
    // and life goes on, a failed pre-delete must abort: the add that follows
    // finds the key still occupied, and for a runtime-valued filter
    // `add_filter` then fails with a bare FWPM code naming nothing.
    //
    // Structural guard, same technique and same reason as
    // `delete_tun_permit_does_not_discard_delete_codes` below: there is
    // no fixture in this file that can make a real FwpmFilterDeleteByKey0 fail
    // with an access-denied DACL. Both engages are covered because both
    // pre-delete, and a guard scoped to `engage_lockdown` alone would pass while the transient path discarded
    // everything.
    let src = include_str!("windows.rs");

    let fold = item_body(src, "unsafe fn issue_pre_deletes(");
    // Counted, not pattern-matched for a discard: `let _ = f(..)`,
    // `let _rc = f(..)` and a bare `f(..);` statement all discard a `u32`
    // without a warning, so a guard that only rejected the first spelling
    // read as coverage it did not have. Exactly one call, and the assertion
    // below pins that it is the one feeding `codes`.
    assert_eq!(
        fold.matches("FwpmFilterDeleteByKey0").count(),
        1,
        "issue_pre_deletes must issue its deletes in exactly one place, the labelled map whose \
         codes are folded:\n{fold}"
    );
    // Two links, because the fold is no longer in this body: the
    // `StaleKeyPolicy` split moved it down into `pre_delete_verdict`, and a
    // guard that chased the move by swapping one literal for the other would
    // have stopped checking its own subject — that the codes reach
    // `first_delete_failure` at all. Pin the hand-off AND the fold, so
    // severing either one reds this test.
    //
    // Link one is `ends_with`, not `contains`: the call has to be the tail
    // expression. That is the same discard hazard as above and the one
    // spelling of it a `contains` cannot see — `let _ = pre_delete_verdict(..)`
    // followed by `Ok(())` would satisfy a `contains` while throwing the
    // verdict away.
    assert!(
        fold.trim_end().ends_with("pre_delete_verdict(policy, &codes)\n}"),
        "issue_pre_deletes must RETURN the verdict on the codes it just collected, as its tail \
         expression:\n{fold}"
    );
    let verdict = item_body(src, "fn pre_delete_verdict<");
    assert!(
        verdict.contains("first_delete_failure(codes)"),
        "pre_delete_verdict must fold the codes through first_delete_failure, so a not-found stays \
         benign and anything else becomes the failure StaleKeyPolicy then rules on:\n{verdict}"
    );
    // Deliberately NOT pinned here: which policy arm each engage takes. That
    // is behaviour, and behaviour is tested directly — the specs' policies in
    // `the_stale_key_policy_follows_what_the_caller_does_with_a_failed_engage`
    // and the arms themselves in
    // `a_refused_pre_delete_fails_a_lockdown_engage_and_degrades_a_transient_one`.
    // With the `spec.stale_key` hand-off pinned below, a later edit that put
    // the lockdown engage on the fail-open `Degrade` arm has to red one of
    // those three; a source scan would only restate them, more weakly.
    //
    // The labels are only worth testing if production uses them.
    assert!(
        fold.contains("key.label()"),
        "issue_pre_deletes must label each pre-delete, or the abort cannot say which key failed:\n{fold}"
    );

    for head in ["pub fn engage(", "pub fn engage_lockdown(", "pub fn admit_own_traffic("] {
        let body = item_body(src, head);
        assert!(
            body.contains("issue_pre_deletes(engine, &spec.pre_delete, spec.stale_key)"),
            "{head} must issue its spec's pre-deletes through the shared fold:\n{body}"
        );
        assert_eq!(
            body.matches("FwpmFilterDeleteByKey0").count(),
            0,
            "{head} must reach its pre-deletes only through issue_pre_deletes, where the codes \
             are folded — a call of its own could discard one:\n{body}"
        );
    }
}

#[skuld::test]
fn delete_tun_permit_does_not_discard_delete_codes() {
    // Structural guard, not a proof (mirrors
    // `route_recovery::recover_routes_has_exactly_one_bridge_caller` in the
    // bridge crate): the hazard is
    // `let _ = FwpmFilterDeleteByKey0(...)`, silently discarding the exact
    // return code that means a filter is STILL blocking egress. Assert the
    // source routes the TUN-permit deletes through the same
    // `first_delete_failure` fold `disengage_lockdown` and
    // `delete_all` use, rather than re-running the real FWPM call under an
    // access-denied DACL to observe it (this file has no such fixture).
    let src = include_str!("windows.rs");
    let start = src
        .find("fn delete_tun_permit(")
        .expect("delete_tun_permit must exist in windows.rs");
    let after = &src[start..];
    let next_pub_fn = after[1..].find("\npub fn ").map(|i| i + 1);
    let next_pub_crate_fn = after[1..].find("\npub(crate) fn ").map(|i| i + 1);
    let end = [next_pub_fn, next_pub_crate_fn]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(after.len());
    let body = &after[..end];

    assert!(
        !body.contains("let _ = FwpmFilterDeleteByKey0"),
        "delete_tun_permit must not discard a TUN-permit delete's return code:\n{body}"
    );
    assert!(
        body.contains("first_delete_failure"),
        "delete_tun_permit must fold its delete codes through first_delete_failure:\n{body}"
    );
}

// Boot-time twin read-back ============================================================================================

/// A live boot-time filter as the read-back sees it: in this cover's
/// containers, carrying the boot-time flag, not disabled.
fn healthy(key: GUID) -> FilterRecord {
    FilterRecord {
        key,
        flags: FWPM_FILTER_FLAG_BOOTTIME.0 | FWPM_FILTER_FLAG_PERSISTENT.0,
        provider: Some(PROVIDER_GUID),
        sublayer: SUBLAYER_GUID,
        layer: layer_guid(Layer::ConnectV4),
        filter_id: 7,
    }
}

const OTHER_KEY: GUID = GUID::from_u128(0xdead_beef_0000_0000_0000_0000_0000_0001);

#[skuld::test]
fn an_unreadable_view_never_concludes_the_twin_is_absent() {
    // The only reason both enumeration types are read
    // is that WFP's reference does not pin down what `enumType` means for a
    // condition-less template, so only one of them may hold the twin. Under
    // that premise the other's `Ok(vec![])` proves nothing — and concluding
    // `Absent` from it fails a fail-FATAL engage, so a lockdown-armed user
    // cannot connect at all.
    let key = LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[0];
    let views = [Err(0x8032_0005u32), Ok(vec![])];
    assert_eq!(
        classify_twin_readback(&views, key),
        TwinReadback::Unreadable,
        "one view errored, so the other's empty answer is evidence of nothing"
    );

    // The mirror: both views read, neither holds it. That IS evidence, and the
    // only thing that may refuse an engage.
    assert_eq!(
        classify_twin_readback(&[Ok(vec![]), Ok(vec![healthy(OTHER_KEY)])], key),
        TwinReadback::Absent
    );
}

#[skuld::test]
fn a_twin_held_by_the_readable_view_outranks_the_one_that_errored() {
    // The search runs before the error check, so the read that DID find the
    // object is what decides. An error on the other view costs nothing here —
    // finding the twin is the whole point of the read.
    let key = LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[0];
    let record = healthy(key);
    assert_eq!(
        classify_twin_readback(&[Err(0x8032_0005), Ok(vec![record])], key),
        TwinReadback::Found(record)
    );
    assert_eq!(
        classify_twin_readback(&[Ok(vec![record]), Err(0x8032_0005)], key),
        TwinReadback::Found(record)
    );
}

#[skuld::test]
fn a_read_back_with_no_view_at_all_is_unreadable_and_never_absent() {
    // "No readable view holds it" is vacuously true of nothing read, and the
    // vacuous reading is the one that fails an engage — the same trap
    // `sibling_evidence` refuses for an empty sibling set.
    assert_eq!(
        classify_twin_readback(&[], LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[0]),
        TwinReadback::Unreadable
    );
    assert_eq!(
        classify_twin_readback(
            &[Err(0x8032_0005), Err(0x8032_0005)],
            LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[0]
        ),
        TwinReadback::Unreadable
    );
}

#[skuld::test]
fn an_unhealthy_twin_is_still_found_so_the_health_checks_can_reject_it() {
    // `Found` is about the KEY, not about the object's health: a disabled or
    // non-boot-time record must reach `verify_boottime_twins`'s flag checks
    // rather than being classified away as absent, or the two failure messages
    // collapse into one that names the wrong cause.
    let key = LOCKDOWN_BOOTTIME_BLOCK_ALL_GUIDS[0];
    let mut sick = healthy(key);
    sick.flags = FWPM_FILTER_FLAG_DISABLED.0;
    assert_eq!(
        classify_twin_readback(&[Ok(vec![sick]), Ok(vec![])], key),
        TwinReadback::Found(sick)
    );
}

#[skuld::test]
fn a_platform_that_arms_boot_time_keys_also_sweeps_them() {
    // The flag `commit_and_record` reads to decide whether an engage has a `boottime_witness` to record. The record is
    // only useful if some sweep can also produce a `WitnessUpdate` for it, and that needs a boot-time key in the list.
    let swept_boot_time: Vec<String> = lockdown_keys()
        .iter()
        .filter(|key| key.lifetime().key_lifetime() == KeyLifetime::BootTime)
        .map(|key| key.label())
        .collect();
    assert_eq!(
        swept_boot_time,
        TWINS.map(|(label, _)| label),
        "every twin this platform arms must also be a key some sweep observes"
    );
    assert_eq!(
        STANDING_COVER_ARMS_BOOT_TIME,
        !swept_boot_time.is_empty(),
        "a platform that says it arms boot-time keys must sweep at least one"
    );
}

/// A sweep that is cut off leaves the keys after that point. A block without the permits of the link would cost the
/// computer its address, and permits without a block are found by the next start.
#[skuld::test]
fn a_sweep_deletes_the_permits_of_the_link_last() {
    let swept = swept_lockdown_guids();
    let (first, last) = swept.split_at(swept.len() - LEFT_BY_OLDER_RELEASES.len());
    let left = LEFT_BY_OLDER_RELEASES.map(GUID::from_u128);
    assert!(last.iter().all(|guid| left.contains(guid)), "{last:?}");
    assert!(!first.iter().any(|guid| left.contains(guid)), "{first:?}");
}
