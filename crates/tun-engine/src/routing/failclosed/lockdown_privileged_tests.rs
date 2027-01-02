//! Privileged-lane real-engage verification for the standing lockdown cover and the transient block-until-connected
//! cover. Unlike the pure builder unit tests (`windows_tests` and `macos_tests`), these engage the real OS cover
//! (Windows: live FWPM; macOS: live pf) and prove at runtime that it is selective: it permits the configured server IP
//! and blocks all other egress, then restores on disengage. That catches the block-everything arbitration class of bug
//! (the permit must beat block-all) and proves no leak (a non-permitted host is blocked). It does not prove the
//! tunnel-permit rule is sensitive to the interface it names; `live_tun_permit_privileged_tests.rs` does, against two
//! live TUN devices.
//!
//! The probe is outbound egress, not inbound loopback: an egress kill switch governs outbound flows, and the GitHub
//! Actions Windows runner's firewall drops inbound loopback to the test exe, so a pre-cover baseline connect to a local
//! listener times out even with no cover. Outbound to a routable IP works on the runner.
//!
//! They run on the elevated `tun` lane only: the `TUN` label gates them so the unprivileged `SKULD_LABELS="!tun"` pass
//! excludes them and the `SKULD_LABELS="tun"` pass runs them (Windows under CI's elevated token, macOS under `sudo`).
//! They are not `#[ignore]`d and do not skip on missing privilege: a default `cargo nextest` run on an unelevated box
//! fails loud, and opting out is the explicit `!tun` filter.
//!
//! Cross-binary serialization for the global WFP/pf/TUN state these touch lives in `.config/nextest.toml`
//! (`global_net_state` test-group); skuld serializes across binaries too but does not own nextest's thread budget.
//!
//! COUPLED NAMES: that group's filter matches these tests by the name substrings `windows_lockdown_permits_server_ip_`,
//! `windows_lockdown_adopt_`, `macos_lockdown_permits_server_ip_`, `failclosed_permits_` (the transient-cover tests),
//! and `macos_lockdown_failed_engage_` (a ruleset that pf refuses). Renaming one without updating `.config/nextest.toml`
//! drops the test from the group, a silent cross-binary race with the bridge's live-egress `mod tun` e2es.
//!
//! The permitted, resolver and non-permitted targets must be addresses this host does not itself own (see `RESOLVER`'s
//! doc: on macOS/BSD a self-served target is silently exempted by `set skip on lo0` whether or not the resolver rule
//! works). That leaves a live-network dependency; `RESOLVER` shares PERMITTED's anycast network, and the
//! resolver-permit assertions cross-check against PERMITTED at the same instant so a general outage is not reported as
//! "the permit failed".

#[cfg(any(target_os = "windows", target_os = "macos"))]
use super::cover_oracle::{held_covers, permit_scenario};
#[cfg(target_os = "windows")]
use super::platform::keys::{lockdown_keys, Key, KeyKind};
use super::*;
use crate::device::TunIdentity;
#[cfg(target_os = "windows")]
use crate::link::Family;
#[cfg(target_os = "windows")]
use crate::test_utils::{EscapeGuard, RecordSpec};
use crate::{GLOBAL_NET_STATE, TUN};
#[cfg(any(target_os = "windows", target_os = "macos"))]
use hole_test_observability::egress::InCover;
#[cfg(target_os = "macos")]
use util::system_tool::SystemTool;

// Two routable anycast hosts on :443 (the runner has outbound internet). IP
// literals only — the cover blocks DNS, so a hostname connect would fail for the
// wrong reason. PERMITTED is engaged as the server IP; NON_PERMITTED proves the
// block holds.
#[cfg(any(target_os = "windows", target_os = "macos"))]
const PERMITTED: &str = "1.1.1.1:443";
// A third routable anycast host, standing in for the pinned DoH resolver: Cloudflare's secondary address (1.0.0.1,
// distinct from PERMITTED's 1.1.1.1). It shares PERMITTED's network, which has been the reliable one on this
// infrastructure. A fully self-served target is not used: on macOS/BSD a connect to any address the host owns is routed
// through `lo0` before it reaches the real interface, and `set skip on lo0` would exempt it, so the permit assertion
// would pass whether or not the resolver rule works.
#[cfg(any(target_os = "windows", target_os = "macos"))]
const RESOLVER: &str = "1.0.0.1:443";
// The SAME resolver host, but on its DNS-over-TLS port rather than 443 —
// Cloudflare serves both. Proves the resolver permit is scoped to TCP/443,
// not the whole IP: a permit that (wrongly) covered every port on RESOLVER
// would let this through too.
#[cfg(any(target_os = "windows", target_os = "macos"))]
const RESOLVER_OTHER_PORT: &str = "1.0.0.1:853";
#[cfg(any(target_os = "windows", target_os = "macos"))]
const NON_PERMITTED: &str = "8.8.8.8:443";
// Every host the scenarios claim a cover blocks, handed to the egress window: a block verdict is
// only evidence if the host answers with no cover, so each rerun waits for these as well.
#[cfg(any(target_os = "windows", target_os = "macos"))]
const BLOCKED: &[&str] = &[NON_PERMITTED];
#[cfg(any(target_os = "windows", target_os = "macos"))]
const RESOLVER_BLOCKED: &[&str] = &[RESOLVER_OTHER_PORT, NON_PERMITTED];

/// The precondition every test starts from: the targets answer and no cover is installed. A cover left
/// by an earlier test fails here at once instead of reading as a lost network.
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn wait_for_baseline(state_dir: &std::path::Path, targets: &[&str]) {
    hole_test_observability::egress::wait_for_egress("pre-cover baseline", targets, &|| held_covers(state_dir));
}

/// The lifted cover let egress back out: a lost network is waited out, a cover still installed (or a
/// block with the network up) fails at once.
#[cfg(any(target_os = "windows", target_os = "macos"))]
#[track_caller]
fn assert_restored(what: &str, targets: &[&str], state_dir: &std::path::Path) {
    hole_test_observability::egress::assert_egress_restored(what, targets, PERMITTED, &|| held_covers(state_dir));
}

/// The probes of the standing lockdown cover: the server permit answers, a non-permitted host is blocked.
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn server_permit_probes() -> InCover<'static> {
    InCover::new(
        PERMITTED,
        "server-IP permit must beat block-all (else the cover blocks everything)",
    )
    .blocked(
        NON_PERMITTED,
        "lockdown must block egress to a non-permitted host (leak!)",
    )
}

/// The probes of the transient cover: the server permit answers, a non-permitted host is blocked.
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn transient_probes() -> InCover<'static> {
    InCover::new(PERMITTED, "server-IP permit must beat block-all")
        .blocked(NON_PERMITTED, "transient cover must block a non-permitted host (leak!)")
}

/// The probes of the transient cover with a resolver permit: the server and the resolver answer, the
/// resolver's other port and a third host are blocked.
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn resolver_probes() -> InCover<'static> {
    InCover::new(PERMITTED, "server-IP permit must beat block-all")
        .answers(RESOLVER, "resolver-IP permit must beat block-all")
        .blocked(
            RESOLVER_OTHER_PORT,
            "the resolver permit must be scoped to TCP/443, not the whole IP (leak!)",
        )
        .blocked(
            NON_PERMITTED,
            "a third, non-permitted host must still be blocked (leak!)",
        )
}

/// Windows real-engage verification. Engages the REAL WFP lockdown cover with
/// `server_ip = 1.1.1.1` and proves it is SELECTIVE: egress to the permitted
/// server IP stays Ok (the permit beats block-all — the assertion that catches
/// the block-everything arbitration bug) while egress to a non-permitted host is
/// blocked at `ALE_AUTH_CONNECT` (no leak). Drop restores both.
///
/// The TUN permit names a LUID no interface has: the block/permit assertions don't depend on it, nor on a live
/// `hole-tun`. Whether the permit is sensitive to the interface it names is
/// falsified separately, against two real, live TUN devices, in
/// `live_tun_permit_privileged_tests.rs`. `serial = TUN` serializes against
/// other in-binary TUN tests; the cross-binary race with the bridge's
/// real-egress e2e is handled by the `global_net_state` test-group
/// (`.config/nextest.toml`).
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_permits_server_ip_and_blocks_other_egress() {
    let dir = tempfile::tempdir().unwrap();
    let server_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();

    // Baseline (PRE-cover): both hosts must be reachable. A failure here is a
    // network/reachability problem, not the cover — fail loud and self-validate the
    // probe so a network blip is never a false pass.
    wait_for_baseline(dir.path(), &[PERMITTED, NON_PERMITTED]);

    // Pre-engage, the OS must report a clean host. This is the assertion that
    // would have caught `lockdown_cover_present`'s hardcoded `true` — the value
    // that made a bridge with a wiped state dir sweep a live kill switch.
    assert_eq!(
        super::lockdown_cover_presence(dir.path()),
        crate::routing::CoverPresence::Absent,
        "pre-engage the firewall must report no lockdown cover"
    );

    // The cover blocks every control host, so the scenario vouches for the network with the permit it
    // holds, on both sides of the block probe; the verdict is judged after the cover is dropped.
    permit_scenario("lockdown permit", dir.path(), PERMITTED, BLOCKED, || {
        let cover = engage_lockdown(
            &CoverLock::acquire(dir.path()),
            server_ip,
            &TunIdentity::synthetic(1, "utun-absent"),
            None,
            None,
        )
        .expect("engage real WFP lockdown cover");

        assert_eq!(
            super::lockdown_cover_presence(dir.path()),
            crate::routing::CoverPresence::Live,
            "while the cover is held the firewall must report it present"
        );

        // Permit beats block-all (catches block-everything); a non-permitted host is blocked at
        // ALE_AUTH_CONNECT (no leak).
        let verdict = server_permit_probes().run();

        // Drop sweeps the lockdown filters (kind-aware Cover Drop).
        drop(cover);
        verdict
    });
    assert_restored(
        "disengage must restore egress to the previously-blocked host",
        &[NON_PERMITTED],
        dir.path(),
    );
    assert_eq!(
        super::lockdown_cover_presence(dir.path()),
        crate::routing::CoverPresence::Absent,
        "after the guard drops the firewall must report the cover gone"
    );
}

/// A start after a crash finds the block up and, in it, the permit for the tunnel adapter of the run before. That permit
/// names the adapter by its LUID, and Windows gives a freed LUID to another program's adapter.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_adopt_deletes_the_tunnel_permit_and_keeps_the_block() {
    use super::platform::boottime_probe::held_lockdown_filters;

    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-adopt-recovery.txt",
        what: "windows_lockdown_adopt",
    });
    let lock = CoverLock::acquire(guard.state_dir());
    let server_ip: std::net::IpAddr = "192.0.2.1".parse().expect("literal");
    let tun = TunIdentity::synthetic(1, "hole-tun");
    let cover = engage_lockdown(&lock, server_ip, &tun, None, None).expect("engage real WFP lockdown cover");

    let engaged = held_lockdown_filters();
    recover_lockdown(&lock, crate::routing::CoverRecovery::Adopt);
    let adopted = held_lockdown_filters();
    drop(cover);

    assert_eq!(engaged, whole_cover(), "HARNESS: the engaged cover");
    let mut without_the_tunnel = whole_cover();
    without_the_tunnel.retain(|key| key.kind != KeyKind::Tun);
    assert_eq!(adopted, without_the_tunnel, "the cover after the start");
}

/// The keys of the cover to an IPv4 server with no program of its own, as `held_lockdown_filters` lists them.
#[cfg(target_os = "windows")]
fn whole_cover() -> Vec<Key> {
    lockdown_keys()
        .into_iter()
        .filter(|key| match key.kind {
            KeyKind::Server => key.family == Family::V4,
            KeyKind::Programs => false,
            KeyKind::OlderProgram(_) => false,
            _ => true,
        })
        .collect()
}

/// Load the filters of a cover to an IPv4 server whose kind is `wanted`, and for `wanted` slots of older releases the
/// permit that they have there for one program, here this one.
#[cfg(target_os = "windows")]
fn load(wanted: impl Fn(&Key) -> bool) {
    use super::platform::{app_id::ProgramIds, boottime_probe, build_lockdown_spec};

    let this = ProgramIds::of(&this_program());
    let filters = build_lockdown_spec("192.0.2.1".parse().expect("literal"), 1, this.as_ref()).filters;
    for key in lockdown_keys().into_iter().filter(wanted) {
        let like = match key.kind {
            KeyKind::OlderProgram(_) => KeyKind::Programs,
            kind => kind,
        };
        let like = lockdown_keys()
            .into_iter()
            .find(|other| (other.kind, other.family) == (like, key.family))
            .expect("a key of the cover");
        // The cover is to an IPv4 server and has no permit for an IPv6 one.
        let Some(filter) = filters.iter().find(|filter| filter.guid == like.guid()) else {
            continue;
        };
        let mut filter = filter.clone();
        filter.guid = key.guid();
        boottime_probe::add(&filter)
            .expect("HARNESS: open WFP")
            .expect("HARNESS: load a filter of a cover");
    }
}

#[cfg(target_os = "windows")]
fn this_program() -> OwnPrograms {
    OwnPrograms::of_files(vec![std::env::current_exe().expect("HARNESS: this program's path")])
}

/// Which filter WFP holds under each of `keys`. It gives every filter an id of its own.
#[cfg(target_os = "windows")]
fn filter_ids(keys: Vec<Key>) -> Vec<(Key, Option<u64>)> {
    let id = |key: Key| {
        super::platform::boottime_probe::get_by_key(key.guid())
            .expect("HARNESS: open WFP")
            .1
            .map(|held| held.filter_id)
    };
    keys.into_iter().map(|key| (key, id(key))).collect()
}

/// Whether releases up to 0.7.2 do not have this key.
#[cfg(target_os = "windows")]
fn is_newer_permit(key: &Key) -> bool {
    matches!(key.kind, KeyKind::LoopbackGroup(_) | KeyKind::Link(..))
}

#[cfg(target_os = "windows")]
fn is_program(key: &Key) -> bool {
    matches!(key.kind, KeyKind::Programs | KeyKind::OlderProgram(_))
}

/// A cover of release 0.7.2 with a plugin: a permit for each of two programs, and none for the link. A refresh names
/// Hole's programs in one filter and adds what a cover of this release has for the link. The floor and the permit for
/// the server are the same filters as before, and a second refresh changes nothing that is listed.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_adopt_and_a_refresh_bring_an_older_cover_up_to_date() {
    use super::platform::boottime_probe::held_lockdown_filters;

    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-adopt-refresh-recovery.txt",
        what: "windows_lockdown_adopt_and_a_refresh",
    });
    let lock = CoverLock::acquire(guard.state_dir());
    let older =
        |key: &Key| !is_newer_permit(key) && !matches!(key.kind, KeyKind::MulticastBlock | KeyKind::OlderProgram(2));
    load(older);
    recover_lockdown(&lock, crate::routing::CoverRecovery::Adopt);
    let adopted = filter_ids(lockdown_keys());

    admit_own_traffic(&lock, None).expect("a refresh for no programs");
    let after_none = filter_ids(lockdown_keys());
    admit_own_traffic(&lock, Some(&this_program())).expect("refresh the older cover");
    let refreshed = filter_ids(lockdown_keys());
    let held = held_lockdown_filters();
    admit_own_traffic(&lock, Some(&this_program())).expect("refresh the cover again");
    let held_again = held_lockdown_filters();

    let server_ip: std::net::IpAddr = "192.0.2.1".parse().expect("literal");
    let tun = TunIdentity::synthetic(1, "hole-tun");
    drop(
        engage_lockdown(&lock, server_ip, &tun, Some(&this_program()), None).expect("engage over the refreshed cover"),
    );
    let unblocked = held_lockdown_filters();

    assert_eq!(after_none, adopted, "a refresh for no programs");
    for ((key, old), (_, new)) in adopted.iter().zip(&refreshed) {
        let (was, is) = match key.kind {
            KeyKind::LoopbackFlag
            | KeyKind::LoopbackNet
            | KeyKind::LoopbackAccept
            | KeyKind::BlockAll
            | KeyKind::BootTimeBlockAll => {
                assert_eq!(new, old, "{key:?} is another filter");
                (true, true)
            }
            KeyKind::Server => {
                assert_eq!(new, old, "{key:?} is another filter");
                (key.family == Family::V4, key.family == Family::V4)
            }
            KeyKind::Tun => (false, false),
            KeyKind::Programs => {
                assert_ne!(new, old, "{key:?} is the old filter");
                (true, true)
            }
            KeyKind::OlderProgram(slot) => (slot == 1, false),
            KeyKind::MulticastBlock | KeyKind::LoopbackGroup(..) | KeyKind::Link(..) => (false, true),
            KeyKind::Transient(_) => panic!("{key:?} is of another cover"),
        };
        assert_eq!(
            (old.is_some(), new.is_some()),
            (was, is),
            "{key:?}: {old:?}, then {new:?}"
        );
    }
    assert_eq!(held_again, held, "a second refresh");
    assert_eq!(unblocked, [], "the cover once it is lifted");
}

/// Without a block there is nothing to let a program out of, and what a refresh loaded would stay behind. The permits that
/// an older release leaves are no block.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_adopt_has_nothing_to_refresh_where_no_block_stands() {
    use super::platform::boottime_probe::held_lockdown_filters;

    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-adopt-nothing-recovery.txt",
        what: "windows_lockdown_adopt_has_nothing_to_refresh",
    });
    let lock = CoverLock::acquire(guard.state_dir());
    admit_own_traffic(&lock, Some(&this_program())).expect("a refresh with no cover");
    let held = held_lockdown_filters();

    load(is_newer_permit);
    let left = filter_ids(lockdown_keys());
    admit_own_traffic(&lock, Some(&this_program())).expect("a refresh beside permits alone");
    let after = filter_ids(lockdown_keys());
    super::recover_cover(&lock, false);

    assert_eq!(held, []);
    assert_eq!(after, left);
}

/// A cover that a Hole before the permits for the link loaded: a start of this one leaves it as it is, and the next
/// connect adds them. What the connect added goes with the cover.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_adopt_of_an_older_cover_gets_the_link_permits_at_the_next_connect() {
    use super::platform::boottime_probe::held_lockdown_filters;

    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-adopt-older-recovery.txt",
        what: "windows_lockdown_adopt_of_an_older_cover",
    });
    let lock = CoverLock::acquire(guard.state_dir());
    let server_ip: std::net::IpAddr = "192.0.2.1".parse().expect("literal");
    let tun = TunIdentity::synthetic(1, "hole-tun");
    let older = |key: &Key| !is_newer_permit(key) && !is_program(key) && key.kind != KeyKind::MulticastBlock;
    load(older);

    recover_lockdown(&lock, crate::routing::CoverRecovery::Adopt);
    let started = held_lockdown_filters();
    let cover = engage_lockdown(&lock, server_ip, &tun, None, None).expect("engage over the older cover");
    let connected = held_lockdown_filters();
    drop(cover);
    let unblocked = held_lockdown_filters();

    let mut expected = whole_cover();
    expected.retain(|key| older(key) && key.kind != KeyKind::Tun);
    assert_eq!(started, expected, "the older cover after a start");
    assert_eq!(connected, whole_cover(), "the cover after a connect");
    assert_eq!(unblocked, [], "the cover once it is lifted");
}

/// What a release without the keys of the link permits leaves when it lifts a cover of this one: the permits, and nothing
/// that blocks. They are no cover under any intent, and a start removes them, and with them all that Hole had in the
/// firewall.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn lockdown_link_global_net_state_permits_left_behind_are_no_cover_and_a_start_removes_them() {
    use super::cover_oracle::held_covers;
    use super::platform::boottime_probe::held_lockdown_filters;
    use crate::routing::{decide_cover_recovery, CoverPresence, CoverRecovery};
    use lockdown_state::Intent;

    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-adopt-leftover-recovery.txt",
        what: "lockdown_link_global_net_state_permits_left_behind",
    });
    let lock = CoverLock::acquire(guard.state_dir());
    let mut left = whole_cover();
    left.retain(is_newer_permit);

    for intent in [Intent::On, Intent::Off, Intent::Unset, Intent::Unreadable] {
        load(is_newer_permit);
        let before = held_lockdown_filters();
        let presence = super::lockdown_cover_presence(guard.state_dir());
        let decision = decide_cover_recovery(intent, presence);
        recover_lockdown(&lock, decision.action);
        super::recover_cover(&lock, false);
        let after = held_covers(guard.state_dir());

        assert_eq!(before, left, "HARNESS: the permits");
        assert_eq!(presence, CoverPresence::Absent, "{intent:?}");
        assert_eq!(
            (decision.action, decision.record_intent_on),
            (CoverRecovery::Noop, false),
            "{intent:?}"
        );
        assert_eq!(after, None, "{intent:?}");
    }
}

/// The same start beside a cover that stands, which may be that of a bridge with another state folder: its permits stay.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn lockdown_link_global_net_state_permits_of_a_standing_cover_stay_at_a_start() {
    use super::platform::boottime_probe::held_lockdown_filters;

    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-adopt-beside-recovery.txt",
        what: "lockdown_link_global_net_state_permits_of_a_standing_cover",
    });
    let lock = CoverLock::acquire(guard.state_dir());
    let server_ip: std::net::IpAddr = "192.0.2.1".parse().expect("literal");
    let tun = TunIdentity::synthetic(1, "hole-tun");
    let cover = engage_lockdown(&lock, server_ip, &tun, None, None).expect("engage real WFP lockdown cover");
    recover_lockdown(&lock, crate::routing::CoverRecovery::Noop);
    let held = held_lockdown_filters();
    drop(cover);

    assert_eq!(held, whole_cover());
}

/// A connect to another server over the cover that stands: the whole cover stands again, and every filter but the floor is
/// a new one, so none of an earlier release's or connect's is kept.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_lockdown_adopt_and_a_second_connect_replace_all_but_the_floor() {
    use super::platform::boottime_probe::held_lockdown_filters;

    let guard = EscapeGuard::with_temp_dir(&RecordSpec {
        file_name: "hole-lockdown-adopt-again-recovery.txt",
        what: "windows_lockdown_adopt_and_a_second_connect",
    });
    let lock = CoverLock::acquire(guard.state_dir());
    let servers: [std::net::IpAddr; 2] = ["192.0.2.1", "192.0.2.2"].map(|ip| ip.parse().expect("literal"));
    let tun = TunIdentity::synthetic(1, "hole-tun");

    let first = engage_lockdown(&lock, servers[0], &tun, None, None).expect("engage real WFP lockdown cover");
    let before = filter_ids(whole_cover());
    recover_lockdown(&lock, crate::routing::CoverRecovery::Adopt);
    let adopted = filter_ids(whole_cover());
    let second = engage_lockdown(&lock, servers[1], &tun, None, None).expect("engage over the standing cover");
    let held = held_lockdown_filters();
    let after = filter_ids(whole_cover());
    drop(first);
    drop(second);
    let unblocked = held_lockdown_filters();

    let of_the_tunnel = |(key, _): &(Key, Option<u64>)| key.kind == KeyKind::Tun;
    assert!(before.iter().all(|(_, id)| id.is_some()), "HARNESS: {before:?}");
    for (old, new) in before.iter().zip(&adopted).filter(|(old, _)| !of_the_tunnel(old)) {
        assert_eq!(new, old, "a start leaves it as it is");
    }
    assert_eq!(held, whole_cover(), "the cover after the second connect");
    for ((key, old), (_, new)) in before.iter().zip(&after) {
        let kept = matches!(
            key.kind,
            KeyKind::LoopbackFlag | KeyKind::LoopbackNet | KeyKind::LoopbackAccept | KeyKind::BlockAll
        );
        assert_eq!(old == new, kept, "{key:?}: {old:?}, then {new:?}");
    }
    assert_eq!(unblocked, [], "the cover once it is lifted");
}

/// macOS real-engage verification. Engages the REAL pf lockdown cover (an
/// authoritative main-ruleset replace: `block drop out quick all` with earlier
/// `quick` permits for loopback, the TUN, and the server IP — no anchor, so
/// there is no inert-anchor failure mode) with `server_ip = 1.1.1.1` and proves
/// (a) the live ruleset carries our block rule, (b) it is SELECTIVE — egress to
/// the server IP stays Ok while a non-permitted host is dropped, and (c) Drop
/// restores the pre-lockdown snapshot.
///
/// No live utun is needed: `pass out quick on <tun-absent>` simply never matches,
/// so the block rule governs the probed egress. Whether the permit is
/// sensitive to the interface it names — the realistic failure mode once the
/// TUN name is kernel-assigned, where the named interface exists but is the
/// WRONG one — is falsified separately, against two real, live `utunN`
/// devices, in
/// `live_tun_permit_privileged_tests.rs`. `serial = TUN` + the
/// `global_net_state` test-group serialize the process-global pf state:
/// `pfctl -E`/`-X` is refcounted and the main ruleset is host-wide, so a
/// concurrent cover test would race the snapshot restore.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_permits_server_ip_blocks_other_egress_and_restores() {
    let dir = tempfile::tempdir().unwrap();
    let server_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();

    // Baseline (PRE-cover): both hosts must be reachable. A failure here is a
    // network/reachability problem, not the cover — fail loud and self-validate the
    // probe so a network blip is never a false pass.
    wait_for_baseline(dir.path(), &[PERMITTED, NON_PERMITTED]);

    assert_eq!(
        super::lockdown_cover_presence(dir.path()),
        crate::routing::CoverPresence::Absent,
        "pre-engage pf must report no lockdown cover"
    );

    permit_scenario("lockdown permit", dir.path(), PERMITTED, BLOCKED, || {
        let cover = engage_lockdown(
            &CoverLock::acquire(dir.path()),
            server_ip,
            &TunIdentity::synthetic(1, "utun-absent"),
            None,
            None,
        )
        .expect("engage real pf lockdown cover");

        // (a) The live main ruleset carries our authoritative block rule.
        let sr = SystemTool::Pfctl.command().unwrap().args(["-sr"]).output().unwrap();
        let rules = String::from_utf8_lossy(&sr.stdout);
        assert!(
            rules.contains("block drop out quick all"),
            "main ruleset must carry the lockdown block (else inert):\n{rules}"
        );

        // (a2) The self-capture guard recognises Hole's rules in the listing a real pf prints.
        assert!(
            super::platform::ruleset_carries_our_label(&rules),
            "`pfctl -sr` must show the cover's label, or an engage over it saves Hole's block as the host's:\n{rules}"
        );

        // (a3) The label really loaded, and `pfctl -s labels` really lists it. Every
        // macOS `Live` in this feature flows through this one measurement, so a
        // failure here means the intent repair is dead code that still passes its
        // unit tests — fix the ruleset, never relax this.
        let labels = SystemTool::Pfctl
            .command()
            .unwrap()
            .args(["-s", "labels"])
            .output()
            .unwrap();
        let labels = String::from_utf8_lossy(&labels.stdout);
        assert!(
            super::platform::labels_listing_carries_our_label(&labels),
            "`pfctl -s labels` must list {:?} while the cover is held:\n{labels}",
            super::platform::LOCKDOWN_PF_LABEL
        );
        assert_eq!(
            super::lockdown_cover_presence(dir.path()),
            crate::routing::CoverPresence::Live,
            "while the cover is held pf must report it present"
        );

        // (b) Selective: permit beats block (server IP reachable), non-permitted blocked.
        let verdict = server_permit_probes().run();

        // (c) Drop restores the pre-lockdown snapshot: block rule gone.
        drop(cover);
        verdict?;
        let after = SystemTool::Pfctl.command().unwrap().args(["-sr"]).output().unwrap();
        assert!(
            !String::from_utf8_lossy(&after.stdout).contains("block drop out quick all"),
            "snapshot restore must remove our lockdown block rule"
        );
        Ok(())
    });
    assert_restored(
        "disengage must restore egress to the previously-blocked host",
        &[NON_PERMITTED],
        dir.path(),
    );
    // Exercises BOTH halves of the fold: the label is gone from pf AND
    // `disengage_lockdown` cleared the state file.
    assert_eq!(
        super::lockdown_cover_presence(dir.path()),
        crate::routing::CoverPresence::Absent,
        "after the guard drops, neither pf nor the state file may report a cover"
    );
}

/// Proves the boot-time reconciliation actually rearms a real host, not
/// just decides to in a mock: engage the standing cover for real, simulate
/// what a reboot does to pf (disable + flush the loaded ruleset, but leave
/// `bridge-lockdown-pf.json` on disk — a reboot resets pf, not the
/// filesystem), then drive the SAME production sequence startup takes
/// (`decide_cover_recovery` → `recover_lockdown` → the re-engage
/// `reconcile_once`'s `Cover(Engage)` phase triggers via `start_cancellable`,
/// represented here directly by a second `engage_lockdown` call since this
/// test targets the pf mechanics, not the whole bridge process) and assert
/// egress is blocked again.
///
/// `recover_lockdown`'s `Adopt` arm performs no direct pf mutation by design
/// (its own doc: "the next connect's `engage_lockdown` re-enables pf and
/// reloads a live ruleset") — the rearm is `engage_pf_action`'s `Reenable`
/// case, already pinned unprivileged by
/// `engage_action_persisted_but_pf_disabled_reenables` in `macos_tests.rs`.
/// This test is the one thing that unit test cannot prove: that calling
/// `engage_lockdown` again after a REAL pf reset actually reopens a live,
/// blocking ruleset on this host, not merely a decision table entry.
///
/// The simulated reset is a real `pfctl -F all` plus `pfctl -d`, which clears the host's whole pf state, so this test
/// must never run beside another that touches pf.
///
/// **Disclosed: this simulates a reboot's effect on pf, it does not perform
/// one.** CI cannot reboot its runners; an unverifiable claim ("survives a
/// real reboot") would be worse than this disclosed proxy for it.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn a_simulated_reboot_rearms_the_cover() {
    let dir = tempfile::tempdir().unwrap();
    let server_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();

    wait_for_baseline(dir.path(), &[PERMITTED, NON_PERMITTED]);

    permit_scenario("rearm", dir.path(), PERMITTED, BLOCKED, || {
        // First engage: FreshEnable (no persisted state yet).
        let cover = engage_lockdown(
            &CoverLock::acquire(dir.path()),
            server_ip,
            &TunIdentity::synthetic(1, "utun-absent"),
            None,
            None,
        )
        .expect("engage real pf lockdown cover");
        // The cover is released by its guard on this early return, as on every other.
        InCover::new(
            PERMITTED,
            "the server-IP permit must hold before the reboot is simulated",
        )
        .blocked(
            NON_PERMITTED,
            "sanity: the cover must actually be blocking before the reboot is simulated",
        )
        .run()?;

        // Simulate the reboot's effect on pf: flush every loaded rule/state, then
        // disable pf and drop its refcount to 0 — the two things a reboot resets.
        // `bridge-lockdown-pf.json` is untouched, exactly like a real reboot: the
        // OS state is gone, the filesystem is not.
        SystemTool::Pfctl
            .command()
            .unwrap()
            .args(["-F", "all"])
            .output()
            .expect("pfctl -F all");
        SystemTool::Pfctl
            .command()
            .unwrap()
            .args(["-d"])
            .output()
            .expect("pfctl -d");
        // std::mem::forget was not used: `cover`'s Drop would call
        // `disengage_lockdown`, which would (correctly) no-op against the
        // already-torn-down pf state below and clear the state file this test
        // needs to survive — so the simulated reboot must happen, and be
        // confirmed, before `cover` is allowed to drop. Confirmed here rather than
        // assumed: a failure to actually reset pf would make every assertion below
        // vacuous.
        let info = SystemTool::Pfctl
            .command()
            .unwrap()
            .args(["-s", "info"])
            .output()
            .expect("pfctl -s info");
        assert!(
            !super::platform::parse_pf_enabled(&String::from_utf8_lossy(&info.stdout)),
            "the simulated reboot must actually leave pf disabled"
        );
        // The record deliberately survives the simulated reboot, so the oracle is pf's live ruleset alone.
        hole_test_observability::egress::assert_egress_restored(
            "the simulated reboot must actually reopen egress, else re-blocking it below proves nothing new",
            &[NON_PERMITTED],
            PERMITTED,
            &|| {
                let labels = SystemTool::Pfctl
                    .command()
                    .unwrap()
                    .args(["-s", "labels"])
                    .output()
                    .unwrap();
                super::platform::labels_listing_carries_our_label(&String::from_utf8_lossy(&labels.stdout))
                    .then(|| "the lockdown label in pf's live ruleset".to_string())
            },
        );

        // The production sequence startup takes: recovery measures presence and
        // decides, then reconciliation re-engages.
        let presence = super::lockdown_cover_presence(dir.path());
        assert_eq!(
            presence,
            crate::routing::CoverPresence::Recorded { os_answered: true },
            "post-reboot the label is gone from a disabled pf — only the state file's record survives"
        );
        let decision = crate::routing::decide_cover_recovery(lockdown_state::Intent::On, presence);
        assert_eq!(
            decision.action,
            crate::routing::CoverRecovery::Adopt,
            "an On intent with a recorded-but-unconfirmed cover must adopt, not sweep, across the simulated reboot"
        );
        recover_lockdown(&CoverLock::acquire(dir.path()), decision.action);

        // The rearm itself: same call `start_cancellable`'s `standing_cover_expected`
        // gate makes on a persisted `Connected` target, driven directly here.
        let rearmed = engage_lockdown(
            &CoverLock::acquire(dir.path()),
            server_ip,
            &TunIdentity::synthetic(1, "utun-absent"),
            None,
            None,
        )
        .expect("re-engage after simulated reboot");

        let verdict = InCover::new(
            PERMITTED,
            "the server-IP permit must still beat block-all after the rearm",
        )
        .blocked(
            NON_PERMITTED,
            "a post-reboot reconciliation must rearm the block, not leave the host fail-open",
        )
        .run();

        // `rearmed`'s install is the latest, so its drop disengages: it clears the
        // state file and restores the host. `cover` is the pre-reboot install, a
        // stale stamp after the re-engage, so its later drop deletes nothing. No
        // manual cleanup is needed.
        drop(rearmed);
        drop(cover);
        verdict
    });
    assert_restored(
        "the final disengage must restore egress to the previously-blocked host",
        &[NON_PERMITTED],
        dir.path(),
    );
}

/// What a real pf keeps of a cover when it refuses the ruleset of the next one: all of it. The interface name makes a
/// rule that `pfctl` cannot parse.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_failed_engage_leaves_the_cover_in_force() {
    let dir = tempfile::tempdir().unwrap();
    wait_for_baseline(dir.path(), &[PERMITTED, NON_PERMITTED]);

    permit_scenario("a refused re-engage", dir.path(), PERMITTED, BLOCKED, || {
        let engage = |tun_name: &str| {
            engage_lockdown(
                &CoverLock::acquire(dir.path()),
                "1.1.1.1".parse().unwrap(),
                &TunIdentity::synthetic(1, tun_name),
                None,
                None,
            )
        };
        let found = || {
            let rules = SystemTool::Pfctl.command().unwrap().args(["-sr"]).output().unwrap();
            let record = std::fs::read_to_string(dir.path().join("bridge-lockdown-pf.json")).unwrap();
            (String::from_utf8(rules.stdout).unwrap(), record)
        };
        let first = engage("utun-absent").expect("engage real pf lockdown cover");
        let before = found();

        assert!(engage("not an interface").is_err(), "pf cannot parse that rule");

        assert_eq!(found(), before, "the rules in force and the record");
        assert_eq!(
            super::lockdown_cover_presence(dir.path()),
            crate::routing::CoverPresence::Live
        );
        assert!(
            crate::routing::CoverGuard::is_current(&first),
            "the cover is still the first engage's to lift"
        );
        let verdict = server_permit_probes().run();
        drop(first);
        verdict
    });
    assert_restored(
        "the first cover's disengage must restore egress",
        &[NON_PERMITTED],
        dir.path(),
    );
}

#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_lockdown_failed_engage_over_no_cover_leaves_none() {
    let dir = tempfile::tempdir().unwrap();
    wait_for_baseline(dir.path(), &[NON_PERMITTED]);

    let refused = engage_lockdown(
        &CoverLock::acquire(dir.path()),
        "1.1.1.1".parse().unwrap(),
        &TunIdentity::synthetic(1, "not an interface"),
        None,
        None,
    );

    assert!(refused.is_err(), "pf cannot parse that rule");
    assert_eq!(
        super::lockdown_cover_presence(dir.path()),
        crate::routing::CoverPresence::Absent
    );
    assert_restored("nothing was blocked before", &[NON_PERMITTED], dir.path());
}

/// Windows real-engage verification for the transient block-until-connected
/// cover. Engages the REAL WFP transient cover with `server_ip = 1.1.1.1` and
/// proves it is SELECTIVE: egress to the permitted server IP stays Ok (the permit
/// beats block-all — catches the block-everything arbitration bug) while a
/// non-permitted host is blocked (no leak). Drop restores egress.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_failclosed_permits_server_blocks_other_egress() {
    let dir = tempfile::tempdir().unwrap();
    let server_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();

    // Baseline (PRE-cover): both hosts reachable — self-validates the probe so a
    // network blip is never a false pass.
    wait_for_baseline(dir.path(), &[PERMITTED, NON_PERMITTED]);

    permit_scenario("transient permit", dir.path(), PERMITTED, BLOCKED, || {
        let cover =
            engage(&CoverLock::acquire(dir.path()), server_ip, None, None).expect("engage real WFP transient cover");

        let verdict = transient_probes().run();

        drop(cover);
        verdict
    });
    assert_restored("disengage must restore egress", &[NON_PERMITTED], dir.path());
}

/// Real-engage verification that the OPTIONAL resolver permit is
/// real and selective: with `resolver_ip = Some`, both the server AND the
/// resolver stay reachable while a THIRD, non-permitted host is still
/// blocked — proving the widening is exactly one address, not a leak. Also
/// proves the permit is scoped to TCP/443, not the whole resolver IP: the
/// SAME resolver on a different port stays blocked.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn windows_failclosed_permits_resolver_blocks_other_egress() {
    let dir = tempfile::tempdir().unwrap();
    let server_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();
    let resolver_ip: std::net::IpAddr = "1.0.0.1".parse().unwrap();

    wait_for_baseline(dir.path(), &[PERMITTED, RESOLVER, RESOLVER_OTHER_PORT, NON_PERMITTED]);

    permit_scenario(
        "transient resolver permit",
        dir.path(),
        PERMITTED,
        RESOLVER_BLOCKED,
        || {
            let cover = engage(&CoverLock::acquire(dir.path()), server_ip, Some(resolver_ip), None)
                .expect("engage real WFP transient cover with a resolver permit");

            let verdict = resolver_probes().run();

            drop(cover);
            verdict
        },
    );
    assert_restored(
        "disengage must restore egress",
        &[NON_PERMITTED, RESOLVER_OTHER_PORT],
        dir.path(),
    );
}

/// macOS real-engage verification for the transient block-until-connected cover.
/// Engages the REAL pf transient cover (`block out all` with `quick` permits for
/// loopback and the server IP), proves (a) the live ruleset carries our block,
/// (b) it is SELECTIVE, and (c) Drop restores `/etc/pf.conf`.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_failclosed_permits_server_blocks_other_egress() {
    let dir = tempfile::tempdir().unwrap();
    let server_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();

    wait_for_baseline(dir.path(), &[PERMITTED, NON_PERMITTED]);

    permit_scenario("transient permit", dir.path(), PERMITTED, BLOCKED, || {
        let cover =
            engage(&CoverLock::acquire(dir.path()), server_ip, None, None).expect("engage real pf transient cover");

        // (a) The live ruleset carries our block-all.
        let sr = SystemTool::Pfctl.command().unwrap().args(["-sr"]).output().unwrap();
        let rules = String::from_utf8_lossy(&sr.stdout);
        assert!(
            rules.contains("block") && rules.contains("all"),
            "ruleset must carry the block:\n{rules}"
        );

        let verdict = transient_probes().run();

        // (c) Drop restores /etc/pf.conf: egress restored.
        drop(cover);
        verdict
    });
    assert_restored("disengage must restore egress", &[NON_PERMITTED], dir.path());
}

/// macOS counterpart of `windows_failclosed_permits_resolver_blocks_other_egress`.
/// Also proves the permit is scoped to TCP/443, not the whole resolver IP: the
/// SAME resolver on a different port stays blocked.
#[cfg(target_os = "macos")]
#[skuld::test(labels = [TUN, GLOBAL_NET_STATE], serial = TUN)]
fn macos_failclosed_permits_resolver_blocks_other_egress() {
    let dir = tempfile::tempdir().unwrap();
    let server_ip: std::net::IpAddr = "1.1.1.1".parse().unwrap();
    let resolver_ip: std::net::IpAddr = "1.0.0.1".parse().unwrap();

    wait_for_baseline(dir.path(), &[PERMITTED, RESOLVER, RESOLVER_OTHER_PORT, NON_PERMITTED]);

    permit_scenario(
        "transient resolver permit",
        dir.path(),
        PERMITTED,
        RESOLVER_BLOCKED,
        || {
            let cover = engage(&CoverLock::acquire(dir.path()), server_ip, Some(resolver_ip), None)
                .expect("engage real pf transient cover with a resolver permit");

            let sr = SystemTool::Pfctl.command().unwrap().args(["-sr"]).output().unwrap();
            let rules = String::from_utf8_lossy(&sr.stdout);
            assert!(
                rules.contains("1.0.0.1"),
                "live ruleset must carry the resolver permit:\n{rules}"
            );

            let verdict = resolver_probes().run();

            drop(cover);
            verdict
        },
    );
    assert_restored(
        "disengage must restore egress",
        &[NON_PERMITTED, RESOLVER_OTHER_PORT],
        dir.path(),
    );
}
