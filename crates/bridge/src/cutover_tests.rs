use super::*;
use crate::own_folders::own_folders_tests::let_others_in;
use crate::own_folders::service::{service_tests::Service, ServiceFolder};
use crate::state_layout::StateLayout;
#[cfg(target_os = "windows")]
use crate::test_support::skuld_fixtures::TUN;
use crate::test_support::{old_records, state_lock};
use hole_common::layout::FolderLayout;

#[skuld::test]
fn service_state_dir_matches_install_convention() {
    let d = service_state_dir();
    #[cfg(target_os = "windows")]
    assert!(
        d.ends_with("hole\\state") || d.ends_with("hole/state"),
        "windows service state dir under ProgramData\\hole\\state: {d:?}"
    );
    #[cfg(not(target_os = "windows"))]
    assert_eq!(d, std::path::PathBuf::from("/var/db/hole/state"));
}

// `bridge unlock` ordering: the escape hatch must actually disengage the cover
// before flipping intent off, or fail loud. A swallowed disengage failure would
// leave the cover engaged (egress blocked) while intent reads off — misleading.
use tun_engine::routing::failclosed::{lockdown_state, CoverLock};

/// A state folder that is right, in a folder that is.
struct StateDir(Service);

impl StateDir {
    fn new() -> StateDir {
        let service = Service::new();
        service::open_state(&service.own).unwrap();
        StateDir(service)
    }

    fn path(&self) -> &std::path::Path {
        &self.0.own.state
    }
}

/// [`unlock_in`] a state folder that is right.
fn unlock_with(
    dir: &StateDir,
    release: impl FnOnce(&CoverLock) -> Result<Clearance, ReleaseError>,
) -> Result<Clearance, UnlockError> {
    unlock_in(&dir.0.own, true, |lock, records| {
        assert_eq!(records, CoverRecords::Used);
        release(lock)
    })
}

/// [`release_covers_in`] a state folder that is right.
fn release_covers_with(
    dir: &StateDir,
    peers: &[std::path::PathBuf],
    release: impl FnOnce(&CoverLock) -> std::io::Result<Clearance>,
) -> std::io::Result<Clearance> {
    let released = release_covers_in(&dir.0.own, peers, true, |lock, records| {
        assert_eq!(records, CoverRecords::Used);
        release(lock)
    });
    match released {
        Ok(released) => {
            assert!(released.unsaved.is_none() && !released.a_bridge_started);
            Ok(released.clearance)
        }
        Err(NotReleased::Failed(e)) => Err(e),
        Err(e @ NotReleased::NotElevated) => panic!("{e}"),
    }
}

fn not_released(failed: Vec<CoverKind>) -> ReleaseError {
    ReleaseError {
        failed,
        cause: tun_engine::RoutingError::RouteSetup("cannot disengage / not elevated".into()),
    }
}

/// The bridge's own Unblock has the same row, in `ipc_tests/system_startup_tests.rs`.
#[skuld::test]
async fn a_start_after_an_unlock_stays_off() {
    use crate::boot_session::StartupChoice;
    use crate::reconciler::reconciler_tests::first_start_tests::{set_up, start};
    use hole_common::config::StartupBehavior;
    let dir = StateDir::new();
    set_up(dir.path(), &connected(), StartupBehavior::AlwaysConnect);
    let settings = || std::fs::read(dir.path().join(crate::settings::STATE_FILE_NAME)).unwrap();
    let before = settings();

    let _ = unlock_with(&dir, |_lock| Ok(Clearance::proven())).unwrap();

    assert_eq!(settings(), before, "the server and the choice are the person's");
    for (choice, connects) in [(StartupChoice::NotDue, false), (StartupChoice::Due, true)] {
        let (connected, _) = start(dir.path(), choice).await;
        assert_eq!(connected, connects, "{choice:?}");
    }
}

#[skuld::test]
fn unlock_failing_disengage_does_not_flip_intent() {
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    crate::target::apply(dir.path(), &crate::test_support::OWN, |_| connected()).unwrap();

    let result = unlock_with(&dir, |_lock| Err(not_released(vec![CoverKind::Transient])));

    let Err(UnlockError::Release { error: e, .. }) = result else {
        panic!("unlock must fail loud when it cannot disengage: {result:?}");
    };
    assert_eq!(e.failed, [CoverKind::Transient]);
    assert_eq!(
        crate::target::load(dir.path()),
        crate::target::Target::Off,
        "the next start then lifts the cover, unless its startup choice makes it connect"
    );
    assert!(
        lockdown_state::load_enabled(dir.path()),
        "intent must stay ON when the cover could not be disengaged"
    );
}

#[skuld::test]
fn unlock_over_a_stranger_the_firewall_would_not_delete_still_turns_the_intent_off_and_names_it() {
    // A live boot-time filter blocks nothing once BFE has started, so a refused delete of an unrecognised one must
    // not keep the kill switch's intent on: the next start would re-engage it, a lockout over a filter that does
    // nothing. The sweep hands back the refusal in its clearance, and the operator is told which filter.
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
    let guid = "unrecognised boot-time filter {7a110000-0000-4000-8000-000000000001}";

    let clearance = unlock_with(&dir, |_lock| {
        Ok(Clearance::from_observations(
            &[KeyObservation {
                key: guid.into(),
                lifetime: KeyLifetime::BootTime,
                outcome: KeyOutcome::Failed,
                role: KeyRole::Unlisted,
                code: Some(5),
            }],
            ArmingWitness::Unset,
        ))
    })
    .expect("a refused stranger delete is not a failed unlock");

    assert!(!lockdown_state::load_enabled(dir.path()), "the intent must flip off");
    let report = release_clearance_report(&clearance, RUNNING_VERSION).expect("the refusal is reported");
    assert!(report.contains(guid), "{report}");
}

/// A clearance whose only finding is an unrecognised boot-time filter the OS refused to delete, with `code`.
fn refused_stranger_clearance(code: Option<u32>) -> Clearance {
    Clearance::from_observations(
        &[KeyObservation {
            key: "unrecognised boot-time filter {7a110000-0000-4000-8000-000000000001}".into(),
            lifetime: KeyLifetime::BootTime,
            outcome: KeyOutcome::Failed,
            role: KeyRole::Unlisted,
            code,
        }],
        ArmingWitness::Unset,
    )
}

#[skuld::test]
fn the_uninstall_gate_does_not_fail_over_a_stranger_the_firewall_would_not_delete_and_reports_it() {
    // A refusal may never clear, and failing the uninstall over one would leave the product unremovable: a boot-time
    // filter is live only between kernel start and BFE start, a bounded harm. So the gate returns the clearance, and
    // the CLI reports the filter.
    let dir = StateDir::new();
    let clearance = release_covers_with(&dir, &[], |_lock| Ok(refused_stranger_clearance(Some(0x8032_0003))))
        .expect("a refused stranger must not fail the uninstall gate");
    let report = release_clearance_report(&clearance, RUNNING_VERSION).expect("the refusal is reported");
    assert!(report.contains("{7a110000-0000-4000-8000-000000000001}"), "{report}");
    assert!(report.contains("0x80320003"), "{report}");
}

#[skuld::test]
fn a_refused_stranger_is_worded_as_a_refusal_with_its_code_and_a_remedy_that_is_not_the_sweep_that_failed() {
    let report =
        release_clearance_report(&refused_stranger_clearance(Some(5)), RUNNING_VERSION).expect("a refusal is reported");
    assert!(
        report.contains(
            "the OS refused to delete unrecognised boot-time filter {7a110000-0000-4000-8000-000000000001} (code 0x00000005)"
        ),
        "{report}"
    );
    assert!(!report.contains("could not be proven empty"), "{report}");
    assert!(
        !report.contains("release-covers"),
        "the delete that just failed is no remedy: {report}"
    );
    assert!(
        report.contains("later `hole bridge unlock`") && report.contains("FwpmFilterDeleteByKey0"),
        "a refusal may be transient, and the external route is the fallback: {report}"
    );
}

#[skuld::test]
fn a_refused_stranger_without_a_code_is_still_a_refusal_and_is_worded_without_one() {
    let report =
        release_clearance_report(&refused_stranger_clearance(None), RUNNING_VERSION).expect("a refusal is reported");
    assert!(
        report.contains(
            "the OS refused to delete unrecognised boot-time filter {7a110000-0000-4000-8000-000000000001}. "
        ),
        "{report}"
    );
    assert!(!report.contains("(code"), "{report}");
}

#[skuld::test]
fn unlock_successful_disengage_flips_intent_off() {
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();

    let result = unlock_with(&dir, |_lock| Ok(Clearance::proven()));

    assert!(result.is_ok());
    assert!(
        !lockdown_state::load_enabled(dir.path()),
        "intent flips off only after a confirmed disengage"
    );
}

#[skuld::test]
fn unlock_hands_back_what_the_disengage_could_not_prove() {
    // `unlock_with` must hand back the disengage's verdict, not `()`:
    // `hole bridge unlock` prints it.
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();

    let clearance = unlock_with(&dir, |_lock| {
        Ok(unproven_clearance(&["lockdown boot-time block-all V4"]))
    })
    .expect("an unproven disengage is not a failure");

    assert_eq!(
        clearance
            .unproven_keys()
            .iter()
            .map(|k| (k.label(), k.role()))
            .collect::<Vec<_>>(),
        [("lockdown boot-time block-all V4", KeyRole::Plain)]
    );
    assert!(
        release_clearance_report(&clearance, RUNNING_VERSION).is_some(),
        "the CLI prints this report; a dropped clearance leaves it with nothing to print"
    );
    assert!(
        !lockdown_state::load_enabled(dir.path()),
        "the intent still flips off — an unproven key must never block the escape from a blocked host"
    );
}

// `bridge unlock` vs. a live bridge: the CLI escape and the in-app
// "Unblock Network" action must not race each other over the same cover. A
// live bridge already owns reconciliation (and will reconcile the target
// itself); `unlock` must refuse rather than race it, and name the in-app
// action as the alternative.

#[skuld::test]
fn unlock_refuses_against_a_live_bridge() {
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();

    // Simulate a live bridge with the same lock a running bridge holds for
    // its whole lifetime — real contention, not a mocked probe.
    let _bridge = crate::liveness::BridgeLiveness::try_acquire(dir.path(), None)
        .unwrap()
        .unwrap();

    let result = unlock_with(&dir, |_lock| {
        panic!("disengage must never run while a bridge instance is live")
    });

    assert!(matches!(result, Err(UnlockError::BridgeRuns)), "{result:?}");
    assert!(
        lockdown_state::load_enabled(dir.path()),
        "a refused unlock must not touch the persisted intent"
    );
}

fn connected() -> crate::target::Target {
    crate::target::Target::Connected {
        source: crate::test_support::explicit(&crate::proxy_manager::proxy_manager_tests::test_config()),
    }
}

/// On a full disk nothing can be saved, and the block must go all the same. A folder in the place of a record makes its
/// write fail.
#[skuld::test]
fn unlock_lifts_the_block_and_saves_what_it_can_when_a_record_cannot_be_saved() {
    use crate::target::STATE_FILE_NAME;
    let records = [STATE_FILE_NAME, lockdown_state::STATE_FILE_NAME];
    let mut wrong = Vec::new();
    for unwritable in records {
        let dir = StateDir::new();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        crate::target::apply(dir.path(), &crate::test_support::OWN, |_| connected()).unwrap();
        std::fs::remove_file(dir.path().join(unwritable)).unwrap();
        std::fs::create_dir(dir.path().join(unwritable)).unwrap();

        let mut released = false;
        let result = unlock_with(&dir, |_lock| {
            released = true;
            Ok(unproven_clearance(&["lockdown boot-time block-all V4"]))
        });

        let saved = [
            (
                STATE_FILE_NAME,
                crate::target::load(dir.path()) == crate::target::Target::Off,
            ),
            (
                lockdown_state::STATE_FILE_NAME,
                lockdown_state::load_intent(dir.path()) == lockdown_state::Intent::Off,
            ),
        ];
        let others_saved = saved.iter().all(|(file, saved)| *saved || *file == unwritable);
        let clearance = result.as_ref().err().and_then(UnlockError::clearance);
        let told = clearance
            .and_then(|c| release_clearance_report(c, RUNNING_VERSION))
            .is_some();
        if !(released && others_saved && told) {
            wrong.push(format!(
                "{unwritable}: released: {released}, the others saved: {others_saved}, {result:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[skuld::test]
fn unlock_over_a_target_it_cannot_read_leaves_off_and_keeps_a_backup() {
    let newer: &[u8] = br#"{"version":3,"target":{"state":"off"}}"#;
    for unreadable in [b"not json".as_slice(), newer] {
        let dir = StateDir::new();
        std::fs::write(dir.path().join(crate::target::STATE_FILE_NAME), unreadable).unwrap();

        let _clearance =
            unlock_with(&dir, |_lock| Ok(Clearance::proven())).expect("the escape must not be blocked by a bad record");

        assert_eq!(crate::target::load(dir.path()), crate::target::Target::Off);
        let backup = dir
            .path()
            .join(format!("{}.unreadable.bak", crate::target::STATE_FILE_NAME));
        assert_eq!(std::fs::read(backup).unwrap(), unreadable);
    }
}

// The liveness exclusion is structural (a lock held across the whole sequence),
// not a point-in-time probe: a bridge that would start mid-unlock must observe
// the lock as held throughout, not just at the initial check.

#[skuld::test]
fn unlock_holds_the_liveness_lock_across_the_whole_sequence() {
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();

    let result = unlock_with(&dir, |_lock| {
        // A bridge "starting" here — anywhere between the initial check and
        // the intent flip — must see the lock held, never a window where it
        // could acquire it and race the disengage/intent-flip below.
        assert!(
            crate::liveness::BridgeLiveness::try_acquire(dir.path(), None)
                .unwrap()
                .is_none(),
            "a bridge starting mid-unlock must contend on the same lock, not observe it free"
        );
        Ok(Clearance::proven())
    });

    assert!(result.is_ok(), "{result:?}");
    // Released once `unlock_with` returns.
    assert!(crate::liveness::BridgeLiveness::try_acquire(dir.path(), None)
        .unwrap()
        .is_some());
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_marker_stays_only_for_a_cutover_a_new_bridge_will_sweep() {
    use crate::cutover::os::CutoverOutcome;

    let marker_after = |result: std::io::Result<CutoverOutcome>| {
        let dir = tempfile::tempdir().unwrap();
        let m = hole_common::update_marker::MarkerInfo {
            driver: cosca::identity::ProcessId::current()
                .to_record()
                .expect("persist this process's identity"),
        };
        hole_common::update_marker::claim(dir.path(), &m, None).unwrap();
        settle_marker(&result, dir.path());
        hole_common::update_marker::is_present(dir.path())
    };
    assert!(
        marker_after(Ok(CutoverOutcome::Started)),
        "Started: the new bridge sweeps it"
    );
    assert!(
        !marker_after(Ok(CutoverOutcome::LeftDisabled)),
        "LeftDisabled: no bridge will bind, so the cutover clears it"
    );
    assert!(!marker_after(Err(std::io::Error::other("boom"))), "an error clears it");
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn find_staged_exe_locates_hole_exe_in_nested_tree() {
    // The payload is a flat archive; the recursive walk is defense-in-depth
    // against a non-flat layout, so the finder must recurse rather than look at a
    // fixed depth. Nest the exe to exercise that recursion.
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("PFiles").join("hole");
    std::fs::create_dir_all(&nested).unwrap();
    let exe = nested.join("hole.exe");
    std::fs::write(&exe, b"stub").unwrap();
    let found = extract::find_staged_exe(dir.path()).unwrap();
    assert_eq!(found, exe);
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn find_staged_exe_errs_when_absent() {
    let dir = tempfile::tempdir().unwrap();
    assert!(extract::find_staged_exe(dir.path()).is_err());
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn find_staged_terminates_through_a_directory_symlink_cycle() {
    // Integration smoke test: a self-referential directory symlink must not
    // recurse forever. Search for an absent name so the search is FORCED to
    // traverse the whole cyclic tree.
    let root = tempfile::tempdir().unwrap();
    let sub = root.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    // sub/loop -> root: descending into `loop` re-enters root → a cycle.
    std::os::windows::fs::symlink_dir(root.path(), sub.join("loop")).unwrap();

    let missing = extract::find_staged(root.path(), "does-not-exist.exe");
    assert!(missing.is_err(), "absent name must error (not recurse forever)");
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn find_file_inner_skips_an_already_visited_canonical_dir() {
    use std::collections::HashSet;

    // Deterministic proof the guard is load-bearing: a directory whose canonical
    // path is already in `visited` is NOT traversed, so the file it contains is
    // NOT found. This is the cycle break (revisiting a canonical path is a no-op),
    // independent of OS path-length limits.
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("hole.exe"), b"stub").unwrap();
    let canon = std::fs::canonicalize(&real).unwrap();

    let mut visited = HashSet::new();
    // Not yet visited: the file is found.
    let found = extract::find_file_inner(&real, "hole.exe", &mut visited).unwrap();
    assert!(found.is_some(), "first visit finds the file");

    // Already visited (canonical path present): the dir is skipped, not re-walked.
    let mut seeded = HashSet::from([canon]);
    let skipped = extract::find_file_inner(&real, "hole.exe", &mut seeded).unwrap();
    assert!(skipped.is_none(), "an already-visited canonical dir is not traversed");
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn plan_windows_images_covers_full_bindir_set() {
    use std::collections::BTreeSet;

    // The Windows cutover must swap EVERY bundled binary (a release that updates
    // the plugin/driver must not leave them stale), keyed on the single source
    // of truth — NOT a hand-listed copy.
    let names = xtask_lib::bindir::bindir_dest_names(xtask_lib::bindir::Os::Windows);

    // The payload is a flat archive; the recursive walk is defense-in-depth
    // against a non-flat layout, so stage every file under nested dirs to
    // exercise that recursion.
    let staging = tempfile::tempdir().unwrap();
    let nested = staging.path().join("PFiles").join("hole");
    std::fs::create_dir_all(&nested).unwrap();
    for name in &names {
        std::fs::write(nested.join(name), b"stub").unwrap();
    }

    let install_dir = Path::new(r"C:\Program Files\hole");
    let images = plan_windows_images(install_dir, staging.path(), &names).unwrap();

    let installed_names: BTreeSet<String> = images
        .iter()
        .map(|img| img.installed.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    let expected: BTreeSet<String> = names.iter().cloned().collect();
    assert_eq!(
        installed_names, expected,
        "swap set must cover the full bindir-names set"
    );

    for img in &images {
        assert!(
            img.installed.starts_with(install_dir),
            "installed under the install dir"
        );
        assert!(img.staged.exists(), "staged source resolved: {:?}", img.staged);
    }
}

// `bridge release-covers` (the uninstaller's escape) shares `unlock`'s
// ordering over a wider reach — both cover kinds. It records the target off
// FIRST, so a release that never lands still converges: a later start
// reconciles toward `Off` and sweeps. And it refuses against a live bridge for
// the same reason `unlock` does — an out-of-process clear would leave the
// bridge's posture claiming a cover that no longer exists.

/// `release_covers_with` with no peer dirs, for the assertions about the
/// sequencing around the release itself.
fn release_covers_probe(dir: &StateDir, release: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
    // These probes are about the sequencing around the release (liveness,
    // target write), not about what the sweep proved — so they hand it
    // the fully-proven clearance and drop it again. The propagation itself is
    // pinned by `release_covers_reports_what_the_sweep_could_not_prove`.
    release_covers_with(dir, &[], |_lock| release().map(|()| Clearance::proven())).map(|_| ())
}

#[skuld::test]
fn release_covers_refuses_against_a_live_bridge() {
    let dir = StateDir::new();

    let _bridge = crate::liveness::BridgeLiveness::try_acquire(dir.path(), None)
        .unwrap()
        .unwrap();

    let result = release_covers_probe(&dir, || {
        panic!("the release must never run while a bridge instance is live")
    });

    let err = result.expect_err("release-covers must refuse while a bridge instance is running");
    let message = err.to_string();
    let expected = format!(
        "a bridge is still running on {}; end it, then uninstall again",
        dir.path().display()
    );
    assert_eq!(message, expected);
}

/// The standing cover `release_all` sweeps is machine-wide, but the liveness
/// lock is per-state-dir. A bridge run
/// with a different `--state-dir` — which is what `cli.rs` gives every
/// foreground and elevated non-`--service` run — holds a lock the service dir
/// knows nothing about, and clearing its filters out from under it leaves its
/// posture claiming covers that no longer exist.
#[skuld::test]
fn release_covers_refuses_against_a_bridge_live_in_a_peer_state_dir() {
    let service = StateDir::new();
    let peer = tempfile::tempdir().unwrap();

    let _bridge = crate::liveness::BridgeLiveness::try_acquire(peer.path(), None)
        .unwrap()
        .unwrap();

    let result = release_covers_with(&service, &[peer.path().to_path_buf()], |_lock| {
        panic!("the release must never run while a bridge instance is live")
    });

    result.expect_err("a bridge alive in a peer state dir must refuse the release too");
}

/// The exclusion is what this function IS, so it is taken over every peer
/// unconditionally — a peer whose dir is not there yet is the one an absent
/// lock hurts most. `release_all` finds the standing cover machine-wide, so a
/// bridge that starts under that account mid-release engages a cover, records
/// the posture, has the filters deleted underneath it, and skips
/// re-engagement on its next covered start: a VPN running uncovered.
#[skuld::test]
fn release_covers_locks_a_peer_state_dir_that_is_not_there_yet() {
    let service = StateDir::new();
    let absent = service.path().join("no-such-user").join("state");

    let result = release_covers_with(&service, std::slice::from_ref(&absent), |_lock| {
        assert!(
            crate::liveness::BridgeLiveness::try_acquire(&absent, None)
                .unwrap()
                .is_none(),
            "a bridge starting under an account with no state dir yet must contend on the \
                 same lock, not find it free"
        );
        Ok(Clearance::proven())
    });

    assert!(result.is_ok(), "{result:?}");
}

/// The litter the lock above costs, and why it is kept. The peer locks are
/// released when this call returns, and every bridge takes its own with the
/// BLOCKING `BridgeLiveness::acquire` — so the bridge this exclusion exists to
/// keep out is woken by that release and writes `bridge-lockdown.json` into the
/// very tree a cleanup would then remove. A cover with no record is the end
/// state the whole uninstall path exists to prevent, so nothing under a peer
/// dir is removed: an empty dir holding a lock file is litter, a stranded
/// persistent cover is not recoverable in-band.
#[skuld::test]
fn release_covers_leaves_every_peer_tree_it_provisioned() {
    let service = StateDir::new();
    let profile = service.path().join("no-such-user");
    let peer = profile.join("state");

    let result = release_covers_with(&service, std::slice::from_ref(&peer), |_lock| Ok(Clearance::proven()));

    assert!(result.is_ok(), "{result:?}");
    assert!(
        peer.join("bridge-liveness.lock").exists(),
        "the release must remove nothing under a peer dir: the lock it took there is released \
         before it returns, so anything it deleted afterwards could belong to the bridge that \
         woke on that release"
    );
}

/// The bridge of that account migrates its folder itself, as that account's.
#[skuld::test]
fn release_covers_leaves_a_peer_folder_unmigrated() {
    let (service, peer) = (StateDir::new(), tempfile::tempdir().unwrap());
    for dir in [service.path(), peer.path()] {
        old_records::write_connected(dir, "home", "older");
    }

    let clearance =
        release_covers_with(&service, &[peer.path().to_path_buf()], |_lock| Ok(Clearance::proven())).unwrap();

    assert_eq!(clearance, Clearance::proven());
    let migrated = |dir: &std::path::Path| {
        [StateLayout::STAMP_FILE, crate::settings::STATE_FILE_NAME].map(|file| dir.join(file).exists())
    };
    assert_eq!(migrated(service.path()), [true, true]);
    assert_eq!(migrated(peer.path()), [false, false]);
}

/// The way out works whatever keeps the update from its files, and the person's server is there once it can go on.
#[skuld::test]
fn an_unlock_while_the_update_is_stopped_keeps_the_server() {
    let dir = StateDir::new();
    old_records::write_connected(dir.path(), "home", "older");
    let in_the_way = dir.path().join(crate::settings::STATE_FILE_NAME);
    std::fs::create_dir(&in_the_way).unwrap();

    let clearance = unlock_with(&dir, |_lock| Ok(Clearance::proven())).unwrap();

    assert_eq!(clearance, Clearance::proven());
    std::fs::remove_dir(&in_the_way).unwrap();
    let folder = StateFolder::open(state_lock(dir.path()), None);
    assert_eq!(folder.unfinished_update(), None);
    assert_eq!(crate::target::load(dir.path()), crate::target::Target::Off);
    let settings = crate::settings::SettingsStore::new(dir.path(), None).settings();
    let crate::settings::Settings::Read { settings, .. } = &*settings else {
        panic!("{settings:?}");
    };
    assert_eq!(
        *settings,
        old_records::settings("older", hole_common::config::StartupBehavior::RestoreLastState)
    );
}

/// A peer path can run through a symlink — a state dir relocated onto a volume
/// that is not mounted at uninstall time, or a redirected Windows profile.
///
/// A tripwire, by construction: there is no removal code for it to reach, and
/// that is the property. It would catch an existence probe that follows links
/// (`try_exists`): it reads a dangling link as absent, names it as a level this
/// call is about to create, and hands it to a `remove_dir_all` that does NOT
/// follow links and so removes the link itself, one level above anything Hole
/// owns.
#[cfg(unix)]
#[skuld::test]
fn release_covers_never_removes_a_symlink_on_a_peer_path() {
    let service = StateDir::new();
    let base = tempfile::tempdir().unwrap();
    let link = base.path().join("profile");
    std::os::unix::fs::symlink(base.path().join("volume-not-mounted"), &link).unwrap();

    let result = release_covers_with(&service, &[link.join("hole").join("state")], |_lock| {
        Ok(Clearance::proven())
    });

    assert!(result.is_ok(), "{result:?}");
    assert!(
        std::fs::symlink_metadata(&link).is_ok(),
        "a dangling symlink on a peer path reads absent to anything that follows links; \
         removing it takes out a user's relocation, one level above anything Hole owns"
    );
}

/// The same rule from the other side, and the one that was never in doubt: a
/// peer dir that was already there belongs to the account that owns it, and its
/// crash-recovery records are that bridge's, not this call's to delete.
#[skuld::test]
fn release_covers_leaves_a_peer_state_dir_that_was_already_there() {
    let service = StateDir::new();
    let peer = tempfile::tempdir().unwrap();
    let record = peer.path().join("bridge-routes.json");
    std::fs::write(&record, b"{}").unwrap();

    let result = release_covers_with(&service, &[peer.path().to_path_buf()], |_lock| Ok(Clearance::proven()));

    assert!(result.is_ok(), "{result:?}");
    assert!(
        record.exists(),
        "a pre-existing peer state dir is not this call's to remove"
    );
}

/// The liveness lock contends per open handle, not per owning process, so a
/// path probed twice would refuse against this call's OWN guard. Duplicates are
/// ordinary: an un-elevated run resolves `default_state_dir` and the real
/// user's dir to one and the same path, and the service dir can appear in the
/// peer list too.
#[skuld::test]
fn release_covers_does_not_refuse_against_its_own_guard() {
    let service = StateDir::new();
    let peer = tempfile::tempdir().unwrap();
    let peers = vec![
        service.path().to_path_buf(),
        peer.path().to_path_buf(),
        peer.path().to_path_buf(),
    ];

    let result = release_covers_with(&service, &peers, |_lock| Ok(Clearance::proven()));

    assert!(
        result.is_ok(),
        "a repeated peer path must not read as a live bridge: {result:?}"
    );
}

#[skuld::test]
fn release_covers_records_the_target_off_before_releasing() {
    let dir = StateDir::new();

    let result = release_covers_probe(&dir, || {
        assert_eq!(
            crate::target::load(dir.path()),
            crate::target::Target::Off,
            "target must already be recorded off before the release call"
        );
        Ok(())
    });

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(crate::target::load(dir.path()), crate::target::Target::Off);
}

#[skuld::test]
fn release_covers_fails_loud_when_it_cannot_release() {
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();

    let result = release_covers_probe(&dir, || Err(std::io::Error::other("not elevated")));

    assert!(
        result.is_err(),
        "a failed release must abort before RemoveFiles deletes the only binary that could retry it"
    );
    assert!(
        lockdown_state::load_enabled(dir.path()),
        "the legacy intent must not read disarmed over a host still covered"
    );
}

#[skuld::test]
fn release_covers_disarms_the_kill_switch_on_a_confirmed_release() {
    let dir = StateDir::new();
    lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();

    let result = release_covers_probe(&dir, || Ok(()));

    assert!(result.is_ok());
    assert!(
        !lockdown_state::load_enabled(dir.path()),
        "a confirmed release must disarm, not leave the switch armed over an open host"
    );
}

/// The release writes records; it deletes none. `scripts/network-reset.py` —
/// the out-of-band escape, whose whole reason to exist is a host with no
/// working bridge — reads the route record and `bridge-dns{,.superseded}
/// .json` straight out of `service_state_dir()`, and `plugin_recovery`'s record
/// may be deleted only by something that has accounted for every plugin in it.
/// An uninstall is the one moment the in-band escapes are already gone:
/// deleting these would leave a leaked bypass route, a rewritten adapter's DNS
/// and orphaned plugin processes on the host with the only record of how to
/// undo them destroyed by the uninstall itself.
#[skuld::test]
fn release_covers_deletes_no_crash_recovery_record() {
    const ESCAPE_RECORDS: [&str; 5] = [
        "bridge-routes.json",
        "bridge-routes.1.json",
        "bridge-dns.json",
        "bridge-dns.superseded.json",
        "bridge-plugins.json",
    ];
    let dir = StateDir::new();
    for name in ESCAPE_RECORDS {
        std::fs::write(dir.path().join(name), b"{}").unwrap();
    }

    let result = release_covers_with(&dir, &[], |_lock| Ok(Clearance::proven()));

    assert!(result.is_ok(), "{result:?}");
    for name in ESCAPE_RECORDS {
        assert!(
            dir.path().join(name).exists(),
            "{name} is what the out-of-band escape reads; the uninstall that makes it the only \
             escape left must not be what deletes it"
        );
    }
}

// Peer state dirs -----------------------------------------------------------------------------------------------------
//
// The liveness probe's reach. A peer set that resolves to nothing is not a
// quiet degradation: `release_covers_with` reads "no lock held anywhere" and
// clears machine-wide WFP filters out from under a live bridge whose posture
// still claims them. The whole check silently passes.

#[skuld::test]
fn the_windows_profile_mapping_is_the_local_appdata_layout() {
    // `%LOCALAPPDATA%` is `<profile>\AppData\Local`, so a profile maps to the
    // same leaf `default_state_dir()` builds for the account that owns it.
    // Compiled everywhere — it is a pure join, and pinning it only on Windows
    // would put the proof on the one lane that already has the platform test
    // below.
    let mapped = hole_common::paths::windows_profile_state_dir(std::path::Path::new("C:/Users/alice"));
    assert_eq!(
        mapped,
        std::path::PathBuf::from("C:/Users/alice")
            .join("AppData")
            .join("Local")
            .join("hole")
            .join("state")
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_windows_peer_mapping_matches_what_a_bridge_resolves() {
    // Falsifies the mapping against the real resolver rather than restating
    // it: a bridge started by this account resolves its state dir through
    // `default_state_dir()` (i.e. `dirs::data_local_dir`), and the peer probe
    // has to arrive at the same path from the profile directory alone. If the
    // two ever diverge the probe looks in the wrong place and always passes.
    let profile = std::path::PathBuf::from(std::env::var("USERPROFILE").expect("USERPROFILE"));
    assert_eq!(
        hole_common::paths::windows_profile_state_dir(&profile),
        hole_common::paths::default_state_dir()
    );
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn the_windows_peer_set_reaches_accounts_other_than_this_process() {
    // A peer set that resolves to only this process's own dir is
    // indistinguishable from `release_covers_with`'s already-probed skip, and
    // the probe reports no other bridges every time.
    let dirs = peer_state_dirs();
    let profile = std::path::PathBuf::from(std::env::var("USERPROFILE").expect("USERPROFILE"));
    assert!(
        dirs.contains(&hole_common::paths::windows_profile_state_dir(&profile)),
        "the profile enumeration must reach this host's real profiles: {dirs:?}"
    );
}

// Release clearance ---------------------------------------------------------------------------------------------------
//
// `bridge release-covers` is the last moment `hole.exe` exists on an
// uninstalling host. What it reports here is all that survives `RemoveFiles`.

use tun_engine::routing::failclosed::{ArmingWitness, KeyLifetime, KeyObservation, KeyOutcome, KeyRole};

/// A sweep whose boot-time twins answered empty, on a host where the twins'
/// `PERSISTENT` sibling was REMOVED — i.e. a standing cover really is
/// installed here, so an unproven twin is worth reporting.
///
/// The sibling is not decoration: `release_clearance_report` reads
/// `leftover_keys`, and without a sibling saying a cover is installed these
/// same unproven keys are the ordinary shape of a clean uninstall.
fn unproven_clearance(keys: &[&'static str]) -> Clearance {
    clearance_with_sibling(KeyOutcome::Removed, keys)
}

/// As [`unproven_clearance`], with what the twins' `PERSISTENT` sibling
/// answered spelled out.
fn clearance_with_sibling(sibling: KeyOutcome, keys: &[&'static str]) -> Clearance {
    let mut obs = vec![KeyObservation {
        key: "lockdown filter".into(),
        lifetime: KeyLifetime::Persistent,
        outcome: sibling,
        role: KeyRole::BootTimeSibling,
        code: None,
    }];
    obs.extend(keys.iter().map(|&key| KeyObservation {
        key: key.into(),
        lifetime: KeyLifetime::BootTime,
        outcome: KeyOutcome::NotFound,
        role: KeyRole::Plain,
        code: None,
    }));
    // `Unset`: no persisted boot-time record, which is what every host that
    // never armed the kill switch is in. The sibling is the only evidence
    // these fixtures carry.
    Clearance::from_observations(&obs, ArmingWitness::Unset)
}

#[skuld::test]
fn release_covers_reports_what_the_sweep_could_not_prove() {
    // The propagation itself: `release_covers_with` must hand the caller the
    // sweep's verdict, not a bare `Ok`, which would tell the installer the host
    // is clear.
    let dir = StateDir::new();
    let clearance = release_covers_with(&dir, &[], |_lock| {
        Ok(unproven_clearance(&["lockdown boot-time block-all V4"]))
    })
    .expect("an unproven clearance is not a failure");

    assert!(!clearance.is_proven());
    assert_eq!(
        clearance
            .unproven_keys()
            .iter()
            .map(|k| (k.label(), k.role()))
            .collect::<Vec<_>>(),
        [("lockdown boot-time block-all V4", KeyRole::Plain)]
    );
}

#[skuld::test]
fn the_uninstall_gate_reads_a_twin_recorded_in_a_peer_state_dir() {
    // The boot-time record is per-state-dir; the WFP filters it describes are
    // machine-wide. An elevated non-`--service` bridge keeps its state in the
    // interactive user's profile, so a twin IT armed — and then consumed the
    // sibling for, by turning the kill switch off — is recorded where this
    // SYSTEM-context call would never look. The sweep itself sees an empty
    // sibling set and has nothing; the peer's record is the only survivor.
    let dir = StateDir::new();
    let peer = tempfile::tempdir().unwrap();
    let twins = ["lockdown boot-time block-all V4"];

    let quiet = release_covers_with(&dir, &[peer.path().to_path_buf()], |_lock| {
        Ok(clearance_with_sibling(KeyOutcome::NotFound, &twins))
    })
    .expect("an unproven clearance is not a failure");
    assert_eq!(
        release_clearance_report(&quiet, RUNNING_VERSION),
        None,
        "no evidence anywhere: this is what almost every uninstall looks like"
    );

    tun_engine::routing::failclosed::boottime_witness::record_armed_for_test(&CoverLock::acquire(peer.path()), None);
    let loud = release_covers_with(&dir, &[peer.path().to_path_buf()], |_lock| {
        Ok(clearance_with_sibling(KeyOutcome::NotFound, &twins))
    })
    .expect("an unproven clearance is not a failure");
    let report = release_clearance_report(&loud, RUNNING_VERSION).expect("the peer's record must reach the operator");
    assert!(report.contains("lockdown boot-time block-all V4"), "{report}");
}

#[skuld::test]
fn a_proven_release_says_nothing_extra() {
    // The common case by far — no cover, or one this sweep watched go away. A
    // warning here would train operators to ignore the one that matters.
    assert_eq!(release_clearance_report(&Clearance::proven(), RUNNING_VERSION), None);
}

#[skuld::test]
fn an_unproven_release_on_a_host_that_holds_no_cover_says_nothing_either() {
    // The case that made this message worthless. A Windows sweep leaves the
    // two boot-time twins unproven on EVERY boot where no bridge engaged —
    // which is what an ordinary uninstall is — so gating on `is_proven` alone
    // fired this warning on essentially every Windows uninstall, naming two
    // filter keys that were never installed. The doc above says why that is
    // the hazard: crying leftover every time is how the one host where it is
    // real gets ignored.
    //
    // The sibling is what separates them. It is `PERSISTENT`, so BFE re-adds
    // it at every boot from its own store; answering not-found means no
    // standing cover is installed here, and a twin is only ever added in the
    // same transaction as one.
    let clearance = clearance_with_sibling(
        KeyOutcome::NotFound,
        &["lockdown boot-time block-all V4", "lockdown boot-time block-all V6"],
    );
    assert!(
        !clearance.is_proven(),
        "the sweep still proved nothing about the twins — only the REPORT is suppressed"
    );
    assert_eq!(release_clearance_report(&clearance, RUNNING_VERSION), None);
}

#[skuld::test]
fn an_unreadable_sibling_still_reports() {
    // `Failed` is the unelevated or DACL-denied sweep: it rules nothing out,
    // so it must not buy the silence an empty answer does.
    let clearance = clearance_with_sibling(KeyOutcome::Failed, &["lockdown boot-time block-all V4"]);
    let report = release_clearance_report(&clearance, RUNNING_VERSION)
        .expect("a sibling that could not be read rules nothing out");
    assert!(report.contains("lockdown boot-time block-all V4"), "{report}");
}

#[skuld::test]
fn an_unproven_release_names_the_keys_and_a_command_that_exists() {
    // The diagnostic has to be a command the operator can actually run, and
    // the one that shows a surviving boot-time record specifically:
    // `netsh wfp show boottimepolicy` (learn.microsoft.com/windows-server/
    // administration/windows-commands/netsh-wfp). `show filters` lists what is
    // active NOW, which by definition excludes a boot-time filter after BFE
    // has started — the only moment this message is ever read.
    let report = release_clearance_report(
        &unproven_clearance(&["lockdown boot-time block-all V4"]),
        RUNNING_VERSION,
    )
    .expect("an unproven clearance must be reported");
    assert!(
        report.contains("lockdown boot-time block-all V4"),
        "the key must be named — with the binary gone, the label is all an operator can look it up by: {report}"
    );
    assert!(
        report.contains("netsh wfp show boottimepolicy"),
        "the diagnostic must name the one netsh command that shows a surviving boot-time record: {report}"
    );
}

/// The version the report is built for in these tests; no release's number, so a remedy that names any other one
/// fails.
const RUNNING_VERSION: &str = "9.8.7";

#[skuld::test]
fn the_remedy_names_the_build_that_ran_the_sweep_not_a_fixed_release() {
    // A boot-time key is addressed only by a build whose list names it, and the running build's list names every key
    // it installs, so any key added in a later release is covered by "this release or later" with no edit here.
    for clearance in [unproven_clearance(&["k"]), unenumerated_clearance("view")] {
        let report = release_clearance_report(&clearance, RUNNING_VERSION).expect("reported");
        assert!(
            report.contains("this release, 9.8.7, or later"),
            "the remedy must name the running build: {report}"
        );
        assert!(!report.contains("0.7.0"), "no fixed release may be named: {report}");
    }
}

#[skuld::test]
fn an_unproven_release_does_not_send_the_operator_to_a_command_that_cannot_help() {
    // `netsh wfp` is diagnostics-only — its verbs are capture, dump, help, set
    // and show; there is no delete. Telling a user in the one state where they
    // have no other tool that "`netsh wfp` can remove it" is a dead end
    // dressed as a remedy.
    let report = release_clearance_report(&unproven_clearance(&["k"]), RUNNING_VERSION).expect("reported");
    let lowered = report.to_lowercase();
    for claim in ["netsh wfp` can remove", "netsh wfp can remove", "netsh wfp delete"] {
        assert!(
            !lowered.contains(claim),
            "netsh wfp has no delete verb; the message must not imply otherwise ({claim}): {report}"
        );
    }
    assert!(
        lowered.contains("no delete verb"),
        "the message must say plainly that netsh cannot remove a filter, or the reader will try: {report}"
    );
}

#[skuld::test]
fn an_unproven_release_names_something_that_can_actually_remove_the_filter() {
    // Removing a WFP filter takes an FWPM call. Once `RemoveFiles` has run,
    // no such caller is left on the host — so the honest remedy is to put one
    // back, and the message must say so rather than trail off.
    let report = release_clearance_report(&unproven_clearance(&["k"]), RUNNING_VERSION).expect("reported");
    assert!(
        report.contains("release-covers"),
        "the remedy must name the command that addresses these keys: {report}"
    );
    let lowered = report.to_lowercase();
    assert!(
        lowered.contains("reinstall"),
        "and must say how to get it back, since RemoveFiles just deleted it: {report}"
    );
}

#[skuld::test]
fn an_unproven_release_does_not_claim_a_cover_is_present() {
    // "Could not be proven absent" is not "is there". Asserting the latter
    // would send an operator hunting a filter that most likely never existed,
    // on every clean uninstall of a build that ships a boot-time key.
    let report = release_clearance_report(&unproven_clearance(&["k"]), RUNNING_VERSION).expect("reported");
    let lowered = report.to_lowercase();
    assert!(
        !lowered.contains("still blocking") && !lowered.contains("is still installed"),
        "must not assert presence it did not measure: {report}"
    );
}

#[skuld::test]
fn an_unproven_release_calls_its_keys_boot_time_ones_because_that_is_all_it_can_name() {
    // The message is read after `RemoveFiles` has deleted the binary, so the
    // one thing it must not do is hedge about what the operator is holding.
    // Every FILTER key it can ever name is a boot-time twin or stranger, and this pins both
    // halves of that: the wording, and the premise underneath it.
    let report = release_clearance_report(
        &unproven_clearance(&["lockdown boot-time block-all V4"]),
        RUNNING_VERSION,
    )
    .expect("an unproven clearance must be reported");
    assert!(
        report.contains("boot-time filter key"),
        "the keys are boot-time twins and the message must say so, not hedge: {report}"
    );
    for hedge in ["Usually", "can also be"] {
        assert!(
            !report.contains(hedge),
            "a hedge here describes a state this message is never printed in ({hedge}): {report}"
        );
    }

    // The premise, on the lane that always runs. A `Persistent` key goes
    // unproven under exactly one outcome — `Failed` — and `Failed` is what
    // `first_delete_failure` turns into the failure of a `SweepOutcome::per_kind`, so a
    // clearance carrying one reaches its caller as `Err` and is dropped by the
    // `?` in `unlock_with`/`release_covers_with` before any render site. The
    // Windows half of that chain is
    // `a_disengage_that_failed_still_carries_the_sibling_it_already_removed`,
    // which asserts the same clearance's `into_result().is_err()`.
    for outcome in [KeyOutcome::Removed, KeyOutcome::NotFound, KeyOutcome::Failed] {
        let obs = KeyObservation {
            key: "lockdown app-id filter".into(),
            lifetime: KeyLifetime::Persistent,
            outcome,
            role: KeyRole::Plain,
            code: None,
        };
        assert_eq!(
            obs.proves_empty(),
            outcome != KeyOutcome::Failed,
            "a persistent key unproven under anything but a failed delete would put a key with no \
             boot-time record into a message that calls every key it names a boot-time one \
             ({outcome:?})"
        );
    }
}

#[skuld::test]
fn an_unproven_release_names_every_key_not_just_the_first() {
    let report =
        release_clearance_report(&unproven_clearance(&["alpha-key", "beta-key"]), RUNNING_VERSION).expect("reported");
    assert!(
        report.contains("alpha-key") && report.contains("beta-key"),
        "every unproven key must be named: {report}"
    );
}

/// A clearance whose only finding is a view the sweep could not enumerate.
fn unenumerated_clearance(label: &'static str) -> Clearance {
    Clearance::from_observations(
        &[KeyObservation {
            key: label.into(),
            lifetime: KeyLifetime::BootTime,
            outcome: KeyOutcome::Failed,
            role: KeyRole::Enumeration,
            code: None,
        }],
        ArmingWitness::Unset,
    )
}

#[skuld::test]
fn a_view_that_could_not_be_enumerated_is_reported_as_that_and_names_no_boot_time_lookup() {
    // Nothing else speaks (no sibling, no record), so only the always-reported view does. It is not a boot-time
    // filter key, and `netsh wfp show boottimepolicy` would not show a filter it never looked at.
    let label = "boot-time filters under Hole's provider";
    let report = release_clearance_report(&unenumerated_clearance(label), RUNNING_VERSION).expect("always reported");
    assert!(report.contains(label), "{report}");
    assert!(report.contains("could not enumerate"), "{report}");
    assert!(!report.contains("boot-time filter key"), "{report}");
    assert!(!report.contains("netsh"), "{report}");
    assert!(report.contains("release-covers"), "{report}");
}

#[skuld::test]
fn a_report_with_a_filter_and_an_unenumerated_view_words_each_for_what_it_is() {
    let mut obs = vec![
        KeyObservation {
            key: "lockdown filter".into(),
            lifetime: KeyLifetime::Persistent,
            outcome: KeyOutcome::Removed,
            role: KeyRole::BootTimeSibling,
            code: None,
        },
        KeyObservation {
            key: "lockdown boot-time block-all V4".into(),
            lifetime: KeyLifetime::BootTime,
            outcome: KeyOutcome::NotFound,
            role: KeyRole::Plain,
            code: None,
        },
    ];
    obs.push(KeyObservation {
        key: "boot-time filters under Hole's provider".into(),
        lifetime: KeyLifetime::BootTime,
        outcome: KeyOutcome::Failed,
        role: KeyRole::Enumeration,
        code: None,
    });
    let report = release_clearance_report(
        &Clearance::from_observations(&obs, ArmingWitness::Unset),
        RUNNING_VERSION,
    )
    .expect("reported");
    assert!(
        report.contains("1 boot-time filter key(s) could not be proven empty: lockdown boot-time block-all V4."),
        "the count and the list name only the filter: {report}"
    );
    assert!(report.contains("netsh wfp show boottimepolicy"), "{report}");
    assert!(
        report.contains("could not enumerate boot-time filters under Hole's provider"),
        "{report}"
    );
}

#[skuld::test]
fn a_report_with_every_key_class_is_worded_exactly_as_released() {
    // Pins the whole text, so a change to any class's wording or to how the classes are joined is deliberate.
    let observation = |key: &'static str, lifetime, outcome, role, code| KeyObservation {
        key: key.into(),
        lifetime,
        outcome,
        role,
        code,
    };
    let obs = [
        observation(
            "lockdown filter",
            KeyLifetime::Persistent,
            KeyOutcome::Removed,
            KeyRole::BootTimeSibling,
            None,
        ),
        observation(
            "twin-key",
            KeyLifetime::BootTime,
            KeyOutcome::NotFound,
            KeyRole::Plain,
            None,
        ),
        observation(
            "a-view",
            KeyLifetime::BootTime,
            KeyOutcome::Failed,
            KeyRole::Enumeration,
            None,
        ),
        observation(
            "b-view",
            KeyLifetime::BootTime,
            KeyOutcome::Failed,
            KeyRole::Enumeration,
            None,
        ),
        observation(
            "other-key",
            KeyLifetime::BootTime,
            KeyOutcome::NotFound,
            KeyRole::Plain,
            None,
        ),
        observation(
            "a-stranger",
            KeyLifetime::BootTime,
            KeyOutcome::Failed,
            KeyRole::Unlisted,
            Some(5),
        ),
        observation(
            "b-stranger",
            KeyLifetime::BootTime,
            KeyOutcome::Failed,
            KeyRole::Unlisted,
            None,
        ),
    ];
    let report = release_clearance_report(
        &Clearance::from_observations(&obs, ArmingWitness::Unset),
        RUNNING_VERSION,
    )
    .expect("reported");

    let expected = format!(
        "covers released, but the OS refused to delete a-stranger (code 0x00000005); \
         the OS refused to delete b-stranger. \
         Boot-time filters are live only between kernel start and Base Filtering Engine \
         start, so they block nothing now, but one that survives can block egress early in the next boot. A refusal may \
         be transient: after a reboot, or on a later `hole bridge unlock`, the sweep may delete what it refused. Failing \
         that, remove each by its key with an elevated tool that calls `FwpmFilterDeleteByKey0` (`netsh wfp` has no \
         delete verb). \
         Also, 2 boot-time filter key(s) could not be proven empty: twin-key, other-key. \
         A boot-time filter is live only between kernel start and Base Filtering Engine start, \
         so a delete-by-key finds nothing on any later boot whether or not a policy record \
         survives behind it. To check after this uninstall, run `netsh wfp show boottimepolicy` \
         elevated and look for these keys; if egress is blocked early in boot, that is where it \
         would show. `netsh wfp` cannot remove one — it has no delete verb, only capture/dump/\
         help/set/show — and removing a WFP filter takes an FWPM call, which no binary left on this \
         host can make. Reinstalling this release, {RUNNING_VERSION}, or later (a build can delete a boot-time \
         key only if its own list names it) and running `hole bridge release-covers` elevated puts back the \
         only tool that addresses these keys. \
         Also, the sweep could not enumerate a-view, b-view, so a filter another build left there was not looked for. \
         Running `hole bridge release-covers` elevated again repeats the sweep \
         (reinstall this release, {RUNNING_VERSION}, or later first if `hole` is gone)."
    );
    assert_eq!(report, expected);
}

// The cutover child and the start-type lock ===========================================================================

/// The child carries the service's SID, so a retirement or install that holds
/// the lock waits for it to exit while it waits for the lock. Whoever holds the
/// lock first wins, and the other side must finish either way.
#[cfg(target_os = "windows")]
mod child_and_lock {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use super::super::{run_in, run_while_holding};
    use crate::cutover::os::CutoverOutcome;
    use crate::platform::os::StartTypeLock;

    fn write_marker(dir: &std::path::Path) {
        let info = hole_common::update_marker::MarkerInfo {
            driver: cosca::identity::ProcessId::current()
                .to_record()
                .expect("persist this process's identity"),
        };
        hole_common::update_marker::claim(dir, &info, None).unwrap();
    }

    /// Holder first: the holder waits for the child's exit (the join) while the
    /// child tries the lock. A child that waited for it would wait for ever;
    /// this one abandons the update, runs nothing, and the holder's wait ends.
    #[skuld::test]
    fn a_child_that_finds_the_lock_held_abandons_the_update_and_the_holder_waiting_for_it_finishes() {
        let lock = StartTypeLock::scratch("child-after-holder");
        let held = lock.acquire().expect("the holder takes the lock");
        let marker_dir = tempfile::tempdir().unwrap();
        write_marker(marker_dir.path());
        let ran = AtomicBool::new(false);
        let outcome = std::thread::scope(|s| {
            let child = s.spawn(|| {
                run_while_holding(
                    || lock.try_acquire(),
                    marker_dir.path(),
                    || {
                        ran.store(true, Ordering::SeqCst);
                        Ok(CutoverOutcome::Started)
                    },
                )
            });
            // The holder waits for the child to exit.
            child.join().expect("the child's thread")
        });
        let error = outcome.expect_err("the update is abandoned");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
        assert!(!ran.load(Ordering::SeqCst), "nothing of the cutover ran");
        assert!(
            !hole_common::update_marker::is_present(marker_dir.path()),
            "an abandoned update clears its claim, or no later update can start and a plain stop reads as a cutover"
        );
        assert!(lock.is_held_for_another_thread(), "the holder still holds it");
        drop(held);
    }

    /// Child first: the child holds the lock for the whole cutover, and a
    /// holder that arrives waits for the lock, getting it only after the
    /// cutover has finished.
    #[skuld::test]
    fn a_holder_that_arrives_during_a_cutover_waits_for_it_and_then_finishes() {
        let lock = StartTypeLock::scratch("holder-after-child");
        let marker_dir = tempfile::tempdir().unwrap();
        let cutover_done = AtomicBool::new(false);
        let (inside_tx, inside_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let (waiting_tx, waiting_rx) = mpsc::channel();
        std::thread::scope(|s| {
            let child = s.spawn(|| {
                let go_rx = go_rx;
                run_while_holding(
                    || lock.try_acquire(),
                    marker_dir.path(),
                    || {
                        inside_tx.send(()).expect("tell the holder");
                        go_rx.recv().expect("the holder says go");
                        cutover_done.store(true, Ordering::SeqCst);
                        Ok(CutoverOutcome::Started)
                    },
                )
            });
            inside_rx.recv().expect("the child ended before its cutover");
            let holder = s.spawn(|| {
                let held = lock
                    .acquire_noting_wait(move || waiting_tx.send(()).expect("tell the test"))
                    .expect("the holder takes the lock");
                let after_the_cutover = cutover_done.load(Ordering::SeqCst);
                drop(held);
                after_the_cutover
            });
            waiting_rx.recv().expect("the holder never had to wait");
            go_tx.send(()).expect("the child is waiting for go");
            child.join().expect("the child's thread").expect("the cutover ran");
            assert!(
                holder.join().expect("the holder's thread"),
                "the holder got the lock before the cutover finished"
            );
        });
    }

    /// The lock is let go when the cutover ends, whether it succeeded or not.
    #[skuld::test]
    fn the_lock_is_free_again_after_a_cutover_that_failed() {
        let lock = StartTypeLock::scratch("child-fails");
        let marker_dir = tempfile::tempdir().unwrap();
        let outcome = run_while_holding(
            || lock.try_acquire(),
            marker_dir.path(),
            || Err::<CutoverOutcome, _>(io::Error::other("the swap failed")),
        );
        assert_eq!(outcome.expect_err("failed").to_string(), "the swap failed");
        assert!(!lock.is_held_for_another_thread());
    }

    /// Whatever ends the child's run settles its marker, in the one wrapper:
    /// only a cutover that started a new bridge leaves it, for that bridge's
    /// sweep.
    #[skuld::test]
    fn the_marker_is_settled_by_how_the_whole_run_ended() {
        let marker_after = |run: io::Result<CutoverOutcome>| {
            let lock = StartTypeLock::scratch("marker-settled");
            let dir = tempfile::tempdir().unwrap();
            write_marker(dir.path());
            let _ = run_while_holding(|| lock.try_acquire(), dir.path(), || run);
            hole_common::update_marker::is_present(dir.path())
        };
        assert!(
            marker_after(Ok(CutoverOutcome::Started)),
            "Started: the new bridge sweeps it"
        );
        assert!(
            !marker_after(Ok(CutoverOutcome::LeftDisabled)),
            "LeftDisabled: no bridge will bind"
        );
        assert!(
            !marker_after(Err(io::Error::other("a step failed"))),
            "a failed run: the old bridge keeps serving"
        );
    }

    /// A failure to take the lock at all is a failed run too.
    #[skuld::test]
    fn a_lock_that_cannot_be_tried_clears_the_marker() {
        let dir = tempfile::tempdir().unwrap();
        write_marker(dir.path());
        let ran = AtomicBool::new(false);
        let outcome = run_while_holding(
            || Err::<Option<()>, _>(io::Error::other("no lock")),
            dir.path(),
            || {
                ran.store(true, Ordering::SeqCst);
                Ok(CutoverOutcome::Started)
            },
        );
        assert_eq!(outcome.expect_err("failed").to_string(), "no lock");
        assert!(!ran.load(Ordering::SeqCst));
        assert!(!hole_common::update_marker::is_present(dir.path()));
    }

    /// The staged payload is checked against every bundled name only here, in
    /// the child (the bridge's extract step checks `hole.exe` alone), so a
    /// payload missing one must not strand the marker.
    #[skuld::test]
    fn a_payload_missing_a_bundled_file_leaves_no_marker() {
        let lock = StartTypeLock::scratch("payload-missing-a-file");
        let marker_dir = tempfile::tempdir().unwrap();
        write_marker(marker_dir.path());
        let names = xtask_lib::bindir::bindir_dest_names(xtask_lib::bindir::Os::Windows);
        let (missing, present) = names.split_last().expect("a bundled set");
        let payload = tempfile::tempdir().unwrap();
        for name in present {
            std::fs::write(payload.path().join(name), b"stub").unwrap();
        }
        let install_dir = tempfile::tempdir().unwrap();
        let outcome = run_while_holding(
            || lock.try_acquire(),
            marker_dir.path(),
            || run_in(install_dir.path(), payload.path(), &semver::Version::new(9, 9, 9)),
        );
        let error = outcome.expect_err("the payload lacks a bundled file");
        assert!(error.to_string().contains(missing.as_str()), "{error}");
        assert!(
            !hole_common::update_marker::is_present(marker_dir.path()),
            "the old bridge keeps serving, so the claim must not stay"
        );
    }
}

// The service's folders in a release ==================================================================================

fn leaves_all(service: &Service, f: impl FnOnce()) {
    let before = service.snapshot();
    f();
    assert_eq!(service.snapshot(), before);
}

/// A lock file is there, so that a release has nothing left to make.
fn with_a_lock_file(wrong: ServiceFolder) -> Service {
    let service = Service::installed();
    crate::target::apply(&service.own.state, &crate::test_support::OWN, |_| connected()).unwrap();
    let_others_in(service.path_of(wrong));
    service
}

#[skuld::test]
fn a_release_in_a_wrong_folder_releases_without_the_records_saves_nothing_and_says_why() {
    for wrong in [ServiceFolder::Root, ServiceFolder::State] {
        let service = with_a_lock_file(wrong);
        let release = |_: &CoverLock, records| {
            assert_eq!(records, CoverRecords::Unused);
            // The lock keeps a bridge from starting meanwhile.
            assert!(service::try_lock_state(&service.own).unwrap().is_none());
            unproven_clearance(&["lockdown boot-time block-all V4"])
        };
        let is_the_folder = |why: &NotSaved| matches!(why, NotSaved::Folder(e) if e.folder == wrong);
        leaves_all(&service, || {
            let unlocked = unlock_in(&service.own, true, |lock, records| Ok(release(lock, records)));
            let report = |clearance: &Clearance| release_clearance_report(clearance, RUNNING_VERSION);
            let error = unlocked.unwrap_err();
            assert!(error.clearance().and_then(report).is_some(), "{error:?}");
            let UnlockError::Unsaved {
                why, a_bridge_started, ..
            } = error
            else {
                panic!("{error:?}");
            };
            assert!(is_the_folder(&why) && !a_bridge_started, "{why:?}");

            let released = release_covers_in(&service.own, &[], true, |lock, records| Ok(release(lock, records)));
            let released = released.unwrap();
            assert!(released.unsaved.as_ref().is_some_and(is_the_folder), "{released:?}");
            assert!(report(&released.clearance).is_some());
            assert!(!released.a_bridge_started);
        });
    }
}

/// The network is free at once, and the records of the older release wait for the start that repairs the folder.
#[skuld::test]
fn a_release_in_a_wrong_folder_leaves_the_records_of_an_older_release_for_the_next_start() {
    for wrong in [ServiceFolder::Root, ServiceFolder::State] {
        let service = Service::installed();
        old_records::write_connected(&service.own.state, "home", "older");
        let_others_in(service.path_of(wrong));
        let mut releases = 0;

        leaves_all(&service, || {
            let unlocked = unlock_in(&service.own, true, |_, _| {
                releases += 1;
                Ok(Clearance::proven())
            });
            let Err(UnlockError::Unsaved { why, .. }) = unlocked else {
                panic!("{unlocked:?}");
            };
            assert!(matches!(&why, NotSaved::Folder(e) if e.folder == wrong), "{why:?}");

            let released = release_covers_in(&service.own, &[], true, |_, _| {
                releases += 1;
                Ok(Clearance::proven())
            });
            assert!(released.unwrap().unsaved.is_some());
        });
        assert_eq!(releases, 2);

        let folder = service.start_and_open();
        assert_eq!(folder.unfinished_update(), None);
        let settings = crate::settings::SettingsStore::new(&service.own.state, None).settings();
        let crate::settings::Settings::Read { settings, .. } = &*settings else {
            panic!("{settings:?}");
        };
        assert!(
            settings.servers.iter().any(|server| server.id == "home"),
            "{settings:?}"
        );
    }
}

#[skuld::test]
fn a_release_in_a_wrong_folder_makes_the_lock_file_if_it_is_missing() {
    let service = Service::installed();
    let lock_file = service.own.state.join(crate::liveness::LOCK_FILE_NAME);
    std::fs::remove_file(&lock_file).unwrap();
    let_others_in(&service.own.state);

    unlock_in(&service.own, true, |_, _| {
        assert!(service::try_lock_state(&service.own).unwrap().is_none());
        Ok(Clearance::proven())
    })
    .unwrap_err();

    assert!(lock_file.is_file());
}

#[skuld::test]
fn a_release_is_refused_while_a_bridge_runs_in_a_wrong_folder() {
    for wrong in [ServiceFolder::Root, ServiceFolder::State] {
        let service = with_a_lock_file(wrong);
        let _bridge = service::try_lock_state(&service.own).unwrap().unwrap();

        let unlocked = unlock_in(&service.own, true, |_, _| panic!("released under a bridge"));
        let released = release_covers_in(&service.own, &[], true, |_, _| panic!("released under a bridge"));

        assert!(matches!(unlocked, Err(UnlockError::BridgeRuns)), "{unlocked:?}");
        released.unwrap_err();
    }
}

/// No lock can be had behind a link or in a folder, so a bridge that starts meanwhile is only seen afterwards.
#[skuld::test]
fn a_release_without_a_lock_tells_of_a_bridge_that_started_meanwhile() {
    for wrong in [Some(ServiceFolder::Root), Some(ServiceFolder::State), None] {
        for starts in [false, true] {
            let service = Service::installed();
            let lock_file = service.own.state.join(crate::liveness::LOCK_FILE_NAME);
            match wrong {
                Some(folder) => drop(service.plant(folder)),
                None => {
                    std::fs::remove_file(&lock_file).unwrap();
                    std::fs::create_dir(&lock_file).unwrap();
                }
            }
            let mut bridge = None;
            let release = |_: &CoverLock, records| {
                assert_eq!(records, CoverRecords::Unused);
                if starts {
                    // As the service does: it removes the link, or what is in the place of its lock file.
                    match wrong {
                        Some(folder) => {
                            util::dir::Dir::open_to_take(service.path_of(folder).parent().unwrap())
                                .unwrap()
                                .unlink(service.path_of(folder).file_name().unwrap())
                                .unwrap();
                            service::open_state(&service.own).unwrap();
                        }
                        None => std::fs::remove_dir(&lock_file).unwrap(),
                    }
                    bridge = service::try_lock_state(&service.own).unwrap();
                }
                Ok(Clearance::proven())
            };

            let unlocked = unlock_in(&service.own, true, release);

            let Err(UnlockError::Unsaved {
                why, a_bridge_started, ..
            }) = unlocked
            else {
                panic!("{unlocked:?}");
            };
            assert_eq!(a_bridge_started, starts, "{wrong:?}");
            assert_eq!(matches!(why, NotSaved::NoLock(_)), wrong.is_none(), "{why:?}");
            drop(bridge);
        }
    }
}

#[skuld::test]
fn an_unlock_that_releases_nothing_in_a_wrong_folder_says_both() {
    let service = with_a_lock_file(ServiceFolder::State);

    let unlocked = unlock_in(&service.own, true, |_, _| Err(not_released(vec![CoverKind::Lockdown])));

    let Err(UnlockError::Release { error, unsaved }) = unlocked else {
        panic!("{unlocked:?}");
    };
    assert_eq!(error.failed, [CoverKind::Lockdown]);
    assert!(matches!(unsaved, Some(NotSaved::Folder(_))), "{unsaved:?}");
}

/// Decided on the failed look: a process that is not elevated may not make the folder, or not see into it.
#[skuld::test]
fn without_elevation_a_state_folder_that_cannot_be_looked_at_is_a_refusal_before_any_release() {
    let missing = Service::new();
    #[cfg(target_os = "windows")]
    let closed = {
        let service = Service::installed();
        let list = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        crate::own_folders::own_folders_tests::set_list(&service.own.state, list);
        service
    };
    #[cfg(target_os = "macos")]
    let closed = {
        let service = Service::installed();
        crate::own_folders::own_folders_tests::chmod(&service.own.root, 0o000);
        service
    };
    // An administrator, or root, sees into every folder.
    let services = match stepstool::is_privileged() {
        true => vec![&missing],
        false => vec![&missing, &closed],
    };
    for service in services {
        let unlocked = unlock_in(&service.own, false, |_, _| panic!("released"));
        let released = release_covers_in(&service.own, &[], false, |_, _| panic!("released"));

        assert!(matches!(unlocked, Err(UnlockError::NotElevated)), "{unlocked:?}");
        assert!(matches!(released, Err(NotReleased::NotElevated)), "{released:?}");
    }
    #[cfg(target_os = "macos")]
    crate::own_folders::own_folders_tests::chmod(&closed.own.root, 0o755);
    assert!(!missing.own.root.exists());
}

/// A service whose folder still lets the person in, with records of Hole 0.7.
fn with_old_records() -> Service {
    let service = Service::installed();
    old_records::write_connected(&service.own.state, "home", "older");
    service
}

#[skuld::test]
fn without_elevation_a_release_is_refused_and_changes_nothing_in_a_folder_the_person_can_write_in() {
    for has_a_lock_file in [true, false] {
        let service = with_old_records();
        if !has_a_lock_file {
            std::fs::remove_file(service.own.state.join(crate::liveness::LOCK_FILE_NAME)).unwrap();
        }
        let mut releases = 0;
        let before = service.snapshot();

        let unlocked = unlock_in(&service.own, false, |_, _| {
            releases += 1;
            Ok(Clearance::proven())
        });
        let released = release_covers_in(&service.own, &[], false, |_, _| {
            releases += 1;
            Ok(Clearance::proven())
        });

        assert_eq!(service.snapshot(), before, "a lock file: {has_a_lock_file}");
        assert_eq!(releases, 0);
        assert!(matches!(unlocked, Err(UnlockError::NotElevated)), "{unlocked:?}");
        assert!(matches!(released, Err(NotReleased::NotElevated)), "{released:?}");
    }
}

#[skuld::test]
fn without_elevation_a_running_bridge_is_told_first() {
    let service = with_old_records();
    let _bridge = service::try_lock_state(&service.own).unwrap().unwrap();

    let unlocked = unlock_in(&service.own, false, |_, _| panic!("released under a bridge"));
    let released = release_covers_in(&service.own, &[], false, |_, _| panic!("released under a bridge"));

    assert!(matches!(unlocked, Err(UnlockError::BridgeRuns)), "{unlocked:?}");
    assert!(matches!(released, Err(NotReleased::Failed(_))), "{released:?}");
}

#[cfg(target_os = "windows")]
#[skuld::test]
fn a_release_leaves_no_entry_for_the_person_who_runs_it() {
    use crate::own_folders::service::service_tests::{another_account, who_is_let_in};
    for (uninstall, unreadable) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut service = with_old_records();
        service.own.account = another_account();
        let state = &service.own.state;
        if unreadable {
            for name in [StateLayout::STAMP_FILE, crate::target::STATE_FILE_NAME] {
                std::fs::write(state.join(name), "unreadable").unwrap();
            }
        }
        let mut during = None;

        let mut release = |used| {
            assert_eq!(used, CoverRecords::Used);
            during = Some(who_is_let_in(state));
            Clearance::proven()
        };
        let unsaved = match uninstall {
            false => unlock_in(&service.own, true, |_, used| Ok(release(used)))
                .err()
                .map(|e| e.to_string()),
            true => release_covers_in(&service.own, &[], true, |_, used| Ok(release(used)))
                .unwrap()
                .unsaved
                .map(|e| e.to_string()),
        };

        assert_eq!(unsaved, None);
        let after = who_is_let_in(state);
        let has = |name: &str| after.iter().any(|(file, _)| file.contains(name));
        for name in [
            "bridge-settings.json",
            StateLayout::STAMP_FILE,
            "bridge-target.json",
            "bridge-lockdown.json",
        ] {
            assert!(has(name), "{name}: {after:?}");
        }
        assert_eq!(has(".unreadable.bak"), unreadable, "{after:?}");
        for (file, accounts) in during.unwrap().iter().chain(&after) {
            assert_eq!(accounts, &["AU", "BA", "SY"], "{file}, uninstall: {uninstall}");
        }
        assert_eq!(crate::target::load(state), crate::target::Target::Off);
    }
}

/// On the elevated lane (the `TUN` label): only an elevated process can give a folder to SYSTEM.
#[cfg(target_os = "windows")]
#[skuld::test(labels = [TUN], serial = TUN)]
fn a_release_gives_the_state_folder_back_to_the_service_before_a_bridge_can_start() {
    use crate::own_folders::own_folders_tests::{access_of, set_list};
    let me = util::account::current_user_sid().unwrap();
    for uninstall in [false, true] {
        let dir = StateDir::new();
        let of_the_service = access_of(dir.path());
        set_list(
            dir.path(),
            &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})"),
        );
        assert_ne!(access_of(dir.path()), of_the_service);

        match uninstall {
            true => drop(release_covers_with(&dir, &[], |_| Ok(Clearance::proven())).unwrap()),
            false => drop(unlock_with(&dir, |_| Ok(Clearance::proven())).unwrap()),
        }

        assert_eq!(crate::target::load(dir.path()), crate::target::Target::Off);
        assert_eq!(access_of(dir.path()), of_the_service);
    }
}
