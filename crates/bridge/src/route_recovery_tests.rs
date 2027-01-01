use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tun_engine::routing::state::ThisBoot;
use tun_engine::routing::{CoverPresence, CoverRecovery, Recovery};

use crate::boot_session::{this_boot, BootSession, SharedBootSession, StartupDecision, SystemStartup};
use crate::known_lockdown::KnownLockdown;
use crate::proxy::ShadowsocksProxy;
use crate::proxy_manager::ProxyManager;
use tun_engine::routing::SystemRouting;

/// Fresh, side-effect-free manager: `ShadowsocksProxy::new()` and
/// `SystemRouting::new` are plain struct literals (no OS I/O happens until a
/// method is actually called), and `record_recovery_outcome` never calls one
/// — it only reads/writes what `ProxyManager` knows about Lockdown.
/// Production types are used directly rather than a mock: nothing here needs
/// mocking.
fn fresh_manager(dir: &std::path::Path) -> ProxyManager<ShadowsocksProxy, SystemRouting> {
    ProxyManager::new(
        ShadowsocksProxy::new(),
        SystemRouting::new(dir.to_path_buf(), None, None),
        crate::own_group::OwnGroup::unneeded(),
    )
}

fn recovery(action: CoverRecovery, presence: CoverPresence) -> Recovery {
    Recovery {
        action,
        record_intent_on: false,
        presence,
    }
}

/// Table-driven over `record_recovery_outcome` — the exact logic
/// `recover_and_record` runs on its `Ok` arm. Covers every combination of
/// action and presence: `action == Adopt` alone must NOT be read as evidence of
/// a live cover.
#[skuld::test]
async fn record_recovery_outcome_sets_the_claim_from_action_and_presence() {
    let cases = [
        (CoverRecovery::Adopt, CoverPresence::Live, true),
        (CoverRecovery::Adopt, CoverPresence::Recorded, false),
        (CoverRecovery::Adopt, CoverPresence::Indeterminate, false),
        (CoverRecovery::Sweep, CoverPresence::Live, false),
        (CoverRecovery::Sweep, CoverPresence::Recorded, false),
        (CoverRecovery::Sweep, CoverPresence::Indeterminate, false),
        (CoverRecovery::Noop, CoverPresence::Absent, false),
        (CoverRecovery::Noop, CoverPresence::Unreachable, false),
        (CoverRecovery::Noop, CoverPresence::NotPermitted, false),
    ];
    for (action, presence, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let proxy = std::sync::Arc::new(tokio::sync::Mutex::new(fresh_manager(dir.path())));
        crate::route_recovery::record_recovery_outcome(Ok(recovery(action, presence)), &proxy).await;
        assert_eq!(
            proxy.lock().await.known_lockdown() == KnownLockdown::SeenOn,
            expected,
            "({action:?}, {presence:?}) must set the claim to {expected}"
        );
    }
}

/// The panicking-task branch: a REAL [`tokio::task::JoinError`] from an
/// actually-panicked `spawn_blocking`, not a stand-in. Starts from a manager
/// that already read `true` (as an adopted claim from an EARLIER successful
/// recovery would), so this proves the panic path does not merely fail to set
/// `true` — it is exercised over a case where leaving the prior value alone
/// would silently pass. `recover_and_record` runs exactly once per bridge
/// startup, before which the claim is always its `false` default; forcing it
/// `true` first is what makes this a real proof, not a vacuous one.
#[skuld::test]
async fn record_recovery_outcome_leaves_the_claim_false_when_the_task_panics() {
    let dir = tempfile::tempdir().unwrap();
    let proxy = std::sync::Arc::new(tokio::sync::Mutex::new(fresh_manager(dir.path())));
    proxy.lock().await.set_known_lockdown(KnownLockdown::SeenOn);

    let outcome = tokio::task::spawn_blocking(|| -> Recovery { panic!("forced panic for the test") }).await;
    assert!(outcome.is_err(), "the spawned task must have actually panicked");

    crate::route_recovery::record_recovery_outcome(outcome, &proxy).await;
    assert!(
        proxy.lock().await.known_lockdown() == KnownLockdown::ByRecord,
        "a panicked recovery task must leave the claim false"
    );
}

/// The recovery itself is given: the real one changes this machine's firewall.
#[skuld::test]
async fn recover_and_record_records_what_the_recovery_of_the_managers_folder_found() {
    let dir = tempfile::tempdir().unwrap();
    let proxy = std::sync::Arc::new(tokio::sync::Mutex::new(fresh_manager(dir.path())));
    let folder = dir.path().to_path_buf();

    crate::route_recovery::recover_and_record(
        &proxy,
        &crate::test_support::stated_boot::first_start(),
        move |state_dir, _, _| {
            assert_eq!(state_dir, folder);
            recovery(CoverRecovery::Adopt, CoverPresence::Live)
        },
    )
    .await;

    assert!(proxy.lock().await.known_lockdown() == KnownLockdown::SeenOn);
}

/// Says that no bridge has recovered since the computer started, until one records it.
#[derive(Default)]
struct FirstSinceBoot(AtomicBool);

impl BootSession for FirstSinceBoot {
    fn watch(&self, _: UnboundedSender<SystemStartup>, _: oneshot::Sender<()>) {
        unreachable!("a recovery does not ask for power-ons");
    }

    fn note_command(&self) {
        unreachable!("a recovery is no command");
    }

    fn record_command(&self) -> std::io::Result<()> {
        unreachable!("a recovery is no command");
    }

    fn is_first_recovery(&self) -> bool {
        !self.0.load(Ordering::SeqCst)
    }

    fn record_recovery(&self) -> std::io::Result<()> {
        self.0.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn decide(&self) -> StartupDecision<'_> {
        unreachable!("a recovery does not decide about the startup choice");
    }
}

/// One that is cut short is repeated as the first.
#[skuld::test]
async fn a_recovery_knows_this_boot_and_is_recorded_once_it_is_over() {
    let dir = tempfile::tempdir().unwrap();
    let proxy = Arc::new(tokio::sync::Mutex::new(fresh_manager(dir.path())));
    let boot: SharedBootSession = Arc::new(FirstSinceBoot::default());
    let (told_tx, told) = std::sync::mpsc::channel();

    for cut_short in [true, false, false] {
        let (seen, told_tx) = (Arc::clone(&boot), told_tx.clone());
        crate::route_recovery::recover_and_record(&proxy, &boot, move |_, _, this_boot| {
            told_tx.send((this_boot.clone(), seen.is_first_recovery())).unwrap();
            assert!(!cut_short, "the recovery is cut short");
            recovery(CoverRecovery::Noop, CoverPresence::Absent)
        })
        .await;
    }

    let id = this_boot();
    assert!(id.is_some());
    let told: Vec<_> = told.try_iter().collect();
    let recovery_of = |first_recovery| {
        let id = id.clone();
        (ThisBoot { id, first_recovery }, first_recovery)
    };
    assert_eq!(told, [true, true, false].map(recovery_of));
}

/// The bridge before an update may be of a release that recorded nothing.
#[skuld::test]
fn a_recovery_after_an_update_is_not_the_first_of_a_boot() {
    for updated in [true, false] {
        let log_dir = tempfile::tempdir().unwrap();
        if updated {
            let driver = cosca::identity::ProcessId::current().to_record().unwrap();
            let marker = hole_common::update_marker::MarkerInfo { driver };
            hole_common::update_marker::claim(log_dir.path(), &marker, None).unwrap();
        }
        let boot: SharedBootSession = Arc::new(FirstSinceBoot::default());

        crate::boot::note_replaced_bridge(&boot, log_dir.path());

        assert_eq!(boot.is_first_recovery(), !updated);
    }
}

/// Structural guard, not a proof: it asserts `routing::recover_routes(` appears
/// exactly once in non-test bridge sources, and that the one call is in
/// `route_recovery.rs`. The three entry points (`foreground`,
/// `platform::windows`, `platform::macos`) must reach it through
/// `route_recovery.rs`, which records its verdict. The escape's visibility
/// depends on that verdict being recorded, so a second direct caller would be a
/// silent regression rather than a duplication.
///
/// Two evasions it does NOT catch, both by construction: a rename of
/// `recover_routes`, and a call routed through an alias or a re-export under a
/// different path. Modeled on `proxy_manager/cover_tests.rs`'s
/// `the_standing_cover_field_has_exactly_one_reader`, which documents the same
/// class of limitation.
#[skuld::test]
fn recover_routes_has_exactly_one_bridge_caller() {
    let pattern = regex::Regex::new(r"routing::recover_routes\(").unwrap();
    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    let mut matches: Vec<(String, usize, String)> = Vec::new();
    for entry in walkdir::WalkDir::new(&src_root) {
        let entry = entry.expect("failed to walk crates/bridge/src");
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name.ends_with("_tests.rs") {
            continue;
        }
        if path.components().any(|c| c.as_os_str() == "test_support") {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("failed to read a walked source file");
        for (line_no, line) in text.lines().enumerate() {
            if pattern.is_match(line) {
                matches.push((path.display().to_string(), line_no + 1, line.trim().to_string()));
            }
        }
    }

    let diagnostic = || {
        let mut msg = format!(
            "recover_routes_has_exactly_one_bridge_caller: pattern `{}` must match exactly once \
             in non-test bridge sources (skipping *_tests.rs and src/test_support/).\n\
             Matches found ({}):\n",
            pattern.as_str(),
            matches.len()
        );
        for (file, line_no, line) in &matches {
            msg.push_str(&format!("  {file}:{line_no}: {line}\n"));
        }
        msg.push_str(
            "A failure here means a caller runs startup recovery without recording its verdict \
             on the ProxyManager, so an adopted standing cover would leave the tray's Unblock \
             item hidden and the connect path unaware that a live cover names the previous run's \
             TUN. The one sanctioned caller is route_recovery::recover_and_record. A comment \
             quoting the pattern is a false positive and should be reworded.",
        );
        msg
    };

    assert_eq!(matches.len(), 1, "{}", diagnostic());
    let (file, _, _) = &matches[0];
    assert!(
        file.ends_with("route_recovery.rs"),
        "the one caller must be in route_recovery.rs:\n{}",
        diagnostic()
    );
}
