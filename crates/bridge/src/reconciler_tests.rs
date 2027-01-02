use super::*;
use crate::test_support::mock_tun::{Fate, MockTun};
use hole_common::config::ServerEntry;
use hole_common::config::{FilterAction, FilterRule, MatchType, StartupBehavior};
use hole_common::protocol::{ProxyConfig, SessionSource, TunnelMode};
use hole_common::settings::{RuleId, SettingsChange};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::own_group::OwnGroup;
use crate::proxy_manager::proxy_manager_tests::{session_decides, MockProxy, MockRouting};
use crate::proxy_manager::ProxyState;
use crate::test_support::log_capture::VecWriter;
use crate::test_support::rt;
use crate::test_support::stated_boot::first_start;
use crate::test_support::{save_settings, target_records};
use tun_engine::routing::failclosed::{lockdown_state, CoverLock};
use tun_engine::routing::{CoverRecovery, Recovery};

#[path = "reconciler_tests/first_start_tests.rs"]
pub(crate) mod first_start_tests;

fn test_config() -> ProxyConfig {
    ProxyConfig {
        server: ServerEntry {
            id: "test-id".into(),
            name: "test-server".into(),
            server: "example.invalid".into(),
            server_port: 8388,
            password: "super-secret-password".into(),
            method: "aes-256-gcm".into(),
            plugin: None,
            plugin_opts: None,
            validation: None,
        },
        local_port: 1080,
        tunnel_mode: TunnelMode::Full,
        filters: Vec::new(),
        dns: hole_common::config::DnsConfig {
            enabled: false,
            ..hole_common::config::DnsConfig::default()
        },
        proxy_socks5: true,
        proxy_http: false,
        local_port_http: 4074,
        diagnostic_plugin_tap: false,
    }
}

fn connected() -> Target {
    Target::Connected {
        source: SessionSource::Explicit(Box::new(test_config())),
    }
}

// step_order ordering =================================================================================================

/// A root token for tests that are not exercising cancellation. Named so the
/// call sites read as "no shutdown arrived", rather than repeating the
/// `#[allow]` at each one.
fn never_cancelled() -> CancellationToken {
    #[allow(clippy::disallowed_methods)]
    // Test-side root token; production roots live at the three entry points.
    CancellationToken::new()
}

#[skuld::test]
fn engaging_puts_lockdown_before_the_tunnel() {
    assert_eq!(
        step_order(CoverStep::Engage, "start"),
        [Phase::Cover(CoverStep::Engage), Phase::Tunnel("start")]
    );
}

#[skuld::test]
fn releasing_puts_the_tunnel_before_lockdown() {
    assert_eq!(
        step_order(CoverStep::Release, "stop"),
        [Phase::Tunnel("stop"), Phase::Cover(CoverStep::Release)]
    );
}

// cover_step ==========================================================================================================

#[skuld::test]
fn a_connected_target_with_intent_off_never_engages() {
    let target = connected();
    assert_eq!(cover_step(Intent::Off, CoverPresence::Absent, &target), CoverStep::Hold);
}

#[skuld::test]
fn an_off_target_releases_a_live_cover() {
    assert_eq!(
        cover_step(Intent::On, CoverPresence::Live, &Target::Off),
        CoverStep::Release,
        "the engaged block follows the target, not the surviving preference"
    );
}

#[skuld::test]
fn unticking_the_switch_releases_the_block_mid_session() {
    let target = connected();
    assert_eq!(
        cover_step(Intent::Off, CoverPresence::Live, &target),
        CoverStep::Release,
        "unticking the switch releases immediately rather than waiting for stop"
    );
}

#[skuld::test]
fn an_unreachable_firewall_never_yields_release() {
    let targets = [Target::Off, connected(), Target::Unreadable];
    let intents = [Intent::On, Intent::Off, Intent::Unset, Intent::Unreadable];
    for intent in intents {
        for target in &targets {
            assert_ne!(
                cover_step(intent, CoverPresence::Unreachable, target),
                CoverStep::Release,
                "a probe that cannot reach the firewall knows nothing, so it must never yield Release \
                 (intent={intent:?}, target={target:?})"
            );
        }
    }
}

#[skuld::test]
fn cover_step_is_exhaustive_over_presence() {
    use CoverPresence::{Absent, Indeterminate, Live, NotPermitted, Recorded, Unreachable};
    use CoverStep::{Engage, Hold, Release};

    // The expected answers are DATA, not recomputed from the same match arms
    // `cover_step` uses: a mirror-match would verify the test file against
    // itself, and an edited `cover_step` arm mechanically copied here would keep
    // it green. Disagreeing with a row below means arguing about the policy,
    // which is the point.

    // Target::Off — the engaged block follows the target, so intent never
    // enters. One row per presence.
    let off_table: [(CoverPresence, CoverStep); 7] = [
        (Live, Release),
        (Recorded { os_answered: true }, Release),
        (Recorded { os_answered: false }, Release),
        (Indeterminate, Release),
        (Absent, Hold),
        (Unreachable, Hold),
        (NotPermitted, Hold),
    ];

    // Target::Connected — `On`/`Unreadable` authorise engaging, `Off`/`Unset`
    // do not. One row per (armed, presence).
    let connected_table: [(bool, CoverPresence, CoverStep); 14] = [
        (true, Live, Hold),
        (true, Recorded { os_answered: true }, Engage),
        (true, Recorded { os_answered: false }, Engage),
        (true, Indeterminate, Engage),
        (true, Absent, Engage),
        (true, Unreachable, Hold),
        (true, NotPermitted, Hold),
        (false, Live, Release),
        (false, Recorded { os_answered: true }, Release),
        (false, Recorded { os_answered: false }, Release),
        (false, Indeterminate, Release),
        (false, Absent, Hold),
        (false, Unreachable, Hold),
        (false, NotPermitted, Hold),
    ];

    for intent in ALL_INTENTS {
        for presence in ALL_PRESENCES {
            let (_, expected_off) = off_table
                .iter()
                .find(|(p, _)| *p == presence)
                .copied()
                .expect("off_table must have a row for every presence");
            assert_eq!(
                cover_step(intent, presence, &Target::Off),
                expected_off,
                "target=Off intent={intent:?} presence={presence:?}"
            );

            // Target::Unreadable authorises nothing, whatever else is true.
            assert_eq!(
                cover_step(intent, presence, &Target::Unreadable),
                Hold,
                "target=Unreadable intent={intent:?} presence={presence:?}"
            );

            let armed = matches!(intent, Intent::On | Intent::Unreadable);
            let (_, _, expected_connected) = connected_table
                .iter()
                .find(|(a, p, _)| *a == armed && *p == presence)
                .copied()
                .expect("connected_table must have a row for every (armed, presence)");
            assert_eq!(
                cover_step(intent, presence, &connected()),
                expected_connected,
                "target=Connected intent={intent:?} presence={presence:?}"
            );
        }
    }
}

/// The variant lists the table above iterates.
///
/// An array named "all" is a claim, not a fact: adding a variant leaves it
/// silently short, and the one test whose name promises full coverage quietly
/// stops providing it. [`assert_variant_lists_are_complete`] is what makes
/// them true.
const ALL_INTENTS: [Intent; 4] = [Intent::On, Intent::Off, Intent::Unset, Intent::Unreadable];
const ALL_PRESENCES: [CoverPresence; 7] = [
    CoverPresence::Live,
    CoverPresence::Recorded { os_answered: true },
    CoverPresence::Recorded { os_answered: false },
    CoverPresence::Absent,
    CoverPresence::Indeterminate,
    CoverPresence::Unreachable,
    CoverPresence::NotPermitted,
];

/// Compile-time proof that the two lists above really are every variant:
/// wildcard-free matches, so a new variant fails to compile here — the same
/// idiom `cover_step` itself relies on. Never called; its body is the check.
#[allow(dead_code)]
fn assert_variant_lists_are_complete(intent: Intent, presence: CoverPresence) {
    match intent {
        Intent::On | Intent::Off | Intent::Unset | Intent::Unreadable => {}
    }
    match presence {
        CoverPresence::Live
        | CoverPresence::Recorded { .. }
        | CoverPresence::Absent
        | CoverPresence::Indeterminate
        | CoverPresence::Unreachable
        | CoverPresence::NotPermitted => {}
    }
}

// tunnel_step =========================================================================================================

#[skuld::test]
fn tunnel_step_starts_a_connected_target_with_no_live_session() {
    let target = connected();
    let Target::Connected { source } = &target else {
        unreachable!("it is connected")
    };
    assert_eq!(tunnel_step(false, &target), TunnelStep::Start(source));
}

#[skuld::test]
fn tunnel_step_holds_a_live_session_toward_a_connected_target() {
    assert_eq!(tunnel_step(true, &connected()), TunnelStep::Hold);
}

#[skuld::test]
fn tunnel_step_stops_a_live_session_toward_an_off_target() {
    assert_eq!(tunnel_step(true, &Target::Off), TunnelStep::Stop);
}

#[skuld::test]
fn tunnel_step_holds_with_no_session_and_an_off_target() {
    assert_eq!(tunnel_step(false, &Target::Off), TunnelStep::Hold);
}

#[skuld::test]
fn tunnel_step_never_stops_a_session_on_an_unreadable_target() {
    // Unreadable authorises neither connect nor disconnect. A corrupt
    // read while a session is live must not tear it down.
    assert_eq!(tunnel_step(true, &Target::Unreadable), TunnelStep::Hold);
    assert_eq!(tunnel_step(false, &Target::Unreadable), TunnelStep::Hold);
}

// reconcile_once ======================================================================================================

/// Unlike `test_config()`, a literal-IP server so `start_cancellable` can
/// actually run to completion against the mocks without a DoH bootstrap
/// resolver — mirrors `proxy_manager_tests::test_config`'s own reasoning.
fn connectable_config() -> ProxyConfig {
    ProxyConfig {
        server: ServerEntry {
            server: "127.0.0.1".into(),
            ..test_config().server
        },
        ..test_config()
    }
}

fn connectable() -> Target {
    Target::Connected {
        source: SessionSource::Explicit(Box::new(connectable_config())),
    }
}

/// The reconcile of a bridge that starts.
async fn reconcile_at_start(
    pm: &mut ProxyManager<MockProxy, MockRouting>,
    boot: &SharedBootSession,
    start: Result<CancellationToken, AdmissionError>,
) {
    let plan = plan_reconcile(pm, boot, Occasion::BridgeStart, start).await;
    reconcile_once(pm, plan.expect("a start of the bridge settles the covers")).await;
}

/// No person waits for the connect at boot, so it is not one that starts again for as long as Windows takes the device.
#[skuld::test]
fn a_boot_connect_that_loses_its_device_is_not_made_again() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), &connectable(), None).unwrap();
        let tun = MockTun::with_fates([Fate::LostDuringOpen], Fate::Opens);
        let opened = tun.state();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let mut pm = ProxyManager::new(MockProxy::new(), routing, tun, OwnGroup::unneeded());

        reconcile_at_start(&mut pm, &first_start(), Ok(never_cancelled())).await;

        assert_eq!(opened.opens(), 1);
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert!(pm.last_error().is_some(), "the person is told later");
    });
}

#[skuld::test]
fn a_persisted_connected_target_reconciles_at_startup_with_no_gui() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        target_records::save(dir.path(), &connectable(), None).unwrap();

        let routing = MockRouting::new(dir.path().to_path_buf());
        let state = routing.state();
        let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let proxy = Arc::new(Mutex::new(pm));

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        // The tunnel started with no client ever having connected...
        assert_eq!(
            proxy.lock().await.state(),
            ProxyState::Running,
            "a persisted Connected target must start the tunnel with no GUI or client involved"
        );
        // ...and the standing cover engaged, because the persisted intent is On.
        assert_eq!(
            state.lockdown_engage_calls.load(Ordering::SeqCst),
            1,
            "an On intent toward a Connected target must engage the standing cover"
        );
        // Cover-before-tunnel is `start_inner`'s own existing phase order
        // (already proven by `proxy_manager_tests`), inherited here rather
        // than re-implemented: `reconcile_once` only decides *that* both
        // happen, `start_cancellable` decides the order they happen in.
    });
}

#[skuld::test]
fn a_persisted_off_target_starts_nothing() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), &Target::Off, None).unwrap();

        let routing = MockRouting::new(dir.path().to_path_buf());
        let state = routing.state();
        let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let proxy = Arc::new(Mutex::new(pm));

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        assert_eq!(
            proxy.lock().await.state(),
            ProxyState::Stopped,
            "an Off target must not start a session"
        );
        assert_eq!(
            state.lockdown_engage_calls.load(Ordering::SeqCst),
            0,
            "an Off target must not engage the standing cover"
        );
        assert_eq!(
            state.release_all_calls.load(Ordering::SeqCst),
            0,
            "no cover was present (Absent), so there is nothing to release either"
        );
    });
}

/// The state folder was wiped under a live block, so only the operating system still shows it. A bridge that starts over
/// the empty folder, with nothing asking for a connection, opens the host.
#[skuld::test]
fn a_start_over_an_empty_state_folder_releases_a_live_cover() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let state = routing.state();
        *state.cover_presence.lock().unwrap() = CoverPresence::Live;
        let proxy = Arc::new(Mutex::new(ProxyManager::new(
            MockProxy::new(),
            routing,
            MockTun::new(),
            OwnGroup::unneeded(),
        )));

        let recovered =
            tun_engine::routing::decide_cover_recovery(lockdown_state::load_intent(dir.path()), CoverPresence::Live);
        assert!(recovered.record_intent_on);
        lockdown_state::promote_unrecorded(&CoverLock::acquire(dir.path()), None).unwrap();
        crate::route_recovery::record_recovery_outcome(Ok(recovered), &proxy).await;
        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        let pm = proxy.lock().await;
        assert_eq!(state.release_all_calls.load(Ordering::SeqCst), 1);
        assert_eq!(pm.cover_presence(), CoverPresence::Absent, "the host must be open");
        assert!(
            pm.standing_cover_expected(),
            "the block was evidence that Lockdown was on, and it stays on for the next connect"
        );
    });
}

#[skuld::test]
fn startup_recovery_runs_before_reconciliation() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        // Deliberately no `bridge-lockdown.json` at all (`Intent::Unset`) —
        // only crash recovery's own adopted-claim can authorise the standing
        // cover to engage here. If `reconcile_once` read the target before
        // recovery recorded that claim (or recovery never ran first, as
        // startup must guarantee), this would stay `Hold`, not `Engage`.
        target_records::save(dir.path(), &connectable(), None).unwrap();

        let routing = MockRouting::new(dir.path().to_path_buf());
        let state = routing.state();
        *state.cover_presence.lock().unwrap() = CoverPresence::Recorded { os_answered: true };
        let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let proxy = Arc::new(Mutex::new(pm));

        // The exact call `route_recovery::recover_and_record` makes on its
        // `Ok` arm — driven directly, the same way `route_recovery_tests.rs`
        // does, since the real `recover_routes` free function needs
        // elevation and cannot be mocked through `Routing`.
        crate::route_recovery::record_recovery_outcome(
            Ok(Recovery {
                action: CoverRecovery::Adopt,
                record_intent_on: false,
                presence: CoverPresence::Live,
            }),
            &proxy,
        )
        .await;

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        assert_eq!(
            state.lockdown_engage_calls.load(Ordering::SeqCst),
            1,
            "reconcile_once must see recovery's adopted claim — recorded before reconciliation ran — \
             and engage the standing cover even though bridge-lockdown.json itself records no intent"
        );
    });
}

#[skuld::test]
fn reconcile_once_honours_do_not_connect() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        // The user was connected when the machine went down...
        target_records::save(dir.path(), &connectable(), None).unwrap();
        // ...but had set "do not connect on startup" before that.
        save_settings(
            dir.path(),
            [SettingsChange::SetOnStartup(StartupBehavior::DoNotConnect)],
        );

        let routing = MockRouting::new(dir.path().to_path_buf());
        let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let proxy = Arc::new(Mutex::new(pm));

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        assert_eq!(
            proxy.lock().await.state(),
            ProxyState::Stopped,
            "DoNotConnect must suppress boot auto-connect even over a persisted Connected target"
        );
        assert_eq!(
            target::load(dir.path()),
            Target::Off,
            "DoNotConnect must durably persist Off, not merely hold it in memory for this pass"
        );
    });
}

/// Lists `servers` in the settings of `state_dir`, and selects the last one.
fn save_servers<const N: usize>(state_dir: &std::path::Path, servers: [ServerEntry; N]) {
    let selected = servers[N - 1].id.clone();
    save_settings(
        state_dir,
        [
            SettingsChange::AddServers(servers.into()),
            SettingsChange::SelectServer { id: selected },
            SettingsChange::SetDnsEnabled(false),
        ],
    );
}

#[skuld::test]
fn reconcile_once_honours_always_connect_over_an_off_target() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), &Target::Off, None).unwrap();
        save_servers(dir.path(), [connectable_config().server]);
        save_settings(
            dir.path(),
            [SettingsChange::SetOnStartup(StartupBehavior::AlwaysConnect)],
        );
        let pm = ProxyManager::new(
            MockProxy::new(),
            MockRouting::new(dir.path().to_path_buf()),
            MockTun::new(),
            OwnGroup::unneeded(),
        );
        let proxy = Arc::new(Mutex::new(pm));

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        assert_eq!(proxy.lock().await.state(), ProxyState::Running);
        assert_eq!(
            target::load(dir.path()),
            Target::Connected {
                source: SessionSource::Settings
            },
            "the resolved target must be durably persisted, so a later read sees what actually reconciled"
        );
    });
}

/// A block is left in force and the kill switch is on. It stays while the person is meant to be connected, and goes
/// when nothing is to connect: held with nobody to replace it, it would keep the computer offline.
#[skuld::test]
fn a_start_holds_a_leftover_block_only_for_a_connection() {
    let off = Target::Off;
    let from_settings = Target::Connected {
        source: SessionSource::Settings,
    };
    type Prepare = fn(&std::path::Path);
    let always: Prepare = |dir| save_settings(dir, [SettingsChange::SetOnStartup(StartupBehavior::AlwaysConnect)]);
    let always_with_a_server: Prepare = |dir| {
        save_servers(dir, [connectable_config().server]);
        save_settings(dir, [SettingsChange::SetOnStartup(StartupBehavior::AlwaysConnect)]);
    };
    let unreadable: Prepare = |dir| {
        std::fs::write(dir.join(crate::settings::STATE_FILE_NAME), "not json").unwrap();
    };
    let stopped = ProxyState::Stopped;
    let cases = [
        ("off, no server", &off, always, 1, 1, stopped, &off),
        ("off, no settings", &off, unreadable, 1, 1, stopped, &off),
        (
            "off, a server",
            &off,
            always_with_a_server,
            0,
            0,
            ProxyState::Running,
            &from_settings,
        ),
        (
            "connected, no server",
            &from_settings,
            always,
            0,
            0,
            stopped,
            &from_settings,
        ),
        (
            "connected, no settings",
            &from_settings,
            unreadable,
            0,
            1,
            stopped,
            &from_settings,
        ),
    ];
    for (name, recorded, prepare, releases, told, state, resolved) in cases {
        // One thread, so that the log of all of it is captured.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            target_records::save(dir.path(), recorded, None).unwrap();
            prepare(dir.path());
            lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
            let routing = MockRouting::new(dir.path().to_path_buf());
            let host = routing.state();
            *host.cover_presence.lock().unwrap() = CoverPresence::Live;
            let proxy = Arc::new(Mutex::new(ProxyManager::new(
                MockProxy::new(),
                routing,
                MockTun::new(),
                OwnGroup::unneeded(),
            )));

            let log = VecWriter::new();
            let guard = garter::tracing_test::set_default_in_current_thread(
                tracing_subscriber::fmt()
                    .with_writer(log.clone())
                    .with_ansi(false)
                    .finish(),
            );

            reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

            drop(guard);
            let log = log.snapshot_string();
            assert_eq!(
                log.matches("this start connects to nothing").count(),
                told,
                "{name}: {log}"
            );
            assert_eq!(host.release_all_calls.load(Ordering::SeqCst), releases, "{name}");
            assert_eq!(proxy.lock().await.state(), state, "{name}");
            assert_eq!(&target::load(dir.path()), resolved, "{name}");
        });
    }
}

/// The person was connected, and the update could not bring their server over. The block that is in force stays, since
/// nothing said to lift it, and no target is stored.
#[skuld::test]
fn a_start_with_an_unfinished_update_connects_to_nothing_and_stores_nothing() {
    use crate::test_support::old_records;
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        old_records::write_connected(dir.path(), "home", "older");
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        std::fs::create_dir(dir.path().join(crate::settings::STATE_FILE_NAME)).unwrap();
        let record = std::fs::read(dir.path().join(old_records::TARGET_FILE)).unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let host = routing.state();
        *host.cover_presence.lock().unwrap() = CoverPresence::Live;
        let proxy = Arc::new(Mutex::new(ProxyManager::new(
            MockProxy::new(),
            routing,
            MockTun::new(),
            OwnGroup::unneeded(),
        )));
        let _folder = crate::boot::open_state_folder(&proxy, crate::test_support::state_lock(dir.path()))
            .await
            .unwrap();

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        let pm = proxy.lock().await;
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert_eq!(pm.last_error(), None, "no connect was tried");
        assert_eq!(host.release_all_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            std::fs::read(dir.path().join(old_records::TARGET_FILE)).unwrap(),
            record
        );
    });
}

/// The connection was made from the command line, whose record holds all it takes to connect again. The person had
/// chosen "Do not connect", and the settings that say so cannot be used yet.
#[skuld::test]
fn a_start_with_an_unfinished_update_does_not_repeat_a_command_line_connection() {
    use crate::test_support::old_records;
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let mut config = old_records::config_with("cli", "tunnel_mode", "socks_only".into());
        config["server"]["server"] = "127.0.0.1".into();
        let record = old_records::target(Some(config.clone()));
        std::fs::write(dir.path().join(old_records::TARGET_FILE), &record).unwrap();
        std::fs::write(
            dir.path().join(old_records::STARTUP_FILE),
            old_records::startup("do_not_connect", Some(config)),
        )
        .unwrap();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        std::fs::create_dir(dir.path().join(crate::settings::STATE_FILE_NAME)).unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let host = routing.state();
        *host.cover_presence.lock().unwrap() = CoverPresence::Live;
        let proxy = Arc::new(Mutex::new(ProxyManager::new(
            MockProxy::new(),
            routing,
            MockTun::new(),
            OwnGroup::unneeded(),
        )));
        let folder = crate::boot::open_state_folder(&proxy, crate::test_support::state_lock(dir.path()))
            .await
            .unwrap();
        assert!(folder.unfinished_update().is_some(), "setup");

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        let pm = proxy.lock().await;
        assert_eq!(pm.state(), ProxyState::Stopped);
        assert_eq!(pm.last_error(), None, "no connect was tried");
        assert_eq!(host.release_all_calls.load(Ordering::SeqCst), 0, "the block stays");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(old_records::TARGET_FILE)).unwrap(),
            record
        );
    });
}

/// No target was recorded, and none is while the update is unfinished.
#[skuld::test]
fn a_start_with_an_unfinished_update_records_no_target() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(crate::settings::STATE_FILE_NAME)).unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        let proxy = Arc::new(Mutex::new(ProxyManager::new(
            MockProxy::new(),
            routing,
            MockTun::new(),
            OwnGroup::unneeded(),
        )));
        let _folder = crate::boot::open_state_folder(&proxy, crate::test_support::state_lock(dir.path()))
            .await
            .unwrap();

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        assert!(!dir.path().join(target::STATE_FILE_NAME).exists());
    });
}

/// Starts a bridge in `dir`, and checks that it connects to nothing and leaves the target as it is.
async fn assert_a_start_holds(dir: &std::path::Path, case: &str) {
    let record = std::fs::read(dir.join(target::STATE_FILE_NAME)).unwrap();
    let pm = ProxyManager::new(
        MockProxy::new(),
        MockRouting::new(dir.to_path_buf()),
        MockTun::new(),
        OwnGroup::unneeded(),
    );
    let proxy = Arc::new(Mutex::new(pm));

    reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

    let pm = proxy.lock().await;
    assert_eq!(pm.state(), ProxyState::Stopped, "{case}");
    assert_eq!(pm.last_error(), None, "{case}: no connect was tried");
    assert_eq!(
        std::fs::read(dir.join(target::STATE_FILE_NAME)).unwrap(),
        record,
        "{case}"
    );
}

/// The choice that cannot be read may be "Do not connect". A connection from the command line holds all it takes to
/// connect again, and is not made either.
#[skuld::test]
fn a_start_holds_the_tunnel_when_the_settings_cannot_be_used() {
    let from_settings = Target::Connected {
        source: SessionSource::Settings,
    };
    for target in [Target::Off, from_settings, connectable()] {
        let dir = tempfile::tempdir().unwrap();
        target_records::save(dir.path(), &target, None).unwrap();
        let settings = dir.path().join(crate::settings::STATE_FILE_NAME);
        std::fs::write(&settings, "not json").unwrap();
        rt().block_on(assert_a_start_holds(dir.path(), &format!("not JSON, {target:?}")));

        std::fs::remove_file(&settings).unwrap();
        save_settings(
            dir.path(),
            [SettingsChange::SetOnStartup(StartupBehavior::RestoreLastState)],
        );
        save_servers(dir.path(), [connectable_config().server]);
        util::dir::testing::while_its_reads_fail(&settings, || {
            rt().block_on(assert_a_start_holds(dir.path(), &format!("a failed read, {target:?}")));
        });
        assert_eq!(target::load(dir.path()), target, "a failed read");
    }
}

/// The bridge was connected from the settings, and they were changed before it ran again.
#[skuld::test]
fn a_restarted_bridge_connects_with_the_file() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let old = connectable_config().server;
        save_servers(dir.path(), [old.clone()]);
        let connected = Target::Connected {
            source: SessionSource::Settings,
        };
        target_records::save(dir.path(), &connected, None).unwrap();
        let new = ServerEntry {
            id: "new-id".into(),
            server: "127.0.0.2".into(),
            server_port: 8399,
            ..old
        };
        save_servers(dir.path(), [new]);
        let rule = FilterRule {
            address: "example.com".into(),
            matching: MatchType::Exactly,
            action: FilterAction::Block,
        };
        save_settings(
            dir.path(),
            [SettingsChange::AddRule {
                id: RuleId("r1".into()),
                rule,
            }],
        );
        let mock = MockProxy::new();
        let started = mock.state_handle();
        let pm = ProxyManager::new(
            mock,
            MockRouting::new(dir.path().to_path_buf()),
            MockTun::new(),
            OwnGroup::unneeded(),
        );
        let proxy = Arc::new(Mutex::new(pm));

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        let pm = proxy.lock().await;
        assert_eq!(pm.state(), ProxyState::Running, "{:?}", pm.last_error());
        let config = started.last_config.lock().unwrap();
        assert_eq!(
            config.as_ref().unwrap().server[0].config.addr().to_string(),
            "127.0.0.2:8399"
        );
        assert_eq!(session_decides(&pm, "example.com"), FilterAction::Block);
        assert_eq!(target::load(dir.path()), connected);
    });
}

// Sanctioned release call sites =======================================================================================
//
// `release_all_covers()` is unconditional and knows nothing about cover
// state. A single caller in `reconciler.rs` is not achievable without an
// event-driven reconcile invocation: `handle_unblock`'s direct call is
// deliberate, since it must work while a wedged teardown holds
// `state.proxy.lock()`, so it cannot route through the reconciler/manager at
// all. So this guards the weaker property instead: every real caller is one of
// the independently-reasoned-about sites below, each with its own doc
// explaining why it releases directly rather than through the others. An
// undocumented extra caller would be a divergent release path. Same walk
// pattern as `proxy_manager_tests.rs`'s
// `no_bridge_source_derives_cover_state_from_a_session`.
//
// The pattern matches the free function `failclosed::release_all` as well as
// the `Routing` trait method that wraps it: `cutover::release_covers` calls the
// free function directly (it has no `Routing` handle, since there is no
// bridge), so matching only the trait method would leave it invisible.

/// Regex for a Rust function declaration, used to attribute a call site to the
/// function that lexically encloses it. A backwards line walk is a heuristic —
/// a call inside a nested `fn` attributes to the nested one (correct), a call
/// inside a closure attributes to the enclosing `fn` (correct), and a call
/// generated inside a macro body may mis-attribute (accepted: this guard fails
/// loud, so a mis-attribution surfaces as a failure to investigate, never as a
/// silent pass).
pub(crate) fn fn_decl_re() -> regex::Regex {
    regex::Regex::new(
        r#"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"#,
    )
    .expect("fn-declaration regex must compile")
}

/// Every `pattern` match in `text`, as `(enclosing function name, trimmed
/// line)`. Identity is the function name, not the line number, so an edit
/// above a call site cannot change what the guard sees — the property
/// `the_sanctioned_caller_guard_survives_line_shifts` pins.
pub(crate) fn call_sites_by_function(text: &str, pattern: &regex::Regex) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if pattern.is_match(line) {
            out.push((enclosing_fn(&lines, idx), line.trim().to_string()));
        }
    }
    out
}

/// The name of the function whose declaration is the nearest at or above `lines[idx]`.
fn enclosing_fn(lines: &[&str], idx: usize) -> String {
    let decl = fn_decl_re();
    (0..=idx)
        .rev()
        .find_map(|i| decl.captures(lines[i]).map(|c| c[1].to_string()))
        .unwrap_or_else(|| "<no enclosing fn>".to_string())
}

/// Every form the cover release is reachable through: the `Routing` trait
/// method, and the `failclosed::release_all` free function it wraps. A caller
/// with no bridge (and so no `Routing` handle) can only use the latter, so a
/// pattern naming only the former guards nothing against it. The free function can also be handed on as a value.
fn cover_release_pattern() -> regex::Regex {
    regex::Regex::new(r"\brelease_all(?:_covers)?\s*\(|\bfailclosed::release_all[),]")
        .expect("cover-release regex must compile")
}

/// An undocumented extra caller of the cover release would mean a new release
/// path was added outside the reasoned-about sites: a divergent teardown route.
#[skuld::test]
fn cover_release_has_the_known_sanctioned_caller_set() {
    let pattern = cover_release_pattern();
    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");

    // (file suffix, enclosing fn) for every caller reasoned about above.
    // Anchored on the function, NOT the line: an unrelated edit above a call
    // must not fail this guard, because the only tempting repair for that is
    // to bump the number, which re-blesses whatever moved into the old slot.
    // Exact paths relative to `src/`, never `ends_with` suffixes: a suffix
    // match would also bless a future `platform/ipc.rs` or `dns/reconciler.rs`.
    let sanctioned: &[(&str, &str)] = &[
        ("ipc.rs", "handle_unblock"),              // deliberately bypasses `state.proxy.lock()`.
        ("proxy_manager.rs", "turn_lockdown_off"), // the explicit off-toggle.
        ("proxy_manager.rs", "release_covers"),    // a teardown and the Disconnect, ordered after routes.
        ("reconciler.rs", "reconcile_once"),       // boot-time reconciliation.
        // The uninstaller's escape: no bridge, so no `Routing` handle and no
        // reconciler to route through, and it is the LAST thing that can clear
        // a persistent WFP filter before the binary is deleted. Its
        // own liveness refusal is what keeps it from desyncing a live posture.
        ("cutover.rs", "release_covers"),
        ("cutover.rs", "unlock"), // the way out with no bridge: no `Routing` handle, and the liveness refusal, as above.
        ("unreleased_covers.rs", "release_all"), // the one way the four callers inside the bridge reach the trait.
    ];

    let mut matches: Vec<(String, String, String)> = Vec::new();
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
        for (func, line) in call_sites_by_function(&text, &pattern) {
            matches.push((path.display().to_string(), func, line));
        }
    }

    let diagnostic = || {
        let mut msg = format!(
            "cover_release_has_the_known_sanctioned_caller_set: pattern `{}` must match \
             only inside the {} known sanctioned functions in non-test bridge sources (skipping \
             *_tests.rs and src/test_support/).\nMatches found ({}):\n",
            pattern.as_str(),
            sanctioned.len(),
            matches.len()
        );
        for (file, func, line) in &matches {
            msg.push_str(&format!("  {file} fn {func}: {line}\n"));
        }
        msg.push_str(
            "A failure here means one of three things: a new, undocumented release path was added \
             (the real defect — add it to `sanctioned` above only after writing down, next to the \
             call, why it cannot route through one of the existing ones), a sanctioned call was \
             renamed or removed (update `sanctioned` to match), or a comment/doc string in a walked \
             file now quotes the pattern, which is a false positive and should be reworded.",
        );
        msg
    };

    // SET equality, not count-plus-membership: two calls inside one sanctioned
    // function and none in another satisfies the latter while a whole
    // reasoned-about release path has silently disappeared. Paths are compared
    // exactly, relative to `src/`, so a suffix match cannot bless a future
    // `platform/ipc.rs`.
    let found: std::collections::BTreeSet<(String, String)> = matches
        .iter()
        .map(|(file, func, _)| {
            let rel = std::path::Path::new(file)
                .strip_prefix(&src_root)
                .unwrap_or(std::path::Path::new(file))
                .to_string_lossy()
                .replace('\\', "/");
            (rel, func.clone())
        })
        .collect();
    let expected: std::collections::BTreeSet<(String, String)> = sanctioned
        .iter()
        .map(|(f, n)| ((*f).to_string(), (*n).to_string()))
        .collect();
    assert_eq!(found, expected, "{}", diagnostic());
}

// Line-shift resilience ===============================================================================================

/// `cover_release_has_the_known_sanctioned_caller_set` pins its whitelist by
/// enclosing function name rather than by line number. Line numbers made the
/// guard fail on every unrelated edit above a sanctioned call, and the
/// tempting repair — bumping the numbers — silently re-blesses whatever moved
/// into the old position. This asserts the property that repair-by-renumber
/// destroyed: shifting a call site's line must not change its identity.
#[skuld::test]
fn the_sanctioned_caller_guard_survives_line_shifts() {
    let src = "fn alpha() {\n    something();\n}\n\nfn beta() {\n    routing.release_all_covers(&routing.lock_covers())?;\n}\n";
    let shifted = "fn alpha() {\n    something();\n}\n\n// an unrelated comment\n\nfn beta() {\n    routing.release_all_covers(&routing.lock_covers())?;\n}\n";

    let pattern = regex::Regex::new(r"release_all_covers\s*\(").unwrap();
    let before = call_sites_by_function(src, &pattern);
    let after = call_sites_by_function(shifted, &pattern);

    assert_eq!(before.len(), 1, "expected exactly one call site, got {before:?}");
    assert_eq!(
        before, after,
        "a line shift changed the guard's view of the call site: {before:?} vs {after:?}"
    );
    assert_eq!(before[0].0, "beta", "call site attributed to the wrong function");
}

/// The pattern must match both forms: a caller that reaches past the trait to
/// `failclosed::release_all` (as `cutover::release_covers` does) must be visible
/// to the guard. Pinning both is what makes an injected stray caller fail
/// `cover_release_has_the_known_sanctioned_caller_set` rather than pass it.
#[skuld::test]
fn the_cover_release_pattern_catches_the_free_function_too() {
    let src = "fn stray() {\n    tun_engine::routing::failclosed::release_all(&state_dir)?;\n}\n\n\
               fn viaz_trait() {\n    routing.release_all_covers(&routing.lock_covers())?;\n}\n";
    let sites = call_sites_by_function(src, &cover_release_pattern());

    let names: Vec<&str> = sites.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(names, vec!["stray", "viaz_trait"], "{sites:?}");
}

/// The other half of the pattern's contract: `release_all_with` and
/// `release_covers_in` are internals of the release, not new release paths,
/// and matching them would make the guard fail on every refactor of the impl.
#[skuld::test]
fn the_cover_release_pattern_ignores_the_release_internals() {
    let src = "fn inner() {\n    release_all_with(t, s, ops)?;\n    release_covers_in(d, p, r, q)?;\n}\n";
    let sites = call_sites_by_function(src, &cover_release_pattern());
    assert!(sites.is_empty(), "{sites:?}");
}

/// A call inside a closure belongs to the function that lexically encloses the
/// closure — there is no `fn` declaration to find in between, so the backwards
/// walk must not stop early or attribute it to the previous function.
#[skuld::test]
fn a_call_inside_a_closure_belongs_to_its_enclosing_function() {
    let src = "fn alpha() {\n    noop();\n}\n\nasync fn gamma() {\n    let f = || {\n        routing.release_all_covers(&routing.lock_covers())?;\n    };\n}\n";
    let pattern = regex::Regex::new(r"release_all_covers\s*\(").unwrap();
    let sites = call_sites_by_function(src, &pattern);
    assert_eq!(sites.len(), 1, "expected exactly one call site, got {sites:?}");
    assert_eq!(sites[0].0, "gamma", "closure body attributed to the wrong function");
}

// Boot cancellation ===================================================================================================

/// `reconcile_once`'s one call site is reached from three
/// startup paths, each owning a shutdown signal — SIGINT/SIGTERM in the
/// foreground, SCM Stop and launchd's SIGTERM in the two service paths — and
/// that signal is exactly what has nothing to reach while a boot auto-connect
/// is in flight. A token nothing else holds cannot be cancelled by anyone.
#[skuld::test]
fn a_cancelled_boot_reconcile_abandons_the_start() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), true, None).unwrap();
        target_records::save(dir.path(), &connectable(), None).unwrap();

        let routing = MockRouting::new(dir.path().to_path_buf());
        let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
        let proxy = Arc::new(Mutex::new(pm));

        // Shutdown arrived before reconciliation reached the start — the
        // machine is going down mid-boot.
        #[allow(clippy::disallowed_methods)]
        // Test-side root token; the production roots live at the three entry points.
        let shutdown = CancellationToken::new();
        shutdown.cancel();

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(shutdown.clone())).await;

        assert_ne!(
            proxy.lock().await.state(),
            ProxyState::Running,
            "a cancelled shutdown token must abandon the boot auto-connect, not start a tunnel \
             the process is about to abandon"
        );
    });
}

// teardown_cover_disposition ==========================================================================================

/// A cover is kept toward a target that still authorises it, and swept once the target or the intent does not.
#[skuld::test]
fn teardown_keeps_a_cover_only_while_the_intent_and_the_target_authorise_it() {
    use CoverDisposition as D;
    let connected = connected();
    let table = [
        (Intent::On, &connected, D::KeepEngaged),
        (Intent::On, &Target::Off, D::ReleaseNow),
        (Intent::Off, &connected, D::ReleaseNow),
    ];
    for (intent, target, expected) in table {
        assert_eq!(
            teardown_cover_disposition(intent, CoverPresence::Live, target),
            expected,
            "intent={intent:?} target={target:?}"
        );
    }
}

/// What was put up for a connection on record is settled as at a teardown, and what was put up for any other goes.
#[skuld::test]
fn a_failed_start_keeps_its_block_only_for_a_connection_on_record() {
    use CoverDisposition::{KeepEngaged, ReleaseNow};
    use CoverPresence::{Absent, Live, Unreachable};
    let connected = connected();
    for (intent, presence, target, expected) in [
        (Intent::On, Live, &connected, KeepEngaged),
        (Intent::Unreadable, Live, &connected, KeepEngaged),
        // Lockdown was turned off meanwhile.
        (Intent::Off, Live, &connected, ReleaseNow),
        (Intent::Unset, Live, &connected, ReleaseNow),
        (Intent::Off, Absent, &connected, KeepEngaged),
        (Intent::Off, Unreachable, &connected, KeepEngaged),
        (Intent::On, Live, &Target::Off, ReleaseNow),
        (Intent::On, Absent, &Target::Off, ReleaseNow),
        (Intent::On, Unreachable, &Target::Off, ReleaseNow),
        (Intent::On, Live, &Target::Unreadable, ReleaseNow),
        (Intent::Off, Unreachable, &Target::Unreadable, ReleaseNow),
    ] {
        assert_eq!(
            failed_start_cover_disposition(intent, presence, target),
            expected,
            "intent={intent:?} presence={presence:?} target={target:?}"
        );
    }
}

// Contract guards =====================================================================================================

/// Whether `line` DECIDES from a value rather than merely naming or
/// constructing one.
///
/// `=>` and `==`/`!=` are the obvious forms. The rest are the ones that
/// silently slipped past an earlier version of these guards: `matches!`,
/// a match arm split so a bare `Variant` sits alone on its own line (leading
/// or trailing `|`), and the three binding forms — `if let`, `while let`, and
/// let-else — which pattern-match without any of the above tokens.
pub(crate) fn line_decides(line: &str) -> bool {
    let t = line.trim();
    t.contains("=>")
        || t.contains("==")
        || t.contains("!=")
        || t.contains("matches!")
        || t.contains("if let")
        || t.contains("while let")
        || (t.starts_with("let ") && t.contains(" else"))
        || t.ends_with('|')
        || t.starts_with('|')
}

/// Strip comment lines so a doc comment naming a variant is not mistaken for
/// a decision site. Crude on purpose: it must never hide a real match arm.
fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines().enumerate().filter(|(_, l)| {
        let t = l.trim_start();
        // NOT `starts_with('*')`: that also drops real code beginning with a
        // dereference (`*cover_presence != ..`), exactly a line this guard
        // exists to catch. Block-comment interiors become a false-positive
        // source instead — a spurious failure is safe; a silently skipped
        // decision site is not.
        !t.starts_with("//") && !t.starts_with("/*")
    })
}

/// A contract stated in prose at a definition site is violated at a call site
/// far away. `SessionEvent`'s own doc says "do not collapse any two variants
/// onto their shared consequence", and a call site that re-derives a
/// per-variant policy of its own does exactly that. So per-variant policy
/// lives ON the type — one exhaustive match per question — and nowhere else.
///
/// Constructing a variant (`stop_with(SessionEvent::Blipped)`) is fine and
/// deliberately not matched here: a caller naming its own cause is the API
/// working. What this forbids is DECIDING from one (`=>`, `==`, `!=`).
#[skuld::test]
fn session_event_policy_lives_on_the_type_not_at_call_sites() {
    // The two exhaustive deciders, by path relative to `src/`.
    let offenders = decisions_outside(&["target.rs", "reconciler.rs"], "SessionEvent::");
    assert!(
        offenders.is_empty(),
        "per-variant SessionEvent policy decided outside `target.rs`/`reconciler.rs`:\n  {}\n\
         Add a classifier method to `SessionEvent` (one exhaustive match, in one place) and ask \
         it here instead. A sixth variant must be a compile error once, not silently inherit a \
         group at every site that forgot it.",
        offenders.join("\n  ")
    );
}

/// The same rule for [`crate::coverage::Coverage`] and the [`crate::coverage::CoverPlan`] it yields: whether a
/// start engages, hands over or releases the transient cover is decided once, by `Coverage::plan`, and a call
/// site that matched a `Coverage` variant would make its own decision. `CoverPlan` has no methods; the one
/// sanctioned `match` on it is the dispatch in `ProxyManager::start_once`, each arm exactly once.
#[skuld::test]
fn coverage_policy_lives_on_the_type_not_at_call_sites() {
    let offenders = decisions_outside(&["coverage.rs"], "Coverage::");
    assert!(
        offenders.is_empty(),
        "per-variant Coverage policy decided outside `coverage.rs`:\n  {}\n\
         Ask `Coverage::plan` instead.",
        offenders.join("\n  ")
    );

    // `proxy_manager.rs` is scanned apart: its `CoverPlan` decisions must be exactly the dispatch arms, each once,
    // inside `start_once`. A moved or duplicated arm, or a decision elsewhere in the file, is an offender.
    let offenders = decisions_outside(&["coverage.rs", "proxy_manager.rs"], "CoverPlan::");
    assert!(
        offenders.is_empty(),
        "per-variant CoverPlan policy decided outside `coverage.rs` and the one dispatch match in \
         `start_once`:\n  {}\n\
         Add a method to `CoverPlan` (one exhaustive match) and ask it instead.",
        offenders.join("\n  ")
    );

    let text = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/proxy_manager.rs"))
        .expect("failed to read proxy_manager.rs");
    let lines: Vec<&str> = text.lines().collect();
    let mut found: Vec<(String, String)> = code_lines(&text)
        .filter(|(_, l)| l.contains("CoverPlan::") && line_decides(l))
        .map(|(i, l)| (enclosing_fn(&lines, i), l.trim().to_string()))
        .collect();
    let mut want: Vec<(String, String)> = DISPATCH_ARMS
        .iter()
        .map(|arm| ("start_once".to_string(), (*arm).to_string()))
        .collect();
    found.sort();
    want.sort();
    assert_eq!(
        found, want,
        "the `CoverPlan` decisions in `proxy_manager.rs` must be the dispatch arms, once each, in `start_once`"
    );
}

const DISPATCH_ARMS: [&str; 3] = [
    "CoverPlan::Engage { unblock_snapshot } => {",
    "CoverPlan::HandToLockdown => {",
    "CoverPlan::FailOpen => {",
];

/// Whether `line` decides from a value named by `token` ([`line_decides`]). A match arm whose pattern does not name
/// it only constructs one in its body (`Block => Err(TcpDrop::RuleBlock { .. })`), unless that body
/// decides from it itself.
fn decides_from(line: &str, token: &str) -> bool {
    match line.split_once("=>") {
        Some((pattern, body)) => pattern.contains(token) || (body.contains(token) && line_decides(body)),
        None => line.contains(token) && line_decides(line),
    }
}

/// Every non-test line of `crates/bridge/src` that names `token` and decides from it ([`decides_from`]), outside
/// the `sanctioned` files (paths relative to `src/`).
pub(crate) fn decisions_outside(sanctioned: &[&str], token: &str) -> Vec<String> {
    let scan_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders: Vec<String> = Vec::new();

    for entry in walkdir::WalkDir::new(&scan_root) {
        let entry = entry.expect("failed to walk crates/bridge/src");
        let path = entry.path();
        if !entry.file_type().is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Relative PATH, never a bare file name: `macos.rs` alone would
        // exempt every file of that name in the tree.
        let rel = path
            .strip_prefix(&scan_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if name.ends_with("_tests.rs") || sanctioned.contains(&rel.as_str()) {
            continue;
        }
        if path.components().any(|c| c.as_os_str() == "test_support") {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("failed to read a walked source file");
        for (idx, line) in code_lines(&text) {
            if decides_from(line, token) {
                offenders.push(format!("{}:{}: {}", path.display(), idx + 1, line.trim()));
            }
        }
    }
    offenders
}

/// The same defect shape as [`session_event_policy_lives_on_the_type_not_at_call_sites`],
/// on the other axis. `CoverPresence` carries a rule stated in prose in
/// `openapi.yaml` and in two doc comments — *"`indeterminate` and
/// `unreachable` mean the probe could not give a real answer; every
/// escape-offering site must treat them like `live`, never like `absent`"* —
/// and every site re-derived it with its own comparison.
///
/// A site that writes `== Live` silently excludes the two uncertain variants
/// and resolves an unreachable probe toward "nothing is blocking", which is
/// the one direction that must never happen. So comparisons against a variant
/// are forbidden outside the two type definitions; ask `is_present()` (or the
/// deliberately narrow `is_confirmed_live()`) instead.
///
/// Scans the whole workspace, not just this crate: there are TWO
/// `CoverPresence` types — `tun_engine::routing`'s and the generated wire type
/// — and `crates/hole` cannot depend on tun-engine, so no single decider can
/// own both. The invariant is per-type, and so is the check.
#[skuld::test]
fn cover_presence_is_never_compared_against_a_variant() {
    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let scan_root = workspace.clone();
    // The type definitions, plus the platform modules that PRODUCE the probe
    // (they classify their own raw OS result; the invariant binds consumers).
    // Path-qualified: a bare `macos.rs`/`windows.rs` would exempt every unrelated
    // file of that name, including `crates/bridge/src/platform/macos.rs`.
    let sanctioned = [
        "crates/tun-engine/src/routing.rs",
        "crates/common/src/protocol.rs",
        "crates/tun-engine/src/routing/failclosed/macos.rs",
        "crates/tun-engine/src/routing/failclosed/standing_evidence.rs",
        "crates/tun-engine/src/routing/failclosed/windows.rs",
    ];
    let mut offenders: Vec<String> = Vec::new();

    for entry in walkdir::WalkDir::new(workspace.join("crates")) {
        let entry = entry.expect("failed to walk crates/");
        let path = entry.path();
        if !entry.file_type().is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Relative PATH, never a bare file name: `macos.rs` alone would
        // exempt every file of that name in the tree.
        let rel = path
            .strip_prefix(&scan_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if name.ends_with("_tests.rs") || sanctioned.contains(&rel.as_str()) {
            continue;
        }
        if path
            .components()
            .any(|c| c.as_os_str() == "test_support" || c.as_os_str() == "target")
        {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("failed to read a walked source file");
        for (idx, line) in code_lines(&text) {
            if line.contains("CoverPresence::") && line_decides(line) {
                offenders.push(format!("{}:{}: {}", path.display(), idx + 1, line.trim()));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "CoverPresence compared against a variant outside its own type definition:\n  {}\n\
         Call `is_present()` instead. Writing `== Live` by hand drops Indeterminate and \
         Unreachable, which resolves an uncertain probe toward \"nothing is blocking\" — the one \
         direction an escape-offering site must never take.",
        offenders.join("\n  ")
    );
}

/// The guards are only worth having if they FAIL on the shapes that slipped
/// past earlier versions. Asserted directly against the predicate rather than
/// by mutating real sources, so a regression in `line_decides` cannot hide
/// behind a whitelist entry.
#[skuld::test]
fn the_decision_predicate_catches_every_pattern_matching_form() {
    for line in [
        "        SessionEvent::GaveUp => CoverDisposition::ReleaseNow,",
        "    if event == SessionEvent::GaveUp {",
        "    if event != SessionEvent::GaveUp {",
        "    matches!(e, SessionEvent::GaveUp)",
        "    if let SessionEvent::GaveUp = event {",
        "    while let SessionEvent::GaveUp = next() {",
        "    let SessionEvent::GaveUp = event else { return };",
        "        SessionEvent::CutoverRestart |",
        "        | SessionEvent::ProcessExiting => x,",
    ] {
        assert!(line_decides(line), "predicate missed a decision form: {line:?}");
    }
    // Construction and naming must NOT trip it, or every call site becomes an
    // offender and the guard gets whitelisted into uselessness.
    for line in [
        "    self.stop_with(SessionEvent::Blipped).await?;",
        "    Some(SessionEvent::GaveUp)",
        "        crate::target::SessionEvent::CutoverRestart",
    ] {
        assert!(!line_decides(line), "predicate flagged a construction site: {line:?}");
    }
}

// Boot auto-connect fails OPEN ========================================================================================

/// A boot auto-connect that fails must leave the host REACHABLE, not blocked.
///
/// The transient block-until-connected cover is engaged without the user ever
/// asking for a kill switch, so a bug anywhere in the connect path would strand
/// them with no network and no obvious cause. That trade is only acceptable
/// where the user opted in: with the lockdown intent ON the standing cover
/// still engages and still holds, which this test deliberately does not touch.
#[skuld::test]
fn a_failed_boot_connect_leaves_the_host_reachable() {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        // Kill switch OFF — the only case where the transient cover decides
        // the outcome. With it on, the standing cover governs instead.
        lockdown_state::set_enabled(&CoverLock::acquire(dir.path()), false, None).unwrap();
        target_records::save(dir.path(), &connectable(), None).unwrap();

        let routing = MockRouting::new(dir.path().to_path_buf());
        let state = routing.state();
        let pm = ProxyManager::new(
            MockProxy::failing_start(),
            routing,
            MockTun::new(),
            OwnGroup::unneeded(),
        );
        let proxy = Arc::new(Mutex::new(pm));

        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;

        assert_eq!(
            state.cover_engage_calls.load(Ordering::SeqCst),
            0,
            "a boot auto-connect must not engage the transient fail-closed cover: a failure \
             anywhere in the connect path would leave the user with no network"
        );
        assert!(
            !proxy.lock().await.blocked_until_connected(),
            "a failed boot connect must not leave the host in the blocked state"
        );
    });
}

/// A boot auto-connect that fails is only visible in bridge.log; the cause
/// behind the error's `Display` must be there.
#[skuld::test]
async fn a_failed_boot_connect_logs_the_cause_chain() {
    let dir = tempfile::tempdir().unwrap();
    target_records::save(dir.path(), &connectable(), None).unwrap();
    let routing = MockRouting::failing_gateway(dir.path().to_path_buf());
    let pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), OwnGroup::unneeded());
    let proxy = Arc::new(Mutex::new(pm));

    let writer = garter::test_utils::WaitableWriter::new();
    let sink = writer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    {
        let _g = garter::tracing_test::set_default_in_current_thread(subscriber);
        reconcile_at_start(&mut *proxy.lock().await, &first_start(), Ok(never_cancelled())).await;
    }

    let log = writer.snapshot();
    assert!(
        log.contains(crate::test_support::MOCK_GATEWAY_CAUSE),
        "bridge.log must name the cause: {log}"
    );
}
