//! The standing cover's permit for Hole's own programs, end to end through
//! `start_inner`: where a permit names files, it must name the plugin binary
//! that actually ran. Needs the staged dist directory (`DIST_BIN`)
//! for a real, spawnable `ex-ray`.

// `CancellationToken::new` is the test harness's root signal here, matching
// the sanctioned-test-file exception in `proxy_manager_tests.rs` (clippy.toml's
// "Bridge cancellation contract" carve-out).
#![allow(clippy::disallowed_methods)]

use super::proxy_manager_tests::{rt, test_config, MockProxy, MockRouting};
use super::*;
use crate::own_group::own_group_tests::{group_taken, programs_named};
use crate::test_support::dist_fixture::*;
use crate::test_support::mock_tun::MockTun;
use crate::test_support::skuld_fixtures::*;
use std::env::consts::EXE_SUFFIX;
use std::path::Path;
use tun_engine::routing::failclosed::lockdown_state;

/// A Full-mode start with the kill switch on and a real `ex-ray` beside the
/// (staged) bridge exe has `install_lockdown` permit that `ex-ray` and the bridge.
#[skuld::test(labels = [DIST_BIN])]
fn start_permits_the_plugin_binary_that_ran(#[fixture(dist_dir)] dist: &Path) {
    rt().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let routing = MockRouting::new(dir.path().to_path_buf());
        lockdown_state::set_enabled(&routing.lock_covers(), true, None).unwrap();
        let routing_state = routing.state();
        let mut pm = ProxyManager::new(MockProxy::new(), routing, MockTun::new(), group_taken(501));
        assert!(
            pm.standing_cover_expected(),
            "HARNESS: the lockdown intent set above must make install_lockdown reachable"
        );
        pm.set_bridge_exe_for_test(dist.join(format!("hole{EXE_SUFFIX}")));

        let mut config = test_config();
        config.server.plugin = Some("ex-ray".into());
        pm.start(&config).await.unwrap();

        let ex_ray = dist.canonicalize().unwrap().join(format!("ex-ray{EXE_SUFFIX}"));
        let own = routing_state
            .last_lockdown_own
            .lock()
            .unwrap()
            .clone()
            .expect("install_lockdown must have been called");
        assert_eq!(own, programs_named(Some(501), Some(&ex_ray)));

        pm.disconnect_and_open(|_| {}).await.unwrap();
    });
}
