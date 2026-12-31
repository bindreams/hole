//! The settings, changed and read over the socket of a real `hole bridge run`.
//!
//! Requires the staged dist binary.

use std::path::Path;

use hole_common::protocol::{BridgeRequest, BridgeResponse};
use hole_common::settings::{Revision, SettingsChange, SettingsView, SystemSettings};

use crate::test_support::dist_fixture::*;
use crate::test_support::dist_harness::DistHarness;
use crate::test_support::rt;
use crate::test_support::skuld_fixtures::*;

async fn settings(harness: &mut DistHarness, request: BridgeRequest) -> SettingsView {
    match harness.send(request).await.unwrap() {
        BridgeResponse::Settings(view) => view,
        other => panic!("expected settings, got {other:?}"),
    }
}

#[skuld::test(labels = [DIST_BIN])]
fn a_changed_setting_is_there_after_a_restart_of_the_bridge(#[fixture(dist_dir)] dist: &Path) {
    rt().block_on(async {
        let mut harness = DistHarness::spawn(dist).await.expect("HARNESS: spawn DistHarness");
        let before = settings(&mut harness, BridgeRequest::GetSettings).await;
        let change = BridgeRequest::ChangeSettings(SettingsChange::SetProxyHttp(true));
        let changed = settings(&mut harness, change).await;

        harness.restart().await.expect("HARNESS: restart the bridge");
        let after = settings(&mut harness, BridgeRequest::GetSettings).await;

        let defaults = SystemSettings::default();
        let SettingsView::Read { revision: first, .. } = &before else {
            panic!("the first start answers {before:?}");
        };
        assert_ne!(*first, Revision::absent(), "the first start stores the defaults");
        assert_eq!(before, SettingsView::of(first, &defaults, &[]));
        let SettingsView::Read { settings, .. } = &changed else {
            panic!("the change is answered with {changed:?}");
        };
        assert!(settings.proxy_http && !defaults.proxy_http);
        assert_eq!(after, changed);
    });
}
