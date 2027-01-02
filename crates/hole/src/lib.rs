// Self-alias so modules compiled in BOTH the lib and the bin (e.g.
// `bridge_client`, `state`) can name this crate uniformly as `hole::`:
// `crate::version` breaks in the bin (no `mod version` there), `hole::version`
// breaks in the lib without this alias.
extern crate self as hole;

pub mod account_layout;
pub mod asked;
pub mod autostart_registration;
pub mod bridge_client;
pub mod bridge_connection;
pub mod bridge_state;
#[macro_use]
pub mod cli_log;
pub mod dashboard;
#[cfg(target_os = "macos")]
pub mod dock_icon;
pub mod elevation;
pub mod handover;
pub mod launch;
pub mod lockdown_setting;
pub mod logging;
pub mod path_management;
pub mod questions;
pub mod relaunch;
pub mod selfheal;
pub mod setup;
pub mod single_instance;
pub mod started;
pub mod state;
pub mod toggle;
pub mod tray_icons;
pub mod update;
pub mod user_store;
pub mod version;

// Install the workspace test subscriber + panic hook. The dev-dep
// is gated on cfg(test) because it isn't linked in non-test builds.
// See `crates/test-observability/`.
#[cfg(test)]
hole_test_observability::register!();

#[cfg(test)]
mod test_child;

#[cfg(test)]
fn main() {
    // Subprocess re-exec for the death-watch test. Dispatches BEFORE skuld
    // initializes, so libtest's arg parsing is bypassed for the child.
    test_child::maybe_run();
    skuld::run_all();
}

#[cfg(test)]
#[path = "build_assets_tests.rs"]
mod build_assets_tests;

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
#[skuld::test]
fn debug_assertions_enabled() {
    assert!(
        cfg!(debug_assertions),
        "tests must be compiled with debug assertions enabled"
    );
}
