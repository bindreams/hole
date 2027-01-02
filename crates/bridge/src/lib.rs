#[cfg(target_os = "macos")]
mod access;
pub mod app_processes;
pub mod boot;
pub mod boot_session;
pub(crate) mod connection;
pub mod coverage;
pub mod cutover;
pub mod descriptor_limit;
pub(crate) mod detached;
pub mod diagnostics;
#[cfg(target_os = "macos")]
pub(crate) mod dir_ops;
pub mod disable_record;
pub mod dispatcher;
pub mod dns;
pub mod dns_state;
pub mod drop_sink;
pub mod ended;
pub mod endpoint;
mod exit_limit;
pub mod filter;
pub mod foreground;
pub mod group;
pub mod hole_router;
mod host_reading;
pub mod ipc;
pub mod known_lockdown;
pub mod lifecycle;
pub mod liveness;
pub mod logging;
mod measurements;
mod network_reader;
pub mod own_folders;
pub mod own_group;
pub mod platform;
pub mod plugin_recovery;
pub mod plugin_repair;
pub mod plugin_state;
pub mod proxy;
pub mod proxy_manager;
pub mod public_status;
pub mod reachability;
pub mod reconciler;
#[cfg(target_os = "windows")]
mod registry_error;
#[cfg(any(target_os = "windows", test))]
mod registry_subkeys;
pub mod route_recovery;
pub mod server_test;
pub(crate) mod server_turns;
pub mod service_ctrl;
mod status_publisher;
// The state machine and its policy are pure, so their tests run on any host;
// only the `ScmActor` that drives the real SCM is Windows-only.
#[cfg(any(target_os = "windows", test))]
pub mod service_scm;
pub mod service_start;
pub mod service_stop;
pub(crate) mod session;
pub mod session_config;
pub mod settings;
pub(crate) mod shared_proxy;
pub mod socket;
pub(crate) mod started_by;
pub mod state_folder;
pub mod state_layout;
pub(crate) mod state_placement;
pub mod supervision;
pub mod target;
mod told_once;
pub mod traffic;
pub mod unreleased_covers;
pub mod unsafe_folders;
pub mod unserved;

// Cross-cutting test helpers. Deviates from the sibling `foo_tests.rs`
// convention used everywhere else in this crate because there is no
// business-logic counterpart: `test_support` is pure test infrastructure
// consumed by multiple `*_tests.rs` files.
#[cfg(test)]
mod test_support;

// The writers that go through `util::dir::Dir`, held to one table of properties.
#[cfg(test)]
mod dir_writers_tests;

// The cross-implementation interop suite (ex-ray and stock v2ray-plugin) lives in
// the `plugin-e2e` crate, not here.

// Install the workspace test subscriber + panic hook. The dev-dep
// is gated on cfg(test) because it isn't linked in non-test builds.
// See `crates/test-observability/`.
#[cfg(test)]
hole_test_observability::register!();

#[cfg(test)]
fn main() {
    // Subprocess re-exec for the DistHarness panic-hook regression
    // test. Dispatches into the child-side handler BEFORE skuld
    // initializes, so the deliberate panic and libtest's arg parsing are
    // bypassed for the child (unconditional dispatch on the env var).
    // See `test_support/dist_harness_panic_hook_tests.rs`.
    if std::env::var_os("HOLE_DIST_HARNESS_PANIC_TEST").is_some() {
        test_support::dist_harness_panic_hook_tests::run_child();
        std::process::exit(0);
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    app_processes::app_processes_tests::maybe_run();
    foreground_child_hook::maybe_run();
    public_status::public_status_tests::maybe_run();
    #[cfg(target_os = "macos")]
    status_publisher::status_publisher_tests::maybe_run();
    #[cfg(target_os = "macos")]
    platform::os::launchd_job_tests::maybe_run();
    test_support::reap_child::maybe_run();
    #[cfg(unix)]
    descriptor_limit::unix::unix_tests::maybe_run();
    #[cfg(target_os = "macos")]
    own_group::own_group_tests::child::maybe_run();
    skuld::run_all();
}

/// Self-reinvoke hook for the CTRL_BREAK shutdown test: in child mode, call
/// shutdown_signal() (installs handlers eagerly), print a ready line, then
/// block on the future and exit 0 when the signal lands.
#[cfg(test)]
pub(crate) mod foreground_child_hook {
    pub const MODE_ENV: &str = "HOLE_BRIDGE_TEST_SHUTDOWN_CHILD";
    pub fn maybe_run() {
        if std::env::var_os(MODE_ENV).is_none() {
            return;
        }
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            let fut = crate::foreground::shutdown_signal();
            println!("HANDLER-READY");
            use std::io::Write as _;
            std::io::stdout().flush().ok();
            fut.await;
        });
        std::process::exit(0);
    }
}

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
#[skuld::test]
fn debug_assertions_enabled() {
    assert!(
        cfg!(debug_assertions),
        "tests must be compiled with debug assertions enabled"
    );
}
