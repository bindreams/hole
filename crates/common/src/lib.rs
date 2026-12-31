pub mod attempt_id;
pub mod config;
pub mod config_store;
pub mod identity_record;
pub mod import;
pub mod layout;
pub mod logging;
pub mod paths;
pub mod plugin;
pub mod protocol;
mod secret_newtype;
pub mod settings;
pub mod update_asset;
pub mod update_marker;
pub mod verify;
pub mod version;
pub mod withdrawals;

// Install the workspace test subscriber + panic hook. The dev-dep
// is gated on cfg(test) because it isn't linked in non-test builds
// (`dev-dependencies` are only available when building tests).
// See `crates/test-observability/`.
#[cfg(test)]
hole_test_observability::register!();

#[cfg(test)]
fn main() {
    // FD-redirect tests in `logging_tests.rs` re-invoke the test binary as a
    // child with `HOLE_LOGGING_TEST_KIND` set. Dispatch into the child-side
    // helper before skuld touches anything so the redirect can't corrupt
    // sibling tests.
    if let Ok(kind) = std::env::var("HOLE_LOGGING_TEST_KIND") {
        logging::logging_test_helpers::run_child(&kind);
        std::process::exit(0);
    }
    // Likewise a layout test whose child changes the working directory.
    if let Some(folder) = std::env::var_os(layout::layout_tests::CHILD_LOCKS) {
        layout::layout_tests::migrate_after_a_chdir(folder.as_ref());
        return;
    }
    skuld::run_all();
}

/// The elevated-lane label (skuld filter name `tun`).
#[cfg(all(test, target_os = "macos"))]
#[skuld::label]
pub(crate) const TUN: skuld::Label;

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
#[skuld::test]
fn debug_assertions_enabled() {
    assert!(
        cfg!(debug_assertions),
        "tests must be compiled with debug assertions enabled"
    );
}
