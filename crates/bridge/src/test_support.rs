//! Hole-specific test infrastructure for bridge integration tests.
//!
//! The shared shadowsocks-server / cert / sentinel harness lives in the
//! `plugin-e2e` crate, so the plugin suites and Hole's bridge tests share one
//! copy; the `ssserver_*` skuld fixtures here wrap those harness functions.
//! What remains in this module is Hole-specific: the `DistHarness` (spawns
//! `hole bridge run`), the `HttpTarget` TUN sentinel, SOCKS5/HTTP-CONNECT
//! clients, and net discovery. Consumed by `*_tests.rs` files across the crate.
//!
//! **Convention deviation**: this module is registered directly from
//! `lib.rs` rather than via the project-wide `#[path = "foo_tests.rs"] mod
//! foo_tests;` sibling-source pattern, because there is no business-logic
//! counterpart — it is pure cross-cutting test infrastructure used by
//! multiple `*_tests.rs` files (`server_test_tests.rs`,
//! `proxy_manager_e2e_tests.rs`, ...). The `#[cfg(test)]` gate lives on the
//! `mod test_support;` declaration in `lib.rs`.
#![allow(dead_code)]

pub(crate) mod bridge_log;
#[cfg(target_os = "windows")]
pub(crate) mod dacl;
pub(crate) mod dist_fixture;
pub(crate) mod dist_harness;
pub(crate) mod dist_harness_panic_hook_tests;
pub(crate) mod doh_stub;
pub(crate) mod frozen_clock;
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(crate) mod hole_processes;
pub(crate) mod http_connect_client;
pub(crate) mod http_target;
pub(crate) mod log_capture;
#[cfg(target_os = "macos")]
pub(crate) mod macos_files;
pub(crate) mod mock_dns;
pub(crate) mod mock_tun;
pub(crate) mod net_changes;
pub(crate) mod net_discovery;
pub(crate) mod old_records;
pub(crate) mod plugin_install;
pub(crate) mod port_alloc;
pub(crate) mod reap_child;
pub(crate) mod refusing_connector;
#[cfg(target_os = "windows")]
pub(crate) mod registry_scratch;
pub(crate) mod skuld_fixtures;
pub(crate) mod socket_path;
pub(crate) mod socks5_client;
pub(crate) mod socks5_dns_upstream;
#[cfg(target_os = "macos")]
pub(crate) mod split_routes;
pub(crate) mod stated_boot;
pub(crate) mod target_records;
pub(crate) mod udp_echo;
pub(crate) mod upstream;

/// The source of a session that keeps `config`.
pub(crate) fn explicit(config: &hole_common::protocol::ProxyConfig) -> hole_common::protocol::SessionSource {
    hole_common::protocol::SessionSource::Explicit(Box::new(config.clone()))
}

/// The lock of the state folder `dir`, as a bridge that starts there has it.
pub(crate) fn state_lock(dir: &std::path::Path) -> crate::own_folders::JudgedLock {
    #[cfg(unix)]
    util::dir::testing::close_to_others(dir);
    let prepared =
        crate::own_folders::prepare(dir, dir, None, false).unwrap_or_else(|e| panic!("{}", e.instructions()));
    crate::own_folders::service::lock_state(&prepared.state).expect("no bridge runs in the folder")
}

/// How a bridge of this process writes its state files.
pub(crate) const OWN: crate::state_placement::SecretStatePlacement =
    crate::state_placement::SecretStatePlacement::of_this_process(None);

/// The account of a test's service: the real one where this process may give a folder to it, else its own.
#[cfg(target_os = "windows")]
pub(crate) fn service_account() -> crate::own_folders::ServiceAccount {
    match stepstool::is_privileged() {
        true => crate::own_folders::service::ServiceFolders::installed().account,
        false => crate::own_folders::ServiceAccount(util::account::current_user_sid().unwrap()),
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn service_account() -> crate::own_folders::ServiceAccount {
    crate::own_folders::service::ServiceFolders::installed().account
}

/// Makes `changes` to the settings in `state_dir`, as a bridge that ran there earlier did.
pub(crate) fn save_settings(
    state_dir: &std::path::Path,
    changes: impl IntoIterator<Item = hole_common::settings::SettingsChange>,
) {
    let store = crate::settings::SettingsStore::new(state_dir, None);
    for change in changes {
        store.apply_change(change).unwrap();
    }
}

/// An ordered log several mocks append to, so a test reads the order their resources were released in.
pub(crate) type EventLog = std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>;

/// The cause text inside [`mock_gateway_failure`].
pub(crate) const MOCK_GATEWAY_CAUSE: &str = "mock default-net cause";

/// A root cause that only `source()` carries; see [`io_error_hiding`].
pub(crate) const MOCK_ROOT_CAUSE: &str = "mock root cause";

/// An error whose `Display` omits its cause, as the typed errors this crate logs
/// do; only `source()` reaches `root`.
#[derive(Debug)]
pub(crate) struct CauseOmitted {
    root: std::io::Error,
}

impl std::fmt::Display for CauseOmitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the wrapper's own sentence")
    }
}

impl std::error::Error for CauseOmitted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.root)
    }
}

/// An `io::Error` whose `Display` omits `root_cause`; it is reachable only
/// through `source()`.
pub(crate) fn io_error_hiding(root_cause: &str) -> std::io::Error {
    std::io::Error::other(CauseOmitted {
        root: std::io::Error::other(root_cause.to_owned()),
    })
}

/// A gateway failure shaped like macOS's: the route query failed with an
/// OS-level cause that `Display` deliberately omits.
pub(crate) fn mock_gateway_failure() -> tun_engine::RoutingError {
    tun_engine::RoutingError::Gateway(mock_gateway_error())
}

/// The gateway error inside [`mock_gateway_failure`].
pub(crate) fn mock_gateway_error() -> tun_engine::gateway::GatewayError {
    tun_engine::gateway::GatewayError::RouteQueryFailed {
        code: 0,
        source: std::io::Error::other(MOCK_GATEWAY_CAUSE),
    }
}

/// Build a fresh tokio runtime for one test. Mirrors `ipc_tests::rt()`.
///
/// Lives at the module root because it's useful to every test file.
pub(crate) fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}
