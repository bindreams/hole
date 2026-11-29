//! Resolve the `hole-tun` interface alias to a `NET_LUID` for the Windows
//! lockdown cover's `IP_LOCAL_INTERFACE` permit. The LUID is never persisted: a TUN teardown or a reboot mints a
//! fresh one, so the cover re-resolves on every connect.

use crate::error::RoutingError;

/// Resolves an interface alias (e.g. `hole-tun`) to its `NET_LUID` as a `u64`.
/// Behind a trait so unit tests substitute a canned LUID without FFI.
pub trait LuidResolver: Send + Sync {
    fn resolve(&self, alias: &str) -> Result<u64, RoutingError>;
}

/// Production resolver: the real `ConvertInterfaceAliasToLuid` FFI.
pub struct SystemLuidResolver;

#[cfg(target_os = "windows")]
impl LuidResolver for SystemLuidResolver {
    fn resolve(&self, alias: &str) -> Result<u64, RoutingError> {
        match crate::device::identity::alias_luid(alias) {
            Ok(Some(luid)) => Ok(luid),
            Ok(None) => Err(RoutingError::RouteSetup(format!("no interface is named '{alias}'"))),
            Err(e) => Err(RoutingError::RouteSetup(format!(
                "ConvertInterfaceAliasToLuid('{alias}'): {e}"
            ))),
        }
    }
}

// On non-Windows the lockdown cover keys on the TUN name (pf), not a LUID, so
// a SystemLuidResolver is never constructed there; provide a stub impl so the
// type is nameable in cross-platform signatures.
#[cfg(not(target_os = "windows"))]
impl LuidResolver for SystemLuidResolver {
    fn resolve(&self, _alias: &str) -> Result<u64, RoutingError> {
        Err(RoutingError::RouteSetup("LUID resolution is Windows-only".into()))
    }
}

#[cfg(test)]
#[path = "luid_tests.rs"]
mod luid_tests;
