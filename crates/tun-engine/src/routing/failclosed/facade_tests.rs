use super::*;
use crate::routing::failclosed::luid::LuidResolver;

// A recording resolver that asserts resolve() is called (the LUID is never
// persisted, so every engage must re-resolve).
struct RecordingResolver {
    calls: std::sync::atomic::AtomicU32,
    luid: u64,
}
impl LuidResolver for RecordingResolver {
    fn resolve(&self, _alias: &str) -> Result<Option<u64>, crate::error::RoutingError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Some(self.luid))
    }
}

#[skuld::test]
fn engage_lockdown_reresolves_luid_every_call() {
    // The facade must call resolver.resolve() before building the spec — the
    // LUID is never cached. We can't run real FWPM here, so this test
    // pins the resolve-then-build ordering via the pure build path exposed for
    // tests.
    let r = RecordingResolver {
        calls: std::sync::atomic::AtomicU32::new(0),
        luid: 0x99,
    };
    let spec = build_lockdown_spec_for_test(&r, "hole-tun", "203.0.113.7".parse().unwrap(), &[]);
    assert_eq!(r.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(spec.filters.iter().any(|f| matches!(
        f.condition,
        platform::Condition::LocalInterface(l) if l == 0x99
    )));
}

struct NoInterface;
impl LuidResolver for NoInterface {
    fn resolve(&self, _alias: &str) -> Result<Option<u64>, crate::error::RoutingError> {
        Ok(None)
    }
}

/// With no LUID there is no TUN to permit, so the engage stops before it reaches the firewall.
#[skuld::test]
fn engage_lockdown_refuses_a_tun_name_no_interface_has() {
    let dir = tempfile::tempdir().unwrap();
    let server = "203.0.113.7".parse().unwrap();
    let lock = CoverLock::acquire(dir.path());
    let err = engage_lockdown(&lock, server, "hole-tun", &NoInterface, None, None)
        .err()
        .expect("there is no LUID to permit");
    assert_eq!(err.to_string(), "no interface is named 'hole-tun'");
}
