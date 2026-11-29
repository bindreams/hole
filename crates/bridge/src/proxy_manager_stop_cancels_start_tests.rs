//! What a cancelled start does with the lockdown block it installed depends on who cancelled it
//! (bindreams/hole#1429). The user's Cancel lifts it, as a failed start does; a stop keeps it, and the stop that follows
//! settles it by its own event. `MockDns` parks the start in its DNS step, after the block is installed, until the
//! cancel comes.

use super::*;
use crate::test_support::mock_dns::{MockDns, MockDnsState};
use crate::test_support::socks5_dns_upstream::Socks5DnsUpstream;
use tokio::sync::Mutex;

type Pm = ProxyManager<MockProxy, MockRouting, MockDns>;

struct Harness {
    proxy: Arc<Mutex<Pm>>,
    slot: StartSlot,
    routing: Arc<MockRoutingState>,
    proxy_state: Arc<MockProxyState>,
    dns: Arc<MockDnsState>,
    config: ProxyConfig,
    _dir: tempfile::TempDir,
    _upstream: Socks5DnsUpstream,
}

/// Lockdown on, the target `Connected` (a reconnect), and a Full start whose DNS step parks until it is cancelled.
async fn harness() -> Harness {
    let upstream = Socks5DnsUpstream::bind().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let routing = MockRouting::new(dir.path().to_path_buf());
    lockdown_state::set_enabled(&routing.lock_covers(), true, None).unwrap();
    let dns = MockDns::new().parks_until_cancelled();
    let mut config = test_config();
    config.local_port = upstream.port();
    config.dns.enabled = true;
    config.dns.protocol = hole_common::config::DnsProtocol::PlainTcp;
    config.dns.servers = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];
    target_records::save(
        dir.path(),
        &Target::Connected {
            config: Box::new(config.clone()),
        },
        None,
    )
    .unwrap();
    let routing_state = routing.state();
    let dns_state = dns.state_handle();
    let proxy = MockProxy::new();
    let proxy_state = proxy.state_handle();
    let pm = ProxyManager::new_with_dns(proxy, routing, dns, crate::test_support::mock_tunnel::MockTunnel::new());
    Harness {
        slot: pm.start_cancel_handle(),
        proxy: Arc::new(Mutex::new(pm)),
        routing: routing_state,
        proxy_state,
        dns: dns_state,
        config,
        _dir: dir,
        _upstream: upstream,
    }
}

impl Harness {
    fn presence(&self) -> CoverPresence {
        *self.routing.cover_presence.lock().unwrap()
    }

    /// The block went in and nothing has lifted it.
    fn assert_block_kept(&self) {
        assert_eq!(self.presence(), CoverPresence::Live, "the lockdown block must stay");
        assert_eq!(self.routing.lockdown_disengage_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.routing.release_all_calls.load(Ordering::SeqCst), 0);
    }
}

/// A service stop or a cutover during the boot connect: the connect ends, and the block stays for the next bridge.
#[skuld::test]
fn a_service_stop_during_the_boot_connect_keeps_the_block() {
    current_thread_rt().block_on(async {
        let h = harness().await;
        let shutdown = CancellationToken::new();
        let boot = tokio::spawn({
            let proxy = Arc::clone(&h.proxy);
            let shutdown = shutdown.clone();
            async move { crate::reconciler::reconcile_once(&proxy, &shutdown).await }
        });
        h.dns.applies_reach(1).await;
        assert_eq!(
            h.presence(),
            CoverPresence::Live,
            "HARNESS: the boot connect installed the block"
        );

        h.slot.exit(&shutdown);
        boot.await.unwrap();
        h.proxy
            .lock()
            .await
            .stop_with(SessionEvent::ProcessExiting)
            .await
            .unwrap();

        assert_eq!(h.proxy.lock().await.state(), ProxyState::Stopped);
        h.assert_block_kept();
    });
}

/// The user's Cancel lifts the block the connect installed, as a failed connect does (T6).
#[skuld::test]
fn a_cancel_during_a_connect_lifts_the_block() {
    current_thread_rt().block_on(async {
        let h = harness().await;
        let cancel = CancellationToken::new();
        let start = tokio::spawn({
            let proxy = Arc::clone(&h.proxy);
            let config = h.config.clone();
            let cancel = cancel.clone();
            async move {
                proxy
                    .lock()
                    .await
                    .start_cancellable(&config, Coverage::Uncovered, cancel)
                    .await
            }
        });
        h.dns.applies_reach(1).await;
        assert_eq!(
            h.presence(),
            CoverPresence::Live,
            "HARNESS: the connect installed the block"
        );

        cancel.cancel();
        let result = start.await.unwrap();

        assert!(matches!(result, Err(ProxyError::Cancelled)), "got {result:?}");
        assert_eq!(h.presence(), CoverPresence::Absent, "the Cancel must lift the block");
        assert_eq!(h.routing.lockdown_disengage_calls.load(Ordering::SeqCst), 1);
    });
}

/// A start that takes the proxy lock while a stop waits for it is cancelled before it does anything: the stop gets the
/// lock next.
#[skuld::test]
fn a_start_that_takes_the_lock_while_a_stop_waits_does_nothing() {
    current_thread_rt().block_on(async {
        let h = harness().await;
        let stop = h.slot.begin_stop();
        let cancel = CancellationToken::new();

        // A start that does run parks in its DNS step; it is then cancelled, so it ends through its teardown.
        let (result, reached_dns) = {
            let mut pm = h.proxy.lock().await;
            let start = pm.start_cancellable(&h.config, Coverage::Uncovered, cancel.clone());
            tokio::pin!(start);
            tokio::select! {
                biased;
                result = &mut start => (result, false),
                () = h.dns.applies_reach(1) => {
                    cancel.cancel();
                    (start.await, true)
                }
            }
        };
        drop(stop);

        assert!(!reached_dns, "the start ran its phases while a stop waited");
        assert!(matches!(result, Err(ProxyError::Cancelled)), "got {result:?}");
        assert_eq!(h.proxy_state.start_calls.load(Ordering::SeqCst), 0, "no phase ran");
        assert_eq!(h.routing.lockdown_engage_calls.load(Ordering::SeqCst), 0);
    });
}
