//! `MockTunnel`: a [`Tunnel`] whose devices do what the test states. Each open returns a real [`Dispatcher`] over a
//! stand-in engine that runs until the dispatcher stops it or the test ends it, so `is_running`, `shutdown` and the
//! router are production code.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use tun_engine::TunIdentity;

use crate::dispatcher::{Dispatcher, OpenFuture, Tunnel, TunnelSpec};
use crate::drop_sink::LoggingDropSink;
use crate::endpoint::{InterfaceEndpoint, Socks5Endpoint};
use crate::filter::rules::RuleSet;
use crate::hole_router::HoleRouter;
use crate::proxy::config::WINDOWS_TUN_ALIAS;

/// A [`Dispatcher`] with no device, whose engine is `driver`, handed the dispatcher's own cancel token.
pub(crate) fn dispatcher_over<F: Future<Output = ()> + Send + 'static>(
    driver: impl FnOnce(CancellationToken) -> F,
) -> Dispatcher {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080);
    let router = Arc::new(HoleRouter::new(
        Socks5Endpoint::new(addr, None, false),
        InterfaceEndpoint::new(0, false),
        LoggingDropSink::new(),
        RuleSet::default(),
    ));
    Dispatcher::spawn(
        router,
        TunIdentity::synthetic(0xFEED, "dispatcher-tests-tun"),
        None,
        driver,
    )
}

/// What one open's device does. Opens past the stated list get [`MockTunnel::then_every`]'s fate, [`DeviceFate::Works`]
/// unless a test says otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceFate {
    /// The engine runs until stopped or [`MockTunnelState::end_engine`]; the device stays present.
    Works,
    /// The engine has ended by the time the open returns, and the device is still present: an adapter Windows
    /// restarted under the session.
    EngineEnded,
    /// The device is gone by the time the open returns, and the engine still runs: an adapter deleted under an
    /// engine whose read has not failed.
    Deleted,
    /// The open waits for the start's cancel and returns `Ok(None)`, as a device build the cancel preempted.
    ParksUntilCancelled,
}

struct Opened {
    luid: u64,
    present: bool,
    end: Option<oneshot::Sender<()>>,
    ended: Option<oneshot::Receiver<()>>,
}

#[derive(Default)]
pub(crate) struct MockTunnelState {
    fates: Mutex<VecDeque<DeviceFate>>,
    /// The fate of every open past `fates`; `None` is [`DeviceFate::Works`].
    rest: Mutex<Option<DeviceFate>>,
    opened: Mutex<Vec<Opened>>,
    /// Opens entered so far, counted before the open does anything.
    entered: watch::Sender<usize>,
}

impl MockTunnelState {
    /// How many opens have been entered.
    pub(crate) fn opens(&self) -> usize {
        *self.entered.borrow()
    }

    /// Resolves once `n` opens have been entered.
    pub(crate) async fn opens_reach(&self, n: usize) {
        let mut rx = self.entered.subscribe();
        rx.wait_for(|entered| *entered >= n)
            .await
            .expect("the sender lives in this state");
    }

    /// End the engine of open `index` (0-based) and return once it has ended. On a current-thread runtime its
    /// dispatcher's `is_running` reads `false` from then on.
    pub(crate) async fn end_engine(&self, index: usize) {
        let (end, ended) = {
            let mut opened = self.opened.lock().unwrap();
            let device = &mut opened[index];
            (device.end.take(), device.ended.take())
        };
        end.expect("this engine was not ended before").send(()).ok();
        let _ = ended.expect("this engine was not ended before").await;
    }

    /// Delete the device of open `index` (0-based): its interface stops resolving, and its engine runs on.
    pub(crate) fn delete_device(&self, index: usize) {
        self.opened.lock().unwrap()[index].present = false;
    }
}

pub(crate) struct MockTunnel {
    state: Arc<MockTunnelState>,
}

impl MockTunnel {
    /// Every device works.
    pub(crate) fn new() -> Self {
        Self::with_fates([])
    }

    /// The first opens' devices do `fates`, in order; later ones work.
    pub(crate) fn with_fates(fates: impl IntoIterator<Item = DeviceFate>) -> Self {
        let state = MockTunnelState::default();
        state.fates.lock().unwrap().extend(fates);
        Self { state: Arc::new(state) }
    }

    /// Every open past the stated ones does `fate`.
    pub(crate) fn then_every(self, fate: DeviceFate) -> Self {
        *self.state.rest.lock().unwrap() = Some(fate);
        self
    }

    pub(crate) fn state_handle(&self) -> Arc<MockTunnelState> {
        Arc::clone(&self.state)
    }
}

impl Tunnel for MockTunnel {
    fn open<'a>(&'a self, spec: TunnelSpec, cancel: &'a CancellationToken) -> OpenFuture<'a> {
        Box::pin(async move {
            let index = {
                let mut index = 0;
                self.state.entered.send_modify(|entered| {
                    index = *entered;
                    *entered += 1;
                });
                index
            };
            let fate = self
                .state
                .fates
                .lock()
                .unwrap()
                .pop_front()
                .or(*self.state.rest.lock().unwrap())
                .unwrap_or(DeviceFate::Works);
            if fate == DeviceFate::ParksUntilCancelled {
                cancel.cancelled().await;
                return Ok(None);
            }

            let luid = 0xFEED + index as u64;
            let (end_tx, end_rx) = oneshot::channel::<()>();
            let (ended_tx, ended_rx) = oneshot::channel::<()>();
            let ends_at_once = fate == DeviceFate::EngineEnded;
            let dispatcher = Dispatcher::spawn(
                spec.into_router(),
                TunIdentity::synthetic(luid, WINDOWS_TUN_ALIAS),
                None,
                move |stop| async move {
                    if !ends_at_once {
                        tokio::select! {
                            () = stop.cancelled() => {}
                            Ok(()) = end_rx => {}
                        }
                    }
                    drop(ended_tx);
                },
            );
            let (end, ended) = if ends_at_once {
                let _ = ended_rx.await;
                (None, None)
            } else {
                (Some(end_tx), Some(ended_rx))
            };
            self.state.opened.lock().unwrap().push(Opened {
                luid,
                present: fate != DeviceFate::Deleted,
                end,
                ended,
            });
            Ok(Some(dispatcher))
        })
    }

    fn device_present(&self, identity: &TunIdentity) -> bool {
        let opened = self.state.opened.lock().unwrap();
        opened
            .iter()
            .find(|d| d.luid == identity.luid())
            .expect("device_present asked about a device this tunnel never opened")
            .present
    }
}
