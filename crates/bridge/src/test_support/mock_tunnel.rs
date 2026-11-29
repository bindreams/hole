//! `MockTunnel`: a [`Tunnel`] whose devices do what the test states. Each open returns a real [`Dispatcher`] over a
//! stand-in engine that runs until the dispatcher stops it or the test ends it, so `is_running`, `shutdown` and the
//! router are production code.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use tun_engine::{DeviceError, TunIdentity};

use crate::dispatcher::{Dispatcher, DispatcherStartError, OpenFuture, Tunnel, TunnelSpec};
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
    /// The adapter is deleted at `HeldPoint` while the open still holds it: the open fails with the error
    /// [`Dispatcher::new`] returns then.
    DeletedDuringOpen(HeldPoint),
    /// The open fails over a device the OS still has: its IPv6 address could not be assigned.
    FailsToOpen,
}

/// A step of the open, after the device is created, that fails once the adapter is deleted under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldPoint {
    InterfaceIndex,
    Ipv6Assign,
    MetricV4,
    MetricV6,
}

impl HeldPoint {
    pub(crate) const ALL: [HeldPoint; 4] = [Self::InterfaceIndex, Self::Ipv6Assign, Self::MetricV4, Self::MetricV6];

    /// The error the open returns when the adapter is deleted here, as each step reports it (measured on Windows).
    fn open_error(self) -> DispatcherStartError {
        let in_build = |step| DispatcherStartError::from(DeviceError::Lost(Box::new(step)));
        let in_metric = |family| {
            DispatcherStartError::DeviceLost(Box::new(std::io::Error::other(format!(
                "hole-tun has no {family} interface row"
            ))))
        };
        match self {
            Self::InterfaceIndex => in_build(DeviceError::InterfaceIndex {
                message: "The system cannot find the file specified. (os error 2)".into(),
            }),
            Self::Ipv6Assign => in_build(DeviceError::Ipv6Assign {
                index: 10,
                message: "ConvertInterfaceIndexToLuid failed with Win32 error 2".into(),
            }),
            Self::MetricV4 => in_metric("IPv4"),
            Self::MetricV6 => in_metric("IPv6"),
        }
    }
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

    /// `stop`'s output, if it finishes before this tunnel sees two more opens: a start that opens another device
    /// after the stop began went on after it. The count is taken as the stop begins; the start runs on until the
    /// test is polled.
    pub(crate) async fn before_two_more_opens<T>(&self, stop: impl Future<Output = T>) -> T {
        let opens = self.opens() + 2;
        tokio::select! {
            biased;
            out = stop => out,
            () = self.opens_reach(opens) => panic!("the stop waited behind a start that kept losing its device"),
        }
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

    /// Delete the device of open `index` (0-based) under its running engine, and return once the engine has ended:
    /// its interface stops resolving and the engine's read fails, as measured on Windows (the read returned
    /// `ERROR_HANDLE_EOF` while `pnputil /remove-device` ran, 5 of 5).
    pub(crate) async fn delete_device(&self, index: usize) {
        self.opened.lock().unwrap()[index].present = false;
        self.end_engine(index).await;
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
            match fate {
                DeviceFate::ParksUntilCancelled => {
                    cancel.cancelled().await;
                    return Ok(None);
                }
                DeviceFate::DeletedDuringOpen(point) => return Err(point.open_error()),
                DeviceFate::FailsToOpen => {
                    return Err(DeviceError::Ipv6Assign {
                        index: 10,
                        message: "CreateUnicastIpAddressEntry failed with Win32 error 87".into(),
                    }
                    .into());
                }
                DeviceFate::Works | DeviceFate::EngineEnded | DeviceFate::Deleted => {}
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
