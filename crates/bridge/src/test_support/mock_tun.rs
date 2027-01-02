//! `MockTun`: a [`Tun`] that opens no device. Each open answers what the test stated for it, and each device it opens
//! has an identity of its own.
#![allow(clippy::disallowed_methods)] // the test's own tokens have no parent; see clippy.toml

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tun_engine::device::interface::{Interfaces, Missing};
use tun_engine::{DeviceError, EngineEnd, TunIdentity};

use crate::dispatcher::{Dispatcher, DispatcherStartError, OpenFuture, Tun, TunSpec};
use crate::ended::Ended;
use crate::test_support::io_error_hiding;

/// What one open of a [`MockTun`] comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fate {
    /// The device opens, and its engine runs until it is stopped or the test ends it.
    Opens,
    /// The device opens, and its adapter is gone by the time the open answers. Its engine has not noticed.
    OpensGone,
    /// The device opens, and its adapter is gone and its engine has ended by the time the open answers.
    OpensEnded,
    /// The device goes away while it is set up.
    LostDuringOpen,
    /// The open fails for a reason of its own.
    Fails,
    /// The open does not answer until the start is cancelled.
    WaitsForCancel,
}

/// What the device's IP interfaces are like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InterfaceState {
    /// As the open set them up.
    SetUp,
    /// The IPv4 one is not there.
    Ipv4Gone,
    /// Only the IPv6 one is not there.
    Ipv6Gone,
    /// The IPv4 one is there without the address the open gave it: it was away, or is about to go.
    Ipv4WithoutAddress,
}

/// The cause inside the error of [`Fate::Fails`] and [`Fate::LostDuringOpen`].
pub(crate) const MOCK_OPEN_CAUSE: &str = "mock open cause";

pub(crate) struct MockTun(Arc<MockTunState>);

pub(crate) struct MockTunState {
    /// The fates of the next opens, in order.
    stated: Mutex<VecDeque<Fate>>,
    /// The fate of every open after those.
    then: Fate,
    opens: watch::Sender<usize>,
    /// One entry per open; `None` where it opened no device.
    devices: Mutex<Vec<Option<MockDevice>>>,
    specs: Mutex<Vec<TunSpec>>,
    /// Runs as each open begins.
    on_open: Mutex<Option<Box<dyn Fn() + Send>>>,
}

struct MockDevice {
    identity: TunIdentity,
    handle: DeviceHandle,
    end_engine: watch::Sender<Option<EngineEnd>>,
    break_engine: CancellationToken,
    ended: Ended,
}

/// An open device, which closes with the engine's future or at the test's word.
#[derive(Clone)]
struct DeviceHandle {
    /// The one strong reference to the identity. Empty once the device is closed.
    open: Arc<Mutex<Option<Arc<TunIdentity>>>>,
    interface: MockInterface,
}

impl DeviceHandle {
    fn close(&self) {
        if let Some(identity) = self.open.lock().unwrap().take() {
            // The close of the device removes its adapter.
            self.interface.state.send_replace(InterfaceState::Ipv4Gone);
            drop(identity);
        }
    }
}

/// The device's interfaces, which are as the test says.
#[derive(Clone)]
struct MockInterface {
    state: watch::Sender<InterfaceState>,
    /// Whether anyone has found one missing.
    missed: watch::Sender<bool>,
}

impl Interfaces for MockInterface {
    fn missing(&self) -> Option<Missing> {
        let seen = *self.state.borrow();
        let ipv4 = match seen {
            InterfaceState::SetUp => return None,
            InterfaceState::Ipv4Gone => true,
            InterfaceState::Ipv6Gone | InterfaceState::Ipv4WithoutAddress => false,
        };
        let Self { state, missed } = self.clone();
        missed.send_replace(true);
        if seen == InterfaceState::Ipv4WithoutAddress {
            return Some(Missing {
                ipv4,
                back: Box::pin(std::future::pending()),
            });
        }
        let back = Box::pin(async move {
            let mut is = state.subscribe();
            is.wait_for(|is| matches!(is, InterfaceState::SetUp | InterfaceState::Ipv4WithoutAddress))
                .await
                .expect("the sender is held here");
        });
        Some(Missing { ipv4, back })
    }
}

/// Closes the device when the engine's future is gone.
struct ClosesDevice(DeviceHandle);

impl Drop for ClosesDevice {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl MockTun {
    /// Every open succeeds.
    pub(crate) fn new() -> Self {
        Self::with_fates([], Fate::Opens)
    }

    /// The first opens come to `stated`, in order, and every one after them to `then`.
    pub(crate) fn with_fates(stated: impl IntoIterator<Item = Fate>, then: Fate) -> Self {
        Self(Arc::new(MockTunState {
            stated: Mutex::new(stated.into_iter().collect()),
            then,
            opens: watch::Sender::new(0),
            devices: Mutex::default(),
            specs: Mutex::default(),
            on_open: Mutex::default(),
        }))
    }

    pub(crate) fn state(&self) -> Arc<MockTunState> {
        Arc::clone(&self.0)
    }
}

impl MockTunState {
    pub(crate) fn opens(&self) -> usize {
        *self.opens.borrow()
    }

    /// Resolves once `n` opens have answered, or wait for the cancel.
    pub(crate) async fn opens_reach(&self, n: usize) {
        self.opens
            .subscribe()
            .wait_for(|opens| *opens >= n)
            .await
            .expect("the state holds the sender");
    }

    /// Runs `hook` as each open begins.
    pub(crate) fn on_open(&self, hook: impl Fn() + Send + 'static) {
        *self.on_open.lock().unwrap() = Some(Box::new(hook));
    }

    /// Runs `of` on what open number `nth` (from 0) was given.
    pub(crate) fn with_spec<T>(&self, nth: usize, of: impl FnOnce(&TunSpec) -> T) -> T {
        of(&self.specs.lock().unwrap()[nth])
    }

    /// The identity of the device that open number `nth` opened.
    pub(crate) fn identity(&self, nth: usize) -> TunIdentity {
        self.with_device(nth, |device| device.identity.clone())
    }

    /// The device's interfaces are like this from now on. The engine runs on.
    pub(crate) fn set_interface(&self, nth: usize, state: InterfaceState) {
        self.with_device(nth, |device| device.handle.interface.state.send_replace(state));
    }

    /// Resolves once the start has found an interface of the device missing.
    pub(crate) async fn interface_is_missed(&self, nth: usize) {
        let missed = self.with_device(nth, |device| device.handle.interface.missed.clone());
        let mut is_missed = missed.subscribe();
        is_missed
            .wait_for(|missed| *missed)
            .await
            .expect("the sender is held here");
    }

    /// The device closes now. Its engine ends with `end` once its task runs.
    pub(crate) fn close_device(&self, nth: usize, end: EngineEnd) {
        self.with_device(nth, |device| {
            device.handle.close();
            device.end_engine.send_replace(Some(end));
        });
    }

    /// The engine ends by itself, and with it the device closes.
    pub(crate) async fn end_engine(&self, nth: usize, end: EngineEnd) {
        let ended = self.with_device(nth, |device| {
            device.end_engine.send_replace(Some(end));
            device.ended.clone()
        });
        ended.wait().await;
    }

    /// The engine panics, and with it the device closes.
    pub(crate) async fn break_engine(&self, nth: usize) {
        let ended = self.with_device(nth, |device| {
            device.break_engine.cancel();
            device.ended.clone()
        });
        ended.wait().await;
    }

    fn with_device<T>(&self, nth: usize, of: impl FnOnce(&MockDevice) -> T) -> T {
        of(self.devices.lock().unwrap()[nth]
            .as_ref()
            .expect("this open opened a device"))
    }

    fn open_device(&self) -> (Dispatcher, MockDevice) {
        let nth = self.devices.lock().unwrap().len();
        let identity = TunIdentity::synthetic(0xFEED + nth as u64, &format!("mock-tun-{nth}"));
        let held = Arc::new(identity.clone());
        let identity_while_open = Arc::downgrade(&held);
        let interface = MockInterface {
            state: watch::Sender::new(InterfaceState::SetUp),
            missed: watch::Sender::new(false),
        };
        let handle = DeviceHandle {
            open: Arc::new(Mutex::new(Some(held))),
            interface: interface.clone(),
        };
        let [stop, break_engine] = [(); 2].map(|()| CancellationToken::new());
        let end_engine = watch::Sender::new(None);
        let engine = engine(
            stop.clone(),
            end_engine.subscribe(),
            break_engine.clone(),
            ClosesDevice(handle.clone()),
        );
        let mut dispatcher = Dispatcher::spawn(stop, identity_while_open, Arc::new(interface), None, engine);
        // A test may drop a manager whose session still runs.
        dispatcher.allow_drop_without_shutdown();
        let device = MockDevice {
            identity,
            handle,
            end_engine,
            break_engine,
            ended: dispatcher.ended().clone(),
        };
        (dispatcher, device)
    }
}

async fn engine(
    stop: CancellationToken,
    mut end: watch::Receiver<Option<EngineEnd>>,
    panics: CancellationToken,
    device: ClosesDevice,
) -> EngineEnd {
    let _device = device;
    tokio::select! {
        () = stop.cancelled() => EngineEnd::Stopped,
        Ok(end) = end.wait_for(Option::is_some) => end.expect("waited for"),
        () = panics.cancelled() => panic!("the engine panics, as the test asked"),
    }
}

impl Tun for MockTun {
    fn open<'a>(&'a self, spec: TunSpec, cancel: &'a CancellationToken) -> OpenFuture<'a> {
        Box::pin(async move {
            let state = &self.0;
            if let Some(hook) = state.on_open.lock().unwrap().as_ref() {
                hook();
            }
            let fate = state.stated.lock().unwrap().pop_front().unwrap_or(state.then);
            state.specs.lock().unwrap().push(spec);
            let (answer, device) = match fate {
                Fate::Opens => {
                    let (dispatcher, device) = state.open_device();
                    (Ok(Some(dispatcher)), Some(device))
                }
                Fate::OpensGone => {
                    let (dispatcher, device) = state.open_device();
                    device.handle.interface.state.send_replace(InterfaceState::Ipv4Gone);
                    (Ok(Some(dispatcher)), Some(device))
                }
                Fate::OpensEnded => {
                    let (dispatcher, device) = state.open_device();
                    device.end_engine.send_replace(Some(EngineEnd::AdapterLost));
                    device.ended.clone().wait().await;
                    (Ok(Some(dispatcher)), Some(device))
                }
                Fate::LostDuringOpen => {
                    let lost = DeviceError::Lost(Box::new(io_error_hiding(MOCK_OPEN_CAUSE)));
                    (Err(lost.into()), None)
                }
                Fate::Fails => (Err(DispatcherStartError::Io(io_error_hiding(MOCK_OPEN_CAUSE))), None),
                Fate::WaitsForCancel => (Ok(None), None),
            };
            state.devices.lock().unwrap().push(device);
            state.opens.send_modify(|opens| *opens += 1);
            if fate == Fate::WaitsForCancel {
                cancel.cancelled().await;
            }
            answer
        })
    }
}
