//! Windows: IP Helper's word that a unicast IPv4 address changed, the event a test waits on for an address to become
//! usable.

use core::ffi::c_void;
use std::sync::mpsc::{channel, Receiver, Sender};

use windows::Win32::NetworkManagement::IpHelper::{
    NotifyUnicastIpAddressChange, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::Networking::WinSock::AF_INET;

use crate::mib_notification::Registration;

/// A live registration for changes of the machine's IPv4 addresses.
pub struct AddressNotify {
    changes: Receiver<()>,
    _registration: Registration<Sender<()>>,
}

impl AddressNotify {
    pub fn register() -> Self {
        let (tx, changes) = channel();
        // SAFETY: `on_address_change` reads its context as a shared `Sender<()>`, and only sends.
        let registration = unsafe {
            Registration::new(tx, |context, handle| {
                NotifyUnicastIpAddressChange(AF_INET, Some(on_address_change), Some(context), false, handle)
            })
        };
        Self {
            changes,
            _registration: registration
                .unwrap_or_else(|status| panic!("HARNESS: NotifyUnicastIpAddressChange failed: {status:?}")),
        }
    }

    /// Blocks until a change not yet waited for. It says only that something changed: ask `GetUnicastIpAddressEntry`
    /// what. The row the callback gets has every member but its keys at zero, and a zero `DadState` is
    /// `IpDadStateInvalid`.
    pub fn wait(&self) {
        self.changes.recv().expect("the registration holds the sender");
    }
}

unsafe extern "system" fn on_address_change(
    context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: registered with a `Sender<()>` that `Registration` keeps alive for as long as this can run.
    let changes = unsafe { &*context.cast::<Sender<()>>() };
    let _ = changes.send(());
}
