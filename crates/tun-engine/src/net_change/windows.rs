//! Windows: IP Helper's route and interface notifications.

use core::ffi::c_void;
use std::io;
use std::sync::Arc;

use tokio::sync::Notify;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    MibAddInstance, MibDeleteInstance, MibParameterNotification, NotifyIpInterfaceChange, NotifyRouteChange2,
    MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

use crate::mib_notification::Registration;

/// Both notifications wake one [`Notify`], which keeps a single wake for a reader that is not waiting.
pub(super) struct Source {
    changed: Arc<Notify>,
    _routes: Registration<Arc<Notify>>,
    _interfaces: Registration<Arc<Notify>>,
}

impl Source {
    pub(super) fn open() -> io::Result<Self> {
        let refused = |status: WIN32_ERROR| io::Error::from_raw_os_error(status.0 as i32);
        let changed = Arc::new(Notify::new());
        // SAFETY: `on_change` reads its context as a shared `Arc<Notify>`, and only wakes.
        let routes = unsafe {
            Registration::new(changed.clone(), |context, handle| {
                let callback = Some(on_change::<MIB_IPFORWARD_ROW2> as _);
                NotifyRouteChange2(AF_UNSPEC, callback, context, false, handle)
            })
        }
        .map_err(refused)?;
        // SAFETY: as above.
        let interfaces = unsafe {
            Registration::new(changed.clone(), |context, handle| {
                let callback = Some(on_change::<MIB_IPINTERFACE_ROW> as _);
                NotifyIpInterfaceChange(AF_UNSPEC, callback, Some(context), false, handle)
            })
        }
        .map_err(refused)?;
        Ok(Self {
            changed,
            _routes: routes,
            _interfaces: interfaces,
        })
    }

    pub(super) async fn changed(&mut self) -> io::Result<()> {
        self.changed.notified().await;
        Ok(())
    }
}

/// Whether a notification reports a change.
fn is_change(kind: MIB_NOTIFICATION_TYPE) -> bool {
    [MibAddInstance, MibDeleteInstance, MibParameterNotification].contains(&kind)
}

unsafe extern "system" fn on_change<Row>(context: *const c_void, _row: *const Row, kind: MIB_NOTIFICATION_TYPE) {
    if !is_change(kind) {
        return;
    }
    // An unwind across the FFI boundary is undefined behaviour, and the reader's waker is its executor's code.
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: registered with an `Arc<Notify>` that `Registration` keeps alive for as long as this can run.
        let changed = unsafe { &*context.cast::<Arc<Notify>>() };
        changed.notify_one();
    });
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
