//! Windows: the guard of an IP Helper change notification.

use core::ffi::c_void;

use tracing::warn;
use windows::Win32::Foundation::{HANDLE, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;

#[cfg(test)]
#[path = "mib_notification_tests.rs"]
mod mib_notification_tests;

/// A registered change notification and the context its callback reads. Once it is dropped no callback runs,
/// unless the cancel is refused: then the context is leaked, and stays valid for a callback that still comes.
pub(crate) struct Registration<C: Send + Sync> {
    handle: HANDLE,
    context: *mut C,
}

// SAFETY: the handle may be cancelled from any thread but the callback's own, and `C` may be shared with the callback
// and dropped on any thread.
unsafe impl<C: Send + Sync> Send for Registration<C> {}

impl<C: Send + Sync> Registration<C> {
    /// Registers a callback through `register`, one of the `Notify*Change*` functions, which is handed the callback's
    /// context and where to write the notification's handle.
    ///
    /// # Safety
    ///
    /// On `NO_ERROR`, `register` has written a handle that `CancelMibChangeNotify2` takes; on any other status it has
    /// registered nothing. The callback uses the context only as a `&C`, and never drops this guard or waits for the
    /// thread that does.
    pub(crate) unsafe fn new(
        context: C,
        register: impl FnOnce(*const c_void, *mut HANDLE) -> WIN32_ERROR,
    ) -> Result<Self, WIN32_ERROR> {
        let context = Box::into_raw(Box::new(context));
        let mut handle = HANDLE::default();
        let status = register(context.cast_const().cast(), &mut handle);
        if status != NO_ERROR {
            // SAFETY: nothing was registered, so no callback can read the context.
            drop(unsafe { Box::from_raw(context) });
            return Err(status);
        }
        Ok(Self { handle, context })
    }
}

impl<C: Send + Sync> Drop for Registration<C> {
    fn drop(&mut self) {
        // Cancel while holding NO lock: `CancelMibChangeNotify2` blocks until
        // an in-flight callback returns, and Microsoft documents a deadlock if
        // the cancelling thread owns a resource that callback needs.
        // SAFETY: `handle` came from a successful registration.
        let status = unsafe { CancelMibChangeNotify2(self.handle) };
        if status != NO_ERROR {
            // The callback can still fire and read the context, so leaking it
            // is the only sound option.
            warn!(
                code = status.0,
                "CancelMibChangeNotify2 failed; leaking the notification's context"
            );
            debug_assert!(
                std::thread::panicking(),
                "CancelMibChangeNotify2 refused a registered handle: {status:?}"
            );
            return;
        }
        // SAFETY: the cancel above guarantees no callback can still read the
        // context, and it was created with `Box::into_raw`.
        drop(unsafe { Box::from_raw(self.context) });
    }
}
