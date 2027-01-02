//! The guard against the real IP Helper: registering needs no privilege.

use std::sync::Arc;

use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;
use windows::Win32::NetworkManagement::IpHelper::{NotifyRouteChange2, MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE};
use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_UNSPEC};

use super::*;

unsafe extern "system" fn ignore(_: *const c_void, _: *const MIB_IPFORWARD_ROW2, _: MIB_NOTIFICATION_TYPE) {}

fn register(context: Arc<()>, family: ADDRESS_FAMILY) -> Result<Registration<Arc<()>>, WIN32_ERROR> {
    // SAFETY: `ignore` never touches its context.
    unsafe {
        Registration::new(context, |context, handle| {
            NotifyRouteChange2(family, Some(ignore), context, false, handle)
        })
    }
}

#[skuld::test]
fn a_registration_holds_its_context_until_it_is_dropped() {
    let context = Arc::new(());
    let registration = register(context.clone(), AF_UNSPEC).expect("the registration");
    assert_eq!(Arc::strong_count(&context), 2);
    drop(registration);
    assert_eq!(
        Arc::strong_count(&context),
        1,
        "the cancel failed, so the context leaked"
    );
}

#[skuld::test]
fn a_refused_registration_drops_its_context() {
    const NO_SUCH_FAMILY: ADDRESS_FAMILY = ADDRESS_FAMILY(u16::MAX);
    let context = Arc::new(());
    let refused = register(context.clone(), NO_SUCH_FAMILY).err();
    assert_eq!(refused, Some(ERROR_INVALID_PARAMETER));
    assert_eq!(Arc::strong_count(&context), 1);
}
