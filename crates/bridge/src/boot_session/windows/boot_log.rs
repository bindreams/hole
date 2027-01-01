//! The boot events of the Windows Event Log: Kernel-Boot's event 27, written once for each time the computer is turned on.

use std::ffi::c_void;
use std::io;

use tracing::warn;
use windows::core::{w, Error, Owned, HRESULT, PCWSTR};
use windows::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::EventLog::{
    EvtCreateRenderContext, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderContextValues, EvtRenderEventValues, EvtSubscribe, EvtSubscribeActionDeliver, EvtSubscribeToFutureEvents,
    EvtVarTypeFileTime, EvtVarTypeUInt32, EvtVarTypeUInt64, EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EVT_VARIANT,
};
use windows::Win32::System::Threading::INFINITE;

use super::log_watch::{Delivery, EventLog, OnDelivery};
use crate::boot_session::BootId;
use crate::registry_error::io_error;

const CHANNEL: PCWSTR = w!("System");
const BOOT_EVENTS: PCWSTR = w!("*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=27)]]");
/// What [`BootEvent::read`] renders, in its order.
const FIELDS: [PCWSTR; 3] = [
    w!("Event/System/EventRecordID"),
    w!("Event/System/TimeCreated/@SystemTime"),
    w!("Event/EventData/Data[@Name='BootType']"),
];

/// How the computer was turned on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BootType {
    /// A new kernel session.
    Full,
    /// Fast Startup: the kernel's session from before "Shut down", with new sessions for the people.
    FastStartup,
    /// Everything is as it was before.
    Hibernate,
    /// None this version knows.
    Other(u32),
}

impl From<u32> for BootType {
    fn from(value: u32) -> Self {
        match value {
            0 => BootType::Full,
            1 => BootType::FastStartup,
            2 => BootType::Hibernate,
            other => BootType::Other(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BootEvent {
    pub(super) record: u64,
    /// As a `FILETIME`.
    pub(super) created: u64,
    pub(super) boot_type: BootType,
}

impl BootEvent {
    /// Whether the person turned the computer on, by what they see: a hibernated one goes on where it was.
    pub(super) fn starts_the_computer(&self) -> bool {
        match self.boot_type {
            BootType::Full => true,
            BootType::FastStartup => true,
            BootType::Hibernate => false,
            BootType::Other(_) => false,
        }
    }

    /// Record numbers begin again in a log that was replaced, so the time goes with it.
    pub(super) fn id(&self) -> BootId {
        BootId(format!("{}@{}", self.record, self.created))
    }

    fn read(event: EVT_HANDLE) -> Result<BootEvent, Error> {
        // SAFETY: the paths are static strings, and the context is closed when dropped.
        let context = unsafe { Owned::new(EvtCreateRenderContext(Some(&FIELDS), EvtRenderContextValues.0)?) };
        // One value for each of `FIELDS`. None of them points outside itself, so no more room is needed.
        let mut values = [EVT_VARIANT::default(); FIELDS.len()];
        let (mut used, mut count) = (0, 0);
        // SAFETY: `values` is writable for the size given, and every argument outlives the call.
        unsafe {
            EvtRender(
                Some(*context),
                event,
                EvtRenderEventValues.0,
                size_of_val(&values) as u32,
                Some(values.as_mut_ptr().cast()),
                &mut used,
                &mut count,
            )
        }?;
        let [record, created, boot_type] = values;
        let types = [record.Type, created.Type, boot_type.Type];
        let expected = [EvtVarTypeUInt64, EvtVarTypeFileTime, EvtVarTypeUInt32].map(|kind| kind.0 as u32);
        if types != expected {
            return Err(Error::new(
                HRESULT::from_win32(ERROR_INVALID_DATA.0),
                format!("a boot event has fields of the types {types:?}"),
            ));
        }
        // SAFETY: each type says which member of its union was written.
        unsafe {
            Ok(BootEvent {
                record: record.Anonymous.UInt64Val,
                created: created.Anonymous.FileTimeVal,
                boot_type: boot_type.Anonymous.UInt32Val.into(),
            })
        }
    }
}

/// The newest event that starts the computer. `None` if the log has none, as after it was cleared.
pub(super) fn newest() -> io::Result<Option<BootEvent>> {
    newest_in(CHANNEL, BOOT_EVENTS).map_err(io_error)
}

fn newest_in(channel: PCWSTR, query: PCWSTR) -> Result<Option<BootEvent>, Error> {
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
    // SAFETY: both strings are static, and the handle is closed when dropped.
    let found = unsafe { Owned::new(EvtQuery(None, channel, query, flags)?) };
    loop {
        let mut next = [0isize; 1];
        let mut returned = 0;
        // SAFETY: `next` and `returned` are writable and outlive the call.
        match unsafe { EvtNext(*found, &mut next, INFINITE, 0, &mut returned) } {
            Ok(()) => {}
            Err(error) if error.code() == ERROR_NO_MORE_ITEMS.to_hresult() => return Ok(None),
            Err(error) => return Err(error),
        }
        // SAFETY: the call gave this handle, and nothing else owns it.
        let event = unsafe { Owned::new(EVT_HANDLE(next[0])) };
        let event = BootEvent::read(*event)?;
        if event.starts_the_computer() {
            return Ok(Some(event));
        }
    }
}

/// The System log of this computer.
pub(super) struct SystemLog;

impl EventLog for SystemLog {
    type Subscription = Owned<EVT_HANDLE>;

    fn subscribe(&self, on_delivery: &'static OnDelivery) -> io::Result<Owned<EVT_HANDLE>> {
        subscribe(on_delivery).map_err(io_error)
    }

    fn newest(&self) -> io::Result<Option<BootEvent>> {
        newest()
    }
}

fn subscribe(on_delivery: &'static OnDelivery) -> Result<Owned<EVT_HANDLE>, Error> {
    // SAFETY: `delivered` takes the context for what it is, which is never freed, and the handle is closed when dropped.
    unsafe {
        EvtSubscribe(
            None,
            None,
            CHANNEL,
            BOOT_EVENTS,
            None,
            Some(std::ptr::from_ref(on_delivery).cast()),
            Some(delivered),
            EvtSubscribeToFutureEvents.0,
        )
        .map(|subscription| Owned::new(subscription))
    }
}

/// The system's callback. It closes `event` itself.
unsafe extern "system" fn delivered(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    // SAFETY: `subscribe` gave this pointer, to something that is never freed.
    let on_delivery = unsafe { &*context.cast::<OnDelivery>() };
    if action != EvtSubscribeActionDeliver {
        // The handle is an error code then.
        warn!(
            code = event.0,
            "the Windows Event Log could not deliver a start of the computer"
        );
        on_delivery(Delivery::Lost);
        return ERROR_SUCCESS.0;
    }
    match BootEvent::read(event) {
        Ok(event) => on_delivery(Delivery::Event(event)),
        Err(error) => {
            warn!(
                error = &error as &dyn std::error::Error,
                "cannot read a start of the computer that the Windows Event Log delivered"
            );
            on_delivery(Delivery::Lost);
        }
    }
    ERROR_SUCCESS.0
}

#[cfg(test)]
#[path = "boot_log_tests.rs"]
mod boot_log_tests;
