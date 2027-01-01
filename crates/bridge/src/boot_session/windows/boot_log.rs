//! What the System log of the Windows Event Log has of the computer's power-ons: Kernel-Boot's event 27, written each time
//! the computer is turned on, and Kernel-Power's event 42, written each time it goes to sleep, hibernates or shuts down
//! with Fast Startup.

use std::ffi::c_void;
use std::io;

use tracing::warn;
use windows::core::{w, Error, Owned, HRESULT, PCWSTR};
use windows::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::EventLog::{
    EvtCreateRenderContext, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderContextValues, EvtRenderEventValues, EvtSubscribe, EvtSubscribeActionDeliver, EvtSubscribeToFutureEvents,
    EvtVarTypeFileTime, EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64, EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION,
    EVT_VARIANT,
};
use windows::Win32::System::Threading::INFINITE;

use super::boot_key::{PowerOn, PowerOnEvent};
use super::log_watch::{Delivery, EventLog, Newest, OnDelivery};
use crate::registry_error::io_error;

const CHANNEL: PCWSTR = w!("System");
const BOOT_EVENTS: PCWSTR = w!("*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=27)]]");
const BOOT_AND_SLEEP_EVENTS: PCWSTR = w!(
    "*[System[(Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=27)) or \
     (Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=42))]]"
);
/// The id of a sleep event. No boot event has it.
const SLEEP: u16 = 42;
/// What [`Entry::read`] renders, in its order.
const FIELDS: [PCWSTR; 4] = [
    w!("Event/System/EventID"),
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
    /// None if the person did not turn the computer on, by what they see: a hibernated one goes on where it was.
    pub(super) fn power_on(&self) -> Option<PowerOnEvent> {
        let event = PowerOnEvent {
            record: self.record,
            created: self.created,
        };
        match self.boot_type {
            BootType::Full => Some(event),
            BootType::FastStartup => Some(event),
            BootType::Hibernate => None,
            BootType::Other(_) => None,
        }
    }
}

/// An event that [`BOOT_AND_SLEEP_EVENTS`] finds.
enum Entry {
    Boot(BootEvent),
    /// Its record number.
    Sleep(u64),
}

impl Entry {
    fn read(event: EVT_HANDLE) -> Result<Entry, Error> {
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
        let [id, record, created, boot_type] = values;
        let numbered = (id.Type, record.Type) == (EvtVarTypeUInt16.0 as u32, EvtVarTypeUInt64.0 as u32);
        // SAFETY: each type says which member of its union was written.
        if numbered && unsafe { id.Anonymous.UInt16Val } == SLEEP {
            // SAFETY: as above.
            return Ok(Entry::Sleep(unsafe { record.Anonymous.UInt64Val }));
        }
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
            Ok(Entry::Boot(BootEvent {
                record: record.Anonymous.UInt64Val,
                created: created.Anonymous.FileTimeVal,
                boot_type: boot_type.Anonymous.UInt32Val.into(),
            }))
        }
    }
}

/// What `query`, which finds boot and sleep events, says of the latest power-on in `channel`.
fn newest_in(channel: PCWSTR, query: PCWSTR) -> Result<Newest, Error> {
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
    // SAFETY: both strings are static, and the handle is closed when dropped.
    let found = unsafe { Owned::new(EvtQuery(None, channel, query, flags)?) };
    newest_of(|| {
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
        Entry::read(*event).map(Some)
    })
}

/// `next` gives the log's entries, the newest first.
fn newest_of<E>(mut next: impl FnMut() -> Result<Option<Entry>, E>) -> Result<Newest, E> {
    let mut last_sleep = None;
    let power_on = loop {
        match next()? {
            None => break PowerOn::NotInLog,
            Some(Entry::Sleep(record)) => last_sleep = last_sleep.or(Some(record)),
            Some(Entry::Boot(event)) => {
                if let Some(event) = event.power_on() {
                    break PowerOn::Event(event);
                }
            }
        }
    };
    Ok(Newest { power_on, last_sleep })
}

/// The System log of this computer.
pub(super) struct SystemLog;

impl EventLog for SystemLog {
    type Subscription = Owned<EVT_HANDLE>;

    fn subscribe(&self, on_delivery: &'static OnDelivery) -> io::Result<Owned<EVT_HANDLE>> {
        subscribe(on_delivery).map_err(io_error)
    }

    fn newest(&self) -> io::Result<Newest> {
        newest_in(CHANNEL, BOOT_AND_SLEEP_EVENTS).map_err(io_error)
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
    on_delivery(match Entry::read(event) {
        Ok(Entry::Boot(event)) => event.power_on().map_or(Delivery::Resumed, Delivery::PowerOn),
        // Not subscribed to.
        Ok(Entry::Sleep(_)) => Delivery::Resumed,
        Err(error) => {
            warn!(
                error = &error as &dyn std::error::Error,
                "the Windows Event Log delivered a start of the computer that cannot be read"
            );
            Delivery::Lost
        }
    });
    ERROR_SUCCESS.0
}

#[cfg(test)]
#[path = "boot_log_tests.rs"]
mod boot_log_tests;
