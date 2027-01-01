//! What the System log of the Windows Event Log has of the computer's power-ons: Kernel-Boot's event 27, written each time
//! the computer is turned on, and Kernel-Power's event 42, written each time it goes to sleep, hibernates or shuts down
//! with Fast Startup. Both are in the log in the order in which they happened. Event 27 can come a while after the wake;
//! event 42 can be read from the wake on.

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::c_void;
use std::io;

use tracing::{info, warn};
use windows::core::{w, Error, Owned, HRESULT, PCWSTR};
use windows::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::EventLog::{
    EvtCreateRenderContext, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderContextValues, EvtRenderEventValues, EvtSubscribe, EvtSubscribeActionDeliver, EvtSubscribeToFutureEvents,
    EvtVarTypeFileTime, EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64, EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION,
    EVT_VARIANT,
};
use windows::Win32::System::Threading::INFINITE;

use super::boot_key::LogEvent;
use super::log_watch::{Delivery, EventLog, LastPowerOn, Newest, OnDelivery};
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
    pub(super) event: LogEvent,
    pub(super) boot_type: BootType,
}

/// An event that [`BOOT_AND_SLEEP_EVENTS`] finds.
#[derive(Debug, Clone)]
pub(super) enum Entry {
    Boot(BootEvent),
    Sleep(LogEvent),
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
        let invalid = |types: &[u32]| {
            Error::new(
                HRESULT::from_win32(ERROR_INVALID_DATA.0),
                format!("a boot or sleep event has fields of the types {types:?}"),
            )
        };
        let types = [id.Type, record.Type, created.Type];
        if types != [EvtVarTypeUInt16, EvtVarTypeUInt64, EvtVarTypeFileTime].map(|kind| kind.0 as u32) {
            return Err(invalid(&types));
        }
        // SAFETY: each type says which member of its union was written.
        let (id, event) = unsafe {
            let event = LogEvent {
                record: record.Anonymous.UInt64Val,
                created: created.Anonymous.FileTimeVal,
            };
            (id.Anonymous.UInt16Val, event)
        };
        if id == SLEEP {
            return Ok(Entry::Sleep(event));
        }
        if boot_type.Type != EvtVarTypeUInt32.0 as u32 {
            return Err(invalid(&[boot_type.Type]));
        }
        // SAFETY: the type says which member of the union was written.
        let boot_type = unsafe { boot_type.Anonymous.UInt32Val }.into();
        Ok(Entry::Boot(BootEvent { event, boot_type }))
    }
}

/// What `query`, which finds boot and sleep events, says of the latest power-on in `channel`. `unknown`: see [`newest_of`].
fn newest_in(channel: PCWSTR, query: PCWSTR, unknown: impl FnMut(LogEvent, u32)) -> Result<Newest, Error> {
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
    // SAFETY: both strings are static, and the handle is closed when dropped.
    let found = unsafe { Owned::new(EvtQuery(None, channel, query, flags)?) };
    let next = || {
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
    };
    newest_of(next, unknown)
}

/// `next` gives the log's entries, the newest first. `unknown` is given each boot event that is skipped because this version
/// does not know its type.
pub(super) fn newest_of<E>(
    mut next: impl FnMut() -> Result<Option<Entry>, E>,
    mut unknown: impl FnMut(LogEvent, u32),
) -> Result<Newest, E> {
    let mut sleeps = Vec::new();
    let power_on = loop {
        let BootEvent { event, boot_type } = match next()? {
            None => break LastPowerOn::NotInLog,
            Some(Entry::Sleep(event)) => {
                sleeps.push(event);
                continue;
            }
            Some(Entry::Boot(boot)) => boot,
        };
        match boot_type {
            BootType::Full => break LastPowerOn::NewKernel(event),
            BootType::FastStartup => {
                let shut_down = match next()? {
                    Some(Entry::Sleep(event)) => Some(event),
                    Some(Entry::Boot(_)) => None,
                    None => None,
                };
                break LastPowerOn::FastStartup { event, shut_down };
            }
            // By what the person sees, a hibernated computer goes on where it was, and was not turned on.
            BootType::Hibernate => {}
            BootType::Other(boot_type) => unknown(event, boot_type),
        }
    };
    Ok(Newest { power_on, sleeps })
}

/// The System log of this computer.
#[derive(Default)]
pub(super) struct SystemLog {
    /// The events of an unknown type that were logged: each reading finds them again.
    unknown: RefCell<HashSet<LogEvent>>,
}

impl SystemLog {
    fn log_unknown(&self, event: LogEvent, boot_type: u32) {
        if self.unknown.borrow_mut().insert(event) {
            warn!(
                boot_type,
                record = event.record,
                "the computer started in a way this version does not know; that does not count as turning it on"
            );
        }
    }
}

impl EventLog for SystemLog {
    type Subscription = Owned<EVT_HANDLE>;

    fn subscribe(&self, on_delivery: &'static OnDelivery) -> io::Result<Owned<EVT_HANDLE>> {
        subscribe(on_delivery).map_err(io_error)
    }

    fn newest(&self) -> io::Result<Newest> {
        newest_in(CHANNEL, BOOT_AND_SLEEP_EVENTS, |event, boot_type| {
            self.log_unknown(event, boot_type)
        })
        .map_err(io_error)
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

/// The system's callback. It closes `event` itself, which is not read here: the log has it, and what else it says must be
/// of the same moment.
unsafe extern "system" fn delivered(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    // SAFETY: `subscribe` gave this pointer, to something that is never freed.
    let on_delivery = unsafe { &*context.cast::<OnDelivery>() };
    if action != EvtSubscribeActionDeliver {
        // The handle is an error code then. No warning: every Restart of the computer leads here, as the log's service ends
        // before this one. If the log stays away, the next subscription fails, which is one.
        info!(
            code = event.0,
            "the subscription to starts of the computer in the Windows Event Log broke off; it will be made again"
        );
        on_delivery(Delivery::Lost);
        return ERROR_SUCCESS.0;
    }
    on_delivery(Delivery::Event);
    ERROR_SUCCESS.0
}

#[cfg(test)]
#[path = "boot_log_tests.rs"]
mod boot_log_tests;
