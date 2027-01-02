//! Ending a process, and telling whether it is exiting.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Wdk::System::SystemServices::PROCESS_EXTENDED_BASIC_INFORMATION;
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows::Win32::Foundation::{RtlNtStatusToDosError, HANDLE, NTSTATUS, STATUS_SUCCESS};
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess};

use super::process_access::RETIREMENT_TERMINATE_ACCESS;
use crate::service_scm::call_error::{ScmCall, ScmCallError};

/// Opens process `pid` to end it and ends it, each failure named for its call.
pub(super) fn end_process(pid: u32) -> Result<(), ScmCallError> {
    // The held handle has no terminate right; asking for it there would turn a refusal into "not the service's".
    // SAFETY: plain FFI call; no pointer is passed.
    let handle = unsafe { OpenProcess(RETIREMENT_TERMINATE_ACCESS, false, pid) }
        .map_err(|e| ScmCall::OpenProcess.failed_with_windows(&e))?;
    // SAFETY: `OpenProcess` returned a new handle this value now owns.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    // SAFETY: `handle` is the live handle just opened with the terminate right.
    unsafe { TerminateProcess(HANDLE(handle.as_raw_handle()), 1) }
        .map_err(|e| ScmCall::TerminateProcess.failed_with_windows(&e))
}

/// `IsProcessDeleting` in the flags of `PROCESS_EXTENDED_BASIC_INFORMATION`, its third bit in `ntddk.h`.
const IS_PROCESS_DELETING: u32 = 1 << 2;

/// Whether the exit of `process`, opened with the limited query right, has begun. The flag is set before the process
/// stops answering for its file, and stays set (measured on Windows 11 26100).
pub(super) fn exit_has_begun(process: &OwnedHandle) -> io::Result<bool> {
    let mut info = PROCESS_EXTENDED_BASIC_INFORMATION {
        Size: size_of::<PROCESS_EXTENDED_BASIC_INFORMATION>(),
        ..Default::default()
    };
    // SAFETY: `process` is live with the limited query right; `info` is the struct of the size passed.
    let status = unsafe {
        NtQueryInformationProcess(
            HANDLE(process.as_raw_handle()),
            ProcessBasicInformation,
            (&raw mut info).cast(),
            size_of::<PROCESS_EXTENDED_BASIC_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status != STATUS_SUCCESS {
        return Err(query_failed(status));
    }
    // SAFETY: the kernel wrote the flags, and every bit pattern is a `u32`.
    Ok(unsafe { info.Anonymous.Flags } & IS_PROCESS_DELETING != 0)
}

/// The error for a process query that answered `status`.
pub(super) fn query_failed(status: NTSTATUS) -> io::Error {
    // SAFETY: plain FFI call.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}
