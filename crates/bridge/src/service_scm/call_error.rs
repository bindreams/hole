//! Win32 call failures, typed by the call and the Win32 code.

use std::io;

/// A Win32 call whose failure is reported by name: the SCM's entry points, the
/// process and token calls that go with a service, the calls that grant
/// access to the service's own process, and the calls that find the processes
/// running an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Win32Call {
    OpenScManager,
    OpenService,
    NotifyServiceStatusChange,
    ControlService,
    StartService,
    ChangeServiceConfig,
    ChangeServiceConfig2,
    QueryServiceConfig,
    QueryServiceConfig2,
    DeleteService,
    QueryServiceStatusEx,
    OpenProcess,
    OpenProcessToken,
    GetTokenInformation,
    GetProcessTimes,
    LookupAccountName,
    WaitForSingleObject,
    TerminateProcess,
    CreateService,
    StartServiceCtrlDispatcher,
    CreateWellKnownSid,
    GetSecurityInfo,
    SetEntriesInAcl,
    SetSecurityInfo,
    SetTokenInformation,
    QueryFullProcessImageName,
    GetShortPathName,
    GetLongPathName,
    RmStartSession,
    RmRegisterResources,
    RmGetList,
}

impl Win32Call {
    pub fn name(self) -> &'static str {
        match self {
            Win32Call::OpenScManager => "OpenSCManager",
            Win32Call::OpenService => "OpenService",
            Win32Call::NotifyServiceStatusChange => "NotifyServiceStatusChange",
            Win32Call::ControlService => "ControlService",
            Win32Call::StartService => "StartService",
            Win32Call::ChangeServiceConfig => "ChangeServiceConfig",
            Win32Call::ChangeServiceConfig2 => "ChangeServiceConfig2",
            Win32Call::QueryServiceConfig => "QueryServiceConfig",
            Win32Call::QueryServiceConfig2 => "QueryServiceConfig2",
            Win32Call::DeleteService => "DeleteService",
            Win32Call::QueryServiceStatusEx => "QueryServiceStatusEx",
            Win32Call::OpenProcess => "OpenProcess",
            Win32Call::OpenProcessToken => "OpenProcessToken",
            Win32Call::GetTokenInformation => "GetTokenInformation",
            Win32Call::GetProcessTimes => "GetProcessTimes",
            Win32Call::LookupAccountName => "LookupAccountName",
            Win32Call::WaitForSingleObject => "WaitForSingleObject",
            Win32Call::TerminateProcess => "TerminateProcess",
            Win32Call::CreateService => "CreateService",
            Win32Call::StartServiceCtrlDispatcher => "StartServiceCtrlDispatcher",
            Win32Call::CreateWellKnownSid => "CreateWellKnownSid",
            Win32Call::GetSecurityInfo => "GetSecurityInfo",
            Win32Call::SetEntriesInAcl => "SetEntriesInAcl",
            Win32Call::SetSecurityInfo => "SetSecurityInfo",
            Win32Call::SetTokenInformation => "SetTokenInformation",
            Win32Call::QueryFullProcessImageName => "QueryFullProcessImageName",
            Win32Call::GetShortPathName => "GetShortPathName",
            Win32Call::GetLongPathName => "GetLongPathName",
            Win32Call::RmStartSession => "RmStartSession",
            Win32Call::RmRegisterResources => "RmRegisterResources",
            Win32Call::RmGetList => "RmGetList",
        }
    }

    /// Whether a failure of this call is the refusal to open a process, or to
    /// read what proves it is one of those wanted (its token, creation time or
    /// image path). That belongs to no step of a retirement: the step that was
    /// running only needed the process held.
    pub fn is_opening_a_process(self) -> bool {
        match self {
            Win32Call::OpenProcess => true,
            Win32Call::OpenProcessToken => true,
            Win32Call::GetTokenInformation => true,
            Win32Call::GetProcessTimes => true,
            Win32Call::LookupAccountName => false,
            Win32Call::OpenScManager => false,
            Win32Call::OpenService => false,
            Win32Call::NotifyServiceStatusChange => false,
            Win32Call::ControlService => false,
            Win32Call::StartService => false,
            Win32Call::ChangeServiceConfig => false,
            Win32Call::ChangeServiceConfig2 => false,
            Win32Call::QueryServiceConfig => false,
            Win32Call::QueryServiceConfig2 => false,
            Win32Call::DeleteService => false,
            Win32Call::QueryServiceStatusEx => false,
            Win32Call::WaitForSingleObject => false,
            Win32Call::TerminateProcess => false,
            Win32Call::CreateService => false,
            Win32Call::StartServiceCtrlDispatcher => false,
            Win32Call::CreateWellKnownSid => false,
            Win32Call::GetSecurityInfo => false,
            Win32Call::SetEntriesInAcl => false,
            Win32Call::SetSecurityInfo => false,
            Win32Call::SetTokenInformation => false,
            Win32Call::QueryFullProcessImageName => true,
            Win32Call::GetShortPathName => false,
            Win32Call::GetLongPathName => false,
            Win32Call::RmStartSession => false,
            Win32Call::RmRegisterResources => false,
            Win32Call::RmGetList => false,
        }
    }

    /// `failure`, the OS error a `windows_service` call carries inside its
    /// `Error::Winapi` (which displays only as "IO error in winapi call"), as
    /// this call's typed failure with the Win32 code.
    pub fn failed_with(self, failure: &io::Error) -> io::Error {
        match failure.raw_os_error().and_then(|code| u32::try_from(code).ok()) {
            Some(code) => Win32CallError { call: self, code }.into_io(),
            // Nothing to carry but the text.
            None => io::Error::other(format!("{} failed: {failure}", self.name())),
        }
    }

    /// `failure`, a failure of this call as the `windows` crate reports it, as
    /// its typed failure with the Win32 code. The caller picks the conversion
    /// to `io::Error`: [`Win32CallError::into_io`] logs, `into_io_unlogged` does not.
    #[cfg(target_os = "windows")]
    pub fn failed_with_windows(self, failure: &windows::core::Error) -> Win32CallError {
        Win32CallError {
            call: self,
            code: win32_code_of_hresult(failure.code().0),
        }
    }
}

/// A Win32 call that failed, with the Win32 code it failed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{} failed: {}", call.name(), io::Error::from_raw_os_error(*code as i32))]
pub struct Win32CallError {
    pub call: Win32Call,
    pub code: u32,
}

impl Win32CallError {
    /// This failure as an `io::Error` for the `ScmActor` seam, and on the info
    /// log: the one line in `gui-cli.log` that names the call and the code.
    pub fn into_io(self) -> io::Error {
        tracing::info!(call = self.call.name(), win32_code = self.code, "Win32 call failed");
        self.into_io_unlogged()
    }

    /// [`into_io`](Self::into_io) without the log line, for a failure the
    /// caller expects in bulk (a scan of every process on the host) and
    /// resolves itself.
    pub fn into_io_unlogged(self) -> io::Error {
        io::Error::other(self)
    }
}

/// `ERROR_ACCESS_DENIED`.
pub const ERROR_ACCESS_DENIED: u32 = 5;
/// `ERROR_INVALID_PARAMETER`: what `OpenProcess` answers for an id no process has.
pub const ERROR_INVALID_PARAMETER: u32 = 87;
/// `ERROR_SERVICE_DOES_NOT_EXIST`.
pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
/// `ERROR_SERVICE_MARKED_FOR_DELETE`.
pub const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;

/// Why the SCM has no service to act through, from the code it answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceGone {
    /// `ERROR_SERVICE_DOES_NOT_EXIST`: no entry. A process of the service can
    /// still be running, because the SCM removes an entry once the service is
    /// not running, which is its state and not its process.
    DoesNotExist,
    /// `ERROR_SERVICE_MARKED_FOR_DELETE`: the entry is still there. It still
    /// opens, and its handle queries and carries a Stop, but no notification
    /// can be armed on it, its configuration cannot be changed and nothing can
    /// start it.
    MarkedForDeletion,
}

impl ServiceGone {
    /// The kind a Win32 `code` names, if it names one.
    pub fn of_code(code: u32) -> Option<ServiceGone> {
        match code {
            ERROR_SERVICE_DOES_NOT_EXIST => Some(ServiceGone::DoesNotExist),
            ERROR_SERVICE_MARKED_FOR_DELETE => Some(ServiceGone::MarkedForDeletion),
            _ => None,
        }
    }

    /// Whether `OpenService` failing this way means there is no entry to open.
    /// A marked entry opens, so its mark is met later, on a call through the
    /// handle.
    pub fn is_absent_at_open(self) -> bool {
        match self {
            ServiceGone::DoesNotExist => true,
            ServiceGone::MarkedForDeletion => false,
        }
    }

    /// Whether the hardening's start-type read or write failing this way is
    /// someone else's delete having come first, so that nothing was disabled
    /// and the stop wait goes on. A missing entry cannot occur through an open
    /// handle, so it is a plain failure.
    pub fn harden_goes_on_marked(self) -> bool {
        match self {
            ServiceGone::DoesNotExist => false,
            ServiceGone::MarkedForDeletion => true,
        }
    }

    /// Whether a service gone this way still answers through a handle that was
    /// open before it went. A service marked for deletion does (queries and a
    /// Stop, measured), though no notification can be armed on it; an entry
    /// that no longer exists answers nothing.
    pub fn answers_through_an_open_handle(self) -> bool {
        match self {
            ServiceGone::DoesNotExist => false,
            ServiceGone::MarkedForDeletion => true,
        }
    }

    /// Whether `DeleteService` failing this way is the delete having been done:
    /// the entry is already marked, so someone else's delete got there first.
    /// With no entry there is nothing the call could have marked.
    pub fn delete_is_done(self) -> bool {
        match self {
            ServiceGone::DoesNotExist => false,
            ServiceGone::MarkedForDeletion => true,
        }
    }
}

/// The [`ServiceGone`] kind `error` failed with, in either shape it travels in:
/// a bare OS error, or a typed [`Win32CallError`] wrapped by
/// [`Win32CallError::into_io`].
pub fn service_gone(error: &io::Error) -> Option<ServiceGone> {
    if let Some(code) = error.raw_os_error() {
        return u32::try_from(code).ok().and_then(ServiceGone::of_code);
    }
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Win32CallError>())
        .and_then(|typed| ServiceGone::of_code(typed.code))
}

/// The [`Win32CallError`] inside `error`, if it was wrapped by
/// [`Win32CallError::into_io`].
pub fn win32_call_error(error: &io::Error) -> Option<&Win32CallError> {
    error.get_ref().and_then(|inner| inner.downcast_ref::<Win32CallError>())
}

/// Whether `error` is a [`Win32CallError`] of a call that opens a process (see [`Win32Call::is_opening_a_process`]).
pub fn io_error_is_a_refused_process_open(error: &io::Error) -> bool {
    win32_call_error(error).is_some_and(|typed| typed.call.is_opening_a_process())
}

/// The Win32 code inside an `HRESULT` the `windows` bindings report, when it is
/// `HRESULT_FROM_WIN32` of one; otherwise the value as is.
pub fn win32_code_of_hresult(hresult: i32) -> u32 {
    let bits = hresult as u32;
    if bits >> 16 == 0x8007 {
        bits & 0xFFFF
    } else {
        bits
    }
}

#[cfg(test)]
#[path = "call_error_tests.rs"]
mod call_error_tests;
