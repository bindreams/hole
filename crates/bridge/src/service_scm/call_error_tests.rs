use super::*;

#[skuld::test]
fn an_hresult_from_win32_yields_its_win32_code() {
    // HRESULT_FROM_WIN32 sets the severity bit and facility 7 (0x8007); the
    // codes are winerror.h's 1060, 1061, 1062 and 1072.
    assert_eq!(win32_code_of_hresult(0x8007_0424_u32 as i32), 1060);
    assert_eq!(win32_code_of_hresult(0x8007_0425_u32 as i32), 1061);
    assert_eq!(win32_code_of_hresult(0x8007_0426_u32 as i32), 1062);
    assert_eq!(win32_code_of_hresult(0x8007_0430_u32 as i32), 1072);
}

#[skuld::test]
fn an_hresult_outside_the_win32_facility_is_kept_whole() {
    // E_FAIL.
    assert_eq!(win32_code_of_hresult(0x8000_4005_u32 as i32), 0x8000_4005);
}

#[skuld::test]
fn a_failure_reads_with_the_call_name_and_the_code() {
    let message = Win32CallError {
        call: Win32Call::NotifyServiceStatusChange,
        code: 1072,
    }
    .to_string();
    assert!(message.starts_with("NotifyServiceStatusChange failed: "), "{message}");
    assert!(message.contains("1072"), "{message}");
}

#[skuld::test]
fn a_failure_survives_the_io_error_it_travels_in() {
    let error = Win32CallError {
        call: Win32Call::OpenService,
        code: 1060,
    }
    .into_io();
    let inner = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Win32CallError>())
        .expect("the typed failure is the io::Error's source");
    assert_eq!((inner.call, inner.code), (Win32Call::OpenService, 1060));
}

#[skuld::test]
fn each_call_has_its_win32_name() {
    let table = [
        (Win32Call::OpenScManager, "OpenSCManager"),
        (Win32Call::OpenService, "OpenService"),
        (Win32Call::NotifyServiceStatusChange, "NotifyServiceStatusChange"),
        (Win32Call::ControlService, "ControlService"),
        (Win32Call::StartService, "StartService"),
        (Win32Call::ChangeServiceConfig, "ChangeServiceConfig"),
        (Win32Call::ChangeServiceConfig2, "ChangeServiceConfig2"),
        (Win32Call::QueryServiceConfig, "QueryServiceConfig"),
        (Win32Call::QueryServiceConfig2, "QueryServiceConfig2"),
        (Win32Call::DeleteService, "DeleteService"),
        (Win32Call::QueryServiceStatusEx, "QueryServiceStatusEx"),
        (Win32Call::OpenProcess, "OpenProcess"),
        (Win32Call::OpenProcessToken, "OpenProcessToken"),
        (Win32Call::GetTokenInformation, "GetTokenInformation"),
        (Win32Call::GetProcessTimes, "GetProcessTimes"),
        (Win32Call::LookupAccountName, "LookupAccountName"),
        (Win32Call::WaitForSingleObject, "WaitForSingleObject"),
        (Win32Call::TerminateProcess, "TerminateProcess"),
        (Win32Call::CreateService, "CreateService"),
        (Win32Call::StartServiceCtrlDispatcher, "StartServiceCtrlDispatcher"),
        (Win32Call::CreateWellKnownSid, "CreateWellKnownSid"),
        (Win32Call::GetSecurityInfo, "GetSecurityInfo"),
        (Win32Call::SetEntriesInAcl, "SetEntriesInAcl"),
        (Win32Call::SetSecurityInfo, "SetSecurityInfo"),
        (Win32Call::SetTokenInformation, "SetTokenInformation"),
        (Win32Call::QueryFullProcessImageName, "QueryFullProcessImageName"),
        (Win32Call::GetShortPathName, "GetShortPathName"),
        (Win32Call::GetLongPathName, "GetLongPathName"),
        (Win32Call::RmStartSession, "RmStartSession"),
        (Win32Call::RmRegisterResources, "RmRegisterResources"),
        (Win32Call::RmGetList, "RmGetList"),
    ];
    for (call, name) in table {
        assert_eq!(call.name(), name);
    }
}

#[skuld::test]
fn each_gone_code_names_its_own_kind() {
    assert_eq!(ServiceGone::of_code(1060), Some(ServiceGone::DoesNotExist));
    assert_eq!(ServiceGone::of_code(1072), Some(ServiceGone::MarkedForDeletion));
    // Access denied, the two control answers, and a service-disabled start.
    for code in [0, 5, 1061, 1062, 1058] {
        assert_eq!(ServiceGone::of_code(code), None, "{code}");
    }
}

#[skuld::test]
fn only_a_service_marked_for_deletion_still_answers_through_an_open_handle() {
    assert!(ServiceGone::MarkedForDeletion.answers_through_an_open_handle());
    assert!(!ServiceGone::DoesNotExist.answers_through_an_open_handle());
}

#[skuld::test]
fn a_gone_service_keeps_its_kind_in_every_shape_the_error_travels_in() {
    let bare = |code| io::Error::from_raw_os_error(code);
    let typed = |call, code| Win32CallError { call, code }.into_io();
    let winapi = |call: Win32Call, code| call.failed_with(&io::Error::from_raw_os_error(code));
    assert_eq!(service_gone(&bare(1060)), Some(ServiceGone::DoesNotExist));
    assert_eq!(service_gone(&bare(1072)), Some(ServiceGone::MarkedForDeletion));
    assert_eq!(
        service_gone(&typed(Win32Call::OpenService, 1060)),
        Some(ServiceGone::DoesNotExist)
    );
    assert_eq!(
        service_gone(&typed(Win32Call::NotifyServiceStatusChange, 1072)),
        Some(ServiceGone::MarkedForDeletion)
    );
    assert_eq!(
        service_gone(&winapi(Win32Call::ChangeServiceConfig2, 1072)),
        Some(ServiceGone::MarkedForDeletion)
    );
    assert_eq!(
        service_gone(&winapi(Win32Call::OpenService, 1060)),
        Some(ServiceGone::DoesNotExist)
    );
}

#[skuld::test]
fn a_failure_that_is_not_a_gone_service_has_no_kind() {
    assert_eq!(service_gone(&io::Error::from_raw_os_error(5)), None);
    assert_eq!(service_gone(&io::Error::other("1060")), None);
    assert_eq!(service_gone(&io::Error::other("marked for deletion")), None);
    assert_eq!(
        service_gone(
            &Win32CallError {
                call: Win32Call::ControlService,
                code: 1062
            }
            .into_io()
        ),
        None
    );
}

/// `windows_service::Error::Winapi` displays as "IO error in winapi call" and
/// keeps the OS error only as its source, so a call that returns one reaches a
/// log with neither its name nor its code unless it is re-typed here.
#[skuld::test]
fn a_winapi_failure_reads_with_its_call_and_its_code() {
    // 5: access denied. 1072: marked for delete. 1722: the RPC server is unavailable.
    for (call, name, code) in [
        (Win32Call::ChangeServiceConfig2, "ChangeServiceConfig2", 5),
        (Win32Call::DeleteService, "DeleteService", 1072),
        (Win32Call::QueryServiceStatusEx, "QueryServiceStatusEx", 1722),
        (Win32Call::OpenService, "OpenService", 5),
        (Win32Call::OpenScManager, "OpenSCManager", 5),
    ] {
        let error = call.failed_with(&io::Error::from_raw_os_error(code));
        let message = error.to_string();
        assert!(message.starts_with(&format!("{name} failed")), "{message}");
        assert!(message.contains(&code.to_string()), "{message}");
        let typed = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Win32CallError>())
            .expect("the failure is typed");
        assert_eq!((typed.call, typed.code), (call, code as u32));
    }
}

#[skuld::test]
fn a_winapi_failure_still_says_the_service_is_gone_when_its_code_does() {
    assert_eq!(
        service_gone(&Win32Call::OpenService.failed_with(&io::Error::from_raw_os_error(1060))),
        Some(ServiceGone::DoesNotExist)
    );
    assert_eq!(
        service_gone(&Win32Call::QueryServiceStatusEx.failed_with(&io::Error::from_raw_os_error(1072))),
        Some(ServiceGone::MarkedForDeletion)
    );
    assert_eq!(
        service_gone(&Win32Call::DeleteService.failed_with(&io::Error::from_raw_os_error(5))),
        None
    );
}

#[skuld::test]
fn a_delete_is_done_only_where_the_entry_is_already_marked() {
    assert!(ServiceGone::MarkedForDeletion.delete_is_done());
    assert!(!ServiceGone::DoesNotExist.delete_is_done());
}

#[skuld::test]
fn a_failure_without_a_win32_code_still_names_its_call() {
    let message = Win32Call::DeleteService
        .failed_with(&io::Error::other("no code"))
        .to_string();
    assert!(message.contains("DeleteService"), "{message}");
    assert!(message.contains("no code"), "{message}");
}

/// Written from the calls themselves: opening a process, and opening and
/// reading its token to prove whose it is, are the two reads of the process
/// itself. Resolving the service's SID reads no process.
#[skuld::test]
fn only_opening_and_identifying_the_process_is_opening_a_process() {
    let others = [
        Win32Call::OpenScManager,
        Win32Call::OpenService,
        Win32Call::NotifyServiceStatusChange,
        Win32Call::ControlService,
        Win32Call::StartService,
        Win32Call::ChangeServiceConfig,
        Win32Call::ChangeServiceConfig2,
        Win32Call::QueryServiceConfig,
        Win32Call::QueryServiceConfig2,
        Win32Call::DeleteService,
        Win32Call::QueryServiceStatusEx,
        Win32Call::WaitForSingleObject,
        Win32Call::TerminateProcess,
        Win32Call::CreateService,
        Win32Call::StartServiceCtrlDispatcher,
        Win32Call::LookupAccountName,
        Win32Call::GetShortPathName,
        Win32Call::GetLongPathName,
        Win32Call::RmStartSession,
        Win32Call::RmRegisterResources,
        Win32Call::RmGetList,
    ];
    assert!(Win32Call::OpenProcess.is_opening_a_process());
    assert!(Win32Call::QueryFullProcessImageName.is_opening_a_process());
    assert!(Win32Call::OpenProcessToken.is_opening_a_process());
    assert!(Win32Call::GetTokenInformation.is_opening_a_process());
    assert!(Win32Call::GetProcessTimes.is_opening_a_process());
    for call in others {
        assert!(!call.is_opening_a_process(), "{call:?}");
    }
}

#[skuld::test]
fn a_refused_process_open_is_told_from_any_other_failure_by_its_type() {
    let refused = Win32CallError {
        call: Win32Call::OpenProcess,
        code: 5,
    }
    .into_io();
    assert!(io_error_is_a_refused_process_open(&refused));
    let other = Win32CallError {
        call: Win32Call::ControlService,
        code: 5,
    }
    .into_io();
    assert!(!io_error_is_a_refused_process_open(&other));
    assert!(!io_error_is_a_refused_process_open(&io::Error::other(
        "OpenProcess failed"
    )));
    assert!(!io_error_is_a_refused_process_open(&io::Error::from_raw_os_error(5)));
}

/// Each question about a gone service is answered per kind by one match on the
/// type. The answers are written from what the SCM does: an entry that does not
/// exist is absent at the open, answers nothing and cannot be deleted; a marked
/// entry opens, answers through its handle, and is already deleted.
#[skuld::test]
fn service_gone_policy_is_one_match_per_question() {
    // (kind, absent at open, answers through an open handle, delete is done, harden continues)
    let table = [
        (ServiceGone::DoesNotExist, true, false, false, false),
        (ServiceGone::MarkedForDeletion, false, true, true, true),
    ];
    for (kind, absent, answers, deleted, continues) in table {
        assert_eq!(kind.is_absent_at_open(), absent, "{kind:?}: absent at open");
        assert_eq!(kind.answers_through_an_open_handle(), answers, "{kind:?}: answers");
        assert_eq!(kind.delete_is_done(), deleted, "{kind:?}: delete is done");
        assert_eq!(
            kind.harden_goes_on_marked(),
            continues,
            "{kind:?}: harden goes on marked"
        );
    }
}
