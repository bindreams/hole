//! Shared by the `test_service` helper and the tests that start it (`tests/cutover_privileged/`).

use hole_bridge::platform::os::token;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, TokenPrivileges, LUID_AND_ATTRIBUTES, SE_DEBUG_NAME,
    SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Removes `SeDebugPrivilege` from this process's token, for good, and panics if
/// the token still lists it afterwards.
pub fn remove() {
    let mut token = HANDLE::default();
    // SAFETY: plain FFI calls on this process's own token, closed below.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
            .expect("open this process's token");
        let mut luid = Default::default();
        LookupPrivilegeValueW(None, SE_DEBUG_NAME, &mut luid).expect("look up SeDebugPrivilege");
        let removal = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_REMOVED,
            }],
        };
        AdjustTokenPrivileges(token, false, Some(&removal), 0, None, None).expect("remove SeDebugPrivilege");

        let buffer = token::information(token, TokenPrivileges).expect("list the token's privileges");
        let listed = &*buffer.as_ptr().cast::<TOKEN_PRIVILEGES>();
        let held = std::slice::from_raw_parts(listed.Privileges.as_ptr(), listed.PrivilegeCount as usize);
        assert!(
            held.iter()
                .all(|p| (p.Luid.LowPart, p.Luid.HighPart) != (luid.LowPart, luid.HighPart)),
            "SeDebugPrivilege is still in the token after its removal"
        );
        CloseHandle(token).expect("close the token");
    }
}
