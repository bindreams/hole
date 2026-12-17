use std::io;

use super::Scope;

/// One app per login session: two sessions of one account (console and Remote Desktop) each have a tray.
pub(super) fn current_scope() -> io::Result<Scope> {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    let mut session = 0;
    // SAFETY: `session` is a valid out pointer for the duration of the call.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.map_err(io::Error::from)?;
    Ok(Scope::Session(session))
}
