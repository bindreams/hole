use windows::Win32::Networking::WinSock::WSAEAFNOSUPPORT;

pub(super) const ADDRESS_FAMILY_UNSUPPORTED: i32 = WSAEAFNOSUPPORT.0;
