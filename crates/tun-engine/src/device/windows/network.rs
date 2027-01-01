//! What Windows remembers of Hole's adapter as a network, in the registry under `NetworkList`: a profile, and a signature
//! by which it finds the profile again. It writes one of each soon after an adapter with a new GUID connects, and keeps
//! them when the adapter goes.

use std::io;

use tracing::warn;
use windows::core::GUID;
use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_registry::LOCAL_MACHINE;

const NETWORK_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList";

/// The name of the signature's key for an adapter with [`HOLE_ADAPTER_GUID`](crate::device::identity::HOLE_ADAPTER_GUID)
/// and no gateway. Windows does not document it: a fixed start, and the SHA-256 of the GUID's 16 bytes as they are in
/// memory with 8 zero bytes after them. A name that is no longer right leaves the keys where they are.
const HOLE_SIGNATURE: &str =
    "010103000F0000F0000200000F0000F0147988D67EAC018C590477DD4450C9022EB05605E235B0FF73029296C4D87B3F";

/// The network of Hole's adapter. Its drop makes Windows forget it, so it goes after the adapter has closed. Found by
/// the adapter's GUID: another program's network can have the same name.
pub(in crate::device) struct HoleNetwork;

impl Drop for HoleNetwork {
    fn drop(&mut self) {
        if let Err(e) = forget() {
            warn!(
                error = &e as &dyn std::error::Error,
                "cannot delete the network profile that Windows keeps for the TUN adapter"
            );
        }
    }
}

fn forget() -> io::Result<()> {
    let signature = format!(r"{NETWORK_LIST}\Signatures\Unmanaged\{HOLE_SIGNATURE}");
    let Some(key) = found(LOCAL_MACHINE.open(&signature))? else {
        return Ok(());
    };
    let profile = key.get_string("ProfileGuid")?;
    // Parsed, because an empty name would delete the profile of every network.
    let profile = GUID::try_from(profile.trim_matches(['{', '}']))?;
    found(LOCAL_MACHINE.remove_tree(format!(r"{NETWORK_LIST}\Profiles\{{{profile:?}}}")))?;
    found(LOCAL_MACHINE.remove_tree(&signature))?;
    Ok(())
}

/// `None` when the key is not there.
fn found<T>(answer: windows_registry::Result<T>) -> io::Result<Option<T>> {
    match answer {
        Ok(found) => Ok(Some(found)),
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(None),
        Err(e) => Err(e.into()),
    }
}
