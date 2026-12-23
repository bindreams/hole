//! Opening a file an update request names. The caller is unprivileged and the path is theirs to choose, so nothing
//! rests on it: the bridge judges what it opened, and the file's user judges the content (a signature, an identity).

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

use util::dir::Refusal;

/// The file at `path` as the system resolves it, every link followed, open to read. Anything but a regular file on a
/// disk is refused ([`Refusal::NotRegular`], or the system's own error), and a FIFO is not waited for.
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // The path can name a pipe, whose server could otherwise act as the bridge.
        options.security_qos_flags(windows::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION.0);
    }
    let file = options.open(path)?;
    // On Windows a pipe has a file's metadata.
    #[cfg(windows)]
    let on_disk = util::dir::is_on_disk(&file);
    #[cfg(not(windows))]
    let on_disk = true;
    if !on_disk || !file.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, Refusal::NotRegular));
    }
    Ok(file)
}
