//! Who may change a file or folder, read through its open handle.

use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;

use util::dir::access_list;

use crate::unsafe_folders::FolderAccess;

/// Who may change `file`, a file or folder; root and `owner` (a uid) are not "others". A list that cannot be read is
/// part of the answer, not a failure: the owner and the mode are read all the same.
///
/// The list is read before the owner and the mode. Once it lets no one else change the file, only its owner can, and an
/// owner who is not root cannot make root the owner: what is read next cannot have been put there to pass.
pub(crate) fn access_to(file: &File, owner: u32) -> io::Result<FolderAccess> {
    let list_lets_others_change = access_list::lets_others_change(file, &[0, owner]).map_err(Into::into);
    let meta = file.metadata()?;
    Ok(FolderAccess {
        uid: meta.uid(),
        mode: meta.mode() & 0o7777,
        list_lets_others_change,
    })
}
