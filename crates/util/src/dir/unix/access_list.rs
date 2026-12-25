//! The access list of a file or folder, the extended one `chmod +a` writes: whether it lets others change the file, and
//! taking it off. Both go through the open handle (`exacl`, which reads a list by path, cannot).

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use libc::{c_int, c_uint, c_void, uid_t};

/// `ACL_TYPE_EXTENDED`, `ACL_FIRST_ENTRY`, `ACL_NEXT_ENTRY` and `ACL_EXTENDED_ALLOW` of `<sys/acl.h>`.
const ACL_TYPE_EXTENDED: c_uint = 0x100;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ACL_EXTENDED_ALLOW: c_uint = 1;

/// The permissions that change nothing, from `<sys/acl.h>`: read (a folder's list), execute (a folder's search), read
/// attributes, read extended attributes, read security and synchronize. Any other bit counts as a change.
const READ_ONLY: u64 = 1 << 1 | 1 << 3 | 1 << 7 | 1 << 9 | 1 << 11 | 1 << 20;

/// `FILESEC_ACL` and `_FILESEC_REMOVE_ACL` of `<sys/fcntl.h>`.
const FILESEC_ACL: c_int = 5;
const FILESEC_REMOVE_ACL: *const c_void = std::ptr::without_provenance(1);

/// `guid_t` and `uuid_t`: whom an entry is for.
type Uuid = [u8; 16];

unsafe extern "C" {
    /// Null with `ENOENT` when the file has no access list.
    fn acl_get_fd_np(fd: c_int, acl_type: c_uint) -> *mut c_void;
    /// 0, or -1 with `EINVAL` past the last entry.
    fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_uint) -> c_int;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
    /// A `guid_t` to free with `acl_free`, or null.
    fn acl_get_qualifier(entry: *mut c_void) -> *mut c_void;
    fn acl_free(object: *mut c_void) -> c_int;
    /// 0, or an error number.
    fn mbr_uid_to_uuid(uid: uid_t, uuid: *mut u8) -> c_int;
    /// A `filesec_t` to free with `filesec_free`, or null.
    fn filesec_init() -> *mut c_void;
    fn filesec_free(filesec: *mut c_void);
    fn filesec_set_property(filesec: *mut c_void, property: c_int, value: *const c_void) -> c_int;
    fn fchmodx_np(fd: c_int, filesec: *mut c_void) -> c_int;
}

/// What an `acl_get_*` call allocated.
struct Allocated(*mut c_void);

impl Allocated {
    fn new(object: *mut c_void) -> io::Result<Allocated> {
        if object.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Allocated(object))
    }
}

impl Drop for Allocated {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from an `acl_get_*` call that allocates, and is freed once.
        unsafe { acl_free(self.0) };
    }
}

fn check(rc: c_int) -> io::Result<()> {
    match rc {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The access list of `file`. `None` if it has none or is on a volume that keeps none (`acl_get(3)`).
fn list_of(file: &File) -> io::Result<Option<Allocated>> {
    // SAFETY: the descriptor is open for the call.
    match Allocated::new(unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) }) {
        Ok(list) => Ok(Some(list)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether an entry of `file`'s access list allows anyone but `trusted` (uids) anything other than to read it. An entry
/// that only what is made in a folder inherits counts too: the files written there would carry it. A list that cannot
/// be read is an error.
pub fn lets_others_change(file: &File, trusted: &[uid_t]) -> io::Result<bool> {
    allows_others(file, trusted, !READ_ONLY)
}

/// [`lets_others_change`], with reading counted too: whether an entry allows anyone but `trusted` anything at all.
pub fn lets_others_in(file: &File, trusted: &[uid_t]) -> io::Result<bool> {
    allows_others(file, trusted, !0)
}

/// Whether an entry of `file`'s access list allows anyone but `trusted` any of `rights`.
fn allows_others(file: &File, trusted: &[uid_t], rights: u64) -> io::Result<bool> {
    let Some(list) = list_of(file)? else {
        return Ok(false);
    };
    let trusted = trusted
        .iter()
        .map(|uid| uuid_of(*uid))
        .collect::<io::Result<Vec<_>>>()?;
    let mut which = ACL_FIRST_ENTRY;
    loop {
        let mut entry = std::ptr::null_mut();
        // SAFETY: `list` is live and `entry` is a valid out-pointer.
        match check(unsafe { acl_get_entry(list.0, which, &mut entry) }) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => return Ok(false),
            Err(e) => return Err(e),
        }
        // SAFETY: `acl_get_entry` succeeded, so `entry` is an entry of `list`, which is live.
        if unsafe { allows_any_of(entry, rights)? && !trusted.contains(&whom(entry)?) } {
            return Ok(true);
        }
        which = ACL_NEXT_ENTRY;
    }
}

/// Takes the access list off `file`. A file without one is not written to, so an unchangeable file is an error only if
/// it has a list. A list that cannot be read is taken off too. Returns whether the file was written to.
pub(in crate::dir) fn clear(file: &File) -> io::Result<bool> {
    if matches!(list_of(file), Ok(None)) {
        return Ok(false);
    }
    // SAFETY: takes no arguments.
    let filesec = unsafe { filesec_init() };
    if filesec.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `filesec` is live, the value is the marker the property takes in place of a list, and the descriptor is
    // open for the call.
    let cleared = check(unsafe {
        match filesec_set_property(filesec, FILESEC_ACL, FILESEC_REMOVE_ACL) {
            0 => fchmodx_np(file.as_raw_fd(), filesec),
            failed => failed,
        }
    });
    // SAFETY: `filesec` came from `filesec_init` and is freed once.
    unsafe { filesec_free(filesec) };
    cleared.map(|()| true)
}

/// # Safety
/// `entry` is an entry of a live access list.
unsafe fn allows_any_of(entry: *mut c_void, rights: u64) -> io::Result<bool> {
    let (mut tag, mut mask) = (0, 0);
    // SAFETY: `entry` is the caller's promise, and both out-pointers are valid.
    unsafe {
        check(acl_get_tag_type(entry, &mut tag))?;
        check(acl_get_permset_mask_np(entry, &mut mask))?;
    }
    Ok(tag == ACL_EXTENDED_ALLOW && mask & rights != 0)
}

/// # Safety
/// `entry` is an entry of a live access list.
unsafe fn whom(entry: *mut c_void) -> io::Result<Uuid> {
    // SAFETY: `entry` is the caller's promise.
    let uuid = Allocated::new(unsafe { acl_get_qualifier(entry) })?;
    // SAFETY: the qualifier of an extended entry is a `guid_t`: 16 bytes.
    Ok(unsafe { uuid.0.cast::<Uuid>().read_unaligned() })
}

fn uuid_of(uid: uid_t) -> io::Result<Uuid> {
    let mut uuid = [0; 16];
    // SAFETY: `uuid` is valid for the 16 bytes written.
    match unsafe { mbr_uid_to_uuid(uid, uuid.as_mut_ptr()) } {
        0 => Ok(uuid),
        errno => Err(io::Error::from_raw_os_error(errno)),
    }
}

#[cfg(test)]
#[path = "access_list_tests.rs"]
mod access_list_tests;
