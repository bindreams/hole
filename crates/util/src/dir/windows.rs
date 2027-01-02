//! Windows half of [`super::Dir`]: `NtCreateFile` and `NtSetInformationFile` relative to a directory handle.
//!
//! Win32 has no call that opens or renames relative to a handle, so this goes to the native API (every NT
//! version has it). A component is opened with `FILE_OPEN_REPARSE_POINT`, which opens a symlink or
//! junction as itself, and the handle's attributes then say whether it is one.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, Prefix};

use windows::core::PCWSTR;
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FileDispositionInformation, FileDispositionInformationEx, FileLinkInformation, FileRenameInformation,
    FileRenameInformationEx, NtCreateFile, NtSetInformationFile, FILE_CREATE, FILE_DIRECTORY_FILE,
    FILE_DISPOSITION_DELETE, FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_INFORMATION,
    FILE_DISPOSITION_INFORMATION_EX, FILE_DISPOSITION_INFORMATION_EX_FLAGS, FILE_DISPOSITION_POSIX_SEMANTICS,
    FILE_INFORMATION_CLASS, FILE_LINK_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS,
};
use windows::Win32::Foundation::{
    LocalFree, ERROR_FILE_NOT_FOUND, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    ERROR_NO_MORE_FILES, ERROR_SUCCESS, HANDLE, HLOCAL, NTSTATUS, OBJECT_ATTRIBUTE_FLAGS, OBJ_CASE_INSENSITIVE,
    UNICODE_STRING,
};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetLengthSid, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::{
    FileFullDirectoryInfo, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ACCESS_RIGHTS, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_EXECUTE, FILE_FULL_DIR_INFO,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, READ_CONTROL,
    SECURITY_IDENTIFICATION, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

use super::trail::{Owner, Trail};
use super::{EntryKind, OpenFile, Refusal, Route};

mod link;
use link::{Sid, Step};
pub use link::{ADMINISTRATORS, SYSTEM, SYSTEM_ACCOUNTS};
mod security;
pub use security::with_file_privileges;
use security::Descriptor;
mod status;
pub(in crate::dir) use status::read_to_end;
pub use status::{is_deleted, nt_status};

/// Who is reading: the user this process runs as. The walk does not depend on it.
pub struct Caller(Owner<Sid>);

/// The running process as a [`Caller`].
pub(super) fn caller() -> io::Result<Caller> {
    Ok(Caller(link::classify(&crate::account::current_user()?)))
}

/// `(volume serial number, file index)`.
pub(super) type FileId = (u64, u64);

const SHARE_ALL: FILE_SHARE_MODE = FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0);
/// What a file the caller opens shares: everything but `DELETE`, so the name stays bound to the open file.
const SHARE_NO_DELETE: FILE_SHARE_MODE = FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0);

/// The error of a failed `NTSTATUS`, naming it.
fn nt(status: NTSTATUS) -> io::Result<()> {
    if status.0 >= 0 {
        return Ok(());
    }
    Err(status::error_of(status))
}

fn options(flags: &[NTCREATEFILE_CREATE_OPTIONS]) -> NTCREATEFILE_CREATE_OPTIONS {
    NTCREATEFILE_CREATE_OPTIONS(flags.iter().fold(0, |all, flag| all | flag.0))
}

fn access(rights: &[FILE_ACCESS_RIGHTS]) -> FILE_ACCESS_RIGHTS {
    FILE_ACCESS_RIGHTS(rights.iter().fold(0, |all, right| all | right.0))
}

/// `NtCreateFile` of `name` (relative to `root`, or an absolute NT path when `root` is `None`) as a
/// synchronous handle.
fn nt_open(
    root: Option<&File>,
    name: &[u16],
    rights: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    flags: NTCREATEFILE_CREATE_OPTIONS,
) -> io::Result<File> {
    nt_open_with(root, name, rights, share, disposition, flags, None)
}

/// [`nt_open`], with the `security` of what it creates; `None` is the system's default.
fn nt_open_with(
    root: Option<&File>,
    name: &[u16],
    rights: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    flags: NTCREATEFILE_CREATE_OPTIONS,
    security: Option<&Descriptor>,
) -> io::Result<File> {
    let bytes = u16::try_from(name.len() * 2).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: windows::core::PWSTR(name.as_ptr().cast_mut()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.map_or(HANDLE::default(), |handle| HANDLE(handle.as_raw_handle())),
        ObjectName: &unicode,
        Attributes: OBJECT_ATTRIBUTE_FLAGS(OBJ_CASE_INSENSITIVE.0),
        SecurityDescriptor: security.map_or(std::ptr::null(), |security| security.as_ptr().0.cast()),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut handle = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `attributes` and the `unicode`, `name` and `security` it points to outlive the call; the out-pointers are
    // live locals; no extended attributes are passed (null, length 0).
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access(&[rights, SYNCHRONIZE]),
            &attributes,
            &mut status_block,
            None,
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options(&[flags, FILE_SYNCHRONOUS_IO_NONALERT]),
            None,
            0,
        )
    };
    nt(status)?;
    // SAFETY: `NtCreateFile` succeeded and returned a handle that nothing else owns.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle.0) }))
}

fn wide(name: &OsStr) -> io::Result<Vec<u16>> {
    // `:` would name an alternate data stream.
    if name.encode_wide().any(|unit| unit == u16::from(b':')) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "name contains ':'"));
    }
    Ok(name.encode_wide().collect())
}

pub(super) fn info(handle: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and `info` is a live local, both for the call.
    unsafe { GetFileInformationByHandle(HANDLE(handle.as_raw_handle()), &mut info) }?;
    Ok(info)
}

/// [`super::open_regular`].
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .read(true)
        // The path can name a pipe, whose server could otherwise act as this process.
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(path)?;
    // A pipe has a file's metadata.
    if !is_on_disk(&file) || !file.metadata()?.is_file() {
        return Err(Refusal::NotRegular.into_io_error());
    }
    Ok(file)
}

/// Whether `file` is open on a file or folder of a disk, and not on a pipe or a device.
fn is_on_disk(file: &File) -> bool {
    // SAFETY: the handle is open for the call.
    unsafe { GetFileType(HANDLE(file.as_raw_handle())) == FILE_TYPE_DISK }
}

fn kind_from(handle: &File) -> io::Result<EntryKind> {
    if !is_on_disk(handle) {
        return Ok(EntryKind::Other);
    }
    let attributes = info(handle)?.dwFileAttributes;
    Ok(if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        EntryKind::Symlink
    } else if attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        EntryKind::Directory
    } else {
        EntryKind::File
    })
}

// Owners --------------------------------------------------------------------------------------------------------------

/// Who owns what `file` is open on, which must be open with `READ_CONTROL`.
pub(super) fn owner_of(file: &File) -> io::Result<Owner<Sid>> {
    owner_sid(file).map(|sid| link::classify(&sid))
}

/// # Safety
/// `sid` points at a valid SID that stays alive for the call.
unsafe fn sid_bytes(sid: PSID) -> Sid {
    // SAFETY: valid by the caller's promise, and so as long as `GetLengthSid` says.
    unsafe { std::slice::from_raw_parts(sid.0.cast::<u8>(), GetLengthSid(sid) as usize) }.to_vec()
}

/// [`owner_of`], as the SID.
fn owner_sid(file: &File) -> io::Result<Sid> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle is open with `READ_CONTROL`; the out-pointers are live locals.
    let status = unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.0 as i32));
    }
    // SAFETY: `owner` points into `descriptor`, a valid SID, until it is freed below.
    let bytes = (!owner.0.is_null()).then(|| unsafe { sid_bytes(owner) });
    // SAFETY: `descriptor` was allocated by `GetSecurityInfo` for the caller to free, and nothing
    // points into it any more.
    unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    bytes.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the file has no owner"))
}

/// Gives `file`, open with `WRITE_OWNER`, to the principal `sid`.
pub(super) fn set_owner(file: &File, sid: &[u8]) -> io::Result<()> {
    // SAFETY: the handle is open with `WRITE_OWNER` and `sid` is a SID that outlives the call.
    let status = unsafe {
        SetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(PSID(sid.as_ptr().cast_mut().cast())),
            None,
            None,
            None,
        )
    };
    match status == ERROR_SUCCESS {
        true => Ok(()),
        false => Err(io::Error::from_raw_os_error(status.0 as i32)),
    }
}

/// Enables the restore privilege on this process's token, which opening a file with `WRITE_OWNER` for backup and
/// giving it to another principal take. An elevated token and SYSTEM hold it (an elevated one disabled); a token
/// without it is not changed, and the open that needs it then fails.
pub(super) fn enable_restore_privilege() -> io::Result<()> {
    set_privilege(SE_RESTORE_NAME, SE_PRIVILEGE_ENABLED)
}

/// Enables `name` on this process's token, or disables it (no attributes). A token without it is not changed.
pub(super) fn set_privilege(name: PCWSTR, attributes: TOKEN_PRIVILEGES_ATTRIBUTES) -> io::Result<()> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo handle of this process is always valid; `token` is a live local.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) }?;
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    privileges.Privileges[0].Attributes = attributes;
    // SAFETY: the privilege name is a static wide string and the LUID a field of a live local.
    let looked_up = unsafe { LookupPrivilegeValueW(None, name, &mut privileges.Privileges[0].Luid) };
    let adjusted = looked_up.and_then(|()| {
        // SAFETY: `token` is open with `TOKEN_ADJUST_PRIVILEGES` and `privileges` is live for the call.
        unsafe { AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None) }
    });
    // SAFETY: `token` is open and owned here.
    unsafe { windows::Win32::Foundation::CloseHandle(token) }.ok();
    adjusted.map_err(io::Error::from)
}

// Path resolution -----------------------------------------------------------------------------------------------------

/// How many links one walk follows: Windows' own bound on the reparse points of a path.
const MAX_LINKS: usize = 63;

/// The NT path of the root directory a Windows path starts at, and the names below it.
fn split(path: &Path) -> io::Result<(Vec<u16>, VecDeque<OsString>)> {
    let invalid = |why| io::Error::new(io::ErrorKind::InvalidInput, why);
    let absolute = std::path::absolute(path)?;
    let mut components = absolute.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(invalid("expected a path with a drive or share"));
    };
    let root = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            format!(r"\??\{}:\", letter as char).encode_utf16().collect()
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            let mut root: Vec<u16> = r"\??\UNC\".encode_utf16().collect();
            root.extend(server.encode_wide());
            root.push(u16::from(b'\\'));
            root.extend(share.encode_wide());
            root.push(u16::from(b'\\'));
            root
        }
        _ => return Err(invalid("unsupported path prefix")),
    };
    let mut names = VecDeque::new();
    for component in components {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => names.push_back(name.to_os_string()),
            _ => return Err(invalid("expected a path without `..`")),
        }
    }
    Ok((root, names))
}

/// Rights to open a directory with: read its attributes (to see a reparse point) and its owner (to
/// judge a link, where [`Rights::owner_optional`] allows doing without); a final one also adds files and
/// subdirectories. Listing is not asked for: a directory a user can traverse but not list is still on the path to a
/// file they can reach.
fn dir_rights(last: bool) -> FILE_ACCESS_RIGHTS {
    match last {
        true => access(&[FILE_READ_ATTRIBUTES, READ_CONTROL, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY]),
        false => access(&[FILE_READ_ATTRIBUTES, READ_CONTROL]),
    }
}

/// What a component of the walk is opened with.
#[derive(Clone, Copy)]
struct Rights {
    wanted: FILE_ACCESS_RIGHTS,
    /// `READ_CONTROL` is only for judging the folder's owner, which a walk that follows no link and creates nothing
    /// never does: a folder the caller may traverse but not read the permissions of (an ordinary user in
    /// `%SystemRoot%\Temp`) is still on its path.
    owner_optional: bool,
}

/// `name` in `root` (an absolute NT path when `root` is `None`) as a directory, opened as itself with `rights`; and
/// whether its owner can be read, which is not so when the open had to do without `READ_CONTROL`.
fn open_walked(root: Option<&File>, name: &[u16], rights: Rights) -> io::Result<(File, bool)> {
    let open = |wanted| nt_open(root, name, wanted, SHARE_ALL, FILE_OPEN, options(OPEN_AS_ITSELF));
    match open(rights.wanted) {
        Err(err) if rights.owner_optional && err.kind() == io::ErrorKind::PermissionDenied => {
            open(FILE_ACCESS_RIGHTS(rights.wanted.0 & !READ_CONTROL.0)).map(|file| (file, false))
        }
        result => result.map(|file| (file, true)),
    }
}

const OPEN_AS_ITSELF: &[NTCREATEFILE_CREATE_OPTIONS] = &[FILE_OPEN_REPARSE_POINT, FILE_OPEN_FOR_BACKUP_INTENT];

/// What the entry `name` in `dir` is, whether or not it can be opened for use.
fn classify(dir: &File, name: &[u16]) -> io::Result<Option<EntryKind>> {
    match nt_open(
        Some(dir),
        name,
        access(&[FILE_READ_ATTRIBUTES]),
        SHARE_ALL,
        FILE_OPEN,
        options(OPEN_AS_ITSELF),
    ) {
        Ok(handle) => kind_from(&handle).map(Some),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// How a directory was reached, to open it again.
enum Entry {
    /// An NT root such as `\??\C:\`.
    Root(Vec<u16>),
    /// A name in the directory above it.
    Name(Vec<u16>),
}

/// A directory the walk stands in.
struct Standing {
    file: File,
    /// Whether [`owner_of`] works on `file`.
    owner_readable: bool,
    entry: Entry,
    /// Opened with the rights a final directory needs. A directory the walk came back to through `..` was not.
    complete: bool,
}

impl Standing {
    /// The directory's owner as the rule judges it.
    fn owner(&self) -> io::Result<Owner<Sid>> {
        match self.owner_readable {
            true => owner_of(&self.file),
            false => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the owner of a folder on the path cannot be read",
            )),
        }
    }
}

/// What the walk has left to do, what it has followed, and the directories it is inside of.
struct Walk {
    steps: VecDeque<Step>,
    trail: Trail<Sid>,
    /// From the root to the directory the walk stands in, which is the last.
    stack: Vec<Standing>,
}

impl Walk {
    fn here(&self) -> &Standing {
        self.stack.last().expect("a walk always stands in a directory")
    }
}

/// The NT root `root` as a directory.
fn open_root(root: &[u16], rights: Rights, complete: bool) -> io::Result<Standing> {
    let (file, owner_readable) = open_walked(None, root, rights)?;
    if kind_from(&file)? != EntryKind::Directory {
        return Err(Refusal::NotDirectory.into_io_error());
    }
    Ok(Standing {
        file,
        owner_readable,
        entry: Entry::Root(root.to_vec()),
        complete,
    })
}

/// The reparse data of the link `link` is open on, as `FSCTL_GET_REPARSE_POINT` returns it.
fn reparse_data(link: &File) -> io::Result<Vec<u8>> {
    /// `MAXIMUM_REPARSE_DATA_BUFFER_SIZE`.
    const MAXIMUM: usize = 16 * 1024;
    let mut buffer = vec![0u8; MAXIMUM];
    let mut returned = 0u32;
    // SAFETY: the handle is open and synchronous; `buffer` is valid for the length passed and `returned`
    // is a live local.
    unsafe {
        DeviceIoControl(
            HANDLE(link.as_raw_handle()),
            FSCTL_GET_REPARSE_POINT,
            None,
            0,
            Some(buffer.as_mut_ptr().cast()),
            MAXIMUM as u32,
            Some(&mut returned),
            None,
        )
    }?;
    buffer.truncate(returned as usize);
    Ok(buffer)
}

/// Follows the link `link` (open as itself, with `READ_CONTROL`), which sits in the directory the walk
/// stands in: judges it, and puts what it points at in front of the walk's steps.
fn follow(walk: &mut Walk, link: &File) -> io::Result<()> {
    let dir_owner = walk.here().owner()?;
    walk.trail
        .follow(&dir_owner, &owner_of(link)?)
        .map_err(Refusal::into_io_error)?;
    let mut expansion = link::steps_of_reparse_data(&reparse_data(link)?).map_err(Refusal::into_io_error)?;
    expansion.append(&mut walk.steps);
    walk.steps = expansion;
    Ok(())
}

/// Opens the directory `name` in the directory the walk stands in (a missing one is created when `create`), or
/// makes progress towards it: `Ok(Some(next))` is the directory; `Ok(None)` is a followed link whose target was
/// put in front of the walk's steps.
fn descend(walk: &mut Walk, name: &OsStr, create: bool, rights: Rights, last: bool) -> io::Result<Option<Standing>> {
    let name = wide(name)?;
    loop {
        let cur = &walk.here().file;
        let open_err = match open_walked(Some(cur), &name, rights) {
            Ok((handle, owner_readable)) => {
                return match kind_from(&handle)? {
                    EntryKind::Directory => Ok(Some(Standing {
                        file: handle,
                        owner_readable,
                        entry: Entry::Name(name),
                        complete: last,
                    })),
                    EntryKind::Symlink => follow(walk, &handle).map(|()| None),
                    _ => Err(Refusal::NotDirectory.into_io_error()),
                };
            }
            Err(err) => err,
        };
        // The rights for use may be what was refused; what the entry is decides.
        match classify(cur, &name) {
            Ok(None) if create => {
                walk.trail.create_in(|| walk.here().owner())?;
                match nt_open(
                    Some(&walk.here().file),
                    &name,
                    rights.wanted,
                    SHARE_ALL,
                    FILE_CREATE,
                    options(&[FILE_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT]),
                ) {
                    Ok(handle) => {
                        // The folder is its maker's on disk. Below a user's link it must be the user's, or the
                        // next walk through the link refuses what this one made.
                        if let Some(sid) = walk.trail.led_by() {
                            give_made_folder(&walk.here().file, &name, &handle, sid)?;
                        }
                        return Ok(Some(Standing {
                            file: handle,
                            owner_readable: true,
                            entry: Entry::Name(name),
                            complete: last,
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err),
                }
            }
            Ok(None) => return Err(open_err),
            Ok(Some(EntryKind::Symlink)) => {
                let link = nt_open(
                    Some(cur),
                    &name,
                    access(&[FILE_READ_ATTRIBUTES, READ_CONTROL]),
                    SHARE_ALL,
                    FILE_OPEN,
                    options(OPEN_AS_ITSELF),
                )?;
                follow(walk, &link)?;
                return Ok(None);
            }
            Ok(Some(EntryKind::Directory)) => return Err(open_err),
            Ok(Some(EntryKind::File | EntryKind::Other)) => return Err(Refusal::NotDirectory.into_io_error()),
            Err(_) => return Err(open_err),
        }
    }
}

/// Gives the folder `name` in `parent`, which the walk just made and holds as `made`, to the principal `sid`, unless
/// it is theirs already (a user's own token makes user-owned folders). The folder is opened again by name for the
/// right to change its owner, and checked to be the same one.
fn give_made_folder(parent: &File, name: &[u16], made: &File, sid: &[u8]) -> io::Result<()> {
    if owner_of(made)? == Owner::User(sid.to_vec()) {
        return Ok(());
    }
    enable_restore_privilege()?;
    let again = nt_open(
        Some(parent),
        name,
        access(&[WRITE_OWNER, READ_CONTROL, FILE_READ_ATTRIBUTES]),
        SHARE_ALL,
        FILE_OPEN,
        options(OPEN_AS_ITSELF),
    )?;
    if file_id(&again)? != file_id(made)? {
        return Err(Refusal::Symlink.into_io_error());
    }
    set_owner(&again, sid)
}

pub(super) fn open_dir(path: &Path, create: bool, _owner: Option<(u32, u32)>, _caller: Caller) -> io::Result<File> {
    open_dir_with(path, create, FILE_ACCESS_RIGHTS(0))
}

/// [`open_dir`] with `extra` rights on the final directory.
pub(super) fn open_dir_with(path: &Path, create: bool, extra: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    walk_to(
        path,
        create,
        Rights {
            wanted: access(&[dir_rights(true), extra]),
            // An ACL the caller asked to read and rewrite is not optional.
            owner_optional: extra.0 == 0,
        },
    )
}

/// The final directory opened to look names up in, which asks no right to add to it: a folder whose ACL a machine
/// tightened is still one a reader can read from.
pub(super) fn open_dir_read(path: &Path) -> io::Result<File> {
    walk_to(path, false, lookup_rights())
}

fn lookup_rights() -> Rights {
    Rights {
        wanted: dir_rights(false),
        owner_optional: true,
    }
}

/// [`Route::of`].
pub(super) fn route_of(path: &Path) -> io::Result<Route> {
    let mut route = Route::default();
    walk(path, false, lookup_rights(), Some(&mut route))?;
    Ok(route)
}

/// Walks `path`; `last` is what its final directory is opened with.
fn walk_to(path: &Path, create: bool, last: Rights) -> io::Result<File> {
    let mut walk = walk(path, create, last, None)?;
    walk.trail.end_at(|| walk.here().owner())?;
    let end = walk.stack.pop().expect("a walk always stands in a directory");
    match end.complete {
        true => Ok(end.file),
        false => reopen_complete(&walk, end, last.wanted),
    }
}

/// The walk of `path`, ended at its last folder, or, with a `route` to note, at the last one that is there: what is
/// missing is then counted and is no error.
fn walk(path: &Path, create: bool, last: Rights, mut route: Option<&mut Route>) -> io::Result<Walk> {
    let rights_for = |is_last| match is_last {
        true => last,
        false => lookup_rights(),
    };
    let (root, names) = split(path)?;
    let mut walk = Walk {
        steps: names.into_iter().map(Step::Name).collect(),
        trail: Trail::new(MAX_LINKS),
        stack: Vec::new(),
    };
    let first = open_root(&root, rights_for(walk.steps.is_empty()), walk.steps.is_empty())?;
    walk.stack.push(first);
    while let Some(step) = walk.steps.pop_front() {
        if let Some(missing) = route.as_mut().map(|route| &mut route.missing).filter(|n| **n > 0) {
            match step {
                Step::Parent => return Err(super::left_a_missing_folder()),
                Step::Name(_) => *missing += 1,
                Step::Root(_) => unreachable!("only a link leads back to a root, and none is below a missing folder"),
            }
            continue;
        }
        let last = walk.steps.is_empty();
        match step {
            Step::Root(root) => walk.stack = vec![open_root(&root, rights_for(last), last)?],
            Step::Parent => {
                if walk.stack.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a link leads above its root",
                    ));
                }
                walk.stack.pop();
            }
            Step::Name(name) => {
                let next = descend(&mut walk, &name, create, rights_for(last), last);
                match (next, route.as_mut()) {
                    (Ok(Some(next)), _) => walk.stack.push(next),
                    (Ok(None), _) => {}
                    (Err(e), Some(route)) if e.kind() == io::ErrorKind::NotFound => route.missing = 1,
                    (Err(e), _) => return Err(e),
                }
            }
        }
        if let Some(route) = route.as_mut() {
            route.through.push(super::FileId(file_id(&walk.here().file)?));
        }
    }
    Ok(walk)
}

/// `end`, which the walk came back to through `..` and so holds for lookup only, opened again with `rights`: from
/// the directory above it by the name it was entered by, and checked to be the same directory.
fn reopen_complete(walk: &Walk, end: Standing, rights: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    let again = match &end.entry {
        Entry::Root(root) => nt_open(None, root, rights, SHARE_ALL, FILE_OPEN, options(OPEN_AS_ITSELF))?,
        Entry::Name(name) => nt_open(
            Some(&walk.here().file),
            name,
            rights,
            SHARE_ALL,
            FILE_OPEN,
            options(OPEN_AS_ITSELF),
        )?,
    };
    if file_id(&again)? != file_id(&end.file)? || kind_from(&again)? != EntryKind::Directory {
        return Err(Refusal::Symlink.into_io_error());
    }
    Ok(again)
}

// Operations relative to a directory ----------------------------------------------------------------------------------

pub(super) fn open_file(dir: &File, name: &OsStr, how: OpenFile) -> io::Result<File> {
    open_file_with(dir, name, how, None)
}

/// The rights an open that takes its caller's rights uses when the caller names none.
const DEFAULT_RIGHTS: u32 = FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0;

/// What [`open_file_with`] asks of the system for one [`OpenFile`].
struct Opening {
    /// The rights the variant opens with unless [`OpenFile::takes_caller_rights`] lets the caller name them.
    own_rights: u32,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    flags: NTCREATEFILE_CREATE_OPTIONS,
}

/// [`open_file`] with `caller_rights`: `None` is the variant's own rights. A variant that does not take the caller's
/// rights panics when given some, rather than opening with something the caller did not ask for.
fn open_file_with(dir: &File, name: &OsStr, how: OpenFile, caller_rights: Option<u32>) -> io::Result<File> {
    let own_file = [
        FILE_NON_DIRECTORY_FILE,
        FILE_OPEN_FOR_BACKUP_INTENT,
        FILE_OPEN_REPARSE_POINT,
    ];
    // `FILE_APPEND_DATA` without `FILE_WRITE_DATA`: every write lands at the end.
    let append = FILE_APPEND_DATA.0 | FILE_READ_ATTRIBUTES.0;
    let opening = match how {
        OpenFile::CreateNew { .. } => Opening {
            own_rights: DEFAULT_RIGHTS,
            share: SHARE_NO_DELETE,
            disposition: FILE_CREATE,
            flags: options(&own_file),
        },
        OpenFile::Existing => Opening {
            own_rights: DEFAULT_RIGHTS,
            share: SHARE_NO_DELETE,
            disposition: FILE_OPEN,
            flags: options(OPEN_AS_ITSELF),
        },
        OpenFile::Read => Opening {
            own_rights: FILE_GENERIC_READ.0,
            share: SHARE_ALL,
            disposition: FILE_OPEN,
            flags: options(&own_file),
        },
        OpenFile::Execute => Opening {
            own_rights: FILE_EXECUTE.0 | FILE_READ_ATTRIBUTES.0,
            share: SHARE_ALL,
            disposition: FILE_OPEN,
            flags: options(&own_file),
        },
        OpenFile::Append => Opening {
            own_rights: append,
            share: SHARE_ALL,
            disposition: FILE_OPEN,
            flags: options(&own_file),
        },
        OpenFile::CreateAppend { .. } => Opening {
            own_rights: append,
            share: SHARE_ALL,
            disposition: FILE_CREATE,
            flags: options(&own_file),
        },
    };
    let rights = match (how.takes_caller_rights(), caller_rights) {
        (true, given) => given.unwrap_or(opening.own_rights),
        (false, None) => opening.own_rights,
        (false, Some(given)) => panic!("{how:?} fixes its own rights, and was given {given:#x}"),
    };
    let file = nt_open(
        Some(dir),
        &wide(name)?,
        FILE_ACCESS_RIGHTS(rights),
        opening.share,
        opening.disposition,
        opening.flags,
    )
    .map_err(|err| match how.gone_is_not_found() {
        true => status::open_error(err),
        false => err,
    })?;
    if let Some(refusal) = how.refusal_of(|| kind_from(&file))? {
        return Err(refusal.into_io_error());
    }
    Ok(file)
}

/// Refuses `file`, a file `reader` reads from `dir`, where [`super::trail::may_read`] does.
pub(super) fn vouch_for(dir: &File, file: &File, reader: &Caller) -> io::Result<()> {
    let links = u64::from(info(file)?.nNumberOfLinks);
    super::trail::may_read(&owner_of(file)?, links, &reader.0, || owner_of(dir))
}

/// Whether a file found at a log's name is one a privileged writer may append to: one with no other name, as the
/// system makes it. Windows has no unix ids to compare, and a second name is what a hard link a user planted adds.
pub(super) fn is_own_file(file: &File, _owner: Option<(u32, u32)>) -> io::Result<bool> {
    Ok(info(file)?.nNumberOfLinks == 1)
}

/// A new file for [`super::Dir::write_atomic`]: opened for `DELETE`, which renaming it needs, and
/// `WRITE_DAC`, for the ACL its `protect` step sets (the creator is always allowed it).
pub(super) fn create_temp(dir: &File, name: &OsStr) -> io::Result<File> {
    open_file_with(
        dir,
        name,
        OpenFile::CreateNew { mode: 0o600 },
        Some(DEFAULT_RIGHTS | DELETE.0 | WRITE_DAC.0),
    )
}

/// The file at `name` and how many names it has, or `None` if there is nothing.
pub(super) fn id_and_links_of(dir: &File, name: &OsStr) -> io::Result<Option<(FileId, u64)>> {
    match nt_open(
        Some(dir),
        &wide(name)?,
        access(&[FILE_READ_ATTRIBUTES]),
        SHARE_ALL,
        FILE_OPEN,
        options(OPEN_AS_ITSELF),
    ) {
        Ok(handle) => {
            let info = info(&handle)?;
            Ok(Some((id_in(&info), u64::from(info.nNumberOfLinks))))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// No unix ids; see [`secure_dir`].
pub(super) fn ids_of(_dir: &File, _name: &OsStr) -> io::Result<Option<(u32, u32)>> {
    Ok(None)
}

/// `dir` opened again with `rights`: an open of the empty name relative to a handle opens the same file.
fn reopen(dir: &File, rights: FILE_ACCESS_RIGHTS) -> io::Result<File> {
    nt_open(
        Some(dir),
        &[],
        rights,
        SHARE_ALL,
        FILE_OPEN,
        options(&[FILE_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT]),
    )
}

/// `dir` opened again for use and with [`ACL_RIGHTS`].
pub(super) fn reopen_for_acl(dir: &File) -> io::Result<File> {
    reopen(dir, access(&[dir_rights(true), ACL_RIGHTS]))
}

/// [`super::Dir::set_security`].
pub(super) fn set_dir_security(dir: &File, security: &str) -> io::Result<()> {
    Descriptor::parse(security)?.set_on(dir, |rights| reopen(dir, rights))
}

/// [`super::Dir::lets_this_process_add`]. Without `FILE_OPEN_FOR_BACKUP_INTENT`, which the privileges need.
pub(super) fn lets_this_process_add(dir: &File) -> io::Result<bool> {
    match nt_open(
        Some(dir),
        &[],
        dir_rights(true),
        SHARE_ALL,
        FILE_OPEN,
        options(&[FILE_DIRECTORY_FILE]),
    ) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(false),
        Err(err) => Err(err),
    }
}

/// [`super::Dir::create_dir`].
pub(super) fn create_dir(dir: &File, name: &OsStr, security: &str) -> io::Result<File> {
    nt_open_with(
        Some(dir),
        &wide(name)?,
        dir_rights(true),
        SHARE_ALL,
        FILE_CREATE,
        options(&[FILE_DIRECTORY_FILE, FILE_OPEN_FOR_BACKUP_INTENT]),
        Some(&Descriptor::parse(security)?),
    )
}

/// [`super::Dir::take_file`].
pub(super) fn take_file(dir: &File, name: &OsStr, security: &str) -> io::Result<()> {
    let security = Descriptor::parse(security)?;
    let file = nt_open(
        Some(dir),
        &wide(name)?,
        access(&[FILE_READ_ATTRIBUTES, READ_CONTROL]),
        SHARE_ALL,
        FILE_OPEN,
        options(OPEN_AS_ITSELF),
    )?;
    match kind_from(&file)? {
        EntryKind::File => {}
        EntryKind::Symlink => return Err(Refusal::Symlink.into_io_error()),
        EntryKind::Directory | EntryKind::Other => return Err(Refusal::NotRegular.into_io_error()),
    }
    if info(&file)?.nNumberOfLinks > 1 {
        return Err(Refusal::SecondName.into_io_error());
    }
    // The empty name relative to a handle is the same file.
    security.set_on(&file, |rights| {
        nt_open(Some(&file), &[], rights, SHARE_ALL, FILE_OPEN, options(OPEN_AS_ITSELF))
    })
}

/// Every name in `dir`, listed through a handle opened again from it with `FILE_LIST_DIRECTORY`.
pub(super) fn names(dir: &File) -> io::Result<Vec<OsString>> {
    let listing = reopen(dir, FILE_LIST_DIRECTORY)?;
    names_listed_by(|buffer| {
        // SAFETY: `listing` is an open directory with the list right, synchronous; `buffer` is writable for its size.
        unsafe {
            GetFileInformationByHandleEx(
                HANDLE(listing.as_raw_handle()),
                FileFullDirectoryInfo,
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer) as u32,
            )
        }
    })
}

/// The names `query` lists: each call that succeeds has filled the buffer with a chain of the next `FILE_FULL_DIR_INFO`
/// entries of one listing.
fn names_listed_by(mut query: impl FnMut(&mut [u64]) -> windows::core::Result<()>) -> io::Result<Vec<OsString>> {
    // `u64`s keep the entries, whose fields are at most 8-byte aligned, aligned.
    let mut buffer = vec![0u64; 8 * 1024];
    let mut names = Vec::new();
    let mut first = true;
    loop {
        match query(&mut buffer) {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_NO_MORE_FILES.to_hresult() => return Ok(names),
            // A folder with no entries at all, not even `.` and `..` (a volume root): the first query finds no file.
            Err(err) if first && err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(names),
            Err(err) => return Err(err.into()),
        }
        first = false;
        let mut offset = 0usize;
        loop {
            // SAFETY: the call wrote a chain of entries from the start of `buffer`; `offset` is the start of one of
            // them, which holds its `FileNameLength` bytes of name after the fixed fields.
            let (name, next) = unsafe {
                let entry = buffer.as_ptr().cast::<u8>().add(offset).cast::<FILE_FULL_DIR_INFO>();
                let units = (*entry).FileNameLength as usize / size_of::<u16>();
                let name = std::slice::from_raw_parts((&raw const (*entry).FileName).cast::<u16>(), units);
                (OsString::from_wide(name), (*entry).NextEntryOffset as usize)
            };
            if name != "." && name != ".." {
                names.push(name);
            }
            if next == 0 {
                break;
            }
            offset += next;
        }
    }
}

/// The directory `name` in `dir`, opened as [`open_dir_read`] does. An error for anything else at the name.
pub(super) fn open_child(dir: &File, name: &OsStr) -> io::Result<File> {
    let (child, _) = open_walked(Some(dir), &wide(name)?, lookup_rights())?;
    match kind_from(&child)? {
        EntryKind::Directory => Ok(child),
        EntryKind::Symlink | EntryKind::File | EntryKind::Other => Err(Refusal::NotDirectory.into_io_error()),
    }
}

pub(super) fn kind_of(dir: &File, name: &OsStr) -> io::Result<Option<EntryKind>> {
    classify(dir, &wide(name)?)
}

pub(super) fn file_id(file: &File) -> io::Result<FileId> {
    Ok(id_in(&info(file)?))
}

fn id_in(info: &BY_HANDLE_FILE_INFORMATION) -> FileId {
    (
        u64::from(info.dwVolumeSerialNumber),
        u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow),
    )
}

pub(super) fn unlink(dir: &File, name: &OsStr) -> io::Result<()> {
    let handle = open_for_delete(dir, name)?;
    // `unlinkat` without `AT_REMOVEDIR` does not remove a directory, and this must not either (a symlink to one is
    // a link and goes, as `DeleteFile` has it).
    if kind_from(&handle)? == EntryKind::Directory {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    // With POSIX semantics the name goes at once, even while a reader that shares delete has the file open; a
    // volume without them (the three codes `posix_rename_unsupported` reads) gets the delete that waits for the
    // last handle.
    posix_or_legacy(|| set_disposition(&handle, true), || set_disposition(&handle, false))
}

/// The entry `name` as itself, open for `DELETE`, which unlinking and renaming it need (and for its attributes, to
/// tell what it is).
fn open_for_delete(dir: &File, name: &OsStr) -> io::Result<File> {
    nt_open(
        Some(dir),
        &wide(name)?,
        access(&[DELETE, FILE_READ_ATTRIBUTES]),
        SHARE_ALL,
        FILE_OPEN,
        options(OPEN_AS_ITSELF),
    )
}

/// `FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE` (as
/// `std::fs::remove_file`), or with `posix` false the plain `DeleteFile` that waits for the last handle.
fn set_disposition(handle: &File, posix: bool) -> io::Result<()> {
    let mut status_block = IO_STATUS_BLOCK::default();
    let status = match posix {
        // SAFETY: the handle is open with `DELETE`; the info is a live local of the size passed.
        true => unsafe {
            let info = FILE_DISPOSITION_INFORMATION_EX {
                Flags: FILE_DISPOSITION_INFORMATION_EX_FLAGS(
                    FILE_DISPOSITION_DELETE.0
                        | FILE_DISPOSITION_POSIX_SEMANTICS.0
                        | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE.0,
                ),
            };
            NtSetInformationFile(
                HANDLE(handle.as_raw_handle()),
                &mut status_block,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFORMATION_EX>() as u32,
                FileDispositionInformationEx,
            )
        },
        // SAFETY: as above.
        false => unsafe {
            let info = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
            NtSetInformationFile(
                HANDLE(handle.as_raw_handle()),
                &mut status_block,
                (&raw const info).cast(),
                size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
                FileDispositionInformation,
            )
        },
    };
    nt(status)
}

/// `FILE_RENAME_REPLACE_IF_EXISTS`, and with `FILE_RENAME_POSIX_SEMANTICS`: the target is replaced
/// even while another handle has it open (that handle keeps the old file, which then has no links).
/// The second needs Windows 10 version 1607 and a volume that supports it (NTFS does).
const REPLACE: u32 = 0x1;
const REPLACE_POSIX: u32 = 0x1 | 0x2;
/// Neither: the target must not exist.
const NO_REPLACE: u32 = 0;

/// Renames `temp`, the open file named `_from`, to `to` in `dir`, replacing `to`. The rename is by
/// the handle, so it moves that file whatever its name has become. With POSIX semantics where the
/// volume has them; a volume that rejects them (`ERROR_INVALID_PARAMETER` measured on a 9P volume,
/// `ERROR_NOT_SUPPORTED`, `ERROR_INVALID_FUNCTION`) gets the plain replace, which fails while another
/// handle has the target open.
pub(super) fn rename(dir: &File, temp: &File, _from: &OsStr, to: &OsStr) -> io::Result<()> {
    let to = wide(to)?;
    posix_or_legacy(
        || set_name(dir, temp, &to, FileRenameInformationEx, REPLACE_POSIX),
        || set_name(dir, temp, &to, FileRenameInformation, REPLACE),
    )
}

/// `posix`, or `legacy` when `posix` answers that the volume does not support it. Any other error is returned.
fn posix_or_legacy(posix: impl FnOnce() -> io::Result<()>, legacy: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    match posix() {
        Err(err) if posix_rename_unsupported(&err) => legacy(),
        result => result,
    }
}

/// [`rename`] for a file known by its name, which is opened as itself (a symlink is renamed, not what it points at).
pub(super) fn rename_by_name(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    rename(dir, &open_for_delete(dir, from)?, from, to)
}

/// `from` to `to` in `dir`, failing with `AlreadyExists` instead of replacing `to`.
pub(super) fn rename_noreplace(dir: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    set_name(
        dir,
        &open_for_delete(dir, from)?,
        &wide(to)?,
        FileRenameInformation,
        NO_REPLACE,
    )
}

/// A second name `new` in `dir` for the file `existing`, failing with `AlreadyExists` if `new` is taken. Needs a
/// volume with hard links (NTFS does).
pub(super) fn link(dir: &File, existing: &OsStr, new: &OsStr) -> io::Result<()> {
    let source = nt_open(
        Some(dir),
        &wide(existing)?,
        access(&[FILE_WRITE_ATTRIBUTES]),
        SHARE_ALL,
        FILE_OPEN,
        options(OPEN_AS_ITSELF),
    )?;
    set_name(dir, &source, &wide(new)?, FileLinkInformation, NO_REPLACE)
}

fn posix_rename_unsupported(err: &io::Error) -> bool {
    let Some(code) = crate::error::raw_os_error(err) else {
        return false;
    };
    [ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, ERROR_INVALID_FUNCTION]
        .iter()
        .any(|unsupported| unsupported.0 as i32 == code)
}

/// Sets the name of `file` to `to` in `dir`, with `flags` and the `class` of information that takes them:
/// `FILE_RENAME_INFORMATION` and `FILE_LINK_INFORMATION` have one layout, which is why one buffer serves both.
fn set_name(dir: &File, file: &File, to: &[u16], class: FILE_INFORMATION_CLASS, flags: u32) -> io::Result<()> {
    const _: () = assert!(
        std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName)
            == std::mem::offset_of!(FILE_LINK_INFORMATION, FileName)
            && size_of::<FILE_RENAME_INFORMATION>() == size_of::<FILE_LINK_INFORMATION>()
    );
    let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let name_bytes = to.len() * 2;
    // At least the whole struct, whose `FileName[1]` a one-character name does not reach.
    let size = (header + name_bytes).max(size_of::<FILE_RENAME_INFORMATION>());
    // `u64` units: aligned for the handle inside, and zeroed.
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `buffer` is zeroed, 8-aligned and at least `size` bytes; the name is copied to where
    // `FileName` starts, inside it.
    unsafe {
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = HANDLE(dir.as_raw_handle());
        (*info).FileNameLength = name_bytes as u32;
        std::ptr::copy_nonoverlapping(
            to.as_ptr(),
            buffer.as_mut_ptr().cast::<u8>().add(header).cast::<u16>(),
            to.len(),
        );
    }
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open with the right the class needs; the buffer holds the information of `size` bytes
    // whose root directory is open for the call.
    let status = unsafe {
        NtSetInformationFile(
            HANDLE(file.as_raw_handle()),
            &mut status_block,
            buffer.as_ptr().cast(),
            size as u32,
            class,
        )
    };
    nt(status)
}

/// No unix ids; see [`secure_dir`].
pub(super) fn give_file(_file: &File, _owner: Option<(u32, u32)>) {}

/// No unix ids or modes: the access control of a Windows file is its ACL, set through [`super::Dir::file`].
pub(super) fn secure_dir(_dir: &File, _owner: Option<(u32, u32)>, _mode: Option<u32>) -> io::Result<()> {
    Ok(())
}

/// No unix ids or modes; see [`secure_dir`].
pub(super) fn seal(_file: &File, _owner: Option<(u32, u32)>) -> io::Result<()> {
    Ok(())
}

/// The right to read and rewrite the directory's ACL; opening for use does not ask for it.
pub(super) const ACL_RIGHTS: FILE_ACCESS_RIGHTS = FILE_ACCESS_RIGHTS(WRITE_DAC.0 | READ_CONTROL.0);

#[cfg(test)]
#[path = "windows_tests.rs"]
mod windows_tests;
