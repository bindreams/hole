//! Who owns a file or folder and what its access list lets each account do.

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{
    GetAce, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_EXECUTE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_READ_EA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, READ_CONTROL, SYNCHRONIZE,
};
use windows::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
};

use crate::group::sid_to_string;

/// `S-1-1-0`.
const EVERYONE: &str = "S-1-1-0";

/// What an entry allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rights {
    /// Nothing that changes the file, or the folder and what is in it.
    Read,
    /// To add files and folders to a folder, but not to change, rename or delete what is in it.
    Add,
    Change,
    /// Every right there is.
    Full,
}

impl Rights {
    /// The rights of an entry with this mask. `files_inherit`: files made in the folder get the entry too, where the
    /// right to add a file is the right to write it. `None` for an entry that allows nothing.
    pub(super) fn of(mask: u32, files_inherit: bool) -> Option<Rights> {
        const GENERIC_READ_OR_EXECUTE: u32 = 0x8000_0000 | 0x2000_0000;
        const GENERIC_ALL: u32 = 0x1000_0000;
        const READ: u32 = FILE_READ_DATA.0
            | FILE_READ_EA.0
            | FILE_EXECUTE.0
            | FILE_READ_ATTRIBUTES.0
            | READ_CONTROL.0
            | SYNCHRONIZE.0
            | GENERIC_READ_OR_EXECUTE;
        const ADD: u32 = READ | FILE_ADD_FILE.0 | FILE_ADD_SUBDIRECTORY.0 | FILE_WRITE_EA.0 | FILE_WRITE_ATTRIBUTES.0;
        if mask == 0 {
            None
        } else if mask & GENERIC_ALL != 0 || mask & FILE_ALL_ACCESS.0 == FILE_ALL_ACCESS.0 {
            Some(Rights::Full)
        } else if mask & !READ == 0 {
            Some(Rights::Read)
        } else if mask & !ADD == 0 && !files_inherit {
            Some(Rights::Add)
        } else {
            Some(Rights::Change)
        }
    }

    /// As Windows' own permission dialog has it.
    fn text(self) -> &'static str {
        match self {
            Rights::Read => "read",
            Rights::Add => "adding files",
            Rights::Change => "change",
            Rights::Full => "full control",
        }
    }
}

/// An entry that allows something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) sid: String,
    pub(super) rights: Rights,
    /// It says nothing about the folder itself, only about what is made in it.
    pub(super) only_inherited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Access {
    pub(super) owner: String,
    /// The entries that allow something.
    pub(super) entries: Vec<Entry>,
    /// The accounts that an entry denies something in the file or folder itself. That takes away from what the others
    /// give, so it lets no one in.
    pub(super) denied: Vec<String>,
}

impl Access {
    /// Reads the owner and the list of `file`, which is open with `READ_CONTROL`.
    pub(super) fn of(file: &File) -> io::Result<Access> {
        let mut owner = PSID::default();
        let mut list: *mut ACL = std::ptr::null_mut();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the handle is open for the call and every out-pointer is a live local.
        let status = unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut list),
                None,
                Some(&mut descriptor),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status.0 as i32));
        }
        // SAFETY: the call succeeded: `owner` and `list` are null or point into `descriptor`, which is freed below.
        let access = unsafe { read(owner, list) };
        // SAFETY: allocated by the call for the caller to free, and nothing points into it any more.
        unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
        access
    }

    /// Who owns it and what each account may do, by the names `look_up` gives to the SIDs. An account whose name cannot
    /// be looked up is told by its SID.
    pub(super) fn describe(&self, look_up: impl Fn(&str) -> io::Result<String>) -> String {
        let name_of = |sid: &str| look_up(sid).unwrap_or_else(|_| sid.to_owned());
        let mut parts = vec![format!("owned by {}", name_of(&self.owner))];
        for (only_inherited, suffix) in [(false, ""), (true, " in new files")] {
            for rights in [Rights::Full, Rights::Change, Rights::Add, Rights::Read] {
                let mut names: Vec<String> = Vec::new();
                for entry in &self.entries {
                    // What an account has on the folder itself is not said again for new files.
                    let said = only_inherited
                        && self
                            .entries
                            .iter()
                            .any(|other| other.sid == entry.sid && !other.only_inherited && other.rights >= rights);
                    if entry.rights == rights && entry.only_inherited == only_inherited && !said {
                        let name = name_of(&entry.sid);
                        if !names.contains(&name) {
                            names.push(name);
                        }
                    }
                }
                if !names.is_empty() {
                    parts.push(format!("{}{suffix} for {}", rights.text(), names.join(" and ")));
                }
            }
        }
        if !self.denied.is_empty() {
            let names: Vec<String> = self.denied.iter().map(|sid| name_of(sid)).collect();
            parts.push(format!("some access denied to {}", names.join(" and ")));
        }
        parts.join(", ")
    }
}

/// # Safety
/// `owner` and `list` are each null or point at a valid SID and access list that stay alive for the call.
unsafe fn read(owner: PSID, list: *const ACL) -> io::Result<Access> {
    if owner.0.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "it has no owner"));
    }
    // SAFETY: not null, so valid by the caller's promise.
    let owner = unsafe { sid_to_string(owner) }?;
    if list.is_null() {
        // No list at all lets everyone in; an empty one lets no one in.
        let entries = vec![Entry {
            sid: EVERYONE.to_owned(),
            rights: Rights::Full,
            only_inherited: false,
        }];
        return Ok(Access {
            owner,
            entries,
            denied: Vec::new(),
        });
    }
    let (mut entries, mut denied) = (Vec::new(), Vec::new());
    // SAFETY: `list` is a valid list by the caller's promise.
    for index in 0..u32::from(unsafe { (*list).AceCount }) {
        let mut entry = std::ptr::null_mut();
        // SAFETY: `list` is valid and has an entry at `index`.
        unsafe { GetAce(list, index, &mut entry) }?;
        let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: every kind of entry starts with the header.
        let header = unsafe { (*entry).Header };
        let denies = match u32::from(header.AceType) {
            // A condition on a callback entry narrows whom it is for, and is not read.
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => false,
            ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_CALLBACK_ACE_TYPE => true,
            kind => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("its access list has an entry of type {kind}, which Hole does not read"),
                ));
            }
        };
        // SAFETY: an entry of any of these kinds holds a mask and, from `SidStart` on, a valid SID.
        let (mask, sid) = unsafe {
            let sid = PSID((&raw const (*entry).SidStart).cast_mut().cast());
            ((*entry).Mask, sid_to_string(sid)?)
        };
        let only_inherited = u32::from(header.AceFlags) & INHERIT_ONLY_ACE.0 != 0;
        if denies {
            if !only_inherited && !denied.contains(&sid) {
                denied.push(sid);
            }
            continue;
        }
        let files_inherit = u32::from(header.AceFlags) & OBJECT_INHERIT_ACE.0 != 0;
        if let Some(rights) = Rights::of(mask, files_inherit) {
            entries.push(Entry {
                sid,
                rights,
                only_inherited,
            });
        }
    }
    Ok(Access { owner, entries, denied })
}

#[cfg(test)]
#[path = "access_tests.rs"]
pub(super) mod access_tests;
