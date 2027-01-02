//! Who may start the bridge service: beside those that Windows lets, the accounts that the bridge admits to its socket
//! ([`admitted_sids`]).
//!
//! Each gets an entry of its own in the service's access list, which allows the start and nothing else. An account with
//! exactly such an entry that is not admitted loses it, whoever gave it the entry; every other entry stays as it is.

use std::io;

use tracing::info;
use windows::core::HSTRING;
use windows::Win32::Foundation::{HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSidToSidW, SE_OBJECT_TYPE, SE_SERVICE};
use windows::Win32::Security::{
    AddAccessAllowedAce, AddAce, GetAce, GetLengthSid, InitializeAcl, ACCESS_ALLOWED_ACE, ACE_HEADER, ACE_REVISION,
    ACL, PSID,
};
use windows::Win32::System::Services::SERVICE_START;
use windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::process_access::{change_dacl, LocalMemory};
use super::{open_error_is_absent, scm_failure, SERVICE_NAME};
use crate::group::sid_to_string;
use crate::ipc::{admitted_sids, with_members_or_group_alone, GroupAccounts};
use crate::service_scm::call_error::ScmCall;

/// The rights to read and write a service's access list.
pub(super) const ACCESS_LIST_RIGHTS: ServiceAccess = ServiceAccess::READ_CONTROL.union(ServiceAccess::WRITE_DAC);

/// Lets the members of the `hole` group start the service, as the account database holds them now. Leaves every other
/// entry as it is. Without a service there is nothing to do.
///
/// If the members cannot be read, those who have an entry keep it, the group's own is made sure of, and the error is
/// returned.
///
/// Every caller runs it after the change of the group that it is for.
pub fn let_the_group_start_the_service() -> io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_failure(ScmCall::OpenScManager, e))?;
    match manager.open_service(SERVICE_NAME, ACCESS_LIST_RIGHTS) {
        Ok(service) => let_the_group_start(&service),
        Err(e) if open_error_is_absent(&e) => Ok(()),
        Err(e) => Err(scm_failure(ScmCall::OpenService, e)),
    }
}

/// [`let_the_group_start_the_service`] through a handle with [`ACCESS_LIST_RIGHTS`].
///
/// Several processes can do this at once, and one that read the group earlier can write later. So each that has written
/// reads the group again, and goes round if it has changed: the last to write has written the group as it is.
pub(super) fn let_the_group_start(service: &Service) -> io::Result<()> {
    let object = HANDLE(service.raw_handle().cast());
    let_start(object, SE_SERVICE, GroupAccounts::read)
}

/// [`let_the_group_start`] for the group that `read` reads, in the access list of `object`.
fn let_start(
    object: HANDLE,
    kind: SE_OBJECT_TYPE,
    mut read: impl FnMut() -> io::Result<Option<GroupAccounts>>,
) -> io::Result<()> {
    let mut accounts = read()?;
    loop {
        let written = match &accounts {
            // A member who has not signed in since joining can start the service by their own entry alone.
            Some(group) if group.members_unread.is_some() => {
                set_starters(object, kind, Starters::AtLeast(&group.group_sid))?
            }
            Some(group) => with_members_or_group_alone(&group.member_sids, |members| {
                let admitted = admitted_sids(&group.group_sid, members);
                set_starters(object, kind, Starters::Exactly(&admitted))
            })?,
            None => set_starters(object, kind, Starters::Exactly(&[]))?,
        };
        if !written {
            break;
        }
        info!("set who may start the service from the hole group");
        let now = read()?;
        let is_same = names(&now) == names(&accounts);
        accounts = now;
        if is_same {
            break;
        }
    }
    accounts.and_then(|group| group.members_unread).map_or(Ok(()), Err)
}

/// Who is to have an entry that allows the start alone.
#[derive(Debug, Clone, Copy)]
enum Starters<'a> {
    /// These, and no other account.
    Exactly(&'a [&'a str]),
    /// This one. The entries of others stay as they are.
    AtLeast(&'a str),
}

/// What an access list is made from: the group, and its members if they could be read.
fn names(accounts: &Option<GroupAccounts>) -> Option<(&str, Option<&[String]>)> {
    accounts.as_ref().map(|group| {
        let members = match group.members_unread {
            Some(_) => None,
            None => Some(group.member_sids.as_slice()),
        };
        (group.group_sid.as_str(), members)
    })
}

/// Gives the `starters` their entries in the access list of `object`. Returns whether it wrote the list, which it does only
/// to change it.
fn set_starters(object: HANDLE, kind: SE_OBJECT_TYPE, starters: Starters<'_>) -> io::Result<bool> {
    change_dacl(object, kind, |old| {
        // SAFETY: `change_dacl` hands over a valid list that outlives this closure.
        let entries = unsafe { entries(old) }?;
        let mut present: Vec<&str> = entries.iter().filter_map(|entry| entry.starter.as_deref()).collect();
        let wanted = match starters {
            Starters::Exactly(starters) => {
                let mut sorted = starters.to_vec();
                sorted.sort_unstable();
                sorted.dedup();
                present.sort_unstable();
                if present == sorted {
                    return Ok(None);
                }
                starters.to_vec()
            }
            Starters::AtLeast(starter) => {
                if present.contains(&starter) {
                    return Ok(None);
                }
                present.push(starter);
                present
            }
        };
        let list = List::of(&entries, &wanted)?;
        let pointer = list.0.as_ptr().cast();
        Ok(Some((list, pointer)))
    })
}

/// An entry of an access list.
struct Entry {
    /// It and its length in bytes.
    at: (*const ACE_HEADER, u32),
    /// The account, if the entry allows it the start and says nothing else.
    starter: Option<String>,
}

/// The entries of `list`, which point into it.
///
/// # Safety
/// `list` is a valid access list.
unsafe fn entries(list: *const ACL) -> io::Result<Vec<Entry>> {
    // SAFETY: valid by the caller's contract.
    let count = unsafe { (*list).AceCount };
    (0..u32::from(count))
        .map(|index| {
            let mut ace = std::ptr::null_mut();
            // SAFETY: `list` is valid and has an entry at `index`.
            unsafe { GetAce(list, index, &mut ace) }?;
            // SAFETY: every kind of entry starts with the header.
            let header = unsafe { *ace.cast::<ACE_HEADER>() };
            let mut starter = None;
            if u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE && header.AceFlags == 0 {
                let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                // SAFETY: an entry of this kind holds a mask and, from `SidStart` on, a valid SID.
                let (mask, sid) = unsafe {
                    (
                        (*allowed).Mask,
                        PSID((&raw const (*allowed).SidStart).cast_mut().cast()),
                    )
                };
                if mask == SERVICE_START {
                    // SAFETY: as above.
                    starter = Some(unsafe { sid_to_string(sid) }?);
                }
            }
            Ok(Entry {
                at: (ace.cast(), u32::from(header.AceSize)),
                starter,
            })
        })
        .collect()
}

/// An access list, in `u32`s for its alignment.
struct List(Vec<u32>);

impl List {
    /// Of the `entries` that are not for a starter, in their order, and then one for each of `starters`.
    fn of(entries: &[Entry], starters: &[&str]) -> io::Result<List> {
        let kept: Vec<_> = entries.iter().filter(|entry| entry.starter.is_none()).collect();
        let starters = starters
            .iter()
            .map(|sid| Sid::parse(sid))
            .collect::<io::Result<Vec<_>>>()?;
        let of_a_starter = |sid: &Sid| size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid.len();
        let size = size_of::<ACL>()
            + kept.iter().map(|entry| entry.at.1 as usize).sum::<usize>()
            + starters.iter().map(of_a_starter).sum::<usize>();
        // The length a list gives of itself.
        let size = u16::try_from(size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("an access list of {size} bytes is longer than Windows allows"),
            )
        })?;

        let mut list = List(vec![0; usize::from(size).div_ceil(size_of::<u32>())]);
        let acl: *mut ACL = list.0.as_mut_ptr().cast();
        // An entry with an object type needs the later revision, and no service's access list has one.
        let revision = ACE_REVISION(2);
        // SAFETY: `acl` has `size` bytes, which are enough for every entry added below; each entry and SID is valid for
        // its length.
        unsafe {
            InitializeAcl(acl, u32::from(size), revision)?;
            for entry in kept {
                let (at, len) = entry.at;
                AddAce(acl, revision, u32::MAX, at.cast(), len)?;
            }
            for sid in &starters {
                AddAccessAllowedAce(acl, revision, SERVICE_START, sid.as_psid())?;
            }
        }
        Ok(list)
    }
}

/// A SID that Windows has parsed.
struct Sid(LocalMemory);

impl Sid {
    fn parse(text: &str) -> io::Result<Sid> {
        let mut sid = PSID::default();
        // SAFETY: the text outlives the call; `sid` receives an allocation that `LocalMemory` frees.
        unsafe { ConvertStringSidToSidW(&HSTRING::from(text), &mut sid) }?;
        Ok(Sid(LocalMemory(HLOCAL(sid.0))))
    }

    fn as_psid(&self) -> PSID {
        PSID(self.0 .0 .0)
    }

    fn len(&self) -> usize {
        // SAFETY: valid for as long as this is.
        unsafe { GetLengthSid(self.as_psid()) as usize }
    }
}

#[cfg(test)]
#[path = "service_access_tests.rs"]
mod service_access_tests;
