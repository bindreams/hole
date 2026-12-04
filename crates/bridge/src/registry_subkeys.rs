//! Every subkey name of a registry key as of one moment, or a warning that the list is cut short.
//!
//! `RegEnumKeyExW` addresses subkeys by index, so a subkey deleted mid-pass
//! shifts its successors down and carries one past the reader. [`subkey_names`]
//! therefore keeps only a pass that the next one equals, with no subkey gained
//! while both ran. The watch on the key reports a gain. It does not report
//! every loss: Windows signals no watch of `HKEY_USERS` when a hive is
//! unloaded. With no gain, a pass that a loss carried past a subkey holds the
//! lost name, which the next pass does not.
//!
//! Written out rather than taken from `windows-registry`'s `Key::keys()`. That
//! iterator ends on ANY non-zero `RegEnumKeyExW` status as if it were a normal
//! end-of-list — the `debug_assert_eq!` guarding the assumption is compiled out
//! of the builds Hole ships — and it bounds the pass by the `cSubKeys` it
//! sampled before starting, so a subkey created mid-pass is never read. Both
//! shorten the list and return `Ok`.

/// The `RegEnumKeyExW` statuses this module acts on.
///
/// Spelled as numbers rather than taken from `windows::Win32::Foundation` so
/// the classification — which is the policy — compiles, and is provable, on a
/// host with no Win32. The Windows leg asserts them against the crate's own
/// constants (`the_enum_status_constants_are_the_win32_ones`).
const ERROR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

/// What one `RegEnumKeyExW` call answered, keyed on the CAUSE it reported.
///
/// Three statuses mean three different things and the fourth arm means the
/// call said nothing at all.
#[derive(Debug, PartialEq, Eq)]
enum EnumAnswer {
    /// A subkey name (`ERROR_SUCCESS`).
    Name(String),
    /// The name did not fit the buffer (`ERROR_MORE_DATA`). `RegEnumKeyExW`
    /// leaves the required size undefined on this status, so the only way
    /// forward is a bigger buffer against the SAME index.
    TooLong,
    /// The key holds no subkey at this index (`ERROR_NO_MORE_ITEMS`).
    End,
    /// Any other status, kept here. Nothing is known about this index, or any
    /// after it.
    Failed(u32),
}

/// Classify one `RegEnumKeyExW` status.
///
/// `name` is lazy: only on one arm is there a name to decode.
fn enum_answer(status: u32, name: impl FnOnce() -> String) -> EnumAnswer {
    match status {
        ERROR_SUCCESS => EnumAnswer::Name(name()),
        ERROR_MORE_DATA => EnumAnswer::TooLong,
        ERROR_NO_MORE_ITEMS => EnumAnswer::End,
        _ => EnumAnswer::Failed(status),
    }
}

/// How a pass over a key's subkeys ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnumEnd {
    /// End-of-list.
    Exhausted,
    /// A status that was neither a name nor end-of-list. Every index from here
    /// up is unread.
    Stopped { index: u32, status: u32 },
}

/// Why a list of subkey names may lack some.
#[derive(Debug, thiserror::Error)]
pub enum ListCut {
    /// The reading ended with an error. Every index from this one up is unread.
    #[error("it could not be read from index {index} on")]
    Stopped {
        index: u32,
        #[source]
        error: std::io::Error,
    },
    /// The key could not be watched, so a subkey may have been passed over.
    #[error("the key could not be watched")]
    Unwatched(#[source] std::io::Error),
    /// Both of the above.
    #[error("the key could not be watched ({unwatched}), and it could not be read from index {index} on")]
    StoppedUnwatched {
        unwatched: std::io::Error,
        index: u32,
        #[source]
        error: std::io::Error,
    },
}

impl ListCut {
    /// Why the list of a pass that ended as `end` may lack names, if it may. `unwatched` is why the key could not be
    /// watched, if it could not.
    fn of(end: EnumEnd, unwatched: Option<std::io::Error>) -> Option<Self> {
        let error = |status| std::io::Error::from_raw_os_error(status as i32);
        match (end, unwatched) {
            (EnumEnd::Exhausted, None) => None,
            (EnumEnd::Exhausted, Some(unwatched)) => Some(ListCut::Unwatched(unwatched)),
            (EnumEnd::Stopped { index, status }, None) => Some(ListCut::Stopped {
                index,
                error: error(status),
            }),
            (EnumEnd::Stopped { index, status }, Some(unwatched)) => Some(ListCut::StoppedUnwatched {
                unwatched,
                index,
                error: error(status),
            }),
        }
    }
}

#[cfg(target_os = "windows")]
impl EnumEnd {
    /// The end of two passes together: end-of-list if either reached it.
    fn or(self, again: EnumEnd) -> EnumEnd {
        match self {
            EnumEnd::Exhausted => EnumEnd::Exhausted,
            EnumEnd::Stopped { .. } => again,
        }
    }
}

/// The names read from a key, and what the reading may have missed. The names
/// come out only with their disclosure: [`SubkeyPass::disclose`], [`disclose_last`].
#[derive(Debug)]
#[must_use = "a pass may be cut short: `disclose` it"]
pub(crate) struct SubkeyPass {
    names: Vec<String>,
    /// Those of `names` that the last of the reads gave. All of them if it stopped before end-of-list: what it did not
    /// give may be past where it stopped.
    last_read: Vec<String>,
    end: EnumEnd,
    /// Why nobody can say whether the key gained a subkey while the pass ran.
    unwatched: Option<std::io::Error>,
}

/// The names of a disclosed [`SubkeyPass`].
#[derive(Debug)]
#[must_use]
pub(crate) struct Subkeys {
    pub(crate) names: Vec<String>,
    /// Why names may be missing, already warned of. `None`: the pass reached
    /// end-of-list and passed over no subkey ([`subkey_names`]).
    pub(crate) cut: Option<ListCut>,
}

impl SubkeyPass {
    /// The names read from `key`, after a warning if the list may be cut short:
    /// `consequence` is what the caller misses for it.
    ///
    /// `warn!`, not `debug!`: the bridge's default filter is a global `info`,
    /// and both callers run inside an uninstall.
    pub(crate) fn disclose(self, key: &str, consequence: &str) -> Subkeys {
        let cut = ListCut::of(self.end, self.unwatched);
        if let Some(cut) = &cut {
            tracing::warn!(
                key,
                error = cut as &dyn std::error::Error,
                consequence,
                "the list of a registry key's subkeys may be incomplete"
            );
        }
        Subkeys { names: self.names, cut }
    }
}

/// A list that may not be the last one, so it is not disclosed yet. The fields
/// are those of its [`SubkeyPass`].
#[cfg(target_os = "windows")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct List<'a> {
    pub(crate) names: &'a [String],
    pub(crate) last_read: &'a [String],
    pub(crate) end: &'a EnumEnd,
}

/// Lists the subkeys of `key` until `act`, handed the list, asks for no other
/// one, and discloses that last list. One that another list followed misses
/// nothing, so it is not warned of.
#[cfg(target_os = "windows")]
pub(crate) fn disclose_last(
    key: &str,
    consequence: &str,
    mut list: impl FnMut() -> SubkeyPass,
    mut act: impl FnMut(List) -> bool,
) -> Subkeys {
    loop {
        let pass = list();
        let SubkeyPass {
            names,
            last_read,
            end,
            unwatched: _,
        } = &pass;
        if !act(List { names, last_read, end }) {
            return pass.disclose(key, consequence);
        }
    }
}

/// Every subkey name a key holds, read by index from an injected reader.
///
/// `read(index, capacity)` is one `RegEnumKeyExW` call against a buffer of
/// `capacity` UTF-16 units. Injected so the loop's policy is provable off
/// Windows: grow on a name that does not fit, stop on a status that answers
/// nothing, and run to end-of-list, never to a sampled count.
///
/// A pass that stopped keeps what it read, and says how it ended: a short list
/// still reaches more than no list at all.
fn enumerate_subkeys(capacity: usize, mut read: impl FnMut(u32, usize) -> EnumAnswer) -> SubkeyPass {
    let mut names = Vec::new();
    let mut capacity = capacity;
    let mut index = 0u32;
    let end = loop {
        match read(index, capacity) {
            EnumAnswer::Name(name) => {
                names.push(name);
                index += 1;
            }
            // No retry budget: the only way round again is a name longer than
            // the buffer, and every turn doubles it.
            EnumAnswer::TooLong => capacity *= 2,
            EnumAnswer::End => break EnumEnd::Exhausted,
            EnumAnswer::Failed(status) => break EnumEnd::Stopped { index, status },
        }
    };
    SubkeyPass {
        last_read: names.clone(),
        names,
        end,
        unwatched: None,
    }
}

/// One `RegEnumKeyExW` call, classified.
#[cfg(target_os = "windows")]
fn read_subkey_name(key: &windows_registry::Key, index: u32, capacity: usize) -> EnumAnswer {
    use windows::core::PWSTR;
    use windows::Win32::System::Registry::{RegEnumKeyExW, HKEY};

    let mut buf: Vec<u16> = vec![0; capacity];
    // `lpcchName` counts the terminating NUL in, and receives the name length
    // without it.
    let mut len = u32::try_from(capacity).unwrap_or(u32::MAX);
    // SAFETY: `key` owns a live `HKEY` for the whole call, and `buf` is a
    // uniquely borrowed allocation whose length in UTF-16 units is what `len`
    // passes. The remaining out-params are absent.
    let status = unsafe {
        RegEnumKeyExW(
            HKEY(key.as_raw()),
            index,
            Some(PWSTR(buf.as_mut_ptr())),
            &mut len,
            None,
            None,
            None,
            None,
        )
    }
    .0;
    enum_answer(status, || String::from_utf16_lossy(&buf[..len as usize]))
}

/// The buffer a pass starts with, in UTF-16 units: the longest key name Windows
/// allows (255) and its NUL.
#[cfg(target_os = "windows")]
const NAME_CAPACITY: usize = 256;

/// Every subkey name `key` holds, as of one moment: it is read again, with no
/// limit, until two passes in a row give the same names and `key` gained no
/// subkey while they ran. `key` is open for `KEY_NOTIFY` (`KEY_READ` includes
/// it).
///
/// A key that cannot be watched gives the names of its two passes, each once, as
/// a list cut short. It counts as read to the end if either pass was.
#[cfg(target_os = "windows")]
pub(crate) fn subkey_names(key: &windows_registry::Key) -> SubkeyPass {
    unchanged_pass(key, |index, capacity| read_subkey_name(key, index, capacity))
}

/// [`subkey_names`] over the reader it is handed.
#[cfg(target_os = "windows")]
fn unchanged_pass(key: &windows_registry::Key, mut read: impl FnMut(u32, usize) -> EnumAnswer) -> SubkeyPass {
    loop {
        let watch = subkey_watch::SubkeyWatch::arm(key);
        let pass = enumerate_subkeys(NAME_CAPACITY, &mut read);
        let again = enumerate_subkeys(NAME_CAPACITY, &mut read);
        match watch.and_then(|watch| watch.changed()) {
            Ok(false) if pass.names == again.names => {
                return SubkeyPass {
                    end: pass.end.or(again.end),
                    ..again
                };
            }
            Ok(_) => {}
            Err(error) => {
                let mut names = Vec::new();
                for name in pass.names.iter().chain(&again.names) {
                    if !names.contains(name) {
                        names.push(name.clone());
                    }
                }
                let last_read = match again.end {
                    EnumEnd::Exhausted => again.names,
                    EnumEnd::Stopped { .. } => names.clone(),
                };
                return SubkeyPass {
                    names,
                    last_read,
                    end: pass.end.or(again.end),
                    unwatched: Some(error),
                };
            }
        }
    }
}

#[cfg(target_os = "windows")]
#[path = "registry_subkeys/subkey_watch.rs"]
mod subkey_watch;

#[cfg(test)]
#[path = "registry_subkeys_tests.rs"]
mod registry_subkeys_tests;
