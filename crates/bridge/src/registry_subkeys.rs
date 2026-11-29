//! Every subkey name of a registry key, read so that a pass which loses one says so.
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
/// call said nothing at all; `windows-registry`'s `KeyIterator` folds all four
/// into "the iterator ended", behind a `debug_assert_eq!` that ships compiled
/// out. That fold is why this module does not use it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnumAnswer {
    /// A subkey name (`ERROR_SUCCESS`).
    Name(String),
    /// The name did not fit the buffer (`ERROR_MORE_DATA`). `RegEnumKeyExW`
    /// leaves the required size undefined on this status, so the only way
    /// forward is a bigger buffer against the SAME index.
    TooLong,
    /// The key holds no subkey at this index (`ERROR_NO_MORE_ITEMS`).
    End,
    /// Any other status. Nothing is known about this index, or any after it.
    Failed(String),
}

/// Classify one `RegEnumKeyExW` status.
///
/// `name` and `error` are lazy so neither is materialised down a branch with
/// no use for it — on the hot arm the name is a UTF-16 decode, and on every
/// other arm there is no name to decode.
fn enum_answer(status: u32, name: impl FnOnce() -> String, error: impl FnOnce() -> String) -> EnumAnswer {
    match status {
        ERROR_SUCCESS => EnumAnswer::Name(name()),
        ERROR_MORE_DATA => EnumAnswer::TooLong,
        ERROR_NO_MORE_ITEMS => EnumAnswer::End,
        _ => EnumAnswer::Failed(error()),
    }
}

/// How a pass over a key's subkeys ended, and therefore what its name list is
/// worth.
///
/// One variant per cause. The caller says what it lost through
/// [`EnumEnd::disclose`], the one match that chooses warn-vs-silent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnumEnd {
    /// End-of-list, having yielded at least as many names as the key held when
    /// the pass began. Nothing was lost.
    Exhausted,
    /// A status that was neither a name nor end-of-list. Every index from here
    /// up is unread.
    Stopped { index: u32, error: String },
    /// End-of-list, but short. `RegEnumKeyExW` addresses subkeys by index, so a
    /// subkey deleted mid-pass shifts its successors down and carries one of
    /// them past the reader; the count taken before the pass is what notices.
    /// An addition cannot lose an entry — the pass runs to end-of-list, never
    /// to a sampled count — so a lone deletion is what lands here.
    ///
    /// Disclosed residual: a deletion AND an addition in the same pass net the
    /// count back to where it started, so a skip they produce together reads
    /// as [`EnumEnd::Exhausted`]. Closing that needs `RegNotifyChangeKeyValue`
    /// over the pass — a change token rather than a count — and an unbounded
    /// re-read when it signals. Not done here: it is two concurrent
    /// mutations of one key inside one pass of an uninstall.
    Shrank { yielded: usize, at_start: u32 },
}

impl EnumEnd {
    /// Warn of what the pass over `key` lost, if anything: `consequence` is what
    /// the caller misses for it. The only place that answer is chosen.
    ///
    /// `warn!`, not `debug!`: the bridge's default filter is a global `info`,
    /// and both callers run inside an uninstall.
    pub(crate) fn disclose(&self, key: &str, consequence: &str) {
        match self {
            EnumEnd::Exhausted => {}
            EnumEnd::Stopped { index, error } => tracing::warn!(
                key,
                index,
                error = %error,
                consequence,
                "the subkeys of a registry key could not be read past this index"
            ),
            EnumEnd::Shrank { yielded, at_start } => tracing::warn!(
                key,
                yielded,
                at_start,
                consequence,
                "a registry key lost subkeys while they were being read, so the pass may have skipped one"
            ),
        }
    }

    /// Whether the pass may have missed a subkey.
    pub(crate) fn lost_any(&self) -> bool {
        match self {
            EnumEnd::Exhausted => false,
            EnumEnd::Stopped { .. } => true,
            EnumEnd::Shrank { .. } => true,
        }
    }
}

/// The names one pass read, and how it ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SubkeyPass {
    pub(crate) names: Vec<String>,
    pub(crate) end: EnumEnd,
}

/// Every subkey name a key holds, read by index from an injected reader.
///
/// `read(index, capacity)` is one `RegEnumKeyExW` call against a buffer of
/// `capacity` UTF-16 units. Injected so the loop's policy is provable off
/// Windows: grow on a name that does not fit, stop on a status that answers
/// nothing, and never bound the pass by a sampled count.
///
/// `at_start` is the subkey count `RegQueryInfoKeyW` reported before the pass.
/// It is a shortfall detector, never a bound — bounding the pass by it is how
/// the shipped iterator loses a subkey the Profile Service adds mid-pass.
///
/// A pass that lost something returns what it did read, and says how it
/// ended: a short list still reaches more than no list at all.
pub(crate) fn enumerate_subkeys(
    at_start: u32,
    capacity: usize,
    mut read: impl FnMut(u32, usize) -> EnumAnswer,
) -> SubkeyPass {
    let mut names = Vec::new();
    let mut capacity = capacity.max(1);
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
            EnumAnswer::End if names.len() < at_start as usize => {
                break EnumEnd::Shrank {
                    yielded: names.len(),
                    at_start,
                };
            }
            EnumAnswer::End => break EnumEnd::Exhausted,
            EnumAnswer::Failed(error) => break EnumEnd::Stopped { index, error },
        }
    };
    SubkeyPass { names, end }
}

/// `(subkey count, longest subkey name in UTF-16 units)` as of this call.
#[cfg(target_os = "windows")]
fn subkey_info(key: &windows_registry::Key) -> std::io::Result<(u32, u32)> {
    use windows::Win32::System::Registry::{RegQueryInfoKeyW, HKEY};

    let mut count = 0u32;
    let mut max_len = 0u32;
    // SAFETY: `key` owns a live `HKEY` for the whole call; the two out-params
    // are uniquely borrowed for it, and every other pointer is absent.
    let status = unsafe {
        RegQueryInfoKeyW(
            HKEY(key.as_raw()),
            None,
            None,
            None,
            Some(&mut count),
            Some(&mut max_len),
            None,
            None,
            None,
            None,
            None,
            None,
        )
    };
    if status.0 != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status.0 as i32));
    }
    Ok((count, max_len))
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
    enum_answer(
        status,
        || String::from_utf16_lossy(&buf[..len as usize]),
        || std::io::Error::from_raw_os_error(status as i32).to_string(),
    )
}

/// Every subkey name `key` holds, by the pass above against the live key. Only
/// a failure to size `key` is an error; how the pass ended is in the result.
#[cfg(target_os = "windows")]
pub(crate) fn subkey_names(key: &windows_registry::Key) -> std::io::Result<SubkeyPass> {
    let (at_start, max_len) = subkey_info(key)?;
    Ok(enumerate_subkeys(at_start, max_len as usize + 1, |index, capacity| {
        read_subkey_name(key, index, capacity)
    }))
}

#[cfg(test)]
#[path = "registry_subkeys_tests.rs"]
mod registry_subkeys_tests;
