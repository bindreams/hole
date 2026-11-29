//! Whether a file name is Hole's image, or a leftover an update renamed aside from it ([`old_name`]): the one
//! comparison of such names.
//!
//! Names are compared as the file system compares them: ordinal, ignoring case. The image is named by its long file
//! name, and by its 8.3 alias, which a process's image path keeps when it was started by it. A leftover is the long
//! name with `.old-` and a version after it, the name an update's rename gives the running image, or that leftover's
//! own 8.3 alias: a process started by the image's alias reports, once the image is renamed aside, the alias the
//! volume gave the leftover (measured on NTFS). A process's image path and a folder listing give a name in the
//! file's own case; the caller's path may not, and `GetLongPathNameW` keeps the case of a long name it is given.
//!
//! [`old_name`]: crate::cutover::os::windows::old_name

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows::core::PCWSTR;
use windows::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
use windows::Win32::Storage::FileSystem::{GetLongPathNameW, GetShortPathNameW};

use crate::service_scm::call_error::Win32Call;

/// What a file name is to the image ([`ImageNames::kind_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageFileKind {
    /// The image, by its long name or its 8.3 alias.
    Image,
    /// A leftover an update renamed aside.
    Leftover,
}

/// The names of one image.
#[derive(Debug)]
pub(crate) struct ImageNames {
    /// The image's long file name.
    long: OsString,
    /// Its 8.3 alias, the long name again where the volume keeps none; `None` where no file was read
    /// ([`by_long_name`](Self::by_long_name)).
    short: Option<OsString>,
    /// The 8.3 aliases of its leftovers ([`with_aliases_of`](Self::with_aliases_of)).
    leftover_aliases: Vec<OsString>,
}

/// The leftovers beside an image, and each failure to tell or ask about one. None of these fails a pass: only the
/// image's own names may, and the pass reports these once it has ended what it could.
#[must_use]
#[derive(Debug, Default)]
pub(crate) struct Leftovers {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) failures: Vec<LeftoverFailure>,
}

/// A failure to tell the leftovers of an image, or to ask about one.
#[derive(Debug, thiserror::Error)]
pub enum LeftoverFailure {
    #[error("the folder of the image could not be listed: {0}")]
    List(io::Error),
    #[error("an entry of the folder of the image could not be read: {0}")]
    Entry(io::Error),
    #[error("the 8.3 alias of {} could not be read: {error}", .file.to_string_lossy())]
    Alias { file: OsString, error: io::Error },
    #[error("the Restart Manager could not be asked about {}: {error}", .file.to_string_lossy())]
    Register { file: OsString, error: io::Error },
}

/// What follows the long name in a leftover's name, before its version.
const LEFTOVER: &str = ".old-";

impl ImageNames {
    /// The names of `image`, which exists, however `image` spells it.
    pub(crate) fn of(image: &Path) -> io::Result<Self> {
        Ok(Self {
            long: named(image, Conversion::Long)?,
            short: Some(named(image, Conversion::Short)?),
            leftover_aliases: Vec::new(),
        })
    }

    /// The names of an image by its long name alone, read from no file: enough to tell its leftovers in a folder
    /// listing ([`leftovers_beside`](Self::leftovers_beside)), which names each by its long name.
    pub(crate) fn by_long_name(long: &OsStr) -> Self {
        Self {
            long: long.to_os_string(),
            short: None,
            leftover_aliases: Vec::new(),
        }
    }

    /// These names, with the 8.3 alias of each of `leftovers` naming that leftover. One gone since it was listed has
    /// none: nothing runs it. An alias that cannot be read is a failure `leftovers` carries.
    pub(crate) fn with_aliases_of(mut self, leftovers: &mut Leftovers) -> Self {
        for leftover in &leftovers.paths {
            let alias = match converted(leftover, Conversion::Short) {
                Ok(alias) => file_name(&alias),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => Err(Conversion::Short.call().failed_with(&error)),
            };
            match alias {
                Ok(alias) => self.leftover_aliases.push(alias),
                Err(error) => leftovers.failures.push(LeftoverFailure::Alias {
                    file: leftover.file_name().unwrap_or_default().to_os_string(),
                    error,
                }),
            }
        }
        self
    }

    /// What `name`, a file name, is to the image, if anything.
    pub(crate) fn kind_of(&self, name: &OsStr) -> Option<ImageFileKind> {
        let name = wide(name);
        let long = wide(&self.long);
        if same(&name, &long) || self.short.as_deref().is_some_and(|short| same(&name, &wide(short))) {
            return Some(ImageFileKind::Image);
        }
        let prefix: Vec<u16> = long.into_iter().chain(LEFTOVER.encode_utf16()).collect();
        let leftover = name.get(..prefix.len()).is_some_and(|start| same(start, &prefix))
            || self.leftover_aliases.iter().any(|alias| same(&name, &wide(alias)));
        leftover.then_some(ImageFileKind::Leftover)
    }

    /// The leftovers of the image beside `image`. A folder that cannot be listed, or an entry of it that cannot be
    /// read, is a failure the value carries; the entries after it are still read.
    pub(crate) fn leftovers_beside(&self, image: &Path) -> Leftovers {
        let listed = image
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the image path names no folder"))
            .and_then(std::fs::read_dir);
        match listed {
            Ok(entries) => self.leftovers_among(entries.map(|entry| entry.map(|entry| entry.path()))),
            Err(error) => Leftovers {
                paths: Vec::new(),
                failures: vec![LeftoverFailure::List(error)],
            },
        }
    }

    /// The leftovers among `entries`, a folder's listing.
    fn leftovers_among(&self, entries: impl IntoIterator<Item = io::Result<PathBuf>>) -> Leftovers {
        let mut leftovers = Leftovers::default();
        for entry in entries {
            match entry {
                Ok(path) => {
                    if path
                        .file_name()
                        .is_some_and(|name| self.kind_of(name) == Some(ImageFileKind::Leftover))
                    {
                        leftovers.paths.push(path);
                    }
                }
                Err(error) => leftovers.failures.push(LeftoverFailure::Entry(error)),
            }
        }
        leftovers
    }
}

/// Whether `a` and `b` are one file name, compared as the file system compares names.
fn same(a: &[u16], b: &[u16]) -> bool {
    // SAFETY: both slices are live for the call.
    unsafe { CompareStringOrdinal(a, b, true) == CSTR_EQUAL }
}

fn wide(name: &OsStr) -> Vec<u16> {
    name.encode_wide().collect()
}

fn file_name(path: &Path) -> io::Result<OsString> {
    path.file_name()
        .map(OsStr::to_os_string)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the image path names no file"))
}

/// Which spelling of a path [`converted`] gives.
#[derive(Clone, Copy)]
enum Conversion {
    /// `GetLongPathNameW`: every 8.3 alias expanded.
    Long,
    /// `GetShortPathNameW`: the 8.3 aliases, where the volume keeps them.
    Short,
}

impl Conversion {
    /// The call, as its failure names it.
    fn call(self) -> Win32Call {
        match self {
            Conversion::Long => Win32Call::GetLongPathName,
            Conversion::Short => Win32Call::GetShortPathName,
        }
    }

    /// Writes `path`, NUL-terminated, converted into `buffer`, and returns the call's answer: the length written, or
    /// the size needed with its NUL, or 0 on failure.
    fn write(self, path: PCWSTR, buffer: &mut [u16]) -> usize {
        // SAFETY: the caller's `path` is NUL-terminated and live for the call; `buffer` is writable for its length.
        let len = unsafe {
            match self {
                Conversion::Long => GetLongPathNameW(path, Some(buffer)),
                Conversion::Short => GetShortPathNameW(path, Some(buffer)),
            }
        };
        len as usize
    }
}

/// The file name of `path`, which exists, spelled as `conversion` says.
fn named(path: &Path, conversion: Conversion) -> io::Result<OsString> {
    file_name(&converted(path, conversion).map_err(|error| conversion.call().failed_with(&error))?)
}

/// `path`, which exists, spelled as `conversion` says. Its failure is the OS error, not yet named for the call.
fn converted(path: &Path, conversion: Conversion) -> io::Result<PathBuf> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut buffer = vec![0u16; 260];
    loop {
        let len = conversion.write(PCWSTR(wide.as_ptr()), &mut buffer);
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        // Too small: `len` is the size needed, NUL included.
        if len >= buffer.len() {
            buffer.resize(len, 0);
            continue;
        }
        return Ok(PathBuf::from(OsString::from_wide(&buffer[..len])));
    }
}

#[cfg(test)]
#[path = "image_names_tests.rs"]
mod image_names_tests;
