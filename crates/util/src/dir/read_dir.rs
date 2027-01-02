//! A directory that is only read from.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::Path;

use super::{platform, read_whole, read_whole_vouched, single_component, EntryKind};

/// An open directory with no way to write in it: it has no method that adds, replaces, renames or removes a name, so
/// code that only reads cannot do more, on any platform. Opened by [`ReadDir::open`] or taken from a [`super::Dir`]
/// by [`super::Dir::reader`].
///
/// Windows is not asked for the right to add to the directory, so a folder whose ACL allows reading alone is still
/// read. The walk to it is [`super::Dir::open`]'s, with the same judgment of every link.
pub struct ReadDir {
    file: File,
}

impl ReadDir {
    /// Opens the directory at `path`, following a link only under the ownership-transition rule (see the module doc
    /// of [`super`]). Nothing is created.
    pub fn open(path: &Path) -> io::Result<ReadDir> {
        #[cfg(windows)]
        return platform::open_dir_read(path).map(Self::from_handle);
        #[cfg(unix)]
        return platform::open_dir(path, false, None, platform::caller()?).map(Self::from_handle);
    }

    pub(super) fn from_handle(file: File) -> ReadDir {
        ReadDir { file }
    }

    /// The handle, to ask the system about the folder: where it is, what the handle was opened with.
    #[cfg(windows)]
    pub fn file(&self) -> &File {
        &self.file
    }

    /// The whole file `name`, read through a handle that shares delete, so a replace of the file does not wait for
    /// the read. `NotFound` for a missing file. On Windows also for a file the name still leads to that is being
    /// deleted or was just replaced. A symlink at the name is an error, not followed; so is anything that is not a regular
    /// file ([`super::Refusal::NotRegular`], and a FIFO is never waited for).
    pub fn read(&self, name: &OsStr) -> io::Result<Vec<u8>> {
        read_whole(&self.file, name)
    }

    /// [`ReadDir::read`] of a file that is published by rename, in a folder another account may write in. It reads a file
    /// of the account this process runs as, wherever it is and whatever names it has; one of the user who owns the
    /// folder; and one of the system's that has no second name. A second name of a system's file is
    /// [`super::Refusal::SecondName`], and any other account's file is [`super::Refusal::ForeignFile`]. Not for a file
    /// that has a second name by design.
    pub fn read_vouched(&self, name: &OsStr) -> io::Result<Vec<u8>> {
        read_whole_vouched(&self.file, name)
    }

    /// [`ReadDir::read`] of a file that the account `uid` owns, whoever reads it and whatever names it has. Any other
    /// account's file is [`super::Refusal::ForeignFile`].
    #[cfg(unix)]
    pub fn read_of_owner(&self, name: &OsStr, uid: u32) -> io::Result<Vec<u8>> {
        use std::os::unix::fs::MetadataExt;
        single_component(name)?;
        let file = platform::open_file(&self.file, name, super::OpenFile::Read)?;
        // Asked of the handle that is read from, so the file that was judged is the one that is read.
        if file.metadata()?.uid() != uid {
            return Err(super::Refusal::ForeignFile.into_io_error());
        }
        platform::read_to_end(file)
    }

    /// Every name in the directory, in no particular order, without `.` and `..`. Read through the open handle, so
    /// no path is resolved again; a name added or removed while it runs may or may not be listed. Windows lists
    /// through a handle opened again from this one with the right to list, which the walk does not ask for.
    pub fn names(&self) -> io::Result<Vec<std::ffi::OsString>> {
        platform::names(&self.file)
    }

    /// The file `name`, opened as [`super::OpenFile::Execute`], to ask the system whether a process runs it.
    #[cfg(windows)]
    pub fn open_for_execute(&self, name: &OsStr) -> io::Result<File> {
        single_component(name)?;
        platform::open_file(&self.file, name, super::OpenFile::Execute)
    }

    /// What `name` is right now, or `None` if there is nothing. A symlink is itself, not what it points at.
    pub fn kind_of(&self, name: &OsStr) -> io::Result<Option<EntryKind>> {
        single_component(name)?;
        platform::kind_of(&self.file, name)
    }
}

#[cfg(test)]
#[path = "read_dir_tests.rs"]
mod read_dir_tests;
