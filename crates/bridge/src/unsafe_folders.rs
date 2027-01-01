//! Folders Hole cannot put what root runs in or below, or run it from, because someone other than root can change them or
//! because it cannot tell or make them so, and what a person does about each. Hole changes nothing about one that exists.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

/// What is wrong with a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    Owner {
        uid: u32,
    },
    Mode {
        mode: u32,
    },
    AccessList,
    /// A link at the folder's own name.
    Link,
    /// Something at the folder's name that is neither a folder nor a link.
    NotAFolder,
    /// The folder could not be opened, or its owner, mode or access list could not be read.
    Unreadable(FolderError),
    /// The folder is missing and could not be made.
    NotMade(FolderError),
}

/// What a person does about a cause.
enum Remedy {
    /// A command they run on the folder.
    Run(&'static str),
    /// Something they are told to do.
    Do(&'static str),
}

/// The next step where Hole cannot say what is wrong beyond the error.
const IF_IT_STAYS: &str =
    "if this stays when you try again, choose Help → Collect Logs... in the dashboard and report it \
                           on Hole's issue tracker. Read the logs before you post them anywhere public, and attach the \
                           zip if you are comfortable with it.";

impl Cause {
    /// Whether the folders below a folder with this cause are not to be looked at: they cannot be reached, or what is
    /// reached is not known to be below it.
    pub fn hides_what_is_below(&self) -> bool {
        match self {
            Cause::Owner { .. } => false,
            Cause::Mode { .. } => false,
            Cause::AccessList => false,
            Cause::Link => true,
            Cause::NotAFolder => true,
            Cause::Unreadable(_) => true,
            Cause::NotMade(_) => true,
        }
    }

    /// What a person reads of this cause, and what they do about it.
    fn explain(&self) -> (String, Remedy) {
        match self {
            Cause::Owner { uid } => (
                format!("it is owned by uid {uid}"),
                Remedy::Run("sudo chown root:wheel"),
            ),
            Cause::Mode { mode } => (format!("its mode is {mode:o}"), Remedy::Run("sudo chmod go-w")),
            Cause::AccessList => (
                "its access list lets others change it".to_string(),
                Remedy::Run("sudo chmod -N"),
            ),
            Cause::Link => (
                "it is a link".to_string(),
                Remedy::Do("Hole does not work through a link. Replace it with a real folder."),
            ),
            Cause::NotAFolder => ("it is not a folder".to_string(), Remedy::Do("move it away.")),
            Cause::Unreadable(error) => (
                format!("it could not be opened or checked: {error}"),
                Remedy::Do(IF_IT_STAYS),
            ),
            Cause::NotMade(error) => (
                format!("it is missing and could not be made: {error}"),
                Remedy::Do(IF_IT_STAYS),
            ),
        }
    }
}

impl Cause {
    /// The error the system gave, if it is one.
    pub(crate) fn error(&self) -> Option<&FolderError> {
        match self {
            Cause::Owner { .. } => None,
            Cause::Mode { .. } => None,
            Cause::AccessList => None,
            Cause::Link => None,
            Cause::NotAFolder => None,
            Cause::Unreadable(error) => Some(error),
            Cause::NotMade(error) => Some(error),
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.explain().0)
    }
}

/// `causes` in one line, each as a person reads it.
pub fn list_causes(causes: &[Cause]) -> String {
    let each: Vec<String> = causes.iter().map(Cause::to_string).collect();
    each.join(", ")
}

/// The error a look at a folder, or the making of one, answered. Two are equal when a person would read the same.
#[derive(Debug, Clone)]
pub struct FolderError(Arc<io::Error>);

impl From<io::Error> for FolderError {
    fn from(error: io::Error) -> FolderError {
        FolderError(Arc::new(error))
    }
}

impl FolderError {
    pub(crate) fn io(&self) -> &io::Error {
        &self.0
    }
}

impl PartialEq for FolderError {
    fn eq(&self, other: &FolderError) -> bool {
        self.0.kind() == other.0.kind() && self.0.to_string() == other.0.to_string()
    }
}

impl Eq for FolderError {}

impl std::error::Error for FolderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Who may change a folder, or a file in one, as its open handle says.
#[derive(Debug, Clone)]
pub struct FolderAccess {
    pub uid: u32,
    /// The permission bits.
    pub mode: u32,
    /// Whether the access list lets someone other than root and the expected owner change the folder, or why it could
    /// not be read.
    pub list_lets_others_change: Result<bool, FolderError>,
}

impl FolderAccess {
    /// Everything that keeps the folder from being known as one only root and `owner` can change.
    pub fn causes(self, owner: u32) -> Vec<Cause> {
        let mut causes = Vec::new();
        if self.uid != 0 && self.uid != owner {
            causes.push(Cause::Owner { uid: self.uid });
        }
        if self.mode & 0o022 != 0 {
            causes.push(Cause::Mode { mode: self.mode });
        }
        match self.list_lets_others_change {
            Ok(true) => causes.push(Cause::AccessList),
            Ok(false) => {}
            Err(error) => causes.push(Cause::Unreadable(error)),
        }
        causes
    }
}

/// A folder Hole cannot use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeFolder {
    pub path: PathBuf,
    /// All that was found, so that one round of fixing is enough.
    pub causes: Vec<Cause>,
}

impl UnsafeFolder {
    /// The line that says what is wrong with the folder, and what to do where no command does it.
    fn line(&self) -> String {
        let causes: Vec<String> = self
            .causes
            .iter()
            .map(|cause| match cause.explain() {
                (wrong, Remedy::Run(_)) => wrong,
                (wrong, Remedy::Do(what)) => format!("{wrong}; {what}"),
            })
            .collect();
        format!("{}: {}", self.path.display(), causes.join(", "))
    }

    /// The commands that remove the causes a command can.
    fn commands(&self) -> Vec<String> {
        let folder = util::shell::quote(&self.path.to_string_lossy());
        self.causes
            .iter()
            .filter_map(|cause| match cause.explain().1 {
                Remedy::Run(command) => Some(format!("{command} {folder}")),
                Remedy::Do(_) => None,
            })
            .collect()
    }
}

/// What the folders were to be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The service's files: what an install writes, and the helper an update puts beside the installed one.
    Service,
    /// An update's files until they are swapped in.
    UpdateFiles,
}

impl Purpose {
    /// What Hole would do in the folders.
    fn action(self) -> &'static str {
        match self {
            Purpose::Service => "put its service",
            Purpose::UpdateFiles => "prepare an update",
        }
    }
}

/// The folders a write was refused for. Nothing was written in any of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Hole cannot {} in {}", .purpose.action(), describe(.folders))]
pub struct UnsafeFolders {
    pub purpose: Purpose,
    pub folders: Vec<UnsafeFolder>,
}

/// The first error that the system gave for one of `folders`.
pub(crate) fn first_error(folders: &[UnsafeFolder]) -> Option<&io::Error> {
    let mut causes = folders.iter().flat_map(|folder| &folder.causes);
    causes.find_map(|cause| Some(cause.error()?.io()))
}

fn describe(folders: &[UnsafeFolder]) -> String {
    let folders: Vec<String> = folders
        .iter()
        .map(|folder| format!("{} ({})", folder.path.display(), list_causes(&folder.causes)))
        .collect();
    folders.join(" and ")
}

/// Each folder, what is wrong with it and what to do, with every command that helps.
pub fn what_to_do(folders: &[UnsafeFolder]) -> String {
    let lines: Vec<String> = folders.iter().map(UnsafeFolder::line).collect();
    let mut told = lines.join("\n");
    let commands: Vec<String> = folders.iter().flat_map(UnsafeFolder::commands).collect();
    if !commands.is_empty() {
        told.push_str("\n\nRun this in Terminal:\n\n");
        told.push_str(&commands.join("\n"));
    }
    told
}

impl UnsafeFolders {
    /// What to tell the person: why nothing was written, then [`what_to_do`].
    pub fn instructions(&self) -> String {
        format!(
            "Hole does not {} where someone other than root can change it, or in a folder it cannot check. \
             Fix these, then try again.\n\n{}",
            self.purpose.action(),
            what_to_do(&self.folders)
        )
    }

    /// [`Self::instructions`] of the refusal in `err`, or `None` if `err` holds none.
    pub fn instructions_in(err: &(dyn std::error::Error + 'static)) -> Option<String> {
        util::error::find::<UnsafeFolders>(err).map(UnsafeFolders::instructions)
    }
}

#[cfg(test)]
#[path = "unsafe_folders_tests.rs"]
mod unsafe_folders_tests;
