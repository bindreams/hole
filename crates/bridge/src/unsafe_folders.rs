//! Folders root's service relies on that Hole refuses because someone other than root can change them, and the commands
//! that fix them. The system's folders are not Hole's to change. Hole's own are repaired first, and refused only if that
//! did not hold or the name is not a folder.

use std::path::PathBuf;

/// What lets someone other than root decide what is in a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Cause {
    #[error("it is owned by uid {uid}")]
    Owner { uid: u32 },
    #[error("its mode is {mode:o}")]
    Mode { mode: u32 },
    #[error("its access list lets others change it")]
    AccessList,
    /// A link, or a file, where one of Hole's own folders goes.
    #[error("it is not itself a folder")]
    NotAFolder,
}

impl Cause {
    /// The command that removes this cause from `folder`, a path quoted for the shell.
    fn remedy(self, folder: &str) -> String {
        match self {
            Cause::Owner { .. } => format!("sudo chown root:wheel {folder}"),
            Cause::Mode { .. } => format!("sudo chmod go-w {folder}"),
            Cause::AccessList => format!("sudo chmod -N {folder}"),
            Cause::NotAFolder => format!("sudo rm {folder}"),
        }
    }
}

/// Who may change a folder, as its open handle says.
#[derive(Debug, Clone, Copy)]
pub struct FolderAccess {
    pub uid: u32,
    /// The permission bits.
    pub mode: u32,
    /// The access list lets someone other than root and the expected owner change the folder.
    pub list_lets_others_change: bool,
}

impl FolderAccess {
    /// Everything that lets someone other than root and `owner` change the folder.
    pub fn causes(self, owner: u32) -> Vec<Cause> {
        let mut causes = Vec::new();
        if self.uid != 0 && self.uid != owner {
            causes.push(Cause::Owner { uid: self.uid });
        }
        if self.mode & 0o022 != 0 {
            causes.push(Cause::Mode { mode: self.mode });
        }
        if self.list_lets_others_change {
            causes.push(Cause::AccessList);
        }
        causes
    }
}

/// A folder someone other than root can change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeFolder {
    pub path: PathBuf,
    /// All of them, so that one round of fixing is enough.
    pub causes: Vec<Cause>,
}

impl UnsafeFolder {
    fn remedies(&self) -> Vec<String> {
        let folder = util::shell::quote(&self.path.to_string_lossy());
        self.causes.iter().map(|cause| cause.remedy(&folder)).collect()
    }
}

/// The folders a write was refused in. Nothing was written in any of them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("someone other than root can change {}", describe(.0))]
pub struct UnsafeFolders(pub Vec<UnsafeFolder>);

fn describe(folders: &[UnsafeFolder]) -> String {
    let folders: Vec<String> = folders
        .iter()
        .map(|folder| {
            let causes: Vec<String> = folder.causes.iter().map(Cause::to_string).collect();
            format!("{} ({})", folder.path.display(), causes.join(", "))
        })
        .collect();
    folders.join(" and ")
}

impl UnsafeFolders {
    /// What to tell the person: the folders, and every command that fixes them.
    pub fn instructions(&self) -> String {
        let folders: Vec<String> = self.0.iter().map(|folder| folder.path.display().to_string()).collect();
        let commands: Vec<String> = self.0.iter().flat_map(UnsafeFolder::remedies).collect();
        format!(
            "Hole does not put its service where someone other than root can change it, and someone can change {}. \
             Run this in Terminal, then try again:\n\n{}",
            folders.join(" and "),
            commands.join("\n")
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
