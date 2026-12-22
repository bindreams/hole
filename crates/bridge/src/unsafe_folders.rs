//! Folders root's service relies on that Hole refuses because someone other than root can change them, and the commands
//! that fix them. Hole changes nothing in a refused folder: the person runs the commands. For a system folder they change
//! the folder alone, since much in it is not Hole's. For one of Hole's own they change the folder and everything in it
//! but links, and always give it all to root. A link someone other than root made where one of Hole's own folders goes
//! is named, with no command.

use std::path::PathBuf;

/// The change that makes root the owner.
const GIVE_TO_ROOT: &str = "chown root:wheel";

/// What lets someone other than root change a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Cause {
    #[error("it is owned by uid {uid}")]
    Owner { uid: u32 },
    #[error("its mode is {mode:o}")]
    Mode { mode: u32 },
    #[error("its access list lets others change it")]
    AccessList,
    /// A link someone other than root made, where one of Hole's own folders goes.
    #[error("it is a link made by uid {uid}, not by root")]
    Link { uid: u32 },
}

impl Cause {
    /// The command, with its arguments but no path, that removes this cause. A link has none: removing it is left to
    /// the person.
    fn change(self) -> Option<&'static str> {
        match self {
            Cause::Owner { .. } => Some(GIVE_TO_ROOT),
            Cause::Mode { .. } => Some("chmod go-w"),
            Cause::AccessList => Some("chmod -N"),
            Cause::Link { .. } => None,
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

/// Whose a folder is, which decides what the commands that fix it reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderKind {
    /// The system's: much in it is not Hole's.
    System,
    /// Hole's, with all that is in it.
    Own,
}

impl FolderKind {
    /// What fixes a folder of this kind that has `causes`, in order.
    fn changes(self, causes: &[Cause]) -> Vec<&'static str> {
        let of_causes: Vec<_> = causes.iter().filter_map(|cause| cause.change()).collect();
        match self {
            FolderKind::System => of_causes,
            // A link: no command at all.
            FolderKind::Own if of_causes.is_empty() => of_causes,
            // Whatever is wrong with the folder, another account's files may be in it, and in root's folder they are
            // not read (`util::dir`).
            FolderKind::Own => std::iter::once(GIVE_TO_ROOT)
                .chain(of_causes.into_iter().filter(|change| *change != GIVE_TO_ROOT))
                .collect(),
        }
    }

    /// The command that makes `change` to a folder of this kind, its path quoted for the shell.
    ///
    /// In Hole's own folder no link is changed, since `util::dir` follows a link root owns. `-H` still follows one at `folder`
    /// itself.
    fn command(self, change: &str, folder: &str) -> String {
        match self {
            FolderKind::System => format!("sudo {change} {folder}"),
            FolderKind::Own => format!("sudo find -H {folder} ! -type l -exec {change} {{}} +"),
        }
    }
}

/// A folder someone other than root can change, or a link such an account made where one of Hole's own folders goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeFolder {
    pub path: PathBuf,
    pub kind: FolderKind,
    /// All of them, so that one round of fixing is enough.
    pub causes: Vec<Cause>,
}

impl UnsafeFolder {
    fn is_link(&self) -> bool {
        self.causes.iter().any(|cause| matches!(cause, Cause::Link { .. }))
    }

    fn remedies(&self) -> Vec<String> {
        let folder = util::shell::quote(&self.path.to_string_lossy());
        self.kind
            .changes(&self.causes)
            .into_iter()
            .map(|change| self.kind.command(change, &folder))
            .collect()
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
    /// What to tell the person: the folders, every command that fixes them, and the links to remove.
    pub fn instructions(&self) -> String {
        let (links, folders): (Vec<_>, Vec<_>) = self.0.iter().partition(|folder| folder.is_link());
        let mut found = Vec::new();
        if !folders.is_empty() {
            let paths: Vec<String> = folders.iter().map(|folder| folder.path.display().to_string()).collect();
            found.push(format!("someone can change {}", paths.join(" and ")));
        }
        found.extend(links.iter().map(|link| {
            let path = link.path.display();
            format!("{path} is a link made by someone other than root")
        }));
        let commands: Vec<String> = folders.iter().flat_map(|folder| folder.remedies()).collect();
        let commands = commands.join("\n");
        let next = match (links.is_empty(), folders.is_empty()) {
            (true, _) => format!("Run this in Terminal, then try again:\n\n{commands}"),
            (false, true) => "Remove each such link with sudo rm, then try again.".to_string(),
            (false, false) => {
                format!("Remove each such link with sudo rm, run this in Terminal, then try again:\n\n{commands}")
            }
        };
        format!(
            "Hole does not put its service where someone other than root can change it, and {}. {next}",
            found.join(", and ")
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
