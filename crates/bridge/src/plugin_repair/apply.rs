//! The I/O half of plugin-folder repair: [`survey`] reads the folder, [`apply`] runs a plan. Unix only: the folder's
//! soundness is its owner, its mode and its access list.
//!
//! Every file operation goes through [`util::dir::Dir`], one handle per step, so no name is acted on by path.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};
use util::dir::{Dir, EntryKind, OpenFile, Refusal};

use super::layout_stamp::{self, StampState, STAMP_FILE_NAME};
use super::{decide_repair, Carried, EmbeddedPlugin, Found, PluginDirLayout, RepairOutcome, RepairPlan, Step, Survey};
use crate::access::access_to;
use crate::dir_ops::{self, judge, Judged};
use crate::unsafe_folders::UnsafeFolder;

/// The mode a plugin has in the folder, and the folder itself.
const MODE: u32 = 0o755;

/// The mode of the runtime folder.
const RUNTIME_MODE: u32 = 0o700;

/// Makes the folder hold what `plugins` carry, as far as it can, and says how that went.
pub fn repair(layout: &PluginDirLayout, plugins: &[EmbeddedPlugin]) -> RepairOutcome {
    let carried: Vec<Carried<'_>> = plugins.iter().map(EmbeddedPlugin::carried).collect();
    let survey = match survey(layout, &carried) {
        Ok(survey) => survey,
        Err(e) => {
            return RepairOutcome::Degraded {
                notes: Vec::new(),
                failures: vec![format!("could not read the plugin folder: {e}")],
            }
        }
    };
    let plan = decide_repair(&survey, &carried);
    let mut failures = apply(&plan, layout, plugins);
    if failures.is_empty() && !plan.steps.is_empty() {
        // Read from the folder again: a step's success says it ran, not what the volume made of it.
        failures = match self::survey(layout, &carried) {
            Ok(Survey::UnsafeAbove(folder)) => return RepairOutcome::UnsafeAbove(folder),
            Ok(after) => left_to_do(&after, &carried),
            Err(e) => vec![format!("could not read the plugin folder after the repair: {e}")],
        };
    }
    RepairOutcome::of(&plan, failures)
}

/// What the folder still needs after steps that all succeeded, by what a survey found then.
fn left_to_do(after: &Survey, carried: &[Carried<'_>]) -> Vec<String> {
    decide_repair(after, carried)
        .steps
        .iter()
        .map(|step| format!("{}: still needed after the repair", describe(step)))
        .collect()
}

// Survey ==============================================================================================================

/// One of the two folders repair keeps. A sound one comes with its open handle and metadata.
enum Kept {
    NoDir,
    Unsound,
    Sound { dir: Dir, meta: Metadata },
}

/// Whether the folder at `path` is there and is one of `owner`'s that no one else can change. Reads nothing in it.
///
/// One whose access list cannot be read is unsound, whichever of the two it is: rebuilding settles it, since that takes
/// the list off without reading it and puts back all the folder needs, and a folder that cannot be checked after that is
/// refused. One that cannot be opened is an error and stays as it is: the cause may pass, and what is in it may be a
/// newer release's.
fn look(path: &Path, owner: (u32, u32)) -> io::Result<Kept> {
    let dir = match dir_ops::look(path, owner.0)? {
        Judged::Missing => return Ok(Kept::NoDir),
        Judged::Refused(_) => return Ok(Kept::Unsound),
        Judged::Passed(dir) => dir,
    };
    let meta = dir.file().metadata()?;
    if (meta.uid(), meta.gid()) != owner {
        return Ok(Kept::Unsound);
    }
    Ok(Kept::Sound { dir, meta })
}

/// Whether `file`, a file or folder, is not known to be one that only root and `owner` can change.
fn others_can_change(file: &File, owner: (u32, u32)) -> io::Result<bool> {
    Ok(!access_to(file, owner.0)?.causes(owner.0).is_empty())
}

/// The highest checked folder above the plugin folder that something is wrong with, or `None`. One that is missing is
/// made by the repair.
fn unsafe_above(layout: &PluginDirLayout) -> Option<UnsafeFolder> {
    let above: Vec<&Path> = layout
        .dir
        .ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(&layout.checked_from))
        .collect();
    debug_assert!(
        !above.is_empty(),
        "the folders to check are not above the plugin folder"
    );
    above
        .into_iter()
        .rev()
        .find_map(|folder| match judge(folder, layout.owner.0) {
            Judged::Passed(_) => None,
            Judged::Missing => None,
            Judged::Refused(causes) => Some(UnsafeFolder {
                path: folder.to_path_buf(),
                causes,
            }),
        })
}

/// Whether others could have written the stamp. One that is missing or cannot be opened as a file is
/// [`layout_stamp::state`]'s to judge.
fn others_can_change_stamp(dir: &Dir, owner: (u32, u32)) -> io::Result<bool> {
    match dir.open_file(OsStr::new(STAMP_FILE_NAME), OpenFile::Read) {
        Ok(file) => others_can_change(&file, owner),
        Err(_) => Ok(false),
    }
}

/// Reads the folder: whether those above are safe, whether it is there, whether it is one of the owner's that no one
/// else can change, what the stamp says and what each name holds. The stamp is read only if no one else could have
/// written it: from a folder that is sound, and a file that is.
fn survey(layout: &PluginDirLayout, carried: &[Carried<'_>]) -> io::Result<Survey> {
    if let Some(above) = unsafe_above(layout) {
        return Ok(Survey::UnsafeAbove(above));
    }
    let (dir, meta) = match look(&layout.dir, layout.owner)? {
        Kept::NoDir => return Ok(Survey::NoDir),
        Kept::Unsound => return Ok(Survey::UnsoundDir),
        Kept::Sound { dir, meta } => (dir, meta),
    };
    let mut others = Vec::new();
    let record = if others_can_change_stamp(&dir, layout.owner)? {
        others.push(STAMP_FILE_NAME.to_owned());
        StampState::Nothing
    } else {
        layout_stamp::state(&layout.dir)
    };
    let mut entries = Vec::with_capacity(carried.len());
    for plugin in carried {
        entries.push((plugin.name.to_owned(), found(&dir, plugin, layout.owner)?));
    }
    for name in dir.reader()?.names()? {
        let name = name.to_string_lossy().into_owned();
        if !is_carried_name(&dir, &name, carried)? {
            others.push(name);
        }
    }
    others.sort();
    entries.extend(others.into_iter().map(|name| (name, Found::Unexpected)));
    Ok(Survey::SoundDir {
        record,
        mode_right: meta.mode() & 0o7777 == MODE,
        entries,
    })
}

/// Whether `name` is a carried plugin's or the stamp's, as the volume reads names: a case-insensitive volume lists
/// `Ex-Ray` for what is opened as `ex-ray`, and removing it would remove the plugin. A name that differs only in case
/// is the same entry when it is the same file, and a stray when it is not (a case-sensitive volume).
fn is_carried_name(dir: &Dir, name: &str, carried: &[Carried<'_>]) -> io::Result<bool> {
    for exact in carried.iter().map(|c| c.name).chain([STAMP_FILE_NAME]) {
        if name == exact {
            return Ok(true);
        }
        if !name.eq_ignore_ascii_case(exact) {
            continue;
        }
        let (listed, opened) = (dir.id_of(OsStr::new(name))?, dir.id_of(OsStr::new(exact))?);
        if listed.is_some() && listed == opened {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What the carried plugin's name holds, opened without following a link and judged through the open handle.
fn found(dir: &Dir, plugin: &Carried<'_>, owner: (u32, u32)) -> io::Result<Found> {
    let mut file = match dir.open_file(OsStr::new(plugin.name), OpenFile::Read) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Found::Missing),
        Err(e) if Refusal::from_error(&e).is_some() => return Ok(Found::Blocked),
        // What the open cannot read at all (a socket) is not a plugin either; only a regular file that fails to read is
        // an error.
        Err(e) => {
            return match dir.kind_of(OsStr::new(plugin.name))? {
                None => Ok(Found::Missing),
                Some(EntryKind::File) => Err(e),
                Some(EntryKind::Symlink | EntryKind::Directory | EntryKind::Other) => Ok(Found::Blocked),
            }
        }
    };
    let meta = file.metadata()?;
    let as_it_must_be = (meta.uid(), meta.gid()) == owner
        && meta.mode() & 0o7777 == MODE
        && meta.nlink() == 1
        && !others_can_change(&file, owner)?;
    if !as_it_must_be {
        return Ok(Found::Differs);
    }
    match plugin.sha256 {
        Some(want) if hash_of(&mut file)? == want => Ok(Found::Matches),
        Some(_) => Ok(Found::Differs),
        None => Ok(Found::Differs),
    }
}

fn hash_of(file: &mut impl Read) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn split(dir: &Path) -> io::Result<(&Path, &OsStr)> {
    match (dir.parent(), dir.file_name()) {
        (Some(parent), Some(leaf)) => Ok((parent, leaf)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the plugin folder has no parent",
        )),
    }
}

// Uninstall and runtime folder ========================================================================================

/// Removes `dir` and everything below it, whatever it holds and whatever a stamp in it says: uninstall removes
/// everything Hole installed and does not read the stamp. A link or file at `dir` is removed, never what a link points
/// at. `dir`'s parent must be `owner`'s.
pub fn remove_folder(dir: &Path, owner: (u32, u32)) -> io::Result<()> {
    let (parent, leaf) = split(dir)?;
    let parent = match Dir::open(parent, false, Some(owner)) {
        Ok(parent) => parent,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match parent.remove_tree(leaf) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// The folder where a plugin that extracts itself puts what it extracts: `owner`'s, mode 0700, made if missing. One
/// that others could change is emptied, and so is what others could change in a sound one; what was there is extracted
/// again. A folder that is as it must be is not written to.
pub fn make_runtime_dir(dir: &Path, owner: (u32, u32)) -> io::Result<()> {
    if runtime_dir_is_right(dir, owner)? {
        return Ok(());
    }
    match look(dir, owner)? {
        Kept::NoDir => {
            make_folder(dir, owner, RUNTIME_MODE)?;
        }
        Kept::Unsound => {
            rebuild_folder(dir, owner, RUNTIME_MODE)?;
        }
        Kept::Sound { dir: open, .. } => {
            open.secure(Some(owner), Some(RUNTIME_MODE))?;
            // Until none is found: what still works in the folder can add another.
            loop {
                let names = names_others_can_change(&open, dir, owner)?;
                if names.is_empty() {
                    break;
                }
                for name in names {
                    unless_gone(open.remove_tree(&name))?;
                }
            }
        }
    }
    if runtime_dir_is_right(dir, owner)? {
        Ok(())
    } else {
        Err(io::Error::other("others can still change it after the repair"))
    }
}

/// `None` for a name that is no longer there: a plugin a crashed run left without a record may still be working in the
/// folder.
fn unless_gone<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(done) => Ok(Some(done)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn runtime_dir_is_right(path: &Path, owner: (u32, u32)) -> io::Result<bool> {
    match look(path, owner)? {
        Kept::NoDir => Ok(false),
        Kept::Unsound => Ok(false),
        Kept::Sound { dir, meta } => {
            Ok(meta.mode() & 0o7777 == RUNTIME_MODE && names_others_can_change(&dir, path, owner)?.is_empty())
        }
    }
}

/// The names in `dir`, the sound folder at `path`, that hold something others could change, at any depth.
fn names_others_can_change(dir: &Dir, path: &Path, owner: (u32, u32)) -> io::Result<Vec<OsString>> {
    let mut found = Vec::new();
    for name in dir.reader()?.names()? {
        if holds_what_others_can_change(&path.join(&name), owner)? {
            found.push(name);
        }
    }
    Ok(found)
}

/// Whether others can change what is at `path` or anything below it, in a folder they cannot change. A plugin leaves
/// only files and folders, so anything else counts. What goes away meanwhile does not.
fn holds_what_others_can_change(path: &Path, owner: (u32, u32)) -> io::Result<bool> {
    let mut pending = vec![path.to_path_buf()];
    while let Some(entry) = pending.pop() {
        let (parent, leaf) = split(&entry)?;
        let Some(parent) = unless_gone(Dir::open(parent, false, None))? else {
            continue;
        };
        match parent.kind_of(leaf)? {
            None => {}
            Some(EntryKind::File) => {
                if let Some(file) = unless_gone(parent.open_file(leaf, OpenFile::Read))? {
                    if others_can_change(&file, owner)? {
                        return Ok(true);
                    }
                }
            }
            Some(EntryKind::Directory) => {
                if let Some(dir) = unless_gone(Dir::open(&entry, false, None))? {
                    if others_can_change(dir.file(), owner)? {
                        return Ok(true);
                    }
                    pending.extend(dir.reader()?.names()?.into_iter().map(|name| entry.join(name)));
                }
            }
            Some(EntryKind::Symlink | EntryKind::Other) => return Ok(true),
        }
    }
    Ok(false)
}

// Making a folder =====================================================================================================

/// The folder at `path`, made if missing, handed to `owner` with `mode`.
fn make_folder(path: &Path, owner: (u32, u32), mode: u32) -> io::Result<Dir> {
    let dir = Dir::open(path, true, Some(owner))?;
    dir.secure(Some(owner), Some(mode))?;
    Ok(dir)
}

/// The folder at `path`, empty, `owner`'s with `mode`, whatever was at the name.
fn rebuild_folder(path: &Path, owner: (u32, u32), mode: u32) -> io::Result<Dir> {
    let (parent, leaf) = split(path)?;
    let parent = Dir::open(parent, true, Some(owner))?;
    match parent.kind_of(leaf)? {
        None => {}
        Some(EntryKind::Symlink | EntryKind::File | EntryKind::Other) => parent.unlink(leaf)?,
        Some(EntryKind::Directory) => {
            // Whoever owns it: it is handed to the owner first, then emptied, so nothing is added behind the
            // emptying and what the old owner held open no longer names anything here.
            let dir = Dir::open(path, false, None)?;
            dir.secure(Some(owner), Some(mode))?;
            dir.empty()?;
        }
    }
    make_folder(path, owner, mode)
}

// Apply ===============================================================================================================

/// Runs the plan's steps in order and returns a line for each that failed: one failing step does not stop the next,
/// so a folder with one stubborn entry still gets its other plugin. The step that claims convergence is the exception.
pub fn apply(plan: &RepairPlan, layout: &PluginDirLayout, plugins: &[EmbeddedPlugin]) -> Vec<String> {
    let mut run = Run {
        layout,
        plugins,
        dir: None,
    };
    let mut failures = Vec::new();
    for step in &plan.steps {
        if step.claims_convergence() && !failures.is_empty() {
            failures.push(format!("{}: not done, an earlier step failed", describe(step)));
            continue;
        }
        if let Err(e) = run.step(step) {
            failures.push(format!("{}: {e}", describe(step)));
        }
    }
    if let Some(dir) = &run.dir {
        // Makes the renames and removals durable; a volume with no directory flush answers an error that is no
        // reason to fail the repair.
        if let Err(e) = dir.sync() {
            tracing::debug!(error = &e as &dyn std::error::Error, "plugin folder not flushed");
        }
    }
    failures
}

fn describe(step: &Step) -> String {
    match step {
        Step::CreateDir => "create the folder".to_owned(),
        Step::SecureDir => "set the folder's owner and mode".to_owned(),
        Step::RebuildDir => "rebuild the folder".to_owned(),
        Step::Write(name) => format!("write {name}"),
        Step::Remove(name) => format!("remove {name}"),
        Step::StoreRecord => "store the layout file".to_owned(),
    }
}

struct Run<'a> {
    layout: &'a PluginDirLayout,
    plugins: &'a [EmbeddedPlugin],
    /// The folder, opened by the step that made it or by the first step that needs it.
    dir: Option<Dir>,
}

impl Run<'_> {
    fn step(&mut self, step: &Step) -> io::Result<()> {
        match step {
            Step::CreateDir => {
                self.dir = Some(make_folder(&self.layout.dir, self.layout.owner, MODE)?);
                Ok(())
            }
            Step::SecureDir => self.secure_dir(),
            Step::RebuildDir => {
                self.dir = None;
                self.dir = Some(rebuild_folder(&self.layout.dir, self.layout.owner, MODE)?);
                Ok(())
            }
            Step::Write(name) => self.write(name),
            Step::Remove(name) => unless_gone(self.dir()?.remove_tree(OsStr::new(name))).map(|_| ()),
            Step::StoreRecord => layout_stamp::store(self.layout).map_err(io::Error::other),
        }
    }

    fn dir(&mut self) -> io::Result<&Dir> {
        if self.dir.is_none() {
            self.dir = Some(Dir::open(&self.layout.dir, false, Some(self.layout.owner))?);
        }
        Ok(self.dir.as_ref().expect("just set"))
    }

    /// The folder as it is, handed to its owner with the mode it must have.
    fn secure_dir(&mut self) -> io::Result<()> {
        let owner = self.layout.owner;
        self.dir()?.secure(Some(owner), Some(MODE))
    }

    fn write(&mut self, name: &str) -> io::Result<()> {
        let plugin = self
            .plugins
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| io::Error::other("a plan writes a plugin `hole` does not carry"))?;
        let owner = self.layout.owner;
        self.dir()?
            .stage(OsStr::new(name), plugin.bytes, Some(owner), |temp| {
                temp.set_permissions(Permissions::from_mode(MODE))
            })?
            .publish()
    }
}

#[cfg(test)]
#[path = "apply_tests.rs"]
mod apply_tests;
